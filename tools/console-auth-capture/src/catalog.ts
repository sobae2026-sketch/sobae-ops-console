import { createHash } from 'node:crypto'
import type postgres from 'postgres'
import { requireCapture as need } from './errors.ts'
export type Tx=postgres.TransactionSql
export const quote=(s:string):string=>'"'+s.replaceAll('"','""')+'"'
export const tableName=(t:{schema:string;name:string}):string=>quote(t.schema)+'.'+quote(t.name)
export interface Table {schema:string;name:string;kind:string;owner:string}
export interface Inventory {tables:Table[];schemas:string[];extensions:unknown[];auth_migrations:string|null;database:unknown}
export async function settings(tx:Tx):Promise<{transaction_read_only:string}> {
  for(const statement of ["set local search_path=pg_catalog","set local timezone='UTC'","set local datestyle='ISO, YMD'",
    "set local extra_float_digits=3","set local bytea_output=hex","set local statement_timeout='300000'",
    "set local lock_timeout='15000'","set local row_security=off"])await tx.unsafe(statement)
  const [r]=await tx.unsafe<{ro:string}[]>("select current_setting('transaction_read_only') as ro")
  need(r.ro==='on','CAPTURE_TRANSACTION_NOT_READ_ONLY')
  return {transaction_read_only:r.ro}
}
export async function globalRoles(tx:Tx):Promise<unknown> {
  const roles=await tx.unsafe('select rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil::text,rolconfig from pg_roles order by rolname collate "C"')
  const memberships=await tx.unsafe('select pg_get_userbyid(roleid) as role,pg_get_userbyid(member) as member,pg_get_userbyid(grantor) as grantor,admin_option,inherit_option,set_option from pg_auth_members order by 1,2,3')
  const roleSettings=await tx.unsafe("select r.rolname,coalesce(d.datname,'<all>') as database,s.setconfig from pg_db_role_setting s join pg_roles r on r.oid=s.setrole left join pg_database d on d.oid=s.setdatabase order by r.rolname,d.datname")
  return {roles:[...roles],memberships:[...memberships],settings:[...roleSettings],passwords_included:false}
}
export async function inventory(tx:Tx,schemas:string[]):Promise<Inventory> {
  need(schemas.length===new Set(schemas).size && schemas.every(s=>['auth','backup_control','backup_control_meta'].includes(s)),'CAPTURE_SCHEMA_SCOPE_INVALID')
  const schemaList=schemas.map(s=>"'"+s+"'").join(',')
  const [server]=await tx.unsafe<{major:number;primary:boolean}[]>("select current_setting('server_version_num')::int/10000 as major,not pg_is_in_recovery() as primary")
  need(server.major===17 && server.primary,'CAPTURE_SERVER_UNSUPPORTED')
  const [markers]=await tx.unsafe<{business:boolean;large:number;foreigns:number;subscriptions:number}[]>(
    "select exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where (n.nspname,c.relname) in (('public','organizations'),('sobae_meta','database_state'),('console','migration_history'))) as business,"
    +"(select count(*)::int from pg_largeobject_metadata) as large,(select count(*)::int from pg_foreign_server) as foreigns,(select count(*)::int from pg_subscription) as subscriptions")
  need(!markers.business,'CAPTURE_BUSINESS_DATABASE')
  need(markers.large===0 && markers.foreigns===0 && markers.subscriptions===0,'CAPTURE_EXTERNAL_OBJECTS')
  const extensions=[...await tx.unsafe<{name:string;version:string;schema:string}[]>('select e.extname as name,e.extversion as version,n.nspname as schema from pg_extension e join pg_namespace n on n.oid=e.extnamespace order by e.extname collate "C"')]
  need(extensions.every(e=>['plpgsql','pgcrypto','uuid-ossp','pg_stat_statements','supabase_vault'].includes(e.name)),'CAPTURE_EXTENSION_UNSUPPORTED')
  for(const optional of [['vault','secrets'],['storage','objects'],['storage','buckets']]){
    const exists=await tx.unsafe('select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname=$1 and c.relname=$2',optional)
    if(exists.length){
      const [count]=await tx.unsafe<{n:string}[]>('select count(*)::text as n from only '+tableName({schema:optional[0],name:optional[1]}))
      need(count.n==='0','CAPTURE_EXTERNAL_DATA_PRESENT')
    }
  }
  const [cross]=await tx.unsafe<{inheritance:number;fk:number}[]>(
    "select (select count(*)::int from pg_inherits i join pg_class p on p.oid=i.inhparent join pg_namespace pn on pn.oid=p.relnamespace join pg_class c on c.oid=i.inhrelid join pg_namespace cn on cn.oid=c.relnamespace where (pn.nspname in ("+schemaList+"))<>(cn.nspname in ("+schemaList+"))) as inheritance,"
    +"(select count(*)::int from pg_constraint k join pg_class s on s.oid=k.conrelid join pg_namespace sn on sn.oid=s.relnamespace join pg_class d on d.oid=k.confrelid join pg_namespace dn on dn.oid=d.relnamespace where k.contype='f' and (sn.nspname in ("+schemaList+"))<>(dn.nspname in ("+schemaList+"))) as fk")
  need(cross.inheritance===0,'CAPTURE_INHERITANCE_UNSUPPORTED')
  need(cross.fk===0,'CAPTURE_EXTERNAL_FOREIGN_KEY')
  const tables=[...await tx.unsafe<Table[]>('select n.nspname as schema,c.relname as name,c.relkind::text as kind,pg_get_userbyid(c.relowner) as owner from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('+schemaList+') and c.relkind in (\'r\',\'p\',\'S\',\'m\',\'f\') order by n.nspname collate "C",c.relname collate "C"')]
  need(!tables.some(t=>['m','f'].includes(t.kind)),'CAPTURE_RELATION_UNSUPPORTED')
  let auth_migrations:string|null=null
  if(tables.some(t=>t.schema==='auth'&&t.name==='schema_migrations')){
    const [row]=await tx.unsafe<{v:string|null}[]>('select max(version)::text as v from auth.schema_migrations')
    auth_migrations=row.v
  }
  const database=[...await tx.unsafe('select datname,pg_get_userbyid(datdba) as owner,datacl::text,encoding,datcollate,datctype from pg_database where datname=current_database()')]
  return {tables,schemas,extensions,auth_migrations,database}
}
async function ownerRead<T>(tx:Tx,schema:string,fn:()=>Promise<T>):Promise<T> {
  if(schema!=='backup_control')return fn()
  await tx.unsafe('set local row_security=on')
  await tx.unsafe('set local role sobae_backup_control_owner')
  try{return await fn()}
  finally{await tx.unsafe('reset role');await tx.unsafe('set local row_security=off')}
}
export async function assertReadable(tx:Tx,tables:Table[]):Promise<void> {
  for(const t of tables)await ownerRead(tx,t.schema,async()=>{
    const [r]=await tx.unsafe<{selectable:boolean;rls:boolean;owner:string}[]>("select has_schema_privilege(c.relnamespace,'USAGE') and (case when c.relkind='S' then has_sequence_privilege(c.oid,'SELECT') else has_table_privilege(c.oid,'SELECT') end) as selectable,row_security_active(c.oid) as rls,pg_get_userbyid(c.relowner) as owner from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname=$1 and c.relname=$2",[t.schema,t.name])
    need(r?.selectable,'CAPTURE_RELATION_NOT_READABLE')
    if(t.schema!=='backup_control')need(!r.rls,'CAPTURE_RLS_NOT_FULLY_VISIBLE')
    else if(t.kind!=='S'){
      // Exception restricted to the existing, exactly catalog-verified control owner policies.
      const policies=await tx.unsafe<{roles:string;permissive:string;qual:string}[]>("select roles::text,permissive,qual from pg_policies where schemaname='backup_control' and tablename=$1 and cmd in ('ALL','SELECT')",[t.name])
      need(r.owner==='sobae_backup_control_owner' && policies.length===1 && policies[0].roles==='{sobae_backup_control_owner}' && policies[0].permissive==='PERMISSIVE' && policies[0].qual==='true','CAPTURE_CONTROL_OWNER_POLICY_INVALID')
    }
  })
}
export async function sequences(tx:Tx,tables:Table[]):Promise<unknown[]> {
  const result:unknown[]=[]
  for(const t of tables.filter(t=>t.kind==='S'))await ownerRead(tx,t.schema,async()=>{
    const [state]=await tx.unsafe('select last_value::text,is_called from '+tableName(t))
    result.push({schema:t.schema,name:t.name,...state})
  })
  return result
}
export async function dataDigests(tx:Tx,tables:Table[]):Promise<unknown[]> {
  const result:unknown[]=[]
  for(const t of tables.filter(t=>t.kind==='r'||t.kind==='p'))await ownerRead(tx,t.schema,async()=>{
    const digest=createHash('sha256');let rows=0
    const query=tx.unsafe<{h:string}[]>("select h from (select encode(sha256(convert_to(to_jsonb(t)::text,'UTF8')),'hex') as h from only "+tableName(t)+' t) hashes order by h collate "C"')
    for await(const batch of query.cursor(256))for(const row of batch){digest.update(row.h+'\n');rows++}
    result.push({schema:t.schema,name:t.name,rows,sha256:digest.digest('hex')})
  })
  return result
}
