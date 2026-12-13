import {type Bundle,lit,q,matches} from './model.ts'
import {need} from './errors.ts'
export const PRELUDE="BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;SET LOCAL search_path=pg_catalog;SET LOCAL timezone='UTC';SET LOCAL datestyle='ISO, YMD';SET LOCAL extra_float_digits=3;SET LOCAL bytea_output=hex;SET LOCAL row_security=off;SET LOCAL statement_timeout='300000';SET LOCAL lock_timeout='15000';"
const json=(name:string,select:string)=>"SELECT jsonb_build_object('section',"+lit(name)+",'value',("+select+"));"
const array=(select:string)=>"SELECT coalesce(json_agg(x),'[]'::json) FROM ("+select+") x"
export function compatibilitySql():string{return PRELUDE+[
 json('server',"SELECT current_setting('server_version_num')"),
 json('extensions',array("SELECT name,version FROM pg_available_extension_versions ORDER BY name COLLATE \"C\",version COLLATE \"C\"")),
 json('database',array("SELECT datname,encoding,datcollate,datctype FROM pg_database WHERE datname=current_database()")),
 json('empty',"SELECT count(*)::int FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'"),
 json('readonly',"SELECT current_setting('transaction_read_only')")
].join('\n')+'ROLLBACK;\n'}
export function validationSql(b:Bundle):string{
 const sql=[PRELUDE,
 json('readonly',"SELECT current_setting('transaction_read_only')"),
 json('tables',array("SELECT n.nspname AS schema,c.relname AS name,c.relkind::text AS kind,pg_get_userbyid(c.relowner) AS owner FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='auth' AND c.relkind IN ('r','p','S','m','f') ORDER BY n.nspname COLLATE \"C\",c.relname COLLATE \"C\"")),
 json('extensions',array("SELECT e.extname AS name,e.extversion AS version,n.nspname AS schema FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace ORDER BY e.extname COLLATE \"C\"")),
 json('roles',array("SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil::text,rolconfig FROM pg_roles ORDER BY rolname COLLATE \"C\"")),
 json('memberships',array("SELECT pg_get_userbyid(roleid) AS role,pg_get_userbyid(member) AS member,pg_get_userbyid(grantor) AS grantor,admin_option,inherit_option,set_option FROM pg_auth_members ORDER BY 1,2,3")),
 json('settings',array("SELECT r.rolname,coalesce(d.datname,'<all>') AS database,s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole LEFT JOIN pg_database d ON d.oid=s.setdatabase ORDER BY r.rolname,d.datname")),
 json('database',array("SELECT datname,pg_get_userbyid(datdba) AS owner,encoding,datcollate,datctype FROM pg_database WHERE datname=current_database()"))]
 const db=b.baseline.inventory.database[0]
 const expectedAcl=db.datacl===null?"acldefault('d',(SELECT oid FROM pg_roles WHERE rolname="+lit(db.owner)+'))':lit(db.datacl)+'::aclitem[]'
 const aclRows=(expr:string)=>array("SELECT pg_get_userbyid(a.grantor) AS grantor,CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee,a.privilege_type,a.is_grantable FROM aclexplode("+expr+") a ORDER BY 1,2,3,4")
 sql.push(json('database_acl',aclRows("(SELECT coalesce(datacl,acldefault('d',datdba)) FROM pg_database WHERE datname=current_database())")),
  json('expected_database_acl',aclRows(expectedAcl)))
 for(const d of b.baseline.data){
  const table=q(d.schema)+'.'+q(d.name)
  sql.push(json('data:'+d.name,"SELECT json_build_object('schema',"+lit(d.schema)+",'name',"+lit(d.name)+",'rows',count(*)::int,'sha256',encode(sha256(convert_to(coalesce(string_agg(h||E'\\n','' ORDER BY h COLLATE \"C\"),''),'UTF8')),'hex')) FROM (SELECT encode(sha256(convert_to(to_jsonb(t)::text,'UTF8')),'hex') AS h FROM ONLY "+table+" t) hashes"))
 }
 for(const s of b.baseline.sequences)sql.push(json('sequence:'+s.name,"SELECT row_to_json(x) FROM (SELECT "+lit(s.schema)+" AS schema,"+lit(s.name)+" AS name,last_value::text,is_called FROM "+q(s.schema)+'.'+q(s.name)+") x"))
 sql.push('ROLLBACK;')
 return sql.join('\n')+'\n'
}
export function parseSections(bytes:Buffer):Map<string,unknown>{
 const map=new Map<string,unknown>()
 for(const line of bytes.toString('utf8').trim().split(/\r?\n/)){
  if(!line)continue
  const row=JSON.parse(line)
  need(typeof row.section==='string'&&!map.has(row.section),'RESTORE_QUERY_OUTPUT_INVALID')
  map.set(row.section,row.value)
 }
 return map
}
export function checkCompatibility(b:Bundle,rows:Map<string,unknown>){
 need(rows.get('readonly')==='on'&&rows.get('empty')===0,'RESTORE_TARGET_NOT_EMPTY')
 need(rows.get('server')===b.baseline.provenance.server.version_num,'RESTORE_SERVER_VERSION_MISMATCH')
 const db=(rows.get('database') as Record<string,unknown>[])?.[0],source=b.baseline.inventory.database[0]
 need(db&&db.datname==='postgres'&&db.encoding===source.encoding&&db.datcollate===source.datcollate&&db.datctype===source.datctype,'RESTORE_DATABASE_MISMATCH')
 const available=rows.get('extensions') as {name:string;version:string}[]
 need(Array.isArray(available)&&b.baseline.inventory.extensions.every(e=>available.some(a=>a.name===e.name&&a.version===e.version)),'RESTORE_EXTENSION_UNAVAILABLE')
}
export function compare(b:Bundle,rows:Map<string,unknown>){
 need(rows.get('readonly')==='on','RESTORE_READONLY_CHECK_FAILED')
 for(const [name,expected] of Object.entries({tables:b.baseline.inventory.tables,extensions:b.baseline.inventory.extensions,roles:b.roles.roles,memberships:b.roles.memberships,settings:b.roles.settings})){
  need(matches(rows.get(name),expected),'RESTORE_'+name.toUpperCase()+'_MISMATCH')
 }
 const db=b.baseline.inventory.database.map(({datacl:_acl,...rest})=>rest)
 need(matches(rows.get('database'),db)&&matches(rows.get('database_acl'),rows.get('expected_database_acl')),'RESTORE_DATABASE_MISMATCH')
 for(const d of b.baseline.data)need(matches(rows.get('data:'+d.name),d),'RESTORE_DATA_MISMATCH')
 for(const s of b.baseline.sequences)need(matches(rows.get('sequence:'+s.name),s),'RESTORE_SEQUENCE_MISMATCH')
 need(rows.size===9+b.baseline.data.length+b.baseline.sequences.length,'RESTORE_QUERY_OUTPUT_INVALID')
}
