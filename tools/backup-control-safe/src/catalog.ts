// Canonical description of everything this series creates, compared line by line with the committed
// snapshot catalog/vNNN.json. Only the connecting administrator's name is replaced (<admin>);
// definitions, owners, attributes, ACLs, RLS, policies, triggers, memberships and every grant held
// by the three roles are compared as they are, and so is any inheritance or partition link that has
// either end in these schemas. Rows (operators, binding) are not part of it; see audit.ts.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type postgres from 'postgres'
import { ControlSafeError } from './errors.ts'

export const ROLES = ['sobae_backup_control_owner', 'sobae_backup_control_api', 'sobae_backup_control_executor']

const SCHEMAS = `('backup_control','backup_control_meta')`
const ROLE_LIST = `(${ROLES.map((r) => `'${r}'`).join(',')})`
const who = (expr: string) => `case when ${expr} is null or ${expr}=0 then 'PUBLIC'
  when pg_get_userbyid(${expr})=current_user then '<admin>' else pg_get_userbyid(${expr}) end`
const acl = (expr: string) => `coalesce((select string_agg(${who('a.grantee')}||':'||a.privilege_type||(case when a.is_grantable then '*' else '' end),
  ',' order by ${who('a.grantee')},a.privilege_type) from aclexplode(${expr}) a),'')`

const QUERIES: string[] = [
  `select 'schema|'||n.nspname||'|owner='||${who('n.nspowner')}||'|acl='||${acl(`coalesce(n.nspacl,acldefault('n',n.nspowner))`)}
   from pg_namespace n where n.nspname in ${SCHEMAS}`,
  `select 'relation|'||n.nspname||'.'||c.relname||'|'||c.relkind::text||'|owner='||${who('c.relowner')}||'|rls='||c.relrowsecurity||'|force='||c.relforcerowsecurity
     ||'|acl='||${acl(`coalesce(c.relacl,acldefault((case when c.relkind='S' then 's' else 'r' end)::"char",c.relowner))`)}||'|options='||coalesce(c.reloptions::text,'')
   from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ${SCHEMAS}`,
  `select 'column|'||n.nspname||'.'||c.relname||'.'||a.attname||'|'||a.attnum||'|'||format_type(a.atttypid,a.atttypmod)||'|notnull='||a.attnotnull
     ||'|identity='||a.attidentity::text||'|default='||coalesce(pg_get_expr(d.adbin,d.adrelid),'')||'|acl='||${acl('a.attacl')}
   from pg_attribute a join pg_class c on c.oid=a.attrelid join pg_namespace n on n.oid=c.relnamespace
   left join pg_attrdef d on d.adrelid=a.attrelid and d.adnum=a.attnum
   where n.nspname in ${SCHEMAS} and c.relkind in ('r','p','v','m') and a.attnum>0 and not a.attisdropped`,
  `select 'constraint|'||n.nspname||'.'||c.relname||'.'||k.conname||'|'||pg_get_constraintdef(k.oid)||'|valid='||k.convalidated
   from pg_constraint k join pg_class c on c.oid=k.conrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname in ${SCHEMAS}`,
  `select 'index|'||schemaname||'.'||indexname||'|'||indexdef from pg_indexes where schemaname in ${SCHEMAS}`,
  `select 'policy|'||schemaname||'.'||tablename||'.'||policyname||'|'||permissive||'|'||roles::text||'|'||cmd||'|using='||coalesce(qual,'')||'|check='||coalesce(with_check,'')
   from pg_policies where schemaname in ${SCHEMAS}`,
  `select 'trigger|'||n.nspname||'.'||c.relname||'.'||t.tgname||'|enabled='||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid)
   from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname in ${SCHEMAS} and not t.tgisinternal`,
  `select 'internal_triggers_not_enabled|'||count(*) from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace
   where n.nspname in ${SCHEMAS} and t.tgisinternal and t.tgenabled<>'O'`,
  // Inheritance and partitions, wherever the other side lives: a child adds rows to what a plain
  // SELECT on the parent returns, without changing anything about the parent's own definition.
  `select 'inheritance|'||pn.nspname||'.'||p.relname||'<-'||cn.nspname||'.'||c.relname||'|kind='||c.relkind::text
   from pg_inherits i join pg_class p on p.oid=i.inhparent join pg_namespace pn on pn.oid=p.relnamespace
   join pg_class c on c.oid=i.inhrelid join pg_namespace cn on cn.oid=c.relnamespace
   where pn.nspname in ${SCHEMAS} or cn.nspname in ${SCHEMAS}`,
  `select 'rule|'||schemaname||'.'||tablename||'.'||rulename from pg_rules where schemaname in ${SCHEMAS}`,
  `select 'routine|'||p.oid::regprocedure::text||'|'||p.prokind::text||'|owner='||${who('p.proowner')}||'|definer='||p.prosecdef||'|config='||coalesce(p.proconfig::text,'')
     ||'|acl='||${acl(`coalesce(p.proacl,acldefault('f',p.proowner))`)}||'|definition='||encode(sha256(convert_to(replace(pg_get_functiondef(p.oid),chr(13),''),'UTF8')),'hex')
   from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ${SCHEMAS}`,
  `select 'type|'||n.nspname||'.'||t.typname||'|'||t.typtype::text from pg_type t join pg_namespace n on n.oid=t.typnamespace
   where n.nspname in ${SCHEMAS} and t.typtype<>'c' and t.typelem=0`,
  `select 'role|'||rolname||'|super='||rolsuper||'|inherit='||rolinherit||'|createrole='||rolcreaterole||'|createdb='||rolcreatedb||'|login='||rolcanlogin
     ||'|replication='||rolreplication||'|bypassrls='||rolbypassrls||'|limit='||rolconnlimit||'|until='||coalesce(rolvaliduntil::text,'')||'|config='||coalesce(rolconfig::text,'')
   from pg_roles where rolname in ${ROLE_LIST}`,
  `select 'role_setting|'||r.rolname||'|'||s.setconfig::text from pg_db_role_setting s join pg_roles r on r.oid=s.setrole where r.rolname in ${ROLE_LIST}`,
  `select 'membership|'||${who('m.roleid')}||'<-'||${who('m.member')}||'|admin='||bool_or(m.admin_option)||'|inherit='||bool_or(m.inherit_option)||'|set='||bool_or(m.set_option)
   from pg_auth_members m where pg_get_userbyid(m.roleid) in ${ROLE_LIST} or pg_get_userbyid(m.member) in ${ROLE_LIST}
   group by m.roleid,m.member`,
  `select 'grant|'||r.rolname||'|'||s.deptype::text||'|'||pg_describe_object(s.classid,s.objid,s.objsubid)
   from pg_shdepend s join pg_roles r on r.oid=s.refobjid and s.refclassid='pg_authid'::regclass
   where r.rolname in ${ROLE_LIST} and s.dbid in (0,(select oid from pg_database where datname=current_database()))
   and s.classid<>'pg_auth_members'::regclass`,
  `select 'default_acl|'||${who('d.defaclrole')}||'|'||coalesce(n.nspname,'')||'|'||d.defaclobjtype::text||'|'||${acl('d.defaclacl')}
   from pg_default_acl d left join pg_namespace n on n.oid=d.defaclnamespace
   where n.nspname in ${SCHEMAS} or pg_get_userbyid(d.defaclrole) in ${ROLE_LIST}`,
  // What the runtime login could write outside its routines, including through PUBLIC.
  `select 'runtime_database_create|'||has_database_privilege(r.oid,current_database(),'CREATE')
   from pg_roles r where r.rolname='sobae_backup_control_executor'`,
  `select 'runtime_database_connect|'||has_database_privilege(r.oid,current_database(),'CONNECT')
   from pg_roles r where r.rolname='sobae_backup_control_executor'`,
  `select 'runtime_schema_create_count|'||count(*) from pg_namespace n, pg_roles r
   where r.rolname='sobae_backup_control_executor' and n.nspname !~ '^pg_' and n.nspname<>'information_schema'
   and has_schema_privilege(r.oid,n.oid,'CREATE')`,
  `select 'runtime_writable_relation_count|'||count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace, pg_roles r
   where r.rolname='sobae_backup_control_executor' and c.relkind in ('r','p','v','m','f') and n.nspname !~ '^pg_' and n.nspname<>'information_schema'
   and has_schema_privilege(r.oid,n.oid,'USAGE') and has_table_privilege(r.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE')`,
]

export async function catalogLines(sql: postgres.TransactionSql): Promise<string[]> {
  // Fixes how pg_get_*def and regprocedure qualify names.
  await sql.unsafe('set local search_path=pg_catalog')
  const lines: string[] = []
  for (const query of QUERIES)
    for (const row of await sql.unsafe(query).values()) lines.push(String(row[0]).replace(/\r/g, ''))
  return lines.sort()
}

export const snapshotName = (version: number) => `v${String(version).padStart(3, '0')}.json`

export function readSnapshot(dir: string, version: number): string[] {
  try {
    return JSON.parse(readFileSync(join(dir, snapshotName(version)), 'utf8')) as string[]
  } catch {
    throw new ControlSafeError('CONTROL_CATALOG_SNAPSHOT_MISSING', { version })
  }
}

// Names only: "kind|object" of every line present on one side and not the other.
export function catalogDifference(actual: string[], expected: string[]): string[] {
  const only = (a: string[], b: Set<string>) => a.filter((line) => !b.has(line))
  const names = [...only(actual, new Set(expected)), ...only(expected, new Set(actual))].map((line) => line.split('|').slice(0, 2).join('|'))
  return [...new Set(names)].sort()
}
