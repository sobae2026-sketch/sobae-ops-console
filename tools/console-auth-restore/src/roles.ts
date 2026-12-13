import {type Bundle,type Roles,type Image,NIX_IMAGE,image,identifier,lit,q,validateRoles} from './model.ts'
import {need} from './errors.ts'
const GUC=new Set(['search_path','statement_timeout','lock_timeout','idle_in_transaction_session_timeout','idle_session_timeout',
 'default_transaction_isolation','default_transaction_read_only','row_security','jit','log_statement','log_min_messages',
 'log_min_error_statement','password_encryption','pgrst.db_schemas','pgrst.db_extra_search_path','pgrst.db_pre_request','session_preload_libraries'])
export function setting(value:string):[string,string]{
 const at=value.indexOf('='),name=value.slice(0,at),text=value.slice(at+1)
 need(at>0&&GUC.has(name)&&!text.includes('\0'),'RESTORE_ROLE_SETTING_UNSUPPORTED')
 if(name==='session_preload_libraries')preloadLibraries(text)
 return [name,text]
}
// A deliberately small subset of PostgreSQL's library-list grammar.
// No paths, aliases, escapes, quoted whitespace, or unknown module names.
export function preloadLibraries(text:string):string[]{
 const ws='[ \\t\\r\\n\\f\\v]*',item='(?:"supautils"|"safeupdate"|supautils|safeupdate)'
 if(new RegExp('^'+ws+'$').test(text))return []
 need(new RegExp('^'+ws+item+'(?:'+ws+','+ws+item+')*'+ws+'$').test(text),'RESTORE_ROLE_LIBRARY_UNSUPPORTED')
 return [...text.matchAll(/"?(supautils|safeupdate)"?/g)].map(m=>m[1])
}
export function checkLibraryImage(b:Bundle,target:Image):void{
 const selected=image(target)
 let enabled=false
 for(const config of [...b.roles.roles.flatMap(r=>r.rolconfig??[]),...b.roles.settings.flatMap(s=>s.setconfig)]){
  if(config.startsWith('session_preload_libraries=')){
   const [,value]=setting(config)
   if(preloadLibraries(value).length)enabled=true
  }
 }
 need(!enabled||selected.reference===NIX_IMAGE.reference,'RESTORE_ROLE_LIBRARY_IMAGE_UNSUPPORTED')
}

// All generated DO bodies may contain identifiers/JSON/ACLs with dollar delimiters.
function doBlock(stem:string,body:string):string{
 let tag='$'+stem+'$'
 while(body.includes(tag))tag=tag.slice(0,-1)+'x$'
 return 'DO '+tag+'\n'+body+'\n'+tag+';'
}
// search_path and preload libraries are PostgreSQL lists; one SET literal changes their meaning.
// Let PostgreSQL parse that list, persist FROM CURRENT, then restore this session's setting.
// Other GUCs retain their original literal spelling (e.g. 300000ms must not become 5min).
function roleSetting(role:string,database:string,config:string):string{
 const [key,value]=setting(config)
 const command='ALTER ROLE '+q(role)+(database==='<all>'?'':' IN DATABASE postgres')+' SET '+q(key)
 if(key!=='search_path'&&key!=='session_preload_libraries')return command+' TO '+lit(value)+';'
 const body=[
  'DECLARE previous text;',
  'BEGIN',
  ' previous := pg_catalog.current_setting('+lit(key)+',true);',
  ' PERFORM pg_catalog.set_config('+lit(key)+','+lit(value)+',true);',
  ' '+command+' FROM CURRENT;',
  ' PERFORM pg_catalog.set_config('+lit(key)+',previous,true);',
  'END;'
 ].join('\n')
 return doBlock(key==='search_path'?'restore_search_path':'restore_session_preload',body)
}

export function bootstrap(roles:Roles):string{
 validateRoles(roles)
 const roots=roles.roles.filter(r=>r.rolsuper&&r.rolcanlogin)
 need(roots.length===1,'RESTORE_BOOTSTRAP_ROLE_AMBIGUOUS')
 return roots[0].rolname
}
export function rolePlan(b:Bundle):string{
 const roles=b.roles,root=bootstrap(roles),db=b.baseline.inventory.database[0]
 const out=['-- Generated ONLY for a new isolated local cluster. Review before use.',
  '-- No source role password is included. No persistent object is created in an existing database.',
  'SET standard_conforming_strings=on;','SET search_path=pg_catalog;','SET client_min_messages=error;']
 need(db.datname==='postgres','RESTORE_DATABASE_UNSUPPORTED')
 for(const r of roles.roles){
  if(r.rolname.startsWith('pg_')){need(!r.rolconfig?.length,'RESTORE_SYSTEM_ROLE_SETTING_UNSUPPORTED');continue}
  if(r.rolname!==root)out.push('CREATE ROLE '+q(r.rolname)+';')
  const flags=[r.rolsuper?'SUPERUSER':'NOSUPERUSER',r.rolinherit?'INHERIT':'NOINHERIT',r.rolcreaterole?'CREATEROLE':'NOCREATEROLE',
   r.rolcreatedb?'CREATEDB':'NOCREATEDB',r.rolcanlogin?'LOGIN':'NOLOGIN',r.rolreplication?'REPLICATION':'NOREPLICATION',r.rolbypassrls?'BYPASSRLS':'NOBYPASSRLS']
  out.push('ALTER ROLE '+q(r.rolname)+' WITH '+flags.join(' ')+' CONNECTION LIMIT '+r.rolconnlimit+(r.rolvaliduntil===null?'':' VALID UNTIL '+lit(r.rolvaliduntil))+';')
  for(const config of r.rolconfig??[])out.push(roleSetting(r.rolname,'<all>',config))
 }
 // Initial built-in memberships must also have exactly the source grantors/options.
 out.push(doBlock('restore_memberships',`
 DECLARE r record; item jsonb; pending jsonb := ${lit(JSON.stringify(roles.memberships))}::jsonb; later jsonb; progress boolean;
 BEGIN
  FOR r IN SELECT pg_get_userbyid(roleid) parent,pg_get_userbyid(member) child,pg_get_userbyid(grantor) grantor FROM pg_auth_members LOOP
   EXECUTE format('REVOKE %I FROM %I GRANTED BY %I CASCADE',r.parent,r.child,r.grantor);
  END LOOP;
  WHILE jsonb_array_length(pending)>0 LOOP
   later := '[]'::jsonb; progress:=false;
   FOR item IN SELECT value FROM jsonb_array_elements(pending) LOOP
    BEGIN
     EXECUTE format('GRANT %I TO %I WITH ADMIN %s, INHERIT %s, SET %s GRANTED BY %I',
      item->>'role',item->>'member',item->>'admin_option',item->>'inherit_option',item->>'set_option',item->>'grantor');
     progress:=true;
    EXCEPTION WHEN insufficient_privilege THEN later:=later||jsonb_build_array(item);
    END;
   END LOOP;
   IF NOT progress THEN RAISE EXCEPTION 'RESTORE_MEMBERSHIP_DEPENDENCY'; END IF;
   pending:=later;
  END LOOP;
 END;`))
 for(const s of roles.settings){
  identifier(s.rolname)
  for(const config of s.setconfig){
   out.push(roleSetting(s.rolname,s.database,config))
  }
 }
 out.push('ALTER DATABASE postgres OWNER TO '+q(db.owner)+';','REVOKE ALL ON DATABASE postgres FROM PUBLIC;')
 for(const r of roles.roles)out.push('REVOKE ALL ON DATABASE postgres FROM '+q(r.rolname)+';')
 const acl=db.datacl===null?'acldefault(\'d\',(SELECT oid FROM pg_roles WHERE rolname='+lit(db.owner)+'))':lit(db.datacl)+'::aclitem[]'
 // Database GRANTED BY must be current_user. SET LOCAL ROLE preserves the actual source grantor.
 out.push(doBlock('restore_database_acl',`
 DECLARE r record; pending jsonb; later jsonb; item jsonb; progress boolean;
 BEGIN
  SELECT coalesce(jsonb_agg(jsonb_build_object('grantor',pg_get_userbyid(a.grantor),'grantee',CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
   'privilege',a.privilege_type,'grantable',a.is_grantable)),'[]') INTO pending FROM aclexplode(${acl}) a;
  WHILE jsonb_array_length(pending)>0 LOOP
   later:='[]';progress:=false;
   FOR item IN SELECT value FROM jsonb_array_elements(pending) LOOP
    BEGIN
     IF item->>'privilege' NOT IN ('CREATE','CONNECT','TEMPORARY') THEN RAISE EXCEPTION 'RESTORE_DATABASE_ACL_INVALID'; END IF;
     EXECUTE format('SET LOCAL ROLE %I',item->>'grantor');
     EXECUTE format('GRANT %s ON DATABASE postgres TO %s%s',
      item->>'privilege',CASE WHEN item->>'grantee'='PUBLIC' THEN 'PUBLIC' ELSE quote_ident(item->>'grantee') END,
      CASE WHEN (item->>'grantable')::boolean THEN ' WITH GRANT OPTION' ELSE '' END);
     RESET ROLE;progress:=true;
    EXCEPTION WHEN insufficient_privilege THEN RESET ROLE;later:=later||jsonb_build_array(item);
    END;
   END LOOP;
   IF NOT progress THEN RAISE EXCEPTION 'RESTORE_DATABASE_ACL_DEPENDENCY'; END IF;
   pending:=later;
  END LOOP;
 END;`))
 return out.join('\n')+'\n'
}
