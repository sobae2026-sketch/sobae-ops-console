// SYNTHETIC ONLY. A fresh directory, fixed local pipe, no cloud URL argument or real bundle input.
import assert from 'node:assert/strict'
import {mkdir,writeFile,readFile,readdir,stat,copyFile} from 'node:fs/promises'
import {join,basename,dirname,resolve} from 'node:path'
import {randomUUID} from 'node:crypto'
import {spawnSync} from 'node:child_process'
import {DockerTarget,DOCKER,bootstrapScript} from '../src/docker.ts'
import {WORK,PIPE,PROJECT,sha,loadBundle,NIX_IMAGE,image as validateImage} from '../src/model.ts'
import {validationSql,parseSections,PRELUDE} from '../src/queries.ts'
import {restore} from '../src/core.ts'
import {plainPath,hashFile,newJson} from '../../console-auth-capture/src/storage.ts'
import {schemaDigest} from '../../console-auth-capture/src/native.ts'
import {safeCode} from '../src/errors.ts'
import {rolePlan} from '../src/roles.ts'

const nixMode=process.argv[2]==='--run-nix-local-docker'
if(process.argv.length!==4||!['--run-local-docker','--run-nix-local-docker'].includes(process.argv[2]))throw Error('EXPLICIT_SYNTHETIC_LOCAL_DOCKER_REQUIRED')

const out=resolve(process.argv[3])
assert.equal(dirname(out).toLowerCase(),resolve(WORK).toLowerCase())
assert.ok(basename(out).startsWith('restore_synthetic_'))
await plainPath(WORK,true);await mkdir(out)
const image=validateImage(nixMode?NIX_IMAGE:{reference:'postgres@sha256:f3bd19c606e442c3d7bdfa8002e03fe260a1023351e0ea4598032022b68dd6e3',uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'})
const locale=nixMode?'en_US.UTF-8':'C.UTF-8'
const extensionSql=nixMode?'CREATE SCHEMA extensions;CREATE SCHEMA vault;CREATE EXTENSION pgcrypto WITH SCHEMA extensions VERSION \'1.3\';CREATE EXTENSION pg_stat_statements WITH SCHEMA extensions VERSION \'1.11\';CREATE EXTENSION supabase_vault WITH SCHEMA vault VERSION \'0.3.2\';CREATE EXTENSION "uuid-ossp" WITH SCHEMA extensions VERSION \'1.1\';':'CREATE EXTENSION pgcrypto;'

function dock(args){const r=spawnSync(DOCKER,['--host',PIPE,'--config',join(out,'docker-config'),...args],{encoding:'utf8',windowsHide:true,timeout:30000});assert.equal(r.status,0,'SYNTHETIC_DOCKER_COMMAND_FAILED');return r.stdout.trim()}
const snapshot=()=>({containers:dock(['ps','-a','--no-trunc','--format','{{.ID}} {{.State}}']).split('\n').sort(),
 volumes:dock(['volume','ls','-q']).split('\n').sort(),networks:dock(['network','ls','--no-trunc','-q']).split('\n').sort()})
await mkdir(join(out,'docker-config'))
const before=snapshot(),results=[]
let source,sourceBundle,mainFailure=null
async function scenario(name,fn){
 try{await fn();results.push({name,ok:true});process.stdout.write('PASS '+name+'\n')}
 catch(e){results.push({name,ok:false,code:safeCode(e)});process.stderr.write(String(e?.stack??'SYNTHETIC_FAILURE')+'\n');throw Error('SYNTHETIC_SCENARIO_FAILED:'+name)}
}
async function makeStage(name){
 const p=join(out,name);await mkdir(p)
 for(const child of ['input','jobs','temp','docker-config'])await mkdir(join(p,child))
 await writeFile(join(p,'jobs','bootstrap.sh'),bootstrapScript)
 return p
}
async function fixture(){
 const p=await makeStage('source')
 source=new DockerTarget(p,'0'.repeat(64))
 await source.start(image,locale,'postgres')
 await source.sql(`
CREATE ROLE synthetic_owner NOLOGIN;
CREATE ROLE synthetic_api NOLOGIN;
GRANT synthetic_owner TO synthetic_api WITH INHERIT FALSE, SET TRUE;
ALTER ROLE synthetic_owner SET statement_timeout='2s';
CREATE SCHEMA auth AUTHORIZATION synthetic_owner;
${extensionSql}
CREATE TABLE auth.users(id uuid PRIMARY KEY,secret text,n integer);
ALTER TABLE auth.users OWNER TO synthetic_owner;
ALTER TABLE auth.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.users FORCE ROW LEVEL SECURITY;
CREATE POLICY synthetic_read ON auth.users FOR SELECT TO synthetic_api USING(true);
CREATE TABLE auth.identities(id uuid PRIMARY KEY,user_id uuid REFERENCES auth.users(id));
ALTER TABLE auth.identities OWNER TO synthetic_owner;
CREATE TABLE auth.mfa_factors(id uuid PRIMARY KEY,user_id uuid REFERENCES auth.users(id));
ALTER TABLE auth.mfa_factors OWNER TO synthetic_owner;
CREATE TABLE auth.schema_migrations(version text PRIMARY KEY);
ALTER TABLE auth.schema_migrations OWNER TO synthetic_owner;
CREATE SEQUENCE auth.sample_sequence;
ALTER SEQUENCE auth.sample_sequence OWNER TO synthetic_owner;
SELECT setval('auth.sample_sequence',42,true);
INSERT INTO auth.users VALUES ('11111111-1111-4111-8111-111111111111','SYNTHETIC_ONLY_SECRET_日本語',NULL),('22222222-2222-4222-8222-222222222222','SYNTHETIC_SECOND',7);
INSERT INTO auth.identities VALUES ('33333333-3333-4333-8333-333333333333','11111111-1111-4111-8111-111111111111');
INSERT INTO auth.schema_migrations VALUES ('20261116120000');
GRANT SELECT ON ALL TABLES IN SCHEMA auth TO synthetic_api;
GRANT USAGE ON SCHEMA auth TO synthetic_api;
${nixMode?'ALTER ROLE postgres SET session_preload_libraries TO supautils, safeupdate;':''}
`)
 const tables=['identities','mfa_factors','schema_migrations','users']
 const scaffold={baseline:{inventory:{database:[{datname:'postgres',owner:'postgres',datacl:null}]},data:tables.map(name=>({schema:'auth',name})),sequences:[{schema:'auth',name:'sample_sequence'}]}}
 const rows=parseSections(await source.sql(validationSql(scaffold)))
 const meta=JSON.parse((await source.sql("BEGIN READ ONLY;SELECT json_build_object('db',(SELECT json_agg(x) FROM (SELECT datname,pg_get_userbyid(datdba) owner,datacl::text,encoding,datcollate,datctype FROM pg_database WHERE datname=current_database()) x),'version',current_setting('server_version'),'version_num',current_setting('server_version_num'));ROLLBACK;")).toString().trim())
 const roles={roles:rows.get('roles'),memberships:rows.get('memberships'),settings:rows.get('settings'),passwords_included:false}
 const schema=(await source.schema()).toString()
 const baseline={version:1,project_ref:PROJECT,source_state:{state:'UNINITIALIZED'},
 inventory:{schemas:['auth'],tables:rows.get('tables'),extensions:rows.get('extensions'),auth_migrations:'20261116120000',database:meta.db},
 data:tables.map(name=>rows.get('data:'+name)),sequences:[rows.get('sequence:sample_sequence')],roles_sha256:sha(JSON.stringify(roles)),schema_digests:{schema:schemaDigest(schema)},
 provenance:{server:{version:meta.version,version_num:meta.version_num},pg_dump_version:'SYNTHETIC_CONTAINER_CLIENT_'+(nixMode?'17_12':'17_6')}}
 await source.raw([image.bin+'/pg_dump','--no-password','--data-only','--format=custom','--schema=auth','-h','/var/run/postgresql','-U','postgres','-d','postgres','-f','/tmp/source-data.dump'])
 const data=await source.raw(['/bin/cat','/tmp/source-data.dump'])
 const bundle=join(out,'synthetic_bundle');await mkdir(bundle)
 await writeFile(join(bundle,'schema.sql'),schema)
 await writeFile(join(bundle,'data.dump'),data)
 await writeFile(join(bundle,'ca.pem'),'SYNTHETIC_PUBLIC_CA_ONLY_NOT_USED_BY_LOCAL_UNIX_SOCKET\n')
 await newJson(join(bundle,'baseline.json'),baseline);await newJson(join(bundle,'roles.json'),roles)
 const entries=[]
 for(const name of ['schema.sql','data.dump','baseline.json','roles.json','ca.pem'])entries.push({name,bytes:(await stat(join(bundle,name))).size,sha256:await hashFile(join(bundle,name))})
 await newJson(join(bundle,'manifest.json'),{version:1,state:'complete',capture_id:randomUUID(),source_commit:'5fcbfe8d8c332800241233caa08f29f2c096bc1b',
  project_ref:PROJECT,schemas:['auth'],files:entries,synthetic_only:true,started_at:new Date().toISOString(),completed_at:new Date().toISOString(),limitations:['SYNTHETIC ONLY']})
 assert.equal(await source.stop(),true);source=undefined
 return loadBundle(bundle,await hashFile(join(bundle,'manifest.json')),out)
}
// Settings are produced by PostgreSQL itself; no handcrafted canonical rolconfig.
async function settingBundle(name,statements){
 const stage=await makeStage('guc-source-'+name)
 const target=new DockerTarget(stage,'0'.repeat(64))
 try{
  await target.start(image,locale,'postgres')
  await target.sql(rolePlan(sourceBundle))
  await target.sql(statements)
  const scaffold={...sourceBundle,baseline:{...sourceBundle.baseline,data:[],sequences:[]}}
  const rows=parseSections(await target.sql(validationSql(scaffold)))
  const effective=JSON.parse((await target.sql("BEGIN READ ONLY;SELECT jsonb_build_object('search_path',current_setting('search_path'),'default_transaction_read_only',current_setting('default_transaction_read_only'),'session_preload_libraries',current_setting('session_preload_libraries'));ROLLBACK;")).toString().trim())
  const directory=join(out,'guc-bundle-'+name);await mkdir(directory)
  for(const f of sourceBundle.files)await copyFile(join(sourceBundle.directory,f),join(directory,f))
  const baseline=JSON.parse(await readFile(join(directory,'baseline.json'),'utf8'))
  const roles={roles:rows.get('roles'),memberships:rows.get('memberships'),settings:rows.get('settings'),passwords_included:false}
  const database=JSON.parse((await target.sql(PRELUDE+"SELECT jsonb_build_object('datacl',datacl::text) FROM pg_database WHERE datname='postgres';ROLLBACK;")).toString().trim())
  baseline.inventory.database[0].datacl=database.datacl
  baseline.roles_sha256=sha(JSON.stringify(roles))
  await writeFile(join(directory,'baseline.json'),JSON.stringify(baseline,null,2)+'\n')
  await writeFile(join(directory,'roles.json'),JSON.stringify(roles,null,2)+'\n')
  const manifest=JSON.parse(await readFile(join(directory,'manifest.json'),'utf8'))
  for(const entry of manifest.files){entry.bytes=(await stat(join(directory,entry.name))).size;entry.sha256=await hashFile(join(directory,entry.name))}
  await writeFile(join(directory,'manifest.json'),JSON.stringify(manifest,null,2)+'\n')
  return {bundle:await loadBundle(directory,await hashFile(join(directory,'manifest.json')),out),effective}
 }finally{assert.equal(await target.stop(),true,'GUC_SOURCE_CLEANUP_FAILED')}
}

let index=0
async function attempt(name,makeTarget){
 const root=join(out,String(++index).padStart(2,'0')+'-'+name);await mkdir(root)
 let checks=0
 try{
  const result=await restore({root,bundle:sourceBundle,image,inspect:async p=>plainPath(p,true),sourceCheck:()=>checks++,makeTarget})
  assert.ok(checks>=4)
  assert.equal(result.auth_login_verified,false)
  assert.equal(result.container_removed,true)
  return {ok:true,result,root}
 }catch(e){return {ok:false,code:safeCode(e),root}}
}
try{
 await scenario('synthetic_fixture_is_isolated_and_bundle_valid',async()=>{sourceBundle=await fixture();assert.equal(sourceBundle.baseline.data.length,4)})
 await scenario('restore_roles_acl_rls_digest_and_sequence_match',async()=>{const r=await attempt('happy');assert.equal(r.ok,true);assert.equal(r.result.tables,4);assert.equal((await readdir(r.root)).includes('restore.lock'),false)})
 const gucCases=[
  ...(nixMode?[
   ['preload_order','ALTER ROLE postgres SET session_preload_libraries TO safeupdate, supautils;'],
   ['preload_quoted','DO $synthetic$ BEGIN PERFORM pg_catalog.set_config(\'session_preload_libraries\',\' "supautils" , "safeupdate" \',true);ALTER ROLE postgres SET session_preload_libraries FROM CURRENT;END $synthetic$;'],
   ['preload_database','ALTER ROLE postgres RESET session_preload_libraries;ALTER ROLE postgres IN DATABASE postgres SET session_preload_libraries TO supautils, safeupdate;'],
   ['preload_empty','DO $synthetic$ BEGIN PERFORM pg_catalog.set_config(\'session_preload_libraries\',\'\',true);ALTER ROLE postgres SET session_preload_libraries FROM CURRENT;END $synthetic$;'],
   ['preload_database_empty','DO $synthetic$ BEGIN PERFORM pg_catalog.set_config(\'session_preload_libraries\',\'\',true);ALTER ROLE postgres IN DATABASE postgres SET session_preload_libraries FROM CURRENT;END $synthetic$;'],
   ['preload_supautils_only','ALTER ROLE postgres SET session_preload_libraries TO supautils;'],
   ['preload_safeupdate_only','ALTER ROLE postgres SET session_preload_libraries TO safeupdate;'],
   ['preload_duplicate','ALTER ROLE postgres SET session_preload_libraries TO safeupdate, safeupdate;']
  ]:[]),

  ['membership_dollar_role','CREATE ROLE "$restore_memberships$" NOLOGIN;GRANT "$restore_memberships$" TO synthetic_api;'],
  ['database_acl_dollar_role','CREATE ROLE "acl$restore_database_acl$" NOLOGIN;GRANT CONNECT ON DATABASE postgres TO "acl$restore_database_acl$";'],

  ['scalar_units_and_custom_literal',"ALTER ROLE postgres SET statement_timeout TO '300000ms';ALTER ROLE postgres SET \"pgrst.db_pre_request\" TO '$restore_search_path$''; SELECT 1; --';"],
  ['search_path_delimiter_names','ALTER ROLE postgres SET search_path TO "$restore_search_path$", "$restore_search_pathx$", public;'],

  ['search_path_role',"ALTER ROLE postgres SET search_path TO auth, public;"],
  ['search_path_database',"ALTER ROLE postgres IN DATABASE postgres SET search_path TO auth, public;"],
  ['quoted_search_path_role','ALTER ROLE postgres SET search_path TO "$user", "comma,name", "quote""name", public;'],
  ['quoted_search_path_database','ALTER ROLE postgres IN DATABASE postgres SET search_path TO "$user", "comma,name", "quote""name", public;'],
  ['bootstrap_readonly_role',"ALTER ROLE postgres SET default_transaction_read_only TO on;"],
  ['bootstrap_readonly_database',"ALTER ROLE postgres IN DATABASE postgres SET default_transaction_read_only TO on;"],
  ['role_and_database_precedence','ALTER ROLE postgres SET search_path TO auth, public;ALTER ROLE postgres SET default_transaction_read_only TO on;ALTER ROLE postgres IN DATABASE postgres SET search_path TO "$user", "comma,name", "quote""name", public;ALTER ROLE postgres IN DATABASE postgres SET default_transaction_read_only TO on;']
 ]
 for(const [name,statements] of gucCases){
  await scenario(name,async()=>{
   const generated=await settingBundle(name,statements),saved=sourceBundle
   sourceBundle=generated.bundle
   let observed,validationReadonly
   class SettingsObserved extends DockerTarget{
    async data(){
     const value=await super.data()
     observed=JSON.parse((await this.sql("BEGIN READ ONLY;SELECT jsonb_build_object('search_path',current_setting('search_path'),'default_transaction_read_only',current_setting('default_transaction_read_only'),'session_preload_libraries',current_setting('session_preload_libraries'));ROLLBACK;")).toString().trim())
     validationReadonly=parseSections(await this.sql(validationSql(generated.bundle))).get('readonly')
     return value
    }
   }
   let result
   try{result=await attempt(name,(s,m,signal)=>new SettingsObserved(s,m,signal))}
   finally{sourceBundle=saved}
   assert.equal(result.ok,true,result.code)
   assert.deepEqual(observed,generated.effective,'SESSION_DEFAULTS_CHANGED')
   assert.equal(validationReadonly,'on','VALIDATION_MUST_REMAIN_READ_ONLY')
   assert.equal((await readdir(result.root)).includes('restore.lock'),false)
  }).catch(()=>{mainFailure='SYNTHETIC_GUC_SCENARIO_FAILED'})
 }

 const changes={
  same_count_data:['UPDATE ONLY auth.users SET secret=secret||\'_CHANGED\' WHERE id=\'11111111-1111-4111-8111-111111111111\'::uuid','RESTORE_DATA_MISMATCH'],
  sequence:['SELECT nextval(\'auth.sample_sequence\')','RESTORE_SEQUENCE_MISMATCH'],
  rls:['ALTER TABLE auth.users DISABLE ROW LEVEL SECURITY','RESTORE_SCHEMA_MISMATCH'],
  table_owner:['ALTER TABLE auth.users OWNER TO postgres','RESTORE_TABLES_MISMATCH'],
  membership:['REVOKE synthetic_owner FROM synthetic_api','RESTORE_MEMBERSHIPS_MISMATCH'],
  table_acl:['REVOKE SELECT ON auth.users FROM synthetic_api','RESTORE_SCHEMA_MISMATCH']
 }
 for(const [name,[sql,code]] of Object.entries(changes)){
  await scenario('reject_'+name,async()=>{
   class Changed extends DockerTarget{async data(){const result=await super.data();await this.sql(sql);return result}}
   const r=await attempt(name,(stage,manifest,signal)=>new Changed(stage,manifest,signal));assert.equal(r.ok,false);assert.equal(r.code,code)
   assert.equal((await readdir(r.root)).includes('restore.lock'),false)
  })
 }
 await scenario('copied_verified_input_wins_over_mutable_caller_metadata',async()=>{
  const original=sourceBundle.baseline.provenance.server.version_num
  sourceBundle.baseline.provenance.server.version_num='170099'
  // A distinct expected bundle is needed: modifying the in-memory object cannot alter verified input.
  // The copied verified bundle must win over caller-supplied mutable metadata.
  const r=await attempt('immutable_input');assert.equal(r.ok,true)
  sourceBundle.baseline.provenance.server.version_num=original
 })
 await scenario('wrong_server_minor_rejected_before_source_sql',async()=>{
  const bundle=join(out,'wrong_minor_bundle');await mkdir(bundle)
  for(const name of sourceBundle.files)await copyFile(join(sourceBundle.directory,name),join(bundle,name))
  const baseline=JSON.parse(await readFile(join(bundle,'baseline.json'),'utf8'))
  baseline.provenance.server={version:'17.99',version_num:'170099'}
  await writeFile(join(bundle,'baseline.json'),JSON.stringify(baseline,null,2)+'\n')
  const manifest=JSON.parse(await readFile(join(bundle,'manifest.json'),'utf8'))
  const changed=manifest.files.find(x=>x.name==='baseline.json');changed.bytes=(await stat(join(bundle,'baseline.json'))).size;changed.sha256=await hashFile(join(bundle,'baseline.json'))
  await writeFile(join(bundle,'manifest.json'),JSON.stringify(manifest,null,2)+'\n')
  const saved=sourceBundle;sourceBundle=await loadBundle(bundle,await hashFile(join(bundle,'manifest.json')),out)
  const r=await attempt('wrong_minor');sourceBundle=saved
  assert.equal(r.ok,false);assert.equal(r.code,'RESTORE_SERVER_VERSION_MISMATCH')
 })
 await scenario('cancelled_restore_cleans_own_container',async()=>{
  const root=join(out,'cancelled');await mkdir(root);const abort=new AbortController()
  class CancelAfterData extends DockerTarget {async data(){const r=await super.data();abort.abort();return r}}
  let rejected=false
  try{
   await restore({root,bundle:sourceBundle,image,signal:abort.signal,inspect:async p=>plainPath(p,true),sourceCheck:()=>{},
    makeTarget:(s,m,signal)=>new CancelAfterData(s,m,signal)})

  }catch(e){rejected=true;assert.equal(safeCode(e),'RESTORE_CANCELLED')}
  assert.equal(rejected,true)
  assert.equal((await readdir(root)).includes('restore.lock'),false)
 })
 await scenario('cleanup_failure_retains_lock_and_no_success_receipt',async()=>{
  let target
  class CannotConfirmCleanup extends DockerTarget{async stop(){await super.stop();return false}}
  const r=await attempt('cleanup_failure',(s,m,signal)=>{target=new CannotConfirmCleanup(s,m,signal);return target})
  assert.equal(r.ok,false)
  assert.equal((await readdir(r.root)).includes('restore.lock'),true)
  const stage=(await readdir(r.root)).find(n=>n.startsWith('restore_'))
  assert.equal((await readdir(join(r.root,stage))).includes('RESULT.json'),false)
  const failed=JSON.parse(await readFile(join(r.root,stage,'FAILED.json'),'utf8'));assert.equal(failed.manual_cleanup_required,true)
 })
 await scenario('existing_container_volume_and_network_states_unchanged',async()=>assert.deepEqual(snapshot(),before))
}catch(e){mainFailure=safeCode(e)}
finally{
 if(source)await source.stop().catch(()=>false)
 const after=snapshot()
 if(JSON.stringify(after)!==JSON.stringify(before))mainFailure='EXISTING_DOCKER_RESOURCES_CHANGED'
 await newJson(join(out,'RESULT.json'),{synthetic_only:true,tests:results.length,passed:results.filter(r=>r.ok).length,fatal:mainFailure,results,production_db_connected:false,production_db_writes:false})
 process.stdout.write(JSON.stringify({synthetic_only:true,tests:results.length,passed:results.filter(r=>r.ok).length,fatal:mainFailure})+'\n')
}
if(mainFailure)process.exitCode=1
