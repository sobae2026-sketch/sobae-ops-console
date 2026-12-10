import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {randomUUID,randomBytes,createHash} from 'node:crypto'
import {readFile,mkdir,writeFile} from 'node:fs/promises'
import {createRequire} from 'node:module'
import {resolve,join} from 'node:path'
const require=createRequire(new URL('../../../backend/package.json',import.meta.url))
const postgres=require('postgres')
if(process.argv.length!==4||process.argv[2]!=='--run-local-docker'){console.error('EXPLICIT_LOCAL_DOCKER_FLAG_AND_NEW_OUTPUT_REQUIRED');process.exit(2)}
const out=resolve(process.argv[3]);await mkdir(out,{recursive:false})
const id='cp-'+randomUUID().replaceAll('-','').slice(0,16),label='sobae.backup.test='+id
const dock=(args)=>{const r=spawnSync('docker',args,{encoding:'utf8',windowsHide:true,timeout:90000});if(r.status!==0)throw new Error('DOCKER_COMMAND_FAILED');return r.stdout.trim()}
const baseline=()=>dock(['ps','-a','--no-trunc','--format','{{.ID}} {{.State}}']).split('\n').filter(Boolean).sort()
const endpoint=dock(['context','inspect','--format','{{(index .Endpoints "docker").Host}}'])
if(!endpoint.startsWith('npipe://')||process.env.DOCKER_HOST)throw new Error('LOCAL_DOCKER_REQUIRED')
const before=baseline(),results=[],resources={}
let admin,api,api2,browserConfig,fixtureCa
const priorPath=process.env.BACKUP_TEST_PRE_CORRECTION_SQL
let priorAgentProcedure
if(priorPath){
 const previous=await readFile(priorPath,'utf8')
 assert.equal(createHash('sha256').update(previous).digest('hex'),'787eea5b652c52cc3f0da1469ad4e2441bb842171542ae75eefeb159c68c219a')
 priorAgentProcedure=previous.match(/CREATE PROCEDURE backup_control\.proc_agent_command\([\s\S]+?\n\$proc\$;/)?.[0]
 assert.ok(priorAgentProcedure)
 await writeFile(join(out,'PRE_CORRECTION_MIGRATION_FIXED.sql'),previous)
}
const A='11111111-1111-4111-8111-111111111111',B='22222222-2222-4222-8222-222222222222',V='33333333-3333-4333-8333-333333333333'
const project='isolated-backup-test',hash='a'.repeat(64)
const op=(user,aal,command,input)=>api.unsafe('call backup_control.proc_operator_command($1,$2::uuid,$3,$4,$5::jsonb,null)',[project,user,aal,command,api.json(input)]).then(x=>x[0].p_result)
const agent=(token,command,input,client=api)=>client.unsafe('call backup_control.proc_agent_command($1,$2,$3,$4::jsonb,null)',[project,command,token,client.json(input)]).then(x=>x[0].p_result)
const reject=async(p,code)=>{await assert.rejects(p,e=>e.message===code)}
let device,token,second,secondToken,bob,bobToken,job
const plans=[]
const scenario=(name,run)=>plans.push({name,run})
scenario('overview_authorized',async()=>{const r=await api.unsafe('select backup_control.fn_overview($1,$2::uuid) as r',[project,A]);assert.deepEqual(r[0].r.devices,[])})
scenario('unknown_operator_denied',()=>reject(api.unsafe('select backup_control.fn_overview($1,$2::uuid)',[project,randomUUID()]),'BACKUP_NOT_AUTHORIZED'))
scenario('wrong_project_denied',()=>reject(api.unsafe('select backup_control.fn_overview($1,$2::uuid)',['another-project',A]),'CONTROL_BINDING_MISMATCH'))
scenario('view_only_cannot_pair',()=>reject(op(V,'aal2','pair',{label:'Viewer-PC'}),'BACKUP_NOT_AUTHORIZED'))
scenario('aal1_cannot_pair',()=>reject(op(A,'aal1','pair',{label:'Main-PC'}),'BACKUP_MFA_REQUIRED'))
scenario('null_aal_cannot_pair',()=>reject(op(A,null,'pair',{label:'Main-PC'}),'BACKUP_MFA_REQUIRED'))
scenario('pair_unknown_field_rejected',()=>reject(op(A,'aal2','pair',{label:'Main-PC',command:'anything'}),'BACKUP_INPUT_INVALID'))
scenario('pair_and_enroll',async()=>{const p=await op(A,'aal2','pair',{label:'Main-PC'});token=randomBytes(32).toString('hex');device=(await agent(p.ticket,'enroll',{device_token:token})).device_id;await reject(agent(p.ticket,'enroll',{device_token:randomBytes(32).toString('hex')}),'BACKUP_ENROLLMENT_REJECTED')})
scenario('device_token_stored_as_hash',async()=>{const r=await admin.unsafe('select encode(token_hash,$$hex$$) h from backup_control.devices where id=$1',[device]);assert.notEqual(r[0].h,token);assert.equal(r[0].h,createHash('sha256').update(token).digest('hex'))})
scenario('expired_enrollment_rejected',async()=>{const p=await op(A,'aal2','pair',{label:'Expired-PC'});await admin.unsafe('update backup_control.enrollments set expires_at=clock_timestamp()-interval $$1 second$$ where ticket_hash=sha256(convert_to($1,$$UTF8$$))',[p.ticket]);await reject(agent(p.ticket,'enroll',{device_token:randomBytes(32).toString('hex')}),'BACKUP_ENROLLMENT_REJECTED')})
scenario('second_device_and_bob',async()=>{for(const user of [A,B]){const p=await op(user,'aal2','pair',{label:'Another-PC'}),t=randomBytes(32).toString('hex'),d=(await agent(p.ticket,'enroll',{device_token:t})).device_id;if(user===A){second=d;secondToken=t}else{bob=d;bobToken=t}}})
scenario('another_operator_device_denied',()=>reject(op(B,'aal2','capture',{device_id:device,request_id:randomUUID()}),'BACKUP_DEVICE_REJECTED'))
scenario('capture_requires_mfa',()=>reject(op(A,'aal1','capture',{device_id:device,request_id:randomUUID()}),'BACKUP_MFA_REQUIRED'))
scenario('capture_requires_enabled_policy',async()=>{await admin.unsafe('update backup_control.binding set capture_enabled=false');try{await reject(op(A,'aal2','capture',{device_id:device,request_id:randomUUID()}),'BACKUP_CAPTURE_DISABLED')}finally{await admin.unsafe('update backup_control.binding set capture_enabled=true')}})
scenario('L2_disabled_policy_revokes_unclaimed_job',async()=>{
 const j=(await op(A,'aal2','capture',{device_id:device,request_id:randomUUID()})).job_id
 await admin.unsafe('update backup_control.binding set capture_enabled=false')
 try{
  await reject(agent(token,'claim',{device_id:device,job_id:j}),'BACKUP_CAPTURE_DISABLED')
  const row=await admin.unsafe('select state,claimed_at from backup_control.jobs where id=$1',[j]);assert.equal(row[0].state,'pending');assert.equal(row[0].claimed_at,null)
 }finally{await admin.unsafe('update backup_control.binding set capture_enabled=true')}
 assert.ok((await agent(token,'claim',{device_id:device,job_id:j})).job_id)
})
if(priorAgentProcedure)scenario('L2_previous_catalog_contrast_and_new_definition',async()=>{
 const current=migration.match(/CREATE PROCEDURE backup_control\.proc_agent_command\([\s\S]+?\n\$proc\$;/)?.[0];assert.ok(current)
 const j=(await op(A,'aal2','capture',{device_id:device,request_id:randomUUID()})).job_id
 let oldDefinition,newDefinition
 try{
  await admin.unsafe(priorAgentProcedure.replace('CREATE PROCEDURE','CREATE OR REPLACE PROCEDURE'))
  oldDefinition=(await admin.unsafe("select pg_get_functiondef('backup_control.proc_agent_command(text,text,text,jsonb,jsonb)'::regprocedure) body"))[0].body
  await admin.unsafe('update backup_control.binding set capture_enabled=false')
  assert.equal((await agent(token,'claim',{device_id:device,job_id:j})).job_id,j)
 }finally{
  await admin.unsafe(current.replace('CREATE PROCEDURE','CREATE OR REPLACE PROCEDURE'))
  await admin.unsafe('update backup_control.binding set capture_enabled=true')
 }
 newDefinition=(await admin.unsafe("select pg_get_functiondef('backup_control.proc_agent_command(text,text,text,jsonb,jsonb)'::regprocedure) body"))[0].body
 assert.ok(!oldDefinition.includes('IF NOT (SELECT capture_enabled FROM backup_control.binding)'))
 assert.ok(newDefinition.includes('IF NOT (SELECT capture_enabled FROM backup_control.binding)'))
 await writeFile(join(out,'CATALOG_CONTRAST.json'),JSON.stringify({signature:'backup_control.proc_agent_command(text,text,text,jsonb,jsonb)',before_sha256:createHash('sha256').update(oldDefinition).digest('hex'),after_sha256:createHash('sha256').update(newDefinition).digest('hex'),old_accepts_disabled_claim:true,new_guard_present:true},null,2))
})
let nonce
scenario('request_created',async()=>{nonce=randomUUID();job=(await op(A,'aal2','capture',{device_id:device,request_id:nonce})).job_id;assert.ok(job)})
scenario('request_retry_is_idempotent',async()=>{assert.equal((await op(A,'aal2','capture',{device_id:device,request_id:nonce})).job_id,job)})
scenario('changed_request_rejected',()=>reject(op(A,'aal2','capture',{device_id:second,request_id:nonce}),'BACKUP_REQUEST_CHANGED'))
scenario('arbitrary_operation_rejected',()=>reject(op(A,'aal2','execute',{command:'anything'}),'BACKUP_OPERATION_REJECTED'))
scenario('wrong_device_token_denied',()=>reject(agent('b'.repeat(64),'claim',{device_id:device,job_id:job}),'BACKUP_DEVICE_REJECTED'))
scenario('wrong_device_job_denied',()=>reject(agent(secondToken,'claim',{device_id:second,job_id:job}),'BACKUP_JOB_REJECTED'))
scenario('expired_permit_denied',async()=>{const j=(await op(A,'aal2','capture',{device_id:device,request_id:randomUUID()})).job_id;await admin.unsafe('update backup_control.jobs set expires_at=clock_timestamp()-interval $$1 second$$ where id=$1',[j]);await reject(agent(token,'claim',{device_id:device,job_id:j}),'BACKUP_PERMIT_EXPIRED_OR_USED')})
scenario('concurrent_claim_only_once',async()=>{const r=await Promise.allSettled([agent(token,'claim',{device_id:device,job_id:job}),agent(token,'claim',{device_id:device,job_id:job},api2)]);assert.equal(r.filter(x=>x.status==='fulfilled').length,1);assert.equal(r.filter(x=>x.status==='rejected'&&x.reason.message==='BACKUP_PERMIT_EXPIRED_OR_USED').length,1)})
scenario('claimed_permit_replay_denied',()=>reject(agent(token,'claim',{device_id:device,job_id:job}),'BACKUP_PERMIT_EXPIRED_OR_USED'))
scenario('out_of_order_event_denied',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'verified',data:{}}),'BACKUP_STATE_REJECTED'))
const data={captured_at:'2026-12-04T00:00:00.123Z',runner_commit:'a'.repeat(40),backup_sha256:hash,baseline_sha256:hash,pack_sha256:hash,manifest_sha256:hash,bytes:123}
scenario('string_bytes_rejected',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'captured',data:{...data,bytes:'123'}}),'BACKUP_RESULT_INVALID'))
scenario('metadata_unknown_field_rejected',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'captured',data:{...data,url:'synthetic-invalid'}}),'BACKUP_RESULT_INVALID'))
scenario('metadata_missing_hash_rejected',async()=>{const d={...data};delete d.pack_sha256;await reject(agent(token,'event',{device_id:device,job_id:job,event:'captured',data:d}),'BACKUP_RESULT_INVALID')})
scenario('capture_event_accepted',async()=>{assert.equal((await agent(token,'event',{device_id:device,job_id:job,event:'captured',data})).recovery_verified,false)})
scenario('capture_event_replay_denied',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'captured',data}),'BACKUP_STATE_REJECTED'))
scenario('awaiting_vault',()=>agent(token,'event',{device_id:device,job_id:job,event:'awaiting_vault',data:{}}))
scenario('nonempty_verification_metadata_rejected',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'verified',data:{ok:true}}),'BACKUP_RESULT_INVALID'))
scenario('verification_accepted',()=>agent(token,'event',{device_id:device,job_id:job,event:'verified',data:{}}))
scenario('completion_scoped_to_storage',async()=>{const r=await agent(token,'event',{device_id:device,job_id:job,event:'completed',data:{}});assert.equal(r.state,'completed');assert.equal(r.recovery_verified,false)})
scenario('terminal_state_not_overwritten',()=>reject(agent(token,'event',{device_id:device,job_id:job,event:'failed',data:{code:'CAPTURE_FAILED'}}),'BACKUP_RESULT_INVALID'))
scenario('failed_state_cannot_become_success',async()=>{const j=(await op(A,'aal2','capture',{device_id:second,request_id:randomUUID()})).job_id;await agent(secondToken,'claim',{device_id:second,job_id:j});await agent(secondToken,'event',{device_id:second,job_id:j,event:'failed',data:{code:'CAPTURE_FAILED'}});await reject(agent(secondToken,'event',{device_id:second,job_id:j,event:'completed',data:{}}),'BACKUP_STATE_REJECTED')})
scenario('revoke_requires_mfa',()=>reject(op(A,'aal1','revoke',{device_id:second}),'BACKUP_MFA_REQUIRED'))
scenario('revoked_device_cannot_claim',async()=>{const j=(await op(A,'aal2','capture',{device_id:second,request_id:randomUUID()})).job_id;await op(A,'aal2','revoke',{device_id:second});await reject(agent(secondToken,'claim',{device_id:second,job_id:j}),'BACKUP_DEVICE_REJECTED')})
scenario('disabled_operator_cannot_use_device',async()=>{const j=(await op(B,'aal2','capture',{device_id:bob,request_id:randomUUID()})).job_id;await admin.unsafe('update backup_control.operators set enabled=false where user_id=$1',[B]);await reject(agent(bobToken,'claim',{device_id:bob,job_id:j}),'BACKUP_DEVICE_REJECTED')})
scenario('direct_table_read_denied',async()=>{await assert.rejects(api.unsafe('select * from backup_control.operators'),e=>e.code==='42501')})
scenario('direct_table_write_denied',async()=>{await assert.rejects(api.unsafe('update backup_control.operators set enabled=true'),e=>e.code==='42501')})
scenario('superuser_runtime_rejected',()=>reject(admin.unsafe('select backup_control.fn_overview($1,$2::uuid)',[project,A]),'CONTROL_RUNTIME_ROLE_REJECTED'))
scenario('internal_functions_not_executable',async()=>{const r=await admin.unsafe("select has_function_privilege('local_backup_api','backup_control.fn_require_operator(text,uuid,text,text)','EXECUTE') allowed");assert.equal(r[0].allowed,false)})
scenario('all_metadata_tables_force_rls',async()=>{const r=await admin.unsafe("select count(*)::int total,bool_and(relrowsecurity and relforcerowsecurity) protected from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='backup_control' and c.relkind='r'");assert.equal(r[0].total,7);assert.equal(r[0].protected,true)})
scenario('auth_user_deletion_revokes_devices_and_preserves_history',async()=>{
 await admin.unsafe("create role local_auth_admin login nosuperuser nocreatedb nocreaterole noreplication nobypassrls; grant usage on schema auth to local_auth_admin; grant select,delete on auth.users to local_auth_admin")
 const connection=await admin.unsafe("select inet_server_addr() address,inet_server_port() port")
 void connection
 const base=api.options
 const auth=postgres({host:base.host[0],port:base.port[0],database:'postgres',username:'local_auth_admin',ssl:false,prepare:false,max:1})
 try{await auth.unsafe('delete from auth.users where id=$1',[B])}finally{await auth.end({timeout:5})}
 assert.equal((await admin.unsafe('select count(*)::int n from backup_control.devices where user_id=$1',[B]))[0].n,0)
 assert.ok((await admin.unsafe('select count(*)::int n from backup_control.jobs where user_id=$1',[B]))[0].n>0)
})
scenario('status_is_bound_to_claimed_device',async()=>{const r=await agent(token,'status',{device_id:device,job_id:job});assert.equal(r.state,'completed');assert.equal(r.job_id,job)})
scenario('status_rejects_other_device',()=>reject(agent(bobToken,'status',{device_id:bob,job_id:job}),'BACKUP_DEVICE_REJECTED'))
if(process.env.BACKUP_BROWSER_TEST==='1')scenario('browser_operator_api_database_roundtrip',async()=>{const {runBrowserFlow}=await import('./browser-flow.mjs');await runBrowserFlow({admin,config:browserConfig,ca:fixtureCa,out,project,user:A,viewer:V})})
scenario('null_input_rejected',()=>reject(api.unsafe('call backup_control.proc_operator_command($1,$2::uuid,$3,$4,null,null)',[project,A,'aal2','pair']),'BACKUP_INPUT_INVALID'))
const sqlPath=resolve('sql/backup-control/migrations/001_control_plane.sql'),migration=await readFile(sqlPath,'utf8')
await writeFile(join(out,'PLAN.json'),JSON.stringify(plans.map(x=>x.name),null,2))
await writeFile(join(out,'HARNESS_FIXED.mjs'),await readFile(new URL(import.meta.url)))
await writeFile(join(out,'MIGRATION_FIXED.sql'),migration)
let fatal=null,cleanup=true
try{
 resources.network=dock(['network','create','--label',label,id+'-net'])
 resources.volume=id+'-data';dock(['volume','create','--label',label,resources.volume])
 resources.container=dock(['create','--name',id,'--label',label,'--network',resources.network,'-p','127.0.0.1::5432','-e','POSTGRES_HOST_AUTH_METHOD=trust','--mount','type=volume,source='+resources.volume+',target=/var/lib/postgresql/data','postgres:17.6-bookworm'])
 assert.match(resources.container,/^[a-f0-9]{64}$/);dock(['start',resources.container])
 let ready=false;for(let i=0;i<40;i++){const p=spawnSync('docker',['exec',resources.container,'pg_isready','-U','postgres','-q'],{windowsHide:true});if(p.status===0){ready=true;break}await new Promise(r=>setTimeout(r,500))}
 assert.ok(ready)
 const ports=JSON.parse(dock(['inspect',resources.container,'--format','{{json .NetworkSettings.Ports}}']))['5432/tcp']
 assert.equal(ports.length,1);assert.equal(ports[0].HostIp,'127.0.0.1')
 const config={host:'127.0.0.1',port:Number(ports[0].HostPort),database:'postgres',ssl:false,max:3,prepare:false,connect_timeout:5}
 admin=postgres({...config,username:'postgres'})
 let connected=false;for(let i=0;i<30;i++){try{await admin.unsafe('select 1');connected=true;break}catch(e){if(e.code!=='57P03')throw e;await new Promise(r=>setTimeout(r,300))}}assert.ok(connected)
 await admin.unsafe("create schema auth; create table auth.users(id uuid primary key); create role anon; create role authenticated; create role service_role")
 await admin.unsafe('insert into auth.users values ($1),($2),($3)',[A,B,V])
 await admin.begin(async sql=>{await sql.unsafe(migration)})
 await admin.unsafe("create role local_backup_api login nosuperuser nocreatedb nocreaterole noreplication nobypassrls; grant sobae_backup_control_api to local_backup_api with inherit true")
 await admin.unsafe('insert into backup_control.binding(project_ref,database_id,package_id,package_sha256,capture_enabled) values ($1,$2,$3,$4,true)',[project,randomUUID(),'fixture-engine',hash])
 await admin.unsafe("insert into backup_control.operators(user_id,capabilities) values ($1,array['view','capture','devices']),($2,array['view','capture','devices']),($3,array['view'])",[A,B,V])
 api=postgres({...config,username:'local_backup_api'});api2=postgres({...config,username:'local_backup_api'})
 if(process.env.BACKUP_BROWSER_TEST==='1'){const {setupFixtureTls}=await import('./browser-flow.mjs');fixtureCa=await setupFixtureTls({container:resources.container,out,admin,dock});browserConfig=config;await writeFile(join(out,'BROWSER_HARNESS_FIXED.mjs'),await readFile(new URL('./browser-flow.mjs',import.meta.url)))}
 for(const p of plans){console.log('CASE '+p.name);try{if(p.name==='browser_operator_api_database_roundtrip'){await p.run()}else{await Promise.race([p.run(),new Promise((_,reject)=>{const timer=setTimeout(()=>reject(new Error('TEST_CASE_TIMEOUT')),10000);timer.unref()})])};results.push({name:p.name,ok:true})}catch(e){results.push({name:p.name,ok:false,code:typeof e?.message==='string'&&/^[A-Z_]{3,80}$/.test(e.message)?e.message:e.name});console.log('FAILED '+p.name+' '+(e.code??e.name));}}
}catch(e){fatal={code:typeof e?.message==='string'&&/^[A-Z_]{3,80}$/.test(e.message)?e.message:'TEST_SETUP_FAILED',name:e.name};console.log('SETUP_FAILED '+(e.code??e.name)+' '+String(e.message).slice(0,160))}
finally{
 for(const sql of [api,api2,admin])if(sql)try{await sql.end({timeout:5})}catch{cleanup=false}
 if(resources.container)try{
  assert.equal(dock(['inspect',resources.container,'--format','{{index .Config.Labels "sobae.backup.test"}}']),id)
  dock(['stop','--timeout','10',resources.container]);assert.equal(dock(['inspect',resources.container,'--format','{{.State.Running}}']),'false');dock(['rm',resources.container])
 }catch{cleanup=false}
 if(resources.volume)try{assert.equal(dock(['volume','inspect',resources.volume,'--format','{{index .Labels "sobae.backup.test"}}']),id);dock(['volume','rm',resources.volume])}catch{cleanup=false}
 if(resources.network)try{assert.equal(dock(['network','inspect',resources.network,'--format','{{index .Labels "sobae.backup.test"}}']),id);dock(['network','rm',resources.network])}catch{cleanup=false}
 try{assert.deepEqual(baseline(),before)}catch{cleanup=false}
}
const summary={expected:plans.length,executed:results.length,passed:results.filter(x=>x.ok===true).length,failed:results.filter(x=>x.ok!==true).length,fatal,cleanup,resources,migration_sha256:createHash('sha256').update(migration).digest('hex'),results}
await writeFile(join(out,'RESULTS.json'),JSON.stringify(summary,null,2))
console.log(JSON.stringify({expected:summary.expected,passed:summary.passed,failed:summary.failed,fatal,cleanup}))
process.exitCode=summary.passed===plans.length&&!fatal&&cleanup?0:1
