// Only a new disposable local Docker database. There is no production endpoint argument.
import assert from 'node:assert/strict'
import postgres from 'postgres'
import { readFile,writeFile,mkdir,readdir,lstat } from 'node:fs/promises'
import { join,dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { startLocalPostgres,preparePlatform,dockerBaseline } from '../../backup-control-safe/tests/local-pg.mjs'
import { HANDLERS } from '../../backup-control-safe/src/commands.ts'
import { capture,controlContext } from '../src/core.ts'
import { nativeRunner,libpqEnvironment } from '../src/native.ts'
import { verifyFiles,plainPath,inside,REPOSITORY } from '../src/storage.ts'
import { settings,inventory,dataDigests,sequences } from '../src/catalog.ts'
import { runtimeProvenance } from '../src/provenance.ts'
import { sha256 } from '../src/config.ts'
import { safeCode,CaptureError } from '../src/errors.ts'
import { runProcess } from '../src/process.ts'
if(process.argv.length!==4||process.argv[2]!=='--run-local-docker')throw Error('EXPLICIT_LOCAL_DOCKER_REQUIRED')
const WORK='C:\\Users\\fyosh\\AppData\\Local\\SobaeWorks\\ConsoleAuthBackupWork'
const out=inside(WORK,process.argv[3]);await plainPath(WORK,true);await mkdir(out)
const before=dockerBaseline()
const results=[],clients=[]
let pg,admin,setup,c,profile,options,fatal=null
const anchor='11111111-1111-4111-8111-111111111111'
const runtime='Synthetic-Runtime-Password-Only-001'
const paths=[]
let index=0
async function scenario(name,fn){
  try{await fn();results.push({name,ok:true});process.stdout.write('PASS '+name+'\n')}
  catch(e){results.push({name,ok:false,code:safeCode(e)});throw Error('SCENARIO_FAILED:'+name)}
}
async function attempt(name,{runner=async(ca,temp)=>nativeRunner(options,ca,temp),context=c,signal,inspect=async directory=>{await plainPath(directory,true)}}={}){
  const root=join(out,String(++index).padStart(2,'0')+'-'+name);await mkdir(root);paths.push(root)
  const storage={root,checked_path:root,volume_serial:'SYNTHETIC',free_bytes:10*1024**3,protection:'On',encrypted_percentage:100,acl_verified:true}
  try{
    const result=await capture({context,storage,ca:pg.certificates.server.ca,provenance:{input_hashes:{record_sha256:sha256('synthetic target record'),freeze_sha256:sha256('synthetic freeze record'),ca_sha256:sha256(pg.certificates.server.ca)},runtime:runtimeProvenance(REPOSITORY)},makeRunner:runner,
      inspectCreated:inspect,sourceCheck:()=>{},freezeCheck:()=>{},signal})
    return {ok:true,result,root}
  }catch(e){
    for(const entry of await readdir(root)){
      if(!entry.startsWith('capture_'))continue
      const files=await readdir(join(root,entry,'bundle'))
      assert.ok(!files.includes('manifest.json'),'FAILED_CAPTURE_HAS_COMPLETION_MANIFEST')
      const failed=await readFile(join(root,entry,'FAILED.json'),'utf8')
      const failure=JSON.parse(failed)
      if(!failure.cleanup.manual_cleanup_required){
        assert.deepEqual(files,[],'FAILED_DATA_RETAINED')
        assert.deepEqual(await readdir(join(root,entry,'scratch')),[],'FAILED_SCRATCH_RETAINED')
        assert.ok(!(await readdir(join(root,entry))).includes('RECEIPT.json'),'FAILED_RECEIPT_RETAINED')
      }
      for(const secret of [pg.password,runtime,'postgresql://','SYNTHETIC_CHILD_SECRET'])assert.ok(!failed.includes(secret),'SECRET_IN_FAILURE')
    }
    return {ok:false,code:safeCode(e),root}
  }
}
async function refuse(name,code,options){
  const r=await attempt(name,options);assert.equal(r.ok,false);assert.equal(r.code,code);return r
}
async function restore(bundle){
  const database='restore_'+String(index)
  await pg.root.unsafe('create database "'+database+'"')
  const restoreOptions={...options,username:'postgres',password:pg.password,database}
  const env=libpqEnvironment(restoreOptions,join(bundle,'ca.pem'),out)
  const psql='C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe'
  const restore='C:\\Program Files\\PostgreSQL\\17\\bin\\pg_restore.exe'
  const files=await readdir(bundle)
  await runProcess(psql,['-X','--no-password','-v','ON_ERROR_STOP=1','-c','select 1'],env)
  // Restores write ONLY to the fresh isolated fixture DB, with the same verified local TLS.
  env.PGOPTIONS='-c statement_timeout=300000 -c client_min_messages=warning'
  await runProcess(psql,['-X','--no-password','-q','-v','ON_ERROR_STOP=1','--file='+join(bundle,'schema.sql')],env)
  if(files.includes('control-schema.sql'))await runProcess(psql,['-X','--no-password','-q','-v','ON_ERROR_STOP=1','--file='+join(bundle,'control-schema.sql')],env)
  await runProcess(restore,['--no-password','--exit-on-error','--single-transaction','--dbname='+database,join(bundle,'data.dump')],env)
  if(files.includes('control-data.dump'))await runProcess(restore,['--no-password','--exit-on-error','--single-transaction','--dbname='+database,join(bundle,'control-data.dump')],env)
  const sql=postgres({...restoreOptions,prepare:false,max:1,onnotice:()=>{}});clients.push(sql)
  const baseline=JSON.parse(await readFile(join(bundle,'baseline.json'),'utf8'))
  await sql.begin('isolation level repeatable read read only',async tx=>{
    await settings(tx)
    const inv=await inventory(tx,baseline.inventory.schemas)
    assert.deepEqual(await dataDigests(tx,inv.tables),baseline.data)
    assert.deepEqual(await sequences(tx,inv.tables),baseline.sequences)
  })
}
try{
  pg=await startLocalPostgres(out)
  await preparePlatform(pg,[anchor,'22222222-2222-4222-8222-222222222222'])
  await pg.root.unsafe("alter table auth.users add column marker text; update auth.users set marker='SYNTHETIC_INITIAL'; create table auth.refresh_tokens(id bigint generated always as identity primary key,value text); insert into auth.refresh_tokens(value) values('SYNTHETIC_TOKEN'); grant select on auth.refresh_tokens to platform_admin; grant select on sequence auth.refresh_tokens_id_seq to platform_admin")
  profile=JSON.parse(await readFile(fileURLToPath(new URL('../../backup-control-safe/targets.json',import.meta.url)),'utf8')).local
  profile={...profile,environment:'local',auth_issuer:'https://isolated-backup-test.supabase.co/auth/v1'}
  options={host:'localhost',port:pg.port,username:'platform_admin',password:pg.password,database:'postgres',ssl:{rejectUnauthorized:true,ca:pg.certificates.server.ca}}
  admin=postgres({...options,prepare:false,max:1,connect_timeout:5,onnotice:()=>{},connection:{default_transaction_read_only:true}});clients.push(admin)
  setup=pg.connect('platform_admin')
  c=controlContext(admin,profile,anchor,'synthetic-source')
  await scenario('uninitialized_export_verify_and_actual_restore',async()=>{
    const r=await attempt('uninitialized');assert.equal(r.ok,true)
    assert.equal((await verifyFiles(r.result.directory,r.result.manifest_sha256)).files,6)
    await restore(r.result.directory)
  })
  await scenario('exported_snapshot_survives_concurrent_row_update',async()=>{
    let changed=false
    const r=await attempt('snapshot',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp)
      return Object.assign(async request=>{await native(request);if(request.snapshot&&request.part==='schema'&&!changed){changed=true;await pg.root.unsafe("update auth.users set marker='SYNTHETIC_CHANGED'")}},{version:native.version})
    }})
    assert.equal(r.ok,true);await restore(r.result.directory)
    const baseline=JSON.parse(await readFile(join(r.result.directory,'baseline.json'),'utf8'))
    assert.equal(baseline.provenance.coordinator_settings.transaction_read_only,'on')
    assert.equal(baseline.provenance.pg_dump_transaction_read_only_observed,null)
    assert.match(baseline.provenance.pg_dump_version,/PostgreSQL.*17[.]/)
    assert.match(baseline.provenance.server.version,/^17[.]/)
    assert.equal(baseline.provenance.runtime.node_version,process.version)
    assert.equal(baseline.provenance.input_hashes.ca_sha256,sha256(pg.certificates.server.ca))
    assert.equal(baseline.transaction_read_only,undefined)
    assert.ok(baseline.data.some(x=>x.schema==='auth'&&x.name==='users'&&x.rows===2))
  })
  await scenario('data_only_native_child_has_read_only_default',async()=>{
    const ca=join(out,'child-ca.crt');await writeFile(ca,pg.certificates.server.ca)
    await assert.rejects(()=>runProcess('C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe',
      ['-X','--no-password','-v','ON_ERROR_STOP=1','-c','create table public.forbidden_capture_write(id int)'],libpqEnvironment(options,ca,out)))
    assert.equal((await pg.root.unsafe("select to_regclass('public.forbidden_capture_write') as x"))[0].x,null)
  })
  await scenario('wrong_native_CA_no_completion_marker',async()=>{
    await refuse('wrong-ca','CAPTURE_PROCESS_FAILED',{runner:async(ca,temp)=>{await writeFile(ca,pg.certificates.otherCa.ca);return nativeRunner(options,ca,temp)}})
  })
  await scenario('wrong_node_CA_is_refused',async()=>{
    const bad=postgres({...options,ssl:{rejectUnauthorized:true,ca:pg.certificates.otherCa.ca},prepare:false,max:1,onnotice:()=>{},connect_timeout:5});clients.push(bad)
    await refuse('node-ca','CAPTURE_CONTROL_STATE_INVALID',{context:controlContext(bad,profile,anchor,'synthetic-source')})
  })
  await scenario('wrong_anchor_is_refused_before_dump',async()=>{
    await refuse('anchor','CAPTURE_CONTROL_STATE_INVALID',{context:controlContext(admin,profile,'ffffffff-ffff-4fff-8fff-ffffffffffff','synthetic-source')})
  })
  await scenario('partial_control_initialization_is_refused',async()=>{
    await pg.root.unsafe('create schema backup_control')
    try{await refuse('partial','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('drop schema backup_control')}
  })
  await scenario('Auth_RLS_even_true_policy_is_refused',async()=>{
    await pg.root.unsafe('alter role platform_admin nobypassrls; alter table auth.users enable row level security; create policy visible_today on auth.users for select to platform_admin using(true)')
    try{await refuse('auth-rls','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('drop policy visible_today on auth.users; alter table auth.users disable row level security; alter role platform_admin bypassrls')}
  })
  await scenario('other_Auth_table_RLS_is_refused',async()=>{
    await pg.root.unsafe('alter role platform_admin nobypassrls; alter table auth.refresh_tokens enable row level security')
    try{await refuse('other-rls','CAPTURE_RLS_NOT_FULLY_VISIBLE')}
    finally{await pg.root.unsafe('alter table auth.refresh_tokens disable row level security; alter role platform_admin bypassrls')}
  })
  await scenario('sequence_movement_is_refused',async()=>{
    await refuse('sequence','CAPTURE_SEQUENCE_CHANGED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp);let changed=false
      return Object.assign(async request=>{await native(request);if(request.part==='schema'&&request.snapshot&&!changed){changed=true;await pg.root.unsafe("select nextval('auth.refresh_tokens_id_seq')")}},{version:native.version})
    }})
  })
  await scenario('role_change_during_capture_is_refused',async()=>{
    try{await refuse('roles','CAPTURE_ROLES_CHANGED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp);let changed=false
      return Object.assign(async request=>{await native(request);if(request.part==='schema'&&request.snapshot&&!changed){changed=true;await pg.root.unsafe('create role capture_synthetic_extra')}},{version:native.version})
    }})}finally{await pg.root.unsafe('drop role if exists capture_synthetic_extra')}
  })
  await scenario('schema_change_during_capture_is_refused',async()=>{
    try{await refuse('ddl','CAPTURE_SCHEMA_CHANGED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp);let changed=false
      return Object.assign(async request=>{await native(request);if(request.part==='schema'&&request.snapshot&&!changed){changed=true;await pg.root.unsafe("create function public.capture_synthetic_new() returns int language sql as 'select 1'")}},{version:native.version})
    }})}finally{await pg.root.unsafe('drop function if exists public.capture_synthetic_new()')}
  })
  await scenario('external_FK_is_refused',async()=>{
    await pg.root.unsafe('create schema extra; create table extra.parent(id uuid primary key); insert into extra.parent select id from auth.users; alter table auth.users add constraint extra_ref foreign key(id) references extra.parent(id)')
    try{await refuse('foreign-key','CAPTURE_EXTERNAL_FOREIGN_KEY')}
    finally{await pg.root.unsafe('alter table auth.users drop constraint extra_ref; drop table extra.parent; drop schema extra')}
  })
  await scenario('large_object_is_refused',async()=>{
    const [{oid}]=await pg.root.unsafe('select lo_create(0) as oid')
    try{await refuse('large-object','CAPTURE_EXTERNAL_OBJECTS')}
    finally{await pg.root.unsafe('select lo_unlink($1)',[oid])}
  })
  await scenario('business_database_marker_is_refused',async()=>{
    await pg.root.unsafe('create table public.organizations(id int)')
    try{await refuse('business','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('drop table public.organizations')}
  })
  await scenario('child_failure_keeps_partial_set_unusable_and_lock_released',async()=>{
    await refuse('partial-child','CAPTURE_FAILED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp)
      return Object.assign(async request=>{if(request.part==='data')throw Error('SYNTHETIC_CHILD_SECRET');await native(request)},{version:native.version})
    }})
    const r=await attempt('after-failure');assert.equal(r.ok,true)
  })

  await scenario('finalization_failure_purges_data_receipt_and_releases_lock',async()=>{
    await refuse('finalize','CAPTURE_FAILED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp)
      return Object.assign(async request=>{
        await native(request)
        if(request.part==='schema'&&!request.snapshot){
          const stage=dirname(dirname(request.output))
          await lstat(join(dirname(stage),'capture.lock'))
          await writeFile(join(stage,'bundle','manifest.pending'),'SYNTHETIC_COLLISION',{flag:'wx'})
        }
      },{version:native.version})
    }})
  })
  await scenario('unknown_file_requires_manual_cleanup_and_preserves_lock',async()=>{
    const r=await refuse('cleanup-unknown','CAPTURE_CLEANUP_REQUIRED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp)
      return Object.assign(async request=>{
        await native(request)
        if(request.part==='schema'&&!request.snapshot){
          await writeFile(join(dirname(dirname(request.output)),'bundle','unknown.txt'),'SYNTHETIC_UNKNOWN')
          throw Error('SYNTHETIC_TRIGGER')
        }
      },{version:native.version})
    }})
    await lstat(join(r.root,'capture.lock'))
    const stage=(await readdir(r.root)).find(n=>n.startsWith('capture_'))
    const failure=JSON.parse(await readFile(join(r.root,stage,'FAILED.json'),'utf8'))
    assert.equal(failure.cleanup.manual_cleanup_required,true)
    assert.deepEqual(await readdir(join(r.root,stage,'bundle')),['unknown.txt'])
  })
  await scenario('release_failure_invalidates_manifest_and_receipt',async()=>{
    const r=await refuse('release-failure','CAPTURE_CLEANUP_REQUIRED',{runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp)
      return Object.assign(async request=>{
        await native(request)
        if(request.part==='schema'&&!request.snapshot){
          const stage=dirname(dirname(request.output))
          await writeFile(join(dirname(stage),'capture.lock'),JSON.stringify({pid:process.pid,id:'SYNTHETIC_FOREIGN_LOCK'}))
        }
      },{version:native.version})
    }})
    await lstat(join(r.root,'capture.lock'))
    const stage=(await readdir(r.root)).find(n=>n.startsWith('capture_'))
    assert.deepEqual(await readdir(join(r.root,stage,'bundle')),[])
    assert.ok(!(await readdir(join(r.root,stage))).includes('RECEIPT.json'))
  })
  for(const mode of ['timeout','cancel','output-limit'])await scenario('native_child_'+mode+'_closes_before_cleanup',async()=>{
    const pidFile=join(out,'child-'+mode+'.pid'),abort=new AbortController()
    const expected=mode==='timeout'?'CAPTURE_PROCESS_TIMEOUT':mode==='cancel'?'CAPTURE_CANCELLED':'CAPTURE_PROCESS_OUTPUT_LIMIT'
    await refuse('child-'+mode,expected,{signal:abort.signal,runner:async(ca,temp)=>{
      const native=await nativeRunner(options,ca,temp,abort.signal)
      return Object.assign(async request=>{
        await native(request)
        if(request.part==='data'){
          const program="require('node:fs').writeFileSync(process.argv[1],String(process.pid));process.stdout.write("+(mode==='output-limit'?"'x'.repeat(1024)":"'ready'")+");setInterval(()=>{},1000)"
          const timer=mode==='cancel'?setTimeout(()=>abort.abort(),1000):null
          try{await runProcess(process.execPath,['-e',program,pidFile],libpqEnvironment(options,ca,temp),
            {signal:abort.signal,timeout:mode==='timeout'?1000:10000,maxOutput:mode==='output-limit'?64:1024})}
          finally{if(timer)clearTimeout(timer)}
        }
      },{version:native.version})
    }})
    const pid=Number(await readFile(pidFile,'utf8'))
    assert.throws(()=>process.kill(pid,0),e=>e.code==='ESRCH')
  })


  await scenario('final_manifest_and_receipt_are_inspected_while_lock_is_held',async()=>{
    let inspectedFinal=false
    const r=await attempt('final-acl',{inspect:async directory=>{
      await plainPath(directory,true)
      if((await readdir(join(directory,'bundle'))).includes('manifest.json')){
        inspectedFinal=true
        await lstat(join(directory,'RECEIPT.json'))
        await lstat(join(dirname(directory),'capture.lock'))
        throw new CaptureError('CAPTURE_STORAGE_ACL')
      }
    }})
    assert.equal(inspectedFinal,true)
    assert.equal(r.ok,false)
    assert.equal(r.code,'CAPTURE_STORAGE_ACL')
    assert.ok(!(await readdir(r.root)).includes('capture.lock'))
  })

  const writeContext=controlContext(setup,profile,anchor,'synthetic-source')
  writeContext.confirm=async()=>{}
  writeContext.password=async()=>runtime
  writeContext.args.command='init'
  writeContext.args.plan=(await HANDLERS.plan(writeContext)).plan
  await HANDLERS.init(writeContext)
  writeContext.args.command='bootstrap';writeContext.args.operatorUserId=anchor;writeContext.args.capabilities=['view','devices','capture']
  await HANDLERS.bootstrap(writeContext)
  await scenario('initialized_real_001_002_owner_scopes_capture_and_restore',async()=>{
    const r=await attempt('initialized');assert.equal(r.ok,true)
    assert.equal((await verifyFiles(r.result.directory,r.result.manifest_sha256)).files,8)
    await restore(r.result.directory)
  })
  await scenario('owner_policy_drift_is_refused_before_RLS_enabled_dump',async()=>{
    await pg.root.unsafe('create policy capture_restrictive on backup_control.operators as restrictive for select to sobae_backup_control_owner using(false)')
    try{await refuse('owner-policy','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('drop policy capture_restrictive on backup_control.operators')}
  })
  await scenario('cross_schema_inheritance_is_refused',async()=>{
    await pg.root.unsafe('create table public.capture_child() inherits(backup_control.operators)')
    try{await refuse('inheritance','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('drop table public.capture_child')}
  })
  await scenario('unaudited_operator_change_is_refused',async()=>{
    await pg.root.unsafe('update backup_control.operators set enabled=false')
    try{await refuse('operator-drift','CAPTURE_CONTROL_STATE_INVALID')}
    finally{await pg.root.unsafe('update backup_control.operators set enabled=true')}
  })
}catch(e){fatal=e.message?.startsWith('SCENARIO_FAILED:')?e.message:'INTEGRATION_SETUP_FAILED'}
finally{
  for(const client of clients)await client.end({timeout:5}).catch(()=>{})
  if(pg)await pg.stop().catch(()=>{fatal??='OWN_RESOURCE_CLEANUP_FAILED'})
  const after=dockerBaseline()
  try{assert.deepEqual(after,before)}catch{fatal??='EXISTING_DOCKER_STATE_CHANGED'}
  const result={ok:!fatal,fatal,tests:results.length,passed:results.filter(r=>r.ok).length,results,
    database_scope:'disposable local Docker PostgreSQL only',production_db_connected:false,production_db_writes:0,
    core_success_path_tested:true,production_CLI_success_not_run:true,storage_probe_admin_positive_not_run:true,existing_docker_state_unchanged:JSON.stringify(after)===JSON.stringify(before),
    known_limits:['synthetic Auth shape, not real Supabase Auth/TOTP','fixtures bypass OS storage attestation only at core API; no CLI bypass exists']}
  await writeFile(join(out,'RESULT.json'),JSON.stringify(result,null,2)+'\n')
  process.stdout.write(JSON.stringify({ok:result.ok,tests:result.tests,passed:result.passed,fatal:result.fatal})+'\n')
  process.exitCode=result.ok?0:1
}
