import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,mkdir,writeFile,readFile,rename} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {createHash,randomUUID} from 'node:crypto'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {parseJobUri,validateConfig,validateClaim,verifyEngine} from '../src/protocol.mjs'
import {runApprovedJob,captureMetadata} from '../src/agent.mjs'
const id='11111111-1111-4111-8111-111111111111',device='22222222-2222-4222-8222-222222222222',database='33333333-3333-4333-8333-333333333333'
const sha=b=>createHash('sha256').update(b).digest('hex')
const basic={enabled:true,serverOrigin:'https://console.example.invalid',engineRoot:resolve('fixture'),enginePackageId:'fixture',engineManifestSha256:'a'.repeat(64),databaseId:database,allowPlaintextException:false}
test('canonical job URI accepted',()=>assert.equal(parseJobUri('sobae-backup://job/'+id),id))
for(const uri of ['https://job/'+id,'sobae-backup://job/'+id+'?token=secret','sobae-backup://job/'+id+'#x','sobae-backup://user@job/'+id,'sobae-backup://job:123/'+id,'sobae-backup://other/'+id,'sobae-backup://job/x/../'+id,'sobae-backup://job/%31'+id.slice(1),'sobae-backup://job/'+id+'/extra']){
 test('reject URI '+uri.split('?')[0],()=>assert.throws(()=>parseJobUri(uri)))
}
test('configuration rejects unknown command fields',()=>assert.throws(()=>validateConfig({...basic,command:'anything'})))
test('configuration rejects HTTP',()=>assert.throws(()=>validateConfig({...basic,serverOrigin:'http://console.example.invalid'})))
test('configuration rejects server userinfo',()=>assert.throws(()=>validateConfig({...basic,serverOrigin:'https://user:secret@console.example.invalid'})))
test('configuration disabled by default',()=>assert.throws(()=>validateConfig({...basic,enabled:false})))
test('configuration accepts explicit approved policy',()=>assert.equal(validateConfig(basic).serverOrigin,basic.serverOrigin))
const claim={job_id:id,action:'capture',database_id:database,package_id:'fixture',package_sha256:basic.engineManifestSha256,request_digest:'b'.repeat(64)}
test('claim matches local policy',()=>assert.equal(validateClaim(claim,id,basic),claim))
for(const change of [{action:'restore'},{database_id:device},{package_sha256:'c'.repeat(64)},{command:'anything'}]){
 test('claim rejects changed '+Object.keys(change)[0],()=>assert.throws(()=>validateClaim({...claim,...change},id,basic)))
}
async function fixture(){
 const root=await mkdtemp(join(tmpdir(),'sobae-agent-')),engine=join(root,'engine'),backup=join(root,'backups'),state=join(root,'state')
 await mkdir(engine);await mkdir(backup)
 const values={'config.json':JSON.stringify({ExpectedDatabaseId:database,BackupRoot:backup})}
 for(let i=0;i<17;i++)values['part'+i+'.txt']='synthetic '+i
 const lines=[]
 for(const [name,value]of Object.entries(values)){await writeFile(join(engine,name),value);lines.push(sha(value)+'  '+name)}
 const manifest=lines.join('\n')+'\n';await writeFile(join(engine,'OPS_MANIFEST.sha256'),manifest)
 const config={...basic,engineRoot:engine,engineManifestSha256:sha(manifest)}
 const permit={...claim,package_sha256:config.engineManifestSha256}
 const events=[],calls=[],credential={device_id:device,token:'d'.repeat(64)}
 let remoteState='pending',captureCount=0,vaultCount=0,confirmValue={ok:true,accept_plaintext:false},badCapture=false,badVault=false,vaultFails=false,claimOverride={},failNextEvent='',acceptedPlaintext=false
 const call=async(_c,action,_token,body)=>{
  calls.push(action)
  if(action==='claim'){remoteState='running';return {...permit,...claimOverride}}
  if(action==='status')return {...permit,state:remoteState}
  if(action==='event'){if(body.event===failNextEvent){failNextEvent='';throw new Error('SIMULATED_NETWORK_FAILURE')}events.push(body);remoteState=body.event;return {accepted:true,state:remoteState,recovery_verified:false}}
  throw new Error('UNEXPECTED_FAKE_IO')
 }
 const runNative=async(name,args)=>{
  if(name==='confirm.ps1')return JSON.stringify(confirmValue)
  const arg=n=>args[args.indexOf(n)+1]
  if(name==='capture.ps1'){
   captureCount++;const run=join(backup,'production_fixture'),packDir=join(backup,'pack_fixture')
   await mkdir(run);await mkdir(packDir);const packPath=join(packDir,'backup.sobae-backup'),pack=Buffer.from('synthetic pack bytes')
   await writeFile(packPath,pack)
   const result={ok:!badCapture,accepted_plaintext:acceptedPlaintext,run_directory:run,pack_path:packPath,recovery_verified:false,
    metadata:{captured_at:'2026-12-04T00:00:00.123Z',runner_commit:'a'.repeat(40),backup_sha256:'b'.repeat(64),baseline_sha256:'c'.repeat(64),pack_sha256:sha(pack),manifest_sha256:'e'.repeat(64),bytes:pack.length}}
   await writeFile(arg('-ResultPath'),JSON.stringify(result));return ''
  }
  if(name==='complete-vault.ps1'){
   vaultCount++;if(vaultFails)throw new Error('SIMULATED_NATIVE_FAILURE')
   const c=JSON.parse(await readFile(arg('-CaptureResultPath'),'utf8'))
   await writeFile(arg('-ResultPath'),JSON.stringify({ok:true,matched:9,storage_verified:!badVault,cleanup_complete:true,original_pack_removed:true,pack_cleanup_sha256:'a'.repeat(64),recovery_verified:false,pack_sha256:c.metadata.pack_sha256}))
   return ''
  }
  throw new Error('UNEXPECTED_NATIVE_IO')
 }
 const run=()=>runApprovedJob({config,stateRoot:state,jobId:id,credential,call,runNative})
 return {root,engine,backup,state,config,permit,events,calls,run,get captures(){return captureCount},get vaults(){return vaultCount},
  badConfirm(){confirmValue={ok:'true',accept_plaintext:false}},badCapture(){badCapture=true},badVault(){badVault=true},
  failEvent(value){failNextEvent=value},acceptPlaintext(){acceptedPlaintext=true;config.allowPlaintextException=true;confirmValue={ok:true,accept_plaintext:true}},failVault(value){vaultFails=value},claimOverride(value){claimOverride=value},setState(value){remoteState=value}}
}
test('engine integrity is checked',async()=>{const f=await fixture();await verifyEngine(f.config);await writeFile(join(f.engine,'part0.txt'),'changed');await assert.rejects(verifyEngine(f.config))})
test('valid orchestration stores but does not claim recovery',async()=>{const f=await fixture(),r=await f.run();assert.equal(r.ok,true);assert.equal(r.recovery_verified,false);assert.deepEqual(f.events.map(x=>x.event),['captured','awaiting_vault','verified','completed']);assert.equal(f.captures,1)})
test('truthy confirmation cannot execute',async()=>{const f=await fixture();f.badConfirm();await assert.rejects(f.run());assert.deepEqual(f.calls,['status']);assert.equal(f.captures,0)})
test('wrong database claim cannot execute',async()=>{const f=await fixture();f.claimOverride({database_id:device});await assert.rejects(f.run());assert.equal(f.captures,0)})
test('capture failure never reports captured',async()=>{const f=await fixture();f.badCapture();await assert.rejects(f.run());assert.ok(!f.events.some(x=>x.event==='captured'));assert.equal(f.events[0].event,'failed')})
test('unverified vault cannot report completion',async()=>{const f=await fixture();f.badVault();await assert.rejects(f.run());assert.ok(!f.events.some(x=>x.event==='verified'||x.event==='completed'))})
test('vault stage resumes without another capture or claim',async()=>{const f=await fixture();f.failVault(true);await assert.rejects(f.run());f.failVault(false);const r=await f.run();assert.equal(r.ok,true);assert.equal(f.captures,1);assert.equal(f.calls.filter(x=>x==='claim').length,1)})
test('failed cloud state cannot resume to success',async()=>{const f=await fixture();f.failVault(true);await assert.rejects(f.run());f.setState('failed');f.failVault(false);await assert.rejects(f.run());assert.equal(f.vaults,1)})
test('native capture with unknown exit is not reexecuted',async()=>{const f=await fixture(),p=join(f.state,'jobs',id);await mkdir(p,{recursive:true});await writeFile(join(p,'permit.json'),JSON.stringify(f.permit));await writeFile(join(p,'capture-started.json'),'{}');f.setState('running');await assert.rejects(f.run(),e=>e.message==='AGENT_CAPTURE_EXIT_UNCONFIRMED');assert.equal(f.captures,0)})
test('local lock prevents second workflow',async()=>{const f=await fixture();await mkdir(f.state);await writeFile(join(f.state,'active.lock'),'{}');await assert.rejects(f.run(),e=>e.message==='AGENT_ALREADY_RUNNING');assert.equal(f.captures,0)})
test('extra local metadata is not uploaded',()=>{const d={ok:true,recovery_verified:false,accepted_plaintext:false,run_directory:'synthetic',pack_path:'synthetic',metadata:{captured_at:'2026-12-04T00:00:00Z',runner_commit:'a'.repeat(40),backup_sha256:'b'.repeat(64),baseline_sha256:'b'.repeat(64),pack_sha256:'b'.repeat(64),manifest_sha256:'b'.repeat(64),bytes:100,password:'synthetic-not-a-real-secret'}};assert.equal(Object.keys(captureMetadata(d)).length,7);assert.equal(captureMetadata(d).password,undefined)})
test('Windows CurrentUser DPAPI roundtrip',()=>{const ps=join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe'),script=fileURLToPath(new URL('../windows/protect.ps1',import.meta.url)),token='f'.repeat(64),plain=Buffer.from(token).toString('base64')
 const enc=spawnSync(ps,['-NoProfile','-File',script,'-Mode','Protect'],{input:plain,encoding:'utf8',windowsHide:true});assert.equal(enc.status,0);assert.notEqual(enc.stdout.trim(),plain)
 const dec=spawnSync(ps,['-NoProfile','-File',script,'-Mode','Unprotect'],{input:enc.stdout.trim(),encoding:'utf8',windowsHide:true});assert.equal(dec.status,0);assert.equal(Buffer.from(dec.stdout.trim(),'base64').toString(),token)
 const bad=spawnSync(ps,['-NoProfile','-File',script,'-Mode','Unprotect'],{input:plain,encoding:'utf8',windowsHide:true});assert.notEqual(bad.status,0)
})

test('M1 disconnected backup volume pauses without failing the job',async()=>{
 const f=await fixture();f.failVault(true);await assert.rejects(f.run());f.failVault(false)
 const detached=f.backup+'-offline';await rename(f.backup,detached)
 try{await assert.rejects(f.run(),e=>e.message==='AGENT_LOCAL_FILES_NOT_READY');assert.ok(!f.events.some(x=>x.event==='failed'))}finally{await rename(detached,f.backup)}
 assert.equal((await f.run()).ok,true);assert.equal(f.captures,1)
})
test('M1 verified job remains resumable across a disconnected volume',async()=>{
 const f=await fixture();f.failEvent('completed');await assert.rejects(f.run());assert.equal(f.events.at(-1).event,'verified')
 const detached=f.backup+'-offline';await rename(f.backup,detached)
 try{await assert.rejects(f.run());assert.ok(!f.events.some(x=>x.event==='failed'))}finally{await rename(detached,f.backup)}
 assert.equal((await f.run()).ok,true);assert.equal(f.captures,1)
})
test('L1 capture notification network failure resumes without another capture',async()=>{
 const f=await fixture();f.failEvent('captured');await assert.rejects(f.run());assert.equal(f.captures,1)
 assert.equal((await f.run()).ok,true);assert.equal(f.captures,1);assert.equal(f.calls.filter(x=>x==='claim').length,1)
})
test('L3 withdrawing the plaintext exception stops the resumed native workflow',async()=>{
 const f=await fixture();f.acceptPlaintext();f.failVault(true);await assert.rejects(f.run());const count=f.vaults
 f.config.allowPlaintextException=false;f.failVault(false)
 await assert.rejects(f.run(),e=>e.message==='AGENT_PLAINTEXT_POLICY_REVOKED');assert.equal(f.vaults,count)
 assert.ok(!f.events.some(x=>x.event==='failed'||x.event==='completed'))
})
