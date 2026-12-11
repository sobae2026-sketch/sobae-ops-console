import {spawn} from 'node:child_process'
import {readFile,writeFile,mkdir,open,unlink,stat} from 'node:fs/promises'
import {createReadStream} from 'node:fs'
import {join,resolve,dirname} from 'node:path'
import {fileURLToPath} from 'node:url'
import {randomBytes,randomUUID,createHash} from 'node:crypto'
import {AgentError,uuid,hash,parseJobUri,validateConfig,validateClaim,verifyEngine,assertPlainPath,remote} from './protocol.mjs'
const windows=fileURLToPath(new URL('../windows/',import.meta.url))
const powershell=join(process.env.WINDIR??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe')
const readJson=async p=>{const path=await assertPlainPath(p);if((await stat(path)).size>65536)throw new AgentError('AGENT_NATIVE_RESULT_INVALID');return JSON.parse((await readFile(path,'utf8')).replace(/^\uFEFF/,''))}
const exists=async p=>{try{await stat(p);return true}catch(e){if(e.code==='ENOENT')return false;throw e}}
const writeNew=async(p,x)=>writeFile(await assertPlainPath(p),JSON.stringify(x,null,2),{flag:'wx',mode:0o600})
// Windows PowerShell 5.1 started from Node inherits PSModulePath. Modules of the same name from
// another PowerShell found there make Get-FileHash and others fail to load. The child, and only the
// child, gets the module folder that ships with Windows PowerShell; nothing persistent is changed.
export function nativeEnvironment(env=process.env){
 const child=Object.fromEntries(Object.entries(env).filter(([name])=>name.toLowerCase()!=='psmodulepath'))
 child.PSModulePath=join(env.SystemRoot??env.WINDIR??'C:\\Windows','System32','WindowsPowerShell','v1.0','Modules')
 return child
}
export async function native(script,args=[],{input='',collect=false}={}){
 return new Promise((resolvePromise,reject)=>{
  const child=spawn(powershell,['-NoProfile','-STA','-File',join(windows,script),...args],{windowsHide:true,stdio:['pipe',collect?'pipe':'ignore','ignore'],env:nativeEnvironment()})
  const chunks=[];let size=0
  if(collect)child.stdout.on('data',b=>{size+=b.length;if(size>8192){child.kill();reject(new AgentError('AGENT_NATIVE_RESULT_INVALID'))}else chunks.push(b)})
  child.once('error',()=>reject(new AgentError('AGENT_NATIVE_START_FAILED')))
  child.once('close',(code,signal)=>{if(code!==0||signal)reject(new AgentError('AGENT_NATIVE_NOT_COMPLETE'));else resolvePromise(collect?Buffer.concat(chunks).toString('utf8').trim():'')})
  child.stdin.end(input)
 })
}
async function protect(mode,value){
 const result=await native('protect.ps1',['-Mode',mode],{input:value,collect:true})
 if(!/^[A-Za-z0-9+/=]+$/.test(result))throw new AgentError('AGENT_DEVICE_SECRET_REJECTED')
 return result
}
async function hashFile(p){const h=createHash('sha256');for await(const b of createReadStream(await assertPlainPath(p)))h.update(b);return h.digest('hex')}
export function captureMetadata(value){
 const d=value?.metadata
 if(value?.ok!==true||value?.recovery_verified!==false||typeof value.accepted_plaintext!=='boolean'||!d
 ||typeof value.run_directory!=='string'||typeof value.pack_path!=='string'
 ||!Number.isSafeInteger(d.bytes)||d.bytes<=0||!/^([0-9a-f]{40})$/.test(d.runner_commit)
 ||typeof d.captured_at!=='string'||!Number.isFinite(Date.parse(d.captured_at))
 ||!['backup_sha256','baseline_sha256','pack_sha256','manifest_sha256'].every(k=>typeof d[k]==='string'&&hash.test(d[k])))
  throw new AgentError('AGENT_NATIVE_RESULT_INVALID')
 return Object.fromEntries(['captured_at','runner_commit','backup_sha256','baseline_sha256','pack_sha256','manifest_sha256','bytes'].map(k=>[k,d[k]]))
}
export async function runApprovedJob({config,stateRoot,jobId,credential,call=remote,runNative=native}){
 config=validateConfig(config)
 if(!uuid.test(jobId)||!uuid.test(credential.device_id)||!/^[0-9a-f]{64}$/.test(credential.token))throw new AgentError('AGENT_REQUEST_REJECTED')
 const engine=await verifyEngine(config)
 await assertPlainPath(stateRoot);await mkdir(stateRoot,{recursive:true})
 const lockPath=join(stateRoot,'active.lock'),lockId=randomUUID()
 let lock;try{lock=await open(lockPath,'wx',0o600);await lock.writeFile(JSON.stringify({id:lockId,pid:process.pid,job_id:jobId}))}catch{throw new AgentError('AGENT_ALREADY_RUNNING')}
 const request={device_id:credential.device_id,job_id:jobId},jobRoot=join(stateRoot,'jobs',jobId)
 try{
  await assertPlainPath(jobRoot);await mkdir(jobRoot,{recursive:true})
  const permitPath=join(jobRoot,'permit.json'),capturePath=join(jobRoot,'capture.json'),vaultPath=join(jobRoot,'vault.json')
  let permit,state,accepted=false
  if(await exists(permitPath)){
   permit=validateClaim(await readJson(permitPath),jobId,config)
   const status=await call(config,'status',credential.token,request)
   if(!status||status.job_id!==jobId||!['running','captured','awaiting_vault','verified','completed','failed'].includes(status.state))throw new AgentError('AGENT_REMOTE_STATE_REJECTED')
   const current=validateClaim(Object.fromEntries(Object.keys(permit).map(k=>[k,status[k]])),jobId,config)
   if(current.request_digest!==permit.request_digest)throw new AgentError('AGENT_REMOTE_STATE_REJECTED')
   state=status.state
   if(state==='failed')throw new AgentError('AGENT_JOB_FAILED')
   if(state==='completed')return {ok:true,storage_verified:true,recovery_verified:false,previous_result:true}
  }else{
   const preview=await call(config,'status',credential.token,request)
   if(!preview||preview.state!=='pending')throw new AgentError('AGENT_REMOTE_STATE_REJECTED')
   validateClaim(Object.fromEntries(['job_id','action','database_id','package_id','package_sha256','request_digest'].map(k=>[k,preview[k]])),jobId,config)
   const answer=JSON.parse(await runNative('confirm.ps1',['-JobId',jobId,...(config.allowPlaintextException?['-AllowPlaintextException']:[])],{collect:true}))
   if(answer.ok!==true||typeof answer.accept_plaintext!=='boolean'||(answer.accept_plaintext&&!config.allowPlaintextException))throw new AgentError('AGENT_CONFIRMATION_REJECTED')
   accepted=answer.accept_plaintext
   permit=validateClaim(await call(config,'claim',credential.token,request),jobId,config)
   await writeNew(permitPath,permit);await writeNew(join(jobRoot,'decision.json'),{accepted_plaintext:accepted})
   state='running'
  }
  if(!(await exists(capturePath))){
   if(state!=='running'||await exists(join(jobRoot,'capture-started.json')))throw new AgentError('AGENT_CAPTURE_EXIT_UNCONFIRMED')
   const decision=await readJson(join(jobRoot,'decision.json'))
   if(typeof decision.accepted_plaintext!=='boolean'||(decision.accepted_plaintext&&!config.allowPlaintextException))throw new AgentError('AGENT_CONFIRMATION_REJECTED')
   await writeNew(join(jobRoot,'capture-started.json'),{started_at:new Date().toISOString()})
   try{
    await runNative('capture.ps1',['-EngineRoot',config.engineRoot,'-EngineManifestSha256',config.engineManifestSha256,'-ResultPath',capturePath,...(decision.accepted_plaintext?['-AcceptPlaintext']:[])])
   }catch{
    try{await call(config,'event',credential.token,{...request,event:'failed',data:{code:'CAPTURE_FAILED'}})}catch{/* Local evidence remains; never claim success. */}
    throw new AgentError('AGENT_CAPTURE_NOT_COMPLETE')
   }
  }
  let capture,metadata
  try{capture=await readJson(capturePath);metadata=captureMetadata(capture)}
  catch(error){
   if(error?.code && ['ENOENT','ENODEV','EIO','EBUSY','EACCES','EPERM'].includes(error.code))throw new AgentError('AGENT_LOCAL_FILES_NOT_READY')
   try{await call(config,'event',credential.token,{...request,event:'failed',data:{code:'LOCAL_STATE_INVALID'}})}catch{}
   throw new AgentError('AGENT_NATIVE_RESULT_INVALID')
  }
  if(capture.accepted_plaintext&&!config.allowPlaintextException)throw new AgentError('AGENT_PLAINTEXT_POLICY_REVOKED')
  try{
   const runPath=await assertPlainPath(capture.run_directory),packPath=await assertPlainPath(capture.pack_path),backupRoot=await assertPlainPath(engine.BackupRoot)
   if(dirname(runPath)!==backupRoot||dirname(dirname(packPath))!==backupRoot)throw new AgentError('AGENT_NATIVE_RESULT_INVALID')
   await stat(runPath)
   // Missing source pack may mean local cleanup completed before the cloud acknowledged it.
   // The native vault step verifies its bound cleanup plan/receipt before reporting success.
   if(await exists(packPath)&&await hashFile(packPath)!==metadata.pack_sha256)throw new AgentError('AGENT_NATIVE_RESULT_INVALID')
  }catch{throw new AgentError('AGENT_LOCAL_FILES_NOT_READY')}
  if(state==='running'){await call(config,'event',credential.token,{...request,event:'captured',data:metadata});state='captured'}
  if(state==='captured'){await call(config,'event',credential.token,{...request,event:'awaiting_vault',data:{}});state='awaiting_vault'}
  await runNative('complete-vault.ps1',['-EngineRoot',config.engineRoot,'-EngineManifestSha256',config.engineManifestSha256,
   '-CaptureResultPath',capturePath,'-ResultPath',vaultPath,...(state==='verified'?['-CheckOnly']:[]),...(config.allowPlaintextException?['-AllowPlaintextException']:[])])
  const vault=await readJson(vaultPath)
  if(vault.ok!==true||vault.storage_verified!==true||vault.cleanup_complete!==true||vault.original_pack_removed!==true||!hash.test(vault.pack_cleanup_sha256)||vault.matched!==9||vault.recovery_verified!==false||vault.pack_sha256!==metadata.pack_sha256)
   throw new AgentError('AGENT_NATIVE_RESULT_INVALID')
  if(state==='awaiting_vault'){await call(config,'event',credential.token,{...request,event:'verified',data:{}});state='verified'}
  if(state!=='verified')throw new AgentError('AGENT_REMOTE_STATE_REJECTED')
  await call(config,'event',credential.token,{...request,event:'completed',data:{}})
  await writeNew(join(jobRoot,'completed.json'),{ok:true,storage_verified:true,recovery_verified:false,completed_at:new Date().toISOString()})
  return {ok:true,storage_verified:true,recovery_verified:false}
 }finally{
  if(lock){await lock.close();const value=await readJson(lockPath);if(value.id===lockId)await unlink(lockPath)}
 }
}
async function installation(){
 if(process.platform!=='win32'||!process.env.LOCALAPPDATA)throw new AgentError('AGENT_WINDOWS_REQUIRED')
 if(process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||process.env.NODE_OPTIONS)throw new AgentError('AGENT_UNSAFE_ENVIRONMENT')
 const root=await assertPlainPath(join(process.env.LOCALAPPDATA,'SobaeWorks','BackupAgent'))
 const config=validateConfig(await readJson(join(root,'agent.config.json')))
 const release=await readJson(join(root,'installation.json'))
 const actualRoot=resolve(windows,'..')
 if(release.release_root!==actualRoot||!hash.test(release.manifest_sha256))throw new AgentError('AGENT_INSTALLATION_REJECTED')
 const manifestPath=join(actualRoot,'release.json')
 if(await hashFile(manifestPath)!==release.manifest_sha256)throw new AgentError('AGENT_INSTALLATION_REJECTED')
 const manifest=await readJson(manifestPath)
 for(const file of manifest.files){
  if(typeof file.name!=='string'||file.name.includes('..')||!['src/','windows/'].some(p=>file.name.startsWith(p))||!hash.test(file.sha256))throw new AgentError('AGENT_INSTALLATION_REJECTED')
  if(await hashFile(join(actualRoot,file.name))!==file.sha256)throw new AgentError('AGENT_INSTALLATION_REJECTED')
 }
 return {root,config}
}
async function main(){
 const args=process.argv.slice(2)
 if(args.length!==1&&args.length!==2)throw new AgentError('AGENT_ARGUMENTS_REJECTED')
 if(args.length===2&&args[0]==='--validate-config'){await verifyEngine(validateConfig(await readJson(args[1])));console.log('AGENT_CONFIGURATION_VALID');return}
 const {root,config}=await installation(),devicePath=join(root,'device.json')
 if(args.length===1&&args[0]==='--enroll'){
  if(await exists(devicePath))throw new AgentError('AGENT_ALREADY_REGISTERED')
  const ticket=JSON.parse(await native('enroll.ps1',[],{collect:true})).ticket
  if(typeof ticket!=='string'||!hash.test(ticket))throw new AgentError('AGENT_ENROLLMENT_REJECTED')
  const token=randomBytes(32).toString('hex'),encrypted=await protect('Protect',Buffer.from(token).toString('base64'))
  const result=await remote(config,'enroll',ticket,{device_token:token})
  if(!uuid.test(result.device_id))throw new AgentError('AGENT_ENROLLMENT_REJECTED')
  await writeNew(devicePath,{device_id:result.device_id,protected_token:encrypted})
  await native('notice.ps1',['-Code','AGENT_ENROLLED']);return
 }
 if(args.length!==2||args[0]!=='--open')throw new AgentError('AGENT_ARGUMENTS_REJECTED')
 const jobId=parseJobUri(args[1]),stored=await readJson(devicePath)
 const token=Buffer.from(await protect('Unprotect',stored.protected_token),'base64').toString('utf8')
 await runApprovedJob({config,stateRoot:root,jobId,credential:{device_id:stored.device_id,token}})
 await native('notice.ps1',['-Code','AGENT_STORAGE_COMPLETED'])
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 main().catch(async error=>{
  const code=error instanceof AgentError&&/^AGENT_[A-Z_]+$/.test(error.message)?error.message:'AGENT_FAILED'
  console.error(code)
  try{if(process.argv[2]!=='--validate-config')await native('notice.ps1',['-Code',code])}catch{/* Nothing sensitive is printed. */}
  process.exitCode=1
 })
}
