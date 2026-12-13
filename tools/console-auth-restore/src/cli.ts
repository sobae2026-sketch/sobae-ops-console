import {join} from 'node:path'
import {mkdir,writeFile} from 'node:fs/promises'
import {randomUUID} from 'node:crypto'
import {checkedSource} from '../../console-auth-capture/src/config.ts'
import {inspectStorage,inside} from '../../console-auth-capture/src/storage.ts'
import {runProcess,minimalEnvironment} from '../../console-auth-capture/src/process.ts'
import {WORK,REPOSITORY,TOOL,loadBundle,jsonFile,runRecord,safeEnvironment,checkedRolePlan,sha} from './model.ts'
import {rolePlan} from './roles.ts'
import {restore} from './core.ts'
import {need,safeCode,RestoreError} from './errors.ts'
const abort=new AbortController(),cancel=()=>abort.abort()
for(const signal of ['SIGINT','SIGTERM','SIGHUP'] as const)process.once(signal,cancel)
try{
 safeEnvironment(process.env)
 const [command,...rest]=process.argv.slice(2),args=new Map<string,string>()
 need(['plan','restore'].includes(command),'RESTORE_ARGUMENT_INVALID')
 const allowed=command==='plan'?['bundle','expected-manifest']:['run-record','expected-run-record']
 for(const value of rest){const m=/^--([a-z-]+)=(.+)$/.exec(value);need(m&&allowed.includes(m[1])&&!args.has(m[1]),'RESTORE_ARGUMENT_INVALID');args.set(m[1],m[2])}
 need(allowed.every(k=>args.has(k)),'RESTORE_ARGUMENT_INVALID')
 const storage=await inspectStorage()
 need(WORK.toLowerCase()===storage.root.toLowerCase(),'RESTORE_STORAGE_ROOT_MISMATCH')
 if(command==='plan'){
  const b=await loadBundle(args.get('bundle')!,args.get('expected-manifest')!)
  const directory=inside(storage.root,join(storage.root,'restore_plan_'+randomUUID()))
  await mkdir(directory)
  const text=rolePlan(b);await writeFile(join(directory,'role-plan.sql'),text,{flag:'wx'})
  await inspectStorage(directory)
  console.log(JSON.stringify({ok:true,command:'plan',directory,role_plan_sha256:sha(text),production_db_connected:false,production_db_writes:false}))
 }else{
  const path=inside(WORK,args.get('run-record')!)
  const r=runRecord(await jsonFile(path,args.get('expected-run-record')))
  const sourceCheck=()=>{checkedSource(REPOSITORY,r.reviewed_commit)}
  sourceCheck()
  const b=await loadBundle(r.bundle_directory,r.manifest_sha256)
  await checkedRolePlan(r.role_plan.path,r.role_plan.sha256,b,rolePlan)
  const record=await jsonFile<Record<string,unknown>>(inside(WORK,r.storage_record.path),r.storage_record.sha256)
  need(record.ok===true&&record.default_docker_data_path_confirmed_by_operator===true&&record.active_disk_binding_automatically_verified===false
   &&typeof record.docker_disk_image==='string'&&typeof record.observed_at==='string'
   &&Date.now()-Date.parse(record.observed_at)>=0&&Date.now()-Date.parse(record.observed_at)<4*60*60*1000,'RESTORE_STORAGE_RECORD_INVALID')
  const exe=join(process.env.SystemRoot??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe')
  const observed=await runProcess(exe,['-NoProfile','-NonInteractive','-File',join(TOOL,'windows','Inspect-DockerStorage.ps1'),
   '-DockerDiskImage',record.docker_disk_image,'-DefaultDockerDataPathConfirmed'],minimalEnvironment(process.env.TEMP??'C:\\Windows\\Temp'),{timeout:30000,signal:abort.signal})
  const current=JSON.parse(observed.toString('utf8').replace(/^\uFEFF/,''))
  need(current.ok===true&&current.user_sid===record.user_sid,'RESTORE_STORAGE_RECORD_INVALID')
  const result=await restore({root:storage.root,bundle:b,image:r.image,sourceCheck,signal:abort.signal,
   inspect:async path=>{await inspectStorage(path)}})
  console.log(JSON.stringify({ok:true,command:'restore',...result}))
 }
}catch(e){console.log(JSON.stringify({ok:false,code:safeCode(e),directory:e instanceof RestoreError?e.directory:undefined,manual_cleanup_required:safeCode(e)==='RESTORE_CLEANUP_REQUIRED',production_db_connected:false,production_db_writes:false}));process.exitCode=1}
finally{for(const signal of ['SIGINT','SIGTERM','SIGHUP'] as const)process.removeListener(signal,cancel)}
