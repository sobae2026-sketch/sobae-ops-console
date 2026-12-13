import {mkdir,copyFile,writeFile,open,unlink,readFile} from 'node:fs/promises'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'
import {constants as fsConstants} from 'node:fs'
import {verifyFiles,newJson} from '../../console-auth-capture/src/storage.ts'
import {type Bundle,type Image,image as validateImage,sha,normalizeDdl,loadBundle} from './model.ts'
import {rolePlan,bootstrap,checkLibraryImage} from './roles.ts'
import {compatibilitySql,validationSql,parseSections,checkCompatibility,compare} from './queries.ts'
import {DockerTarget,bootstrapScript} from './docker.ts'
import {need,safeCode,RestoreError} from './errors.ts'
export interface Dependencies {
 root:string;bundle:Bundle;image:Image;signal?:AbortSignal
 inspect:(path:string)=>Promise<void>;sourceCheck:()=>void
 makeTarget?:(stage:string,manifest:string,signal?:AbortSignal)=>DockerTarget
}
export async function restore(d:Dependencies):Promise<Record<string,unknown>>{
 const selectedImage=validateImage(d.image)
 d.sourceCheck();await d.inspect(d.root)
 const lock=join(d.root,'restore.lock'),instance=randomUUID()
 let lockFd
 try{lockFd=await open(lock,'wx')}catch{throw new RestoreError('RESTORE_BUSY')}
 await lockFd.writeFile(JSON.stringify({pid:process.pid,instance}));await lockFd.close()
 const stage=join(d.root,'restore_'+new Date().toISOString().replace(/[:.]/g,'-')+'_'+instance)
 const release=async()=>{
  const value=JSON.parse(await readFile(lock,'utf8'))
  need(value.instance===instance&&value.pid===process.pid,'RESTORE_LOCK_RELEASE_FAILED')
  await unlink(lock)
 }
 let target:DockerTarget|undefined,cleaned=false
 try{
  await mkdir(stage)
  for(const name of ['input','jobs','docker-config','temp'])await mkdir(join(stage,name))
  for(const name of d.bundle.files)await copyFile(join(d.bundle.directory,name),join(stage,'input',name),fsConstants.COPYFILE_EXCL)
  await verifyFiles(join(stage,'input'),d.bundle.expected,d.root)
  const b=await loadBundle(join(stage,'input'),d.bundle.expected,d.root)
  const plan=rolePlan(b)
  checkLibraryImage(b,selectedImage)
  await writeFile(join(stage,'jobs','role-plan.sql'),plan,{flag:'wx'})
  await writeFile(join(stage,'jobs','bootstrap.sh'),bootstrapScript,{flag:'wx'})
  await d.inspect(stage);d.sourceCheck()
  target=(d.makeTarget??((s,m,signal)=>new DockerTarget(s,m,signal)))(stage,b.expected,d.signal)
  await target.start(selectedImage,b.baseline.inventory.database[0].datcollate,bootstrap(b.roles))
  checkCompatibility(b,parseSections(await target.sql(compatibilitySql())))
  await verifyFiles(join(stage,'input'),b.expected,d.root);d.sourceCheck()
  need(!d.signal?.aborted,'RESTORE_CANCELLED')
  await target.file('role-plan.sql')
  await target.file('schema.sql')
  await target.data()
  compare(b,parseSections(await target.sql(validationSql(b))))
  need(normalizeDdl((await target.schema()).toString('utf8'))===normalizeDdl(b.schema),'RESTORE_SCHEMA_MISMATCH')
  await verifyFiles(join(stage,'input'),b.expected,d.root)
  await target.attest();d.sourceCheck()
  need(!d.signal?.aborted,'RESTORE_CANCELLED')
  cleaned=await target.stop()
  need(cleaned,'RESTORE_CLEANUP_REQUIRED')
  await d.inspect(stage);d.sourceCheck()
  const result={version:1,state:'database-verified',source_manifest_sha256:b.expected,role_plan_sha256:sha(plan),
   container_id:target.id,container_removed:true,image:selectedImage.reference,tables:b.baseline.data.length,
   data:'match',sequences:'match',schema:'match',roles:'match',database_acl:'match',
   auth_login_verified:false,totp_verified:false,recovery_verified_changed:false,production_db_connected:false,production_db_writes:false}
  await newJson(join(stage,'RESULT.json'),result)
  await d.inspect(stage)
  await release()
  return {directory:stage,...result}
 }catch(e){
  cleaned=cleaned||(target?await target.stop():true)
  // No recursive deletion: source and copied input stay protected for investigation.
  let lockReleased=false
  if(cleaned){try{await release();lockReleased=true}catch{}}
  const failure={state:'failed',code:cleaned&&lockReleased?safeCode(e):'RESTORE_CLEANUP_REQUIRED',container_id:target?.id??null,container_name:target?.name??null,
   container_removed:cleaned,manual_cleanup_required:!cleaned||!lockReleased,production_db_connected:false,production_db_writes:false}
  await unlink(join(stage,'RESULT.json')).catch(()=>{})
  await newJson(join(stage,'FAILED.json'),failure).catch(()=>{})
  throw new RestoreError(failure.code,stage)
 }
}
