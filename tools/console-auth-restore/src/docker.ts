import {join,resolve} from 'node:path'
import {writeFile} from 'node:fs/promises'
import {randomUUID} from 'node:crypto'
import {runProcess,minimalEnvironment} from '../../console-auth-capture/src/process.ts'
import {type Image,image as validateImage,PIPE,q,lit} from './model.ts'
import {need,RestoreError} from './errors.ts'
export const DOCKER=join(process.env.LOCALAPPDATA??'C:\\Users\\fyosh\\AppData\\Local','Programs','DockerDesktop','resources','bin','docker.exe')
export const LABEL='sobae.console-auth.restore'
export const bootstrapScript=`#!/bin/sh
set -eu
umask 077
unset PGHOST PGPORT PGUSER PGDATABASE PGPASSWORD PGOPTIONS PGSERVICE PGSERVICEFILE PGPASSFILE PGSSLMODE PGSYSCONFDIR
"$1/initdb" -D /var/lib/postgresql/data --username="$3" --auth-local=trust --auth-host=reject --encoding=UTF8 --locale="$2" >/dev/null 2>&1
exec "$1/postgres" -D /var/lib/postgresql/data -c listen_addresses= -c unix_socket_directories=/var/run/postgresql -c ssl=off -c logging_collector=off -c log_statement=none -c log_min_messages=panic -c log_min_error_statement=panic
`
export type Runner=(exe:string,args:string[],env:NodeJS.ProcessEnv,options?:{signal?:AbortSignal;timeout?:number;maxOutput?:number})=>Promise<Buffer>
export function mountPath(path:string):string {
 const normalized=path.replaceAll('\\','/').replace(/^([A-Za-z]):\//,(_,drive:string)=>'/'+drive.toLowerCase()+'/')
 return normalized.replace(/^\/run\/desktop\/mnt\/host\//,'/').replace(/^\/host_mnt\//,'/').toLowerCase()
}
export interface ContainerSpec {id:string;name:string;imageId:string;image:Image;input:string;jobs:string;instance:string;manifest:string}
export function checkIdentity(c:Record<string,any>,s:ContainerSpec){
 need(c.Id===s.id&&c.Name==='/'+s.name&&c.Image===s.imageId&&c.Config?.Image===s.image.reference
  &&c.Config.Labels?.[LABEL]===s.instance&&c.Config.Labels?.[LABEL+'.manifest']===s.manifest,'RESTORE_CONTAINER_IDENTITY_MISMATCH')
}
export function checkContainer(c:Record<string,any>,s:ContainerSpec){
 checkIdentity(c,s)
 const h=c.HostConfig
 need(h&&h.NetworkMode==='none'&&!h.Privileged&&h.ReadonlyRootfs
  &&h.PidMode===''&&h.IpcMode==='private'&&h.LogConfig?.Type==='none'
  &&h.PidsLimit===128&&h.Memory===1073741824&&h.MemorySwap===1073741824
  &&h.CapDrop?.length===1&&h.CapDrop[0]==='ALL'
  &&h.SecurityOpt?.some((x:string)=>/^no-new-privileges(?::true)?$/.test(x))
  &&!h.Devices?.length&&!h.DeviceRequests?.length&&!Object.keys(h.PortBindings??{}).length
  &&c.Config.User===s.image.uid+':'+s.image.gid,'RESTORE_CONTAINER_NOT_ISOLATED')
 need(Object.keys(c.NetworkSettings?.Networks??{}).every(k=>k==='none')
  &&Object.values(c.NetworkSettings?.Ports??{}).every(v=>v===null),'RESTORE_CONTAINER_NOT_ISOLATED')
 const allowed={'/restore-input':s.input,'/restore-jobs':s.jobs}
 const binds=(c.Mounts??[]).filter((m:any)=>m.Type==='bind')
 need(binds.length===2&&(c.Mounts??[]).every((m:any)=>m.Type==='bind'||m.Type==='tmpfs'),'RESTORE_CONTAINER_MOUNT_INVALID')
 for(const m of binds)need(m.Destination in allowed&&!m.RW&&mountPath(m.Source)===mountPath(allowed[m.Destination as keyof typeof allowed]),'RESTORE_CONTAINER_MOUNT_INVALID')
 need(Object.keys(h.Tmpfs??{}).sort().join()==='/tmp,/var/lib/postgresql/data,/var/run/postgresql','RESTORE_CONTAINER_MOUNT_INVALID')
}
export class DockerTarget{
 readonly instance=randomUUID()
 readonly name='console-auth-restore-'+this.instance
 id:string|undefined
 imageId=''
 creationUnknown=false
 private source:Image|undefined
 private actor=''
 private prefix:string[]
 constructor(readonly stage:string,readonly manifest:string,readonly signal?:AbortSignal,readonly run:Runner=runProcess){
  this.prefix=['--host',PIPE,'--config',join(stage,'docker-config')]
 }
 private async call(args:string[],cleanup=false,output=16*1024*1024){
  try{return await this.run(DOCKER,[...this.prefix,...args],minimalEnvironment(join(this.stage,'temp')),
   {signal:cleanup?undefined:this.signal,timeout:cleanup?30000:120000,maxOutput:output})}
  catch{throw new RestoreError(cleanup?'RESTORE_CLEANUP_REQUIRED':this.signal?.aborted?'RESTORE_CANCELLED':'RESTORE_PROCESS_FAILED')}
 }
 async raw(args:string[]){need(!!this.id,'RESTORE_TARGET_NOT_STARTED');await this.attest();return this.call(['exec',this.id!,'/usr/bin/env','-i','PATH=/usr/bin:/bin','HOME=/nonexistent',...args])}
 async inspect(){need(!!this.id,'RESTORE_TARGET_NOT_STARTED');return JSON.parse((await this.call(['inspect',this.id!])).toString())[0]}
 async attest(){need(!!this.id&&!!this.source,'RESTORE_TARGET_NOT_STARTED');checkContainer(await this.inspect(),this.spec())}
 private spec():ContainerSpec{return {id:this.id!,name:this.name,imageId:this.imageId,image:this.source!,input:join(this.stage,'input'),jobs:join(this.stage,'jobs'),instance:this.instance,manifest:this.manifest}}
 async start(requested:Image,locale:string,actor:string){
  const image=validateImage(requested)
  need(/^[A-Za-z0-9_.@-]+$/.test(locale)&&!actor.includes('\0'),'RESTORE_TARGET_CONFIGURATION_INVALID')
  this.source=image;this.actor=actor
  const info=JSON.parse((await this.call(['image','inspect',image.reference])).toString())[0]
  need(/^[a-f0-9]{64}$/.test(String(info.Id).replace(/^sha256:/,''))&&info.Os==='linux'&&info.Architecture==='amd64'
   &&Object.keys(info.Config?.Volumes??{}).every(p=>p==='/var/lib/postgresql/data'),'RESTORE_IMAGE_INVALID')
  this.imageId=info.Id
  const uid=image.uid+',gid='+image.gid
  const args=['create','--name',this.name,'--label',LABEL+'='+this.instance,'--label',LABEL+'.manifest='+this.manifest,
   '--network','none','--read-only','--no-healthcheck','--cap-drop','ALL','--security-opt','no-new-privileges:true',
   '--ipc','private','--pids-limit','128','--memory','1g','--memory-swap','1g','--log-driver','none','--user',image.uid+':'+image.gid,
   '--tmpfs','/var/lib/postgresql/data:rw,noexec,nosuid,size=512m,mode=0700,uid='+uid,
   '--tmpfs','/var/run/postgresql:rw,noexec,nosuid,size=16m,mode=0700,uid='+uid,
   '--tmpfs','/tmp:rw,noexec,nosuid,size=64m,mode=1777',
   '--mount','type=bind,source='+resolve(this.stage,'input')+',target=/restore-input,readonly',
   '--mount','type=bind,source='+resolve(this.stage,'jobs')+',target=/restore-jobs,readonly',
   '--env','PGHOST=/var/run/postgresql','--env','PGPORT=5432','--env','PGDATABASE=postgres','--env','PGUSER='+actor,'--env','PGOPTIONS=','--env','PGSERVICE=','--env','PGSERVICEFILE=/dev/null','--env','PGPASSFILE=/dev/null','--env','PGPASSWORD=','--env','PGSSLMODE=disable','--env','HOME=/nonexistent',
   '--entrypoint','/bin/sh',image.reference,'/restore-jobs/bootstrap.sh',image.bin,locale,actor]
  this.creationUnknown=true
  const output=(await this.call(args)).toString().trim()
  need(/^[a-f0-9]{64}$/.test(output),'RESTORE_CONTAINER_IDENTITY_MISMATCH')
  this.id=output;this.creationUnknown=false
  await this.attest()
  await this.call(['start',this.id])
  let ready=false
  for(let i=0;i<80;i++){
   need(!this.signal?.aborted,'RESTORE_CANCELLED')
   try{
    const r=await this.call(['exec',this.id,'/usr/bin/env','-i','PATH=/usr/bin:/bin','HOME=/nonexistent',image.bin+'/pg_isready','-h','/var/run/postgresql','-U',actor,'-d','postgres','-q'])
    ready=r.length===0;if(ready)break
   }catch{await new Promise(r=>setTimeout(r,250))}
  }
  need(ready,'RESTORE_DATABASE_NOT_READY')
  await this.attest()
 }
 private psql(){return [this.source!.bin+'/psql','-X','--no-password','-q','-A','-t','-v','ON_ERROR_STOP=1','-h','/var/run/postgresql','-U',this.actor,'-d','postgres']}
 async sql(script:string){
  const file='query-'+randomUUID()+'.sql'
  await writeFile(join(this.stage,'jobs',file),script,{flag:'wx'})
  return this.raw([...this.psql(),'-f','/restore-jobs/'+file])
 }
 // Only restore writers override the session default; persistent role/DB settings stay intact.
 private writeClient(args:string[]){return this.raw(['/usr/bin/env','PGOPTIONS=-c default_transaction_read_only=off',...args])}
 async file(name:string,transaction=true){
  need(['schema.sql','role-plan.sql'].includes(name),'RESTORE_FILE_ARGUMENT_INVALID')
  return this.writeClient([...this.psql(),...(transaction?['--single-transaction']:[]),'-f',(name==='schema.sql'?'/restore-input/':'/restore-jobs/')+name])
 }
 async data(){
  return this.writeClient([this.source!.bin+'/pg_restore','--no-password','--exit-on-error','--single-transaction',
   '-h','/var/run/postgresql','-U',this.actor,'--dbname=postgres','/restore-input/data.dump'])
 }
 async schema(){
  await this.raw([this.source!.bin+'/pg_dump','--no-password','--schema-only','--exclude-schema=backup_control',
   '-h','/var/run/postgresql','-U',this.actor,'--dbname=postgres','--file=/tmp/post-schema.sql'])
  return this.raw(['/bin/cat','/tmp/post-schema.sql'])
 }
 async stop():Promise<boolean>{
  // A timed-out/unknown create keeps the lock even after best-effort cleanup.
  try{
   if(!this.id){
    if(!this.creationUnknown)return true
    const ids=(await this.call(['ps','-a','--no-trunc','--filter','name=^/'+this.name+'$','--filter','label='+LABEL+'='+this.instance,'--format','{{.ID}}'],true)).toString().trim()
    if(!/^[a-f0-9]{64}$/.test(ids))return false
    this.id=ids
   }
   const c=JSON.parse((await this.call(['inspect',this.id],true)).toString())[0]
   checkIdentity(c,this.spec())
   await this.call(['rm','--force',this.id],true)
   const ids=(await this.call(['ps','-a','--no-trunc','--filter','id='+this.id,'--format','{{.ID}}'],true)).toString().trim()
   return ids===''&&!this.creationUnknown
  }catch{return false}
 }
}
export const expectedAclSql=(acl:string|null,owner:string)=>acl===null?"acldefault('d',(SELECT oid FROM pg_roles WHERE rolname="+lit(owner)+'))':lit(acl)+'::aclitem[]'
export const tableSql=(schema:string,name:string)=>q(schema)+'.'+q(name)
