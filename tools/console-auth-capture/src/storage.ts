import { lstat, open, readFile, readdir, mkdir, unlink, rename, stat } from 'node:fs/promises'
import { createReadStream } from 'node:fs'
import { createHash, randomUUID } from 'node:crypto'
import { join, resolve, dirname, relative, isAbsolute, basename } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CaptureError, requireCapture as need } from './errors.ts'
import { runProcess, minimalEnvironment } from './process.ts'
export const TOOL=resolve(fileURLToPath(new URL('..',import.meta.url)))
export const REPOSITORY=resolve(TOOL,'..','..')
export interface Storage {
  root:string; checked_path:string; volume_serial:string; free_bytes:number
  protection:string; encrypted_percentage:number; acl_verified:boolean
}
export async function inspectStorage(path?: string): Promise<Storage> {
  need(process.platform==='win32' && process.version.startsWith('v24.'),'CAPTURE_PLATFORM_UNSUPPORTED')
  try {
    const exe=join(process.env.SystemRoot??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe')
    const output=await runProcess(exe,['-NoProfile','-NonInteractive','-File',join(TOOL,'windows','Inspect-Workspace.ps1'),...(path?['-InspectPath',path]:[])],
      minimalEnvironment(process.env.TEMP??'C:\\Windows\\Temp'),{timeout:30000})
    const value=JSON.parse(output.toString('utf8').replace(/^\uFEFF/,'')) as Storage & {ok:boolean;code:string}
    if(!value.ok)throw new CaptureError(value.code)
    need(value.acl_verified && value.protection==='On' && value.encrypted_percentage===100
      && value.free_bytes>=1024**3,'CAPTURE_STORAGE_NOT_PROTECTED')
    return value
  }catch(error){if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_STORAGE_UNAVAILABLE')}
}
export async function plainPath(path: string, directory=false): Promise<void> {
  let cursor=resolve(path)
  for(;;){
    const s=await lstat(cursor)
    need(!s.isSymbolicLink(),'CAPTURE_STORAGE_LINK')
    if(cursor===resolve(path))need(directory?s.isDirectory():s.isFile()&&s.nlink===1,'CAPTURE_STORAGE_PATH_INVALID')
    const p=dirname(cursor);if(p===cursor)break;cursor=p
  }
}
export function inside(root: string,path: string): string {
  const p=resolve(path), r=relative(resolve(root),p)
  need(r!=='' && !r.startsWith('..') && !isAbsolute(r),'CAPTURE_STORAGE_PATH_INVALID')
  return p
}
export async function newJson(path: string,value: unknown): Promise<void> {
  const fd=await open(path,'wx')
  try {await fd.writeFile(JSON.stringify(value,null,2)+'\n','utf8');await fd.sync()}
  finally{await fd.close()}
}
export async function hashFile(path: string): Promise<string> {
  await plainPath(path)
  const before=await stat(path), h=createHash('sha256')
  for await (const chunk of createReadStream(path))h.update(chunk as Buffer)
  const after=await stat(path)
  need(before.size===after.size && before.mtimeMs===after.mtimeMs && after.nlink===1,'CAPTURE_FILE_CHANGED')
  return h.digest('hex')
}
export async function createStage(root: string): Promise<{stage:string;bundle:string;scratch:string;id:string;release:()=>Promise<void>}> {
  await plainPath(root,true)
  const id=randomUUID(),lock=join(root,'capture.lock')
  let fd
  try{fd=await open(lock,'wx')}catch{throw new CaptureError('CAPTURE_BUSY')}
  await fd.writeFile(JSON.stringify({pid:process.pid,id}));await fd.close()
  const stage=inside(root,join(root,'capture_'+new Date().toISOString().replace(/[:.]/g,'-')+'_'+id))
  const release=async()=>{
    try{const current=JSON.parse(await readFile(lock,'utf8'));need(current.id===id&&current.pid===process.pid,'CAPTURE_LOCK_RELEASE_FAILED');await unlink(lock)}
    catch{throw new CaptureError('CAPTURE_LOCK_RELEASE_FAILED')}
  }
  try{
    await mkdir(stage)
    const bundle=join(stage,'bundle'),scratch=join(stage,'scratch')
    await mkdir(bundle);await mkdir(scratch)
    return {stage,bundle,scratch,id,release}
  }catch(error){await release();throw error}
}
export interface Manifest {
  version:1; state:'complete'; capture_id:string; source_commit:string
  project_ref:string; schemas:string[]; files:{name:string;bytes:number;sha256:string}[]
  limitations:string[]; started_at:string; completed_at:string
}
const FILES=['schema.sql','data.dump','control-schema.sql','control-data.dump','baseline.json','roles.json','ca.pem']
export async function finalize(bundle: string, manifest: Manifest): Promise<string> {
  need(!manifest.files.some(f=>!FILES.includes(f.name)), 'CAPTURE_MANIFEST_INVALID')
  const temp=join(bundle,'manifest.pending')
  await newJson(temp,manifest)
  const expected=await hashFile(temp)
  await rename(temp,join(bundle,'manifest.json'))
  return expected
}
export async function verifyFiles(directory: string,expected: string,workspaceRoot=dirname(dirname(directory))): Promise<{files:number;manifest_sha256:string}> {
  need(/^[a-f0-9]{64}$/.test(expected),'CAPTURE_MANIFEST_HASH_INVALID')
  await plainPath(directory,true)
  const noActiveCapture=async()=>{
    try{await lstat(join(workspaceRoot,'capture.lock'));throw new CaptureError('CAPTURE_INCOMPLETE')}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error}
  }
  await noActiveCapture()
  try{await lstat(join(directory,'..','FAILED.json'));throw new CaptureError('CAPTURE_INCOMPLETE')}
  catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error}
  const path=join(directory,'manifest.json')
  await plainPath(path)
  const bytes=await readFile(path)
  need(createHash('sha256').update(bytes).digest('hex')===expected,'CAPTURE_MANIFEST_MISMATCH')
  const m=JSON.parse(bytes.toString('utf8')) as Manifest
  need(m && m.version===1 && m.state==='complete' && Array.isArray(m.schemas) && m.schemas.every(s=>['auth','backup_control','backup_control_meta'].includes(s)) && Array.isArray(m.files)
    && m.files.length>=5 && m.files.length<=7 && new Set(m.files.map(f=>f.name)).size===m.files.length,'CAPTURE_MANIFEST_INVALID')
  need(['schema.sql','data.dump','baseline.json','roles.json','ca.pem'].every(f=>m.files.some(x=>x.name===f)),'CAPTURE_MANIFEST_INVALID')
  const initialized=m.schemas.includes('backup_control')
  need(initialized===m.files.some(f=>f.name==='control-schema.sql') && initialized===m.files.some(f=>f.name==='control-data.dump'),'CAPTURE_MANIFEST_INVALID')
  const names=(await readdir(directory)).sort()
  need(names.join() === [...m.files.map(f=>f.name),'manifest.json'].sort().join(),'CAPTURE_UNEXPECTED_FILE')
  for(const f of m.files){
    need(FILES.includes(f.name) && basename(f.name)===f.name && Number.isSafeInteger(f.bytes) && f.bytes>=0 && /^[a-f0-9]{64}$/.test(f.sha256),'CAPTURE_MANIFEST_INVALID')
    const p=join(directory,f.name)
    need((await stat(p)).size===f.bytes && await hashFile(p)===f.sha256,'CAPTURE_FILE_MISMATCH')
  }
  await noActiveCapture()
  return {files:m.files.length+1,manifest_sha256:expected}
}

export async function purgeFailedStage(at:{stage:string;bundle:string;scratch:string}):Promise<{complete:boolean;removed_files:string[]}> {
  let complete=true
  const removed_files:string[]=[]
  // Only files in this invocation's exclusive stage. Never recurse or follow links.
  const scopes=[
    {directory:at.stage,names:['RECEIPT.json'],containers:['bundle','scratch'],ignored:['FAILED.json']},
    {directory:at.bundle,names:['manifest.json','manifest.pending',...FILES],containers:[],ignored:[]},
    {directory:at.scratch,names:['post-schema.sql','post-control-schema.sql'],containers:[],ignored:[]}
  ]
  for(const scope of scopes){
    try{
      need(scope.directory===at.stage||inside(at.stage,scope.directory)===scope.directory,'CAPTURE_STORAGE_PATH_INVALID')
      await plainPath(scope.directory,true)
      const names=await readdir(scope.directory)
      if(names.some(name=>![...scope.names,...scope.containers,...scope.ignored].includes(name)))complete=false
      for(const name of scope.names){
        if(!names.includes(name))continue
        const path=join(scope.directory,name)
        try{await plainPath(path);await unlink(path);removed_files.push(relative(at.stage,path).replaceAll('\\','/'))}
        catch{complete=false}
      }
    }catch{complete=false}
  }
  return {complete,removed_files}
}
