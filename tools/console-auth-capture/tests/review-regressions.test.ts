import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile,writeFile,mkdir,mkdtemp,rm,lstat,link } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join,resolve,basename,sep,isAbsolute } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { safeEnvironment,gitEnvironment,consumeConnectionUrl,checkedConnection,checkedCa,sha256,GIT } from '../src/config.ts'
import { runtimeProvenance } from '../src/provenance.ts'
import { runProcess,minimalEnvironment } from '../src/process.ts'
import { createStage,purgeFailedStage,REPOSITORY,verifyFiles,hashFile,newJson,finalize,type Manifest } from '../src/storage.ts'
import { safeCode } from '../src/errors.ts'
async function temporary(t:{after:(fn:()=>Promise<void>)=>void}) {
  const dir=await mkdtemp(join(tmpdir(),'sobae-capture-review-'))
  t.after(async()=>{
    const absolute=resolve(dir)
    assert.ok(absolute.startsWith(resolve(tmpdir())+sep)&&basename(absolute).startsWith('sobae-capture-review-'))
    assert.ok(!(await lstat(absolute)).isSymbolicLink())
    await rm(absolute,{recursive:true,force:true})
  })
  return dir
}
test('M1: every GIT environment override is refused, including mixed case and empty values',()=>{
  for(const name of ['GIT_DIR','GIT_WORK_TREE','GIT_INDEX_FILE','GIT_CONFIG_COUNT','GIT_CONFIG_GLOBAL','git_dir']){
    assert.throws(()=>safeEnvironment({[name]:''}),(e:unknown)=>safeCode(e)==='CAPTURE_UNSAFE_ENVIRONMENT')
  }
})
test('M1: the actual child sees no DB URL, password, inherited Git redirect or Node override',async()=>{
  const env=gitEnvironment({PATH:process.env.PATH,SystemRoot:process.env.SystemRoot,TEMP:tmpdir(),
    CONSOLE_AUTH_CAPTURE_DATABASE_URL:'SYNTHETIC_URL_SECRET',PGPASSWORD:'SYNTHETIC_PASSWORD',
    GIT_DIR:'SYNTHETIC_REDIRECT',GIT_WORK_TREE:'SYNTHETIC_REDIRECT',NODE_OPTIONS:'--inspect',SECRET_CANARY:'value'})
  const result=await runProcess(process.execPath,['-e',"console.log(JSON.stringify({url:!!process.env.CONSOLE_AUTH_CAPTURE_DATABASE_URL,password:!!process.env.PGPASSWORD,redirect:!!process.env.GIT_DIR,worktree:!!process.env.GIT_WORK_TREE,node:!!process.env.NODE_OPTIONS,canary:!!process.env.SECRET_CANARY,global:process.env.GIT_CONFIG_GLOBAL}))"],env)
  assert.deepEqual(JSON.parse(result.toString()),{url:false,password:false,redirect:false,worktree:false,node:false,canary:false,global:'NUL'})
  assert.ok(isAbsolute(GIT))
  assert.match((await runProcess(GIT,['--version'],env)).toString(),/^git version /)
})
test('M1: URL is removed from the Node environment before validation, even when invalid',()=>{
  const env={CONSOLE_AUTH_CAPTURE_DATABASE_URL:'SYNTHETIC_INVALID_URL'}
  const url=consumeConnectionUrl(env)
  assert.equal(url,'SYNTHETIC_INVALID_URL')
  assert.equal(env.CONSOLE_AUTH_CAPTURE_DATABASE_URL,undefined)
  assert.throws(()=>checkedConnection(url,'',{} as never))
})
test('L7: CA hash binds exact bytes, and malformed UTF-8 is rejected',async()=>{
  const ca=await readFile(new URL('./fixtures/public-ca.crt',import.meta.url))
  assert.equal(checkedCa(ca,sha256(ca)),ca.toString('utf8'))
  const crlf=Buffer.from(ca.toString().replace(/\r?\n/g,'\r\n'))
  assert.throws(()=>checkedCa(crlf,sha256(ca)),(e:unknown)=>safeCode(e)==='CAPTURE_CA_MISMATCH')
  const invalid=Buffer.concat([ca,Buffer.from([0xff])])
  assert.throws(()=>checkedCa(invalid,sha256(invalid)),(e:unknown)=>safeCode(e)==='CAPTURE_CA_INVALID')
})
test('L4: runtime provenance records actual dependency versions and all four lock hashes',()=>{
  const p=runtimeProvenance(REPOSITORY)
  assert.equal(p.node_version,process.version)
  assert.equal(p.projects.length,4)
  const own=p.projects.find(p=>p.path==='tools/console-auth-capture')!
  assert.equal(own.installed.postgres,'3.4.9')
  assert.equal(own.installed.tsx,'4.23.0')
  for(const project of p.projects)assert.match(project.lock_sha256,/^[a-f0-9]{64}$/)
})
test('L4: installed version disagreement fails closed without raw diagnostics',async t=>{
  const root=await temporary(t),backend=join(root,'backend')
  await mkdir(join(backend,'node_modules','fixture'),{recursive:true})
  await writeFile(join(backend,'package.json'),JSON.stringify({dependencies:{fixture:'1.0.0'}}))
  await writeFile(join(backend,'package-lock.json'),JSON.stringify({packages:{'node_modules/fixture':{version:'1.0.0'}}}))
  await writeFile(join(backend,'node_modules','fixture','package.json'),JSON.stringify({version:'2.0.0'}))
  assert.throws(()=>runtimeProvenance(root),(e:unknown)=>safeCode(e)==='CAPTURE_DEPENDENCY_VERSION_MISMATCH')
})
for(const mode of ['timeout','cancel','output-limit'] as const)test('L1: '+mode+' waits for OS child closure',async t=>{
  const root=await temporary(t),pidPath=join(root,'child.pid'),abort=new AbortController()
  const script="require('node:fs').writeFileSync(process.argv[1],String(process.pid));process.stdout.write("+(mode==='output-limit'?"'x'.repeat(1024)":"'ready'")+");setInterval(()=>{},1000)"
  const promise=runProcess(process.execPath,['-e',script,pidPath],minimalEnvironment(root),
    {signal:abort.signal,timeout:mode==='timeout'?1000:10000,maxOutput:mode==='output-limit'?64:1024})
  if(mode==='cancel'){
    for(let i=0;i<200;i++){try{await lstat(pidPath);break}catch{await delay(10)}}
    abort.abort()
  }
  const code=mode==='timeout'?'CAPTURE_PROCESS_TIMEOUT':mode==='cancel'?'CAPTURE_CANCELLED':'CAPTURE_PROCESS_OUTPUT_LIMIT'
  await assert.rejects(()=>promise,(e:unknown)=>safeCode(e)===code)
  const pid=Number(await readFile(pidPath,'utf8'))
  assert.ok(Number.isSafeInteger(pid)&&pid>0)
  assert.throws(()=>process.kill(pid,0),(e:unknown)=>(e as NodeJS.ErrnoException).code==='ESRCH')
})
test('L1: pre-cancelled work never spawns a child',async t=>{
  const root=await temporary(t),pidPath=join(root,'never.pid'),abort=new AbortController();abort.abort()
  await assert.rejects(()=>runProcess(process.execPath,['-e',"require('node:fs').writeFileSync(process.argv[1],'started')",pidPath],minimalEnvironment(root),{signal:abort.signal}),
    (e:unknown)=>safeCode(e)==='CAPTURE_CANCELLED')
  await assert.rejects(()=>lstat(pidPath))
})
test('M3: failure cleanup removes only this generation files, including partial manifest and receipt',async t=>{
  const root=await temporary(t),at=await createStage(root)
  const previous=join(root,'previous.dump');await writeFile(previous,'KEEP_PREVIOUS')
  for(const name of ['data.dump','control-data.dump','roles.json','baseline.json','schema.sql','manifest.pending'])await writeFile(join(at.bundle,name),'SYNTHETIC_SECRET')
  await writeFile(join(at.scratch,'post-schema.sql'),'SYNTHETIC_DDL')
  await writeFile(join(at.stage,'RECEIPT.json'),'SYNTHETIC_RECEIPT')
  const result=await purgeFailedStage(at)
  assert.equal(result.complete,true)
  assert.equal((await readFile(previous)).toString(),'KEEP_PREVIOUS')
  await assert.rejects(()=>lstat(join(at.bundle,'data.dump')))
  await assert.rejects(()=>lstat(join(at.stage,'RECEIPT.json')))
  await at.release()
})
test('M3: unknown files and hardlinks require manual cleanup; unrelated targets are preserved',async t=>{
  const root=await temporary(t),at=await createStage(root),outside=join(root,'keep.txt')
  await writeFile(outside,'KEEP_OUTSIDE')
  await link(outside,join(at.bundle,'data.dump'))
  await writeFile(join(at.bundle,'unexpected.txt'),'KEEP_UNKNOWN')
  const result=await purgeFailedStage(at)
  assert.equal(result.complete,false)
  assert.equal(await readFile(outside,'utf8'),'KEEP_OUTSIDE')
  assert.equal(await readFile(join(at.bundle,'unexpected.txt'),'utf8'),'KEEP_UNKNOWN')
  await lstat(join(root,'capture.lock'))
  await at.release()
})
test('L2/L3: a failed generation cannot verify even when a matching complete manifest remains',async t=>{
  const root=await temporary(t),bundle=join(root,'bundle');await mkdir(bundle)
  await newJson(join(bundle,'manifest.json'),{version:1,state:'complete',schemas:['auth'],files:[]})
  const hash=await hashFile(join(bundle,'manifest.json'))
  await newJson(join(root,'FAILED.json'),{ok:false})
  await assert.rejects(()=>verifyFiles(bundle,hash),(e:unknown)=>safeCode(e)==='CAPTURE_INCOMPLETE')
})

test('L5: Windows helper checks nested files ACL as well as directory ACL',async t=>{
  const root=await temporary(t)
  const script=String.raw`
$ErrorActionPreference='Stop'
$null = . 'HELPER_PATH'
$dir='TEST_ROOT'
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$allowed=@($sid.Value,'S-1-5-18','S-1-5-32-544')
$a=Get-Acl -LiteralPath $dir
$a.SetAccessRuleProtection($true,$false)
foreach($rule in @($a.Access)){$a.RemoveAccessRuleSpecific($rule)}
$a.SetOwner($sid)
foreach($id in $allowed){
 $r=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($id),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
 $a.AddAccessRule($r)
}
Set-Acl -LiteralPath $dir -AclObject $a
$nested=Join-Path $dir 'nested'
[void](New-Item -ItemType Directory -Path $nested)
$file=Join-Path $nested 'synthetic.txt'
[IO.File]::WriteAllText($file,'synthetic')
Assert-PrivateRoot $dir $sid.Value $allowed
try{Assert-PrivateRoot $dir 'S-1-5-18' $allowed;throw 'EXPECTED_OWNER_REJECTION'}
catch{if($_.Exception.Message -cne 'CAPTURE_STORAGE_ACL'){throw}}
Assert-PrivateTree $dir $allowed
$a=Get-Acl -LiteralPath $file
$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
Set-Acl -LiteralPath $file -AclObject $a
try{Assert-PrivateTree $dir $allowed;throw 'EXPECTED_REJECTION'}
catch{if($_.Exception.Message -cne 'CAPTURE_STORAGE_ACL'){throw}}
[Console]::WriteLine('FILE_ACL_REJECTED')
`
  const content=script.replace('HELPER_PATH',join(REPOSITORY,'tools','console-auth-capture','windows','Inspect-Workspace.ps1').replaceAll("'","''")).replace('TEST_ROOT',root.replaceAll("'","''"))
  const file=join(root,'acl-check.ps1');await writeFile(file,content)
  const output=await runProcess('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',['-NoProfile','-NonInteractive','-File',file],minimalEnvironment(root),{timeout:30000})
  assert.match(output.toString().trim(),/(?:^|\r?\n)FILE_ACL_REJECTED$/)
})

test('Windows wrapper starts tsx through a file URL and reaches CLI guards without a DB connection',async()=>{
  const ps='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  const wrapper=join(REPOSITORY,'tools','console-auth-capture','Run.ps1')
  const command="& '"+ps+"' -NoProfile -NonInteractive -File '"+wrapper+"' -Command preflight -TargetRecord x -CaFile y -FreezeRecord z; if($LASTEXITCODE -ne 1){throw 'EXPECTED_GUARD_FAILURE'}; exit 0"
  const output=await runProcess(ps,['-NoProfile','-NonInteractive','-Command',command],minimalEnvironment(tmpdir()),{timeout:30000})
  const lines=output.toString().trim().split(/\r?\n/).map(line=>JSON.parse(line))
  assert.equal(lines[0].code,'CAPTURE_INPUT_IN_REPOSITORY')
  assert.equal(lines[1].code,'CAPTURE_WRAPPER_STOP')
})

test('M1: actual Git clean gate rejects a dirty local fixture under a sanitized parent environment',async t=>{
  const root=await temporary(t),fixture=join(root,'repository'),env=minimalEnvironment(root)
  await runProcess(GIT,['clone','--local','--shared','--no-checkout','--quiet',REPOSITORY,fixture],env)
  const head=(await runProcess(GIT,['-C',fixture,'rev-parse','HEAD'],env)).toString().trim()
  const source=new URL('../src/config.ts',import.meta.url).href
  const loader=new URL('../node_modules/tsx/dist/loader.mjs',import.meta.url).href
  const script='import {checkedSource} from '+JSON.stringify(source)+';try{checkedSource('+JSON.stringify(fixture)+','+JSON.stringify(head)+');console.log("UNEXPECTED_SUCCESS")}catch(e){console.log(e.code)}'
  const output=await runProcess(process.execPath,['--import',loader,'--input-type=module','-e',script],env)
  assert.equal(output.toString().trim(),'CAPTURE_SOURCE_NOT_CLEAN')
})

async function gitFixture(t:{after:(fn:()=>Promise<void>)=>void}){
  const root=await temporary(t),repository=join(root,'repository'),env=minimalEnvironment(root)
  const git=async(args:string[])=>(await runProcess(GIT,['-C',repository,...args],gitEnvironment(env))).toString().trim()
  await runProcess(GIT,['clone','--local','--shared','--quiet',REPOSITORY,repository],gitEnvironment(env))
  const head=await git(['rev-parse','HEAD'])
  const check=async()=>{
    const source=new URL('../src/config.ts',import.meta.url).href
    const loader=new URL('../node_modules/tsx/dist/loader.mjs',import.meta.url).href
    const script='import {checkedSource} from '+JSON.stringify(source)+';try{checkedSource('+JSON.stringify(repository)+','+JSON.stringify(head)+');console.log("UNEXPECTED_SUCCESS")}catch(e){console.log(e.code)}'
    return (await runProcess(process.execPath,['--import',loader,'--input-type=module','-e',script],env)).toString().trim()
  }
  return {root,repository,env,git,check}
}
for(const flag of ['assume-unchanged','skip-worktree'])test('N4: '+flag+' cannot hide modified tracked source',async t=>{
  const f=await gitFixture(t)
  await f.git(['update-index','--'+flag,'README.md'])
  await writeFile(join(f.repository,'README.md'),'SYNTHETIC_CHANGED_SOURCE')
  assert.equal(await f.git(['status','--porcelain','--untracked-files=all']),'')
  assert.equal(await f.check(),'CAPTURE_SOURCE_INDEX_FLAGS')
})
test('N4: info/exclude cannot hide an untracked source file',async t=>{
  const f=await gitFixture(t)
  await writeFile(join(f.repository,'.git','info','exclude'),'/hidden.txt\n')
  await writeFile(join(f.repository,'hidden.txt'),'SYNTHETIC_SOURCE')
  assert.equal(await f.git(['status','--porcelain','--untracked-files=all']),'')
  assert.equal(await f.check(),'CAPTURE_SOURCE_NOT_CLEAN')
})
test('N4: local fsmonitor hook is not executed by source checks',async t=>{
  const f=await gitFixture(t),hook=join(f.root,'monitor'),canary=join(f.root,'monitor-ran')
  await writeFile(hook,"#!/bin/sh\nprintf ran > '"+canary.replaceAll('\\','/')+"'\nprintf '\\0'\n",{mode:0o700})
  await f.git(['config','core.fsmonitor',hook.replaceAll('\\','/')])
  await writeFile(join(f.repository,'README.md'),'SYNTHETIC_CHANGED_SOURCE')
  assert.equal(await f.check(),'CAPTURE_SOURCE_NOT_CLEAN')
  await assert.rejects(()=>lstat(canary),(e:unknown)=>(e as NodeJS.ErrnoException).code==='ENOENT')
})
test('N4: local core.worktree cannot redirect the source check',async t=>{
  const f=await gitFixture(t),other=join(f.root,'other')
  await runProcess(GIT,['clone','--local','--shared','--quiet',REPOSITORY,other],gitEnvironment(f.env))
  await f.git(['config','core.worktree',other])
  await writeFile(join(f.repository,'README.md'),'SYNTHETIC_CHANGED_SOURCE')
  assert.equal(await f.git(['status','--porcelain','--untracked-files=all']),'')
  assert.equal(await f.check(),'CAPTURE_SOURCE_NOT_CLEAN')
})
test('N3: retained lock rejects a complete bundle even when FAILED cannot be written',async t=>{
  const root=await temporary(t),at=await createStage(root),entries=[]
  for(const name of ['schema.sql','data.dump','baseline.json','roles.json','ca.pem']){
    const path=join(at.bundle,name);await writeFile(path,'synthetic '+name)
    entries.push({name,bytes:(await readFile(path)).length,sha256:await hashFile(path)})
  }
  const manifest:Manifest={version:1,state:'complete',capture_id:at.id,source_commit:'a'.repeat(40),project_ref:'synthetic',
    schemas:['auth'],files:entries,limitations:[],started_at:'synthetic',completed_at:'synthetic'}
  const hash=await finalize(at.bundle,manifest)
  await assert.rejects(()=>lstat(join(at.stage,'FAILED.json')))
  await assert.rejects(()=>verifyFiles(at.bundle,hash,root),(e:unknown)=>safeCode(e)==='CAPTURE_INCOMPLETE')
  await at.release()
  assert.equal((await verifyFiles(at.bundle,hash,root)).files,6)
})
