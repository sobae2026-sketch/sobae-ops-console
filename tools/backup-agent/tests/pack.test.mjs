import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,mkdir,writeFile,readFile,readdir} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {createHash} from 'node:crypto'
import {spawnSync} from 'node:child_process'
const names=['backup.dump','source-baseline.json','BACKUP_RECORD.json','D_OBSERVATION.json','backup-procedure.md','recovery-procedure.md','backup-recovery-inventory.md','backup-operations.md','RECOVERY_README.txt']
const sha=x=>createHash('sha256').update(x).digest('hex')
const ps=join(process.env.WINDIR??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe')
const command=fileURLToPath(new URL('../windows/pack-command.ps1',import.meta.url)),mutate=fileURLToPath(new URL('./pack-mutate.ps1',import.meta.url))
const invoke=args=>{const r=spawnSync(ps,['-NoProfile','-File',command,...args],{encoding:'utf8',windowsHide:true,timeout:60000});let body;try{body=JSON.parse(r.stdout.trim())}catch{throw new Error('PACK_JSON_MISSING:'+r.stdout.slice(0,120))}return {code:r.status,body}}
const root=await mkdtemp(join(tmpdir(),'sobae-pack-')),run=join(root,'capture'),output=join(root,'output')
await mkdir(join(run,'database'),{recursive:true});await mkdir(join(run,'attachments'));await mkdir(output)
const dump=Buffer.from('synthetic database fixture '+Array.from({length:300},(_,i)=>i).join(','))
const baseline=JSON.stringify({backup_sha256:sha(dump)})
const bodies={
 'backup.dump':dump,'source-baseline.json':Buffer.from(baseline),
 'BACKUP_RECORD.json':Buffer.from(JSON.stringify({database_capture_verified:true,runner_commit:'a'.repeat(40),backup_sha256:sha(dump),baseline_sha256:sha(baseline)})),
 ...Object.fromEntries(names.slice(3).map(n=>[n,Buffer.from('synthetic fixture '+n)]))
}
const rows=[]
for(const name of names){const p=join(run,['backup.dump','source-baseline.json'].includes(name)?'database':'attachments',name);await writeFile(p,bodies[name]);rows.push({name,source_path:p,bytes:bodies[name].length,sha256:sha(bodies[name])})}
const manifest=JSON.stringify({kind:'SOB_AE_ROUTINE_ATTACHMENTS_V2',reason:'Weekly',change_id:null,files:rows})
await writeFile(join(run,'EXPECTED_ATTACHMENTS.json'),manifest)
await writeFile(join(run,'OWNER.json'),JSON.stringify({kind:'sobae-backup-ops',directory:run}))
await writeFile(join(run,'RESULT.json'),JSON.stringify({kind:'SOB_AE_CAPTURE_RESULT_V2',reason:'Weekly',change_id:null,database_capture_verified:true,recovery_verified:false,run_directory:run,manifest_sha256:sha(manifest)}))
const pack=join(output,'backup.sobae-backup')
let hash
test('create one pack from the legacy nine-file set',()=>{const r=invoke(['-Mode','Create','-RunDirectory',run,'-PackPath',pack]);assert.equal(r.code,0);assert.equal(r.body.ok,true);assert.equal(r.body.files,9);assert.equal(r.body.recovery_verified,false);hash=r.body.pack_sha256})
test('verify and extract all nine unchanged',async()=>{const extract=join(root,'extract');await mkdir(extract);const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',extract]);assert.equal(r.code,0);assert.equal((await readdir(extract)).length,9);for(const name of names)assert.equal(sha(await readFile(join(extract,name))),sha(bodies[name]))})
test('outer hash mismatch is rejected',()=>{const r=invoke(['-Mode','Verify','-PackPath',pack,'-ExpectedPackSha256','0'.repeat(64),'-ExpectedManifestSha256',sha(manifest)]);assert.equal(r.code,1);assert.equal(r.body.code,'PACK_HASH_MISMATCH')})
test('missing trusted expectations are rejected',()=>{const r=invoke(['-Mode','Verify','-PackPath',pack]);assert.equal(r.code,1);assert.equal(r.body.code,'PACK_EXPECTATION_REQUIRED')})
for(const mutation of ['missing','extra','duplicate','traversal','absolute','link','content','bomb','manifest_invalid','manifest_source','manifest_size']){
 test('reject malformed archive: '+mutation,async()=>{const dest=join(output,mutation+'.sobae-backup');const r=spawnSync(ps,['-NoProfile','-File',mutate,'-Source',pack,'-Destination',dest,'-Mutation',mutation],{encoding:'utf8',windowsHide:true,timeout:60000});assert.equal(r.status,0);const v=invoke(['-Mode','Verify','-PackPath',dest,'-ExpectedPackSha256',sha(await readFile(dest)),'-ExpectedManifestSha256',sha(manifest)]);assert.equal(v.code,1);assert.equal(v.body.ok,false)})
}
test('nonempty extraction directory is not overwritten',()=>{const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',join(root,'extract')]);assert.equal(r.code,1);assert.equal(r.body.code,'PACK_DESTINATION_NOT_EMPTY')})
test('pack output cannot overwrite existing file',()=>{const r=invoke(['-Mode','Create','-RunDirectory',run,'-PackPath',pack]);assert.equal(r.code,1)})
test('changed source is refused',async()=>{await writeFile(join(run,'database','backup.dump'),'changed source');const r=invoke(['-Mode','Create','-RunDirectory',run,'-PackPath',join(output,'changed-source.sobae-backup')]);assert.equal(r.code,1);assert.equal(r.body.code,'PACK_SOURCE_CHANGED')})
console.log('SYNTHETIC_PACK_FIXTURES '+root)

test('M3 explicit resume accepts already verified extracted files',async()=>{
 const dest=join(root,'resume-valid');await mkdir(dest);await writeFile(join(dest,names[0]),bodies[names[0]])
 const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',dest,'-ResumeExtraction'])
 assert.equal(r.code,0);assert.equal((await readdir(dest)).length,9)
 for(const name of names)assert.equal(sha(await readFile(join(dest,name))),sha(bodies[name]))
})
test('M3 resume refuses mismatched files without overwriting',async()=>{
 const dest=join(root,'resume-wrong');await mkdir(dest);await writeFile(join(dest,names[0]),'unexpected existing data')
 const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',dest,'-ResumeExtraction'])
 assert.equal(r.code,1);assert.equal(r.body.code,'PACK_RESUME_CONTENT_MISMATCH');assert.equal(await readFile(join(dest,names[0]),'utf8'),'unexpected existing data')
})
test('M3 resume refuses unexpected names',async()=>{
 const dest=join(root,'resume-extra');await mkdir(dest);await writeFile(join(dest,'unknown.txt'),'keep')
 const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',dest,'-ResumeExtraction'])
 assert.equal(r.code,1);assert.equal(await readFile(join(dest,'unknown.txt'),'utf8'),'keep')
})

test('F1 default extraction publishes only complete files',async()=>{
 const dest=join(root,'extract-clean');await mkdir(dest)
 const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',dest])
 assert.equal(r.code,0);assert.deepEqual((await readdir(dest)).sort(),[...names].sort())
})
test('F1 resume does not accept a leftover partial file as complete',async()=>{
 const dest=join(root,'resume-partial'),partial=names[0]+'.sobae-partial-'+'a'.repeat(32);await mkdir(dest);await writeFile(join(dest,partial),'half')
 const r=invoke(['-Mode','Extract','-PackPath',pack,'-ExpectedPackSha256',hash,'-ExpectedManifestSha256',sha(manifest),'-ExtractDirectory',dest,'-ResumeExtraction'])
 assert.equal(r.code,1);assert.equal(r.body.code,'PACK_RESUME_CONTENT_MISMATCH');assert.deepEqual(await readdir(dest),[partial])
})

// F4: a PC without the installed helper follows RECOVERY_PACK.md with a separately retained kit manifest hash.
const agentRoot=fileURLToPath(new URL('../',import.meta.url))
const kitSource={'pack-command.ps1':join(agentRoot,'windows','pack-command.ps1'),'BackupPack.psm1':join(agentRoot,'windows','BackupPack.psm1'),'RECOVERY_KIT.sha256':join(agentRoot,'RECOVERY_KIT.sha256')}
test('F4 kit manifest matches the current tool bytes',async()=>{
 const lines=(await readFile(kitSource['RECOVERY_KIT.sha256'],'utf8')).trim().split(/\r?\n/)
 assert.deepEqual(lines.map(l=>l.slice(66)).sort(),['BackupPack.psm1','pack-command.ps1'])
 for(const line of lines)assert.equal(sha(await readFile(kitSource[line.slice(66)])),line.slice(0,64))
})
async function withoutHelper(tamper){
 const base=await mkdtemp(join(tmpdir(),'sobae-nohelper-')),kit=join(base,'received-kit'),profile=join(base,'empty-localappdata'),inbox=join(base,'inbox'),work=join(base,'work'),marker=join(base,'tool-executed.marker')
 for(const d of [kit,profile,inbox])await mkdir(d)
 for(const [name,source] of Object.entries(kitSource))await writeFile(join(kit,name),await readFile(source))
 const trusted=sha(await readFile(join(kit,'RECOVERY_KIT.sha256')))
 const copy=join(inbox,'backup.sobae-backup');await writeFile(copy,await readFile(pack))
 if(tamper)await tamper(kit,marker)
 const doc=(await readFile(join(agentRoot,'RECOVERY_PACK.md'),'utf8')).replace(/\r/g,'')
 const section=doc.slice(doc.indexOf('## 元PCを失った場合'));const block=/~~~powershell\n([\s\S]*?)\n~~~/.exec(section)[1]
 const answers=[kit,trusted,work,copy,hash,sha(manifest)]
 const stub='$script:Answers=@('+answers.map(a=>"'"+a.replace(/'/g,"''")+"'").join(',')+')\n$script:Index=0\nfunction Read-Host($Prompt){$value=$script:Answers[$script:Index];$script:Index++;return $value}\n'
 const script=join(base,'documented-block.ps1');await writeFile(script,'\uFEFF'+stub+block)
 const r=spawnSync(ps,['-NoProfile','-File',script],{encoding:'utf8',windowsHide:true,timeout:60000,cwd:base,env:{...process.env,LOCALAPPDATA:profile}})
 return {r,work,marker,profile}
}
test('F4 documented steps extract nine files without an installed helper',async()=>{
 const f=await withoutHelper();assert.equal(f.r.status,0,f.r.stdout+f.r.stderr)
 const out=join(f.work,'extracted');assert.deepEqual((await readdir(out)).sort(),[...names].sort())
 for(const name of names)assert.equal(sha(await readFile(join(out,name))),sha(bodies[name]))
 assert.deepEqual(await readdir(f.profile).then(x=>x.filter(n=>n==='SobaeWorks')),[])
})
for(const target of ['pack-command.ps1','BackupPack.psm1','RECOVERY_KIT.sha256','manifest_and_tool_together']){
 test('F4 changed kit is detected before execution: '+target,async()=>{
  const f=await withoutHelper(async(kit,marker)=>{
   const inject="[IO.File]::WriteAllText('"+marker.replace(/'/g,"''")+"','ran')\r\n"
   const tool=target==='manifest_and_tool_together'?'BackupPack.psm1':target
   if(tool==='RECOVERY_KIT.sha256'){await writeFile(join(kit,tool),(await readFile(join(kit,tool),'utf8'))+'\n');return}
   const before=await readFile(join(kit,tool),'utf8')
   const after=tool==='BackupPack.psm1'?before+'\r\n'+inject:before.replace("$ErrorActionPreference='Stop'","$ErrorActionPreference='Stop'\r\n"+inject)
   assert.notEqual(after,before);await writeFile(join(kit,tool),after)
   if(target==='manifest_and_tool_together'){const m=await readFile(join(kit,'RECOVERY_KIT.sha256'),'utf8');await writeFile(join(kit,'RECOVERY_KIT.sha256'),m.replace(/^[0-9a-f]{64}(?=  BackupPack)/m,sha(await readFile(join(kit,tool)))))}
  })
  assert.notEqual(f.r.status,0);await assert.rejects(readFile(f.marker));await assert.rejects(readdir(join(f.work,'extracted')))
 })
}
