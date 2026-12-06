import assert from 'node:assert/strict'
import {readFile,writeFile,mkdir,mkdtemp,chmod,readdir,unlink,symlink,link,rename} from 'node:fs/promises'
import {existsSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {resolve,join,dirname} from 'node:path'
import {createHash,randomUUID} from 'node:crypto'
import {spawnSync} from 'node:child_process'
if(process.argv.length!==4||process.argv[2]!=='--engine-snapshot')throw new Error('EXPLICIT_CODE_SNAPSHOT_REQUIRED')
const source=resolve(process.argv[3]),root=await mkdtemp(join(tmpdir(),'sobae-native-fix1-')),originalAgent=resolve(process.env.NATIVE_AGENT_SOURCE??'tools/backup-agent/windows'),agent=join(root,'agent-copy')
const ps=join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe'),sha=b=>createHash('sha256').update(b).digest('hex')
const original=await readFile(join(source,'OPS_MANIFEST.sha256'))
assert.equal(sha(original),'d88fbe6e2be2d5233b2bf4a88221e0da571ecae4f48f10ad9f40f84343361316')
const entries=original.toString().trim().split(/\r?\n/).map(x=>{const m=/^([0-9a-f]{64})  ([a-zA-Z0-9_.\/-]+)$/.exec(x);assert.ok(m);return {name:m[2],sha:m[1]}})
await mkdir(agent)
const productFiles=[]
for(const name of await readdir(originalAgent)){const b=await readFile(join(originalAgent,name));await writeFile(join(agent,name),b);productFiles.push({name,sha256:sha(b)})}
await writeFile(join(root,'PRODUCT_FILES_PRE.json'),JSON.stringify(productFiles,null,2))
await writeFile(join(root,'HARNESS_FIXED.mjs'),await readFile(new URL(import.meta.url)))
const shim="\nfunction Start-Process { param([string]$FilePath,$ArgumentList) if($FilePath.EndsWith(\".kdbx\")){$script:SelectedVaultCopy=$FilePath} }\nfunction Get-Process { param($Name,$ErrorAction) }\nfunction Confirm-AgentStep([string]$Text,[string]$Step=\"confirm\"){\n Add-Content -LiteralPath $env:SIM_LOG -Value $Step -Encoding UTF8\n if($Step-eq \"attach\"){\n  if($env:SIM_ATTACH-eq \"cancel\"){throw \"OPERATOR_CANCELLED\"}\n  if($env:SIM_ATTACH-ne \"skip\"){[IO.File]::WriteAllText($env:SIM_VAULT,(\"opaque fake vault with attachment hash \"+$env:SIM_PACK_HASH))}\n }\n if($Step-eq \"export\"){\n  $answers=$env:SIM_EXPORT.Split(\",\");$answer=$answers[[Math]::Min([int]$script:ExportAsked,$answers.Count-1)];$script:ExportAsked=[int]$script:ExportAsked+1\n  if($answer-eq \"cancel\"){throw \"OPERATOR_CANCELLED\"}\n  if($answer-eq \"nothing\"){return}\n  if($answer-eq \"other\"){Copy-Item -LiteralPath $env:SIM_OTHER_PACK -Destination (Join-Path $env:SIM_EXPORTDIR \"backup.sobae-backup\") -ErrorAction Stop;return}\n  if($answer-eq \"partial\"){$all=[IO.File]::ReadAllBytes($env:SIM_PACK);$part=New-Object byte[] ([int]($all.Length/2));[Array]::Copy($all,$part,$part.Length);[IO.File]::WriteAllBytes((Join-Path $env:SIM_EXPORTDIR \"backup.sobae-backup\"),$part);return}\n  if(-not([IO.File]::ReadAllText($script:SelectedVaultCopy).Contains($env:SIM_PACK_HASH))){throw \"EXPORT_FAILED\"}\n  Copy-Item -LiteralPath $env:SIM_PACK -Destination (Join-Path $env:SIM_EXPORTDIR \"backup.sobae-backup\") -ErrorAction Stop\n }\n}\nfunction Select-AgentVaultResume { return $env:SIM_RESUME }\n$script:ExportAsked=0\nfunction Confirm-AgentWorkCleanup([string]$Code,[string]$Text){Add-Content -LiteralPath $env:SIM_LOG -Value (\"cleanup:\"+$Code) -Encoding UTF8;return ($env:SIM_CLEANUP-eq \"yes\")}\nfunction Show-AgentWorkStop([string]$Code,[string]$Text){Add-Content -LiteralPath $env:SIM_LOG -Value (\"stop:\"+$Code) -Encoding UTF8}\n$script:OriginalWriteAgentJson=(Get-Item Function:Write-AgentJsonNew).ScriptBlock\nfunction Write-AgentJsonNew([string]$Path,$Value){\n if($env:SIM_INTERRUPT_RECEIPT-eq \"yes\"-and [IO.Path]::GetFileName($Path)-eq \"PACK_CLEANUP.json\"-and -not(Test-Path -LiteralPath $env:SIM_RECEIPT_FLAG)){\n  [IO.File]::WriteAllText($env:SIM_RECEIPT_FLAG,\"simulated interruption\")\n  throw \"SIMULATED_RECEIPT_WRITE_FAILURE\"\n }\n & $script:OriginalWriteAgentJson $Path $Value\n if($env:SIM_MUTATE_AFTER_PLAN-and [IO.Path]::GetFileName($Path)-like \"WORK_CLEANUP_PLAN_*\"){[IO.File]::WriteAllText($env:SIM_MUTATE_AFTER_PLAN,\"replaced after the plan was written\")}\n}\n"
await writeFile(join(agent,'Engine.Common.ps1'),'\uFEFF'+(await readFile(join(agent,'Engine.Common.ps1'),'utf8')).replace(/^\uFEFF/,'')+'\n'+shim)
// Deletion and record-write boundaries are wrapped after the product definitions; the product decisions stay unchanged.
const workShim=`
$script:OriginalRemove=(Get-Item Function:Remove-AgentWorkTarget).ScriptBlock
$script:RemoveCalls=0
function Remove-AgentWorkTarget($Target){
 $script:RemoveCalls++
 if($env:SIM_REMOVE_FAIL-and $script:RemoveCalls-eq [int]$env:SIM_REMOVE_FAIL){throw 'SIMULATED_DELETE_FAILURE'}
 & $script:OriginalRemove $Target
}
function Write-AgentBytes($Stream,[byte[]]$Bytes){
 if($env:SIM_RECORD_CRASH-and [Text.Encoding]::UTF8.GetString($Bytes).Contains($env:SIM_RECORD_CRASH)){$Stream.Write($Bytes,0,[int]($Bytes.Length/2));$Stream.Flush();[Environment]::Exit(9)}
 $Stream.Write($Bytes,0,$Bytes.Length)
}
`
if(existsSync(join(agent,'WorkCopy.ps1')))await writeFile(join(agent,'WorkCopy.ps1'),'\uFEFF'+(await readFile(join(agent,'WorkCopy.ps1'),'utf8')).replace(/^\uFEFF/,'')+'\n'+workShim)
const packShim=`
$script:CopyCalls=0
function Copy-PackEntry($Source,$Output){
 $script:CopyCalls=[int]$script:CopyCalls+1
 if($env:SIM_COPY_FAIL-and $script:CopyCalls-eq [int]$env:SIM_COPY_FAIL){
  $buffer=New-Object byte[] 5;$n=$Source.Read($buffer,0,5);$Output.Write($buffer,0,$n);$Output.Flush()
  if($env:SIM_COPY_MODE-eq 'crash'){[Environment]::Exit(8)}
  throw [IO.IOException]::new('SIMULATED_DISK_FULL',-2147024784)
 }
 $Source.CopyTo($Output)
}
`
await writeFile(join(agent,'BackupPack.psm1'),'\uFEFF'+(await readFile(join(agent,'BackupPack.psm1'),'utf8')).replace(/^\uFEFF/,'')+'\n'+packShim)
const names=['backup.dump','source-baseline.json','BACKUP_RECORD.json','D_OBSERVATION.json','backup-procedure.md','recovery-procedure.md','backup-recovery-inventory.md','backup-operations.md','RECOVERY_README.txt']
const json=(p,v)=>writeFile(p,JSON.stringify(v))
const invoke=(file,args,env={})=>spawnSync(ps,['-NoProfile','-File',file,...args],{encoding:'utf8',windowsHide:true,timeout:45000,env:{...process.env,...env}})
async function fixture(kind='vault',flag=true,{fail03=false}={}){
 const r=join(root,randomUUID()),engine=join(r,'engine'),backup=join(r,'backups'),run=join(backup,'production_fixture'),state=join(r,'state'),packDir=join(backup,'pack_fixture')
 for(const p of [engine,join(run,'database'),join(run,'attachments'),join(run,'export-check'),state,packDir])await mkdir(p,{recursive:true})
 for(const e of entries){const b=await readFile(join(source,e.name));assert.equal(sha(b),e.sha);const target=join(engine,e.name);await mkdir(dirname(target),{recursive:true});await writeFile(target,b)}
 const dump=Buffer.from('synthetic dump '+randomUUID()),baseline=Buffer.from(JSON.stringify({backup_sha256:sha(dump)}))
 const record={database_capture_verified:true,runner_commit:'a'.repeat(40),backup_sha256:sha(dump),baseline_sha256:sha(baseline),backup_taken_at:'2026-12-04T00:00:00.123Z'}
 const bodies={'backup.dump':dump,'source-baseline.json':baseline,'BACKUP_RECORD.json':Buffer.from(JSON.stringify(record)),...Object.fromEntries(names.slice(3).map(n=>[n,Buffer.from('synthetic '+n)]))}
 const rows=[]
 for(const name of names){const p=join(run,['backup.dump','source-baseline.json'].includes(name)?'database':'attachments',name);await writeFile(p,bodies[name]);rows.push({name,source_path:p,sha256:sha(bodies[name]),bytes:bodies[name].length})}
 const manifestText=JSON.stringify({kind:'SOB_AE_ROUTINE_ATTACHMENTS_V2',reason:'Weekly',change_id:null,files:rows}),manifestHash=sha(manifestText)
 await writeFile(join(run,'EXPECTED_ATTACHMENTS.json'),manifestText)
 await json(join(run,'OWNER.json'),{kind:'sobae-backup-ops',directory:run})
 await json(join(run,'RESULT.json'),{kind:'SOB_AE_CAPTURE_RESULT_V2',reason:'Weekly',change_id:null,database_capture_verified:true,recovery_verified:false,run_directory:run,manifest_sha256:manifestHash})
 await json(join(packDir,'OWNER.json'),{kind:'sobae-backup-ops',directory:packDir})
 const vault=join(r,'synthetic vault.kdbx');await writeFile(vault,'opaque fake vault before attaching')
 await json(join(engine,'config.json'),{BackupRoot:backup,VaultPath:vault,VaultGenerationRoot:join(backup,'vaults'),ExpectedVolumeSerial:'1234ABCD',FixtureCaptureRun:run,FixtureCaptureFlag:flag})
 if(kind==='capture'){
  await writeFile(join(engine,'ops/Routine.Core.ps1'),'\uFEFF'+[
   'function Read-BackupConfiguration { param([string]$Path) return [pscustomobject]@{value=(Get-Content -LiteralPath $Path -Raw -Encoding UTF8|ConvertFrom-Json)} }',
   'function Invoke-RoutineProductionBackup { param($Configuration,$Reason,[switch]$AcceptPlaintextOnVerifiedVolume,$ConfigurationProvenance) return [pscustomobject]@{database_capture_verified=$Configuration.FixtureCaptureFlag;run_directory=$Configuration.FixtureCaptureRun} }',
   'function New-OwnedRunDirectory { param([string]$Root,[string]$Prefix) $p=Join-Path $Root ($Prefix+[guid]::NewGuid().ToString("N"));[void][IO.Directory]::CreateDirectory($p);[IO.File]::WriteAllText((Join-Path $p "OWNER.json"),(@{kind="sobae-backup-ops";directory=$p}|ConvertTo-Json));return $p }'
  ].join('\n'))
 }else{
  const review=await readFile(join(engine,'ops/Review.Core.ps1'),'utf8'),literal=backup.replace(/'/g,"''")
  await writeFile(join(engine,'ops/Review.Core.ps1'),'\uFEFF'+review.replace(/^\uFEFF/,'')+'\n'+
   'function Get-StorageIdentity { param([string]$Root) return [pscustomobject]@{drive="C:";serial="1234ABCD";filesystem="NTFS";protection="Protected"} }\n'+
   "function Assert-BackupDriveRoot([string]$FullPath){if(-not $FullPath.StartsWith('"+literal+"',[StringComparison]::OrdinalIgnoreCase)){throw 'SYSTEM_DRIVE_OUTPUT_REJECTED'}}\n"+
   'function Get-Process {param($Name,$ErrorAction)}\n')
 }
 const failFlag=join(r,'fail03.flag')
 if(fail03){
  const p=join(engine,'ops/03_Test-BackupExport.ps1'),old=await readFile(p,'utf8'),inject="if(Test-Path -LiteralPath '"+failFlag+"'){Remove-Item -LiteralPath '"+failFlag+"';exit 1}\n"
  assert.ok(old.includes('try{'));await writeFile(p,'\uFEFF'+old.replace(/^\uFEFF/,'').replace('try{',inject+'try{'));await writeFile(failFlag,'once')
 }
 const changed=[];for(const e of entries)changed.push(sha(await readFile(join(engine,e.name)))+'  '+e.name)
 const newManifest=changed.join('\n')+'\n';await writeFile(join(engine,'OPS_MANIFEST.sha256'),newManifest)
 const engineHash=sha(newManifest),captureResult=join(state,'capture.json'),vaultResult=join(state,'vault.json'),packPath=join(packDir,'backup.sobae-backup')
 let packHash
 if(kind==='vault'){
  const cr=invoke(join(agent,'pack-command.ps1'),['-Mode','Create','-RunDirectory',run,'-PackPath',packPath]);assert.equal(cr.status,0,cr.stdout)
  const pack=JSON.parse(cr.stdout);packHash=pack.pack_sha256
  await json(captureResult,{ok:true,run_directory:run,pack_path:packPath,accepted_plaintext:false,recovery_verified:false,metadata:{pack_sha256:packHash,manifest_sha256:manifestHash}})
 }
 const go=(opts={})=>invoke(join(agent,'complete-vault.ps1'),['-EngineRoot',engine,'-EngineManifestSha256',engineHash,'-CaptureResultPath',captureResult,'-ResultPath',vaultResult,...(opts.check?['-CheckOnly']:[]),...(opts.allowPlain?['-AllowPlaintextException']:[])],{
  SIM_LOG:join(r,'dialogs.log'),SIM_ATTACH:opts.attach??'save',SIM_EXPORT:opts.export??'copy',SIM_RESUME:opts.resume??'existing',
  SIM_PACK:packPath,SIM_PACK_HASH:packHash??'',SIM_VAULT:vault,SIM_EXPORTDIR:join(run,'pack-export'),SIM_INTERRUPT_RECEIPT:opts.interruptReceipt?'yes':'no',SIM_RECEIPT_FLAG:join(r,'receipt.flag'),
  SIM_CLEANUP:opts.cleanup??'no',SIM_OTHER_PACK:otherPack??'',SIM_REMOVE_FAIL:String(opts.removeFail??''),SIM_RECORD_CRASH:opts.recordCrash??'',SIM_COPY_FAIL:String(opts.copyFail??''),SIM_COPY_MODE:opts.copyMode??'',SIM_MUTATE_AFTER_PLAN:opts.mutateAfterPlan??''
 })
 let otherPack
 const makeOtherPack=async()=>{
  const other=join(backup,'production_other'),od=join(backup,'pack_other');for(const p of [join(other,'database'),join(other,'attachments'),od])await mkdir(p,{recursive:true})
  const odump=Buffer.from('synthetic dump of another week '+randomUUID()),obase=Buffer.from(JSON.stringify({backup_sha256:sha(odump)}))
  const obodies={...bodies,'backup.dump':odump,'source-baseline.json':obase,'BACKUP_RECORD.json':Buffer.from(JSON.stringify({...record,backup_sha256:sha(odump),baseline_sha256:sha(obase)}))}
  const orows=[];for(const name of names){const p=join(other,['backup.dump','source-baseline.json'].includes(name)?'database':'attachments',name);await writeFile(p,obodies[name]);orows.push({name,source_path:p,sha256:sha(obodies[name]),bytes:obodies[name].length})}
  const om=JSON.stringify({kind:'SOB_AE_ROUTINE_ATTACHMENTS_V2',reason:'Weekly',change_id:null,files:orows});await writeFile(join(other,'EXPECTED_ATTACHMENTS.json'),om)
  await json(join(other,'OWNER.json'),{kind:'sobae-backup-ops',directory:other});await json(join(other,'RESULT.json'),{kind:'SOB_AE_CAPTURE_RESULT_V2',reason:'Weekly',change_id:null,database_capture_verified:true,recovery_verified:false,run_directory:other,manifest_sha256:sha(om)})
  await json(join(od,'OWNER.json'),{kind:'sobae-backup-ops',directory:od});otherPack=join(od,'backup.sobae-backup')
  const c=invoke(join(agent,'pack-command.ps1'),['-Mode','Create','-RunDirectory',other,'-PackPath',otherPack]);assert.equal(c.status,0,c.stdout)
 }
 // Originals, derived pack, vault, generations and already written records.
 const protectedState=async()=>{
  const out={}
  const walk=async d=>{if(!existsSync(d))return;for(const e of await readdir(d,{withFileTypes:true})){const x=join(d,e.name);if(e.isDirectory())await walk(x);else out[x]=sha(await readFile(x))}}
  for(const d of [join(run,'database'),join(run,'attachments'),join(backup,'vaults'),packDir])await walk(d)
  for(const f of [vault,join(run,'EXPECTED_ATTACHMENTS.json'),join(run,'RESULT.json'),captureResult,join(state,'vault-generation.json')])if(existsSync(f))out[f]=sha(await readFile(f))
  return out
 }
 const unchanged=async before=>{for(const [f,h] of Object.entries(before))assert.equal(sha(await readFile(f)),h,f)}
 const log=async()=>existsSync(join(r,'dialogs.log'))?(await readFile(join(r,'dialogs.log'),'utf8')).replace(/\uFEFF/g,'').split(/\r?\n/).filter(Boolean):[]
 const working=async()=>{const out={};for(const d of ['pack-export','export-check']){const q=join(run,d);if(existsSync(q))for(const n of await readdir(q)){const x=join(q,n);let v='dir';try{v=sha(await readFile(x))}catch{}out[d+'/'+n]=v}}return out}
 const records=async()=>(await readdir(state)).filter(n=>n.startsWith('WORK_CLEANUP')||n.startsWith('.pending')).sort()
 const diagnostics=async()=>{const out=[];for(const n of await readdir(state))if(n.startsWith('native-failure-'))out.push(JSON.parse(await readFile(join(state,n),'utf8')).code);return out}
 const firstGeneration=async()=>JSON.parse(await readFile(join(state,'vault-generation.json'),'utf8'))
 const sourceUnchanged=async()=>{for(const row of rows)assert.equal(sha(await readFile(row.source_path)),row.sha256)}
 return {r,engine,engineHash,run,state,vault,packPath,packHash,captureResult,vaultResult,go,firstGeneration,sourceUnchanged,makeOtherPack,protectedState,unchanged,log,working,records,diagnostics}
}
async function completed(){const f=await fixture(),r=f.go();assert.equal(r.status,0,r.stdout);return f}
async function mutateJson(path,fn){const v=JSON.parse(await readFile(path,'utf8'));fn(v);await json(path,v)}
const plans=[
 ['capture_adapter_success',async()=>{const f=await fixture('capture'),r=invoke(join(agent,'capture.ps1'),['-EngineRoot',f.engine,'-EngineManifestSha256',f.engineHash,'-ResultPath',f.captureResult]);assert.equal(r.status,0,r.stdout);const v=JSON.parse(await readFile(f.captureResult));assert.equal(v.ok,true);assert.equal(v.recovery_verified,false);assert.ok(existsSync(join(dirname(v.pack_path),'PACK_RECEIPT.json')))}],
 ...['true',1,false].map(flag=>['capture_rejects_nontrue_'+String(flag),async()=>{const f=await fixture('capture',flag),r=invoke(join(agent,'capture.ps1'),['-EngineRoot',f.engine,'-EngineManifestSha256',f.engineHash,'-ResultPath',f.captureResult]);assert.equal(r.status,1);assert.equal(existsSync(f.captureResult),false)}]),
 ['vault_check_only_success',async()=>{const f=await completed(),r=f.go({check:true});assert.equal(r.status,0,r.stdout);const v=JSON.parse(await readFile(f.vaultResult));assert.equal(v.original_pack_removed,true);assert.equal(v.recovery_verified,false)}],
 ...[
  ['cleanup_truthy',async f=>mutateJson(join(f.run,'EXPORT_CLEANUP.json'),v=>{v.complete='true'})],
  ['leftover_plain_copy',async f=>writeFile(join(f.run,'export-check','backup.dump'),'unexpected remaining copy')],
  ['missing_roundtrip_proof',async f=>mutateJson(join(f.run,'EXPORT_VERIFIED.json'),v=>{delete v.attachment_roundtrip_bytes_verified})],
  ['changed_generation',async f=>{const g=await f.firstGeneration(),rec=JSON.parse(await readFile(join(g.directory,'VAULT_COPY_RECORD.json')));await chmod(rec.copy,0o666);await writeFile(rec.copy,'changed opaque fixture')}],
  ['changed_cleanup_plan',async f=>mutateJson(join(f.run,'EXPORT_CLEANUP_PLAN.json'),v=>{v.manifest_sha256='0'.repeat(64)})]
 ].map(([name,mutate])=>['vault_rejects_'+name,async()=>{const f=await completed(),before=sha(await readFile(f.vaultResult));await mutate(f);assert.equal(f.go({check:true}).status,1);assert.equal(sha(await readFile(f.vaultResult)),before)}]),
 ['M4_normal_flow_removes_only_derived_plaintext_pack',async()=>{const f=await completed();assert.equal(existsSync(f.packPath),false);assert.equal((await readdir(join(f.run,'pack-export'))).length,0);assert.equal((await readdir(join(f.run,'export-check'))).length,0);const p=JSON.parse(await readFile(join(f.state,'PACK_CLEANUP.json')));assert.equal(p.original_pack_removed,true);assert.equal(p.source_nine_files_retained,true);await f.sourceUnchanged()}],
 ['M2_forgotten_attachment_can_make_new_generation_without_rewriting_old',async()=>{const f=await fixture(),first=f.go({attach:'skip'});assert.equal(first.status,1);const old=await f.firstGeneration(),recordPath=join(old.directory,'VAULT_COPY_RECORD.json'),before=sha(await readFile(recordPath)),copy=JSON.parse(await readFile(recordPath)).copy,copyBefore=sha(await readFile(copy));const second=f.go({resume:'new'});assert.equal(second.status,0,second.stdout);assert.equal(sha(await readFile(recordPath)),before);assert.equal(sha(await readFile(copy)),copyBefore);const retry=JSON.parse(await readFile(join(f.state,'vault-generation-retry-000001.json')));assert.notEqual(retry.directory,old.directory);await f.sourceUnchanged()}],
 ['M2_export_cancellation_resumes_existing_generation',async()=>{const f=await fixture();assert.equal(f.go({export:'cancel'}).status,1);const old=sha(await readFile(join(f.state,'vault-generation.json')));assert.equal(f.go().status,0);assert.equal(sha(await readFile(join(f.state,'vault-generation.json'))),old)}],
 ['M2_attachment_cancellation_leaves_no_generation_and_can_restart',async()=>{const f=await fixture();assert.equal(f.go({attach:'cancel'}).status,1);assert.equal(existsSync(join(f.state,'vault-generation.json')),false);assert.equal(f.go().status,0)}],
 ['M3_step03_failure_resumes_after_extraction_without_plaintext_left',async()=>{const f=await fixture('vault',true,{fail03:true});assert.equal(f.go().status,1);assert.equal((await readdir(join(f.run,'export-check'))).length,9);assert.equal(f.go().status,0);assert.equal((await readdir(join(f.run,'export-check'))).length,0);assert.equal(existsSync(f.packPath),false)}],
 ['M3_valid_partial_extraction_is_completed_on_resume',async()=>{const f=await fixture('vault',true,{fail03:true});assert.equal(f.go().status,1);await unlink(join(f.run,'export-check','backup.dump'));assert.equal(f.go().status,0);await f.sourceUnchanged()}],
 ['M3_unknown_retry_export_is_kept_and_rejected',async()=>{const f=await fixture('vault',true,{fail03:true});assert.equal(f.go().status,1);const p=join(f.run,'export-check','unknown.txt');await writeFile(p,'keep me');assert.equal(f.go({resume:'new'}).status,1);assert.equal(await readFile(p,'utf8'),'keep me');assert.equal(existsSync(join(f.state,'vault-generation-retry-000001.json')),false)}],
 ['M4_interruption_after_pack_delete_resumes_from_bound_plan',async()=>{const f=await fixture();assert.equal(f.go({interruptReceipt:true}).status,1);assert.equal(existsSync(f.packPath),false);assert.equal(existsSync(join(f.state,'PACK_CLEANUP.json')),false);assert.equal(f.go().status,0);assert.equal(f.go({check:true}).status,0);await f.sourceUnchanged()}],
 ['M4_checkonly_cannot_repair_missing_pack_cleanup_receipt',async()=>{const f=await completed();await unlink(join(f.state,'PACK_CLEANUP.json'));assert.equal(f.go({check:true}).status,1);assert.equal(existsSync(join(f.state,'PACK_CLEANUP.json')),false)}],
 ['M4_modified_pack_cleanup_plan_is_refused',async()=>{const f=await completed();await mutateJson(join(f.state,'PACK_CLEANUP_PLAN.json'),v=>{v.pack_sha256='0'.repeat(64)});assert.equal(f.go({check:true}).status,1)}],
 ['L3_native_resume_without_current_plaintext_permission_stops_before_copy',async()=>{const f=await fixture();await mutateJson(f.captureResult,v=>{v.accepted_plaintext=true});assert.equal(f.go().status,1);assert.equal(existsSync(join(f.state,'vault-generation.json')),false);assert.equal(f.go({allowPlain:true}).status,0)}],
 ...['expected','matched'].map(field=>['L4_string_'+field+'_is_rejected',async()=>{const f=await completed();await mutateJson(join(f.run,'EXPORT_VERIFIED.json'),v=>{v[field]='9'});assert.equal(f.go({check:true}).status,1)}]),
 ['M2_attempt_chain_cannot_be_rewritten',async()=>{const f=await fixture();assert.equal(f.go({attach:'skip'}).status,1);assert.equal(f.go({resume:'new'}).status,0);await mutateJson(join(f.state,'vault-generation-retry-000001.json'),v=>{v.previous_sha256='0'.repeat(64)});assert.equal(f.go({check:true}).status,1)}]
]
// F1/F2: unusable working copies are explained, removed only after confirmation, and exported again.
const damaged=async(size)=>{const f=await fixture('vault',true,{fail03:true});assert.equal(f.go().status,1);const target=join(f.run,'export-check','backup.dump'),body=await readFile(target);await writeFile(target,body.subarray(0,size));return f}
const finished=async f=>{assert.deepEqual(await readdir(join(f.run,'export-check')),[]);assert.deepEqual(await readdir(join(f.run,'pack-export')),[]);assert.equal(existsSync(f.packPath),false);assert.equal(JSON.parse(await readFile(f.vaultResult)).matched,9);await f.sourceUnchanged()}
const out=r=>r.stdout.trim().split(/\r?\n/).pop()
for(const size of [5,0])plans.push(['F1_truncated_'+size+'_bytes_cleanup_reexport_complete',async()=>{
 const f=await damaged(size),before=await f.protectedState()
 const cancelled=f.go({cleanup:'no'});assert.equal(cancelled.status,1);assert.equal(out(cancelled),'EXPORT_COPY_INCOMPLETE');await f.unchanged(before);assert.equal(Object.keys(await f.working()).length,10);assert.deepEqual(await f.records(),[])
 delete before[f.packPath];delete before[join(dirname(f.packPath),'OWNER.json')]
 const again=f.go({cleanup:'yes'});assert.equal(again.status,0,again.stdout);await f.unchanged(before);await finished(f)
 assert.ok((await f.log()).includes('cleanup:EXPORT_COPY_INCOMPLETE'));assert.equal((await f.log()).filter(x=>x==='export').length,2)
 const plan=JSON.parse(await readFile(join(f.state,'WORK_CLEANUP_PLAN_000001.json'))),item=plan.items.find(x=>x.relative==='export-check/backup.dump');assert.equal(item.bytes,size);assert.equal(item.classification,'incomplete');assert.equal(plan.pack_sha256,f.packHash);assert.equal(JSON.parse(await readFile(join(f.state,'WORK_CLEANUP_000001.json'))).outcome,'completed')
}])
plans.push(['F1_disk_full_during_extraction_resumes',async()=>{
 const f=await fixture();const first=f.go({copyFail:3});assert.equal(first.status,1);assert.equal(Object.keys(await f.working()).filter(n=>n.includes('sobae-partial')).length,0);assert.equal(Object.keys(await f.working()).filter(n=>n.startsWith('export-check/')).length,2)
 const next=f.go();assert.equal(next.status,0,next.stdout);await finished(f)
}])
plans.push(['F1_process_exit_during_extraction_leaves_partial_then_recovers',async()=>{
 const f=await fixture();assert.equal(f.go({copyFail:1,copyMode:'crash'}).status,8);const w=await f.working();assert.equal(Object.keys(w).filter(n=>n.includes('.sobae-partial-')).length,1);assert.equal(w['export-check/backup.dump'],undefined)
 const no=f.go();assert.equal(out(no),'EXPORT_COPY_INCOMPLETE');assert.deepEqual(await f.working(),w)
 const yes=f.go({cleanup:'yes'});assert.equal(yes.status,0,yes.stdout);await finished(f)
}])
plans.push(['F2_other_week_pack_is_named_cancel_keeps_then_reexports',async()=>{
 const f=await fixture();await f.makeOtherPack()
 const first=f.go({export:'other',cleanup:'no'});assert.equal(first.status,1);assert.equal(out(first),'EXPORT_PACK_OTHER_SET');const kept=await f.working();assert.equal(Object.keys(kept).length,1);assert.equal(existsSync(join(f.run,'EXPORT_VERIFIED.json')),false);assert.ok((await f.diagnostics()).includes('EXPORT_PACK_OTHER_SET'));await f.sourceUnchanged()
 const generation=sha(await readFile(join(f.state,'vault-generation.json')));const before=await f.protectedState()
 const second=f.go({cleanup:'yes'});assert.equal(second.status,0,second.stdout);await finished(f);assert.equal(sha(await readFile(join(f.state,'vault-generation.json'))),generation)
 for(const [x,h] of Object.entries(before))if(!x.startsWith(dirname(f.packPath)))assert.equal(sha(await readFile(x)),h)
}])
plans.push(['F2_other_pack_confirmed_in_same_run_reasks_export',async()=>{
 const f=await fixture();await f.makeOtherPack();const r=f.go({export:'other,copy',cleanup:'yes'});assert.equal(r.status,0,r.stdout);await finished(f)
 assert.deepEqual((await f.log()).filter(x=>x==='export'||x.startsWith('cleanup:')),['export','cleanup:EXPORT_PACK_OTHER_SET','export'])
}])
plans.push(['F2_partial_pack_export_reexports',async()=>{
 const f=await fixture();const r=f.go({export:'partial,copy',cleanup:'yes'});assert.equal(r.status,0,r.stdout);assert.ok((await f.log()).includes('cleanup:EXPORT_COPY_INCOMPLETE'));await finished(f)
}])
plans.push(['F2_wrong_pack_never_passes_without_correct_export',async()=>{
 const f=await fixture();await f.makeOtherPack();const r=f.go({export:'other',cleanup:'yes'});assert.equal(r.status,1);assert.equal(existsSync(join(f.run,'EXPORT_VERIFIED.json')),false);assert.equal(existsSync(f.packPath),true);assert.equal(existsSync(f.vaultResult),false)
}])
plans.push(['F2_empty_export_folder_still_asks_again',async()=>{
 const f=await fixture();assert.equal(out(f.go({export:'nothing'})),'EXPORT_FAILED');const r=f.go();assert.equal(r.status,0,r.stdout);assert.equal((await f.log()).filter(x=>x==='export').length,2)
}])
plans.push(['M2_new_generation_with_leftover_copies_needs_confirmation',async()=>{
 const f=await fixture('vault',true,{fail03:true});assert.equal(f.go().status,1);const w=await f.working()
 const no=f.go({resume:'new'});assert.equal(out(no),'WORK_COPY_RESET_CANCELLED');assert.deepEqual(await f.working(),w);assert.equal(existsSync(join(f.state,'vault-generation-retry-000001.json')),false)
 const old=sha(await readFile(join(f.state,'vault-generation.json')));const yes=f.go({resume:'new',cleanup:'yes'});assert.equal(yes.status,0,yes.stdout);assert.equal(sha(await readFile(join(f.state,'vault-generation.json'))),old);assert.ok(existsSync(join(f.state,'vault-generation-retry-000001.json')));await finished(f)
}])
for(const [label,at,removed] of [['before_first_deletion',1,0],['mid_deletion',4,3]])plans.push(['F1_cleanup_interrupted_'+label+'_resumes_same_plan',async()=>{
 const f=await damaged(5);const first=f.go({cleanup:'yes',removeFail:at});assert.equal(out(first),'WORK_CLEANUP_INCOMPLETE');assert.equal(Object.keys(await f.working()).length,10-removed);assert.ok((await f.log()).includes('stop:WORK_CLEANUP_INCOMPLETE'));assert.equal(existsSync(join(f.state,'WORK_CLEANUP_000001.json')),false)
 const plan=sha(await readFile(join(f.state,'WORK_CLEANUP_PLAN_000001.json')))
 const held=await f.working();assert.equal(f.go({cleanup:'no'}).status,1);assert.deepEqual(await f.working(),held)
 const records=await f.records(),check=f.go({check:true,cleanup:'yes'});assert.equal(out(check),'WORK_CLEANUP_INCOMPLETE');assert.deepEqual(await f.working(),held);assert.deepEqual(await f.records(),records)
 const resumed=f.go({cleanup:'yes'});assert.equal(resumed.status,0,resumed.stdout);assert.equal(sha(await readFile(join(f.state,'WORK_CLEANUP_PLAN_000001.json'))),plan);assert.equal(existsSync(join(f.state,'WORK_CLEANUP_PLAN_000002.json')),false);await finished(f)
}])
plans.push(['F1_interrupted_after_deletion_before_result_record',async()=>{
 const f=await damaged(5);assert.equal(f.go({cleanup:'yes',recordCrash:'"SOB_AE_WORK_CLEANUP_V1"'}).status,9);assert.deepEqual(await f.working(),{});assert.equal(existsSync(join(f.state,'WORK_CLEANUP_000001.json')),false);assert.ok((await f.records()).some(n=>n.startsWith('.pending-')))
 assert.equal(out(f.go({check:true})),'WORK_CLEANUP_INCOMPLETE');assert.equal(existsSync(join(f.state,'WORK_CLEANUP_000001.json')),false)
 const r=f.go();assert.equal(r.status,0,r.stdout);assert.equal(JSON.parse(await readFile(join(f.state,'WORK_CLEANUP_000001.json'))).outcome,'completed');await finished(f)
}])
plans.push(['F1_partial_plan_write_is_ignored_and_deletes_nothing',async()=>{
 const f=await damaged(5),w=await f.working();assert.equal(f.go({cleanup:'yes',recordCrash:'SOB_AE_WORK_CLEANUP_PLAN_V1'}).status,9);assert.deepEqual(await f.working(),w);assert.equal(existsSync(join(f.state,'WORK_CLEANUP_PLAN_000001.json')),false)
 const r=f.go({cleanup:'yes'});assert.equal(r.status,0,r.stdout);await finished(f)
}])
plans.push(['F1_target_replaced_after_plan_is_not_deleted',async()=>{
 const f=await damaged(5),target=join(f.run,'export-check','source-baseline.json');const r=f.go({cleanup:'yes',mutateAfterPlan:target});assert.equal(out(r),'WORK_CLEANUP_TARGET_CHANGED');assert.equal(Object.keys(await f.working()).length,10);assert.equal(await readFile(target,'utf8'),'replaced after the plan was written')
 const w=await f.working(),no=f.go({cleanup:'no'});assert.equal(out(no),'WORK_CLEANUP_TARGET_CHANGED');assert.deepEqual(await f.working(),w);assert.equal(existsSync(join(f.state,'WORK_CLEANUP_000001.json')),false)
 const plan=sha(await readFile(join(f.state,'WORK_CLEANUP_PLAN_000001.json')))
 const yes=f.go({cleanup:'yes'});assert.equal(yes.status,0,yes.stdout);assert.equal(JSON.parse(await readFile(join(f.state,'WORK_CLEANUP_000001.json'))).outcome,'superseded');assert.equal(sha(await readFile(join(f.state,'WORK_CLEANUP_PLAN_000001.json'))),plan);assert.equal(JSON.parse(await readFile(join(f.state,'WORK_CLEANUP_000002.json'))).outcome,'completed');await finished(f)
}])
const blockedCases=[
 ['unknown_file',async f=>writeFile(join(f.run,'export-check','unknown.txt'),'keep me')],
 ['unknown_file_in_pack_export',async f=>writeFile(join(f.run,'pack-export','notes.txt'),'keep me')],
 ['directory',async f=>{await mkdir(join(f.run,'export-check','sub'));await writeFile(join(f.run,'export-check','sub','keep'),'keep me')}],
 ['junction_to_originals',async f=>{await symlink(join(f.run,'database'),join(f.run,'export-check','linked'),'junction')}],
 ['hardlink_to_original',async f=>{await unlink(join(f.run,'export-check','source-baseline.json'));await link(join(f.run,'database','source-baseline.json'),join(f.run,'export-check','source-baseline.json'))}],
 ['export_folder_replaced_by_junction',async f=>{await rename(join(f.run,'export-check'),join(f.r,'moved-export'));await symlink(join(f.run,'database'),join(f.run,'export-check'),'junction')}]
]
for(const [name,make] of blockedCases)plans.push(['F1_refuses_without_deleting_'+name,async()=>{
 const f=await damaged(5);await make(f);const before=await f.protectedState(),count=name==='export_folder_replaced_by_junction'?0:Object.keys(await f.working()).length
 const r=f.go({cleanup:'yes'});assert.equal(r.status,1);assert.ok(['RETRY_EXPORTS_UNRECOGNIZED','VAULT_STEP_FAILED'].includes(out(r)),out(r));await f.unchanged(before);await f.sourceUnchanged()
 if(count)assert.equal(Object.keys(await f.working()).length,count);else assert.equal((await readdir(join(f.r,'moved-export'))).length,9)
 assert.deepEqual(await f.records(),[])
}])
for(const [name,relative] of [['traversal_to_original','export-check/../database/backup.dump'],['original_directory','database/backup.dump'],['derived_pack','../pack_fixture/backup.sobae-backup']])plans.push(['F1_tampered_plan_target_is_refused_'+name,async()=>{
 const f=await damaged(5);assert.equal(f.go({cleanup:'yes',removeFail:1}).status,1);const w=await f.working(),before=await f.protectedState()
 await mutateJson(join(f.state,'WORK_CLEANUP_PLAN_000001.json'),v=>{v.items[0].relative=relative})
 assert.equal(out(f.go({cleanup:'yes'})),'WORK_CLEANUP_STATE_INVALID');assert.deepEqual(await f.working(),w);await f.unchanged(before)
}])
plans.push(['default_checkonly_never_cleans_damaged_copy',async()=>{
 const f=await damaged(5),w=await f.working(),before=await f.protectedState();assert.equal(f.go({check:true,cleanup:'yes'}).status,1);assert.deepEqual(await f.working(),w);await f.unchanged(before);assert.deepEqual(await f.records(),[])
}])
const only=process.env.NATIVE_ONLY?new RegExp(process.env.NATIVE_ONLY):null
const selected=plans.filter(p=>!only||only.test(p[0]))
const EXPECTED=49
assert.equal(plans.length,EXPECTED)
await writeFile(join(root,'PLAN.json'),JSON.stringify(selected.map(x=>x[0]),null,2))
const results=[]
for(const [name,run] of selected){try{await run();results.push({name,ok:true})}catch(e){results.push({name,ok:false,code:e.name});console.log('NATIVE_FAILED '+name+' '+String(e.message).slice(0,140))}}
for(const e of entries)assert.equal(sha(await readFile(join(source,e.name))),e.sha)
for(const f of productFiles)assert.equal(sha(await readFile(join(originalAgent,f.name))),f.sha256)
await writeFile(join(root,'RESULTS.json'),JSON.stringify({expected:selected.length,executed:results.length,passed:results.filter(x=>x.ok===true).length,results,limitations:'Normal vault flow and resume with real PowerShell, pack, vault-generation file copy, prior03/04 and cleanup. UI/OS launch and storage identity are mocked. Opaque fake KDBX; no real D, DB, Auth or KeePassXC.'},null,2))
console.log(JSON.stringify({output:root,expected:selected.length,passed:results.filter(x=>x.ok===true).length}))
process.exitCode=results.length===selected.length&&selected.length>0&&results.every(x=>x.ok===true)?0:1
