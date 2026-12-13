import {readFile} from 'node:fs/promises'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import assert from 'node:assert/strict'

const source=fileURLToPath(new URL('../windows/Inspect-DockerStorage.ps1',import.meta.url))
const rule=(await readFile(source,'utf8')).split(/\r?\n/).filter(line=>line.includes('$r.IdentityReference.Value -notin'))
assert.equal(rule.length,1,'ACL_PREDICATE_SELECTION_FAILED')
const allowed=['S-1-5-21-100-100-100-1000','S-1-5-18','S-1-5-32-544']
const cases=[
 ...allowed.map(sid=>({sid,type:'Allow',accepted:true})),
 {sid:'S-1-5-83-1-1111-2222-3333-4444',type:'Allow',accepted:false},
 {sid:'S-1-5-83-1-5555-6666-7777-8888',type:'Allow',accepted:false},
 {sid:'S-1-5-21-200-200-200-2000',type:'Allow',accepted:false},
 {sid:'S-1-15-3-1024-1-2-3-4-5-6-7-8',type:'Allow',accepted:false},
 {sid:allowed[0],type:'Deny',accepted:false}
]
for(const c of cases)test('VHDX ACL exact product predicate: '+c.type+' '+c.sid,{skip:process.platform!=='win32'},()=>{
 const script="$ErrorActionPreference='Stop';$allowed=@("+allowed.map(x=>"'"+x+"'").join(',')+");"+
  "$r=[pscustomobject]@{AccessControlType='"+c.type+"';IdentityReference=[pscustomobject]@{Value='"+c.sid+"'}};"+
  "try{"+rule[0]+";exit 0}catch{if($_.Exception.Message -ceq 'RESTORE_DOCKER_STORAGE_ACL'){exit 2};exit 3}"
 const result=spawnSync('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,timeout:10000,encoding:'utf8'})
 assert.equal(result.status,c.accepted?0:2,'SYNTHETIC_ACL_PREDICATE_RESULT')
})
