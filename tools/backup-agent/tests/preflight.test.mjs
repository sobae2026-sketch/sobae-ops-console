// PC check before installation, and the child PowerShell environment. Windows only. Synthetic
// engine and folders; nothing is installed and nothing is written to the registry.
import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {cp,mkdir,mkdtemp,readdir,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {native,nativeEnvironment} from '../src/agent.mjs'
import {preflight,destinationState,uriState} from '../src/preflight.mjs'

const agent=fileURLToPath(new URL('..',import.meta.url))
const powershell=join(process.env.SystemRoot??'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe')
const sha=b=>createHash('sha256').update(b).digest('hex')
const withoutModulePath=env=>Object.fromEntries(Object.entries(env).filter(([k])=>k.toLowerCase()!=='psmodulepath'))
const registryHasHelper=()=>spawnSync('reg.exe',['query','HKCU\\Software\\Classes\\sobae-backup'],{windowsHide:true}).status===0
const tree=async root=>(await readdir(root,{recursive:true})).sort()

// A module of the same name that Windows PowerShell 5.1 cannot load, as another PowerShell ships.
async function pollutedModules(dir){
 const folder=join(dir,'modules','Microsoft.PowerShell.Utility');await mkdir(folder,{recursive:true})
 await writeFile(join(folder,'Microsoft.PowerShell.Utility.psd1'),"@{ ModuleVersion='7.0.0.0'; CompatiblePSEditions=@('Core'); PowerShellVersion='7.0'; GUID='1da87e53-152b-403e-98dc-74d7b4d63d59'; CmdletsToExport='Get-FileHash','ConvertTo-Json' }")
 return join(dir,'modules')
}
async function syntheticEngine(dir){
 const root=join(dir,'engine');await mkdir(root)
 const databaseId='00000000-0000-4000-8000-000000000001',lines=[]
 for(let i=0;i<18;i++){
  const name=i===0?'config.json':'file'+i+'.txt',content=i===0?JSON.stringify({ExpectedDatabaseId:databaseId,BackupRoot:join(dir,'backup')}):'synthetic '+i
  await writeFile(join(root,name),content);lines.push(sha(content)+'  '+name)
 }
 const manifest=lines.join('\n')+'\n';await writeFile(join(root,'OPS_MANIFEST.sha256'),manifest)
 return {root,config:{enabled:true,serverOrigin:'https://console.example.test',engineRoot:root,enginePackageId:'fixture-engine',engineManifestSha256:sha(manifest),databaseId,allowPlaintextException:false}}
}
const temporary=async run=>{const dir=await mkdtemp(join(tmpdir(),'sobae-preflight-'));try{await run(dir)}finally{await rm(dir,{recursive:true,force:true})}}

test('child environment replaces only PSModulePath and leaves the parent as it was',()=>{
 const parent={Path:'p',PsModulePath:'C:\\other',SystemRoot:'C:\\Windows'}
 const child=nativeEnvironment(parent)
 assert.deepEqual(Object.keys(child).filter(k=>k.toLowerCase()==='psmodulepath'),['PSModulePath'])
 assert.equal(child.PSModulePath,'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules')
 assert.equal(child.Path,'p')
 assert.equal(parent.PsModulePath,'C:\\other')
})

test('a polluted PSModulePath breaks Get-FileHash without the fix and not through the helper',()=>temporary(async dir=>{
 const polluted=await pollutedModules(dir)+';'+(process.env.PSModulePath??'')
 const script="try{[void](Get-FileHash -LiteralPath $env:ComSpec -ErrorAction Stop);'ok'}catch{'failed'}"
 const plain=spawnSync(powershell,['-NoProfile','-Command',script],{env:{...withoutModulePath(process.env),PSModulePath:polluted},encoding:'utf8'})
 assert.equal(plain.stdout.trim(),'failed')
 const key=Object.keys(process.env).find(k=>k.toLowerCase()==='psmodulepath')??'PSModulePath',before=process.env[key]
 process.env[key]=polluted
 try{
  const report=JSON.parse(await native('preflight.ps1',[],{collect:true}))
  assert.equal(report.edition,'Desktop')
  assert.ok(Object.values(report.commands).every(v=>v===true),JSON.stringify(report.commands))
  // The existing DPAPI step goes through the same launcher.
  const secret=Buffer.from('a'.repeat(64)).toString('base64')
  const protectedValue=await native('protect.ps1',['-Mode','Protect'],{input:secret,collect:true})
  assert.equal(await native('protect.ps1',['-Mode','Unprotect'],{input:protectedValue,collect:true}),secret)
  assert.equal(process.env[key],polluted)
 }finally{if(before===undefined)delete process.env[key];else process.env[key]=before}
}))

const shell={version:'5.1',edition:'Desktop',commands:{'Get-FileHash':true},uri_registered:false,uri_command:null}
const fake=value=>async()=>JSON.stringify(value)

test('report is ready for a consistent synthetic setup and changes nothing',()=>temporary(async dir=>{
 const {config}=await syntheticEngine(dir),path=join(dir,'config.json'),local=join(dir,'local')
 await writeFile(path,JSON.stringify(config));await mkdir(local)
 const before=await tree(dir)
 const report=await preflight({configPath:path,env:{LOCALAPPDATA:local},runNative:fake(shell)})
 assert.deepEqual([report.ready,report.blockers,report.destination.state,report.uri,report.engine.ok],[true,[],'absent','absent',true])
 assert.deepEqual(await tree(dir),before)
}))

test('each blocker is reported with a fixed code',()=>temporary(async dir=>{
 const {root,config}=await syntheticEngine(dir),path=join(dir,'config.json'),local=join(dir,'local')
 await mkdir(local)
 const run=async(value,options={})=>{await writeFile(path,JSON.stringify(value));return preflight({configPath:path,env:{LOCALAPPDATA:local},runNative:fake(shell),...options})}
 assert.deepEqual((await run({...config,enabled:false,serverOrigin:'https://console.example.invalid'})).blockers,['ENABLED_CONFIGURATION_REQUIRED','SERVER_ORIGIN_PLACEHOLDER'])
 assert.deepEqual((await run({...config,serverOrigin:'http://console.example.test'})).blockers,['AGENT_CONFIG_REJECTED'])
 assert.deepEqual((await run({...config,databaseId:'00000000-0000-4000-8000-000000000002'})).blockers,['AGENT_DATABASE_POLICY_MISMATCH'])
 assert.deepEqual((await run({...config,engineManifestSha256:'0'.repeat(64)})).blockers,['AGENT_ENGINE_CHANGED'])
 assert.deepEqual((await run(config,{nodeVersion:'v22.0.0'})).blockers,['NODE_24_REQUIRED'])
 assert.deepEqual((await run(config,{runNative:fake({...shell,commands:{'Get-FileHash':false}})})).blockers,['NATIVE_MODULES_UNAVAILABLE'])
 assert.deepEqual((await run(config,{runNative:async()=>{throw new Error('x')}})).blockers,['NATIVE_POWERSHELL_FAILED'])
 assert.deepEqual((await run(config,{runNative:fake({...shell,uri_registered:true,uri_command:'"x" "y"'})})).blockers,['PROTOCOL_ALREADY_REGISTERED'])
 await writeFile(join(root,'file1.txt'),'changed')
 assert.deepEqual((await run(config)).blockers,['AGENT_ENGINE_CHANGED'])
 assert.deepEqual((await preflight({env:{LOCALAPPDATA:local},runNative:fake(shell)})).blockers,['CONFIGURATION_NOT_PROVIDED'])
}))

test('complete files are installed only together with their URI registration',()=>temporary(async dir=>{
 const {config}=await syntheticEngine(dir),path=join(dir,'config.json'),local=join(dir,'local')
 const root=join(local,'SobaeWorks','BackupAgent'),release=join(root,'release-x')
 await mkdir(release,{recursive:true});await writeFile(path,JSON.stringify(config))
 await writeFile(join(release,'release.json'),'{}');await writeFile(join(root,'agent.config.json'),'{}')
 await writeFile(join(root,'installation.json'),JSON.stringify({release_root:release,manifest_sha256:sha('{}')}))
 const run=value=>preflight({configPath:path,env:{LOCALAPPDATA:local},runNative:fake(value)})
 const half=await run(shell)
 assert.deepEqual([half.destination.state,half.blockers],['incomplete',['AGENT_INSTALLATION_INCOMPLETE']])
 const whole=await run({...shell,uri_registered:true,uri_command:'"node" "'+join(release,'src','agent.mjs')+'" --open "%1"'})
 assert.deepEqual([whole.destination.state,whole.uri,whole.blockers],['installed','this_installation',['AGENT_INSTALLATION_ALREADY_EXISTS','PROTOCOL_ALREADY_REGISTERED']])
}))

test('absent, incomplete and installed destinations are told apart',()=>temporary(async dir=>{
 const root=join(dir,'BackupAgent'),release=join(root,'release-x')
 assert.equal((await destinationState(root)).state,'absent')
 await mkdir(release,{recursive:true})
 assert.equal((await destinationState(root)).state,'incomplete')
 await writeFile(join(release,'release.json'),'{}')
 await writeFile(join(root,'agent.config.json'),'{}')
 await writeFile(join(root,'installation.json'),JSON.stringify({release_root:release,manifest_sha256:sha('{}')}))
 assert.equal((await destinationState(root)).state,'installed')
 await writeFile(join(release,'release.json'),'{ }')
 assert.equal((await destinationState(root)).state,'incomplete')
 assert.equal(uriState({uri_registered:true,uri_command:'"node" "'+join(release,'src','agent.mjs')+'" --open "%1"'},release),'this_installation')
 assert.equal(uriState({uri_registered:true,uri_command:'"node" "other"'},release),'other')
}))

// The installer itself, from a committed copy of the helper in a temporary repository.
test('installer: default run only checks; -Run refuses before creating anything',{skip:registryHasHelper()&&'helper is registered on this PC'},()=>temporary(async dir=>{
 const repo=join(dir,'repo'),copy=join(repo,'tools','backup-agent'),local=join(dir,'local')
 await mkdir(copy,{recursive:true});await mkdir(local)
 for(const folder of ['src','windows'])await cp(join(agent,folder),join(copy,folder),{recursive:true})
 const git=(...args)=>{const r=spawnSync('git',['-C',repo,'-c','user.name=synthetic','-c','user.email=synthetic@example.test','-c','core.autocrlf=false',...args],{encoding:'utf8'});assert.equal(r.status,0,r.stderr);return r.stdout.trim()}
 git('init','-q');git('add','tools');git('commit','-q','-m','synthetic')
 const head=git('rev-parse','HEAD')
 const {config}=await syntheticEngine(dir)
 // A placeholder origin: valid for the configuration check, refused by the preflight, so that no
 // path of this test can reach the registry even if a guard above it were missing.
 const path=join(dir,'config.json');await writeFile(path,JSON.stringify({...config,serverOrigin:'https://console.example.invalid'}))
 const env={...withoutModulePath(process.env),LOCALAPPDATA:local,PSModulePath:await pollutedModules(dir)}
 const install=(...args)=>spawnSync(powershell,['-NoProfile','-File',join(copy,'windows','Install-Agent.ps1'),...args],{env,encoding:'utf8',timeout:60000})
 // Windows PowerShell writes its own cache under LOCALAPPDATA (Microsoft folder); only the helper's folder matters.
 const created=async()=>(await readdir(local)).filter(name=>name!=='Microsoft')
 const refused=(result,expected)=>{assert.notEqual(result.status,0);assert.ok((result.stdout+result.stderr).includes(expected),expected+'\n'+result.stdout+result.stderr)}

 const dry=install('-ConfigPath',path)
 assert.equal(dry.status,0,dry.stderr)
 assert.ok(dry.stdout.includes('SERVER_ORIGIN_PLACEHOLDER'))
 assert.deepEqual(await created(),[])
 const check=spawnSync(process.execPath,[join(copy,'src','preflight.mjs'),path],{env,encoding:'utf8',timeout:60000})
 assert.equal(check.status,1)

 refused(install('-Run','-ConfigPath',path,'-ReviewedCommit','0'.repeat(40)),'REVIEWED_COMMIT_MISMATCH')
 refused(install('-Run','-ConfigPath',path,'-ReviewedCommit',head),'AGENT_PREFLIGHT_FAILED')
 assert.deepEqual(await created(),[])
 await writeFile(join(repo,'untracked.txt'),'x')
 refused(install('-Run','-ConfigPath',path,'-ReviewedCommit',head),'CLEAN_REVIEWED_SOURCE_REQUIRED')
 await rm(join(repo,'untracked.txt'))

 const root=join(local,'SobaeWorks','BackupAgent');await mkdir(root,{recursive:true})
 await writeFile(join(root,'keep.txt'),'keep')
 refused(install('-Run','-ConfigPath',path,'-ReviewedCommit',head),'AGENT_INSTALLATION_INCOMPLETE')
 // Files complete but the URI never registered is also an installation that stopped half way.
 await writeFile(join(root,'installation.json'),'{}')
 refused(install('-Run','-ConfigPath',path,'-ReviewedCommit',head),'AGENT_INSTALLATION_INCOMPLETE')
 assert.deepEqual((await readdir(root)).sort(),['installation.json','keep.txt'])
 assert.equal(registryHasHelper(),false)
}))
