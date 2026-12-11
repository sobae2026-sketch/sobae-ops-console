// Check of this PC before installation. Read only: no database or Console connection, no token,
// no registry or file change, no capture. Prints codes, versions and local paths of the helper.
//   node src/preflight.mjs [config.json]
import {readFile,lstat} from 'node:fs/promises'
import {join,resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
import {createHash} from 'node:crypto'
import {native} from './agent.mjs'
import {AgentError,validateConfig,verifyEngine,assertPlainPath} from './protocol.mjs'

const present=async p=>{try{await lstat(p);return true}catch(e){if(e.code==='ENOENT')return false;throw e}}
const json=async p=>JSON.parse((await readFile(p,'utf8')).replace(/^﻿/,''))
const sha=async p=>createHash('sha256').update(await readFile(p)).digest('hex')
const code=e=>e instanceof AgentError&&/^AGENT_[A-Z_]+$/.test(e.message)?e.message:'AGENT_CONFIG_UNREADABLE'

// absent: nothing there. installed: record and release agree. incomplete: anything else, for
// example an installation that stopped half way. Nothing is repaired or removed here.
export async function destinationState(root){
 if(!(await present(root)))return {state:'absent',release_root:null}
 try{
  const record=await json(join(root,'installation.json'))
  if(await sha(join(record.release_root,'release.json'))!==record.manifest_sha256||!(await present(join(root,'agent.config.json'))))throw new Error()
  return {state:'installed',release_root:record.release_root}
 }catch{return {state:'incomplete',release_root:null}}
}
export function uriState(shell,releaseRoot){
 if(!shell.uri_registered)return 'absent'
 return releaseRoot&&typeof shell.uri_command==='string'&&shell.uri_command.includes('"'+join(releaseRoot,'src','agent.mjs')+'"')?'this_installation':'other'
}
export async function preflight({configPath,env=process.env,nodeVersion=process.version,runNative=native}={}){
 const blockers=[]
 const nodeOk=/^v24\./.test(nodeVersion)
 if(!nodeOk)blockers.push('NODE_24_REQUIRED')
 if(env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||env.NODE_OPTIONS)blockers.push('AGENT_UNSAFE_ENVIRONMENT')

 let shell={commands:{},uri_registered:false,uri_command:null}
 try{shell=JSON.parse(await runNative('preflight.ps1',[],{collect:true}))}catch{blockers.push('NATIVE_POWERSHELL_FAILED')}
 const missing=Object.entries(shell.commands??{}).filter(([,ok])=>ok!==true).map(([name])=>name)
 if(missing.length)blockers.push('NATIVE_MODULES_UNAVAILABLE')

 const config={provided:Boolean(configPath)}
 let engine={checked:false}
 if(!configPath)blockers.push('CONFIGURATION_NOT_PROVIDED')
 else try{
  const value=await json(await assertPlainPath(configPath))
  config.enabled=value?.enabled===true
  config.plaintext_exception=value?.allowPlaintextException===true
  // The shape is checked as if enabled, so that a disabled template can be inspected too.
  const checked=validateConfig({...value,enabled:true})
  config.server_origin=checked.serverOrigin
  config.engine_package_id=checked.enginePackageId
  config.database_id=checked.databaseId
  if(!config.enabled)blockers.push('ENABLED_CONFIGURATION_REQUIRED')
  if(new URL(checked.serverOrigin).hostname.endsWith('.invalid'))blockers.push('SERVER_ORIGIN_PLACEHOLDER')
  engine={checked:true,manifest_sha256:checked.engineManifestSha256,ok:false}
  await verifyEngine(checked)
  engine.ok=true
 }catch(e){blockers.push(code(e))}

 let destination={state:'unknown',release_root:null}
 if(!env.LOCALAPPDATA)blockers.push('AGENT_WINDOWS_REQUIRED')
 else{
  destination={path:join(env.LOCALAPPDATA,'SobaeWorks','BackupAgent')}
  destination={...destination,...await destinationState(destination.path)}
  // The URI is registered last: files without it are an installation that stopped half way.
  if(destination.state==='installed'&&uriState(shell,destination.release_root)!=='this_installation')destination.state='incomplete'
  if(destination.state==='installed')blockers.push('AGENT_INSTALLATION_ALREADY_EXISTS')
  if(destination.state==='incomplete')blockers.push('AGENT_INSTALLATION_INCOMPLETE')
 }
 const uri=uriState(shell,destination.release_root)
 if(uri!=='absent')blockers.push('PROTOCOL_ALREADY_REGISTERED')

 return {ready:blockers.length===0,blockers,node:{version:nodeVersion,ok:nodeOk},
  powershell:{version:shell.version??null,edition:shell.edition??null,missing_commands:missing},
  config,engine,destination,uri}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const args=process.argv.slice(2)
 if(args.length>1){console.error('AGENT_ARGUMENTS_REJECTED');process.exitCode=1}
 else preflight({configPath:args[0]}).then(report=>{console.log(JSON.stringify(report,null,2));process.exitCode=report.ready?0:1},
  ()=>{console.error('PREFLIGHT_FAILED');process.exitCode=1})
}
