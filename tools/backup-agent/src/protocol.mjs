import {readFile,lstat} from 'node:fs/promises'
import {resolve,join,sep,isAbsolute} from 'node:path'
import {createHash} from 'node:crypto'
export const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
export const hash=/^[0-9a-f]{64}$/
export class AgentError extends Error {}
export function parseJobUri(text){
 let url;try{url=new URL(text)}catch{throw new AgentError('AGENT_URI_REJECTED')}
 const id=url.pathname.slice(1)
 if(url.protocol!=='sobae-backup:'||url.hostname!=='job'||url.username||url.password||url.port||url.search||url.hash||!uuid.test(id)||url.pathname!=='/'+id||text!=='sobae-backup://job/'+id)
  throw new AgentError('AGENT_URI_REJECTED')
 return id
}
export function validateConfig(value){
 const allowed=['enabled','serverOrigin','engineRoot','enginePackageId','engineManifestSha256','databaseId','allowPlaintextException']
 if(!value||Array.isArray(value)||Object.keys(value).some(k=>!allowed.includes(k))||value.enabled!==true
 ||typeof value.allowPlaintextException!=='boolean'||typeof value.engineRoot!=='string'||!isAbsolute(value.engineRoot)
 ||!uuid.test(value.databaseId)||!hash.test(value.engineManifestSha256)||!/^[a-zA-Z0-9._-]{1,80}$/.test(value.enginePackageId))
  throw new AgentError('AGENT_CONFIG_REJECTED')
 let url;try{url=new URL(value.serverOrigin)}catch{throw new AgentError('AGENT_CONFIG_REJECTED')}
 if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||!['','/'].includes(url.pathname))
  throw new AgentError('AGENT_CONFIG_REJECTED')
 return Object.freeze({...value,serverOrigin:url.origin})
}
export function validateClaim(value,jobId,config){
 const fields=['job_id','action','database_id','package_id','package_sha256','request_digest']
 if(!value||Array.isArray(value)||Object.keys(value).length!==fields.length||Object.keys(value).some(k=>!fields.includes(k))
 ||value.job_id!==jobId||value.action!=='capture'||value.database_id!==config.databaseId
 ||value.package_id!==config.enginePackageId||value.package_sha256!==config.engineManifestSha256||!hash.test(value.request_digest))
  throw new AgentError('AGENT_CLAIM_REJECTED')
 return value
}
export async function assertPlainPath(path){
 const full=resolve(path);let current=full
 while(true){
  try{const info=await lstat(current);if(info.isSymbolicLink())throw new AgentError('AGENT_LINK_REJECTED')}catch(e){if(e.code!=='ENOENT')throw e}
  const parent=resolve(current,'..');if(parent===current)break;current=parent
 }
 return full
}
export async function verifyEngine(config){
 const root=await assertPlainPath(config.engineRoot),manifestPath=join(root,'OPS_MANIFEST.sha256')
 const manifest=await readFile(manifestPath)
 if(createHash('sha256').update(manifest).digest('hex')!==config.engineManifestSha256)throw new AgentError('AGENT_ENGINE_CHANGED')
 const lines=manifest.toString('utf8').replace(/^\uFEFF/,'').trim().split(/\r?\n/)
 if(lines.length!==18)throw new AgentError('AGENT_ENGINE_MANIFEST_REJECTED')
 const names=new Set()
 for(const line of lines){
  const m=/^([0-9a-f]{64})  ([a-zA-Z0-9_.\/-]+)$/.exec(line)
  if(!m||m[2].split('/').some(x=>!x||x==='.'||x==='..')||names.has(m[2]))throw new AgentError('AGENT_ENGINE_MANIFEST_REJECTED')
  names.add(m[2]);const file=await assertPlainPath(join(root,m[2]))
  if(!file.startsWith(root+sep)||createHash('sha256').update(await readFile(file)).digest('hex')!==m[1])throw new AgentError('AGENT_ENGINE_CHANGED')
 }
 const engine=JSON.parse((await readFile(join(root,'config.json'),'utf8')).replace(/^\uFEFF/,''))
 if(engine.ExpectedDatabaseId!==config.databaseId)throw new AgentError('AGENT_DATABASE_POLICY_MISMATCH')
 return engine
}
export async function remote(config,path,token,body){
 if(!['enroll','claim','status','event'].includes(path)||!/^[0-9a-f]{64}$/.test(token))throw new AgentError('AGENT_REQUEST_REJECTED')
 let response
 try{response=await fetch(config.serverOrigin+'/agent/backup/'+path,{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
  headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)})}
 catch{throw new AgentError('AGENT_NETWORK_FAILED')}
 const reader=response.body?.getReader()
 if(!reader)throw new AgentError('AGENT_RESPONSE_REJECTED')
 const chunks=[];let total=0
 while(true){const part=await reader.read();if(part.done)break;total+=part.value.length;if(total>8192){await reader.cancel();throw new AgentError('AGENT_RESPONSE_REJECTED')}chunks.push(Buffer.from(part.value))}
 let value;try{value=JSON.parse(Buffer.concat(chunks).toString('utf8'))}catch{throw new AgentError('AGENT_RESPONSE_REJECTED')}
 if(!response.ok)throw new AgentError('AGENT_REMOTE_REJECTED')
 return value
}
