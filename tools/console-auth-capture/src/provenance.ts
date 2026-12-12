import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { sha256 } from './config.ts'
import { CaptureError, requireCapture as need } from './errors.ts'
export interface InputHashes {record_sha256:string;freeze_sha256:string;ca_sha256:string}
export interface Provenance {input_hashes:InputHashes;runtime:ReturnType<typeof runtimeProvenance>}
export function runtimeProvenance(repository:string) {
  try{
    const projects=[]
    for(const relative of ['backend','tools/backup-control-safe','tools/migrate-safe','tools/console-auth-capture']){
      const root=join(repository,relative),bytes=readFileSync(join(root,'package-lock.json'))
      const lock=JSON.parse(bytes.toString('utf8'))
      const pkg=JSON.parse(readFileSync(join(root,'package.json'),'utf8'))
      const names=[...Object.keys(pkg.dependencies??{}),...(relative==='tools/console-auth-capture'?['tsx']:[])]
      const installed:Record<string,string>={}
      for(const name of names){
        const version=JSON.parse(readFileSync(join(root,'node_modules',name,'package.json'),'utf8')).version
        need(typeof version==='string' && version===lock.packages?.['node_modules/'+name]?.version,'CAPTURE_DEPENDENCY_VERSION_MISMATCH')
        installed[name]=version
      }
      projects.push({path:relative,lock_sha256:sha256(bytes),installed})
    }
    return {node_version:process.version,projects}
  }catch(error){if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_DEPENDENCY_UNAVAILABLE')}
}
