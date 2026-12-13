import { open, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { ControlConnectionOptions } from '../../../backend/src/backup/connection.ts'
import { runProcess, minimalEnvironment } from './process.ts'
import { CaptureError, requireCapture as need } from './errors.ts'
import { sha256 } from './config.ts'
export type DumpPart='schema'|'data'|'control-schema'|'control-data'
export interface DumpRequest {part:DumpPart; output:string; schemas:string[]; snapshot?:string}
export type DumpRunner=((request:DumpRequest)=>Promise<void>) & {version:string}
export const PG_DUMP='C:\\Program Files\\PostgreSQL\\17\\bin\\pg_dump.exe'
export function dumpArguments(r: DumpRequest): string[] {
  need(['schema','data','control-schema','control-data'].includes(r.part) && r.schemas.length>0 && r.schemas.every(s=>['auth','backup_control','backup_control_meta'].includes(s)),'CAPTURE_SCHEMA_SCOPE_INVALID')
  if(r.part.startsWith('control-'))need(r.schemas.includes('backup_control'),'CAPTURE_SCHEMA_SCOPE_INVALID')
  if(r.snapshot)need(/^[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+$/.test(r.snapshot),'CAPTURE_SNAPSHOT_INVALID')
  const control=r.part.startsWith('control-'), schema=r.part.endsWith('schema')||r.part==='schema'
  return ['--no-password','--lock-wait-timeout=15000',...(r.snapshot?['--snapshot='+r.snapshot]:[]),
    ...(schema?['--schema-only','--format=plain']:['--data-only','--format=custom']),
    ...(control?['--schema=backup_control','--role=sobae_backup_control_owner','--enable-row-security']:
      schema?['--exclude-schema=backup_control']:r.schemas.filter(s=>s!=='backup_control').map(s=>'--schema='+s)),
    '--file='+r.output]
}
export function libpqEnvironment(c: ControlConnectionOptions,caFile:string,temp:string): NodeJS.ProcessEnv {
  return {...minimalEnvironment(temp),PGHOST:c.host,PGPORT:String(c.port),PGDATABASE:c.database,PGUSER:c.username,
    PGPASSWORD:c.password,PGSSLMODE:'verify-full',PGSSLROOTCERT:caFile,PGCONNECT_TIMEOUT:'10',
    PGPASSFILE:join(temp,'no-password-file'),PGAPPNAME:'sobae-auth-capture-readonly',
    PGOPTIONS:'-c default_transaction_read_only=on -c row_security=off -c statement_timeout=300000 -c lock_timeout=15000'}
}
export async function nativeRunner(c:ControlConnectionOptions,caFile:string,temp:string,signal?:AbortSignal):Promise<DumpRunner> {
  const env=libpqEnvironment(c,caFile,temp)
  const version=(await runProcess(PG_DUMP,['--version'],minimalEnvironment(temp),{timeout:10000,signal})).toString()
  need(version.trim().startsWith('pg_dump (PostgreSQL) 17.'),'CAPTURE_PGDUMP_VERSION_UNSUPPORTED')
  const runner:DumpRunner=Object.assign(async(r:DumpRequest)=>{
    try{await runProcess(PG_DUMP,dumpArguments(r),env,{signal})}
    catch(error){if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_DUMP_FAILED')}
    const fd=await open(r.output,'r');const head=Buffer.alloc(4096)
    let bytes:Buffer
    try{const result=await fd.read(head,0,head.length,0);bytes=head.subarray(0,result.bytesRead)}finally{await fd.close()}
    need(bytes.length>0 && (r.part.endsWith('data')?bytes.subarray(0,5).toString()==='PGDMP':bytes.toString('utf8').includes('PostgreSQL database dump')),'CAPTURE_ARCHIVE_INVALID')
  },{version:version.trim()})
  return runner
}
// Only the two outer psql guards vary between plain pg_dump runs. Never strip lines in a function body.
export function schemaDigest(text:string):string {
  const lines=text.replace(/\r\n/g,'\n').split('\n')
  const first=lines.findIndex(line=>/^\\restrict [A-Za-z0-9]+$/.test(line))
  let last=-1
  for(let i=lines.length-1;i>=0;i--)if(/^\\unrestrict [A-Za-z0-9]+$/.test(lines[i])){last=i;break}
  if(first>=0||last>=0){
    need(first>=0 && first<20 && last>first && lines.length-last<20
      && lines[first].slice(10)===lines[last].slice(12),'CAPTURE_SCHEMA_GUARD_INVALID')
    lines[first]='\\restrict <capture-guard>';lines[last]='\\unrestrict <capture-guard>'
  }
  return sha256(lines.join('\n'))
}
export async function copyCa(path:string,ca:string):Promise<void>{await writeFile(path,ca,{flag:'wx'})}
