import { createHash, X509Certificate } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { resolve, relative, isAbsolute, sep } from 'node:path'
import { readFileSync } from 'node:fs'
import { minimalEnvironment } from './process.ts'
import { checkedControlCa, parseControlConnection, type ControlConnectionOptions } from '../../../backend/src/backup/connection.ts'
import { loadProfile, type Profile } from '../../backup-control-safe/src/profile.ts'
import { CaptureError, requireCapture as need } from './errors.ts'

export const PROJECT = 'ijaytypfodbfxnhhsxmt'
export const sha256 = (input: string | Buffer): string => createHash('sha256').update(input).digest('hex')
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export interface RecordFile {
  project_ref: string; auth_issuer: string; auth_anchor_user_id: string
  endpoint: string; ca_sha256: string; source: string; confirmed_by: string; confirmed_at: string
}
export interface FreezeFile {
  project_ref: string; source: string; confirmed_by: string; starts_at: string; expires_at: string; scopes: string[]
}
export interface Args {
  command: 'preflight' | 'capture' | 'verify-files'
  record?: string; ca?: string; freeze?: string; commit?: string
  directory?: string; expectedManifest?: string
}
export function parseArgs(argv: string[]): Args {
  const [command, ...rest] = argv
  need(['preflight','capture','verify-files'].includes(command), 'CAPTURE_ARGUMENT_INVALID')
  const allowed = command === 'verify-files' ? ['directory','expected-manifest'] : ['record','ca','freeze','commit']
  const values = new Map<string,string>()
  for (const arg of rest) {
    const m = /^--([a-z-]+)=(.+)$/.exec(arg)
    need(m && allowed.includes(m[1]) && !values.has(m[1]), 'CAPTURE_ARGUMENT_INVALID')
    values.set(m[1],m[2])
  }
  for (const key of (command==='preflight'?['record','ca','freeze']:allowed)) need(values.has(key), 'CAPTURE_ARGUMENT_REQUIRED')
  if (values.has('commit')) need(/^[0-9a-f]{40}$/.test(values.get('commit')!), 'CAPTURE_COMMIT_INVALID')
  if (values.has('expected-manifest')) need(/^[0-9a-f]{64}$/.test(values.get('expected-manifest')!), 'CAPTURE_MANIFEST_HASH_INVALID')
  return { command: command as Args['command'], record:values.get('record'), ca:values.get('ca'), freeze:values.get('freeze'),
    commit:values.get('commit'), directory:values.get('directory'), expectedManifest:values.get('expected-manifest') }
}
export function outsideRepository(path: string, repository: string): string {
  const absolute = resolve(path), r = relative(resolve(repository),absolute)
  need(isAbsolute(path) && r !== '' && (r==='..' || r.startsWith('..'+sep) || isAbsolute(r)), 'CAPTURE_INPUT_IN_REPOSITORY')
  return absolute
}
export function loadJson<T>(path: string): T {
  try { return JSON.parse(readFileSync(path,'utf8').replace(/^\uFEFF/,'')) as T }
  catch { throw new CaptureError('CAPTURE_RECORD_UNREADABLE') }
}
const keys = (value: object, names: string[]) => Object.keys(value).sort().join() === [...names].sort().join()
export function checkedRecord(value: RecordFile, now = Date.now()): RecordFile {
  need(value && keys(value,['project_ref','auth_issuer','auth_anchor_user_id','endpoint','ca_sha256','source','confirmed_by','confirmed_at']), 'CAPTURE_RECORD_INVALID')
  need(value.project_ref === PROJECT && value.auth_issuer === 'https://'+PROJECT+'.supabase.co/auth/v1'
    && UUID.test(value.auth_anchor_user_id) && value.source === 'supabase-dashboard'
    && typeof value.confirmed_by === 'string' && value.confirmed_by.trim()
    && /^\d{4}-\d{2}-\d{2}$/.test(value.confirmed_at)
    && Number.isFinite(Date.parse(value.confirmed_at)) && new Date(value.confirmed_at).toISOString().slice(0,10)===value.confirmed_at
    && Date.parse(value.confirmed_at) <= now+24*60*60*1000
    && /^[a-f0-9]{64}$/.test(value.ca_sha256), 'CAPTURE_RECORD_INVALID')
  need(typeof value.endpoint === 'string' && (value.endpoint === 'db.'+PROJECT+'.supabase.co'
    || /^aws-[0-9]+-[a-z0-9-]+\.pooler\.supabase\.com$/.test(value.endpoint)), 'CAPTURE_ENDPOINT_INVALID')
  return value
}
export function checkedFreeze(value: FreezeFile, now = Date.now()): FreezeFile {
  need(value && keys(value,['project_ref','source','confirmed_by','starts_at','expires_at','scopes'])
    && value.project_ref === PROJECT && value.source === 'operator-change-freeze'
    && typeof value.confirmed_by === 'string' && value.confirmed_by.trim()
    && Array.isArray(value.scopes) && [...value.scopes].sort().join() === 'auth-quiet,auth-settings,database-ddl,roles', 'CAPTURE_FREEZE_INVALID')
  const start=Date.parse(value.starts_at), end=Date.parse(value.expires_at)
  need(Number.isFinite(start) && Number.isFinite(end) && start <= now && now < end
    && end-start <= 4*60*60*1000 && now-start <= 4*60*60*1000, 'CAPTURE_FREEZE_EXPIRED')
  return value
}
export function checkedCa(input: string | Buffer, expected: string, now=Date.now()): string {
  try {
    const bytes=Buffer.isBuffer(input)?input:Buffer.from(input,'utf8')
    const pem=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)
    checkedControlCa(pem)
    need(sha256(bytes)===expected,'CAPTURE_CA_MISMATCH')
    const blocks=pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!
    for(const block of blocks) {
      const cert=new X509Certificate(block)
      need(cert.ca && Date.parse(cert.validFrom)<=now && now<Date.parse(cert.validTo),'CAPTURE_CA_INVALID')
    }
    return pem
  } catch(error) { if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_CA_INVALID') }
}
export function checkedConnection(url: string | undefined, ca: string, record: RecordFile): ControlConnectionOptions {
  need(url,'CAPTURE_URL_MISSING')
  need(ca.trim(),'CAPTURE_CA_INVALID')
  try {
    const c=parseControlConnection(url,ca,PROJECT)
    const username=record.endpoint.endsWith('.pooler.supabase.com')?'postgres.'+PROJECT:'postgres'
    need(c.host===record.endpoint && c.port===5432 && c.database==='postgres' && c.username===username && c.password,'CAPTURE_TARGET_MISMATCH')
    return c
  } catch(error) { if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_URL_INVALID') }
}
export function safeEnvironment(env: NodeJS.ProcessEnv): void {
  need(!env.NODE_OPTIONS && env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' && !Object.keys(env).some(k=>/^GIT_/i.test(k)), 'CAPTURE_UNSAFE_ENVIRONMENT')
}
export function productionProfile(file: string): Profile {
  const p=loadProfile(file,'production')
  need(p.project_ref===PROJECT && p.auth_issuer==='https://'+PROJECT+'.supabase.co/auth/v1', 'CAPTURE_PROFILE_INVALID')
  return p
}
export const GIT='C:\\Program Files\\Git\\cmd\\git.exe'
export function gitEnvironment(source:NodeJS.ProcessEnv=process.env):NodeJS.ProcessEnv {
  return {...minimalEnvironment(source.TEMP??'C:\\Windows\\Temp',source),
    GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_SYSTEM:'NUL',GIT_CONFIG_GLOBAL:'NUL',GIT_CONFIG_COUNT:'0'}
}
export function consumeConnectionUrl(env:NodeJS.ProcessEnv=process.env):string|undefined {
  const value=env.CONSOLE_AUTH_CAPTURE_DATABASE_URL
  delete env.CONSOLE_AUTH_CAPTURE_DATABASE_URL
  return value
}
export function checkedSource(repository: string, requested: string): string {
  try {
    safeEnvironment(process.env)
    const run=(args: string[])=>execFileSync(GIT,['--no-optional-locks','--work-tree='+repository,
      '-c','core.fsmonitor=false','-c','core.ignoreStat=false','-c','core.untrackedCache=false',
      '-c','core.excludesFile=NUL',...args],
      {cwd:repository,env:gitEnvironment(),encoding:'utf8',windowsHide:true,stdio:['ignore','pipe','pipe']}).trim()
    need(run(['rev-parse','HEAD'])===requested,'CAPTURE_COMMIT_MISMATCH')
    const index=run(['ls-files','-v','-z'])
    need(index.split('\0').filter(Boolean).every(line=>line.startsWith('H ')),'CAPTURE_SOURCE_INDEX_FLAGS')
    need(run(['status','--porcelain','--untracked-files=all'])==='','CAPTURE_SOURCE_NOT_CLEAN')
    // Use reviewed per-directory .gitignore rules only: info/exclude must not hide untracked code.
    need(run(['ls-files','--others','--exclude-per-directory=.gitignore','-z'])==='','CAPTURE_SOURCE_NOT_CLEAN')
    need(run(['ls-files','tools/console-auth-capture/src/cli.ts'])!=='','CAPTURE_SOURCE_NOT_COMMITTED')
    return requested
  } catch(error) { if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_GIT_UNAVAILABLE') }
}
