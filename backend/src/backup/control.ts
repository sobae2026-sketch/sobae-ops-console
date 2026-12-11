import postgres from 'postgres'
import { identityFromVerifiedClaims } from './identity.js'
import { ControlConnectionError, parseControlConnection } from './connection.js'
import type { Context } from 'hono'
import { getAdminClient, type AuthVariables } from '../auth/middleware.js'

export class BackupError extends Error {
  constructor(public code: string, public status: number) { super(code) }
}
const codes = new Map<string, number>([
  ['BACKUP_NOT_AUTHORIZED',403],['BACKUP_MFA_REQUIRED',403],['BACKUP_DEVICE_REJECTED',403],
  ['BACKUP_ENROLLMENT_REJECTED',403],['BACKUP_INPUT_INVALID',422],['BACKUP_REQUEST_CHANGED',409],
  ['BACKUP_OPERATION_REJECTED',422],['BACKUP_PERMIT_EXPIRED_OR_USED',409],['BACKUP_JOB_REJECTED',403],
  ['BACKUP_STATE_REJECTED',409],['BACKUP_RESULT_INVALID',422],['BACKUP_CAPTURE_DISABLED',503],
  ['CONTROL_BINDING_MISMATCH',503],['CONTROL_RUNTIME_ROLE_REJECTED',503],
])
export function safeBackupError(error: unknown): BackupError {
  if (error instanceof BackupError) return error
  if (error instanceof Error && codes.has(error.message)) return new BackupError(error.message,codes.get(error.message)!)
  if (error && typeof error==='object' && 'code' in error && ['22P02','22007','22008'].includes(String(error.code)))
    return new BackupError('BACKUP_INPUT_INVALID',422)
  return new BackupError('BACKUP_CONTROL_UNAVAILABLE',503)
}
export function parseControlConfiguration(env:NodeJS.ProcessEnv) {
  const url=env.BACKUP_CONTROL_DATABASE_URL, project=env.BACKUP_CONTROL_PROJECT_REF, authUrl=env.SUPABASE_URL
  if (!url || !project || !authUrl) throw new BackupError('BACKUP_CONTROL_NOT_CONFIGURED',503)
  let auth:URL
  try { auth=new URL(authUrl) } catch { throw new BackupError('BACKUP_CONTROL_NOT_CONFIGURED',503) }
  if (auth.protocol!=='https:' || auth.hostname!==project+'.supabase.co' || auth.username || auth.password || auth.search || auth.hash
    || url===env.DATABASE_URL)
    throw new BackupError('CONTROL_BINDING_MISMATCH',503)
  // Errors from here on carry a fixed code only; the URL and the PEM are never attached.
  try { return {project,connection:parseControlConnection(url,env.BACKUP_CONTROL_TLS_CA_PEM,project)} }
  catch (error) { throw new BackupError(error instanceof ControlConnectionError?error.code:'CONTROL_BINDING_MISMATCH',503) }
}
let connection:postgres.Sql|undefined
function controlConnection() {
  const config=parseControlConfiguration(process.env)
  connection??=postgres({...config.connection,prepare:false,max:3,connect_timeout:10,idle_timeout:20,onnotice:()=>{}})
  return {sql:connection,project:config.project}
}
export async function operatorIdentity(c:Context<{Variables:AuthVariables}>) {
  const config=parseControlConfiguration(process.env)
  const token=c.req.header('authorization')?.replace(/^Bearer /,'')
  const auth=getAdminClient()
  if (!token || !auth) throw new BackupError('BACKUP_AUTH_REQUIRED',401)
  const {data,error}=await auth.auth.getClaims(token)
  if (error || !data?.claims || data.claims.sub!==c.get('user').id
    || data.claims.iss!=='https://'+config.project+'.supabase.co/auth/v1')
    throw new BackupError('BACKUP_AUTH_REQUIRED',401)
  try{return identityFromVerifiedClaims(data.claims,config.project,c.get('user').id)}catch{throw new BackupError('BACKUP_AUTH_REQUIRED',401)}
}
export async function overview(c:Context<{Variables:AuthVariables}>) {
  const actor=await operatorIdentity(c),{sql,project}=controlConnection()
  const rows=await sql.unsafe('select backup_control.fn_overview($1,$2::uuid) as result',[project,actor.id])
  return rows[0].result
}
export async function operatorCommand(c:Context<{Variables:AuthVariables}>,command:string,input:Record<string,unknown>) {
  const actor=await operatorIdentity(c),{sql,project}=controlConnection()
  const rows=await sql.unsafe('call backup_control.proc_operator_command($1,$2::uuid,$3,$4,$5::jsonb,null)',
    [project,actor.id,actor.aal,command,sql.json(input as postgres.JSONValue)])
  return rows[0].p_result
}
export async function agentCommand(command:string,token:string,input:Record<string,unknown>) {
  const {sql,project}=controlConnection()
  const rows=await sql.unsafe('call backup_control.proc_agent_command($1,$2,$3,$4::jsonb,null)',
    [project,command,token,sql.json(input as postgres.JSONValue)])
  return rows[0].p_result
}

export async function closeControlConnection(){const old=connection;connection=undefined;if(old)await old.end({timeout:5})}
