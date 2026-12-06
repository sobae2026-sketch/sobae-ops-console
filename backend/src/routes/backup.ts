import { Hono, type Context } from 'hono'
import type { ContentfulStatusCode } from 'hono/utils/http-status'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { bodyLimit } from 'hono/body-limit'
import type { AuthVariables } from '../auth/middleware.js'
import { agentCommand,operatorCommand,overview,safeBackupError } from '../backup/control.js'

function failure(c:Context,error:unknown) {
  const safe=safeBackupError(error)
  return c.json({error:safe.code,message:safe.code},safe.status as ContentfulStatusCode)
}
const invalid=(c:Context)=>c.json({error:'BACKUP_INPUT_INVALID',message:'BACKUP_INPUT_INVALID'},422)
const hook=(result:{success:boolean},c:Context)=>{if(!result.success)return invalid(c)}
const backup=new Hono<{Variables:AuthVariables}>()
backup.use('*',async(c,next)=>{c.header('Cache-Control','no-store');await next()})
backup.use('*',bodyLimit({maxSize:4096,onError:invalid}))
backup.onError((e,c)=>failure(c,e))
backup.get('/overview',async c=>c.json(await overview(c)))
backup.post('/pair',zValidator('json',z.object({label:z.string()}).strict(),hook),async c=>
  c.json(await operatorCommand(c,'pair',c.req.valid('json'))))
backup.post('/revoke',zValidator('json',z.object({device_id:z.string()}).strict(),hook),async c=>
  c.json(await operatorCommand(c,'revoke',c.req.valid('json'))))
backup.post('/jobs',zValidator('json',z.object({device_id:z.string(),request_id:z.string()}).strict(),hook),async c=>
  c.json(await operatorCommand(c,'capture',c.req.valid('json'))))
export default backup

// Native helper only: no cookies, no CORS, no business DB connection.
export const backupAgent=new Hono()
backupAgent.use('*',async(c,next)=>{
  c.header('Cache-Control','no-store')
  if(c.req.header('Origin'))return c.json({error:'BACKUP_AGENT_ORIGIN_REJECTED'},403)
  await next()
})
backupAgent.use('*',bodyLimit({maxSize:8192,onError:invalid}))
backupAgent.onError((e,c)=>failure(c,e))
const bearer=(header:string|undefined)=>header?.startsWith('Bearer ')?header.slice(7):''
backupAgent.post('/enroll',zValidator('json',z.object({device_token:z.string()}).strict(),hook),async c=>
  c.json(await agentCommand('enroll',bearer(c.req.header('authorization')),c.req.valid('json'))))
backupAgent.post('/claim',zValidator('json',z.object({device_id:z.string(),job_id:z.string()}).strict(),hook),async c=>
  c.json(await agentCommand('claim',bearer(c.req.header('authorization')),c.req.valid('json'))))
backupAgent.post('/event',zValidator('json',z.object({
  device_id:z.string(),job_id:z.string(),event:z.string(),data:z.record(z.string(),z.unknown()),
}).strict(),hook),async c=>
  c.json(await agentCommand('event',bearer(c.req.header('authorization')),c.req.valid('json'))))

backupAgent.post('/status',zValidator('json',z.object({device_id:z.string(),job_id:z.string()}).strict(),hook),async c=>
  c.json(await agentCommand('status',bearer(c.req.header('authorization')),c.req.valid('json'))))
