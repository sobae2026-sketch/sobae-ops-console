import { readFile, writeFile, stat } from 'node:fs/promises'
import { join } from 'node:path'
import type postgres from 'postgres'
import { HANDLERS, defaultPaths, type Context } from '../../backup-control-safe/src/commands.ts'
import { catalogLines } from '../../backup-control-safe/src/catalog.ts'
import { CaptureError, requireCapture as need, safeCode } from './errors.ts'
import type { Provenance } from './provenance.ts'
import { settings, inventory, globalRoles, assertReadable, sequences, dataDigests } from './catalog.ts'
import { sha256 } from './config.ts'
import { schemaDigest, type DumpRunner, type DumpRequest } from './native.ts'
import { createStage, newJson, hashFile, finalize, purgeFailedStage, TOOL, type Storage, type Manifest } from './storage.ts'

const readonly=<T>(sql:postgres.Sql,fn:(tx:postgres.TransactionSql)=>Promise<T>)=>sql.begin('isolation level repeatable read read only',fn) as Promise<T>
export async function checkedControl(c:Context):Promise<Record<string,unknown>> {
  try{
    const status=await HANDLERS.status({...c,args:{...c.args,command:'status'}})
    need(status.state==='UNINITIALIZED'||status.state==='INITIALIZED','CAPTURE_CONTROL_STATE_INVALID')
    if(status.state==='INITIALIZED')need(status.pending===0 && status.catalog_drift===0 && status.settings_drift===null,'CAPTURE_CONTROL_STATE_INVALID')
    await HANDLERS.plan({...c,args:{...c.args,command:'plan'}})
    return status
  }catch(error){if(error instanceof CaptureError)throw error;throw new CaptureError('CAPTURE_CONTROL_STATE_INVALID')}
}
export function controlContext(sql:postgres.Sql,profile:Context['profile'],anchor:string,commit:string):Context {
  return {sql,profile,record:{auth_anchor_user_id:anchor},commit,
    args:{command:'status',environment:profile.environment,targetRecord:'operator-record',disable:false},
    paths:defaultPaths(join(TOOL,'..','backup-control-safe')),
    confirm:async()=>{throw new CaptureError('CAPTURE_WRITE_NOT_SUPPORTED')},
    password:async()=>{throw new CaptureError('CAPTURE_WRITE_NOT_SUPPORTED')}}
}
// Only the already reviewed read handlers may use this transaction facade. Any other SQL API fails closed.
function snapshotContext(c:Context,tx:postgres.TransactionSql):Context {
  const facade=new Proxy(()=>{throw new CaptureError('CAPTURE_SNAPSHOT_API_UNSUPPORTED')},{get:(_target,key)=>{
    need(key==='begin','CAPTURE_SNAPSHOT_API_UNSUPPORTED')
    return async(options:string,fn:(tx:postgres.TransactionSql)=>Promise<unknown>)=>{
      need(options==='isolation level repeatable read read only','CAPTURE_SNAPSHOT_API_UNSUPPORTED')
      return fn(tx)
    }
  }}) as unknown as postgres.Sql
  return {...c,sql:facade}
}
interface CaptureDependencies {
  context:Context; storage:Storage; ca:string; provenance:Provenance
  makeRunner:(caFile:string,temp:string)=>Promise<DumpRunner>
  inspectCreated:(directory:string)=>Promise<void>
  sourceCheck:()=>void
  freezeCheck:()=>void
  signal?:AbortSignal
}
export async function capture(d:CaptureDependencies):Promise<{directory:string;manifest_sha256:string;files:number}> {
  const {context:c}=d
  const cancelled=()=>need(!d.signal?.aborted,'CAPTURE_CANCELLED')
  cancelled();d.sourceCheck();d.freezeCheck()
  const state=await checkedControl(c)
  const initialized=state.state==='INITIALIZED'
  const schemas=initialized?['auth','backup_control','backup_control_meta']:['auth']
  const at=await createStage(d.storage.root)
  let released=false
  try{
    await d.inspectCreated(at.stage)
    const caFile=join(at.bundle,'ca.pem')
    await writeFile(caFile,d.ca,{flag:'wx'})
    const dump=await d.makeRunner(caFile,at.scratch)
    const started=new Date().toISOString()
    let beforeRoles:unknown,beforeSequences:unknown
    const beforeSchemas:Record<string,string>={}
    let beforeInventory:Awaited<ReturnType<typeof inventory>>|undefined
    await readonly(c.sql,async tx=>{
      await settings(tx)
      await tx.unsafe('set local row_security=on')
      const snapshotState=await checkedControl(snapshotContext(c,tx))
      need(sha256(JSON.stringify(snapshotState))===sha256(JSON.stringify(state)),'CAPTURE_CONTROL_CHANGED')
      const observedReadOnly=await settings(tx)
      const [server]=await tx.unsafe("select current_setting('server_version') as version,current_setting('server_version_num') as version_num")
      const [anchor]=await tx.unsafe<{n:number}[]>('select count(*)::int as n from only auth.users where id=$1::uuid',[c.record.auth_anchor_user_id])
      need(anchor.n===1,'CAPTURE_ANCHOR_NOT_FOUND')
      beforeInventory=await inventory(tx,schemas)
      await assertReadable(tx,beforeInventory.tables)
      beforeRoles=await globalRoles(tx)
      beforeSequences=await sequences(tx,beforeInventory.tables)
      const controlCatalog=initialized?await catalogLines(tx):[]
      const [snapshot]=await tx.unsafe<{id:string}[]>('select pg_export_snapshot() as id')
      const parts:DumpRequest['part'][]=initialized?['schema','control-schema','data','control-data']:['schema','data']
      for(const part of parts){
        cancelled()
        const output=join(at.bundle,part.endsWith('data')?part+'.dump':part+'.sql')
        await dump({part,output,schemas,snapshot:snapshot.id})
        if(part.endsWith('schema'))beforeSchemas[part]=schemaDigest(await readFile(output,'utf8'))
      }
      cancelled()
      const data=await dataDigests(tx,beforeInventory.tables)
      need(sha256(JSON.stringify(await sequences(tx,beforeInventory.tables)))===sha256(JSON.stringify(beforeSequences)),'CAPTURE_SEQUENCE_CHANGED')
      await newJson(join(at.bundle,'roles.json'),beforeRoles)
      await newJson(join(at.bundle,'baseline.json'),{version:1,project_ref:c.profile.project_ref,source_state:state,
        inventory:beforeInventory,control_catalog:controlCatalog,data,sequences:beforeSequences,
        roles_sha256:sha256(JSON.stringify(beforeRoles)),schema_digests:beforeSchemas,
        provenance:{...d.provenance,pg_dump_version:dump.version,server,coordinator_settings:observedReadOnly,
          pg_dump_transaction_read_only_observed:null}})
    })
    cancelled();d.freezeCheck();d.sourceCheck()
    const after=await checkedControl(c)
    need(sha256(JSON.stringify(after))===sha256(JSON.stringify(state)),'CAPTURE_CONTROL_CHANGED')
    await readonly(c.sql,async tx=>{
      await settings(tx)
      const current=await inventory(tx,schemas)
      await assertReadable(tx,current.tables)
      need(sha256(JSON.stringify(current))===sha256(JSON.stringify(beforeInventory)),'CAPTURE_CATALOG_CHANGED')
      need(sha256(JSON.stringify(await globalRoles(tx)))===sha256(JSON.stringify(beforeRoles)),'CAPTURE_ROLES_CHANGED')
      need(sha256(JSON.stringify(await sequences(tx,current.tables)))===sha256(JSON.stringify(beforeSequences)),'CAPTURE_SEQUENCE_CHANGED')
    })
    // New pg_dump transactions, deliberately without the old snapshot: detects DDL after snapshot export.
    for(const part of (initialized?['schema','control-schema']:['schema']) as DumpRequest['part'][]){
      const output=join(at.scratch,'post-'+part+'.sql')
      await dump({part,output,schemas})
      need(schemaDigest(await readFile(output,'utf8'))===beforeSchemas[part],'CAPTURE_SCHEMA_CHANGED')
    }
    cancelled();d.freezeCheck();d.sourceCheck()
    await d.inspectCreated(at.stage)
    const names=['schema.sql','data.dump',...(initialized?['control-schema.sql','control-data.dump']:[]),'baseline.json','roles.json','ca.pem']
    const entries=[]
    for(const name of names){const path=join(at.bundle,name);entries.push({name,bytes:(await stat(path)).size,sha256:await hashFile(path)})}
    const manifest:Manifest={version:1,state:'complete',capture_id:at.id,source_commit:c.commit,project_ref:c.profile.project_ref,schemas,files:entries,
      started_at:started,completed_at:new Date().toISOString(),limitations:[
        'Selected data only; full DB schema is context, not a full platform backup.',
        'Role passwords and external Auth/project keys/settings are not included.',
        'Sequences must stay stable. Operator freezes DDL/roles/Auth settings; ABA and external changes are not automatically proven absent.',
        'KeePass retrieval, real Supabase Auth/TOTP restore and independent review are separate acceptance steps.']}
    // Trust receipt contains no success claim: manifest.json is the final completion marker.
    const planned=JSON.stringify(manifest,null,2)+'\n'
    await newJson(join(at.stage,'RECEIPT.json'),{capture_id:at.id,manifest_sha256:sha256(planned),bundle:'bundle',db_writes:false})
    const hash=await finalize(at.bundle,manifest)
    await d.inspectCreated(at.stage)
    cancelled();d.freezeCheck();d.sourceCheck()
    await at.release();released=true
    return {directory:at.bundle,manifest_sha256:hash,files:names.length+1}
  }catch(error){
    const cleanup=await purgeFailedStage(at)
    if(cleanup.complete&&!released){
      try{await at.release();released=true}catch{/* Preserve the lock and require manual resolution. */}
    }
    const code=cleanup.complete&&released?safeCode(error):'CAPTURE_CLEANUP_REQUIRED'
    await newJson(join(at.stage,'FAILED.json'),{ok:false,code,original_code:safeCode(error),db_writes:false,
      cleanup:{...cleanup,manual_cleanup_required:!cleanup.complete||!released}}).catch(()=>{})
    throw new CaptureError(code)
  }
}
