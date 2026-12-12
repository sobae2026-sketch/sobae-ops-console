import postgres from 'postgres'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { parseArgs, outsideRepository, sha256, consumeConnectionUrl, checkedRecord, checkedFreeze, checkedCa,
  checkedConnection, checkedSource, safeEnvironment, productionProfile, type RecordFile, type FreezeFile } from './config.ts'
import { safeCode, requireCapture as need } from './errors.ts'
import { TOOL, REPOSITORY, inspectStorage, inside, plainPath, verifyFiles } from './storage.ts'
import { controlContext, capture } from './core.ts'
import { nativeRunner } from './native.ts'
import { runtimeProvenance } from './provenance.ts'

async function main():Promise<number> {
  let connection:postgres.Sql|undefined
  const abort=new AbortController()
  const cancel=()=>{abort.abort();void connection?.end({timeout:0}).catch(()=>{})}
  const signals:NodeJS.Signals[]=['SIGINT','SIGTERM','SIGHUP']
  for(const signal of signals)process.once(signal,cancel)
  try{
    safeEnvironment(process.env)
    const args=parseArgs(process.argv.slice(2))
    if(args.command==='verify-files'){
      const storage=await inspectStorage()
      const dir=inside(storage.root,args.directory!)
      await plainPath(dir,true)
      await inspectStorage(dir)
      const result=await verifyFiles(dir,args.expectedManifest!,storage.root)
      console.log(JSON.stringify({ok:true,command:'verify-files',...result,db_writes:false}))
      return 0
    }
    const recordPath=outsideRepository(args.record!,REPOSITORY)
    const caPath=outsideRepository(args.ca!,REPOSITORY)
    const freezePath=outsideRepository(args.freeze!,REPOSITORY)
    for(const p of [recordPath,caPath,freezePath])await plainPath(p)
    const recordBytes=await readFile(recordPath),freezeBytes=await readFile(freezePath),caBytes=await readFile(caPath)
    const parse=<T>(bytes:Buffer):T=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)) as T
    const record=checkedRecord(parse<RecordFile>(recordBytes))
    const freeze=checkedFreeze(parse<FreezeFile>(freezeBytes))
    const ca=checkedCa(caBytes,record.ca_sha256)
    const provenance={input_hashes:{record_sha256:sha256(recordBytes),freeze_sha256:sha256(freezeBytes),ca_sha256:sha256(caBytes)},runtime:runtimeProvenance(REPOSITORY)}
    const profile=productionProfile(join(TOOL,'..','backup-control-safe','targets.json'))
    const storage=await inspectStorage()
    if(args.commit)checkedSource(REPOSITORY,args.commit)
    if(args.command==='preflight'){
      console.log(JSON.stringify({ok:true,command:'preflight',project_ref:profile.project_ref,
        storage_protected:true,ca_sha256:record.ca_sha256,db_connected:false,db_writes:false}))
      return 0
    }
    checkedSource(REPOSITORY,args.commit!)
    const options=checkedConnection(consumeConnectionUrl(),ca,record)
    connection=postgres({...options,prepare:false,max:1,connect_timeout:10,idle_timeout:10,onnotice:()=>{},
      connection:{application_name:'sobae-auth-capture-readonly',default_transaction_read_only:true}})
    const c=controlContext(connection,profile,record.auth_anchor_user_id,args.commit!)
    const result=await capture({context:c,storage,ca,provenance,signal:abort.signal,
      makeRunner:(caFile,temp)=>nativeRunner(options,caFile,temp,abort.signal),
      inspectCreated:async directory=>{const current=await inspectStorage(directory);need(current.volume_serial===storage.volume_serial,'CAPTURE_STORAGE_VOLUME_CHANGED')},
      sourceCheck:()=>{checkedSource(REPOSITORY,args.commit!)},
      freezeCheck:()=>{checkedFreeze(freeze)}})
    console.log(JSON.stringify({ok:true,command:'capture',...result,db_writes:false}))
    return 0
  }catch(error){
    console.log(JSON.stringify({ok:false,code:safeCode(error),db_writes:false}))
    return 1
  }finally{
    delete process.env.CONSOLE_AUTH_CAPTURE_DATABASE_URL
    await connection?.end({timeout:5}).catch(()=>{})
    for(const signal of signals)process.removeListener(signal,cancel)
  }
}
process.exitCode=await main()
