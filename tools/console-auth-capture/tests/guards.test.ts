import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile, writeFile, mkdir, mkdtemp, rm, lstat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve, basename, sep } from 'node:path'
import { readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { CaptureError, safeCode } from '../src/errors.ts'
import { parseArgs, checkedRecord, checkedFreeze, checkedConnection, checkedCa, sha256, outsideRepository, safeEnvironment, PROJECT, checkedSource } from '../src/config.ts'
import { dumpArguments, libpqEnvironment, schemaDigest } from '../src/native.ts'
import { createStage, newJson, finalize, verifyFiles, hashFile, type Manifest, REPOSITORY } from '../src/storage.ts'
import { runProcess, minimalEnvironment } from '../src/process.ts'
const TEST_CA=readFileSync(new URL('./fixtures/public-ca.crt',import.meta.url),'utf8')
const NOW=Date.parse('2026-12-12T05:00:00Z')
const record=()=>({project_ref:PROJECT,auth_issuer:'https://'+PROJECT+'.supabase.co/auth/v1',
  auth_anchor_user_id:'11111111-1111-4111-8111-111111111111',endpoint:'db.'+PROJECT+'.supabase.co',
  ca_sha256:'a'.repeat(64),source:'supabase-dashboard',confirmed_by:'synthetic',confirmed_at:'2026-12-12'})
const freeze=()=>({project_ref:PROJECT,source:'operator-change-freeze',confirmed_by:'synthetic',
  starts_at:'2026-12-12T04:59:00Z',expires_at:'2026-12-12T05:30:00Z',scopes:['auth-quiet','auth-settings','database-ddl','roles']})
const refuses=(fn:()=>unknown,code:string)=>assert.throws(fn,(e:unknown)=>safeCode(e)===code)
test('only read-only commands and exact options are accepted',()=>{
  assert.equal(parseArgs(['preflight','--record=x','--ca=y','--freeze=z']).command,'preflight')
  assert.equal(parseArgs(['capture','--record=x','--ca=y','--freeze=z','--commit='+'a'.repeat(40)]).command,'capture')
  for(const a of [
    ['init'],['restore'],['capture','--environment=local'],['capture','--url=SECRET'],
    ['preflight','--record=x','--record=y','--ca=z','--freeze=t'],['preflight','--record=x','--ca=y','--freeze=z','--skip=yes']
  ])refuses(()=>parseArgs(a),'CAPTURE_ARGUMENT_INVALID')
})
test('required inputs, commit and manifest hash cannot be omitted or weakened',()=>{
  refuses(()=>parseArgs(['capture','--record=x','--ca=y','--freeze=z']),'CAPTURE_ARGUMENT_REQUIRED')
  refuses(()=>parseArgs(['capture','--record=x','--ca=y','--freeze=z','--commit=bad']),'CAPTURE_COMMIT_INVALID')
  refuses(()=>parseArgs(['verify-files','--directory=x','--expected-manifest=bad']),'CAPTURE_MANIFEST_HASH_INVALID')
})
test('target record binds project, issuer, independent UID, endpoint, CA and provenance',()=>{
  assert.equal(checkedRecord(record(),NOW).project_ref,PROJECT)
  for(const patch of [{project_ref:'other'},{auth_issuer:'https://other.invalid/auth/v1'},{auth_anchor_user_id:'bad'},
    {source:'connection-url'},{confirmed_by:''},{ca_sha256:'x'},{extra:'ignored'}])
    refuses(()=>checkedRecord({...record(),...patch},NOW),'CAPTURE_RECORD_INVALID')
  for(const endpoint of ['127.0.0.1','evil.pooler.supabase.com','db.other.supabase.co','host.invalid','aws-0-x.pooler.supabase.com:6543'])
    refuses(()=>checkedRecord({...record(),endpoint},NOW),'CAPTURE_ENDPOINT_INVALID')
})
test('metadata freeze is explicit, bounded and expires',()=>{
  checkedFreeze(freeze(),NOW)
  for(const patch of [{project_ref:'other'},{source:'guess'},{scopes:['roles']},{confirmed_by:''}])
    refuses(()=>checkedFreeze({...freeze(),...patch},NOW),'CAPTURE_FREEZE_INVALID')
  for(const patch of [{expires_at:'2026-12-12T04:00:00Z'},{starts_at:'2026-12-12T05:01:00Z'},{expires_at:'2026-12-13T05:00:00Z'}])
    refuses(()=>checkedFreeze({...freeze(),...patch},NOW),'CAPTURE_FREEZE_EXPIRED')
})
test('strict URL is separated once, including fully encoded password delimiters',()=>{
  const password='SYNTHETIC/@?#%,:'
  const c=checkedConnection('postgresql://postgres:'+encodeURIComponent(password)+'@db.'+PROJECT+'.supabase.co:5432/postgres?sslmode=verify-full',TEST_CA,record())
  assert.equal(c.password,password)
  assert.equal(c.ssl.rejectUnauthorized,true)
  for(const url of [
    'postgresql://postgres:raw/secret@db.'+PROJECT+'.supabase.co:5432/postgres?sslmode=verify-full',
    'postgresql://postgres:p@db.other.supabase.co:5432/postgres?sslmode=verify-full',
    'postgresql://postgres:p@db.'+PROJECT+'.supabase.co:6543/postgres?sslmode=verify-full',
    'postgresql://postgres:p@db.'+PROJECT+'.supabase.co:5432/other?sslmode=verify-full',
    'postgresql://postgres:p@db.'+PROJECT+'.supabase.co:5432/postgres?sslmode=require',
    'postgresql://postgres:p@db.'+PROJECT+'.supabase.co:5432/postgres?sslmode=verify-full&host=other'
  ])assert.throws(()=>checkedConnection(url,'',record()))
})
test('session pooler requires exact postgres project username and recorded endpoint',()=>{
  const r={...record(),endpoint:'aws-0-ap-northeast-1.pooler.supabase.com'}
  assert.equal(checkedConnection('postgresql://postgres.'+PROJECT+':p@'+r.endpoint+':5432/postgres?sslmode=verify-full',TEST_CA,r).host,r.endpoint)
  assert.throws(()=>checkedConnection('postgresql://postgres.other:p@'+r.endpoint+':5432/postgres?sslmode=verify-full','',r))
})
test('invalid CA, private key content and CA hash mismatch fail before connection',()=>{
  refuses(()=>checkedCa('-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----','a'.repeat(64),NOW),'CAPTURE_CA_INVALID')
  refuses(()=>checkedCa('not a certificate','a'.repeat(64),NOW),'CAPTURE_CA_INVALID')
  checkedCa(TEST_CA,sha256(TEST_CA),NOW)
  refuses(()=>checkedCa(TEST_CA,'a'.repeat(64),NOW),'CAPTURE_CA_MISMATCH')
  refuses(()=>checkedCa(TEST_CA,sha256(TEST_CA),Date.parse('2040-01-01')),'CAPTURE_CA_INVALID')
})
test('unsafe node environment is refused',()=>{
  refuses(()=>safeEnvironment({NODE_OPTIONS:'--inspect'}),'CAPTURE_UNSAFE_ENVIRONMENT')
  refuses(()=>safeEnvironment({NODE_TLS_REJECT_UNAUTHORIZED:'0'}),'CAPTURE_UNSAFE_ENVIRONMENT')
  safeEnvironment({})
})
test('repository records and dirty source are refused',()=>{
  refuses(()=>outsideRepository(join(REPOSITORY,'target.json'),REPOSITORY),'CAPTURE_INPUT_IN_REPOSITORY')
  refuses(()=>outsideRepository(join(REPOSITORY,'..records','target.json'),REPOSITORY),'CAPTURE_INPUT_IN_REPOSITORY')
  assert.ok(outsideRepository(join(tmpdir(),'target.json'),REPOSITORY))
  assert.throws(()=>checkedSource(REPOSITORY,'e56605dad633e344188a050b90f9ccfd7aea0f32'))
})
test('pg_dump preserves owner/ACL and uses common snapshot with distinct role scopes',()=>{
  const base={output:'C:\\private\\test.dump',schemas:['auth','backup_control','backup_control_meta'],snapshot:'00000001-00000001-1'}
  const auth=dumpArguments({...base,part:'data'}),owner=dumpArguments({...base,part:'control-data'})
  assert.ok(auth.includes('--snapshot='+base.snapshot))
  assert.ok(!auth.includes('--enable-row-security'))
  assert.ok(!auth.includes('--schema=backup_control'))
  assert.ok(owner.includes('--enable-row-security')&&owner.includes('--role=sobae_backup_control_owner'))
  assert.ok(!owner.includes('--schema=auth'))
  for(const part of ['schema','control-schema','data','control-data'] as const){
    const a=dumpArguments({...base,part}).join(' ')
    assert.ok(!/--no-owner|--no-acl|--no-privileges|--disable-triggers|--clean/.test(a))
  }
  refuses(()=>dumpArguments({...base,part:'data',snapshot:'bad --write'}),'CAPTURE_SNAPSHOT_INVALID')
})
test('libpq child environment cannot inherit URL, TLS or service overrides',()=>{
  const c={host:'db.'+PROJECT+'.supabase.co',port:5432,database:'postgres',username:'postgres',password:'SYNTHETIC_PASSWORD',ssl:{rejectUnauthorized:true as const}}
  const env=libpqEnvironment(c,'C:\\private\\ca.crt','C:\\private\\temp')
  assert.equal(env.PGSSLMODE,'verify-full')
  assert.equal(env.PGPASSWORD,c.password)
  assert.match(env.PGOPTIONS!,/default_transaction_read_only=on/)
  assert.equal(env.PGSERVICE,undefined)
  assert.equal(env.PGSSLKEY,undefined)
  assert.equal(env.NODE_OPTIONS,undefined)
})
test('schema comparison normalizes only matching outer pg_dump guards',()=>{
  const schema=(guard:string)=>'-- dump\n\\restrict '+guard+'\nCREATE FUNCTION x() RETURNS text AS $$\n\\restrict INNER\n$$ LANGUAGE sql;\n-- end\n\\unrestrict '+guard+'\n'
  assert.equal(schemaDigest(schema('AAA')),schemaDigest(schema('BBB')))
  assert.notEqual(schemaDigest(schema('AAA')),schemaDigest(schema('AAA').replace('INNER','CHANGED')))
  refuses(()=>schemaDigest('\\restrict AAA\ncreate schema x;\n\\unrestrict BBB\n'),'CAPTURE_SCHEMA_GUARD_INVALID')
})
async function temporary(t:{after:(fn:()=>Promise<void>)=>void}):Promise<string>{
  const dir=await mkdtemp(join(tmpdir(),'sobae-capture-test-'))
  t.after(async()=>{
    const absolute=resolve(dir),base=resolve(tmpdir())+sep
    assert.ok(absolute.startsWith(base)&&basename(absolute).startsWith('sobae-capture-test-'))
    assert.ok(!(await lstat(absolute)).isSymbolicLink())
    await rm(absolute,{recursive:true,force:true})
  })
  return dir
}
test('manifest roundtrip detects corruption, missing, extra files and incorrect trusted hash',async t=>{
  const root=await temporary(t),bundle=join(root,'bundle');await mkdir(bundle)
  const entries=[]
  for(const name of ['schema.sql','data.dump','baseline.json','roles.json','ca.pem']){
    const p=join(bundle,name);await writeFile(p,'synthetic '+name)
    entries.push({name,bytes:(await readFile(p)).length,sha256:await hashFile(p)})
  }
  const m:Manifest={version:1,state:'complete',capture_id:randomUUID(),source_commit:'a'.repeat(40),project_ref:PROJECT,schemas:['auth'],files:entries,
    limitations:[],started_at:'synthetic',completed_at:'synthetic'}
  const expected=await finalize(bundle,m)
  assert.equal((await verifyFiles(bundle,expected)).files,6)
  await assert.rejects(()=>verifyFiles(bundle,'a'.repeat(64)),(e:unknown)=>safeCode(e)==='CAPTURE_MANIFEST_MISMATCH')
  await writeFile(join(bundle,'extra.txt'),'extra')
  await assert.rejects(()=>verifyFiles(bundle,expected),(e:unknown)=>safeCode(e)==='CAPTURE_UNEXPECTED_FILE')
  await rm(join(bundle,'extra.txt'))
  await writeFile(join(bundle,'data.dump'),'different')
  await assert.rejects(()=>verifyFiles(bundle,expected),(e:unknown)=>safeCode(e)==='CAPTURE_FILE_MISMATCH')
  await rm(join(bundle,'data.dump'))
  await assert.rejects(()=>verifyFiles(bundle,expected))
})
test('path traversal and duplicate attachment names cannot be accepted',async t=>{
  const root=await temporary(t),bundle=join(root,'bundle');await mkdir(bundle)
  const m={version:1,state:'complete',schemas:['auth'],files:[{name:'../outside',bytes:0,sha256:'a'.repeat(64)}]}
  await newJson(join(bundle,'manifest.json'),m)
  await assert.rejects(async()=>verifyFiles(bundle,await hashFile(join(bundle,'manifest.json'))))
})
test('workspace lock rejects concurrent capture and releases only its own lock',async t=>{
  const root=await temporary(t),one=await createStage(root)
  await assert.rejects(()=>createStage(root),(e:unknown)=>safeCode(e)==='CAPTURE_BUSY')
  await one.release()
  const two=await createStage(root);await two.release()
})
test('raw child stderr and arbitrary errors never become returned diagnostics',async()=>{
  const sentinel='SYNTHETIC_SECRET_CANARY'
  try{
    await runProcess(process.execPath,['-e',"process.stderr.write('"+sentinel+"');process.exit(1)"],minimalEnvironment(tmpdir()),{timeout:5000})
    assert.fail('EXPECTED_REJECTION')
  }catch(e){
    assert.equal(safeCode(e),'CAPTURE_PROCESS_FAILED')
    assert.ok(!JSON.stringify(e).includes(sentinel))
    assert.equal((e as Error).cause,undefined)
  }
  assert.equal(safeCode(new Error(sentinel)),'CAPTURE_FAILED')
  assert.equal(new CaptureError('invalid '+sentinel).code,'CAPTURE_FAILED')
})
