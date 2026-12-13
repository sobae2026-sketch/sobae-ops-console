import {createHash} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {join,resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
import {verifyFiles,plainPath,hashFile,inside} from '../../console-auth-capture/src/storage.ts'
import {schemaDigest} from '../../console-auth-capture/src/native.ts'
import {need,RestoreError} from './errors.ts'

export const PROJECT='ijaytypfodbfxnhhsxmt'
export const ACTOR='restore_bootstrap'
export const TOOL=resolve(fileURLToPath(new URL('..',import.meta.url)))
export const REPOSITORY=resolve(TOOL,'..','..')
export const WORK=join(process.env.LOCALAPPDATA??'C:\\Users\\fyosh\\AppData\\Local','SobaeWorks','ConsoleAuthBackupWork')
export const PIPE='npipe:////./pipe/dockerDesktopLinuxEngine'
export const sha=(b:string|Buffer)=>createHash('sha256').update(b).digest('hex')
export const q=(s:string)=>'"'+s.replaceAll('"','""')+'"'
export const lit=(s:string)=>"'"+s.replaceAll("'","''")+"'"
export const stable=(value:unknown):string=>JSON.stringify(value,(_key,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)):v)
export const matches=(a:unknown,b:unknown)=>stable(a)===stable(b)
export function identifier(v:unknown):asserts v is string {need(typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=63&&!Array.from(v).some(c=>c.charCodeAt(0)<32||c.charCodeAt(0)===127),'RESTORE_IDENTIFIER_INVALID')}
export function object(v:unknown):asserts v is Record<string,unknown>{need(v!==null&&typeof v==='object'&&!Array.isArray(v),'RESTORE_RECORD_INVALID')}
function exact(v:object,names:string[]){need(Object.keys(v).sort().join()===names.sort().join(),'RESTORE_RECORD_INVALID')}
export interface Table {schema:string;name:string;kind:string;owner:string}
export interface Role {rolname:string;rolsuper:boolean;rolinherit:boolean;rolcreaterole:boolean;rolcreatedb:boolean;rolcanlogin:boolean;rolreplication:boolean;rolbypassrls:boolean;rolconnlimit:number;rolvaliduntil:string|null;rolconfig:string[]|null}
export interface Membership {role:string;member:string;grantor:string;admin_option:boolean;inherit_option:boolean;set_option:boolean}
export interface RoleSetting {rolname:string;database:string;setconfig:string[]}
export interface Roles {roles:Role[];memberships:Membership[];settings:RoleSetting[];passwords_included:false}
export interface Database {datname:string;owner:string;datacl:string|null;encoding:number;datcollate:string;datctype:string}
export interface Baseline {
 version:number;project_ref:string;source_state:{state:string}
 inventory:{schemas:string[];tables:Table[];extensions:{name:string;version:string;schema:string}[];auth_migrations:string|null;database:Database[]}
 data:{schema:string;name:string;rows:number;sha256:string}[]
 sequences:{schema:string;name:string;last_value:string;is_called:boolean}[]
 roles_sha256:string;schema_digests:{schema:string}
 provenance:{server:{version:string;version_num:string};pg_dump_version:string}
}
export interface Bundle {directory:string;expected:string;manifest:Record<string,unknown>;baseline:Baseline;roles:Roles;schema:string;files:string[]}
export async function jsonFile<T>(path:string,expected?:string):Promise<T>{
 await plainPath(path)
 const bytes=await readFile(path)
 need(bytes.length<=8*1024*1024,'RESTORE_RECORD_TOO_LARGE')
 if(expected)need(sha(bytes)===expected,'RESTORE_RECORD_HASH_MISMATCH')
 try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)) as T}catch{throw new RestoreError('RESTORE_RECORD_INVALID')}
}
export async function loadBundle(directory:string,expected:string,root=WORK):Promise<Bundle>{
 inside(root,directory)
 try{await verifyFiles(directory,expected,root)}catch{throw new RestoreError('RESTORE_BUNDLE_INVALID')}
 const manifest=await jsonFile<Record<string,unknown>>(join(directory,'manifest.json'),expected)
 need(manifest.project_ref===PROJECT&&Array.isArray(manifest.schemas)&&matches(manifest.schemas,['auth']),'RESTORE_SOURCE_SCOPE_UNSUPPORTED')
 const baseline=await jsonFile<Baseline>(join(directory,'baseline.json'))
 need(baseline.version===1&&baseline.project_ref===PROJECT&&baseline.source_state?.state==='UNINITIALIZED'
  &&matches(baseline.inventory?.schemas,['auth'])&&Array.isArray(baseline.inventory.tables)
  &&baseline.inventory.database?.length===1,'RESTORE_SOURCE_SCOPE_UNSUPPORTED')
 need((baseline.provenance?.server?.version??'').startsWith('17.')&&/^1700\d\d$/.test(baseline.provenance.server.version_num),'RESTORE_SERVER_UNSUPPORTED')
 const db=baseline.inventory.database[0]
 need(db.datname==='postgres'&&db.encoding===6&&db.datcollate===db.datctype&&/^[A-Za-z0-9_.@-]+$/.test(db.datcollate),'RESTORE_DATABASE_UNSUPPORTED')
 identifier(db.owner)
 const names=new Set<string>()
 for(const t of baseline.inventory.tables){
  identifier(t.name);identifier(t.owner)
  need(t.schema==='auth'&&['r','p','S'].includes(t.kind)&&!names.has(t.name),'RESTORE_RELATION_UNSUPPORTED');names.add(t.name)
 }
 need(baseline.data.length===baseline.inventory.tables.filter(t=>t.kind!=='S').length,'RESTORE_BASELINE_INVALID')
 for(const d of baseline.data)need(d.schema==='auth'&&names.has(d.name)&&Number.isSafeInteger(d.rows)&&d.rows>=0&&/^[a-f0-9]{64}$/.test(d.sha256),'RESTORE_BASELINE_INVALID')
 need(new Set(baseline.data.map(d=>d.name)).size===baseline.data.length,'RESTORE_BASELINE_INVALID')
 need(Array.isArray(baseline.sequences)&&baseline.sequences.length===baseline.inventory.tables.filter(t=>t.kind==='S').length,'RESTORE_BASELINE_INVALID')
 for(const seq of baseline.sequences)need(seq.schema==='auth'&&baseline.inventory.tables.some(t=>t.name===seq.name&&t.kind==='S')&&/^-?\d+$/.test(seq.last_value)&&typeof seq.is_called==='boolean','RESTORE_BASELINE_INVALID')
 need(new Set(baseline.sequences.map(s=>s.name)).size===baseline.sequences.length,'RESTORE_BASELINE_INVALID')
 const roles=await jsonFile<Roles>(join(directory,'roles.json'))
 need(sha(JSON.stringify(roles))===baseline.roles_sha256,'RESTORE_BASELINE_INVALID')
 validateRoles(roles)
 const schema=(await readFile(join(directory,'schema.sql'))).toString('utf8')
 need(schemaDigest(schema)===baseline.schema_digests.schema,'RESTORE_BASELINE_INVALID')
 return {directory,expected,manifest,baseline,roles,schema,files:['baseline.json','ca.pem','data.dump','manifest.json','roles.json','schema.sql']}
}
export function validateRoles(value:unknown):asserts value is Roles {
 object(value);exact(value,['roles','memberships','settings','passwords_included'])
 need(value.passwords_included===false&&Array.isArray(value.roles)&&Array.isArray(value.memberships)&&Array.isArray(value.settings),'RESTORE_ROLE_PLAN_INVALID')
 const names=new Set<string>()
 for(const r of value.roles){
  object(r);exact(r,['rolname','rolsuper','rolinherit','rolcreaterole','rolcreatedb','rolcanlogin','rolreplication','rolbypassrls','rolconnlimit','rolvaliduntil','rolconfig'])
  identifier(r.rolname);need(!names.has(r.rolname),'RESTORE_ROLE_PLAN_INVALID');names.add(r.rolname)
  for(const k of ['rolsuper','rolinherit','rolcreaterole','rolcreatedb','rolcanlogin','rolreplication','rolbypassrls'])need(typeof r[k]==='boolean','RESTORE_ROLE_PLAN_INVALID')
  need(Number.isInteger(r.rolconnlimit)&&Number(r.rolconnlimit)>=-1
   &&(r.rolvaliduntil===null||typeof r.rolvaliduntil==='string')
   &&(r.rolconfig===null||Array.isArray(r.rolconfig)&&r.rolconfig.every(x=>typeof x==='string'&&!x.includes('\0'))),'RESTORE_ROLE_PLAN_INVALID')
 }
 for(const m of value.memberships){
  object(m);exact(m,['role','member','grantor','admin_option','inherit_option','set_option'])
  for(const k of ['role','member','grantor'])need(typeof m[k]==='string'&&names.has(m[k] as string),'RESTORE_ROLE_PLAN_INVALID')
  for(const k of ['admin_option','inherit_option','set_option'])need(typeof m[k]==='boolean','RESTORE_ROLE_PLAN_INVALID')
 }
 for(const s of value.settings){
  object(s);exact(s,['rolname','database','setconfig'])
  need(typeof s.rolname==='string'&&names.has(s.rolname)&&['postgres','<all>'].includes(String(s.database))
   &&Array.isArray(s.setconfig)&&s.setconfig.every(x=>typeof x==='string'&&!x.includes('\0')),'RESTORE_ROLE_PLAN_INVALID')
 }
}
export interface Image {reference:string;uid:number;gid:number;bin:string}
export const NIX_IMAGE:Readonly<Image>=Object.freeze({
 reference:'supabase/postgres@sha256:c90f14afa33a8e5f7c2c3be902446fec8b866be4e198abc535cf404e48a466aa',
 uid:100,gid:101,bin:'/nix/var/nix/profiles/default/bin'
})
export function image(v:unknown):Image {
 object(v);exact(v,['reference','uid','gid','bin'])
 need(typeof v.reference==='string'&&/^(?:postgres|supabase\/postgres)@sha256:[a-f0-9]{64}$/.test(v.reference)
  &&Number.isInteger(v.uid)&&Number(v.uid)>0&&Number(v.uid)<65535&&Number.isInteger(v.gid)&&Number(v.gid)>0&&Number(v.gid)<65535
  &&typeof v.bin==='string','RESTORE_IMAGE_INVALID')
 const nixDigest=v.reference.endsWith(NIX_IMAGE.reference.slice(NIX_IMAGE.reference.indexOf('@')))
 const nixPath=v.bin===NIX_IMAGE.bin
 need(nixDigest||nixPath
  ?v.reference===NIX_IMAGE.reference&&v.uid===NIX_IMAGE.uid&&v.gid===NIX_IMAGE.gid&&v.bin===NIX_IMAGE.bin
  :['/usr/lib/postgresql/17/bin','/usr/local/bin'].includes(v.bin),'RESTORE_IMAGE_INVALID')
 return Object.freeze({reference:v.reference,uid:Number(v.uid),gid:Number(v.gid),bin:v.bin})
}
export interface RunRecord {version:1;bundle_directory:string;manifest_sha256:string;reviewed_commit:string;image:Image;role_plan:{path:string;sha256:string};storage_record:{path:string;sha256:string}}
export function runRecord(v:unknown):RunRecord {
 object(v);exact(v,['version','bundle_directory','manifest_sha256','reviewed_commit','image','role_plan','storage_record'])
 need(v.version===1&&typeof v.bundle_directory==='string'&&/^[a-f0-9]{64}$/.test(String(v.manifest_sha256))
  &&/^[a-f0-9]{40}$/.test(String(v.reviewed_commit)),'RESTORE_RECORD_INVALID')
 image(v.image)
 for(const k of ['role_plan','storage_record']){object(v[k]);exact(v[k],['path','sha256']);need(typeof v[k].path==='string'&&/^[a-f0-9]{64}$/.test(String(v[k].sha256)),'RESTORE_RECORD_INVALID')}
 return v as unknown as RunRecord
}
export function safeEnvironment(env:NodeJS.ProcessEnv){
 need(!env.NODE_OPTIONS&&env.NODE_TLS_REJECT_UNAUTHORIZED!=='0'
  &&!Object.keys(env).some(k=>/^(GIT_|DOCKER_|PG[A-Z_]|DATABASE_URL$|BACKUP_CONTROL_.*URL$|SUPABASE_)/i.test(k)),'RESTORE_UNSAFE_ENVIRONMENT')
}
export async function checkedRolePlan(path:string,expected:string,bundle:Bundle,compile:(b:Bundle)=>string,root=WORK){
 inside(root,path);await plainPath(path)
 need(await hashFile(path)===expected&&sha(compile(bundle))===expected,'RESTORE_ROLE_PLAN_MISMATCH')
}
export function normalizeDdl(text:string):string {
 const lines=text.replace(/\r\n/g,'\n').split('\n')
 // Only pg_dump's initial comment prelude. Never normalize SQL or function bodies.
 for(let i=0;i<Math.min(lines.length,24);i++){
  const line=lines[i]
  if(line===''||line.startsWith('--')||/^\\restrict [A-Za-z0-9]+$/.test(line)){
   if(/^-- Dumped (from database|by pg_dump) version 17\.[^\r\n]+$/.test(line))lines[i]=line.replace(/version .+$/,'version <checked-pg17>')
  }else break
 }
 return schemaDigest(lines.join('\n'))
}
