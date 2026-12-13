import {mkdtemp,mkdir,writeFile,stat} from 'node:fs/promises'
import {join} from 'node:path'
import {WORK} from '../src/model.ts'
import {schemaDigest} from '../../console-auth-capture/src/native.ts'
import test from 'node:test'
import assert from 'node:assert/strict'
import {image,runRecord,safeEnvironment,normalizeDdl,validateRoles,PROJECT,sha,loadBundle,type Bundle,type Roles} from '../src/model.ts'
import {rolePlan,bootstrap,setting} from '../src/roles.ts'
import {checkContainer,checkIdentity,mountPath,type ContainerSpec} from '../src/docker.ts'
import {compare,parseSections,validationSql,checkCompatibility} from '../src/queries.ts'
import {safeCode} from '../src/errors.ts'
export function fixture():Bundle {
 const roles:Roles={roles:[{rolname:'postgres',rolsuper:true,rolinherit:true,rolcreaterole:true,rolcreatedb:true,rolcanlogin:true,rolreplication:true,rolbypassrls:true,rolconnlimit:-1,rolvaliduntil:null,rolconfig:null},
  {rolname:'a"role',rolsuper:false,rolinherit:true,rolcreaterole:false,rolcreatedb:false,rolcanlogin:false,rolreplication:false,rolbypassrls:false,rolconnlimit:-1,rolvaliduntil:null,rolconfig:['search_path=auth, public']}],
  memberships:[{role:'a"role',member:'postgres',grantor:'postgres',admin_option:false,inherit_option:false,set_option:true}],settings:[],passwords_included:false}
 return {directory:'SYNTHETIC_ONLY',expected:'a'.repeat(64),manifest:{project_ref:PROJECT},roles,schema:'-- PostgreSQL database dump\nSET x = y;\n',files:[],
 baseline:{version:1,project_ref:PROJECT,source_state:{state:'UNINITIALIZED'},inventory:{schemas:['auth'],tables:[{schema:'auth',name:'users',kind:'r',owner:'postgres'}],
  extensions:[{name:'plpgsql',version:'1.0',schema:'pg_catalog'}],auth_migrations:'20261116120000',
  database:[{datname:'postgres',owner:'postgres',datacl:null,encoding:6,datcollate:'C.UTF-8',datctype:'C.UTF-8'}]},
  data:[{schema:'auth',name:'users',rows:1,sha256:'a'.repeat(64)}],sequences:[],roles_sha256:'a'.repeat(64),schema_digests:{schema:'a'.repeat(64)},
  provenance:{server:{version:'17.12',version_num:'170012'},pg_dump_version:'pg_dump (PostgreSQL) 17.10'}}}
}
test('role plan preserves quoted role names and membership options without passwords',()=>{
 const plan=rolePlan(fixture())
 assert.ok(plan.includes('CREATE ROLE "a""role"'))
 assert.ok(plan.includes('admin_option')&&plan.includes('inherit_option')&&plan.includes('set_option'))
 assert.ok(!/PASSWORD\s+'/.test(plan))
 assert.ok(!plan.includes('DATABASE_URL'))
})
for(const key of ['pgrst.jwt_secret','shared_preload_libraries','role','session_authorization']){
 test('unreviewed role GUC rejected: '+key,()=>assert.throws(()=>setting(key+'=SYNTHETIC_SECRET'),/RESTORE_ROLE_SETTING_UNSUPPORTED/))
}
test('role GUC value remains a quoted literal',()=>{
 const b=fixture();b.roles.roles[1].rolconfig=["search_path=x'; SELECT 'SYNTHETIC'"]
 assert.ok(rolePlan(b).includes("set_config('search_path','x''; SELECT ''SYNTHETIC''',true)"))
})
test('multiple or missing bootstrap principals are rejected',()=>{
 const r=fixture().roles;r.roles[1].rolsuper=true;r.roles[1].rolcanlogin=true
 assert.throws(()=>bootstrap(r),/RESTORE_BOOTSTRAP_ROLE_AMBIGUOUS/)
 r.roles.forEach(x=>x.rolsuper=false);assert.throws(()=>bootstrap(r),/RESTORE_BOOTSTRAP_ROLE_AMBIGUOUS/)
})
test('password-bearing role JSON is rejected',()=>{
 const r=fixture().roles as any;r.roles[0].password='SYNTHETIC_SECRET'
 assert.throws(()=>validateRoles(r),/RESTORE_RECORD_INVALID/)
})
for(const reference of ['postgres:17','supabase/postgres:17.12','evil.example/postgres@sha256:'+'a'.repeat(64),'postgres@sha256:abc']){
 test('image reference must be pinned and reviewed: '+reference,()=>assert.throws(()=>image({reference,uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'}),/RESTORE_IMAGE_INVALID/))
}
test('root UID and non PostgreSQL binaries are rejected',()=>{
 for(const variant of [{uid:0},{bin:'/bin/sh'}])assert.throws(()=>image({reference:'postgres@sha256:'+'a'.repeat(64),uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin',...variant}),/RESTORE_IMAGE_INVALID/)
})
for(const key of ['GIT_CONFIG_COUNT','DOCKER_HOST','PGHOST','PGPASSWORD','DATABASE_URL','BACKUP_CONTROL_DATABASE_URL','SUPABASE_URL']){
 test('unsafe inherited environment rejected: '+key,()=>assert.throws(()=>safeEnvironment({[key]:'SYNTHETIC_SECRET'}),/RESTORE_UNSAFE_ENVIRONMENT/))
}
test('record cannot accept arbitrary endpoint or SQL options',()=>{
 assert.throws(()=>runRecord({version:1,endpoint:'production.invalid'}),/RESTORE_RECORD_INVALID/)
})
const spec:ContainerSpec={id:'b'.repeat(64),name:'synthetic',imageId:'sha256:'+'c'.repeat(64),image:{reference:'postgres@sha256:'+'a'.repeat(64),uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'},input:'C:\\private\\input',jobs:'C:\\private\\jobs',instance:'synthetic-only',manifest:'d'.repeat(64)}
function container(){return {Id:spec.id,Name:'/synthetic',Image:spec.imageId,Config:{Image:spec.image.reference,User:'999:999',Labels:{'sobae.console-auth.restore':spec.instance,'sobae.console-auth.restore.manifest':spec.manifest}},
 HostConfig:{NetworkMode:'none',Privileged:false,ReadonlyRootfs:true,PidMode:'',IpcMode:'private',LogConfig:{Type:'none'},PidsLimit:128,Memory:1073741824,MemorySwap:1073741824,CapDrop:['ALL'],SecurityOpt:['no-new-privileges:true'],Devices:[],DeviceRequests:[],PortBindings:{},Tmpfs:{'/tmp':'','/var/lib/postgresql/data':'','/var/run/postgresql':''}},
 NetworkSettings:{Networks:{none:{}},Ports:{'5432/tcp':null}},Mounts:[{Type:'bind',Destination:'/restore-input',Source:spec.input,RW:false},{Type:'bind',Destination:'/restore-jobs',Source:spec.jobs,RW:false}]}}
test('expected container isolation is accepted',()=>assert.doesNotThrow(()=>checkContainer(container(),spec)))
for(const [name,mutate] of Object.entries({
 network:(c:any):unknown=>c.HostConfig.NetworkMode='bridge',
 privileged:(c:any):unknown=>c.HostConfig.Privileged=true,
 writable_root:(c:any):unknown=>c.HostConfig.ReadonlyRootfs=false,
 root_user:(c:any):unknown=>c.Config.User='0:0',
 published_port:(c:any):unknown=>c.HostConfig.PortBindings={'5432/tcp':[{}]},
 docker_socket:(c:any):unknown=>c.Mounts.push({Type:'bind',Destination:'/var/run/docker.sock',Source:'/var/run/docker.sock',RW:true}),
 writable_source:(c:any):unknown=>c.Mounts[0].RW=true,
 wrong_source:(c:any):unknown=>c.Mounts[0].Source='D:\\unencrypted',
 shared_volume:(c:any):unknown=>c.Mounts.push({Type:'volume',Destination:'/data',RW:true}),
 wrong_label:(c:any):unknown=>c.Config.Labels['sobae.console-auth.restore']='someone-else'
})){
 test('unsafe container rejected: '+name,()=>{const c=container();mutate(c);assert.throws(()=>checkContainer(c,spec),/^RestoreError: RESTORE_/)} )
}
test('Docker Desktop mount paths normalize without allowing a different drive',()=>{
 assert.equal(mountPath('C:\\private\\input'),mountPath('/run/desktop/mnt/host/c/private/input'))
 assert.notEqual(mountPath('C:\\private\\input'),mountPath('/run/desktop/mnt/host/d/private/input'))
})
function goodSections(b:Bundle){
 const db=b.baseline.inventory.database.map(({datacl:_acl,...r})=>r)
 return new Map<string,unknown>(Object.entries({readonly:'on',tables:b.baseline.inventory.tables,extensions:b.baseline.inventory.extensions,roles:b.roles.roles,memberships:b.roles.memberships,settings:b.roles.settings,database:db,database_acl:[],expected_database_acl:[],['data:users']:b.baseline.data[0]}))
}
test('matching catalog and data accepted',()=>assert.doesNotThrow(()=>compare(fixture(),goodSections(fixture()))))
for(const [section,value] of [['readonly','off'],['roles',[]],['memberships',[]],['tables',[]],['database_acl',[{changed:true}]],['data:users',{schema:'auth',name:'users',rows:1,sha256:'b'.repeat(64)}]] as const){
 test('same-count or privilege drift rejected: '+section,()=>{const b=fixture(),rows=goodSections(b);rows.set(section,value);assert.throws(()=>compare(b,rows),/^RestoreError: RESTORE_/)})
}
test('duplicate JSON sections rejected',()=>assert.throws(()=>parseSections(Buffer.from('{"section":"a","value":1}\n{"section":"a","value":2}')),/RESTORE_QUERY_OUTPUT_INVALID/))
test('digest query is ONLY-scoped and uses the original row-set algorithm',()=>{
 const query=validationSql(fixture())
 assert.ok(query.includes('FROM ONLY "auth"."users"'))
 assert.ok(query.includes('to_jsonb(t)::text')&&query.includes('ORDER BY h COLLATE "C"'))
 assert.ok(query.includes('READ ONLY')&&query.includes("timezone='UTC'"))
})
test('minor pg_dump header changes are normalized but function body changes are not',()=>{
 const a='-- PostgreSQL database dump\n-- Dumped from database version 17.12\n-- Dumped by pg_dump version 17.10\nSET x = y;\nCREATE FUNCTION x() AS $$\n-- Dumped by pg_dump version 17.10\n$$;'
 const b=a.replace('pg_dump version 17.10','pg_dump version 17.12')
 assert.equal(normalizeDdl(a),normalizeDdl(b))
 assert.notEqual(normalizeDdl(a),normalizeDdl(a.replaceAll('pg_dump version 17.10','pg_dump version 17.12')))
})
test('fresh target version, locale and extension availability must match',()=>{
 const b=fixture(),rows=new Map<string,unknown>([['readonly','on'],['empty',0],['server','170012'],['database',[{datname:'postgres',encoding:6,datcollate:'C.UTF-8',datctype:'C.UTF-8'}]],['extensions',[{name:'plpgsql',version:'1.0'}]]])
 assert.doesNotThrow(()=>checkCompatibility(b,rows))
 for(const [key,value] of [['server','170006'],['empty',1],['extensions',[]]] as const){const changed=new Map(rows);changed.set(key,value);assert.throws(()=>checkCompatibility(b,changed),/^RestoreError: RESTORE_/)}
})
test('raw exception and secrets cannot escape the error boundary',()=>{
 assert.equal(safeCode(new Error('SYNTHETIC_PASSWORD postgresql://')),'RESTORE_FAILED')
})

test('isolation drift does not prevent identity-verified cleanup',()=>{
 const c=container();c.HostConfig.NetworkMode='bridge'
 assert.doesNotThrow(()=>checkIdentity(c,spec))
 assert.throws(()=>checkContainer(c,spec),/RESTORE_CONTAINER_NOT_ISOLATED/)
 c.Config.Labels['sobae.console-auth.restore']='other-owner'
 assert.throws(()=>checkIdentity(c,spec),/RESTORE_CONTAINER_IDENTITY_MISMATCH/)
})
async function diskFixture(change?:(b:Bundle)=>void){
 const b=fixture()
 b.baseline.roles_sha256=sha(JSON.stringify(b.roles))
 b.baseline.schema_digests.schema=schemaDigest(b.schema)
 change?.(b)
 const root=await mkdtemp(join(WORK,'restore_unit_')),directory=join(root,'bundle');await mkdir(directory)
 const values:Record<string,string>={'baseline.json':JSON.stringify(b.baseline),'roles.json':JSON.stringify(b.roles),'schema.sql':b.schema,
  'ca.pem':'SYNTHETIC_PUBLIC_CA','data.dump':'SYNTHETIC_ONLY_NOT_A_REAL_ARCHIVE'}
 const files=[]
 for(const [name,body] of Object.entries(values)){await writeFile(join(directory,name),body);files.push({name,bytes:(await stat(join(directory,name))).size,sha256:sha(body)})}
 const manifest=JSON.stringify({version:1,state:'complete',project_ref:PROJECT,schemas:['auth'],files})
 await writeFile(join(directory,'manifest.json'),manifest)
 return {root,directory,expected:sha(manifest)}
}
test('valid independently hashed synthetic metadata bundle loads',async()=>{
 const f=await diskFixture();const b=await loadBundle(f.directory,f.expected,f.root)
 assert.equal(b.baseline.data.length,1)
})
test('altered exported data is rejected before Docker access',async()=>{
 const f=await diskFixture();await writeFile(join(f.directory,'data.dump'),'CHANGED_SYNTHETIC')
 await assert.rejects(loadBundle(f.directory,f.expected,f.root),/RESTORE_BUNDLE_INVALID/)
})
test('extra exported files are rejected',async()=>{
 const f=await diskFixture();await writeFile(join(f.directory,'unexpected.txt'),'SYNTHETIC')
 await assert.rejects(loadBundle(f.directory,f.expected,f.root),/RESTORE_BUNDLE_INVALID/)
})
for(const [name,change] of Object.entries({
 business_project:(b:Bundle)=>{b.baseline.project_ref='NOT_CONSOLE_AUTH'},
 initialized_control:(b:Bundle)=>{b.baseline.source_state.state='INITIALIZED'},
 foreign_table:(b:Bundle)=>{b.baseline.inventory.tables[0].kind='f'},
 invalid_count:(b:Bundle)=>{b.baseline.data[0].rows=-1},
 inconsistent_sequence:(b:Bundle)=>{b.baseline.sequences=[{schema:'auth',name:'missing',last_value:'1',is_called:false}]},
 role_metadata_hash:(b:Bundle)=>{b.baseline.roles_sha256='b'.repeat(64)}
})){
 test('unsupported or inconsistent signed metadata rejected: '+name,async()=>{
  const f=await diskFixture(change)
  await assert.rejects(loadBundle(f.directory,f.expected,f.root),/^RestoreError: RESTORE_/)
 })
}
test('search_path dollar delimiters cannot terminate the generated DO body',()=>{
 const b=fixture();b.roles.roles[1].rolconfig=['search_path="$restore_search_path$", "$restore_search_pathx$"']
 const plan=rolePlan(b),tag=plan.match(/DO (\$restore_search_pathx*\$)/)?.[1]
 assert.equal(tag,'$restore_search_pathxx$')
 assert.equal(plan.split(tag!).length,3)
 assert.ok(plan.includes(' SET "search_path" FROM CURRENT;'))
})

test('scalar GUC literal units are preserved without normalization',()=>{
 const b=fixture();b.roles.roles[1].rolconfig=['statement_timeout=300000ms']
 assert.ok(rolePlan(b).includes('SET "statement_timeout" TO \'300000ms\';'))
})

test('membership JSON cannot close the generated DO block',()=>{
 const b=fixture();b.roles.roles[1].rolname='$restore_memberships$'
 b.roles.memberships[0].role='$restore_memberships$'
 const plan=rolePlan(b),tag=plan.match(/DO (\$restore_membershipsx*\$)/)?.[1]
 assert.equal(tag,'$restore_membershipsx$')
 assert.equal(plan.split(tag!).length,3)
})

test('database ACL literals cannot close the generated DO block',()=>{
 const b=fixture();b.baseline.inventory.database[0].datacl='{acl$restore_database_acl$=c/postgres}'
 const plan=rolePlan(b),tag=plan.match(/DO (\$restore_database_aclx*\$)/)?.[1]
 assert.equal(tag,'$restore_database_aclx$')
 assert.equal(plan.split(tag!).length,3)
})
