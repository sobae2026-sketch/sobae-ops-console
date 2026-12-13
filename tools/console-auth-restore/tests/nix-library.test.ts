import test from 'node:test'
import assert from 'node:assert/strict'
import {image,PROJECT,type Image,type Bundle,type Role} from '../src/model.ts'
import {setting,rolePlan} from '../src/roles.ts'
import {DockerTarget} from '../src/docker.ts'

const nix:Image={reference:'supabase/postgres@sha256:c90f14afa33a8e5f7c2c3be902446fec8b866be4e198abc535cf404e48a466aa',uid:100,gid:101,bin:'/nix/var/nix/profiles/default/bin'}
function bundle(config:string,database=false):Bundle{
 const root:Role={rolname:'postgres',rolsuper:true,rolinherit:true,rolcreaterole:true,rolcreatedb:true,rolcanlogin:true,rolreplication:true,rolbypassrls:true,rolconnlimit:-1,rolvaliduntil:null,rolconfig:database?null:[config]}
 return {directory:'SYNTHETIC_NO_IO',expected:'0'.repeat(64),manifest:{project_ref:PROJECT},schema:'SYNTHETIC_ONLY',files:[],
  roles:{roles:[root],memberships:[],settings:database?[{rolname:'postgres',database:'postgres',setconfig:[config]}]:[{rolname:'postgres',database:'<all>',setconfig:[config]}],passwords_included:false},
  baseline:{version:1,project_ref:PROJECT,source_state:{state:'UNINITIALIZED'},inventory:{schemas:['auth'],tables:[],extensions:[{name:'plpgsql',version:'1.0',schema:'pg_catalog'}],auth_migrations:null,
   database:[{datname:'postgres',owner:'postgres',datacl:null,encoding:6,datcollate:'en_US.UTF-8',datctype:'en_US.UTF-8'}]},data:[],sequences:[],roles_sha256:'0'.repeat(64),schema_digests:{schema:'0'.repeat(64)},provenance:{server:{version:'17.12',version_num:'170012'},pg_dump_version:'SYNTHETIC_ONLY'}}}
}
test('reviewed Nix digest UID GID and binary profile is accepted',()=>assert.deepEqual(image(nix),nix))
for(const [name,change] of Object.entries({
 different_digest:{reference:'supabase/postgres@sha256:'+'a'.repeat(64)},
 wrong_repository:{reference:'postgres@sha256:c90f14afa33a8e5f7c2c3be902446fec8b866be4e198abc535cf404e48a466aa'},
 wrong_uid:{uid:999},wrong_gid:{gid:999},root:{uid:0},
 legacy_binary:{bin:'/usr/lib/postgresql/17/bin'},arbitrary_binary:{bin:'/nix/store/arbitrary/bin'},shell:{bin:'/bin/sh'}
})){
 test('Nix profile rejects '+name,()=>assert.throws(()=>image({...nix,...change}),/RESTORE_IMAGE_INVALID/))
}
test('legacy pinned image profile remains supported',()=>assert.doesNotThrow(()=>image({reference:'postgres@sha256:'+'a'.repeat(64),uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'})))
test('profile validation returns a detached snapshot',()=>{
 const input={...nix};const selected=image(input);input.uid=0
 assert.equal(selected.uid,100)
})
for(const value of ['', 'supautils','safeupdate','supautils, safeupdate','safeupdate, supautils','"supautils", "safeupdate"',' \t"supautils" , safeupdate\n','safeupdate,safeupdate']){
 test('known preload list accepted unchanged: '+JSON.stringify(value),()=>{
  assert.deepEqual(setting('session_preload_libraries='+value),['session_preload_libraries',value])
 })
}
for(const value of ['pg_stat_statements','unknown','supautils.so','$libdir/supautils','/tmp/supautils','" supautils"','"SUPAUTILS"','supautils safeupdate','supautils,','supautils,,safeupdate','supautils,""','"supautils""safeupdate"','supautils\0',"supautils'); SELECT 'SYNTHETIC'"]){
 test('unsupported or ambiguous preload list rejected: '+JSON.stringify(value),()=>assert.throws(()=>setting('session_preload_libraries='+value),/^RestoreError: RESTORE_ROLE_/))
}
for(const database of [false,true])test('preload list uses FROM CURRENT for '+(database?'role/database':'role/global'),()=>{
 const plan=rolePlan(bundle('session_preload_libraries=supautils, safeupdate',database))
 assert.ok(plan.includes('SET "session_preload_libraries" FROM CURRENT;'))
 assert.ok(plan.includes("pg_catalog.set_config('session_preload_libraries','supautils, safeupdate',true)"))
 assert.ok(!plan.includes('SET "session_preload_libraries" TO'))
 assert.equal(plan.includes('IN DATABASE postgres SET "session_preload_libraries"'),database)
})
test('unknown preload module cannot be compiled into a plan',()=>assert.throws(()=>rolePlan(bundle('session_preload_libraries=/tmp/evil')),/^RestoreError: RESTORE_ROLE_/))
test('preload role identifier cannot close a generated DO block',()=>{
 const b=bundle('session_preload_libraries=supautils')
 b.roles.roles[0].rolname='$restore_session_preload$'
 b.roles.settings[0].rolname=b.roles.roles[0].rolname
 const plan=rolePlan(b),tag=plan.match(/DO (\$restore_session_preloadx*\$)/)?.[1]
 assert.equal(tag,'$restore_session_preloadx$')
 assert.equal(plan.split(tag!).length,5) // Global setting is present in rolconfig and settings.
})
test('invalid Nix profile is rejected before Docker runner calls',async()=>{
 let calls=0
 const target=new DockerTarget('SYNTHETIC_NO_IO','0'.repeat(64),undefined,async()=>{calls++;throw Error('UNEXPECTED_RUNNER')})
 await assert.rejects(target.start({...nix,bin:'/usr/local/bin'},'en_US.UTF-8','postgres'),/RESTORE_IMAGE_INVALID/)
 assert.equal(calls,0)
})

for(const database of [false,true]){
 test('enabled preload requires reviewed Nix profile for '+(database?'database':'global'),async()=>{
  const {checkLibraryImage}=await import('../src/roles.ts')
  const b=bundle('session_preload_libraries=supautils, safeupdate',database)
  assert.doesNotThrow(()=>checkLibraryImage(b,nix))
  assert.throws(()=>checkLibraryImage(b,{reference:'postgres@sha256:'+'a'.repeat(64),uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'}),/RESTORE_ROLE_LIBRARY_IMAGE_UNSUPPORTED/)
 })
}
test('disabled preload does not require library-capable Nix image',async()=>{
 const {checkLibraryImage}=await import('../src/roles.ts')
 assert.doesNotThrow(()=>checkLibraryImage(bundle('session_preload_libraries='),{reference:'postgres@sha256:'+'a'.repeat(64),uid:999,gid:999,bin:'/usr/lib/postgresql/17/bin'}))
})
test('invalid profile fails before storage inspection in restore',async()=>{
 const {restore}=await import('../src/core.ts')
 let inspected=0,started=0
 await assert.rejects(restore({root:'SYNTHETIC_NO_IO',bundle:bundle('session_preload_libraries=supautils'),image:{...nix,uid:999},sourceCheck:()=>{},inspect:async()=>{inspected++},makeTarget:()=>{started++;throw Error('UNEXPECTED_TARGET')}}),/RESTORE_IMAGE_INVALID/)
 assert.equal(inspected,0);assert.equal(started,0)
})

for(const [i,value] of ['supautils\u2028','safeupdate\u2029','\u2028'].entries()){
 test('preload list requires absolute EOF '+i,()=>assert.throws(()=>setting('session_preload_libraries='+value),/^RestoreError: RESTORE_ROLE_/))
}
