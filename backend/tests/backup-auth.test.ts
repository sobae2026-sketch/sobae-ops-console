import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,sign} from 'node:crypto'
import {createClient} from '@supabase/supabase-js'
import {identityFromVerifiedClaims,hasRecentBackupMfa} from '../src/backup/identity.js'
import {parseControlConfiguration,safeBackupError} from '../src/backup/control.js'
const user='11111111-1111-4111-8111-111111111111',now=Math.floor(Date.now()/1000)
const claims={iss:'https://fixture.supabase.co/auth/v1',sub:user,aud:'authenticated',role:'authenticated',is_anonymous:false,exp:now+300,iat:now,aal:'aal2',amr:[{method:'totp',timestamp:now}]}
test('trusted signed identity and fresh MFA',()=>assert.deepEqual(identityFromVerifiedClaims(claims,'fixture',user,now),{id:user,aal:'aal2'}))
for(const patch of [{iss:'https://other.supabase.co/auth/v1'},{sub:'other'},{aud:'anon'},{role:'service_role'},{is_anonymous:true},{exp:now-1},{nbf:now+1000}]){
 test('reject wrong identity claim '+Object.keys(patch)[0],()=>assert.throws(()=>identityFromVerifiedClaims({...claims,...patch},'fixture',user,now)))
}
test('aal2 without method proof is not fresh MFA',()=>assert.equal(hasRecentBackupMfa({...claims,amr:[]},now),false))
test('refresh time does not replace stale MFA',()=>assert.equal(hasRecentBackupMfa({...claims,iat:now,amr:[{method:'totp',timestamp:now-601},{method:'token_refresh',timestamp:now}]},now),false))
test('string MFA timestamp is rejected',()=>assert.equal(hasRecentBackupMfa({...claims,amr:[{method:'totp',timestamp:String(now)}]},now),false))
test('future MFA timestamp is rejected',()=>assert.equal(hasRecentBackupMfa({...claims,amr:[{method:'totp',timestamp:now+20}]},now),false))
test('password does not count as MFA',()=>assert.equal(hasRecentBackupMfa({...claims,amr:[{method:'password',timestamp:now}]},now),false))
test('unknown exception cannot leak diagnostic text',()=>assert.equal(safeBackupError(new Error('https://synthetic.invalid/?password=synthetic')).code,'BACKUP_CONTROL_UNAVAILABLE'))
test('arbitrary object code does not become diagnostic',()=>assert.equal(safeBackupError({code:'postgresql://synthetic'}).code,'BACKUP_CONTROL_UNAVAILABLE'))
const env={SUPABASE_URL:'https://fixture.supabase.co',BACKUP_CONTROL_PROJECT_REF:'fixture',BACKUP_CONTROL_DATABASE_URL:'postgresql://fixture@db.fixture.invalid/postgres?sslmode=verify-full'}
test('metadata TLS binding accepted',()=>assert.equal(parseControlConfiguration(env).project,'fixture'))
for(const patch of [{BACKUP_CONTROL_DATABASE_URL:'postgresql://fixture@db.fixture.invalid/postgres'},{BACKUP_CONTROL_PROJECT_REF:'other'},{BACKUP_CONTROL_DATABASE_URL:'postgresql://fixture@db.fixture.invalid/postgres?sslmode=require'},{DATABASE_URL:env.BACKUP_CONTROL_DATABASE_URL}]){
 test('metadata binding rejects unsafe '+Object.keys(patch)[0]+' '+String(patch.BACKUP_CONTROL_PROJECT_REF??''),()=>assert.throws(()=>parseControlConfiguration({...env,...patch})))
}
test('Auth SDK validates actual RS256 signature and rejects tampering',async()=>{
 const keys=generateKeyPairSync('rsa',{modulusLength:2048}),jwk={...keys.publicKey.export({format:'jwk'}),kid:'fixture-key',alg:'RS256',use:'sig'}
 let requests=0
 const client=createClient('https://fixture.supabase.co','fixture-publishable',{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false},global:{fetch:async()=>{requests++;throw new Error('NETWORK_FORBIDDEN')}}})
 const header=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT',kid:'fixture-key'})).toString('base64url'),body=Buffer.from(JSON.stringify(claims)).toString('base64url')
 const signature=sign('RSA-SHA256',Buffer.from(header+'.'+body),keys.privateKey).toString('base64url'),token=header+'.'+body+'.'+signature
 const good=await client.auth.getClaims(token,{keys:[jwk]})
 assert.equal(good.error,null);assert.ok(good.data);assert.equal(identityFromVerifiedClaims(good.data.claims,'fixture',user).aal,'aal2')
 const changed=Buffer.from(JSON.stringify({...claims,sub:'22222222-2222-4222-8222-222222222222'})).toString('base64url')
 const bad=await client.auth.getClaims(header+'.'+changed+'.'+signature,{keys:[jwk]})
 assert.ok(bad.error);assert.equal(bad.data,null);assert.equal(requests,0)
})
