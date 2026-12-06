import test from 'node:test'
import assert from 'node:assert/strict'
import {findBackupPendingFactor,discardBackupEnrollment} from '../../frontend/src/lib/backup-mfa-enrollment.ts'
const pending={id:'pending',factor_type:'totp',status:'unverified',friendly_name:'Console Backup'}
function fixture(factors=[pending]){
 let values=[...factors],calls=0
 const api={async listFactors(){return {data:{all:values},error:null}},async unenroll({factorId}:{factorId:string}){calls++;values=values.filter(f=>f.id!==factorId);return {error:null}}}
 return {api,get calls(){return calls}}
}
test('L7 finds only the feature-owned pending TOTP',()=>assert.equal(findBackupPendingFactor([{...pending,friendly_name:'Other'},pending])?.id,'pending'))
test('L7 closes an unfinished enrollment and confirms deletion',async()=>{const f=fixture();await discardBackupEnrollment(f.api,'pending');assert.equal(f.calls,1)})
test('L7 never removes a verified factor',async()=>{const f=fixture([{...pending,status:'verified'}]);await assert.rejects(discardBackupEnrollment(f.api,'pending'));assert.equal(f.calls,0)})
test('L7 never removes an unrelated pending factor',async()=>{const f=fixture([{...pending,friendly_name:'Other'}]);await assert.rejects(discardBackupEnrollment(f.api,'pending'));assert.equal(f.calls,0)})
test('L7 unavailable factor list cannot trigger unenroll',async()=>{let calls=0;const api={async listFactors(){return {data:null,error:new Error('fixture')}},async unenroll(){calls++;return {error:null}}};await assert.rejects(discardBackupEnrollment(api,'pending'));assert.equal(calls,0)})
test('L7 failed removal stays pending and does not report success',async()=>{const f=fixture();f.api.unenroll=async()=>({error:new Error('fixture')}) as never;await assert.rejects(discardBackupEnrollment(f.api,'pending'));assert.equal((await f.api.listFactors()).data.all.length,1)})
test('L7 unchanged list after unenroll is refused',async()=>{const f=fixture();f.api.unenroll=async()=>({error:null});await assert.rejects(discardBackupEnrollment(f.api,'pending'))})
test('L7 already absent enrollment is idempotent',async()=>{const f=fixture([]);await discardBackupEnrollment(f.api,'pending');assert.equal(f.calls,0)})
