type Factor={id:string;factor_type:string;status:string;friendly_name?:string}
type Mfa={
 listFactors():Promise<{data:{all:Factor[]}|null;error:unknown}>
 unenroll(input:{factorId:string}):Promise<{error:unknown}>
}
const ours=(f:Factor)=>f.factor_type==='totp'&&f.status==='unverified'&&f.friendly_name==='Console Backup'
export function findBackupPendingFactor(factors:Factor[]){return factors.find(ours)}
export async function discardBackupEnrollment(api:Mfa,id:string){
 const before=await api.listFactors()
 if(before.error||!before.data)throw new Error('BACKUP_MFA_ENROLLMENT_PENDING')
 const factor=before.data.all.find(f=>f.id===id)
 if(!factor)return
 // A verified factor or an unrelated enrollment must never be removed on dialog close.
 if(!ours(factor))throw new Error('BACKUP_MFA_ENROLLMENT_PENDING')
 const removed=await api.unenroll({factorId:id})
 if(removed.error)throw new Error('BACKUP_MFA_ENROLLMENT_PENDING')
 const after=await api.listFactors()
 if(after.error||!after.data||after.data.all.some(f=>f.id===id))throw new Error('BACKUP_MFA_ENROLLMENT_PENDING')
}
