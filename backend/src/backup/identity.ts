export function hasRecentBackupMfa(value:unknown,now=Math.floor(Date.now()/1000)):boolean {
 if(!value||typeof value!=='object')return false
 const claims=value as Record<string,unknown>
 if(claims.aal!=='aal2'||!Array.isArray(claims.amr))return false
 return claims.amr.some(entry=>{
  if(!entry||typeof entry!=='object')return false
  const item=entry as Record<string,unknown>
  return item.method==='totp'&&typeof item.timestamp==='number'&&Number.isInteger(item.timestamp)
   &&item.timestamp<=now+5&&item.timestamp>=now-600
 })
}
// Call only after the Auth SDK has verified the signature. Never use decoded-only claims here.
export function identityFromVerifiedClaims(value:unknown,project:string,userId:string,now=Math.floor(Date.now()/1000)){
 if(!value||typeof value!=='object')throw new Error('BACKUP_AUTH_REQUIRED')
 const c=value as Record<string,unknown>,aud=c.aud
 if(c.sub!==userId||c.iss!=='https://'+project+'.supabase.co/auth/v1'||c.role!=='authenticated'||c.is_anonymous!==false
 ||!(aud==='authenticated'||Array.isArray(aud)&&aud.includes('authenticated'))
 ||typeof c.exp!=='number'||!Number.isFinite(c.exp)||c.exp<=now
 ||c.nbf!==undefined&&(typeof c.nbf!=='number'||!Number.isFinite(c.nbf)||c.nbf>now+5))
  throw new Error('BACKUP_AUTH_REQUIRED')
 return {id:userId,aal:hasRecentBackupMfa(c,now)?'aal2':'aal1'}
}
