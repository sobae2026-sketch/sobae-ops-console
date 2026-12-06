// UX only. The backend independently verifies signature, identity and MFA freshness.
export function hasRecentBackupMfa(value:unknown,now=Math.floor(Date.now()/1000)):boolean {
 if(!value||typeof value!=='object')return false
 const c=value as Record<string,unknown>
 return c.aal==='aal2'&&Array.isArray(c.amr)&&c.amr.some(entry=>{
  if(!entry||typeof entry!=='object')return false
  const e=entry as Record<string,unknown>
  return e.method==='totp'&&typeof e.timestamp==='number'&&Number.isInteger(e.timestamp)&&e.timestamp<=now+5&&e.timestamp>=now-600
 })
}
