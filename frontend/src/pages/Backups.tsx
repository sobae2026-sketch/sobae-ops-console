import { useCallback, useEffect, useRef, useState } from 'react'
import { hasRecentBackupMfa } from '../lib/backup-mfa'
import { findBackupPendingFactor, discardBackupEnrollment } from '../lib/backup-mfa-enrollment'
import { supabase } from '../lib/supabase'
import { ApiError, fetchBackupOverview, issueBackupPairing, requestBackup, revokeBackupDevice, type BackupOverview } from '../lib/api'
import { OperationNotices } from '../components/OperationNotices'
import { useOperationNotices } from '../hooks/useOperationNotices'

const labels:Record<string,string>={pending:'PCで開始待ち',running:'取得中',captured:'DB取得済み',awaiting_vault:'保管庫での操作待ち',verified:'取出し照合済み',completed:'保管完了',failed:'失敗',expired:'開始期限切れ'}
const messages:Record<string,string>={
 BACKUP_MFA_ENROLLMENT_PENDING:'認証アプリの未完了登録の取消を確認できませんでした。再度操作を開き、未完了の登録を確認してください。',
 BACKUP_CONTROL_NOT_CONFIGURED:'運用DBは未設定です。既存の取得手順は引き続き利用できます。',
 BACKUP_CONTROL_UNAVAILABLE:'運用DBに接続できません。取得成功とは扱わず、設定と実行記録を確認してください。',
 BACKUP_NOT_AUTHORIZED:'バックアップ機能の操作権限がありません。',
 BACKUP_MFA_REQUIRED:'操作開始には二段階認証が必要です。',
 BACKUP_CAPTURE_DISABLED:'実取得はまだ有効化されていません。',
 CONTROL_BINDING_MISMATCH:'Consoleの認証先と運用DBの設定が一致しません。',
 BACKUP_DEVICE_REJECTED:'登録PCを確認できません。失効状態と登録先を確認してください。',
 BACKUP_INPUT_INVALID:'入力内容を確認してください。PC名は英数字・空白・ハイフンなど60文字以内です。',
}
function text(error:unknown){return error instanceof Error?(messages[error.message]??'実行できませんでした。操作権限・接続・実行記録を確認してください。'):'実行できませんでした。'}
function date(value:string|null|undefined){return value?new Date(value).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'}):'未確認'}
// Refusals that mean a change was not applied. Anything else without a 4xx answer may have reached the database.
const refused=new Set(['BACKUP_CONTROL_NOT_CONFIGURED','BACKUP_CAPTURE_DISABLED','CONTROL_BINDING_MISMATCH','CONTROL_RUNTIME_ROLE_REJECTED'])
function outcomeUnknown(error:unknown){return !(error instanceof ApiError&&(error.status<500||refused.has(error.message)))}
function detail(error:unknown){return error instanceof Error&&messages[error.message]?messages[error.message]:''}
function answered(ok:boolean){if(!ok)throw new Error('BACKUP_RESPONSE_INVALID')}
type RefreshResult={status:'ok';value:BackupOverview}|{status:'failed';error:unknown}|{status:'superseded'}
const button='rounded bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-40'
const secondary='rounded border border-slate-300 px-3 py-2 text-sm disabled:opacity-40'

export function Backups(){
 const [overview,setOverview]=useState<BackupOverview|null>(null)
 const [loadError,setLoadError]=useState<{message:string;initial:boolean}|null>(null),[updatedAt,setUpdatedAt]=useState('')
 const [active,setActive]=useState(''),[device,setDevice]=useState('')
 const [label,setLabel]=useState('Main-PC'),[ticket,setTicket]=useState('')
 const [mfa,setMfa]=useState(false),[factor,setFactor]=useState(''),[qr,setQr]=useState(''),[code,setCode]=useState('')
 const [pendingFactor,setPendingFactor]=useState(''),[createdFactor,setCreatedFactor]=useState('')
 const [afterMfa,setAfterMfa]=useState<{key:string;failure:string;run:()=>Promise<void>}|null>(null)
 const {notices,notify,clear,dismiss}=useOperationNotices()
 const busy=active!=='',locked=useRef(false),latestFetch=useRef(0),listedDevices=useRef<Set<string>|null>(null)
 // Reports only what two shown lists differ by. The API does not say which code or screen registered a device.
 const reportAddedDevices=useCallback((value:BackupOverview)=>{
  const previous=listedDevices.current
  listedDevices.current=new Set(value.devices.map(d=>d.id))
  if(!previous)return
  const added=value.devices.filter(d=>!d.revoked_at&&!previous.has(d.id))
  if(added.length)notify('info','added:'+added[0].id,'PC一覧に'+added.map(d=>'『'+d.label+'』').join('、')+'が追加されました。登録したPCを確認してください。')
 },[notify])
 // Only the newest request may change the screen. Callers decide what to tell the user from the returned status.
 const refresh=useCallback(async(initial=false):Promise<RefreshResult>=>{
  const request=++latestFetch.current
  try{
   const value=await fetchBackupOverview()
   answered(Array.isArray(value?.devices)&&Array.isArray(value.jobs)&&Array.isArray(value.capabilities))
   if(request!==latestFetch.current)return {status:'superseded'}
   setOverview(value);setLoadError(null);setUpdatedAt(new Date().toISOString());clear('stale-list');reportAddedDevices(value)
   return {status:'ok',value}
  }catch(error){
   if(request!==latestFetch.current)return {status:'superseded'}
   setLoadError({message:text(error),initial});return {status:'failed',error}
  }
 },[clear,reportAddedDevices])
 useEffect(()=>{void refresh(true)},[refresh])
 useEffect(()=>{if(!ticket)return;const timer=setTimeout(()=>setTicket(''),300000);return()=>clearTimeout(timer)},[ticket])
 // One user operation at a time, including a second click that arrives before the button is redrawn as disabled.
 async function perform(key:string,action:()=>Promise<void>){
  if(locked.current)return
  locked.current=true;setActive(key)
  try{await action()}catch(e){notify('error',key,text(e))}finally{locked.current=false;setActive('')}
 }
 async function withMfa(key:string,failure:string,action:()=>Promise<void>){
  await perform(key,async()=>{
   clear(key);clear('mfa-verify:'+key)
   try{
    if(!supabase)throw new Error('BACKUP_CONTROL_NOT_CONFIGURED')
    const assurance=await supabase.auth.getClaims()
    if(assurance.error)throw assurance.error
    if(hasRecentBackupMfa(assurance.data?.claims)){await action();return}
    const factors=await supabase.auth.mfa.listFactors()
    if(factors.error)throw factors.error
    const verified=factors.data.totp.find(f=>f.status==='verified')?.id??''
    setFactor(verified);setPendingFactor(verified?'':findBackupPendingFactor(factors.data.all)?.id??'');setCreatedFactor('')
    setQr('');setCode('');setAfterMfa({key,failure,run:action});setMfa(true)
   }catch(e){notify('error',key,failure+text(e))}
  })
 }
 async function enrollFactor(){
  await perform('mfa-enroll',async()=>{
   if(!supabase)return
   clear('mfa-enroll')
   try{
    const response=await supabase.auth.mfa.enroll({factorType:'totp',friendlyName:'Console Backup'})
    if(response.error)throw response.error
    setFactor(response.data.id);setCreatedFactor(response.data.id);setPendingFactor(response.data.id);setQr(response.data.totp.qr_code)
   }catch(e){notify('error','mfa-enroll','認証アプリの登録を開始できませんでした。'+text(e))}
  })
 }
 async function verifyFactor(){
  const next=afterMfa,topic='mfa-verify:'+(next?.key??'')
  await perform('mfa-verify',async()=>{
   if(!supabase || !factor || !/^[0-9]{6}$/.test(code))return
   clear(topic)
   try{
    const response=await supabase.auth.mfa.challengeAndVerify({factorId:factor,code})
    if(response.error)throw response.error
   }catch{notify('error',topic,(next?.failure??'')+'二段階認証を完了できませんでした。認証アプリの6桁コードを確認してください。操作はまだ実行していません。');return}
   setCode('');setQr('');setPendingFactor('');setCreatedFactor('');setMfa(false);setAfterMfa(null)
   if(next){setActive(next.key);await next.run()}
  })
 }
 async function resetPendingFactor(){
  await perform('mfa-reset',async()=>{
   if(!supabase||!pendingFactor)return
   const topic='mfa-discard:'+pendingFactor
   clear(topic)
   try{await discardBackupEnrollment(supabase.auth.mfa,pendingFactor)}
   catch(e){notify('error',topic,text(e));return}
   setPendingFactor('');setCreatedFactor('');setFactor('');setQr('')
   notify('success',topic,'未完了の認証アプリ登録を取り消しました。')
  })
 }
 async function closeMfa(){
  await perform('mfa-close',async()=>{
   try{if(supabase&&createdFactor)await discardBackupEnrollment(supabase.auth.mfa,createdFactor)}
   catch(e){notify('error','mfa-discard:'+createdFactor,text(e))}
   finally{setMfa(false);setCode('');setQr('');setAfterMfa(null);setCreatedFactor('')}
  })
 }
 async function updateStatus(){
  await perform('refresh',async()=>{
   clear('refresh')
   const result=await refresh()
   if(result.status==='ok')notify('success','refresh','最新の状態に更新しました。')
   else if(result.status==='failed')notify('error','refresh','状態を更新できませんでした。'+text(result.error))
  })
 }
 async function issueCode(name:string){
  try{
   const result=await issueBackupPairing(name)
   answered(typeof result?.ticket==='string'&&result.ticket.length>0)
   setTicket(result.ticket)
   notify('success','pair','登録コードを発行しました。有効期限は5分です。')
  }catch(e){notify('error','pair','登録コードを発行できませんでした。'+text(e))}
 }
 async function revoke(id:string,name:string){
  if(!window.confirm('「'+name+'」を失効します。このPCでの新しい操作ができなくなります。'))return
  const topic='revoke:'+id
  try{answered((await revokeBackupDevice(id))?.revoked===true)}
  catch(e){notify('error',topic,outcomeUnknown(e)?'PC『'+name+'』を失効できたか確認できませんでした。再実行する前に「状態を更新」で確認してください。'+detail(e):'PC『'+name+'』を失効できませんでした。'+text(e));return}
  notify('success',topic,'PC『'+name+'』を失効しました。')
  if((await refresh()).status==='failed')notify('error','stale-list:'+topic,'PC『'+name+'』の失効は受け付けられましたが、一覧を再取得できませんでした。失効を繰り返さず、「状態を更新」で確認してください。')
 }
 function captureAbout(deviceId:string){const found=overview?.devices.find(d=>d.id===deviceId);return found?'PC『'+found.label+'』: ':''}
 async function startCapture(deviceId:string){
  const topic='capture:'+deviceId,about=captureAbout(deviceId)
  let job:string
  try{
   const result=await requestBackup({device_id:deviceId,request_id:crypto.randomUUID()})
   answered(typeof result?.job_id==='string'&&result.job_id.length>0);job=result.job_id
  }catch(e){notify('error',topic,about+(outcomeUnknown(e)?'開始要求が受け付けられたか確認できませんでした。もう一度送る前に「状態を更新」で履歴を確認してください。'+detail(e):'開始要求を送れませんでした。'+text(e)));return}
  notify('success',topic,'バックアップの開始要求を受け付けました。登録PCで操作を続けてください。')
  if((await refresh()).status==='failed')notify('error','stale-list:'+topic,about+'開始要求は受け付けられましたが、一覧を再取得できませんでした。要求をもう一度送らず、「状態を更新」で確認してください。')
  window.location.assign('sobae-backup://job/'+job)
 }
 const devices=overview?.devices.filter(d=>!d.revoked_at)??[]
 const last=overview?.jobs.find(j=>j.state==='completed' && j.captured_at)
 const due=last?.captured_at?new Date(new Date(last.captured_at).getTime()+7*86400000).toISOString():null
 const captureAllowed=!!overview?.capture_enabled&&overview.capabilities.includes('capture')&&!!device
 const disabledReason=busy?'別の画面操作を処理中です。':!overview?'運用DB・操作権限を確認できるまで取得できません。':!overview.capabilities.includes('capture')?'取得権限が付与されていません。':!overview.capture_enabled?'運用管理側で実取得が無効になっています。':!devices.length?'先にこのPCを登録してください。':!device?'実行する登録PCを選択してください。':''
 // Mirrors the actual disabled conditions of the pairing and revoke buttons. Authorization stays in the API and DB.
 const deviceManagementAllowed=!busy&&!!overview?.capabilities.includes('devices')
 const deviceReason=busy?'別の画面操作を処理中です。':!overview?'運用DBの情報と操作権限を確認できていません。':!overview.capabilities.includes('devices')?'PC登録・失効の権限が付与されていません。':''
 return <><section className="space-y-6">
  <div className="flex flex-wrap items-start justify-between gap-3">
   <div><h1 className="text-2xl font-bold text-slate-900">バックアップ・復元</h1>
    <p className="mt-2 text-sm text-slate-600">全事業所のDBを扱う運用担当者専用の画面です。Dと保管庫の操作は登録したPCで行います。</p></div>
   <div className="text-right"><button className={secondary} disabled={busy} aria-busy={active==='refresh'} onClick={()=>void updateStatus()}>{active==='refresh'?'更新中…':'状態を更新'}</button>
    <p className="mt-1 text-xs text-slate-500">最終更新: {updatedAt?date(updatedAt):'未取得'}</p></div>
  </div>
  <p role="note" className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm">開発・レビュー用です。本番未導入・実KeePassXCでの通し確認は未検証です。この画面からの隔離復元・本番切替は未実装です。</p>
  {loadError&&<div role={loadError.initial?'alert':undefined} data-load-error className="rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">{loadError.message}{overview&&<span className="mt-1 block">表示中の内容は、最終更新の時点のものです。</span>}</div>}
  <div className="grid gap-3 sm:grid-cols-3">
   <article className="rounded-lg border bg-white p-4"><p className="text-sm text-slate-500">前回の保管完了セット</p><p className="mt-2 font-semibold">{date(last?.captured_at)}</p><p className="mt-1 text-xs text-slate-500">既存セットの未取り込み分は含みません。</p></article>
   <article className="rounded-lg border bg-white p-4"><p className="text-sm text-slate-500">次回取得期限（データ時刻＋7日）</p><p className="mt-2 font-semibold">{date(due)}</p></article>
   <article className="rounded-lg border bg-white p-4"><p className="text-sm text-slate-500">隔離復元・本番切替</p><p className="mt-2 font-semibold">この機能では未実装</p><p className="mt-1 text-xs text-slate-500">過去の独立した復元検証記録とは別です。</p></article>
  </div>
  <article className="space-y-4 rounded-lg border bg-white p-5">
   <h2 className="text-lg font-semibold">週次バックアップ</h2>
   <p className="text-sm text-slate-600">Dを接続し、KeePassXCを保存して終了してから開始してください。接続情報はPC側で入力し、取得ファイルはDと保管庫に保存します。</p>
   <label className="block text-sm">実行する登録PC
    <select aria-label="実行する登録PC" className="ml-3 rounded border p-2" value={device} onChange={e=>setDevice(e.target.value)}>
     <option value="">PCを選択</option>{devices.map(d=><option key={d.id} value={d.id}>{d.label}</option>)}
    </select></label>
   <button className={button} disabled={busy||!captureAllowed} aria-busy={active.startsWith('capture:')} onClick={()=>void withMfa('capture:'+device,captureAbout(device)+'開始要求を送れませんでした。',()=>startCapture(device))}>{active.startsWith('capture:')?'開始要求を送信中…':'週次バックアップを取得'}</button>
   {disabledReason&&<p className="text-sm text-slate-600" role="status">{disabledReason}</p>}
   <p className="text-xs text-slate-500">開始許可は5分間・1回限りです。開始後の取得・保管・照合はPC側で進めます。取得だけでは復元確認済みにはなりません。</p>
  </article>
  <article className="space-y-3 rounded-lg border bg-white p-5">
   <h2 className="text-lg font-semibold">PCの登録・失効</h2>
   <label className="block text-sm">PCの表示名 <input className="ml-3 rounded border p-2" value={label} maxLength={60} onChange={e=>setLabel(e.target.value)}/></label>
   <button className={secondary} disabled={!deviceManagementAllowed} aria-describedby={deviceReason?'backup-pair-reason':undefined} aria-busy={active==='pair'} onClick={()=>void withMfa('pair','登録コードを発行できませんでした。',()=>issueCode(label))}>{active==='pair'?'登録コードを発行中…':'5分間有効な登録コードを発行'}</button>
   {deviceReason&&<p id="backup-pair-reason" className="text-sm text-slate-600">登録コードを発行できない理由: {deviceReason}</p>}
   {ticket&&<div className="rounded border border-amber-200 bg-amber-50 p-3">
    <p className="text-sm">このコードをPC補助アプリの登録欄に入力してください。チャットへ貼らないでください。</p>
    <code className="mt-2 block break-all select-all text-sm">{ticket}</code>
    <button className={secondary+' mt-2'} onClick={()=>{setTicket('')}}>コードを閉じる</button>
   </div>}
   {devices.map(d=><div key={d.id} className="flex items-center justify-between border-t pt-3 text-sm">
    <span>{d.label} <span className="text-slate-500">登録: {date(d.created_at)}</span></span>
    <button className={secondary} disabled={!deviceManagementAllowed} aria-describedby={deviceReason?'backup-revoke-reason':undefined} aria-busy={active==='revoke:'+d.id} onClick={()=>void withMfa('revoke:'+d.id,'PC『'+d.label+'』を失効できませんでした。',()=>revoke(d.id,d.label))}>{active==='revoke:'+d.id?'失効の処理中…':'このPCを失効'}</button>
   </div>)}
   {deviceReason?<p id="backup-revoke-reason" className="border-t pt-3 text-sm text-slate-600">PCを失効できない理由: {deviceReason}</p>:!devices.length&&<p className="border-t pt-3 text-sm text-slate-600">失効できる登録PCはありません。</p>}
  </article>
  <article className="overflow-x-auto rounded-lg border bg-white p-5">
   <h2 className="mb-3 text-lg font-semibold">取得・保管の履歴</h2>
   <table className="w-full text-left text-sm"><thead><tr className="border-b"><th className="p-2">開始日時</th><th className="p-2">状態</th><th className="p-2">データ時刻</th><th className="p-2">操作</th></tr></thead>
   <tbody>{overview?.jobs.map(j=><tr key={j.id} className="border-b">
    <td className="p-2">{date(j.created_at)}</td><td className="p-2">{labels[j.state]??'不明'}{j.failure_code&&<code className="block text-xs">{j.failure_code}</code>}</td>
    <td className="p-2">{date(j.captured_at)}</td><td className="p-2">{['pending','running','captured','awaiting_vault','verified'].includes(j.state)&&<a className="inline-block min-w-24 text-blue-800 underline" href={'sobae-backup://job/'+j.id}>{j.state==='pending'?'登録PCで開始':'登録PCで続ける'}</a>}</td>
   </tr>)}</tbody></table>
   {!overview?.jobs.length&&<p className="mt-4 text-sm text-slate-500">この機能の履歴はまだありません。既存のバックアップが無いという意味ではありません。</p>}
  </article>
  {mfa&&<div className="fixed inset-0 z-50 flex flex-col items-center gap-2 overflow-y-auto bg-black/50 p-4" role="dialog" aria-modal="true" aria-labelledby="backup-mfa-title">
   <div className="my-auto w-full max-w-md shrink-0 space-y-4 rounded-lg bg-white p-6">
    <h2 id="backup-mfa-title" className="text-lg font-semibold">二段階認証</h2>
    {!factor?<><p className="text-sm">認証アプリを登録して、取得要求・PC登録・失効の操作を保護します。</p>{pendingFactor?<><p className="text-sm">未完了の認証アプリ登録があります。前の登録を取り消してからやり直せます。</p><button className={secondary} disabled={busy} onClick={()=>void resetPendingFactor()}>{active==='mfa-reset'?'取り消し中…':'未完了の登録を取り消す'}</button></>:<button className={button} disabled={busy} onClick={()=>void enrollFactor()}>{active==='mfa-enroll'?'登録を準備中…':'認証アプリを登録'}</button>}</>:
     <>{qr&&<img alt="認証アプリ登録用QRコード" className="mx-auto h-48 w-48" src={qr}/>}
      <label className="block text-sm">認証アプリの6桁コード<input autoComplete="one-time-code" inputMode="numeric" className="mt-2 w-full rounded border p-2" value={code} maxLength={6} onChange={e=>setCode(e.target.value)}/></label>
      <button className={button} disabled={busy||!/^[0-9]{6}$/.test(code)} onClick={()=>void verifyFactor()}>{active==='mfa-verify'?'認証中…':'認証して操作を続ける'}</button></>}
    <button className={secondary+' ml-2'} disabled={busy} onClick={()=>void closeMfa()}>{active==='mfa-close'?'閉じる処理中…':'閉じる'}</button>
   </div>
   <OperationNotices placement="dialog" notices={notices} onDismiss={dismiss}/>
  </div>}
 </section>
 {!mfa&&<OperationNotices placement="page" notices={notices} onDismiss={dismiss}/>}</>
}
