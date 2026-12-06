// Operation notifications on the backup screen. Real Chrome, the real UI served by Vite and the real Auth SDK.
// Auth and Console API answers are synthetic and answered inside the browser. No database, Docker or external network.
// Requires --out <new directory> and BACKUP_BROWSER_REQUIRE_FROM. BACKUP_UI_ROOT selects another frontend copy.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {spawn} from 'node:child_process'
import {mkdir,writeFile} from 'node:fs/promises'
import {join,resolve,dirname} from 'node:path'
import {createRequire} from 'node:module'
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto'
export const CASES=[
 'initial_load_shows_no_notification','manual_refresh_shows_progress_then_success_and_time','refresh_failure_stays_until_closed',
 'success_leaves_after_about_8s_and_can_be_closed','repeated_operation_creates_new_announcement','newer_result_wins_over_delayed_initial_load',
 'double_click_sends_one_request','malformed_success_response_is_not_success','retry_after_failure_replaces_old_failure',
 'pair_success_only_after_response_and_is_not_registration','registration_announced_only_after_list_shows_new_pc','existing_same_name_pc_is_not_counted_as_new',
 'pair_without_permission_fails','revoke_success_names_pc','revoke_confirm_cancel_sends_nothing','revoke_refused_is_failure',
 'revoke_without_answer_is_reported_unconfirmed','revoke_accepted_but_list_refresh_failed_is_distinguished','capture_request_is_acceptance_not_completion',
 'capture_disabled_is_failure','capture_accepted_but_list_refresh_failed_is_distinguished','mfa_cancel_shows_no_success_and_sends_nothing',
 'mfa_wrong_code_then_retry_without_covering_dialog','mfa_dialog_small_screen_notice_not_covering','scrolled_page_notice_stays_in_viewport',
 'narrow_screen_notice_fits_and_lets_clicks_through','persistent_notices_never_trap_a_control',
 'pc_added_before_code_response_is_reported_as_list_addition_only','other_screen_same_name_pc_is_not_claimed','pc_after_code_expiry_is_not_claimed',
 'pairing_reads_no_list_and_only_new_unrevoked_devices_are_reported','six_failures_are_all_retained_newest_first_with_count',
 'many_failures_stay_closable_without_trapping_controls','retry_and_close_affect_only_that_failure','successes_do_not_push_out_failures',
 'another_operation_does_not_remove_a_failure','mfa_cancel_failure_survives_other_operations','many_failures_in_mfa_dialog_leave_dialog_usable',
 'notices_never_contain_secrets']
if(process.argv[2]!=='--out'||!process.argv[3]||!process.env.BACKUP_BROWSER_REQUIRE_FROM)throw new Error('EXPLICIT_OUTPUT_AND_BROWSER_REQUIRED')
const out=resolve(process.argv[3]);await mkdir(out)
await writeFile(join(out,'PLAN.json'),JSON.stringify(CASES,null,1))
const frontendRoot=resolve(process.env.BACKUP_UI_ROOT??'frontend')
const vitePackage=createRequire(join(frontendRoot,'package.json')).resolve('vite/package.json')
const provider='https://fixture-project.supabase.co',api='http://127.0.0.1:9',user='11111111-1111-4111-8111-111111111111'
const keys=generateKeyPairSync('rsa',{modulusLength:2048}),kid='synthetic',jwk={...keys.publicKey.export({format:'jwk'}),kid,alg:'RS256',use:'sig'}
const TICKET='e'.repeat(64),PASSWORD='synthetic-only-password',tokens=[]
const svg='<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><rect width="200" height="200" fill="white"/><rect width="100" height="100" fill="black"/></svg>'
const device=(label,revoked=null)=>({id:randomUUID(),label,created_at:new Date().toISOString(),revoked_at:revoked})
const job=state=>({id:randomUUID(),device_id:randomUUID(),action:'capture',state,created_at:new Date().toISOString(),updated_at:new Date().toISOString(),expires_at:new Date().toISOString(),captured_at:null,bytes:null,runner_commit:null,failure_code:null})
const factor=(status,name)=>({id:randomUUID(),friendly_name:name,factor_type:'totp',status,created_at:new Date().toISOString(),updated_at:new Date().toISOString()})
let ctl
const reset=()=>{ctl={elevated:true,factors:[factor('verified','Synthetic')],capabilities:['view','capture','devices'],capture:true,devices:[device('Fixture-PC')],jobs:[],rules:{},held:{},count:{},accept:true,navigations:0,deleteFails:false}}
reset()
const token=()=>{const now=Math.floor(Date.now()/1000),h=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT',kid})).toString('base64url'),b=Buffer.from(JSON.stringify({iss:provider+'/auth/v1',sub:user,aud:'authenticated',role:'authenticated',is_anonymous:false,iat:now,exp:now+900,session_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',aal:ctl.elevated?'aal2':'aal1',amr:[{method:'password',timestamp:now},...(ctl.elevated?[{method:'totp',timestamp:now}]:[])]})).toString('base64url');const t=h+'.'+b+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+b),keys.privateKey).toString('base64url');tokens.push(t);return t}
const account=()=>({id:user,aud:'authenticated',role:'authenticated',email:'operator@example.test',app_metadata:{},user_metadata:{},factors:ctl.factors,created_at:new Date().toISOString(),is_anonymous:false})
const session=()=>({access_token:token(),token_type:'bearer',expires_in:900,refresh_token:'synthetic',user:account()})
const free=()=>new Promise(r=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>r(p))})})
const port=await free(),origin='http://127.0.0.1:'+port,results=[],blocked=[],seen=new Set(),observations={}
const env={...process.env,VITE_API_BASE_URL:api,VITE_SUPABASE_URL:provider,VITE_SUPABASE_PUBLISHABLE_KEY:'synthetic-publishable'}
for(const k of ['DATABASE_URL','ADMIN_DATABASE_URL','JWT_SECRET','LOGIN_THROTTLE_HMAC_KEY','CONSOLE_ADMIN_DATABASE_URL'])delete env[k]
const vite=spawn(process.execPath,[join(dirname(vitePackage),'bin','vite.js'),'--host','127.0.0.1','--port',String(port),'--strictPort'],{cwd:frontendRoot,env,windowsHide:true,stdio:'ignore'})
const sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser
try{
 let ready=false;for(let i=0;i<120;i++){try{if((await fetch(origin)).ok){ready=true;break}}catch{}await sleep(250)}assert.ok(ready,'TEST_FRONTEND_NOT_READY')
 const puppeteer=createRequire(process.env.BACKUP_BROWSER_REQUIRE_FROM)('puppeteer-core')
 browser=await puppeteer.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true,userDataDir:join(out,'browser-profile'),args:['--no-first-run','--disable-extensions','--disable-background-networking','--disable-sync','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']})
 const page=await browser.newPage();page.setDefaultTimeout(10000);page.setDefaultNavigationTimeout(30000)
 await page.exposeFunction('__seen',t=>{seen.add(t)})
 await page.evaluateOnNewDocument(()=>{
  window.__external=0
  window.navigation.addEventListener('navigate',e=>{if(e.destination.url.startsWith('sobae-backup:')){e.preventDefault();window.__external++}})
  new MutationObserver(()=>document.querySelectorAll('[data-notice]').forEach(n=>window.__seen(n.textContent))).observe(document,{subtree:true,childList:true,characterData:true})
 })
 await page.setRequestInterception(true)
 const answer=(req,status,body,raw)=>req.respond({status,headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':req.headers()['access-control-request-headers']??'*','Access-Control-Allow-Methods':'GET,POST,DELETE,OPTIONS'},body:raw??(body===null?'':JSON.stringify(body))})
 const overviewBody=()=>({capabilities:ctl.capabilities,capture_enabled:ctl.capture,devices:ctl.devices,jobs:ctl.jobs,rehearsal_enabled:false,production_cutover_enabled:false})
 const normal=(name,req)=>{
  if(name==='overview')return [200,overviewBody()]
  if(name==='pair')return [200,{ticket:TICKET,expires_in:300}]
  if(name==='revoke'){const id=JSON.parse(req.postData()).device_id;ctl.devices=ctl.devices.map(d=>d.id===id?{...d,revoked_at:new Date().toISOString()}:d);return [200,{revoked:true}]}
  if(name==='jobs'){const j=job('pending');ctl.jobs=[j,...ctl.jobs];return [200,{job_id:j.id,state:'pending',expires_at:j.expires_at}]}
  return [404,{error:'UNKNOWN_FIXTURE'}]
 }
 const deliver=async(name,req,rule)=>{
  if(rule==='abort')return req.abort('connectionreset')
  if(rule==='empty')return answer(req,200,null,'')
  if(typeof rule==='string')return answer(req,rule==='BACKUP_CONTROL_UNAVAILABLE'||rule==='BACKUP_CAPTURE_DISABLED'?503:403,{error:rule,message:rule})
  const [status,body]=normal(name,req);return answer(req,status,body)
 }
 page.on('request',async req=>{try{
  const url=req.url(),method=req.method()
  if(url.startsWith(provider+'/auth/v1/')||url.startsWith(api+'/')){
   if(method==='OPTIONS')return await answer(req,204,null)
   const path=new URL(url).pathname
   if(path.endsWith('/jwks.json'))return await answer(req,200,{keys:[jwk]})
   if(path.endsWith('/token'))return await answer(req,200,session())
   if(path.endsWith('/user'))return await answer(req,200,account())
   if(path.endsWith('/auth/v1/factors')&&method==='POST'){const f=factor('unverified',JSON.parse(req.postData()).friendly_name);ctl.factors=[...ctl.factors,f];return await answer(req,200,{id:f.id,type:'totp',friendly_name:f.friendly_name,totp:{qr_code:svg,secret:'SYNTHETIC-ONLY-SECRET',uri:'synthetic:do-not-register'}})}
   const m=/\/auth\/v1\/factors\/([0-9a-f-]{36})(\/challenge|\/verify)?$/.exec(path)
   if(m&&method==='DELETE'&&ctl.deleteFails)return await answer(req,500,{msg:'synthetic cancel failure'})
   if(m&&method==='DELETE'){const f=ctl.factors.find(x=>x.id===m[1]);if(!f||f.status!=='unverified')return await answer(req,422,{msg:'retained'});ctl.factors=ctl.factors.filter(x=>x!==f);return await answer(req,200,{id:f.id})}
   if(m&&m[2]==='/challenge')return await answer(req,200,{id:randomUUID(),type:'totp',expires_at:Math.floor(Date.now()/1000)+300})
   if(m&&m[2]==='/verify'){if(JSON.parse(req.postData()).code!=='123456')return await answer(req,422,{msg:'bad code'});ctl.factors=ctl.factors.map(f=>f.id===m[1]?{...f,status:'verified'}:f);ctl.elevated=true;return await answer(req,200,session())}
   const name=path.replace('/api/backup/','')
   ctl.count[name]=(ctl.count[name]??0)+1
   const queue=ctl.rules[name],rule=queue?.length?queue.shift():undefined
   if(rule==='hold'){(ctl.held[name]??=[]).push(next=>deliver(name,req,next));return}
   return await deliver(name,req,rule)
  }
  if(url.startsWith(origin+'/')||url.startsWith('data:')||url==='about:blank')return await req.continue()
  blocked.push(new URL(url).origin);await req.abort()
 }catch{}})
 page.on('dialog',d=>ctl.accept?d.accept():d.dismiss())
 const ready_=()=>page.waitForFunction(()=>document.querySelector('h1')?.textContent==='バックアップ・復元')
 const click=async label=>{await page.waitForFunction(t=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()===t&&!b.disabled),{},label);await page.evaluate(t=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()===t&&!b.disabled).click(),label)}
 const login=async()=>{
  await page.goto(origin+'/backups');await page.evaluate(()=>localStorage.clear());await page.goto(origin+'/backups');await page.waitForSelector('input[type=email]')
  await page.type('input[type=email]','operator@example.test');await page.type('input[type=password]',PASSWORD);await click('ログイン');await ready_()
 }
 // A fresh session and screen for every case, with the first list already shown unless the case holds it.
 const start=async(change={},{waitList=true,width=1280,height=900}={})=>{
  reset();Object.assign(ctl,change);await page.setViewport({width,height});await login()
  if(waitList)await page.waitForFunction(()=>!document.body.innerText.includes('最終更新: 未取得'))
 }
 const notices=()=>page.$$eval('[data-notice]',all=>all.map(n=>({kind:n.dataset.notice,text:n.querySelector('p').textContent,role:n.getAttribute('role'),region:n.parentElement.getAttribute('role'),live:n.parentElement.getAttribute('aria-live')})))
 const waitNotice=async(kind,part)=>{await page.waitForFunction((k,p)=>Array.from(document.querySelectorAll('[data-notice="'+k+'"]')).some(n=>n.textContent.includes(p)),{},kind,part);return (await notices()).find(n=>n.kind===kind&&n.text.includes(part))}
 const successes=async()=>(await notices()).filter(n=>n.kind==='success')
 const infos=async()=>(await notices()).filter(n=>n.kind==='info')
 const added=name=>'PC一覧に『'+name+'』が追加されました。登録したPCを確認してください。'
 const noClaim=async()=>{for(const n of await notices())assert.ok(!/を登録しました|登録(が|を)完了|登録されました/.test(n.text),'CLAIMS_REGISTRATION '+n.text)}
 const onlyAddition=async name=>{await waitNotice('info',added(name));const all=await infos();assert.equal(all.length,1);assert.equal(all[0].text,'お知らせ:'+added(name));assert.equal(all[0].region,'status');assert.equal(all[0].live,'polite');await noClaim()}
 const closeAll=async()=>{await page.$$eval('[aria-label="通知を閉じる"]',all=>all.forEach(b=>b.click()));await page.waitForFunction(()=>!document.querySelector('[data-notice]'))}
 const until=async fn=>{for(let i=0;i<200;i++){if(fn())return;await sleep(50)}throw new Error('TEST_CONDITION_TIMEOUT')}
 const held=async name=>{await until(()=>ctl.held[name]?.length);return ctl.held[name].shift()}
 const buttonState=label=>page.$$eval('button',(all,t)=>all.filter(b=>b.textContent.trim()===t).map(b=>b.disabled),label)
 const text=()=>page.$eval('body',e=>e.innerText)
 const inViewport=selector=>page.$$eval(selector,all=>all.length>0&&all.every(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.top>=0&&r.left>=0&&r.bottom<=window.innerHeight&&r.right<=window.innerWidth}))
 const shot=name=>page.screenshot({path:join(out,name+'.png')})
 let index=0
 const step=async(name,run)=>{assert.equal(name,CASES[index++]);try{await run();results.push({name,ok:true})}catch(e){results.push({name,ok:false,detail:String(e.message).slice(0,300)});console.log('BROWSER_FAILED '+name+' '+String(e.message).slice(0,300));try{await shot('FAILED_'+name)}catch{}}}
 const PAIR='5分間有効な登録コードを発行',CAPTURE='週次バックアップを取得',REVOKE='このPCを失効',REFRESH='状態を更新'

 await step(CASES[0],async()=>{await start();await sleep(500);assert.deepEqual(await notices(),[]);assert.equal(await page.$eval('[data-notices="page"] [role=status]',e=>e.getAttribute('aria-live')),'polite')})
 await step(CASES[1],async()=>{
  await start();const before=await text();await sleep(1100);ctl.rules.overview=['hold'];await click(REFRESH)
  const release=await held('overview');assert.deepEqual(await buttonState('更新中…'),[true]);assert.deepEqual(await notices(),[])
  await release();const n=await waitNotice('success','最新の状態に更新しました。');assert.equal(n.region,'status');assert.equal(n.live,'polite');assert.equal(n.role,null)
  assert.deepEqual(await buttonState(REFRESH),[false])
  const stamp=t=>/最終更新: (.+)/.exec(t)[1];assert.notEqual(stamp(await text()),stamp(before));await shot(CASES[1])
 })
 await step(CASES[2],async()=>{
  await start();const stamp=/最終更新: (.+)/.exec(await text())[1];ctl.rules.overview=['BACKUP_CONTROL_UNAVAILABLE'];await click(REFRESH)
  const n=await waitNotice('error','状態を更新できませんでした。');assert.equal(n.role,'alert');assert.deepEqual(await successes(),[])
  await sleep(9000);assert.equal((await notices()).length,1);const t=await text();assert.ok(t.includes('Fixture-PC'));assert.ok(t.includes('表示中の内容は、最終更新の時点のものです。'));assert.ok(t.includes('最終更新: '+stamp));await shot(CASES[2])
  await page.click('[aria-label="通知を閉じる"]');await page.waitForFunction(()=>!document.querySelector('[data-notice]'))
 })
 await step(CASES[3],async()=>{
  await start();await click(REFRESH);await waitNotice('success','最新の状態');const shown=Date.now()
  await sleep(6800);assert.equal((await notices()).length,1,'left too early')
  await page.waitForFunction(()=>!document.querySelector('[data-notice]'),{timeout:3500});observations.success_visible_ms=Date.now()-shown
  await click(REFRESH);await waitNotice('success','最新の状態');await page.click('[aria-label="通知を閉じる"]');await page.waitForFunction(()=>!document.querySelector('[data-notice]'),{timeout:1500})
 })
 await step(CASES[4],async()=>{
  await start();await click(REFRESH);await waitNotice('success','最新の状態');await page.$eval('[data-notice]',e=>{e.dataset.old='1'})
  await click(REFRESH);await page.waitForFunction(()=>{const n=document.querySelectorAll('[data-notice]');return n.length===1&&!n[0].dataset.old})
 })
 await step(CASES[5],async()=>{
  await start({rules:{overview:['hold']}},{waitList:false});const release=await held('overview')
  await click(REFRESH);await waitNotice('success','最新の状態');await release('BACKUP_CONTROL_UNAVAILABLE');await sleep(700)
  assert.deepEqual((await notices()).map(n=>n.kind),['success']);assert.equal(await page.$('[data-load-error]'),null);assert.ok((await text()).includes('Fixture-PC'))
 })
 await step(CASES[6],async()=>{
  await start({rules:{pair:['hold']}});await page.evaluate(t=>{const b=Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()===t);b.click();b.click()},PAIR)
  const release=await held('pair');await sleep(500);assert.equal(ctl.count.pair,1);await release();await waitNotice('success','登録コードを発行しました。');await sleep(300);assert.equal(ctl.count.pair,1);assert.equal((await notices()).length,1)
 })
 await step(CASES[7],async()=>{
  await start();ctl.rules.overview=['empty'];await click(REFRESH);await waitNotice('error','状態を更新できませんでした。');assert.deepEqual(await successes(),[])
  ctl.rules.pair=['empty'];await click(PAIR);await waitNotice('error','登録コードを発行できませんでした。');assert.deepEqual(await successes(),[]);assert.equal(await page.$('code'),null)
  ctl.rules.revoke=['empty'];await click(REVOKE);await waitNotice('error','失効できたか確認できませんでした。');assert.deepEqual(await successes(),[])
 })
 await step(CASES[8],async()=>{
  await start();ctl.rules.overview=['abort'];await click(REFRESH);await waitNotice('error','状態を更新できませんでした。')
  await click(REFRESH);await waitNotice('success','最新の状態');assert.deepEqual((await notices()).map(n=>n.kind),['success']);assert.equal(await page.$('[data-load-error]'),null)
 })
 await step(CASES[9],async()=>{
  await start({rules:{pair:['hold']}});await click(PAIR);const release=await held('pair')
  assert.deepEqual(await buttonState('登録コードを発行中…'),[true]);assert.deepEqual(await notices(),[])
  await release();await waitNotice('success','登録コードを発行しました。有効期限は5分です。');await sleep(500)
  const all=await notices();assert.equal(all.length,1);assert.ok(!all[0].text.includes('登録しました'));assert.ok(!all[0].text.includes(TICKET));assert.equal(await page.$eval('code',e=>e.textContent),TICKET);await shot(CASES[9])
 })
 await step(CASES[10],async()=>{
  await start({devices:[]});await click(PAIR);await waitNotice('success','登録コードを発行しました。')
  await click(REFRESH);await waitNotice('success','最新の状態');assert.deepEqual(await infos(),[]);await noClaim()
  ctl.devices=[device('Other-PC')];await click(REFRESH);await waitNotice('info',added('Other-PC'));await noClaim()
  await closeAll();ctl.devices=[device('Main-PC'),...ctl.devices];ctl.rules.overview=['abort'];await click(REFRESH);await waitNotice('error','状態を更新できませんでした。');assert.deepEqual(await infos(),[])
  await click(REFRESH);await waitNotice('info',added('Main-PC'));await noClaim();await shot(CASES[10])
  await closeAll();await click(REFRESH);await waitNotice('success','最新の状態');assert.deepEqual(await infos(),[])
 })
 await step(CASES[11],async()=>{
  await start({devices:[device('Main-PC')]});await click(PAIR);await waitNotice('success','登録コードを発行しました。');await click(REFRESH);await waitNotice('success','最新の状態');await sleep(300)
  assert.deepEqual(await infos(),[]);await noClaim()
 })
 await step(CASES[12],async()=>{
  await start({rules:{pair:['BACKUP_NOT_AUTHORIZED']}});await click(PAIR);const n=await waitNotice('error','登録コードを発行できませんでした。');assert.ok(n.text.includes('操作権限がありません'));assert.equal(n.role,'alert');assert.deepEqual(await successes(),[]);assert.equal(await page.$('code'),null)
 })
 await step(CASES[13],async()=>{
  await start({rules:{revoke:['hold']}});await click(REVOKE);const release=await held('revoke');assert.deepEqual(await buttonState('失効の処理中…'),[true]);assert.deepEqual(await notices(),[])
  await release();await waitNotice('success','PC『Fixture-PC』を失効しました。');await page.waitForFunction(()=>document.body.innerText.includes('失効できる登録PCはありません'));assert.equal((await notices()).length,1)
 })
 await step(CASES[14],async()=>{await start({accept:false});await click(REVOKE);await sleep(700);assert.equal(ctl.count.revoke,undefined);assert.deepEqual(await notices(),[]);assert.deepEqual(await buttonState(REVOKE),[false])})
 await step(CASES[15],async()=>{
  await start({rules:{revoke:['BACKUP_DEVICE_REJECTED']}});await click(REVOKE);const n=await waitNotice('error','PC『Fixture-PC』を失効できませんでした。');assert.ok(n.text.includes('登録PCを確認できません'));assert.deepEqual(await successes(),[])
 })
 await step(CASES[16],async()=>{
  for(const rule of ['abort','BACKUP_CONTROL_UNAVAILABLE']){await start({rules:{revoke:[rule]}});await click(REVOKE);const n=await waitNotice('error','失効できたか確認できませんでした。');assert.ok(n.text.includes('再実行する前に「状態を更新」で確認してください。'));assert.deepEqual(await successes(),[]);assert.equal(ctl.count.revoke,1)}
 })
 await step(CASES[17],async()=>{
  await start();ctl.rules.overview=['abort'];await click(REVOKE);await waitNotice('success','PC『Fixture-PC』を失効しました。');const n=await waitNotice('error','一覧を再取得できませんでした。');assert.ok(n.text.includes('PC『Fixture-PC』の失効は受け付けられました'));assert.ok(n.text.includes('失効を繰り返さず'));await shot(CASES[17])
  await click(REFRESH);await waitNotice('success','最新の状態');assert.ok(!(await notices()).some(x=>x.text.includes('再取得できません')));assert.equal(ctl.count.revoke,1)
 })
 const chooseDevice=()=>page.select('select',ctl.devices[0].id)
 await step(CASES[18],async()=>{
  await start({rules:{jobs:['hold']}});await chooseDevice();await click(CAPTURE);const release=await held('jobs');assert.deepEqual(await buttonState('開始要求を送信中…'),[true]);assert.deepEqual(await notices(),[]);assert.equal(await page.evaluate(()=>window.__external),0)
  await release();const n=await waitNotice('success','バックアップの開始要求を受け付けました。登録PCで操作を続けてください。');assert.ok(!/完了しました|保管完了|復元/.test(n.text.replace(/^完了:/,'')))
  await page.waitForFunction(()=>window.__external===1);assert.ok((await text()).includes('PCで開始待ち'));assert.equal((await notices()).length,1);await shot(CASES[18])
 })
 await step(CASES[19],async()=>{
  await start({rules:{jobs:['BACKUP_CAPTURE_DISABLED']}});await chooseDevice();await click(CAPTURE);const n=await waitNotice('error','開始要求を送れませんでした。');assert.ok(n.text.includes('実取得はまだ有効化されていません'));assert.deepEqual(await successes(),[]);assert.equal(await page.evaluate(()=>window.__external),0)
 })
 await step(CASES[20],async()=>{
  await start();await chooseDevice();ctl.rules.overview=['abort'];await click(CAPTURE);await waitNotice('success','開始要求を受け付けました。');const n=await waitNotice('error','一覧を再取得できませんでした。');assert.ok(n.text.includes('要求をもう一度送らず'));await sleep(300);assert.equal(ctl.count.jobs,1)
  await start({rules:{jobs:['abort']}});await chooseDevice();await click(CAPTURE);await waitNotice('error','開始要求が受け付けられたか確認できませんでした。');assert.deepEqual(await successes(),[])
 })
 const openMfa=async(change={},options)=>{await start({elevated:false,...change},options);await click(PAIR);await page.waitForSelector('[role=dialog]')}
 await step(CASES[21],async()=>{
  await openMfa();await sleep(300);assert.deepEqual(await notices(),[]);await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));await sleep(500)
  assert.deepEqual(await successes(),[]);assert.equal(ctl.count.pair,undefined);assert.deepEqual(await buttonState(PAIR),[false])
 })
 const uncovered=()=>page.evaluate(()=>{
  const box=document.querySelector('[role=dialog] > div:first-child'),host=document.querySelector('[data-notices="dialog"]'),a=box.getBoundingClientRect(),b=host.getBoundingClientRect()
  const apart=b.bottom<=a.top||b.top>=a.bottom||b.right<=a.left||b.left>=a.right
  const reachable=[...box.querySelectorAll('input,button')].every(e=>{e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect(),hit=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);return hit===e||e.contains(hit)})
  document.querySelector('[role=dialog]').scrollTop=0
  return {apart,reachable}
 })
 await step(CASES[22],async()=>{
  await openMfa();await page.type('input[autocomplete=one-time-code]','000000');await click('認証して操作を続ける')
  const n=await waitNotice('error','二段階認証を完了できませんでした。');assert.equal(n.role,'alert');assert.ok(!n.text.includes('000000'));assert.deepEqual(await successes(),[]);assert.equal(ctl.count.pair,undefined)
  assert.deepEqual(await uncovered(),{apart:true,reachable:true});assert.ok(await inViewport('[data-notice]'));await shot(CASES[22])
  await page.$eval('input[autocomplete=one-time-code]',e=>{e.focus();e.select()});await page.keyboard.type('123456');ctl.rules.pair=['hold'];await click('認証して操作を続ける')
  const release=await held('pair');await sleep(300);assert.deepEqual(await notices(),[]);await release()
  await waitNotice('success','登録コードを発行しました。');await sleep(300);assert.equal((await notices()).length,1);assert.equal(ctl.count.pair,1);assert.equal(await page.$('[role=dialog]'),null)
 })
 await step(CASES[23],async()=>{
  await openMfa({factors:[]},{width:390,height:560});await click('認証アプリを登録');await page.waitForSelector('img[alt="認証アプリ登録用QRコード"]')
  await page.type('input[autocomplete=one-time-code]','000000');await click('認証して操作を続ける');await waitNotice('error','二段階認証を完了できませんでした。')
  assert.deepEqual(await uncovered(),{apart:true,reachable:true});assert.ok(await inViewport('[data-notice]'));await shot(CASES[23])
 })
 await step(CASES[24],async()=>{
  await start({jobs:Array.from({length:40},()=>job('completed'))},{width:1000,height:500})
  await page.$$eval('button',(all,t)=>all.find(b=>b.textContent.trim()===t).scrollIntoView({block:'start'}),REVOKE);const y=await page.evaluate(()=>window.scrollY);assert.ok(y>200,'not scrolled')
  await click(REVOKE);await waitNotice('success','失効しました。');assert.ok(await page.evaluate(()=>window.scrollY)>200);assert.ok(await inViewport('[data-notice]'))
  await page.evaluate(()=>window.scrollTo(0,document.body.scrollHeight));assert.ok(await inViewport('[data-notice]'));await shot(CASES[24])
 })
 await step(CASES[25],async()=>{
  await start({},{width:390,height:800});ctl.rules.overview=['abort'];await click(REFRESH);await waitNotice('error','状態を更新できませんでした。');assert.ok(await inViewport('[data-notice]'))
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),true)
  // Outside the cards the floating area passes clicks to the page.
  assert.equal(await page.$eval('[data-notices="page"]',e=>getComputedStyle(e).pointerEvents),'none')
  assert.equal(await page.$$eval('button',(all,t)=>{const b=all.find(x=>x.textContent.trim()===t);b.scrollIntoView({block:'center'});const r=b.getBoundingClientRect();return document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)===b},PAIR),true)
  await shot(CASES[25])
 })
 await step(CASES[26],async()=>{
  for(const [width,height] of [[1280,900],[390,700]]){
   await start({jobs:Array.from({length:25},()=>job('running'))},{width,height})
   ctl.rules.overview=['abort'];await click(REVOKE);await waitNotice('success','失効しました。');await waitNotice('error','一覧を再取得できませんでした。')
   // At the top of the page the button the message points to is free; every other control can be scrolled clear.
   await page.evaluate(()=>window.scrollTo(0,0))
   const free_=await page.evaluate(()=>{const b=Array.from(document.querySelectorAll('button')).find(x=>x.textContent.trim()==='状態を更新'),r=b.getBoundingClientRect();return document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)===b})
   assert.equal(free_,true,'refresh button covered at '+width)
   const trapped=await page.evaluate(()=>[...document.querySelectorAll('section button, section input, section select, section a')].filter(e=>!e.closest('[data-notices]')).filter(e=>!['start','center','end'].some(block=>{e.scrollIntoView({block});const r=e.getBoundingClientRect(),hit=document.elementFromPoint(Math.min(r.left+r.width/2,window.innerWidth-1),r.top+r.height/2);return hit===e||e.contains(hit)})).map(e=>e.textContent.trim().slice(0,20)))
   assert.deepEqual(trapped,[],'trapped at '+width)
   await page.evaluate(()=>window.scrollTo(0,0));await shot(CASES[26]+'_'+width)
  }
 })
 await step(CASES[27],async()=>{
  await start({devices:[],rules:{pair:['hold']}});const loaded=ctl.count.overview;await click(PAIR);const release=await held('pair')
  assert.equal(ctl.count.overview,loaded,'pairing read a list first')
  ctl.devices=[device('Main-PC')];await release();await waitNotice('success','登録コードを発行しました。有効期限は5分です。');await noClaim()
  await click(REFRESH);await waitNotice('success','最新の状態');await onlyAddition('Main-PC');await shot(CASES[27])
  assert.deepEqual({overview:ctl.count.overview-loaded,pair:ctl.count.pair},{overview:1,pair:1})
 })
 await step(CASES[28],async()=>{
  await start({devices:[]});await click(PAIR);await waitNotice('success','登録コードを発行しました。')
  ctl.devices=[device('Main-PC')];await click(REFRESH);await waitNotice('success','最新の状態');await onlyAddition('Main-PC')
  assert.equal(await page.$eval('code',e=>e.textContent),TICKET)
 })
 await step(CASES[29],async()=>{
  await start({devices:[]});await click(PAIR);await waitNotice('success','登録コードを発行しました。')
  await page.evaluate(()=>{const real=Date.now;Date.now=()=>real()+360000})
  ctl.devices=[device('Main-PC')];await click(REFRESH);await waitNotice('success','最新の状態');await onlyAddition('Main-PC');await shot(CASES[29])
 })
 await step(CASES[30],async()=>{
  await start({devices:[device('Old-PC')],rules:{overview:['abort','abort']}},{waitList:false});await page.waitForSelector('[data-load-error]')
  await click(REFRESH);await waitNotice('success','最新の状態');assert.deepEqual(await infos(),[],'nothing to compare with')
  ctl.devices=[device('Gone-PC',new Date().toISOString()),...ctl.devices];await click(REFRESH);await page.waitForFunction(()=>!document.querySelector('[aria-busy="true"]'));await waitNotice('success','最新の状態');await sleep(200);assert.deepEqual(await infos(),[])
  ctl.devices=[device('Two-PC'),device('One-PC'),...ctl.devices];await click(REFRESH);await waitNotice('info','PC一覧に『Two-PC』、『One-PC』が追加されました。登録したPCを確認してください。');assert.equal((await infos()).length,1)
  await closeAll();const before=ctl.count.overview;await click(PAIR);await waitNotice('success','登録コードを発行しました。');await sleep(500);assert.equal(ctl.count.overview,before);assert.equal(ctl.count.pair,1)
 })
 const probes=n=>Array.from({length:n},(_,i)=>device('Probe-PC-'+(i+1)))
 const revokeOf=async label=>{
  await page.waitForFunction(t=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='このPCを失効'&&!b.disabled&&b.parentElement.textContent.includes(t+' ')),{},label)
  await page.evaluate(t=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='このPCを失効'&&b.parentElement.textContent.includes(t+' ')).click(),label)
 }
 const errors=async()=>(await notices()).filter(n=>n.kind==='error')
 const named=async()=>(await errors()).map(n=>/Probe-PC-[0-9]+/.exec(n.text)?.[0])
 const failAll=async list=>{for(const d of list){await revokeOf(d.label);await waitNotice('error','PC『'+d.label+'』を失効できたか確認できませんでした。')}}
 const refreshFree=()=>page.evaluate(()=>{window.scrollTo(0,0);const b=Array.from(document.querySelectorAll('button')).find(x=>x.textContent.trim()==='状態を更新'),r=b.getBoundingClientRect();return document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)===b})
 const trappedControls=()=>page.evaluate(()=>[...document.querySelectorAll('section button, section input, section select, section a')].filter(e=>!e.closest('[data-notices]')).filter(e=>!['start','center','end'].some(block=>{e.scrollIntoView({block});const r=e.getBoundingClientRect(),hit=document.elementFromPoint(Math.min(r.left+r.width/2,window.innerWidth-1),r.top+r.height/2);return hit===e||e.contains(hit)})).map(e=>e.textContent.trim().slice(0,20)))
 await step(CASES[31],async()=>{
  const ds=probes(6);await start({devices:ds,rules:{revoke:Array(6).fill('abort')}});await failAll(ds)
  assert.deepEqual(await named(),[6,5,4,3,2,1].map(i=>'Probe-PC-'+i))
  assert.ok((await page.$eval('[data-notice-error-count]',e=>e.textContent)).includes('未確認の失敗・要確認が6件あります'))
  assert.ok((await errors()).every(n=>n.role==='alert'))
  await sleep(9000);assert.equal((await errors()).length,6);assert.ok(await inViewport('[data-notice-error-count]'));assert.ok(await inViewport('[data-notice-error-list] > :first-child'));await shot(CASES[31])
 })
 await step(CASES[32],async()=>{
  for(const [width,height] of [[1280,500],[390,700]]){
   const ds=probes(6);await start({devices:ds,rules:{revoke:Array(6).fill('abort')}},{width,height});await failAll(ds)
   assert.equal(await refreshFree(),true,'refresh button covered at '+width)
   assert.deepEqual(await trappedControls(),[],'trapped at '+width)
   await page.evaluate(()=>window.scrollTo(0,0));await shot(CASES[32]+'_'+width)
   const list=await page.$eval('[data-notice-error-list]',e=>{const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2,visible:e.clientHeight,all:e.scrollHeight}})
   assert.ok(list.all>list.visible&&list.visible>=60,JSON.stringify(list))
   // The oldest failure is reached with the mouse wheel and closed with a real click, until none is left.
   for(let left=6;left>0;left--){
    const box=await page.$eval('[data-notice-error-list]',e=>{const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})
    await page.mouse.move(box.x,box.y);await page.mouse.wheel({deltaY:4000});await sleep(250)
    const target=await page.$eval('[data-notice-error-list] > :last-child button',b=>{const r=b.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;return {x,y,hit:document.elementFromPoint(x,y)===b}})
    assert.equal(target.hit,true,'close button not reachable with '+left+' left at '+width)
    await page.mouse.click(target.x,target.y);await page.waitForFunction(n=>document.querySelectorAll('[data-notice="error"]').length===n,{},left-1)
   }
  }
 })
 await step(CASES[33],async()=>{
  const ds=probes(5);await start({devices:ds,rules:{revoke:Array(6).fill('abort')}});await failAll(ds)
  await page.$$eval('[data-notice="error"]',all=>all.find(n=>n.textContent.includes('Probe-PC-2')).dataset.old='1')
  await revokeOf('Probe-PC-2');await page.waitForFunction(()=>!document.querySelector('[data-old]')&&document.querySelectorAll('[data-notice="error"]').length===5)
  assert.deepEqual(await named(),[2,5,4,3,1].map(i=>'Probe-PC-'+i))
  await revokeOf('Probe-PC-3');await waitNotice('success','PC『Probe-PC-3』を失効しました。');assert.deepEqual(await named(),[2,5,4,1].map(i=>'Probe-PC-'+i))
  await page.$$eval('[data-notice="error"]',all=>all.find(n=>n.textContent.includes('Probe-PC-1')).querySelector('button').click())
  await page.waitForFunction(()=>document.querySelectorAll('[data-notice="error"]').length===3);assert.deepEqual(await named(),[2,5,4].map(i=>'Probe-PC-'+i))
 })
 await step(CASES[34],async()=>{
  const ds=probes(10);await start({devices:ds,rules:{revoke:Array(5).fill('abort')}});await failAll(ds.slice(0,5))
  for(const d of ds.slice(5)){await revokeOf(d.label);await waitNotice('success','PC『'+d.label+'』を失効しました。')}
  assert.equal((await errors()).length,5);assert.equal((await successes()).length,4)
  await sleep(200)
  const top=await page.$eval('[data-notices="page"] [role=status]',e=>{const n=e.lastElementChild,r=n.getBoundingClientRect(),v=e.getBoundingClientRect();return n.textContent.includes('Probe-PC-10')&&r.bottom<=v.bottom+1&&n.contains(document.elementFromPoint(r.left+20,r.bottom-12))})
  assert.equal(top,true,'newest success cannot be seen');await shot(CASES[34])
  await sleep(9000);assert.deepEqual(await successes(),[]);assert.equal((await errors()).length,5)
 })
 await step(CASES[35],async()=>{
  const ds=[device('Alpha-PC'),device('Beta-PC'),device('Gamma-PC')];await start({devices:ds,rules:{jobs:['abort','abort']}})
  const capture=async d=>{await page.select('select',d.id);await click(CAPTURE)}
  await capture(ds[0]);await waitNotice('error','PC『Alpha-PC』: 開始要求が受け付けられたか確認できませんでした。')
  await capture(ds[1]);await waitNotice('error','PC『Beta-PC』: 開始要求が受け付けられたか確認できませんでした。');assert.equal((await errors()).length,2)
  ctl.rules.overview=['abort'];await revokeOf('Gamma-PC');await waitNotice('error','PC『Gamma-PC』の失効は受け付けられましたが');assert.equal((await errors()).length,3)
  ctl.rules.overview=['abort'];await capture(ds[0]);await waitNotice('error','PC『Alpha-PC』: 開始要求は受け付けられましたが')
  let all=(await errors()).map(n=>n.text);assert.equal(all.length,3,JSON.stringify(all));assert.ok(all.some(t=>t.includes('Beta-PC')));assert.ok(all.some(t=>t.includes('Gamma-PC』の失効は受け付けられました')));assert.ok(!all.some(t=>t.includes('Alpha-PC』: 開始要求が受け付けられたか')))
  await click(REFRESH);await waitNotice('success','最新の状態');all=(await errors()).map(n=>n.text);assert.equal(all.length,1,JSON.stringify(all));assert.ok(all[0].includes('PC『Beta-PC』: 開始要求が受け付けられたか確認できませんでした。'))
 })
 await step(CASES[36],async()=>{
  const cancelFailed='認証アプリの未完了登録の取消を確認できませんでした。'
  await openMfa({factors:[]});await click('認証アプリを登録');await page.waitForSelector('img[alt="認証アプリ登録用QRコード"]')
  ctl.deleteFails=true;await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));await waitNotice('error',cancelFailed)
  await click(REVOKE);await page.waitForSelector('[role=dialog]');await sleep(300);assert.equal((await errors()).filter(n=>n.text.includes(cancelFailed)).length,1)
  await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.equal((await errors()).filter(n=>n.text.includes(cancelFailed)).length,1)
  await click(REVOKE);await page.waitForSelector('[role=dialog]');ctl.deleteFails=false;await click('未完了の登録を取り消す');await waitNotice('success','未完了の認証アプリ登録を取り消しました。');assert.deepEqual(await errors(),[])
  assert.equal(ctl.count.revoke,undefined)
 })
 await step(CASES[37],async()=>{
  const ds=probes(5);await start({elevated:false,devices:ds},{width:390,height:560})
  for(const [i,d] of ds.entries()){
   await revokeOf(d.label);await page.waitForSelector('[role=dialog]');await page.type('input[autocomplete=one-time-code]','000000');await click('認証して操作を続ける')
   await waitNotice('error','PC『'+d.label+'』を失効できませんでした。二段階認証を完了できませんでした。');assert.equal((await errors()).length,i+1)
   if(i<4){await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'))}
  }
  assert.deepEqual(await uncovered(),{apart:true,reachable:true});assert.ok(await inViewport('[data-notice-error-count]'));await shot(CASES[37])
  const target=await page.$eval('[data-notice-error-list] > :first-child button',b=>{const r=b.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;return {x,y,hit:document.elementFromPoint(x,y)===b}})
  assert.equal(target.hit,true);await page.mouse.click(target.x,target.y);await page.waitForFunction(()=>document.querySelectorAll('[data-notice="error"]').length===4);assert.equal(ctl.count.revoke,undefined)
 })
 await step(CASES[38],async()=>{
  assert.ok(seen.size>=15,'too few notices observed')
  for(const t of seen)assert.ok(!/を登録しました|登録(が|を)完了|登録されました/.test(t),t)
  for(const t of seen){assert.ok(!t.includes(TICKET));assert.ok(!t.includes(PASSWORD));assert.ok(!/[0-9a-f]{64}|eyJ|https?:|sobae-backup:|SYNTHETIC-ONLY-SECRET/i.test(t),t);for(const v of tokens)assert.ok(!t.includes(v))}
  observations.distinct_notice_texts=[...seen].map(t=>t.replace(/×$/,''))
 })
}finally{
 if(browser)await browser.close();vite.kill()
 await writeFile(join(out,'RESULTS.json'),JSON.stringify({expected:CASES.length,executed:results.length,passed:results.filter(x=>x.ok).length,results,observations,external_blocked:blocked.length,frontend_root:frontendRoot,limitations:'Real UI and Auth SDK with synthetic Auth and API answers; no database. Screen reader output itself is not verified, only roles and live regions.'},null,2))
}
console.log(JSON.stringify({expected:CASES.length,passed:results.filter(x=>x.ok).length,external_blocked:blocked.length}))
process.exitCode=results.length===CASES.length&&results.every(x=>x.ok)&&blocked.length===0?0:1
