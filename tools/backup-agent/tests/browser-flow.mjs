import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {spawn,spawnSync} from 'node:child_process'
import {readFile,writeFile,mkdir,unlink,rm,lstat,readdir} from 'node:fs/promises'
import {join,resolve,sep} from 'node:path'
import {createRequire} from 'node:module'
import {generateKeyPairSync,sign,verify,randomUUID,createHash} from 'node:crypto'
export async function setupFixtureTls({container,out,admin,dock}){
 const dir=join(out,'private');await mkdir(dir)
 const key=join(dir,'server.key'),cert=join(out,'server.crt')
 const exe=process.env.BACKUP_TEST_OPENSSL
 if(!exe)throw new Error('TEST_OPENSSL_REQUIRED')
 const result=spawnSync(exe,['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost'],{encoding:'utf8',windowsHide:true,timeout:20000})
 assert.equal(result.status,0)
 try{
  dock(['cp',key,container+':/tmp/backup-test.key']);dock(['cp',cert,container+':/tmp/backup-test.crt'])
  dock(['exec',container,'chown','postgres:postgres','/tmp/backup-test.key','/tmp/backup-test.crt'])
  dock(['exec',container,'chmod','600','/tmp/backup-test.key'])
  await admin.unsafe("alter system set ssl_cert_file='/tmp/backup-test.crt'")
  await admin.unsafe("alter system set ssl_key_file='/tmp/backup-test.key'")
  await admin.unsafe("alter system set ssl='on'")
  await admin.unsafe('select pg_reload_conf()')
  return await readFile(cert,'utf8')
 }finally{await unlink(key)}
}
const cases=['real_browser_synthetic_login','backup_screen_reads_control_db','mfa_ui_before_pair','enroll_endpoint_creates_device','registered_device_appears_in_screen','screen_creates_bound_job','agent_claim_and_replay_refusal','agent_events_reflect_in_screen','unauthorized_direct_api_refused','desktop_and_mobile_render','L6_review_status_visible','L1_running_resume_link','L6_disabled_policy_reason','L7_cancel_unverified_enrollment','L7_reenroll_after_cancel','L7_existing_pending_can_be_cancelled']
async function ensureNoLinks(root){for(const n of await readdir(root)){const p=join(root,n),s=await lstat(p);if(s.isSymbolicLink())throw new Error('TEST_PROFILE_LINK');if(s.isDirectory())await ensureNoLinks(p)}}
export async function runBrowserFlow({admin,config,ca,out,project,user,viewer}){
 const beforeEnv={},keys=['SUPABASE_URL','SUPABASE_SECRET_KEY','ALLOWED_ORIGIN','BACKUP_CONTROL_DATABASE_URL','BACKUP_CONTROL_PROJECT_REF','BACKUP_CONTROL_TLS_CA_PEM','DATABASE_URL','ADMIN_DATABASE_URL']
 for(const k of keys)beforeEnv[k]=process.env[k]
 const provider='https://'+project+'.supabase.co',originalFetch=globalThis.fetch,results=[],blocked=[]
 let apiServer,vite,browser,control
 const root=resolve('.'),profile=join(out,'browser-profile'),shots=join(out,'screens')
 await mkdir(shots);await writeFile(join(out,'BROWSER_PLAN.json'),JSON.stringify(cases,null,2))
 const crypt=generateKeyPairSync('rsa',{modulusLength:2048}),kid='synthetic-browser-key',publicJwk={...crypt.publicKey.export({format:'jwk'}),kid,alg:'RS256',use:'sig'}
 const factorId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
 let elevated=false,factorMode='verified',unenrollCalls=0
 const tokenFor=(id,aal='aal1')=>{
  const now=Math.floor(Date.now()/1000),head=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT',kid})).toString('base64url')
  const claims={iss:provider+'/auth/v1',sub:id,aud:'authenticated',role:'authenticated',is_anonymous:false,iat:now,exp:now+900,session_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',aal,amr:[{method:'password',timestamp:now},...(aal==='aal2'?[{method:'totp',timestamp:now}]:[])]}
  const body=Buffer.from(JSON.stringify(claims)).toString('base64url'),sig=sign('RSA-SHA256',Buffer.from(head+'.'+body),crypt.privateKey).toString('base64url')
  return head+'.'+body+'.'+sig
 }
 const userFor=id=>({id,aud:'authenticated',role:'authenticated',email:id===user?'operator@example.test':'viewer@example.test',email_confirmed_at:new Date().toISOString(),phone:'',app_metadata:{provider:'email',providers:['email']},user_metadata:{},identities:[],created_at:new Date().toISOString(),updated_at:new Date().toISOString(),is_anonymous:false,
  factors:factorMode==='none'?[]:[{id:factorId,friendly_name:factorMode==='pending'?'Console Backup':'Synthetic TOTP',factor_type:'totp',status:factorMode==='pending'?'unverified':'verified',created_at:new Date().toISOString(),updated_at:new Date().toISOString()}]})
 const session=()=>({access_token:tokenFor(user,elevated?'aal2':'aal1'),token_type:'bearer',expires_in:900,refresh_token:'synthetic-local-refresh',user:userFor(user)})
 const authFixture=(url,method,headers,body)=>{
  const path=new URL(url).pathname
  if(method==='OPTIONS')return {status:204,body:null}
  if(path.endsWith('/.well-known/jwks.json'))return {status:200,body:{keys:[publicJwk]}}
  if(path.endsWith('/token'))return {status:200,body:session()}
  if(path.endsWith('/user')){
   const bearer=new Headers(headers).get('authorization')?.replace(/^Bearer /,'')??'',parts=bearer.split('.')
   if(parts.length!==3||!verify('RSA-SHA256',Buffer.from(parts[0]+'.'+parts[1]),crypt.publicKey,Buffer.from(parts[2],'base64url')))return {status:401,body:{msg:'Invalid token'}}
   const claims=JSON.parse(Buffer.from(parts[1],'base64url').toString())
   return {status:200,body:userFor(claims.sub)}
  }
  if(path.endsWith('/factors')&&method==='POST'){
   if(factorMode==='pending')return {status:422,body:{msg:'Duplicate fixture factor'}}
   factorMode='pending';return {status:200,body:{id:factorId,type:'totp',totp:{qr_code:'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>',secret:'synthetic-only',uri:'otpauth://totp/synthetic-only'}}}
  }
  if(path.endsWith('/factors/'+factorId)&&method==='DELETE'){
   if(factorMode!=='pending')return {status:422,body:{msg:'Refuse removal of verified fixture factor'}}
   unenrollCalls++;factorMode='none';return {status:200,body:{id:factorId}}
  }
  if(path.endsWith('/factors'))return {status:200,body:{all:userFor(user).factors,totp:factorMode==='verified'?userFor(user).factors:[],phone:[]}}
  if(path.endsWith('/challenge'))return {status:200,body:{id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc',type:'totp',expires_at:Math.floor(Date.now()/1000)+300}}
  if(path.endsWith('/verify')){
   if(JSON.parse(body??'{}').code!=='123456')return {status:422,body:{msg:'Invalid fixture code'}}
   elevated=true;factorMode='verified';return {status:200,body:session()}
  }
  return {status:404,body:{msg:'Unknown fixture endpoint'}}
 }
 const freePort=()=>new Promise((resolvePort,reject)=>{const s=createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolvePort(p))})})
 let deviceId,deviceToken,jobId,frontendOrigin,apiOrigin
 try{
  const port=await freePort();frontendOrigin='http://127.0.0.1:'+port
  process.env.SUPABASE_URL=provider;process.env.SUPABASE_SECRET_KEY='synthetic-secret-key'
  process.env.ALLOWED_ORIGIN=frontendOrigin;process.env.BACKUP_CONTROL_PROJECT_REF=project
  process.env.BACKUP_CONTROL_DATABASE_URL='postgresql://local_backup_api@127.0.0.1:'+config.port+'/postgres?sslmode=verify-full'
  process.env.BACKUP_CONTROL_TLS_CA_PEM=ca;delete process.env.DATABASE_URL;delete process.env.ADMIN_DATABASE_URL
  globalThis.fetch=async(input,init)=>{
   const url=typeof input==='string'?input:input instanceof URL?input.href:input.url
   if(url.startsWith(provider+'/auth/v1/')){
    const r=authFixture(url,init?.method??'GET',init?.headers??{},typeof init?.body==='string'?init.body:'')
    return new Response(r.body===null?null:JSON.stringify(r.body),{status:r.status,headers:{'Content-Type':'application/json'}})
   }
   if(apiOrigin&&url.startsWith(apiOrigin+'/'))return originalFetch(input,init)
   throw new Error('TEST_EXTERNAL_NETWORK_REJECTED')
  }
  const {default:app}=await import('../../../backend/src/index.ts')
  control=await import('../../../backend/src/backup/control.ts')
  apiServer=createServer(async(req,res)=>{
   try{
    const chunks=[];let size=0
    for await(const b of req){size+=b.length;if(size>16384){res.writeHead(413).end();return}chunks.push(b)}
    const response=await app.fetch(new Request(apiOrigin+req.url,{method:req.method,headers:req.headers,body:['GET','HEAD'].includes(req.method)?undefined:Buffer.concat(chunks)}))
    res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()))
   }catch{res.writeHead(500).end('TEST_HTTP_FAILURE')}
  })
  await new Promise(r=>apiServer.listen(0,'127.0.0.1',r));apiOrigin='http://127.0.0.1:'+apiServer.address().port
  const childEnv={...process.env,VITE_API_BASE_URL:apiOrigin,VITE_SUPABASE_URL:provider,VITE_SUPABASE_PUBLISHABLE_KEY:'synthetic-publishable'}
  for(const k of ['DATABASE_URL','ADMIN_DATABASE_URL','JWT_SECRET','LOGIN_THROTTLE_HMAC_KEY','CONSOLE_ADMIN_DATABASE_URL'])delete childEnv[k]
  vite=spawn(process.execPath,[join(root,'frontend/node_modules/vite/bin/vite.js'),'--host','127.0.0.1','--port',String(port),'--strictPort'],{cwd:join(root,'frontend'),env:childEnv,windowsHide:true,stdio:'ignore'})
  let ready=false
  for(let i=0;i<60;i++){try{const r=await originalFetch(frontendOrigin);if(r.ok){ready=true;break}}catch{}await new Promise(r=>setTimeout(r,250))}
  assert.ok(ready,'TEST_FRONTEND_NOT_READY')
  const require=createRequire(process.env.BACKUP_BROWSER_REQUIRE_FROM),puppeteer=require('puppeteer-core')
  browser=await puppeteer.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true,userDataDir:profile,args:['--no-first-run','--disable-extensions','--disable-background-networking','--disable-sync','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']})
  const page=await browser.newPage();page.setDefaultTimeout(8000);page.setDefaultNavigationTimeout(12000);await page.setViewport({width:1440,height:1100});await page.setRequestInterception(true)
  page.on('request',async req=>{
   try{
    const url=req.url()
    if(url.startsWith(provider+'/auth/v1/')){
     const r=authFixture(url,req.method(),req.headers(),req.postData()??'')
     await req.respond({status:r.status,headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':frontendOrigin,'Access-Control-Allow-Headers':req.headers()['access-control-request-headers']??'*','Access-Control-Allow-Methods':'GET,POST,DELETE,OPTIONS'},body:r.body===null?'':JSON.stringify(r.body)});return
    }
    if(url.startsWith(frontendOrigin+'/')||url.startsWith(apiOrigin+'/')||url.startsWith('data:')||url==='about:blank'){await req.continue();return}
    blocked.push(new URL(url).origin);await req.abort()
   }catch{try{await req.abort()}catch{}}
  })
  page.on('dialog',d=>d.dismiss())
  const body=()=>page.$eval('body',e=>e.innerText)
  const clickText=async text=>{const handle=await page.waitForSelector('button');await handle.dispose();const buttons=await page.$$('button');for(const b of buttons){if((await b.evaluate(e=>e.textContent)).trim()===text){await b.click();return}}throw new Error('TEST_BUTTON_MISSING')}
  const step=async(name,run)=>{try{await run();results.push({name,ok:true})}catch(e){results.push({name,ok:false,code:e.name});console.log('BROWSER_FAILED '+name+' '+String(e.message).slice(0,160));await writeFile(join(out,'BROWSER_LAST_BODY.txt'),(await body()).replace(/[0-9a-f]{64}/g,'[redacted]'))}}
  await step(cases[0],async()=>{
   await page.goto(frontendOrigin+'/backups');await page.waitForSelector('input[type=email]')
   await page.type('input[type=email]','operator@example.test');await page.type('input[type=password]','synthetic-local-only')
   await clickText('ログイン');await page.waitForFunction(()=>document.querySelector('h1')?.textContent==='バックアップ・復元')
  })
  await step(cases[1],async()=>{await page.waitForFunction(()=>document.body.innerText.includes('Main-PC'));assert.ok(!(await body()).includes('運用DBに接続できません'))})
  let ticket
  await step(cases[2],async()=>{
   const label=await page.$('input[maxlength="60"]');await label.click();await page.keyboard.down('Control');await page.keyboard.press('A');await page.keyboard.up('Control');await label.type('Browser-PC')
   await clickText('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]')
   await page.type('input[autocomplete=one-time-code]','123456');await clickText('認証して操作を続ける')
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('code')).some(e=>/^[0-9a-f]{64}$/.test(e.textContent??'')))
   ticket=await page.$eval('code',e=>e.textContent)
  })
  await step(cases[3],async()=>{
   deviceToken='d'.repeat(64)
   const r=await originalFetch(apiOrigin+'/agent/backup/enroll',{method:'POST',headers:{Authorization:'Bearer '+ticket,'Content-Type':'application/json'},body:JSON.stringify({device_token:deviceToken})})
   assert.equal(r.status,200);deviceId=(await r.json()).device_id;assert.ok(deviceId)
   const row=await admin.unsafe('select user_id from backup_control.devices where id=$1',[deviceId]);assert.equal(row[0].user_id,user)
   await clickText('コードを閉じる')
  })
  await step(cases[4],async()=>{await clickText('状態を更新');await page.waitForFunction(()=>Array.from(document.querySelectorAll('option')).some(e=>e.textContent==='Browser-PC'));await page.select('select',deviceId)})
  await step(cases[5],async()=>{
   const response=page.waitForResponse(r=>r.url()===apiOrigin+'/api/backup/jobs'&&r.request().method()==='POST')
   await clickText('週次バックアップを取得');const r=await response;assert.equal(r.status(),200);jobId=(await r.json()).job_id
   const row=await admin.unsafe('select device_id,state from backup_control.jobs where id=$1',[jobId]);assert.equal(row[0].device_id,deviceId);assert.equal(row[0].state,'pending')
   await page.waitForSelector('a[href="sobae-backup://job/'+jobId+'"]')
  })
  const postAgent=(path,body)=>originalFetch(apiOrigin+'/agent/backup/'+path,{method:'POST',headers:{Authorization:'Bearer '+deviceToken,'Content-Type':'application/json'},body:JSON.stringify({device_id:deviceId,job_id:jobId,...body})})
  await step(cases[6],async()=>{assert.equal((await postAgent('claim',{})).status,200);assert.equal((await postAgent('claim',{})).status,409);assert.equal((await postAgent('event',{event:'verified',data:{}})).status,409)})
  await step('L1_running_resume_link',async()=>{
   await clickText('状態を更新');await page.waitForFunction(id=>document.querySelector('a[href="sobae-backup://job/'+id+'"]')?.textContent==='登録PCで続ける',{},jobId)
   assert.equal(await page.$eval('a[href="sobae-backup://job/'+jobId+'"]',e=>e.textContent),'登録PCで続ける')
  })
  await step(cases[7],async()=>{
   const metadata={captured_at:new Date().toISOString(),runner_commit:'a'.repeat(40),backup_sha256:'a'.repeat(64),baseline_sha256:'b'.repeat(64),pack_sha256:'c'.repeat(64),manifest_sha256:'d'.repeat(64),bytes:100}
   for(const [event,data]of [['captured',metadata],['awaiting_vault',{}],['verified',{}],['completed',{}]]){
    const r=await postAgent('event',{event,data});assert.equal(r.status,200);assert.equal((await r.json()).recovery_verified,false)
   }
   await clickText('状態を更新');await page.waitForFunction(()=>document.body.innerText.includes('保管完了'));assert.ok((await body()).includes('この機能では未実装'))
  })
  await step(cases[8],async()=>{
   const response=await originalFetch(apiOrigin+'/api/backup/jobs',{method:'POST',headers:{Authorization:'Bearer '+tokenFor(viewer,'aal2'),'Content-Type':'application/json'},body:JSON.stringify({device_id:deviceId,request_id:randomUUID()})})
   assert.equal(response.status,403)
   const unauthorized=await originalFetch(apiOrigin+'/api/backup/overview');assert.equal(unauthorized.status,401)
  })
  await step(cases[9],async()=>{
   await page.screenshot({path:join(shots,'desktop.png'),fullPage:true})
   await page.setViewport({width:390,height:1000});await page.screenshot({path:join(shots,'mobile.png'),fullPage:true})
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),true)
   assert.equal(blocked.length,0)
  })
  await step('L6_review_status_visible',async()=>{const value=await body();assert.ok(value.includes('本番未導入'));assert.ok(value.includes('実KeePassXCでの通し確認は未検証'))})
  await step('L6_disabled_policy_reason',async()=>{
   await admin.unsafe('update backup_control.binding set capture_enabled=false')
   try{
    await clickText('状態を更新');await page.waitForFunction(()=>document.body.innerText.includes('運用管理側で実取得が無効'))
    assert.equal(await page.$eval('button.bg-slate-900',e=>e.disabled),true)
   }finally{await admin.unsafe('update backup_control.binding set capture_enabled=true');await clickText('状態を更新')}
  })
  const freshLogin=async mode=>{
   factorMode=mode;elevated=false
   await page.evaluate(()=>localStorage.clear());await page.goto(frontendOrigin+'/login');await page.waitForSelector('input[type=email]')
   await page.type('input[type=email]','operator@example.test');await page.type('input[type=password]','synthetic-local-only');await clickText('ログイン')
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(e=>e.textContent==='ログアウト'))
   await page.goto(frontendOrigin+'/backups');await page.waitForFunction(()=>document.querySelector('h1')?.textContent==='バックアップ・復元')
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(e=>e.textContent==='5分間有効な登録コードを発行'&&!e.disabled))
  }
  await step('L7_cancel_unverified_enrollment',async()=>{
   await freshLogin('none');await clickText('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]')
   await clickText('認証アプリを登録');await page.waitForSelector('img[alt="認証アプリ登録用QRコード"]');assert.equal(factorMode,'pending')
   await clickText('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.equal(unenrollCalls,1);assert.equal(factorMode,'none')
  })
  await step('L7_reenroll_after_cancel',async()=>{
   await clickText('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]');await clickText('認証アプリを登録')
   await page.waitForSelector('img[alt="認証アプリ登録用QRコード"]');await page.type('input[autocomplete=one-time-code]','123456');await clickText('認証して操作を続ける')
   await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.equal(factorMode,'verified');assert.equal(unenrollCalls,1)
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('code')).some(e=>/^[0-9a-f]{64}$/.test(e.textContent??'')));await clickText('コードを閉じる')
  })
  await step('L7_existing_pending_can_be_cancelled',async()=>{
   await freshLogin('pending');await clickText('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]')
   await clickText('未完了の登録を取り消す');await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(e=>e.textContent==='認証アプリを登録'))
   assert.equal(unenrollCalls,2);assert.equal(factorMode,'none');await clickText('閉じる')
  })
 }finally{
  if(browser)await browser.close()
  if(vite&&vite.exitCode===null){vite.kill();await new Promise(r=>{vite.once('exit',r);setTimeout(r,3000).unref()})}
  if(control)await control.closeControlConnection()
  if(apiServer){apiServer.closeAllConnections();await new Promise(r=>apiServer.close(r))}
  globalThis.fetch=originalFetch
  for(const k of keys){if(beforeEnv[k]===undefined)delete process.env[k];else process.env[k]=beforeEnv[k]}
  try{await lstat(profile);const full=resolve(profile);assert.ok(full.startsWith(resolve(out)+sep));await ensureNoLinks(full);await rm(full,{recursive:true})}catch(e){if(e.code!=='ENOENT')results.push({name:'browser_profile_cleanup',ok:false,code:'PROFILE_CLEANUP_FAILED'})}
  await writeFile(join(out,'BROWSER_RESULTS.json'),JSON.stringify({expected:cases.length,executed:results.length,passed:results.filter(x=>x.ok).length,blocked_external:blocked.length,results,auth_provider:'synthetic HTTP fixture; real Auth SDK JWT signature checks',agent_events:'synthetic metadata; no DB dump or KeePassXC used'},null,2))
 }
 assert.equal(results.length,cases.length);assert.ok(results.every(x=>x.ok===true))
}
