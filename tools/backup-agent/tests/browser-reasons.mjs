// Real Chrome and the real UI served by Vite. Auth and Console API answers are synthetic, answered inside the browser.
// No database, Docker or external network. Requires --out <new directory> and BACKUP_BROWSER_REQUIRE_FROM.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {spawn} from 'node:child_process'
import {mkdir,writeFile} from 'node:fs/promises'
import {join,resolve} from 'node:path'
import {createRequire} from 'node:module'
import {generateKeyPairSync,sign} from 'node:crypto'
if(process.argv[2]!=='--out'||!process.argv[3]||!process.env.BACKUP_BROWSER_REQUIRE_FROM)throw new Error('EXPLICIT_OUTPUT_AND_BROWSER_REQUIRED')
const out=resolve(process.argv[3]),root=resolve('.');await mkdir(out)
const frontendRoot=resolve(process.env.BACKUP_UI_ROOT??join(root,'frontend'))
const provider='https://fixture-project.supabase.co',api='http://127.0.0.1:9',user='11111111-1111-4111-8111-111111111111'
const keys=generateKeyPairSync('rsa',{modulusLength:2048}),kid='synthetic',jwk={...keys.publicKey.export({format:'jwk'}),kid,alg:'RS256',use:'sig'}
const token=()=>{const now=Math.floor(Date.now()/1000),h=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT',kid})).toString('base64url'),b=Buffer.from(JSON.stringify({iss:provider+'/auth/v1',sub:user,aud:'authenticated',role:'authenticated',is_anonymous:false,iat:now,exp:now+900,session_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',aal:'aal2',amr:[{method:'totp',timestamp:now}]})).toString('base64url');return h+'.'+b+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+b),keys.privateKey).toString('base64url')}
const account={id:user,aud:'authenticated',role:'authenticated',email:'operator@example.test',app_metadata:{},user_metadata:{},factors:[],created_at:new Date().toISOString(),is_anonymous:false}
const device={id:'22222222-2222-4222-8222-222222222222',label:'Fixture-PC',created_at:new Date().toISOString(),revoked_at:null}
let scenario={status:200,capabilities:['view','capture','devices'],devices:[device]},held=null,holdPair=false
const free=()=>new Promise(r=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>r(p))})})
const port=await free(),origin='http://127.0.0.1:'+port,results=[],blocked=[]
const env={...process.env,VITE_API_BASE_URL:api,VITE_SUPABASE_URL:provider,VITE_SUPABASE_PUBLISHABLE_KEY:'synthetic-publishable'}
for(const k of ['DATABASE_URL','ADMIN_DATABASE_URL','JWT_SECRET','LOGIN_THROTTLE_HMAC_KEY','CONSOLE_ADMIN_DATABASE_URL'])delete env[k]
const vite=spawn(process.execPath,[join(root,'frontend/node_modules/vite/bin/vite.js'),'--host','127.0.0.1','--port',String(port),'--strictPort'],{cwd:frontendRoot,env,windowsHide:true,stdio:'ignore'})
let browser
try{
 let ready=false;for(let i=0;i<80;i++){try{if((await fetch(origin)).ok){ready=true;break}}catch{}await new Promise(r=>setTimeout(r,250))}assert.ok(ready,'TEST_FRONTEND_NOT_READY')
 const puppeteer=createRequire(process.env.BACKUP_BROWSER_REQUIRE_FROM)('puppeteer-core')
 browser=await puppeteer.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true,userDataDir:join(out,'browser-profile'),args:['--no-first-run','--disable-extensions','--disable-background-networking','--disable-sync','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']})
 const page=await browser.newPage();page.setDefaultTimeout(8000);await page.setViewport({width:1280,height:1000});await page.setRequestInterception(true)
 const answer=(req,status,body)=>req.respond({status,headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':req.headers()['access-control-request-headers']??'*','Access-Control-Allow-Methods':'GET,POST,DELETE,OPTIONS'},body:body===null?'':JSON.stringify(body)})
 page.on('request',async req=>{try{
  const url=req.url()
  if(url.startsWith(provider+'/auth/v1/')||url.startsWith(api+'/')){
   if(req.method()==='OPTIONS')return await answer(req,204,null)
   const path=new URL(url).pathname
   if(path.endsWith('/jwks.json'))return await answer(req,200,{keys:[jwk]})
   if(path.endsWith('/token'))return await answer(req,200,{access_token:token(),token_type:'bearer',expires_in:900,refresh_token:'synthetic',user:account})
   if(path.endsWith('/user'))return await answer(req,200,account)
   if(path==='/api/backup/overview')return await answer(req,scenario.status,scenario.status===200?{capabilities:scenario.capabilities,capture_enabled:true,devices:scenario.devices,jobs:[],rehearsal_enabled:false,production_cutover_enabled:false}:{error:'BACKUP_CONTROL_UNAVAILABLE',message:'BACKUP_CONTROL_UNAVAILABLE'})
   if(path==='/api/backup/pair'&&holdPair){held=()=>answer(req,200,{ticket:'e'.repeat(64),expires_in:300});return}
   return await answer(req,404,{error:'UNKNOWN_FIXTURE'})
  }
  if(url.startsWith(origin+'/')||url.startsWith('data:')||url==='about:blank')return await req.continue()
  blocked.push(new URL(url).origin);await req.abort()
 }catch{}})
 const buttons=text=>page.$$eval('button',(all,t)=>all.filter(b=>b.textContent.trim()===t).map(b=>({disabled:b.disabled,described:b.getAttribute('aria-describedby')?document.getElementById(b.getAttribute('aria-describedby'))?.textContent??null:null})),text)
 const body=()=>page.$eval('body',e=>e.innerText)
 await page.goto(origin+'/backups');await page.waitForSelector('input[type=email]')
 await page.type('input[type=email]','operator@example.test');await page.type('input[type=password]','synthetic-only')
 await page.evaluate(()=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='ログイン').click())
 await page.waitForFunction(()=>document.body.innerText.includes('Fixture-PC'))
 const load=async(next,wait)=>{scenario=next;await page.reload();await page.waitForFunction(t=>document.body.innerText.includes(t),{},wait)}
 const step=async(name,run)=>{try{await run();await page.screenshot({path:join(out,name+'.png'),fullPage:true});results.push({name,ok:true})}catch(e){results.push({name,ok:false,code:e.name});console.log('BROWSER_FAILED '+name+' '+String(e.message).slice(0,200))}}
 await step('allowed_has_no_reason',async()=>{
  await load({status:200,capabilities:['view','capture','devices'],devices:[device]},'Fixture-PC')
  assert.deepEqual(await buttons('5分間有効な登録コードを発行'),[{disabled:false,described:null}]);assert.deepEqual(await buttons('このPCを失効'),[{disabled:false,described:null}])
  const t=await body();assert.ok(!t.includes('登録コードを発行できない理由'));assert.ok(!t.includes('PCを失効できない理由'))
 })
 await step('no_permission_reasons_visible',async()=>{
  await load({status:200,capabilities:['view','capture'],devices:[device]},'権限が付与されていません')
  const pair=await buttons('5分間有効な登録コードを発行'),revoke=await buttons('このPCを失効')
  assert.deepEqual(pair,[{disabled:true,described:'登録コードを発行できない理由: PC登録・失効の権限が付与されていません。'}])
  assert.deepEqual(revoke,[{disabled:true,described:'PCを失効できない理由: PC登録・失効の権限が付与されていません。'}])
  const t=await body();assert.ok(t.includes(pair[0].described));assert.ok(t.includes(revoke[0].described))
 })
 await step('overview_unavailable_reasons_visible',async()=>{
  await load({status:503,capabilities:[],devices:[]},'運用DBの情報と操作権限を確認できていません')
  assert.equal((await buttons('5分間有効な登録コードを発行'))[0].disabled,true)
  const t=await body();assert.ok(t.includes('登録コードを発行できない理由: 運用DBの情報と操作権限を確認できていません。'));assert.ok(t.includes('PCを失効できない理由: 運用DBの情報と操作権限を確認できていません。'))
 })
 await step('no_device_explained',async()=>{
  await load({status:200,capabilities:['view','capture','devices'],devices:[]},'失効できる登録PCはありません')
  assert.deepEqual(await buttons('このPCを失効'),[])
 })
 await step('busy_reasons_visible',async()=>{
  await load({status:200,capabilities:['view','capture','devices'],devices:[device]},'Fixture-PC');holdPair=true
  await page.evaluate(()=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='5分間有効な登録コードを発行').click())
  await page.waitForFunction(()=>document.body.innerText.includes('登録コードを発行できない理由: 別の画面操作を処理中です。'))
  assert.ok((await body()).includes('PCを失効できない理由: 別の画面操作を処理中です。'));assert.equal((await buttons('このPCを失効'))[0].disabled,true)
  await page.screenshot({path:join(out,'busy_while_held.png'),fullPage:true})
  holdPair=false;assert.ok(held);await held();await page.waitForFunction(()=>!document.body.innerText.includes('発行できない理由'))
 })
}finally{
 if(browser)await browser.close();vite.kill()
 await writeFile(join(out,'RESULTS.json'),JSON.stringify({expected:5,executed:results.length,passed:results.filter(x=>x.ok).length,results,external_blocked:blocked.length,frontend_root:frontendRoot,limitations:'Synthetic Auth and API answers; no database.'},null,2))
}
console.log(JSON.stringify({expected:5,passed:results.filter(x=>x.ok).length,external_blocked:blocked.length}))
process.exitCode=results.length===5&&results.every(x=>x.ok)?0:1
