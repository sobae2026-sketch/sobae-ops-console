// Real Chrome, the real UI served by Vite and the real Auth SDK. Auth and Console API answers are synthetic and
// answered inside the browser. No database, Docker, real account or external network.
// Requires --out <new directory> and BACKUP_BROWSER_REQUIRE_FROM. BACKUP_UI_ROOT selects another frontend copy.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {spawn} from 'node:child_process'
import {mkdir,writeFile} from 'node:fs/promises'
import {join,resolve,dirname} from 'node:path'
import {createRequire} from 'node:module'
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto'
if(process.argv[2]!=='--out'||!process.argv[3]||!process.env.BACKUP_BROWSER_REQUIRE_FROM)throw new Error('EXPLICIT_OUTPUT_AND_BROWSER_REQUIRED')
const out=resolve(process.argv[3]);await mkdir(out)
const frontendRoot=resolve(process.env.BACKUP_UI_ROOT??'frontend')
const vitePackage=createRequire(join(frontendRoot,'package.json')).resolve('vite/package.json')
const provider='https://fixture-project.supabase.co',api='http://127.0.0.1:9',user='11111111-1111-4111-8111-111111111111'
const keys=generateKeyPairSync('rsa',{modulusLength:2048}),kid='synthetic',jwk={...keys.publicKey.export({format:'jwk'}),kid,alg:'RS256',use:'sig'}
// A visible test pattern, deliberately not a scannable QR code. Named colors, as an unencoded data URI ends at '#'.
const pattern=(dark,light)=>{let cells='';for(let y=0;y<10;y++)for(let x=0;x<10;x++)if((x*7+y*3+x*y)%4<2)cells+='<rect x="'+(x*20)+'" y="'+(y*20)+'" width="20" height="20" fill="'+dark+'"/>';return '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><rect width="200" height="200" fill="'+light+'"/>'+cells+'</svg>'}
let svg=pattern('black','white'),factors=[],elevated=false,deletes=[],pairs=0
const factor=(status,name)=>({id:randomUUID(),friendly_name:name,factor_type:'totp',status,created_at:new Date().toISOString(),updated_at:new Date().toISOString()})
const token=()=>{const now=Math.floor(Date.now()/1000),h=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT',kid})).toString('base64url'),b=Buffer.from(JSON.stringify({iss:provider+'/auth/v1',sub:user,aud:'authenticated',role:'authenticated',is_anonymous:false,iat:now,exp:now+900,session_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',aal:elevated?'aal2':'aal1',amr:[{method:'password',timestamp:now},...(elevated?[{method:'totp',timestamp:now}]:[])]})).toString('base64url');return h+'.'+b+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+b),keys.privateKey).toString('base64url')}
const account=()=>({id:user,aud:'authenticated',role:'authenticated',email:'operator@example.test',app_metadata:{},user_metadata:{},factors,created_at:new Date().toISOString(),is_anonymous:false})
const session=()=>({access_token:token(),token_type:'bearer',expires_in:900,refresh_token:'synthetic',user:account()})
const free=()=>new Promise(r=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>r(p))})})
const port=await free(),origin='http://127.0.0.1:'+port,results=[],blocked=[],observations={}
const env={...process.env,VITE_API_BASE_URL:api,VITE_SUPABASE_URL:provider,VITE_SUPABASE_PUBLISHABLE_KEY:'synthetic-publishable'}
for(const k of ['DATABASE_URL','ADMIN_DATABASE_URL','JWT_SECRET','LOGIN_THROTTLE_HMAC_KEY','CONSOLE_ADMIN_DATABASE_URL'])delete env[k]
const vite=spawn(process.execPath,[join(dirname(vitePackage),'bin','vite.js'),'--host','127.0.0.1','--port',String(port),'--strictPort'],{cwd:frontendRoot,env,windowsHide:true,stdio:'ignore'})
let browser
try{
 let ready=false;for(let i=0;i<120;i++){try{if((await fetch(origin)).ok){ready=true;break}}catch{}await new Promise(r=>setTimeout(r,250))}assert.ok(ready,'TEST_FRONTEND_NOT_READY')
 const puppeteer=createRequire(process.env.BACKUP_BROWSER_REQUIRE_FROM)('puppeteer-core')
 browser=await puppeteer.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true,userDataDir:join(out,'browser-profile'),args:['--no-first-run','--disable-extensions','--disable-background-networking','--disable-sync','--no-proxy-server','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']})
 const page=await browser.newPage();page.setDefaultTimeout(10000);page.setDefaultNavigationTimeout(30000);await page.setViewport({width:1280,height:1000});await page.setRequestInterception(true)
 const answer=(req,status,body)=>req.respond({status,headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':req.headers()['access-control-request-headers']??'*','Access-Control-Allow-Methods':'GET,POST,DELETE,OPTIONS'},body:body===null?'':JSON.stringify(body)})
 page.on('request',async req=>{try{
  const url=req.url(),method=req.method()
  if(url.startsWith(provider+'/auth/v1/')||url.startsWith(api+'/')){
   if(method==='OPTIONS')return await answer(req,204,null)
   const path=new URL(url).pathname
   if(path.endsWith('/jwks.json'))return await answer(req,200,{keys:[jwk]})
   if(path.endsWith('/token'))return await answer(req,200,session())
   if(path.endsWith('/user'))return await answer(req,200,account())
   if(path.endsWith('/auth/v1/factors')&&method==='POST'){
    const name=JSON.parse(req.postData()).friendly_name;if(factors.some(f=>f.friendly_name===name))return await answer(req,422,{msg:'duplicate'})
    const f=factor('unverified',name);factors=[...factors,f];return await answer(req,200,{id:f.id,type:'totp',friendly_name:name,totp:{qr_code:svg,secret:'SYNTHETIC-ONLY',uri:'synthetic:do-not-register'}})
   }
   const m=/\/auth\/v1\/factors\/([0-9a-f-]{36})(\/challenge|\/verify)?$/.exec(path)
   if(m&&method==='DELETE'){deletes.push(m[1]);const f=factors.find(x=>x.id===m[1]);if(!f||f.status!=='unverified')return await answer(req,422,{msg:'retained'});factors=factors.filter(x=>x!==f);return await answer(req,200,{id:f.id})}
   if(m&&m[2]==='/challenge')return await answer(req,200,{id:randomUUID(),type:'totp',expires_at:Math.floor(Date.now()/1000)+300})
   if(m&&m[2]==='/verify'){if(JSON.parse(req.postData()).code!=='123456')return await answer(req,422,{msg:'bad code'});factors=factors.map(f=>f.id===m[1]?{...f,status:'verified'}:f);elevated=true;return await answer(req,200,session())}
   if(path==='/api/backup/overview')return await answer(req,200,{capabilities:['view','capture','devices'],capture_enabled:false,devices:[],jobs:[],rehearsal_enabled:false,production_cutover_enabled:false})
   if(path==='/api/backup/pair'){pairs++;return await answer(req,200,{ticket:'e'.repeat(64),expires_in:300})}
   return await answer(req,404,{msg:'UNKNOWN_FIXTURE'})
  }
  if(url.startsWith(origin+'/')||url.startsWith('data:')||url==='about:blank')return await req.continue()
  blocked.push(new URL(url).origin);await req.abort()
 }catch{}})
 const click=async label=>{await page.waitForFunction(t=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()===t&&!b.disabled),{},label);await page.evaluate(t=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()===t&&!b.disabled).click(),label)}
 const start=async next=>{
  factors=next;elevated=false;deletes=[];pairs=0
  await page.goto(origin+'/backups');await page.evaluate(()=>localStorage.clear());await page.goto(origin+'/backups');await page.waitForSelector('input[type=email]')
  await page.type('input[type=email]','operator@example.test');await page.type('input[type=password]','synthetic-only');await click('ログイン')
  await page.waitForFunction(()=>document.querySelector('h1')?.textContent==='バックアップ・復元');await click('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]')
 }
 const image='img[alt="認証アプリ登録用QRコード"]'
 // Presence is not enough: the browser must have decoded the image and it must show dark and light areas.
 const imageState=async()=>{await page.waitForSelector(image);await page.waitForFunction(s=>document.querySelector(s).complete,{},image);await new Promise(r=>setTimeout(r,300));return page.$eval(image,i=>{const v={complete:i.complete,naturalWidth:i.naturalWidth,naturalHeight:i.naturalHeight,src_start:i.src.slice(0,48),dark_pixels:0,light_pixels:0};if(i.naturalWidth>0){const c=document.createElement('canvas');c.width=100;c.height=100;const g=c.getContext('2d');g.drawImage(i,0,0,100,100);const d=g.getImageData(0,0,100,100).data;for(let p=0;p<d.length;p+=4){if(d[p+3]>200){const l=d[p]+d[p+1]+d[p+2];if(l<150)v.dark_pixels++;else if(l>600)v.light_pixels++}}}return v})}
 const assertVisible=async name=>{const v=await imageState();observations[name]=v;await (await page.$('[role=dialog] > div')).screenshot({path:join(out,name+'.png')});assert.equal(v.complete,true);assert.ok(v.naturalWidth>0,'naturalWidth');assert.ok(v.naturalHeight>0,'naturalHeight');assert.ok(v.dark_pixels>500&&v.light_pixels>500,'visible pattern')}
 const step=async(name,run)=>{try{await run();results.push({name,ok:true})}catch(e){results.push({name,ok:false,detail:String(e.message).slice(0,160)});console.log('BROWSER_FAILED '+name+' '+String(e.message).slice(0,160))}}
 const unfinished=()=>factors.filter(f=>f.status==='unverified'&&f.friendly_name==='Console Backup')
 await step('first_enrollment_image_loads',async()=>{await start([]);await click('認証アプリを登録');await assertVisible('first_enrollment_image_loads')})
 await step('close_removes_only_the_unfinished_enrollment',async()=>{await start([]);await click('認証アプリを登録');await page.waitForSelector(image);const id=unfinished()[0].id;await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.deepEqual(deletes,[id]);assert.equal(factors.length,0);assert.equal(pairs,0)})
 await step('reenrollment_after_close_image_loads',async()=>{await start([]);await click('認証アプリを登録');await page.waitForSelector(image);await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));await click('5分間有効な登録コードを発行');await page.waitForSelector('[role=dialog]');await click('認証アプリを登録');await assertVisible('reenrollment_after_close_image_loads');assert.equal(unfinished().length,1)})
 await step('verifying_new_factor_continues_the_action',async()=>{await start([]);await click('認証アプリを登録');await page.waitForSelector(image);await page.type('input[autocomplete=one-time-code]','123456');await click('認証して操作を続ける');await page.waitForFunction(()=>document.querySelector('code')?.textContent==='e'.repeat(64));assert.equal(pairs,1);assert.deepEqual(deletes,[]);assert.equal(factors[0].status,'verified')})
 await step('closing_with_verified_factor_never_removes_it',async()=>{const kept=factor('verified','Console Backup');await start([kept]);assert.equal(await page.$(image),null);await page.waitForSelector('input[autocomplete=one-time-code]');await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.deepEqual(deletes,[]);assert.equal(factors[0].id,kept.id);assert.equal(factors[0].status,'verified')})
 await step('existing_unfinished_enrollment_cancel_then_reenroll',async()=>{const old=factor('unverified','Console Backup');await start([old]);await click('未完了の登録を取り消す');await click('認証アプリを登録');await assertVisible('existing_unfinished_enrollment_cancel_then_reenroll');assert.deepEqual(deletes,[old.id]);assert.notEqual(unfinished()[0].id,old.id)})
 await step('unrelated_unfinished_factor_is_retained',async()=>{const other=factor('unverified','Other use');await start([other]);await click('認証アプリを登録');await page.waitForSelector(image);const id=unfinished()[0].id;await click('閉じる');await page.waitForFunction(()=>!document.querySelector('[role=dialog]'));assert.deepEqual(deletes,[id]);assert.deepEqual(factors.map(f=>f.id),[other.id])})
 // Observation only: the value is passed through as the SDK returns it, so an unencoded '#' ends the data URI.
 try{svg=pattern('#000000','#ffffff');await start([]);await click('認証アプリを登録');observations.unencoded_hash_color_svg=await imageState();await click('閉じる')}catch(e){observations.unencoded_hash_color_svg={error:String(e.message).slice(0,120)}}
}finally{
 if(browser)await browser.close();vite.kill()
 await writeFile(join(out,'RESULTS.json'),JSON.stringify({expected:7,executed:results.length,passed:results.filter(x=>x.ok).length,results,observations,external_blocked:blocked.length,frontend_root:frontendRoot,limitations:'Real UI and Auth SDK with synthetic Auth and API answers. The test pattern is not a QR code; real Supabase Auth/TOTP and its SVG are unverified.'},null,2))
}
console.log(JSON.stringify({expected:7,passed:results.filter(x=>x.ok).length,external_blocked:blocked.length}))
process.exitCode=results.length===7&&results.every(x=>x.ok)?0:1
