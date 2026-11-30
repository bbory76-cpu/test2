import {test} from 'node:test';import assert from 'node:assert/strict';import {DatabaseSync} from 'node:sqlite';import {readFileSync} from 'node:fs';
import {makeSecureWorker} from '../shared/secure-server.mjs';import {sign} from '../shared/server.mjs';
const origin='https://test.example',worker=makeSecureWorker({kind:'stencil',name:'선작업실',html:'한글',paymentHtml:'결제',css:'',js:'',paymentJs:''});
function setup(){const sql=new DatabaseSync(':memory:');sql.exec(readFileSync(new URL('../upgrade/migrations/0001_payment_ledger.sql',import.meta.url),'utf8'));const DB={prepare(query){return{bind(...values){return{first:async()=>sql.prepare(query).get(...values)||null,run:async()=>({meta:{changes:Number(sql.prepare(query).run(...values).changes)}})}}}}};return{sql,env:{DB,SESSION_SECRET:'v2-test-secret-for-tests-only-0123456789',TOSS_CLIENT_KEY:'test_ck_example',TOSS_SECRET_KEY:'test_sk_example',PAYPAL_CLIENT_ID:'sandbox-id',PAYPAL_CLIENT_SECRET:'sandbox-secret',PAYPAL_ENV:'sandbox'}}}
const pair=(r,name)=>r.headers.getSetCookie().find(c=>c.startsWith(name+'='))?.split(';')[0];
function request(path,body,cookie='',options={}){return new Request(origin+path,{method:body?'POST':'GET',headers:{origin,'content-type':'application/json',cookie,...options.headers},...(body?{body:JSON.stringify(body)}:{})})}
async function client(env){const r=await worker.fetch(request('/api/config'),env);return pair(r,'yh_session_v2')}
async function order(env,session,provider='toss'){const r=await worker.fetch(request('/api/orders',{provider,plan:'pro'},session),env);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));return{data:await r.json(),cookie:session+'; '+pair(r,'yh_order_v2')}}
test('v2 ignores unpaid orders placed in the old receipt cookie',async()=>{const {env,sql}=setup();const unpaid=await sign({kind:'stencil',plan:'pro',expires:Date.now()+3600000,provider:'toss'},env);const s=await client(env);const r=await worker.fetch(request('/api/config',null,s+'; yahak_receipt='+unpaid),env);assert.equal((await r.json()).entitlement,null);sql.close()});
test('v2 uses distinct token purpose, origin and service for browser sessions',async()=>{const {env,sql}=setup();for(const token of [{purpose:'order-v2',aud:origin,kind:'stencil'},{purpose:'session-v2',aud:'https://foreign.example',kind:'stencil'},{purpose:'session-v2',aud:origin,kind:'video'}]){const signed=await sign({...token,sid:crypto.randomUUID(),expires:Date.now()+3600000},env);const r=await worker.fetch(request('/api/orders',{plan:'pro',provider:'toss'},'yh_session_v2='+signed),env);assert.equal(r.status,401)}sql.close()});
test('v2 fails closed without ledger, refuses cross-origin and invalid content types',async()=>{const {env,sql}=setup();const r=await worker.fetch(request('/api/config'),{...env,DB:null});assert.deepEqual((await r.json()).payments,{toss:false,paypal:false});const s=await client(env);assert.equal((await worker.fetch(request('/api/orders',{provider:'toss',plan:'pro'},s,{headers:{origin:'https://evil.test'}}),env)).status,403);assert.equal((await worker.fetch(request('/api/orders',{provider:'toss',plan:'pro'},s,{headers:{'content-type':'text/plain'}}),env)).status,415);sql.close()});
test('v2 unpaid ledger records never create entitlement and prices remain server-owned',async()=>{const {env,sql}=setup(),s=await client(env),o=await order(env,s);assert.equal(o.data.amount,14900);assert.equal(sql.prepare('SELECT status FROM payment_orders_v2').get().status,'pending');assert.equal((await (await worker.fetch(request('/api/config',null,s),env)).json()).entitlement,null);sql.close()});
test('v2 verifies payment, persists access, prevents cross-session reuse and supports revocation',async()=>{const {env,sql}=setup(),s=await client(env),o=await order(env,s),original=globalThis.fetch;let calls=0;globalThis.fetch=async()=>{calls++;return Response.json({status:'DONE',orderId:o.data.orderId,totalAmount:14900,currency:'KRW',paymentKey:'payment-test'})};try{const body={provider:'toss',orderId:o.data.orderId,amount:14900,paymentKey:'payment-test'};const bad=await worker.fetch(request('/api/payments/confirm',{...body,amount:1},o.cookie),env);assert.equal(bad.status,400);assert.equal(calls,0);const r=await worker.fetch(request('/api/payments/confirm',body,o.cookie),env);assert.equal(r.status,200);const first=await r.json();assert.ok(r.headers.getSetCookie().some(c=>c.startsWith('yh_order_v2=;')&&c.includes('Max-Age=0')));const again=await worker.fetch(request('/api/payments/confirm',body,s),env);assert.equal((await again.json()).expiresAt,first.expiresAt);assert.equal(calls,1);assert.equal((await (await worker.fetch(request('/api/config',null,s),env)).json()).entitlement.plan,'pro');const other=await client(env);assert.equal((await worker.fetch(request('/api/payments/confirm',body,other+'; '+o.cookie.split('; ')[1]),env)).status,400);sql.prepare("UPDATE payment_orders_v2 SET status='revoked'").run();assert.equal((await (await worker.fetch(request('/api/config',null,s),env)).json()).entitlement,null);assert.equal((await worker.fetch(request('/api/payments/confirm',body,o.cookie),env)).status,409)}finally{globalThis.fetch=original;sql.close()}});
test('v2 applies durable rate limits to repeated payment creation',async()=>{const {env,sql}=setup(),s=await client(env);let last;for(let i=0;i<9;i++)last=await worker.fetch(request('/api/orders',{plan:'pro',provider:'toss'},s),env);assert.equal(last.status,429);assert.equal(sql.prepare('SELECT COUNT(*) AS n FROM payment_orders_v2').get().n,8);sql.close()});
test('v2 refuses provider amount mismatch and grants no access',async()=>{const {env,sql}=setup(),s=await client(env),o=await order(env,s),original=globalThis.fetch;globalThis.fetch=async()=>Response.json({status:'DONE',orderId:o.data.orderId,totalAmount:1,currency:'KRW',paymentKey:'payment-test'});try{const r=await worker.fetch(request('/api/payments/confirm',{provider:'toss',orderId:o.data.orderId,amount:14900,paymentKey:'payment-test'},o.cookie),env);assert.equal(r.status,409);assert.equal(sql.prepare('SELECT status FROM payment_orders_v2').get().status,'pending')}finally{globalThis.fetch=original;sql.close()}});
test('v2 accepts only PayPal sandbox, verifies capture and makes completed replay idempotent',async()=>{const {env,sql}=setup(),s=await client(env),original=globalThis.fetch;let id,wrong=true,captures=0;globalThis.fetch=async(url,opts)=>{assert.ok(url.startsWith('https://api-m.sandbox.paypal.com'));if(url.endsWith('/token'))return Response.json({access_token:'test'});if(url.endsWith('/v2/checkout/orders')){id=JSON.parse(opts.body).purchase_units[0].custom_id;return Response.json({id:'PP_TEST',links:[{rel:'payer-action',href:'https://www.sandbox.paypal.com/checkoutnow?token=PP_TEST'}]})}captures++;return Response.json({status:'COMPLETED',purchase_units:[{custom_id:id,payments:{captures:[{id:'CAPTURE_TEST',status:'COMPLETED',amount:{currency_code:'USD',value:wrong?'0.01':'11.90'}}]}}]})};try{const o=await order(env,s,'paypal'),body={provider:'paypal',token:'PP_TEST'};assert.equal((await worker.fetch(request('/api/payments/confirm',body,o.cookie),env)).status,409);wrong=false;assert.equal((await worker.fetch(request('/api/payments/confirm',body,o.cookie),env)).status,200);assert.equal((await worker.fetch(request('/api/payments/confirm',body,s),env)).status,200);assert.equal(captures,2)}finally{globalThis.fetch=original;sql.close()}});
test('v2 rejects HTTP or foreign approval URLs from PayPal',async()=>{const {env,sql}=setup(),s=await client(env),original=globalThis.fetch;globalThis.fetch=async url=>url.endsWith('/token')?Response.json({access_token:'test'}):Response.json({id:'PP_TEST',links:[{rel:'payer-action',href:'http://www.sandbox.paypal.com/checkoutnow'}]});try{assert.equal((await worker.fetch(request('/api/orders',{provider:'paypal',plan:'pro'},s),env)).status,502)}finally{globalThis.fetch=original;sql.close()}});

test('v2 integrates Firebase Auth, Firestore persistence, and PayPal Sandbox webhook with D1 ledger',async()=>{
  const {env,sql}=setup();
  const kp=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const derB64=Buffer.from(new Uint8Array(await crypto.subtle.exportKey('pkcs8',kp.privateKey))).toString('base64');
  const fbEnv={...env,FIREBASE_PROJECT_ID:'yahak-v2-proj',FIREBASE_API_KEY:'fake-key',FIREBASE_CLIENT_EMAIL:'sa@yahak-v2-proj.iam.gserviceaccount.com',FIREBASE_PRIVATE_KEY:derB64,PAYPAL_WEBHOOK_ID:'WH-V2-1'};
  const store=new Map();
  const original=globalThis.fetch;
  let localOrder='';
  globalThis.fetch=async(url,opts)=>{
    if(url==='https://oauth2.googleapis.com/token')return Response.json({access_token:'tok',expires_in:3600});
    if(url.startsWith('https://firestore.googleapis.com/v1/projects/yahak-v2-proj/databases/(default)/documents/')){
      const rel=url.replace('https://firestore.googleapis.com/v1/projects/yahak-v2-proj/databases/(default)/documents/','');
      const m=(opts?.method||'GET').toUpperCase();
      if(m==='GET')return store.has(rel)?Response.json({fields:store.get(rel)}):new Response('{}',{status:404});
      if(m==='PATCH'){const p=JSON.parse(opts.body);store.set(rel,p.fields);return Response.json({fields:p.fields})}
      if(m==='POST'){const [col,qs]=rel.split('?');const k=col+'/'+new URLSearchParams(qs).get('documentId');if(store.has(k))return new Response('{}',{status:409});const p=JSON.parse(opts.body);store.set(k,p.fields);return Response.json({fields:p.fields})}
    }
    if(url.startsWith('https://identitytoolkit.googleapis.com/v1/accounts:signUp'))return Response.json({localId:'uid_v2',email:'v2@example.com'});
    if(url==='https://api-m.sandbox.paypal.com/v1/oauth2/token')return Response.json({access_token:'pp-tok'});
    if(url==='https://api-m.sandbox.paypal.com/v2/checkout/orders'){localOrder=JSON.parse(opts.body).purchase_units[0].custom_id;return Response.json({id:'PP_V2',links:[{rel:'payer-action',href:'https://www.sandbox.paypal.com/checkoutnow?token=PP_V2'}]})}
    if(url.includes('/capture'))return Response.json({status:'COMPLETED',purchase_units:[{custom_id:localOrder,payments:{captures:[{id:'CAP_V2',status:'COMPLETED',amount:{currency_code:'USD',value:'11.90'}}]}}]});
    if(url.endsWith('/verify-webhook-signature'))return Response.json({verification_status:'SUCCESS'});
    throw new Error('Unexpected '+url);
  };
  try{
    const s=await client(fbEnv);
    // Unauthenticated order blocked when Firebase enabled
    assert.equal((await worker.fetch(request('/api/orders',{provider:'paypal',plan:'pro'},s),fbEnv)).status,401);
    // Signup & create PayPal order
    const su=await worker.fetch(request('/api/auth/signup',{email:'v2@example.com',password:'pass1234'},s),fbEnv);
    assert.equal(su.status,200);
    const fbCookie=pair(su,'yh_fb_v2');
    const ord=await worker.fetch(request('/api/orders',{provider:'paypal',plan:'pro'},s+'; '+fbCookie),fbEnv);
    assert.equal(ord.status,200);
    const ordCookie=pair(ord,'yh_order_v2');
    const conf=await worker.fetch(request('/api/payments/confirm',{provider:'paypal',token:'PP_V2'},s+'; '+fbCookie+'; '+ordCookie),fbEnv);
    assert.equal(conf.status,200);
    assert.equal((await conf.json()).savedToFirebase,true);
    assert.equal(store.get('entitlements/uid_v2_stencil').status.stringValue,'active');
    // Refund webhook revokes both D1 and Firestore
    const makeWh=()=>new Request(origin+'/api/webhooks/paypal',{method:'POST',headers:{'content-type':'application/json','paypal-auth-algo':'SHA256withRSA','paypal-cert-url':'https://api.sandbox.paypal.com/c','paypal-transmission-id':'t1','paypal-transmission-sig':'s1','paypal-transmission-time':new Date().toISOString()},body:JSON.stringify({id:'EV_REF_V2',event_type:'PAYMENT.CAPTURE.REFUNDED',resource:{id:'R1',custom_id:localOrder}})});
    const whRes=await worker.fetch(makeWh(),fbEnv);
    assert.equal(whRes.status,200);
    assert.equal(store.get('entitlements/uid_v2_stencil').status.stringValue,'refunded');
    assert.equal(sql.prepare('SELECT status FROM payment_orders_v2 WHERE id=?').get(localOrder).status,'revoked');
    // Duplicate webhook ignored
    const whDup=await worker.fetch(makeWh(),fbEnv);
    assert.equal((await whDup.json()).duplicate,true);
  }finally{globalThis.fetch=original;sql.close()}
});
