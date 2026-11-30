import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makeWorker} from '../shared/server.mjs';

const origin='https://studio.test';

// Generate a real ephemeral RS256 PKCS8 private key for Web Crypto Firebase JWT signing tests.
const keyPair=await crypto.subtle.generateKey(
  {name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},
  true,
  ['sign','verify']
);
const pkcs8=new Uint8Array(await crypto.subtle.exportKey('pkcs8',keyPair.privateKey));
const pem=Buffer.from(pkcs8).toString('base64');

const baseEnv={
  SESSION_SECRET:'test-only-random-secret-0123456789abcdef',
  TOSS_CLIENT_KEY:'test_ck_example',
  TOSS_SECRET_KEY:'test_sk_example',
  PAYPAL_CLIENT_ID:'sandbox-id',
  PAYPAL_CLIENT_SECRET:'sandbox-secret',
  PAYPAL_ENV:'sandbox',
  PAYPAL_WEBHOOK_ID:'WH-SANDBOX-12345'
};

const firebaseEnv={
  ...baseEnv,
  FIREBASE_PROJECT_ID:'yahak-test-proj',
  FIREBASE_API_KEY:'fake-firebase-api-key',
  FIREBASE_CLIENT_EMAIL:'firebase-adminsdk@yahak-test-proj.iam.gserviceaccount.com',
  FIREBASE_PRIVATE_KEY:pem
};

const worker=makeWorker({kind:'stencil',name:'선작업실',html:'한글',paymentHtml:'결제',css:'',js:'',paymentJs:''});
const post=(path,body,cookie='',originHeader=origin)=>new Request(origin+path,{
  method:'POST',
  headers:{origin:originHeader,'content-type':'application/json',cookie},
  body:JSON.stringify(body)
});
const cookiesOf=r=>r.headers.getSetCookie?.()||(r.headers.get('set-cookie')?[r.headers.get('set-cookie')]:[]);
const cookiePair=(r,name)=>cookiesOf(r).find(c=>c.startsWith(name+'='))?.split(';')[0];

function createMockFirestore(){
  const store=new Map();
  return{
    store,
    handle(url,options){
      if(url==='https://oauth2.googleapis.com/token'){
        return Response.json({access_token:'mock-google-token',expires_in:3600});
      }
      if(url.startsWith('https://firestore.googleapis.com/v1/projects/yahak-test-proj/databases/(default)/documents/')){
        const rel=url.replace('https://firestore.googleapis.com/v1/projects/yahak-test-proj/databases/(default)/documents/','');
        const method=(options?.method||'GET').toUpperCase();
        if(method==='GET'){
          if(!store.has(rel))return new Response(JSON.stringify({error:{status:'NOT_FOUND'}}),{status:404});
          return Response.json({fields:store.get(rel)});
        }
        if(method==='PATCH'){
          const parsed=JSON.parse(options.body);
          store.set(rel,parsed.fields);
          return Response.json({fields:parsed.fields});
        }
        if(method==='POST'){
          const [col,qs]=rel.split('?');
          const docId=new URLSearchParams(qs).get('documentId');
          const key=col+'/'+docId;
          if(store.has(key))return new Response(JSON.stringify({error:{status:'ALREADY_EXISTS'}}),{status:409});
          const parsed=JSON.parse(options.body);
          store.set(key,parsed.fields);
          return Response.json({fields:parsed.fields});
        }
      }
      return null;
    }
  };
}

test('keys absent or live keys never enable Toss and PayPal requires sandbox',async()=>{
  let r=await worker.fetch(new Request(origin+'/api/config'),{});
  const cfg1=await r.json();
  assert.deepEqual(cfg1.payments,{toss:false,paypal:false});
  assert.equal(cfg1.firebase,false);
  r=await worker.fetch(new Request(origin+'/api/config'),{...baseEnv,TOSS_SECRET_KEY:'live_sk_x',PAYPAL_ENV:'live'});
  assert.deepEqual((await r.json()).payments,{toss:false,paypal:false});
});

test('HTML responses include CSP and X-Frame-Options security headers',async()=>{
  const r=await worker.fetch(new Request(origin+'/'),baseEnv);
  assert.equal(r.status,200);
  assert.equal(r.headers.get('x-frame-options'),'DENY');
  assert.match(r.headers.get('content-security-policy')||'',/frame-ancestors 'none'/);
  assert.match(r.headers.get('content-security-policy')||'',/script-src 'self' https:\/\/js\.tosspayments\.com/);
});

test('server price cannot be replaced by browser amount and foreign origins fail',async()=>{
  const bad=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'},'','https://evil.test'),baseEnv);
  assert.equal(bad.status,403);
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss',amount:1}),baseEnv);
  assert.equal(r.status,200);
  assert.equal((await r.json()).amount,14900);
  assert.match(r.headers.get('set-cookie'),/HttpOnly/);
  assert.match(r.headers.get('set-cookie'),/Secure/);
});

test('forged order cookie, wrong amount, and cross-service order are rejected before provider calls',async()=>{
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'}),baseEnv),o=await r.json(),c=cookiePair(r,'yahak_order');
  let q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:1,paymentKey:'payment-test'},c),baseEnv);
  assert.equal(q.status,400);
  q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:o.amount,paymentKey:'payment-test'},c+'x'),baseEnv);
  assert.equal(q.status,400);
  q=await makeWorker({kind:'video'}).fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:o.amount,paymentKey:'payment-test'},c),baseEnv);
  assert.equal(q.status,400);
});

test('Toss provider response must match status, currency, amount and order; confirm clears order cookie and handles non-JSON errors',async()=>{
  const original=globalThis.fetch;
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'}),baseEnv),o=await r.json(),c=cookiePair(r,'yahak_order');
  let provider={status:'DONE',orderId:o.orderId,totalAmount:14900,currency:'USD',paymentKey:'payment-test'};
  let rawHtml=false;
  globalThis.fetch=async(url,options)=>{
    assert.match(url,/tosspayments/);
    if(url.endsWith('/confirm'))assert.equal(options.headers['Idempotency-Key'],o.orderId);
    if(rawHtml)return new Response('<html>502 Bad Gateway</html>',{status:502,headers:{'content-type':'text/html'}});
    return Response.json(provider);
  };
  try{
    rawHtml=true;
    let q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),baseEnv);
    assert.equal(q.status,502);
    rawHtml=false;
    q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),baseEnv);
    assert.equal(q.status,409);
    provider.currency='KRW';
    q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),baseEnv);
    assert.equal(q.status,200);
    const first=await q.json();
    const setCookies=cookiesOf(q);
    assert.ok(setCookies.some(x=>x.startsWith('yahak_order=;')||x.includes('yahak_order=')&&x.includes('Max-Age=0')),'order cookie should be cleared');
    const receipt=cookiePair(q,'yahak_receipt');
    const config=await (await worker.fetch(new Request(origin+'/api/config',{headers:{cookie:receipt}}),baseEnv)).json();
    assert.equal(config.entitlement.plan,'pro');
    const again=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),baseEnv);
    assert.equal((await again.json()).expiresAt,first.expiresAt);
  }finally{
    globalThis.fetch=original;
  }
});

test('Firebase auth + Firestore order/entitlement persistence with PayPal Sandbox',async()=>{
  const original=globalThis.fetch;
  const fs=createMockFirestore();
  let localOrder='';
  globalThis.fetch=async(url,options)=>{
    const fsRes=fs.handle(url,options);
    if(fsRes)return fsRes;
    if(url.startsWith('https://identitytoolkit.googleapis.com/v1/accounts:signUp')){
      const body=JSON.parse(options.body);
      return Response.json({localId:'uid_user_1',email:body.email,idToken:'id-tok'});
    }
    if(url.startsWith('https://api-m.sandbox.paypal.com/')){
      if(url.endsWith('/token'))return Response.json({access_token:'fake-sandbox-token'});
      if(url.endsWith('/v2/checkout/orders')){
        const body=JSON.parse(options.body);
        localOrder=body.purchase_units[0].custom_id;
        assert.equal(body.purchase_units[0].amount.value,'11.90');
        return Response.json({id:'PP_FB_ORDER',links:[{rel:'payer-action',href:'https://www.sandbox.paypal.com/checkoutnow?token=PP_FB_ORDER'}]});
      }
      return Response.json({status:'COMPLETED',purchase_units:[{custom_id:localOrder,payments:{captures:[{id:'CAP_1',status:'COMPLETED',amount:{currency_code:'USD',value:'11.90'}}]}}]})
    }
    throw new Error('Unexpected fetch: '+url);
  };
  try{
    // Unauthenticated order must fail when Firebase is enabled
    const anon=await worker.fetch(post('/api/orders',{plan:'pro',provider:'paypal'}),firebaseEnv);
    assert.equal(anon.status,401);

    // Signup sets HttpOnly session cookie and records user in Firestore
    const authRes=await worker.fetch(post('/api/auth/signup',{email:'buyer@example.com',password:'secret123'}),firebaseEnv);
    assert.equal(authRes.status,200);
    const sessionCookie=cookiePair(authRes,'yahak_session');
    assert.ok(sessionCookie);
    assert.ok(fs.store.has('users/uid_user_1'));

    // Create PayPal Sandbox order -> saved as pending in Firestore
    const orderRes=await worker.fetch(post('/api/orders',{plan:'pro',provider:'paypal'},sessionCookie),firebaseEnv);
    assert.equal(orderRes.status,200);
    const orderJson=await orderRes.json();
    const orderCookie=cookiePair(orderRes,'yahak_order');
    assert.equal(fs.store.get('orders/'+orderJson.orderId).status.stringValue,'pending');

    // Confirm capture -> Firestore order becomes paid and entitlement is persisted
    const confirmRes=await worker.fetch(post('/api/payments/confirm',{provider:'paypal',token:'PP_FB_ORDER'},sessionCookie+'; '+orderCookie),firebaseEnv);
    assert.equal(confirmRes.status,200);
    const confirmJson=await confirmRes.json();
    assert.equal(confirmJson.savedToFirebase,true);
    assert.equal(fs.store.get('orders/'+orderJson.orderId).status.stringValue,'paid');
    assert.equal(fs.store.get('entitlements/uid_user_1_stencil').status.stringValue,'active');

    // Even without receipt cookie, logging in from another browser resolves entitlement from Firestore
    const cfg=await (await worker.fetch(new Request(origin+'/api/config',{headers:{cookie:sessionCookie}}),firebaseEnv)).json();
    assert.equal(cfg.user.email,'buyer@example.com');
    assert.equal(cfg.entitlement.plan,'pro');
    assert.equal(cfg.entitlement.source,'firebase');
  }finally{
    globalThis.fetch=original;
  }
});

test('PayPal Sandbox webhook verifies signature, prevents duplicate processing, and syncs refunds',async()=>{
  const original=globalThis.fetch;
  const fs=createMockFirestore();
  const orderId='yh_0123456789abcdef0123456789abcdef';
  fs.store.set('orders/'+orderId,{
    orderId:{stringValue:orderId},
    uid:{stringValue:'uid_wh_1'},
    email:{stringValue:'wh@example.com'},
    kind:{stringValue:'stencil'},
    plan:{stringValue:'pro'},
    provider:{stringValue:'paypal'},
    amount:{stringValue:'11.90'},
    currency:{stringValue:'USD'},
    status:{stringValue:'pending'},
    createdAt:{integerValue:String(Date.now())}
  });
  let sigOk=false;
  globalThis.fetch=async(url,options)=>{
    const fsRes=fs.handle(url,options);
    if(fsRes)return fsRes;
    if(url==='https://api-m.sandbox.paypal.com/v1/oauth2/token')return Response.json({access_token:'fake-sandbox-token'});
    if(url==='https://api-m.sandbox.paypal.com/v1/notifications/verify-webhook-signature'){
      return Response.json({verification_status:sigOk?'SUCCESS':'FAILURE'});
    }
    throw new Error('Unexpected fetch: '+url);
  };
  const whReq=(event)=>new Request(origin+'/api/webhooks/paypal',{
    method:'POST',
    headers:{
      'content-type':'application/json',
      'paypal-auth-algo':'SHA256withRSA',
      'paypal-cert-url':'https://api.sandbox.paypal.com/cert',
      'paypal-transmission-id':'tx-1',
      'paypal-transmission-sig':'sig-1',
      'paypal-transmission-time':new Date().toISOString()
    },
    body:JSON.stringify(event)
  });
  try{
    const paidEvent={id:'WH-EVT-1',event_type:'PAYMENT.CAPTURE.COMPLETED',resource:{id:'CAP-99',custom_id:orderId,amount:{currency_code:'USD',value:'11.90'}}};
    // Invalid signature rejected
    let r=await worker.fetch(whReq(paidEvent),firebaseEnv);
    assert.equal(r.status,401);

    // Valid signature marks order paid and grants entitlement
    sigOk=true;
    r=await worker.fetch(whReq(paidEvent),firebaseEnv);
    assert.equal(r.status,200);
    assert.equal((await r.json()).duplicate,false);
    assert.equal(fs.store.get('orders/'+orderId).status.stringValue,'paid');
    assert.equal(fs.store.get('entitlements/uid_wh_1_stencil').status.stringValue,'active');

    // Duplicate event returns duplicate: true and does not re-apply
    r=await worker.fetch(whReq(paidEvent),firebaseEnv);
    assert.equal(r.status,200);
    assert.equal((await r.json()).duplicate,true);

    // Refund event revokes entitlement
    const refundEvent={id:'WH-EVT-2',event_type:'PAYMENT.CAPTURE.REFUNDED',resource:{id:'REF-1',custom_id:orderId}};
    r=await worker.fetch(whReq(refundEvent),firebaseEnv);
    assert.equal(r.status,200);
    assert.equal(fs.store.get('orders/'+orderId).status.stringValue,'refunded');
    assert.equal(fs.store.get('entitlements/uid_wh_1_stencil').status.stringValue,'refunded');
  }finally{
    globalThis.fetch=original;
  }
});
