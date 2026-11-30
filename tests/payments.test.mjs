import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makeWorker} from '../shared/server.mjs';

const origin='https://studio.test';
const env={
  SESSION_SECRET:'test-only-random-secret-0123456789abcdef',
  TOSS_CLIENT_KEY:'test_ck_example',
  TOSS_SECRET_KEY:'test_sk_example',
  PAYPAL_CLIENT_ID:'sandbox-id',
  PAYPAL_CLIENT_SECRET:'sandbox-secret',
  PAYPAL_ENV:'sandbox'
};
const worker=makeWorker({kind:'stencil',name:'선작업실',html:'한글',paymentHtml:'결제',css:'',js:'',paymentJs:''});
const post=(path,body,cookie='',originHeader=origin)=>new Request(origin+path,{method:'POST',headers:{origin:originHeader,'content-type':'application/json',cookie},body:JSON.stringify(body)});
const cookiesOf=r=>r.headers.getSetCookie?.()||(r.headers.get('set-cookie')?[r.headers.get('set-cookie')]:[]);
const cookiePair=(r,name)=>cookiesOf(r).find(c=>c.startsWith(name+'='))?.split(';')[0];

test('keys absent or live keys never enable Toss and PayPal requires sandbox',async()=>{
  let r=await worker.fetch(new Request(origin+'/api/config'),{});
  assert.deepEqual((await r.json()).payments,{toss:false,paypal:false});
  r=await worker.fetch(new Request(origin+'/api/config'),{...env,TOSS_SECRET_KEY:'live_sk_x',PAYPAL_ENV:'live'});
  assert.deepEqual((await r.json()).payments,{toss:false,paypal:false});
});

test('HTML responses include CSP and X-Frame-Options security headers',async()=>{
  const r=await worker.fetch(new Request(origin+'/'),env);
  assert.equal(r.status,200);
  assert.equal(r.headers.get('x-frame-options'),'DENY');
  assert.match(r.headers.get('content-security-policy')||'',/frame-ancestors 'none'/);
  assert.match(r.headers.get('content-security-policy')||'',/script-src 'self' https:\/\/js\.tosspayments\.com/);
});

test('server price cannot be replaced by browser amount and foreign origins fail',async()=>{
  const bad=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'},'','https://evil.test'),env);
  assert.equal(bad.status,403);
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss',amount:1}),env);
  assert.equal(r.status,200);
  assert.equal((await r.json()).amount,14900);
  assert.match(r.headers.get('set-cookie'),/HttpOnly/);
  assert.match(r.headers.get('set-cookie'),/Secure/);
});

test('forged order cookie, wrong amount, and cross-service order are rejected before provider calls',async()=>{
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'}),env),o=await r.json(),c=cookiePair(r,'yahak_order');
  let q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:1,paymentKey:'payment-test'},c),env);
  assert.equal(q.status,400);
  q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:o.amount,paymentKey:'payment-test'},c+'x'),env);
  assert.equal(q.status,400);
  q=await makeWorker({kind:'video'}).fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:o.amount,paymentKey:'payment-test'},c),env);
  assert.equal(q.status,400);
});

test('Toss provider response must match status, currency, amount and order; confirm clears order cookie and handles non-JSON errors',async()=>{
  const original=globalThis.fetch;
  const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'toss'}),env),o=await r.json(),c=cookiePair(r,'yahak_order');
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
    let q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),env);
    assert.equal(q.status,502);
    rawHtml=false;
    q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),env);
    assert.equal(q.status,409);
    provider.currency='KRW';
    q=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),env);
    assert.equal(q.status,200);
    const first=await q.json();
    const setCookies=cookiesOf(q);
    assert.ok(setCookies.some(x=>x.startsWith('yahak_order=;')||x.includes('yahak_order=')&&x.includes('Max-Age=0')),'order cookie should be cleared');
    const receipt=cookiePair(q,'yahak_receipt');
    const config=await (await worker.fetch(new Request(origin+'/api/config',{headers:{cookie:receipt}}),env)).json();
    assert.equal(config.entitlement.plan,'pro');
    const again=await worker.fetch(post('/api/payments/confirm',{provider:'toss',orderId:o.orderId,amount:14900,paymentKey:'payment-test'},c),env);
    assert.equal((await again.json()).expiresAt,first.expiresAt);
  }finally{
    globalThis.fetch=original;
  }
});

test('PayPal always uses sandbox and validates custom order, capture currency and amount',async()=>{
  const original=globalThis.fetch;
  let localOrder,wrong=true;
  globalThis.fetch=async(url,options)=>{
    assert.ok(url.startsWith('https://api-m.sandbox.paypal.com/'));
    if(url.endsWith('/token'))return Response.json({access_token:'fake-sandbox-token'});
    if(url.endsWith('/v2/checkout/orders')){
      const body=JSON.parse(options.body);
      localOrder=body.purchase_units[0].custom_id;
      assert.equal(body.purchase_units[0].amount.value,'11.90');
      return Response.json({id:'PP_SANDBOX_ORDER',links:[{rel:'payer-action',href:'https://www.sandbox.paypal.com/checkoutnow?token=PP_SANDBOX_ORDER'}]});
    }
    return Response.json({status:'COMPLETED',purchase_units:[{custom_id:localOrder,payments:{captures:[{status:'COMPLETED',amount:{currency_code:'USD',value:wrong?'0.01':'11.90'}}]}}]})
  };
  try{
    const r=await worker.fetch(post('/api/orders',{plan:'pro',provider:'paypal'}),env),o=await r.json();
    assert.match(o.approvalUrl,/sandbox.paypal.com/);
    const c=cookiePair(r,'yahak_order');
    let q=await worker.fetch(post('/api/payments/confirm',{provider:'paypal',token:'WRONG'},c),env);
    assert.equal(q.status,400);
    q=await worker.fetch(post('/api/payments/confirm',{provider:'paypal',token:'PP_SANDBOX_ORDER'},c),env);
    assert.equal(q.status,409);
    wrong=false;
    q=await worker.fetch(post('/api/payments/confirm',{provider:'paypal',token:'PP_SANDBOX_ORDER'},c),env);
    assert.equal(q.status,200);
  }finally{
    globalThis.fetch=original;
  }
});
