const PLANS=Object.freeze({
  starter:{name:'스타터 이용권',krw:4900,usd:'3.90',days:7},
  pro:{name:'프로 이용권',krw:14900,usd:'11.90',days:30},
  studio:{name:'스튜디오 이용권',krw:29900,usd:'23.90',days:90}
});

class HttpError extends Error{
  constructor(message,status=400){super(message);this.status=status}
}

const bytes=new TextEncoder();
const dec=new TextDecoder();
const CSP="default-src 'self'; script-src 'self' https://js.tosspayments.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' https://api.tosspayments.com https://event.tosspayments.com https://log.tosspayments.com; frame-src 'self' https://*.tosspayments.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function json(value,status=200,headers={}){
  const h=new Headers({
    'content-type':'application/json;charset=utf-8',
    'cache-control':'no-store',
    'x-content-type-options':'nosniff',
    'x-frame-options':'DENY'
  });
  if(headers instanceof Headers){
    for(const [k,v]of headers.entries())h.append(k,v);
  }else{
    for(const [k,v]of Object.entries(headers)){
      if(Array.isArray(v))for(const item of v)h.append(k,item);
      else h.set(k,v);
    }
  }
  return new Response(JSON.stringify(value),{status,headers:h});
}

async function safeJson(r,msg){
  try{return await r.json()}catch{throw new HttpError(msg,502)}
}

function b64url(input){
  let bin='';
  for(let i=0;i<input.length;i++)bin+=String.fromCharCode(input[i]);
  return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}

function from64(input){
  const s=input.replace(/-/g,'+').replace(/_/g,'/');
  return Uint8Array.from(atob(s+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
}

async function secretKey(env){
  if(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)throw new HttpError('서버 보안 서명 키(SESSION_SECRET) 설정이 필요합니다.',503);
  return crypto.subtle.importKey('raw',bytes.encode(env.SESSION_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}

async function sign(value,env){
  const encoded=b64url(bytes.encode(JSON.stringify(value)));
  const signature=await crypto.subtle.sign('HMAC',await secretKey(env),bytes.encode(encoded));
  return encoded+'.'+b64url(new Uint8Array(signature));
}

async function verify(value,env){
  try{
    if(!value||value.length>6000)return null;
    const [data,sig,...extra]=value.split('.');
    if(!data||!sig||extra.length)return null;
    const valid=await crypto.subtle.verify('HMAC',await secretKey(env),from64(sig),bytes.encode(data));
    if(!valid)return null;
    const obj=JSON.parse(dec.decode(from64(data)));
    if(!Number.isSafeInteger(obj.expires)||obj.expires<Date.now())return null;
    return obj;
  }catch{return null}
}

function cookies(req){
  return Object.fromEntries(
    (req.headers.get('cookie')||'').split(';').map(c=>{
      const i=c.indexOf('=');
      return i<0?[]:[c.slice(0,i).trim(),c.slice(i+1).trim()];
    }).filter(x=>x.length===2)
  );
}

function cookie(name,value,age,req){
  return name+'='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+age+(new URL(req.url).protocol==='https:'?'; Secure':'');
}

function firebaseReady(env){
  const secure=Boolean(env.SESSION_SECRET?.length>=32);
  const auth=secure&&Boolean(env.FIREBASE_PROJECT_ID&&env.FIREBASE_API_KEY);
  const db=Boolean(env.FIREBASE_PROJECT_ID&&env.FIREBASE_CLIENT_EMAIL&&env.FIREBASE_PRIVATE_KEY);
  return{auth,db,enabled:auth&&db};
}

function readiness(env){
  const secure=Boolean(env.SESSION_SECRET?.length>=32);
  const fb=firebaseReady(env);
  return{
    toss:secure&&/^test_ck_/.test(env.TOSS_CLIENT_KEY||'')&&/^test_sk_/.test(env.TOSS_SECRET_KEY||''),
    paypal:secure&&Boolean(env.PAYPAL_CLIENT_ID&&env.PAYPAL_CLIENT_SECRET)&&env.PAYPAL_ENV==='sandbox',
    paypalWebhook:secure&&Boolean(env.PAYPAL_CLIENT_ID&&env.PAYPAL_CLIENT_SECRET&&env.PAYPAL_WEBHOOK_ID)&&env.PAYPAL_ENV==='sandbox',
    firebase:fb.enabled,
    firebaseAuth:fb.auth,
    firestore:fb.db
  };
}

async function readTextLimited(req,maxBytes){
  let size=0;const chunks=[];
  if(!req.body)throw new HttpError('요청 내용이 없습니다.');
  const reader=req.body.getReader();
  while(true){
    const {done,value}=await reader.read();
    if(done)break;
    size+=value.byteLength;
    if(size>maxBytes){await reader.cancel();throw new HttpError('요청 크기가 너무 큽니다.',413)}
    chunks.push(value);
  }
  const data=new Uint8Array(size);let i=0;
  for(const c of chunks){data.set(c,i);i+=c.length}
  return dec.decode(data);
}

async function input(req){
  const raw=await readTextLimited(req,8192);
  try{return JSON.parse(raw)}catch{throw new HttpError('올바른 JSON 요청이 필요합니다.')}
}

/* ---------- Firebase Auth REST + Firestore Service Account REST ---------- */
let cachedGoogleToken={key:'',token:'',exp:0};

async function importPemPrivateKey(pem){
  const clean=String(pem||'').replace(/\\n/g,'\n').split('\n').filter(l=>!l.trim().startsWith('-----')).join('').replace(/\s+/g,'');
  const der=Uint8Array.from(atob(clean),c=>c.charCodeAt(0));
  return crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
}

async function googleAccessToken(env){
  const cacheKey=env.FIREBASE_PROJECT_ID+'|'+env.FIREBASE_CLIENT_EMAIL;
  const now=Math.floor(Date.now()/1000);
  if(cachedGoogleToken.key===cacheKey&&cachedGoogleToken.token&&cachedGoogleToken.exp>now+60){
    return cachedGoogleToken.token;
  }
  const header=b64url(bytes.encode(JSON.stringify({alg:'RS256',typ:'JWT'})));
  const payload=b64url(bytes.encode(JSON.stringify({
    iss:env.FIREBASE_CLIENT_EMAIL,
    scope:'https://www.googleapis.com/auth/datastore',
    aud:'https://oauth2.googleapis.com/token',
    iat:now,
    exp:now+3600
  })));
  const key=await importPemPrivateKey(env.FIREBASE_PRIVATE_KEY);
  const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,bytes.encode(header+'.'+payload));
  const assertion=header+'.'+payload+'.'+b64url(new Uint8Array(sig));
  const r=await fetch('https://oauth2.googleapis.com/token',{
    method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion='+encodeURIComponent(assertion),
    signal:AbortSignal.timeout(15000)
  });
  const j=await safeJson(r,'Firebase 인증 토큰 응답을 해석하지 못했습니다.');
  if(!r.ok||!j.access_token)throw new HttpError('Firebase 서비스 계정 인증에 실패했습니다.',502);
  cachedGoogleToken={key:cacheKey,token:j.access_token,exp:now+(Number(j.expires_in)||3600)};
  return j.access_token;
}

function toFsValue(v){
  if(v===null||v===undefined)return{nullValue:null};
  if(typeof v==='boolean')return{booleanValue:v};
  if(typeof v==='number')return Number.isInteger(v)?{integerValue:String(v)}:{doubleValue:v};
  return{stringValue:String(v)};
}

function fromFsValue(v){
  if(!v)return null;
  if('stringValue' in v)return v.stringValue;
  if('integerValue' in v)return Number(v.integerValue);
  if('doubleValue' in v)return Number(v.doubleValue);
  if('booleanValue' in v)return Boolean(v.booleanValue);
  if('nullValue' in v)return null;
  return null;
}

function toFsDoc(obj){
  const fields={};
  for(const [k,v]of Object.entries(obj))if(v!==undefined)fields[k]=toFsValue(v);
  return{fields};
}

function fromFsDoc(doc){
  if(!doc||!doc.fields)return null;
  const out={};
  for(const [k,v]of Object.entries(doc.fields))out[k]=fromFsValue(v);
  return out;
}

function fsBase(env){
  return'https://firestore.googleapis.com/v1/projects/'+encodeURIComponent(env.FIREBASE_PROJECT_ID)+'/databases/(default)/documents';
}

async function fsGet(env,docPath){
  const token=await googleAccessToken(env);
  const r=await fetch(fsBase(env)+'/'+docPath,{
    headers:{Authorization:'Bearer '+token},
    signal:AbortSignal.timeout(15000)
  });
  if(r.status===404)return null;
  const j=await safeJson(r,'Firestore 데이터를 읽지 못했습니다.');
  if(!r.ok)throw new HttpError('Firestore 조회에 실패했습니다.',502);
  return fromFsDoc(j);
}

async function fsSet(env,docPath,data){
  const token=await googleAccessToken(env);
  const r=await fetch(fsBase(env)+'/'+docPath,{
    method:'PATCH',
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
    body:JSON.stringify(toFsDoc(data)),
    signal:AbortSignal.timeout(15000)
  });
  const j=await safeJson(r,'Firestore 저장 응답을 해석하지 못했습니다.');
  if(!r.ok)throw new HttpError('Firestore 저장에 실패했습니다.',502);
  return fromFsDoc(j);
}

async function fsCreateUnique(env,collection,docId,data){
  const token=await googleAccessToken(env);
  const r=await fetch(fsBase(env)+'/'+encodeURIComponent(collection)+'?documentId='+encodeURIComponent(docId),{
    method:'POST',
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
    body:JSON.stringify(toFsDoc(data)),
    signal:AbortSignal.timeout(15000)
  });
  if(r.status===409)return false;
  const j=await safeJson(r,'Firestore 기록 응답을 해석하지 못했습니다.');
  if(!r.ok){
    if(j?.error?.status==='ALREADY_EXISTS')return false;
    throw new HttpError('Firestore 기록에 실패했습니다.',502);
  }
  return true;
}

function mapFirebaseAuthError(code){
  switch(code){
    case 'EMAIL_EXISTS':return'이미 가입된 이메일입니다.';
    case 'INVALID_EMAIL':return'올바른 이메일 형식을 입력해 주세요.';
    case 'WEAK_PASSWORD':return'비밀번호는 6자 이상으로 입력해 주세요.';
    case 'EMAIL_NOT_FOUND':
    case 'INVALID_PASSWORD':
    case 'INVALID_LOGIN_CREDENTIALS':return'이메일 또는 비밀번호가 올바르지 않습니다.';
    case 'USER_DISABLED':return'비활성화된 계정입니다.';
    case 'TOO_MANY_ATTEMPTS_TRY_LATER':return'시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.';
    default:return'인증에 실패했습니다. 입력 내용을 확인해 주세요.';
  }
}

async function firebaseAuthRequest(mode,email,password,env){
  const endpoint=mode==='signup'?'accounts:signUp':'accounts:signInWithPassword';
  const r=await fetch('https://identitytoolkit.googleapis.com/v1/'+endpoint+'?key='+encodeURIComponent(env.FIREBASE_API_KEY),{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({email,password,returnSecureToken:true}),
    signal:AbortSignal.timeout(15000)
  });
  const j=await safeJson(r,'Firebase 인증 응답을 해석하지 못했습니다.');
  if(!r.ok||!j.localId){
    const rawCode=String(j?.error?.message||'').split(' ')[0];
    throw new HttpError(mapFirebaseAuthError(rawCode),r.status>=500?502:400);
  }
  return{uid:j.localId,email:j.email||email};
}

/* ---------- Payment Provider REST (Test / Sandbox only) ---------- */
async function paypalToken(env){
  const r=await fetch('https://api-m.sandbox.paypal.com/v1/oauth2/token',{
    method:'POST',
    headers:{Authorization:'Basic '+btoa(env.PAYPAL_CLIENT_ID+':'+env.PAYPAL_CLIENT_SECRET),'Content-Type':'application/x-www-form-urlencoded'},
    body:'grant_type=client_credentials',
    signal:AbortSignal.timeout(15000)
  });
  const j=await safeJson(r,'페이팔 샌드박스 응답을 해석하지 못했습니다.');
  if(!r.ok||!j.access_token)throw new HttpError('페이팔 샌드박스 인증에 실패했습니다.',502);
  return j.access_token;
}

async function paypalRequest(path,env,method='GET',body,requestId){
  const token=await paypalToken(env);
  const r=await fetch('https://api-m.sandbox.paypal.com'+path,{
    method,
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',...(requestId?{'PayPal-Request-Id':requestId}:{})},
    ...(body!==undefined?{body:JSON.stringify(body)}:{}),
    signal:AbortSignal.timeout(20000)
  });
  return{ok:r.ok,value:await safeJson(r,'페이팔 샌드박스 응답을 해석하지 못했습니다.')};
}

async function tossLookup(paymentKey,env){
  const r=await fetch('https://api.tosspayments.com/v1/payments/'+encodeURIComponent(paymentKey),{
    headers:{Authorization:'Basic '+btoa(env.TOSS_SECRET_KEY+':')},
    signal:AbortSignal.timeout(15000)
  });
  if(!r.ok)throw new HttpError('토스 결제 내역을 확인할 수 없습니다. 결제 내역을 확인한 후 다시 시도해 주세요.',502);
  return safeJson(r,'토스 결제 응답을 해석하지 못했습니다.');
}

async function resolveEntitlement(user,receipt,kind,env,ready){
  if(user&&ready.firestore){
    const doc=await fsGet(env,'entitlements/'+encodeURIComponent(user.uid+'_'+kind));
    if(doc&&doc.status==='active'&&Number(doc.expiresAt)>Date.now()){
      return{plan:doc.plan,planName:doc.planName||PLANS[doc.plan]?.name||doc.plan,expiresAt:Number(doc.expiresAt),source:'firebase'};
    }
    return null;
  }
  if(receipt&&receipt.kind===kind){
    return{plan:receipt.plan,planName:PLANS[receipt.plan]?.name||receipt.plan,expiresAt:receipt.expires,source:'cookie'};
  }
  return null;
}

function makeWorker(assets){
  return{
    async fetch(req,env={}){
      try{
        const url=new URL(req.url),path=url.pathname;
        const ready=readiness(env);

        if(path==='/health')return json({ok:true,service:assets.kind,firebase:ready.firebase,paypal:ready.paypal});

        /* ---------- PayPal Sandbox Webhook (server-to-server, verified by PayPal API) ---------- */
        if(path==='/api/webhooks/paypal'){
          if(req.method!=='POST')return json({error:'지원하지 않는 요청입니다.'},405);
          if(!ready.paypalWebhook)return json({error:'페이팔 웹훅 설정이 필요합니다.'},503);
          const raw=await readTextLimited(req,65536);
          let event;
          try{event=JSON.parse(raw)}catch{throw new HttpError('올바른 웹훅 JSON이 아닙니다.',400)}
          const authAlgo=req.headers.get('paypal-auth-algo');
          const certUrl=req.headers.get('paypal-cert-url');
          const transmissionId=req.headers.get('paypal-transmission-id');
          const transmissionSig=req.headers.get('paypal-transmission-sig');
          const transmissionTime=req.headers.get('paypal-transmission-time');
          if(!authAlgo||!certUrl||!transmissionId||!transmissionSig||!transmissionTime||!event?.id){
            throw new HttpError('페이팔 웹훅 서명 헤더가 누락되었습니다.',401);
          }
          const verifyRes=await paypalRequest('/v1/notifications/verify-webhook-signature',env,'POST',{
            auth_algo:authAlgo,
            cert_url:certUrl,
            transmission_id:transmissionId,
            transmission_sig:transmissionSig,
            transmission_time:transmissionTime,
            webhook_id:env.PAYPAL_WEBHOOK_ID,
            webhook_event:event
          });
          if(!verifyRes.ok||verifyRes.value?.verification_status!=='SUCCESS'){
            throw new HttpError('페이팔 웹훅 서명 검증에 실패했습니다.',401);
          }
          const eventId=String(event.id).replace(/[^A-Za-z0-9_-]/g,'').slice(0,120);
          if(!eventId)throw new HttpError('유효하지 않은 웹훅 이벤트 ID입니다.',400);
          const resource=event.resource||{};
          const orderId=String(resource.custom_id||'');
          if(ready.firestore){
            const existing=await fsGet(env,'webhook_events/'+encodeURIComponent(eventId));
            if(existing)return json({received:true,duplicate:true});
          }
          const eventType=String(event.event_type||'');
          if(ready.firestore&&orderId&&/^yh_[a-f0-9]{16,64}$/i.test(orderId)){
            const orderDoc=await fsGet(env,'orders/'+encodeURIComponent(orderId));
            if(orderDoc&&orderDoc.kind===assets.kind&&orderDoc.provider==='paypal'&&Object.hasOwn(PLANS,orderDoc.plan)){
              const plan=PLANS[orderDoc.plan];
              if(eventType==='PAYMENT.CAPTURE.COMPLETED'){
                const cur=resource.amount?.currency_code,val=resource.amount?.value;
                if(cur==='USD'&&val===plan.usd&&orderDoc.status!=='paid'){
                  const now=Date.now();
                  const expiresAt=(Number(orderDoc.createdAt)||now)+plan.days*86400000;
                  await fsSet(env,'orders/'+encodeURIComponent(orderId),{...orderDoc,status:'paid',captureId:String(resource.id||''),paidAt:now});
                  if(orderDoc.uid){
                    await fsSet(env,'entitlements/'+encodeURIComponent(orderDoc.uid+'_'+assets.kind),{
                      uid:orderDoc.uid,email:orderDoc.email||'',kind:assets.kind,plan:orderDoc.plan,planName:plan.name,
                      orderId,provider:'paypal',status:'active',expiresAt,updatedAt:now
                    });
                  }
                }
              }else if(eventType==='PAYMENT.CAPTURE.REFUNDED'||eventType==='PAYMENT.CAPTURE.REVERSED'){
                const now=Date.now();
                await fsSet(env,'orders/'+encodeURIComponent(orderId),{...orderDoc,status:'refunded',refundedAt:now});
                if(orderDoc.uid){
                  await fsSet(env,'entitlements/'+encodeURIComponent(orderDoc.uid+'_'+assets.kind),{
                    uid:orderDoc.uid,email:orderDoc.email||'',kind:assets.kind,plan:orderDoc.plan,planName:plan.name,
                    orderId,provider:'paypal',status:'refunded',expiresAt:0,updatedAt:now
                  });
                }
              }
            }
          }
          if(ready.firestore){
            const created=await fsCreateUnique(env,'webhook_events',eventId,{
              eventId,eventType,orderId,service:assets.kind,processedAt:Date.now()
            });
            if(!created)return json({received:true,duplicate:true});
          }
          return json({received:true,duplicate:false,eventType});
        }

        /* ---------- Config (GET) ---------- */
        if(path==='/api/config'){
          const c=cookies(req);
          const user=await verify(c.yahak_session,env);
          const receipt=await verify(c.yahak_receipt,env);
          const entitlement=await resolveEntitlement(user,receipt,assets.kind,env,ready);
          return json({
            service:assets.name,
            firebase:ready.firebase,
            payments:{toss:ready.toss,paypal:ready.paypal},
            user:user?{uid:user.uid,email:user.email}:null,
            entitlement
          });
        }

        /* ---------- Authenticated / Mutating APIs (POST + Origin Check) ---------- */
        if(path.startsWith('/api/')){
          if(req.method!=='POST')return json({error:'지원하지 않는 요청입니다.'},405);
          if(req.headers.get('origin')!==url.origin)throw new HttpError('이 사이트에서 시작한 요청만 사용할 수 있습니다.',403);

          if(path==='/api/auth/logout'){
            return json({ok:true},200,{'set-cookie':[cookie('yahak_session','',0,req),cookie('yahak_order','',0,req)]});
          }

          const body=await input(req);

          if(path==='/api/auth/signup'||path==='/api/auth/login'){
            if(!ready.firebaseAuth)throw new HttpError('Firebase 인증 설정이 아직 완료되지 않았습니다.',503);
            const email=String(body.email||'').trim().toLowerCase();
            const password=String(body.password||'');
            if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>160)throw new HttpError('올바른 이메일을 입력해 주세요.');
            if(password.length<6||password.length>128)throw new HttpError('비밀번호는 6자 이상 입력해 주세요.');
            const mode=path.endsWith('/signup')?'signup':'login';
            const account=await firebaseAuthRequest(mode,email,password,env);
            const session={uid:account.uid,email:account.email,expires:Date.now()+7*86400000};
            if(ready.firestore){
              await fsSet(env,'users/'+encodeURIComponent(account.uid),{uid:account.uid,email:account.email,lastLoginAt:Date.now(),service:assets.kind});
            }
            const entitlement=await resolveEntitlement(session,null,assets.kind,env,ready);
            return json({user:{uid:account.uid,email:account.email},entitlement},200,{
              'set-cookie':cookie('yahak_session',await sign(session,env),7*86400,req)
            });
          }

          if(path==='/api/orders'){
            if(!Object.hasOwn(PLANS,body.plan)||!['toss','paypal'].includes(body.provider))throw new HttpError('올바른 상품과 결제수단을 선택해 주세요.');
            if(!ready[body.provider])throw new HttpError('선택한 결제수단의 테스트 키를 먼저 설정해 주세요.',503);
            const c=cookies(req);
            const user=await verify(c.yahak_session,env);
            if(ready.firebase&&!user)throw new HttpError('결제 이용권을 계정에 안전하게 저장하려면 먼저 로그인해 주세요.',401);
            const plan=PLANS[body.plan],issued=Date.now();
            const order={
              id:'yh_'+crypto.randomUUID().replaceAll('-',''),
              kind:assets.kind,
              plan:body.plan,
              provider:body.provider,
              uid:user?.uid||null,
              email:user?.email||null,
              issued,
              expires:issued+60*60*1000
            };
            let response;
            if(body.provider==='toss'){
              response={orderId:order.id,orderName:assets.name+' '+plan.name,amount:plan.krw,clientKey:env.TOSS_CLIENT_KEY,customerKey:user?.uid||crypto.randomUUID()};
            }else{
              const result=await paypalRequest('/v2/checkout/orders',env,'POST',{
                intent:'CAPTURE',
                purchase_units:[{
                  reference_id:order.id,
                  custom_id:order.id,
                  description:assets.name+' '+plan.name,
                  amount:{currency_code:'USD',value:plan.usd}
                }],
                payment_source:{paypal:{experience_context:{
                  user_action:'PAY_NOW',
                  return_url:url.origin+'/payment/success',
                  cancel_url:url.origin+'/payment/fail',
                  shipping_preference:'NO_SHIPPING'
                }}}
              },order.id);
              if(!result.ok||!result.value.id)throw new HttpError('페이팔 주문을 만들지 못했습니다.',502);
              const approve=result.value.links?.find(x=>x.rel==='payer-action'||x.rel==='approve')?.href;
              if(!approve||new URL(approve).hostname!=='www.sandbox.paypal.com')throw new HttpError('페이팔 샌드박스 주소를 확인할 수 없습니다.',502);
              order.providerOrder=result.value.id;
              response={orderId:order.id,approvalUrl:approve};
            }
            if(ready.firestore){
              await fsSet(env,'orders/'+encodeURIComponent(order.id),{
                orderId:order.id,
                uid:order.uid||'',
                email:order.email||'',
                kind:assets.kind,
                plan:order.plan,
                provider:order.provider,
                amount:order.provider==='toss'?plan.krw:plan.usd,
                currency:order.provider==='toss'?'KRW':'USD',
                status:'pending',
                providerOrderId:order.providerOrder||'',
                createdAt:issued
              });
            }
            return json(response,200,{'set-cookie':cookie('yahak_order',await sign(order,env),3600,req)});
          }

          if(path==='/api/payments/confirm'){
            const c=cookies(req);
            const order=await verify(c.yahak_order,env);
            const user=await verify(c.yahak_session,env);
            if(!order||order.kind!==assets.kind||order.provider!==body.provider||!Object.hasOwn(PLANS,order.plan)){
              throw new HttpError('주문 정보가 만료되었거나 일치하지 않습니다. 같은 브라우저에서 다시 시작해 주세요.');
            }
            if(order.uid&&(!user||user.uid!==order.uid)){
              throw new HttpError('주문한 계정과 현재 로그인 계정이 일치하지 않습니다.',403);
            }
            if(!ready[order.provider])throw new HttpError('결제 테스트 키 설정이 필요합니다.',503);
            const plan=PLANS[order.plan];
            let captureId='';
            if(order.provider==='toss'){
              if(body.orderId!==order.id||String(body.amount)!==String(plan.krw)||typeof body.paymentKey!=='string'||body.paymentKey.length>250||body.paymentKey.length<5){
                throw new HttpError('주문번호 또는 결제금액이 일치하지 않습니다.');
              }
              const r=await fetch('https://api.tosspayments.com/v1/payments/confirm',{
                method:'POST',
                headers:{Authorization:'Basic '+btoa(env.TOSS_SECRET_KEY+':'),'Content-Type':'application/json','Idempotency-Key':order.id},
                body:JSON.stringify({paymentKey:body.paymentKey,orderId:order.id,amount:plan.krw}),
                signal:AbortSignal.timeout(20000)
              });
              let p;
              if(r.ok)p=await safeJson(r,'토스 결제 응답을 해석하지 못했습니다.');
              else p=await tossLookup(body.paymentKey,env);
              if(p.status!=='DONE'||p.orderId!==order.id||p.totalAmount!==plan.krw||p.currency!=='KRW'||p.paymentKey!==body.paymentKey){
                throw new HttpError('토스에서 결제 완료와 금액을 확인하지 못했습니다.',409);
              }
              captureId=p.paymentKey;
            }else{
              if(body.token!==order.providerOrder)throw new HttpError('페이팔 주문번호가 일치하지 않습니다.');
              let result=await paypalRequest('/v2/checkout/orders/'+encodeURIComponent(order.providerOrder)+'/capture',env,'POST',{},order.id+'-capture');
              if(!result.ok)result=await paypalRequest('/v2/checkout/orders/'+encodeURIComponent(order.providerOrder),env);
              const p=result.value,units=p.purchase_units||[],captures=units.flatMap(x=>x.payments?.captures||[]);
              if(!result.ok||p.status!=='COMPLETED'||units.length!==1||units[0].custom_id!==order.id||captures.length!==1||captures[0].status!=='COMPLETED'||captures[0].amount?.currency_code!=='USD'||captures[0].amount?.value!==plan.usd){
                throw new HttpError('페이팔에서 결제 완료와 금액을 확인하지 못했습니다.',409);
              }
              captureId=String(captures[0].id||'');
            }
            const now=Date.now();
            const expiresAt=order.issued+plan.days*86400000;
            if(ready.firestore){
              await fsSet(env,'orders/'+encodeURIComponent(order.id),{
                orderId:order.id,
                uid:order.uid||'',
                email:order.email||'',
                kind:assets.kind,
                plan:order.plan,
                provider:order.provider,
                amount:order.provider==='toss'?plan.krw:plan.usd,
                currency:order.provider==='toss'?'KRW':'USD',
                status:'paid',
                providerOrderId:order.providerOrder||'',
                captureId,
                createdAt:order.issued,
                paidAt:now
              });
              if(order.uid){
                await fsSet(env,'entitlements/'+encodeURIComponent(order.uid+'_'+assets.kind),{
                  uid:order.uid,
                  email:order.email||'',
                  kind:assets.kind,
                  plan:order.plan,
                  planName:plan.name,
                  orderId:order.id,
                  provider:order.provider,
                  status:'active',
                  expiresAt,
                  updatedAt:now
                });
              }
            }
            const receipt={kind:assets.kind,plan:order.plan,orderId:order.id,uid:order.uid||null,expires:expiresAt};
            return json({paid:true,planName:plan.name,expiresAt,savedToFirebase:Boolean(ready.firestore&&order.uid)},200,{
              'set-cookie':[
                cookie('yahak_receipt',await sign(receipt,env),plan.days*86400,req),
                cookie('yahak_order','',0,req)
              ]
            });
          }

          return json({error:'없는 API입니다.'},404);
        }

        if(req.method!=='GET'&&req.method!=='HEAD')return new Response('허용되지 않은 요청',{status:405});
        const pages={
          '/':assets.html,
          '/pricing':assets.paymentHtml,
          '/payment/success':assets.paymentHtml,
          '/payment/fail':assets.paymentHtml,
          '/style.css':assets.css,
          '/app.js':assets.js,
          '/payment.js':assets.paymentJs
        };
        if(path==='/favicon.ico')return new Response(null,{status:204});
        if(!(path in pages))return new Response('페이지를 찾을 수 없습니다.',{status:404});
        const type=path.endsWith('.css')?'text/css':path.endsWith('.js')?'text/javascript':'text/html';
        return new Response(req.method==='HEAD'?null:pages[path],{
          headers:{
            'content-type':type+';charset=utf-8',
            'cache-control':'no-store',
            'x-content-type-options':'nosniff',
            'x-frame-options':'DENY',
            'referrer-policy':'strict-origin-when-cross-origin',
            'permissions-policy':'camera=(), microphone=(), geolocation=()',
            ...(type==='text/html'?{'content-security-policy':CSP}:{})
          }
        });
      }catch(e){
        if(e instanceof HttpError)return json({error:e.message},e.status);
        console.error(JSON.stringify({event:'request_failed',name:e.name}));
        return json({error:'처리 중 문제가 생겼습니다. 잠시 후 다시 시도해 주세요.'},500);
      }
    }
  };
}


// 실제 결제는 별도 Live 자격증명과 명시적인 활성화 설정이 함께 있을 때만 사용합니다.
function paypalEnvironment(env){return env.PAYPAL_ENV==='live'&&env.PAYPAL_LIVE_ENABLED==='true'?'live':'sandbox'}
function paypalApprovalHost(env){return paypalEnvironment(env)==='live'?'www.paypal.com':'www.sandbox.paypal.com'}
function paypalApiBase(env){if(env.PAYPAL_ENV==='live'&&env.PAYPAL_LIVE_ENABLED!=='true')throw new HttpError('실결제 활성화 설정이 필요합니다.',503);return paypalEnvironment(env)==='live'?'https://api-m.paypal.com':'https://api-m.sandbox.paypal.com'}
const sandboxReadinessV2=readiness;
readiness=function(env){const base=sandboxReadinessV2(env),secure=Boolean(env.SESSION_SECRET?.length>=32),live=paypalEnvironment(env)==='live',credentials=live?Boolean(env.PAYPAL_LIVE_CLIENT_ID&&env.PAYPAL_LIVE_CLIENT_SECRET):Boolean(env.PAYPAL_CLIENT_ID&&env.PAYPAL_CLIENT_SECRET),allowed=env.PAYPAL_ENV==='sandbox'||live;return{...base,firebase:firebaseReady(env).auth,paypal:secure&&allowed&&credentials,paypalWebhook:secure&&allowed&&credentials&&Boolean(live?env.PAYPAL_LIVE_WEBHOOK_ID:env.PAYPAL_WEBHOOK_ID),paypalMode:live?'live':'sandbox'}};
paypalToken=async function(env){const live=paypalEnvironment(env)==='live',client=live?env.PAYPAL_LIVE_CLIENT_ID:env.PAYPAL_CLIENT_ID,secret=live?env.PAYPAL_LIVE_CLIENT_SECRET:env.PAYPAL_CLIENT_SECRET;if(!client||!secret)throw new HttpError('페이팔 연결 설정이 필요합니다.',503);const r=await fetch(paypalApiBase(env)+'/v1/oauth2/token',{method:'POST',headers:{Authorization:'Basic '+btoa(client+':'+secret),'Content-Type':'application/x-www-form-urlencoded'},body:'grant_type=client_credentials',signal:AbortSignal.timeout(15000)});const j=await safeJson(r,'페이팔 인증 응답을 확인하지 못했습니다.');if(!r.ok||!j.access_token)throw new HttpError('페이팔 계정 연결을 확인해 주세요.',502);return j.access_token};
paypalRequest=async function(path,env,method='GET',body,requestId){if(!/^\/v[12]\/[a-zA-Z0-9/_-]+$/.test(path))throw new HttpError('허용되지 않은 페이팔 API 경로입니다.');const token=await paypalToken(env);const r=await fetch(paypalApiBase(env)+path,{method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',...(requestId?{'PayPal-Request-Id':requestId}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(20000)});return{ok:r.ok,value:await safeJson(r,'페이팔 응답을 확인하지 못했습니다.')}};


// 통합 검사에서 생성한 임시 계정 기록만 정리할 때 사용하는 서버 전용 유틸리티입니다.
async function fsDelete(env,docPath){const token=await googleAccessToken(env);const r=await fetch(fsBase(env)+'/'+docPath,{method:'DELETE',headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(15000)});if(!r.ok&&r.status!==404)throw new HttpError('Firestore 정리에 실패했습니다.',502)}


const legacyWorker=makeWorker;

const SESSION_COOKIE='yh_session_v2',ORDER_COOKIE='yh_order_v2',AUTH_COOKIE='yh_fb_v2';
const SESSION_AGE=180*86400,AUTH_AGE=7*86400;
const securityHeaders={
  'x-content-type-options':'nosniff','x-frame-options':'DENY',
  'referrer-policy':'no-referrer','permissions-policy':'camera=(), microphone=(), geolocation=()',
  'content-security-policy':"default-src 'self'; script-src 'self' https://js.tosspayments.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' https://*.tosspayments.com; frame-src https://*.tosspayments.com; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
};

function secured(response,request){
  const headers=new Headers(response.headers);
  for(const [k,v]of Object.entries(securityHeaders))headers.set(k,v);
  if(new URL(request.url).protocol==='https:')headers.set('strict-transport-security','max-age=31536000');
  return new Response(response.body,{status:response.status,headers});
}

function reply(value,status=200,setCookies=[]){
  const headers=new Headers();
  for(const c of setCookies)headers.append('set-cookie',c);
  return json(value,status,headers);
}

async function session(req,env,kind,create=false){
  const origin=new URL(req.url).origin;
  const value=await verify(cookies(req)[SESSION_COOKIE],env);
  if(value?.purpose==='session-v2'&&value.aud===origin&&value.kind===kind&&typeof value.sid==='string'&&/^[a-f0-9-]{36}$/.test(value.sid))return{value};
  if(!create)return null;
  if(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)return null;
  const fresh={purpose:'session-v2',aud:origin,kind,sid:crypto.randomUUID(),expires:Date.now()+SESSION_AGE*1000};
  return{value:fresh,cookie:cookie(SESSION_COOKIE,await sign(fresh,env),SESSION_AGE,req)};
}

async function fbSession(req,env,kind){
  const origin=new URL(req.url).origin;
  const value=await verify(cookies(req)[AUTH_COOKIE],env);
  if(value?.purpose==='fb-auth-v2'&&value.aud===origin&&value.kind===kind&&typeof value.uid==='string'&&typeof value.email==='string')return value;
  return null;
}

function configured(env){
  const r=readiness(env);
  const hasLedger=Boolean(env.DB||(paypalEnvironment(env)!=='live'&&r.firestore));
  return{toss:Boolean(hasLedger&&r.toss),paypal:Boolean(hasLedger&&r.paypal)};
}

async function limit(req,env,kind,sid){
  if(!env.DB)return;
  const now=Math.floor(Date.now()/60000),ip=req.headers.get('cf-connecting-ip')||'local';
  const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(kind+'|'+ip)))).map(x=>x.toString(16).padStart(2,'0')).join('');
  for(const [key,max]of [['ip:'+digest,12],['session:'+kind+':'+sid,8],['hour:'+kind,300]]){
    const bucket=key.startsWith('hour:')?Math.floor(now/60):now;
    const result=await env.DB.prepare('INSERT INTO payment_limits_v2(key,bucket,hits) VALUES(?,?,1) ON CONFLICT(key,bucket) DO UPDATE SET hits=hits+1 WHERE hits<? RETURNING hits').bind(key,bucket,max).first();
    if(!result)throw new HttpError('요청이 많습니다. 잠시 후 다시 시도해 주세요.',429);
  }
  await env.DB.prepare("DELETE FROM payment_limits_v2 WHERE (key LIKE 'hour:%' AND bucket<?) OR (key NOT LIKE 'hour:%' AND bucket<?)").bind(Math.floor(now/60)-48,now-120).run();
}

async function entitlement(env,kind,owner,fbUser){
  const fb=firebaseReady(env);
  if(fbUser&&fb.db){
    const doc=await fsGet(env,'entitlements/'+encodeURIComponent(fbUser.uid+'_'+kind));
    if(doc&&doc.status==='active'&&Number(doc.expiresAt)>Date.now()){
      return{plan:doc.plan,planName:doc.planName||PLANS[doc.plan]?.name||doc.plan,expiresAt:Number(doc.expiresAt),source:'firebase'};
    }
    if(doc&&doc.status==='refunded')return null;
  }
  if(!env.DB)return null;
  const row=await env.DB.prepare("SELECT plan,access_expires FROM payment_orders_v2 WHERE service=? AND owner=? AND status='paid' AND access_expires>? ORDER BY access_expires DESC LIMIT 1").bind(kind,owner,Date.now()).first();
  return row?{plan:row.plan,planName:PLANS[row.plan]?.name||row.plan,expiresAt:row.access_expires,source:'d1'}:null;
}

async function ownedOrder(env,id,kind,owner){
  if(!env.DB)return null;
  return env.DB.prepare('SELECT * FROM payment_orders_v2 WHERE id=? AND service=? AND owner=?').bind(id,kind,owner).first();
}

function paidResponse(order,req,savedToFirebase=false){
  return reply({paid:true,planName:PLANS[order.plan].name,expiresAt:order.access_expires,savedToFirebase},200,[
    cookie(ORDER_COOKIE,'',0,req),
    cookie('yahak_order','',0,req),
    cookie('yahak_receipt','',0,req)
  ]);
}

function makeSecureWorker(assets){
  const legacy=legacyWorker(assets);
  return{
    async fetch(req,env={},ctx){
      let response;
      try{
        const url=new URL(req.url),path=url.pathname;
        const r=readiness(env);

        if(path.startsWith('/assets/')){
          if(req.method!=='GET'&&req.method!=='HEAD')return secured(new Response(null,{status:405}),req);
          response=env.ASSETS?await env.ASSETS.fetch(new Request(new URL(path.slice(7)+url.search,url.origin),req)):new Response('파일이 없습니다.',{status:404});
          return secured(response,req);
        }

        if(path==='/health')return secured(reply({ok:true,service:assets.kind,version:2,firebase:r.firebase,paypal:configured(env).paypal}),req);

        /* ---------- PayPal Sandbox Webhook (server-to-server, verified by PayPal API) ---------- */
        if(path==='/api/webhooks/paypal'){
          if(req.method!=='POST')throw new HttpError('POST 요청만 허용합니다.',405);
          if(!r.paypalWebhook)throw new HttpError('페이팔 웹훅 설정이 필요합니다.',503);
          const raw=await readTextLimited(req,65536);
          let event;
          try{event=JSON.parse(raw)}catch{throw new HttpError('올바른 웹훅 JSON이 아닙니다.',400)}
          const authAlgo=req.headers.get('paypal-auth-algo');
          const certUrl=req.headers.get('paypal-cert-url');
          const transmissionId=req.headers.get('paypal-transmission-id');
          const transmissionSig=req.headers.get('paypal-transmission-sig');
          const transmissionTime=req.headers.get('paypal-transmission-time');
          if(!authAlgo||!certUrl||!transmissionId||!transmissionSig||!transmissionTime||!event?.id){
            throw new HttpError('페이팔 웹훅 서명 헤더가 누락되었습니다.',401);
          }
          let certificate;try{certificate=new URL(certUrl)}catch{throw new HttpError('웹훅 인증서 주소가 올바르지 않습니다.',401)}
          if(certificate.protocol!=='https:'||!['api.paypal.com','api-m.paypal.com','api.sandbox.paypal.com','api-m.sandbox.paypal.com'].includes(certificate.hostname)||certificate.username||certificate.password)throw new HttpError('허용되지 않은 웹훅 인증서 주소입니다.',401);
          const verifyRes=await paypalRequest('/v1/notifications/verify-webhook-signature',env,'POST',{
            auth_algo:authAlgo,
            cert_url:certUrl,
            transmission_id:transmissionId,
            transmission_sig:transmissionSig,
            transmission_time:transmissionTime,
            webhook_id:paypalEnvironment(env)==='live'?env.PAYPAL_LIVE_WEBHOOK_ID:env.PAYPAL_WEBHOOK_ID,
            webhook_event:event
          });
          if(!verifyRes.ok||verifyRes.value?.verification_status!=='SUCCESS'){
            throw new HttpError('페이팔 웹훅 서명 검증에 실패했습니다.',401);
          }
          const eventId=String(event.id).replace(/[^A-Za-z0-9_-]/g,'').slice(0,120);
          if(!eventId)throw new HttpError('유효하지 않은 웹훅 이벤트 ID입니다.',400);
          if(r.firestore){
            const existing=await fsGet(env,'webhook_events/'+encodeURIComponent(eventId));
            if(existing)return secured(reply({received:true,duplicate:true}),req);
          }
          const eventType=String(event.event_type||'');
          const resource=event.resource||{};
          let orderId=String(resource.custom_id||'');
          // 실제 환불 이벤트에는 custom_id가 없을 수 있어 캡처 번호로 원 주문을 찾습니다.
          if(!orderId&&env.DB){
            let captureId=String(resource.supplementary_data?.related_ids?.capture_id||'');
            if(!captureId){for(const link of resource.links||[]){if(link.rel!=='up')continue;try{const up=new URL(link.href);if(up.protocol==='https:'&&['api.paypal.com','api-m.paypal.com','api.sandbox.paypal.com','api-m.sandbox.paypal.com'].includes(up.hostname))captureId=up.pathname.match(/^\/v2\/payments\/captures\/([A-Za-z0-9_-]+)$/)?.[1]||''}catch{}}}
            const providerOrder=String(resource.supplementary_data?.related_ids?.order_id||'');
            const match=captureId?await env.DB.prepare('SELECT id FROM payment_orders_v2 WHERE payment_ref=? AND service=? AND provider=?').bind('paypal:'+captureId,assets.kind,'paypal').first():providerOrder?await env.DB.prepare('SELECT id FROM payment_orders_v2 WHERE provider_order=? AND service=? AND provider=?').bind(providerOrder,assets.kind,'paypal').first():null;
            if(match)orderId=match.id;
          }
          if(orderId&&/^yh2?_[a-f0-9]{16,64}$/i.test(orderId)){
            const now=Date.now();
            const d1Order=env.DB?await env.DB.prepare('SELECT * FROM payment_orders_v2 WHERE id=? AND service=? AND provider=?').bind(orderId,assets.kind,'paypal').first():null;
            const fsOrder=r.firestore?await fsGet(env,'orders/'+encodeURIComponent(orderId)):null;
            const planId=d1Order?.plan||fsOrder?.plan;
            if(planId&&Object.hasOwn(PLANS,planId)){
              const plan=PLANS[planId];
              if(eventType==='PAYMENT.CAPTURE.COMPLETED'){
                if(d1Order?.status==='revoked'||fsOrder?.status==='refunded')return secured(reply({received:true,ignored:'terminal_order'}),req);
                const cur=resource.amount?.currency_code,val=resource.amount?.value;
                if(cur==='USD'&&val===plan.usd){
                  const issued=Number(d1Order?.issued||fsOrder?.createdAt||now);
                  const expiresAt=issued+plan.days*86400000;
                  const capId=String(resource.id||'');
                  if(env.DB&&d1Order&&d1Order.status!=='paid'){
                    await env.DB.prepare("UPDATE payment_orders_v2 SET status='paid',payment_ref=?,paid_at=?,access_expires=? WHERE id=? AND status='pending'").bind('paypal:'+capId,now,expiresAt,orderId).run();
                  }
                  if(r.firestore&&fsOrder&&fsOrder.status!=='paid'){
                    await fsSet(env,'orders/'+encodeURIComponent(orderId),{...fsOrder,status:'paid',captureId:capId,paidAt:now});
                    if(fsOrder.uid){
                      await fsSet(env,'entitlements/'+encodeURIComponent(fsOrder.uid+'_'+assets.kind),{
                        uid:fsOrder.uid,email:fsOrder.email||'',kind:assets.kind,plan:planId,planName:plan.name,
                        orderId,provider:'paypal',status:'active',expiresAt,updatedAt:now
                      });
                    }
                  }
                }
              }else if(eventType==='PAYMENT.CAPTURE.REFUNDED'||eventType==='PAYMENT.CAPTURE.REVERSED'){
                if(env.DB&&d1Order){
                  await env.DB.prepare("UPDATE payment_orders_v2 SET status='revoked' WHERE id=?").bind(orderId).run();
                }
                if(r.firestore&&fsOrder){
                  await fsSet(env,'orders/'+encodeURIComponent(orderId),{...fsOrder,status:'refunded',refundedAt:now});
                  if(fsOrder.uid){
                    const existingEntitlement=await fsGet(env,'entitlements/'+encodeURIComponent(fsOrder.uid+'_'+assets.kind));
                    if(!existingEntitlement||existingEntitlement.orderId===orderId)await fsSet(env,'entitlements/'+encodeURIComponent(fsOrder.uid+'_'+assets.kind),{
                      uid:fsOrder.uid,email:fsOrder.email||'',kind:assets.kind,plan:planId,planName:plan.name,
                      orderId,provider:'paypal',status:'refunded',expiresAt:0,updatedAt:now
                    });
                  }
                }
              }
            }
          }
          if(r.firestore){
            const created=await fsCreateUnique(env,'webhook_events',eventId,{eventId,eventType,orderId,service:assets.kind,processedAt:Date.now()});
            if(!created)return secured(reply({received:true,duplicate:true}),req);
          }
          return secured(reply({received:true,duplicate:false,eventType}),req);
        }

        if(path==='/api/config'){
          if(req.method!=='GET')throw new HttpError('GET 요청만 허용합니다.',405);
          const s=await session(req,env,assets.kind,true);
          const fbUser=await fbSession(req,env,assets.kind);
          const owner=fbUser?'uid:'+fbUser.uid:s?.value.sid;
          const ent=owner?await entitlement(env,assets.kind,owner,fbUser):null;
          response=reply({
            service:assets.name,
            firebase:r.firebase,
            payments:configured(env),
            paypalMode:paypalEnvironment(env),
            firebaseStorage:r.firestore,
            user:fbUser?{uid:fbUser.uid,email:fbUser.email}:null,
            entitlement:ent
          },200,s?.cookie?[s.cookie]:[]);
          return secured(response,req);
        }

        if(!path.startsWith('/api/'))return secured(await legacy.fetch(req,env),req);

        if(req.method!=='POST')throw new HttpError('POST 요청만 허용합니다.',405);
        if(req.headers.get('origin')!==url.origin)throw new HttpError('이 사이트에서 시작한 요청만 허용합니다.',403);
        if(!req.headers.get('content-type')?.toLowerCase().startsWith('application/json'))throw new HttpError('JSON 요청이 필요합니다.',415);

        /* ---------- Firebase Auth Endpoints ---------- */
        if(path==='/api/auth/logout'){
          return secured(reply({ok:true},200,[cookie(AUTH_COOKIE,'',0,req),cookie(ORDER_COOKIE,'',0,req)]),req);
        }

        if(path==='/api/auth/signup'||path==='/api/auth/login'){
          if(!r.firebaseAuth)throw new HttpError('Firebase 인증 설정이 아직 완료되지 않았습니다.',503);
          const authSession=await session(req,env,assets.kind,true);
          await limit(req,env,'auth:'+assets.kind,authSession?.value.sid||'anonymous');
          const body=await input(req);
          if(!body||Array.isArray(body)||typeof body!=='object')throw new HttpError('요청 형식을 확인해 주세요.');
          const email=String(body.email||'').trim().toLowerCase();
          const password=String(body.password||'');
          if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>160)throw new HttpError('올바른 이메일을 입력해 주세요.');
          if(password.length<6||password.length>128)throw new HttpError('비밀번호는 6자 이상 입력해 주세요.');
          const mode=path.endsWith('/signup')?'signup':'login';
          const account=await firebaseAuthRequest(mode,email,password,env);
          const fbTok={purpose:'fb-auth-v2',aud:url.origin,kind:assets.kind,uid:account.uid,email:account.email,expires:Date.now()+AUTH_AGE*1000};
          if(r.firestore){
            await fsSet(env,'users/'+encodeURIComponent(account.uid),{uid:account.uid,email:account.email,lastLoginAt:Date.now(),service:assets.kind});
          }
          const ent=await entitlement(env,assets.kind,'uid:'+account.uid,fbTok);
          return secured(reply({user:{uid:account.uid,email:account.email},entitlement:ent},200,[cookie(AUTH_COOKIE,await sign(fbTok,env),AUTH_AGE,req)]),req);
        }

        if(!['/api/orders','/api/payments/confirm'].includes(path))throw new HttpError('없는 API입니다.',404);
        const s=await session(req,env,assets.kind);
        if(!s)throw new HttpError('결제 페이지를 새로 열어 세션을 시작해 주세요.',401);
        await limit(req,env,assets.kind,s.value.sid);
        const body=await input(req);
        if(!body||Array.isArray(body)||typeof body!=='object')throw new HttpError('요청 형식을 확인해 주세요.');

        const fbUser=await fbSession(req,env,assets.kind);
        const owner=fbUser?'uid:'+fbUser.uid:s.value.sid;

        if(path==='/api/orders'){
          if(!Object.hasOwn(PLANS,body.plan)||!['toss','paypal'].includes(body.provider))throw new HttpError('상품과 결제수단을 확인해 주세요.');
          if(!configured(env)[body.provider])throw new HttpError('결제 테스트 키 연결을 기다리고 있습니다.',503);
          if(r.firebase&&!fbUser)throw new HttpError('결제 이용권을 계정에 안전하게 저장하려면 먼저 로그인해 주세요.',401);
          const plan=PLANS[body.plan],issued=Date.now();
          const order={
            id:'yh2_'+crypto.randomUUID().replaceAll('-',''),
            purpose:'order-v2',
            aud:url.origin,
            kind:assets.kind,
            sid:s.value.sid,
            owner,
            uid:fbUser?.uid||null,
            email:fbUser?.email||null,
            provider:body.provider,
            plan:body.plan,
            issued,
            expires:issued+3600000
          };
          if(env.DB){
            await env.DB.prepare("INSERT INTO payment_orders_v2(id,service,owner,provider,plan,status,issued,expires) VALUES(?,?,?,?,?,'created',?,?)").bind(order.id,order.kind,owner,order.provider,order.plan,issued,order.expires).run();
          }
          let payload;
          if(order.provider==='toss'){
            payload={orderId:order.id,orderName:assets.name+' '+plan.name,amount:plan.krw,clientKey:env.TOSS_CLIENT_KEY,customerKey:fbUser?.uid||s.value.sid};
          }else{
            const result=await paypalRequest('/v2/checkout/orders',env,'POST',{
              intent:'CAPTURE',
              purchase_units:[{reference_id:order.id,custom_id:order.id,description:assets.name+' '+plan.name,amount:{currency_code:'USD',value:plan.usd}}],
              payment_source:{paypal:{experience_context:{user_action:'PAY_NOW',return_url:url.origin+'/payment/success',cancel_url:url.origin+'/payment/fail',shipping_preference:'NO_SHIPPING'}}}
            },order.id);
            if(!result.ok||typeof result.value.id!=='string')throw new HttpError('페이팔 주문을 만들지 못했습니다.',502);
            const href=result.value.links?.find(x=>['payer-action','approve'].includes(x.rel))?.href;
            let approve;
            try{approve=new URL(href)}catch{throw new HttpError('페이팔 주소를 확인할 수 없습니다.',502)}
            if(approve.protocol!=='https:'||approve.hostname!==paypalApprovalHost(env)||approve.username||approve.password)throw new HttpError('설정한 페이팔 결제 환경의 주소가 아닙니다.',502);
            order.providerOrder=result.value.id;
            if(env.DB){
              await env.DB.prepare('UPDATE payment_orders_v2 SET provider_order=? WHERE id=?').bind(order.providerOrder,order.id).run();
            }
            payload={orderId:order.id,approvalUrl:approve.href};
          }
          if(env.DB){
            await env.DB.prepare("UPDATE payment_orders_v2 SET status='pending' WHERE id=? AND status='created'").bind(order.id).run();
          }
          if(r.firestore){
            await fsSet(env,'orders/'+encodeURIComponent(order.id),{
              orderId:order.id,uid:order.uid||'',email:order.email||'',kind:order.kind,plan:order.plan,
              provider:order.provider,amount:order.provider==='toss'?plan.krw:plan.usd,
              currency:order.provider==='toss'?'KRW':'USD',status:'pending',
              providerOrderId:order.providerOrder||'',createdAt:issued
            });
          }
          response=reply(payload,200,[cookie(ORDER_COOKIE,await sign(order,env),3600,req)]);
          return secured(response,req);
        }

        if(!['toss','paypal'].includes(body.provider))throw new HttpError('결제수단을 확인해 주세요.');
        let row=null;
        if(env.DB){
          if(body.provider==='toss'&&typeof body.orderId==='string')row=await ownedOrder(env,body.orderId,assets.kind,owner);
          if(body.provider==='paypal'&&typeof body.token==='string')row=await env.DB.prepare('SELECT * FROM payment_orders_v2 WHERE provider_order=? AND service=? AND owner=?').bind(body.token,assets.kind,owner).first();
          if(row?.status==='paid')return secured(paidResponse(row,req,Boolean(r.firestore&&fbUser)),req);
        }

        const order=await verify(cookies(req)[ORDER_COOKIE],env);
        if(!order||order.purpose!=='order-v2'||order.aud!==url.origin||order.kind!==assets.kind||order.sid!==s.value.sid||order.provider!==body.provider||!Object.hasOwn(PLANS,order.plan)){
          throw new HttpError('주문 정보가 만료되었거나 일치하지 않습니다.');
        }
        if(order.uid&&(!fbUser||fbUser.uid!==order.uid)){
          throw new HttpError('주문한 계정과 현재 로그인 계정이 일치하지 않습니다.',403);
        }
        if(env.DB){
          row=await ownedOrder(env,order.id,assets.kind,owner);
          if(!row||row.status!=='pending'||row.expires<Date.now()||row.provider!==order.provider||row.plan!==order.plan){
            throw new HttpError('승인 가능한 주문이 아닙니다.',409);
          }
        }
        if(!configured(env)[order.provider])throw new HttpError('결제 테스트 키 설정이 필요합니다.',503);
        const plan=PLANS[order.plan];
        let paymentRef;
        if(order.provider==='toss'){
          if(body.orderId!==order.id||String(body.amount)!==String(plan.krw)||typeof body.paymentKey!=='string'||body.paymentKey.length<5||body.paymentKey.length>250){
            throw new HttpError('주문번호 또는 결제금액이 일치하지 않습니다.');
          }
          let p;
          try{
            const resp=await fetch('https://api.tosspayments.com/v1/payments/confirm',{
              method:'POST',
              headers:{Authorization:'Basic '+btoa(env.TOSS_SECRET_KEY+':'),'Content-Type':'application/json','Idempotency-Key':order.id},
              body:JSON.stringify({paymentKey:body.paymentKey,orderId:order.id,amount:plan.krw}),
              signal:AbortSignal.timeout(20000)
            });
            p=resp.ok?await safeJson(resp,'결제 응답을 읽을 수 없습니다.'):await tossLookup(body.paymentKey,env);
          }catch{
            throw new HttpError('결제 확인 연결이 끊겼습니다. 같은 주문으로 다시 확인해 주세요.',502);
          }
          if(p.status!=='DONE'||p.orderId!==order.id||p.totalAmount!==plan.krw||p.currency!=='KRW'||p.paymentKey!==body.paymentKey){
            throw new HttpError('결제 완료와 금액을 확인하지 못했습니다.',409);
          }
          paymentRef=p.paymentKey;
        }else{
          const expectedProviderOrder=row?.provider_order||order.providerOrder;
          if(body.token!==expectedProviderOrder||order.providerOrder!==expectedProviderOrder){
            throw new HttpError('페이팔 주문번호가 일치하지 않습니다.');
          }
          let result=await paypalRequest('/v2/checkout/orders/'+encodeURIComponent(expectedProviderOrder)+'/capture',env,'POST',{},order.id+'-capture');
          if(!result.ok)result=await paypalRequest('/v2/checkout/orders/'+encodeURIComponent(expectedProviderOrder),env);
          const p=result.value,units=p.purchase_units||[],captures=units.flatMap(x=>x.payments?.captures||[]);
          if(!result.ok||p.status!=='COMPLETED'||units.length!==1||units[0].custom_id!==order.id||captures.length!==1||captures[0].status!=='COMPLETED'||captures[0].amount?.currency_code!=='USD'||captures[0].amount?.value!==plan.usd||typeof captures[0].id!=='string'){
            throw new HttpError('페이팔 승인금액을 확인하지 못했습니다.',409);
          }
          paymentRef=captures[0].id;
        }
        const now=Date.now();
        const expires=(row?.issued||order.issued)+plan.days*86400000;
        let paid=row?{...row,access_expires:expires}:{plan:order.plan,access_expires:expires};
        if(env.DB){
          await env.DB.prepare("UPDATE payment_orders_v2 SET status='paid',payment_ref=?,paid_at=?,access_expires=? WHERE id=? AND owner=? AND status='pending'").bind(order.provider+':'+paymentRef,now,expires,order.id,owner).run();
          paid=await ownedOrder(env,order.id,assets.kind,owner);
          if(paid?.status!=='paid')throw new HttpError('주문 저장 상태를 다시 확인해 주세요.',409);
        }
        if(r.firestore){
          await fsSet(env,'orders/'+encodeURIComponent(order.id),{
            orderId:order.id,uid:order.uid||'',email:order.email||'',kind:order.kind,plan:order.plan,
            provider:order.provider,amount:order.provider==='toss'?plan.krw:plan.usd,
            currency:order.provider==='toss'?'KRW':'USD',status:'paid',
            providerOrderId:order.providerOrder||'',captureId:paymentRef,createdAt:row?.issued||order.issued,paidAt:now
          });
          if(order.uid){
            await fsSet(env,'entitlements/'+encodeURIComponent(order.uid+'_'+assets.kind),{
              uid:order.uid,email:order.email||'',kind:assets.kind,plan:order.plan,planName:plan.name,
              orderId:order.id,provider:order.provider,status:'active',expiresAt:expires,updatedAt:now
            });
          }
        }
        return secured(paidResponse(paid,req,Boolean(r.firestore&&order.uid)),req);
      }catch(e){
        if(e instanceof HttpError)return secured(reply({error:e.message},e.status),req);
        console.error(JSON.stringify({event:'secure_request_failed',name:e.name}));
        return secured(reply({error:'처리 중 문제가 생겼습니다. 잠시 후 다시 시도해 주세요.'},500),req);
      }
    }
  };
}

export default makeSecureWorker({"kind":"video","name":"영상작업실","html":"<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"description\" content=\"대본부터 짧은 클립까지, 크리에이터의 다음 작업실\"><meta name=\"theme-color\" content=\"#1d1b22\"><title>영상작업실 · 대본부터 짧은 클립까지, 크리에이터의 다음 작업실</title><link rel=\"stylesheet\" href=\"/style.css\"></head><body class=\"video-app\"><header><a class=\"brand\" href=\"/\"><span class=\"mark\">▷</span>영상작업실</a><nav><a href=\"/\" class=\"active\">작업실</a><button id=\"historyBtn\" class=\"icon-btn\" >내 작업함</button><a href=\"/pricing\" class=\"\">요금 · 결제</a><a class=\"sibling\" href=\"https://yahak-seonwork.bbory76.workers.dev\">선작업실 ↗</a><button id=\"authBtn\" class=\"icon-btn\">로그인</button><span class=\"pill\" id=\"accountState\">무료 작업실</span></nav></header><main><section class=\"intro\"><div><p class=\"eyebrow\">영상작업실 · 이야기가 자라는 곳</p><h1>한 편의 영상,<br><em>더 많은 가능성.</em></h1><p>대본을 다듬고, 짧은 클립을 만들고.<br>다음 이야기에 집중할 수 있도록.</p></div><div class=\"hero-note\"><strong>당신의 다음 콘텐츠를 위해</strong><p>업로드 문구 · 영상 클립 · 콘텐츠 캘린더</p></div></section>\n<div class=\"tabs\" id=\"mainTabs\"><button class=\"active\" data-tab=\"optimize\">업로드 문구 만들기</button><button data-tab=\"clips\">영상 클립 만들기</button><button data-tab=\"calendar\">콘텐츠 캘린더</button></div>\n<section id=\"optimizeView\" class=\"workspace\"><aside class=\"panel\"><div class=\"section-label\"><h2>영상 이야기</h2><span class=\"tag\">대본 분석</span></div><label for=\"topic\">영상 주제</label><input id=\"topic\" maxlength=\"100\" value=\"퇴근 후 30분, 나만의 콘텐츠 만들기\" placeholder=\"이 영상은 어떤 이야기인가요?\"><label for=\"audience\">누구를 위한 영상인가요?</label><input id=\"audience\" maxlength=\"100\" value=\"콘텐츠 제작을 시작하는 직장인\"><label for=\"tone\">채널의 말투</label><select id=\"tone\"><option value=\"friendly\">친근하고 편안하게</option><option value=\"expert\">차분하고 전문적으로</option><option value=\"bold\">짧고 눈에 띄게</option></select><label for=\"transcript\">대본 또는 자막</label><textarea id=\"transcript\" rows=\"12\" maxlength=\"60000\" placeholder=\"영상 대본을 붙여 넣으세요. 시간이 있는 자막은 챕터와 클립 구간도 분석합니다.\"></textarea><label class=\"upload\" style=\"padding:12px\"><strong>자막 파일 불러오기</strong><small>TXT · SRT · VTT / 최대 1MB</small><input id=\"transcriptFile\" type=\"file\" accept=\".txt,.srt,.vtt\"></label><button id=\"generateBtn\" class=\"btn primary full\" style=\"margin-top:16px\">업로드 문구 만들기 ↗</button><button id=\"exampleBtn\" class=\"icon-btn full\" style=\"margin-top:9px\">예시 대본 불러오기</button><p class=\"muted small\" style=\"margin-top:14px\">대본의 핵심 문장과 키워드로 초안을 만듭니다. 게시하기 전에 내용을 확인해 주세요.</p></aside><div><div class=\"row between\" style=\"margin:0 0 16px\"><div><span class=\"dot\"></span><span style=\"font-size:13px\">업로드 준비 보드</span><p id=\"analysisMeta\" class=\"muted small\" style=\"margin-top:5px\">대본을 분석해 초안을 준비했습니다.</p></div><div class=\"row\"><button id=\"saveVideoWork\" class=\"icon-btn\">작업 저장</button><button id=\"exportAll\" class=\"btn\">전체 내려받기 ↓</button></div></div><div class=\"results\"><article class=\"result wide\"><div class=\"row between\"><h3>제목 제안</h3><span class=\"tag\">5가지 방향</span></div><div id=\"titleResults\" class=\"titles\"></div></article><article class=\"result\"><div class=\"row between\"><h3>영상 설명</h3><button class=\"icon-btn\" data-copy=\"description\">복사</button></div><pre id=\"descriptionResult\"></pre></article><article class=\"result\"><div class=\"row between\"><h3>키워드 · 해시태그</h3><button class=\"icon-btn\" data-copy=\"tags\">복사</button></div><pre id=\"tagsResult\"></pre><div class=\"divider\"></div><h3>썸네일 한 줄</h3><pre id=\"thumbnailResult\"></pre></article><article class=\"result\"><div class=\"row between\"><h3>챕터</h3><button class=\"icon-btn\" data-copy=\"chapters\">복사</button></div><pre id=\"chaptersResult\"></pre></article><article class=\"result\"><div class=\"row between\"><h3>짧은 게시글</h3><button class=\"icon-btn\" data-copy=\"social\">복사</button></div><pre id=\"socialResult\"></pre></article><article class=\"result wide\"><h3>클립으로 만들 만한 구간</h3><div id=\"clipSuggestions\"></div></article></div></div></section>\n<section id=\"clipsView\" class=\"hidden\"><div class=\"workspace\"><aside class=\"panel\"><h2>짧은 클립 편집</h2><label class=\"upload\"><strong>＋ 내 영상 불러오기</strong><small>MP4 · WEBM / 최대 500MB</small><input id=\"videoInput\" type=\"file\" accept=\"video/mp4,video/webm\"></label><label for=\"clipStart\">시작 (초)</label><input id=\"clipStart\" type=\"number\" min=\"0\" step=\"0.1\" value=\"0\"><button id=\"setStart\" class=\"icon-btn\" style=\"margin-top:7px\">현재 위치를 시작으로</button><label for=\"clipEnd\">끝 (초)</label><input id=\"clipEnd\" type=\"number\" min=\"1\" step=\"0.1\" value=\"15\"><button id=\"setEnd\" class=\"icon-btn\" style=\"margin-top:7px\">현재 위치를 끝으로</button><label for=\"aspect\">출력 비율</label><select id=\"aspect\"><option value=\"9:16\">세로 9:16</option><option value=\"1:1\">정사각 1:1</option><option value=\"16:9\">가로 16:9</option></select><label for=\"clipCaption\">화면 자막</label><input id=\"clipCaption\" maxlength=\"70\" placeholder=\"영상 아래에 넣을 한 줄\"><div class=\"spacer\"></div><button id=\"previewClip\" class=\"btn full\">선택 구간 재생</button><button id=\"exportClip\" class=\"btn primary full\" style=\"margin-top:10px\">WEBM 클립 만들기 ↓</button><button id=\"cancelClip\" class=\"btn full hidden\" style=\"margin-top:10px\">내보내기 중단</button><p class=\"muted small\" style=\"margin-top:14px\">선택한 길이만큼 재생하며 파일을 만듭니다. 최대 90초, 중앙 크롭 방식입니다. 이 탭을 열어 두세요.</p></aside><section class=\"panel\"><video id=\"videoPlayer\" controls playsinline preload=\"metadata\"></video><p id=\"videoInfo\" class=\"muted\" style=\"margin:15px 0\">영상을 불러오면 이곳에서 확인할 수 있습니다.</p><div id=\"clipStatus\" class=\"status\">원본 영상은 서버로 전송되지 않습니다.</div><canvas id=\"clipCanvas\" class=\"hidden\"></canvas></section></div></section>\n<section id=\"calendarView\" class=\"hidden\"><div class=\"workspace\"><aside class=\"panel\"><h2>게시할 이야기를 모아 두세요</h2><label for=\"scheduleTitle\">콘텐츠 제목</label><input id=\"scheduleTitle\" maxlength=\"150\"><label for=\"scheduleDate\">게시 예정일</label><input id=\"scheduleDate\" type=\"date\"><label for=\"schedulePlatform\">채널</label><select id=\"schedulePlatform\"><option>유튜브</option><option>유튜브 쇼츠</option><option>인스타그램</option><option>블로그</option><option>스레드</option></select><button id=\"addSchedule\" class=\"btn primary full\" style=\"margin-top:20px\">캘린더에 추가</button><button id=\"exportCalendar\" class=\"btn full\" style=\"margin-top:9px\">캘린더 파일 (.ics) ↓</button><p class=\"muted small\" style=\"margin-top:14px\">이 브라우저에 저장되는 게시 계획입니다. 외부 채널에 자동으로 게시하지 않습니다.</p></aside><section class=\"panel\"><h2>콘텐츠 캘린더</h2><div id=\"calendarList\"></div></section></div></section>\n</main><dialog id=\"historyDialog\"><div class=\"row between\"><h2>내 작업함</h2><button class=\"icon-btn\" data-close>닫기</button></div><p class=\"muted small\">이 브라우저에 저장된 최근 20개 작업입니다.</p><div id=\"historyList\"></div></dialog><dialog id=\"legalDialog\"><div class=\"row between\"><h2 id=\"legalTitle\"></h2><button class=\"icon-btn\" data-close>닫기</button></div><p id=\"legalText\"></p></dialog><dialog id=\"authDialog\"><div class=\"row between\"><h2>계정 · 이용권</h2><button class=\"icon-btn\" data-close>닫기</button></div><div id=\"authFormBox\"><p id=\"firebaseAuthHint\" class=\"status\" style=\"margin:14px 0\"></p><div class=\"segmented\"><button type=\"button\" class=\"active\" data-auth-tab=\"login\">로그인</button><button type=\"button\" data-auth-tab=\"signup\">회원가입</button></div><form id=\"authForm\"><label for=\"authEmail\">이메일</label><input id=\"authEmail\" type=\"email\" autocomplete=\"email\" required placeholder=\"name@example.com\"><label for=\"authPassword\">비밀번호 (6자 이상)</label><input id=\"authPassword\" type=\"password\" autocomplete=\"current-password\" minlength=\"6\" required placeholder=\"비밀번호 입력\"><div class=\"spacer\"></div><button id=\"authSubmit\" type=\"submit\" class=\"btn primary full\">로그인</button></form></div><div id=\"authProfileBox\" class=\"hidden\"><p class=\"muted small\" style=\"margin-top:14px\">로그인된 계정</p><p id=\"profileEmail\" style=\"font-size:15px;font-weight:600;color:#fff;margin:4px 0 14px\"></p><p id=\"profilePlan\" class=\"status\"></p><div class=\"spacer\"></div><div class=\"row\"><a class=\"btn primary\" href=\"/pricing\">이용권 관리</a><button id=\"logoutBtn\" type=\"button\" class=\"btn\">로그아웃</button></div></div></dialog><footer><span>© 2026 영상작업실 · 야학 스튜디오</span><span><button class=\"icon-btn\" data-legal=\"terms\">이용 안내</button> <button class=\"icon-btn\" data-legal=\"privacy\">개인정보 안내</button></span></footer><script type=\"module\" src=\"/app.js\"></script></body></html>","paymentHtml":"<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"description\" content=\"대본부터 짧은 클립까지, 크리에이터의 다음 작업실\"><meta name=\"theme-color\" content=\"#1d1b22\"><title>영상작업실 · 요금 · 결제</title><link rel=\"stylesheet\" href=\"/style.css\"></head><body class=\"video-app\"><header><a class=\"brand\" href=\"/\"><span class=\"mark\">▷</span>영상작업실</a><nav><a href=\"/\" class=\"\">작업실</a><button id=\"historyBtn\" class=\"icon-btn\" hidden>내 작업함</button><a href=\"/pricing\" class=\"active\">요금 · 결제</a><a class=\"sibling\" href=\"https://yahak-seonwork.bbory76.workers.dev\">선작업실 ↗</a><button id=\"authBtn\" class=\"icon-btn\">로그인</button><span class=\"pill\" id=\"accountState\">무료 작업실</span></nav></header><main><section class=\"intro\"><div><p class=\"eyebrow\">작업실을 내 방식대로</p><h1>결제도, 편안하게.</h1><p>Firebase 계정에 이용권을 저장하고 PayPal(Sandbox)로 테스트 결제할 수 있습니다. 토스페이먼츠는 가입 준비 중입니다.</p></div><a class=\"btn\" href=\"/\">작업실로 돌아가기 ↗</a></section>\n<div id=\"pricingView\"><div class=\"status warn\">현재 PayPal Sandbox 테스트 결제 모드입니다. 실제 비용이 청구되지 않으며, 무료 편집 기능은 결제 없이 사용할 수 있습니다.</div><div class=\"cards\"><article class=\"panel\"><span class=\"tag\">가볍게 시작</span><h2 style=\"margin-top:18px\">스타터 이용권</h2><p class=\"muted\">결제 흐름을 확인하는 작은 시작</p><div class=\"price\">US$3.90 <small>또는 ₩4,900</small></div><ul class=\"list\"><li>이용권 7일 (Firebase 계정 저장)</li><li>PayPal 테스트 결제 · 서버 승인 검증</li><li>웹훅 중복 방지 및 환불 동기화</li></ul><button class=\"btn full\" data-plan=\"starter\">스타터 선택</button></article><article class=\"panel featured\"><span class=\"tag\">추천 플랜</span><h2 style=\"margin-top:18px\">프로 이용권</h2><p class=\"muted\">꾸준한 작업을 위한 선택</p><div class=\"price\">US$11.90 <small>또는 ₩14,900</small></div><ul class=\"list\"><li>이용권 30일 (Firebase 계정 저장)</li><li>PayPal 테스트 결제 · 서버 승인 검증</li><li>웹훅 중복 방지 및 환불 동기화</li></ul><button class=\"btn primary full\" data-plan=\"pro\">프로 선택 ↗</button></article><article class=\"panel\"><span class=\"tag\">길게 함께</span><h2 style=\"margin-top:18px\">스튜디오 이용권</h2><p class=\"muted\">충분히 살펴보는 작업실</p><div class=\"price\">US$23.90 <small>또는 ₩29,900</small></div><ul class=\"list\"><li>이용권 90일 (Firebase 계정 저장)</li><li>PayPal 테스트 결제 · 서버 승인 검증</li><li>웹훅 중복 방지 및 환불 동기화</li></ul><button class=\"btn full\" data-plan=\"studio\">스튜디오 선택</button></article></div><p class=\"muted small\">표시된 달러와 원화는 고정 가격이며 자동 환율 변환 및 자동 갱신이 없습니다.</p></div>\n<div id=\"checkoutView\" class=\"payment-layout hidden\"><section class=\"panel\"><h2>결제수단 선택</h2><label class=\"pay-choice\"><input type=\"radio\" name=\"provider\" value=\"paypal\" checked><span><strong>페이팔 (PayPal)</strong><small>PayPal Sandbox 결제 · 미국 달러 (USD)</small></span></label><label class=\"pay-choice\"><input type=\"radio\" name=\"provider\" value=\"toss\"><span><strong>토스페이먼츠 <span class=\"tag\" style=\"margin-left:6px\">가입 준비 중</span></strong><small>국내 카드 · 간편결제 / 원화 (KRW) — 가맹점 가입 후 연결 예정</small></span></label><p id=\"accountCheckoutState\" class=\"status\">계정 연결 상태를 확인하고 있습니다.</p><p id=\"providerState\" class=\"status\">결제 연결 상태를 확인하고 있습니다.</p><label class=\"inline\" style=\"line-height:1.8\"><input type=\"checkbox\" id=\"agree\">테스트 결제 안내를 확인했으며 결제를 진행하는 것에 동의합니다.</label><button id=\"payBtn\" class=\"btn primary full\" disabled>페이팔 결제 진행</button><p class=\"muted small\" style=\"margin-top:14px\">결제 승인과 금액 검증은 서버에서 진행하며, 이용권은 Firebase 계정에 안전하게 기록됩니다.</p></section><aside class=\"panel\"><h2>주문 내역</h2><p id=\"orderPlan\" style=\"font-size:18px\"></p><p id=\"orderDuration\" class=\"muted\"></p><div class=\"divider\"></div><div class=\"row between\"><span class=\"muted\">총 결제금액</span><strong id=\"orderPrice\" style=\"font-size:25px\"></strong></div><p class=\"muted small\" style=\"margin-top:18px\">자동 갱신 없음<br>결제 확인 후 Firebase 계정에 이용권이 즉시 반영됩니다.</p><button id=\"changePlan\" class=\"icon-btn\" style=\"margin-top:20px\">플랜 다시 선택</button></aside></div>\n<section id=\"paymentResult\" class=\"panel hidden\" style=\"max-width:650px;margin:50px auto;text-align:center\"><p class=\"eyebrow\">결제 확인</p><h2 id=\"resultTitle\" style=\"font-size:26px\">결제 상태를 확인하고 있습니다.</h2><p id=\"resultMessage\" class=\"muted\"></p><div class=\"spacer\"></div><a class=\"btn primary\" href=\"/\">작업실로 돌아가기 ↗</a><a class=\"btn\" href=\"/pricing\">다시 선택하기</a></section>\n</main><dialog id=\"historyDialog\"><div class=\"row between\"><h2>내 작업함</h2><button class=\"icon-btn\" data-close>닫기</button></div><p class=\"muted small\">이 브라우저에 저장된 최근 20개 작업입니다.</p><div id=\"historyList\"></div></dialog><dialog id=\"legalDialog\"><div class=\"row between\"><h2 id=\"legalTitle\"></h2><button class=\"icon-btn\" data-close>닫기</button></div><p id=\"legalText\"></p></dialog><dialog id=\"authDialog\"><div class=\"row between\"><h2>계정 · 이용권</h2><button class=\"icon-btn\" data-close>닫기</button></div><div id=\"authFormBox\"><p id=\"firebaseAuthHint\" class=\"status\" style=\"margin:14px 0\"></p><div class=\"segmented\"><button type=\"button\" class=\"active\" data-auth-tab=\"login\">로그인</button><button type=\"button\" data-auth-tab=\"signup\">회원가입</button></div><form id=\"authForm\"><label for=\"authEmail\">이메일</label><input id=\"authEmail\" type=\"email\" autocomplete=\"email\" required placeholder=\"name@example.com\"><label for=\"authPassword\">비밀번호 (6자 이상)</label><input id=\"authPassword\" type=\"password\" autocomplete=\"current-password\" minlength=\"6\" required placeholder=\"비밀번호 입력\"><div class=\"spacer\"></div><button id=\"authSubmit\" type=\"submit\" class=\"btn primary full\">로그인</button></form></div><div id=\"authProfileBox\" class=\"hidden\"><p class=\"muted small\" style=\"margin-top:14px\">로그인된 계정</p><p id=\"profileEmail\" style=\"font-size:15px;font-weight:600;color:#fff;margin:4px 0 14px\"></p><p id=\"profilePlan\" class=\"status\"></p><div class=\"spacer\"></div><div class=\"row\"><a class=\"btn primary\" href=\"/pricing\">이용권 관리</a><button id=\"logoutBtn\" type=\"button\" class=\"btn\">로그아웃</button></div></div></dialog><footer><span>© 2026 영상작업실 · 야학 스튜디오</span><span><button class=\"icon-btn\" data-legal=\"terms\">이용 안내</button> <button class=\"icon-btn\" data-legal=\"privacy\">개인정보 안내</button></span></footer><script type=\"module\" src=\"/payment.js\"></script></body></html>","css":"@import url('https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;500;600;700;800;900&display=swap');\n:root{font-family:'Noto Sans KR',sans-serif;color:#ece9e4;background:#111311;font-synthesis:none;--muted:#999f97;--line:#303630;--panel:#1a1e1a;--accent:#c8f394;--ink:#142014}*{box-sizing:border-box}body{margin:0}button,input,select,textarea{font:inherit}button,a,input,select,textarea{outline-offset:4px}a{color:inherit;text-decoration:none}button{cursor:pointer}button:disabled{cursor:not-allowed;opacity:.48}header{height:80px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 4vw;gap:24px;background:#111311}header .brand{font-size:21px;font-weight:900;letter-spacing:-1px;display:flex;gap:10px;align-items:center}.mark{width:31px;height:31px;border:2px solid var(--accent);border-radius:50% 50% 18% 50%;display:inline-grid;place-items:center;color:var(--accent);font-size:18px}nav{display:flex;gap:26px;align-items:center;font-size:13px;color:#babfb8}nav a:hover,nav a.active{color:var(--accent)}.pill{border:1px solid var(--line);border-radius:30px;padding:8px 14px;font-size:12px;color:var(--muted)}main{max-width:1480px;margin:auto;padding:40px 4vw 60px}.eyebrow{font-size:11px;font-weight:700;letter-spacing:3px;text-transform:uppercase;color:var(--accent);margin:0 0 16px}.intro{display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:32px;gap:24px}.intro h1{font-size:clamp(30px,3vw,46px);font-weight:700;letter-spacing:-2.3px;line-height:1.3;margin:0 0 12px}.muted,.intro p{color:var(--muted);font-size:13px;line-height:1.85;margin:0}.intro .step{font-size:12px;color:var(--muted);white-space:nowrap}.step b{color:var(--accent)}.workspace{display:grid;grid-template-columns:300px 1fr;gap:20px;align-items:start}.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px}.panel h2{font-size:14px;margin:0 0 18px;font-weight:600}.panel h3{font-size:13px;margin:22px 0 14px}.section-label{display:flex;justify-content:space-between;align-items:center;gap:12px}.section-label small{color:var(--muted);font-size:11px}label{font-size:12px;color:#c7cdc3;display:block;margin:15px 0 8px}input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]),textarea,select{background:#111610;color:#efeee9;border:1px solid #3c4438;padding:11px 12px;border-radius:8px;width:100%;font-size:13px}textarea{resize:vertical;line-height:1.9}input[type=range]{width:100%;accent-color:var(--accent)}input[type=checkbox],input[type=radio]{accent-color:var(--accent)}.pay-choice input[type=radio]{flex-shrink:0;width:auto;margin:0}input[type=color]{border:1px solid var(--line);background:transparent;width:45px;height:31px;border-radius:5px}label.inline{display:flex;align-items:center;gap:8px}.btn{padding:12px 18px;border:1px solid var(--line);border-radius:8px;background:#282e25;color:#eaece7;font-size:12px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:10px}.btn:hover{filter:brightness(1.12)}.primary{background:var(--accent);border-color:var(--accent);color:var(--ink)}.full{width:100%}.upload{border:1px dashed #627354;border-radius:10px;padding:22px 12px;text-align:center;background:#222b1d;display:block;cursor:pointer}.upload strong{font-size:12px;display:block;margin-bottom:7px}.upload small{font-size:10px;color:var(--muted)}.upload input{display:none}.segmented{display:flex;gap:6px;margin:12px 0}.segmented button{flex:1;background:transparent;border:1px solid var(--line);color:var(--muted);padding:9px 5px;border-radius:6px;font-size:11px}.segmented button.active{border-color:var(--accent);color:var(--accent);background:#c8f3940c}.canvas-panel{padding:0;overflow:hidden}.toolbar{padding:16px 22px;display:flex;justify-content:space-between;align-items:center;gap:10px;border-bottom:1px solid var(--line);font-size:12px}.dot{display:inline-block;background:var(--accent);width:6px;height:6px;border-radius:50%;margin-right:6px}.preview-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:24px;background:#161a16;background-image:radial-gradient(#40473c 1px,transparent 1px);background-size:18px 18px}.art{position:relative;min-width:0}.art canvas{width:100%;height:auto;display:block;background:#f4f1e9;border-radius:9px;touch-action:none}.art .caption{margin-top:13px;display:flex;justify-content:space-between;color:#9da697;font-size:10px}.art-tag{position:absolute;top:12px;left:12px;padding:5px 9px;border:1px solid #d7d7cf;border-radius:5px;color:#333a30;background:#ffffffd9;font-size:10px}.canvas-footer{padding:16px 22px;border-top:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px;font-size:11px;color:var(--muted)}.below{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:22px}.mini{padding:18px 20px;border:1px solid var(--line);border-radius:10px}.mini b{display:block;font-size:12px;margin-bottom:6px}.mini p{font-size:11px;line-height:1.8;color:var(--muted);margin:0}.row{display:flex;align-items:center;gap:10px}.between{justify-content:space-between}.divider{height:1px;background:var(--line);margin:22px 0}.small{font-size:11px!important}.status{padding:10px 13px;border-radius:6px;background:#c8f3940c;color:var(--accent);font-size:11px;line-height:1.8}.warn{color:#ffd395;background:#ffc36912}.hidden{display:none!important}.toast{position:fixed;bottom:25px;left:50%;transform:translateX(-50%);background:var(--accent);color:var(--ink);padding:12px 22px;border-radius:8px;font-size:12px;z-index:100;box-shadow:0 8px 30px #0005}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;margin:30px 0}.price{font-size:34px;letter-spacing:-1px;margin:22px 0 4px}.price small{font-size:12px;color:var(--muted);letter-spacing:0}.list{padding:0;list-style:none;font-size:12px;color:#b8c0b3;line-height:2.7;margin:20px 0}.list li:before{content:'✓';color:var(--accent);margin-right:9px}.featured{border-color:var(--accent)}.tag{font-size:10px;color:var(--accent);background:#c8f39413;border-radius:5px;padding:4px 7px}.payment-layout{display:grid;grid-template-columns:1fr 380px;gap:28px;max-width:1000px;margin:30px auto}.pay-choice{padding:18px;border:1px solid var(--line);border-radius:9px;margin:12px 0;display:flex;gap:13px;align-items:center;cursor:pointer}.pay-choice:has(input:checked){border-color:var(--accent)}.pay-choice strong{display:block;font-size:14px}.pay-choice small{color:var(--muted);font-size:11px}.results{display:grid;grid-template-columns:1fr 1fr;gap:16px}.result{padding:20px;background:#20261e;border:1px solid var(--line);border-radius:10px;min-width:0}.result.wide{grid-column:1/-1}.result h3{margin:0 0 14px;font-size:13px}.result pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.9 'Noto Sans KR',sans-serif;color:#bcc7b6;margin:0}.titles{display:flex;flex-direction:column;gap:8px}.title-option{display:flex;justify-content:space-between;gap:10px;align-items:center;background:#161c14;padding:12px;border-radius:7px;font-size:12px;line-height:1.7}.icon-btn{background:none;border:1px solid var(--line);color:var(--muted);border-radius:5px;padding:5px 8px;white-space:nowrap;font-size:10px}.tabs{display:flex;gap:18px;border-bottom:1px solid var(--line);margin:0 0 22px}.tabs button{border:0;border-bottom:2px solid transparent;background:none;color:var(--muted);font-size:12px;padding:12px 0}.tabs button.active{color:var(--accent);border-color:var(--accent)}.video-app{--accent:#c5b6ff;--ink:#211837}.video-app .upload{background:#252033;border-color:#655775}.video-app .panel{background:#1d1b22}.video-app .result{background:#221f2a}.video-app .title-option{background:#18151e}.video-app .workspace{grid-template-columns:350px 1fr}.video-app input[type=range]{accent-color:var(--accent)}video{width:100%;max-height:350px;border-radius:8px;background:#000}.history-item{border-bottom:1px solid var(--line);padding:14px 0;font-size:12px;display:flex;justify-content:space-between;gap:10px}.history-item small{color:var(--muted)}footer{max-width:1480px;margin:0 auto;padding:24px 4vw;border-top:1px solid var(--line);font-size:10px;color:#7f887a;display:flex;justify-content:space-between;gap:16px}dialog{background:var(--panel);color:#eee;border:1px solid var(--line);border-radius:14px;max-width:600px;width:90%;padding:28px}dialog::backdrop{background:#000b}dialog p{font-size:13px;line-height:2;color:var(--muted)}.spacer{height:16px}@media(max-width:1050px){.workspace,.video-app .workspace{grid-template-columns:260px 1fr}.preview-grid{grid-template-columns:1fr}.art:first-child{display:none}.cards{grid-template-columns:1fr}.payment-layout{grid-template-columns:1fr}.results{grid-template-columns:1fr}.result.wide{grid-column:auto}.intro .step{display:none}}@media(max-width:720px){header{height:67px;padding:0 20px}header .brand{font-size:18px}nav{gap:14px;font-size:11px}nav .sibling,.pill{display:none}main{padding:28px 18px 40px}.intro h1{font-size:30px;letter-spacing:-1.5px}.workspace,.video-app .workspace{grid-template-columns:1fr}.preview-grid{padding:18px;grid-template-columns:1fr 1fr}.art:first-child{display:block}.below{grid-template-columns:1fr}.toolbar,.canvas-footer{padding:14px;flex-wrap:wrap}.panel{padding:18px}.canvas-panel{padding:0}.intro{margin-bottom:24px}footer{padding:20px;flex-wrap:wrap}.result{padding:16px}.canvas-footer .row{flex-wrap:wrap}}@media print{body{background:#fff}body>*{display:none!important}#printArea{display:block!important}#printArea img{display:block;max-width:100%;margin:10mm auto}}\n@media print{body>main{display:block!important;padding:0}main>*{display:none!important}main>#printArea{display:block!important}}\n\n/* 2차 디자인 보강: 기존 스타일 뒤에서 적용됩니다. */\r\n:root{--accent:#cdddaf;--panel:#191d19;--line:#343b32;--muted:#a0aa9c;background:#111511;color:#f0eee6}body{background:radial-gradient(ellipse at 20% 0,#2b382024,transparent 50%),#111511}header{background:#111511e8;height:76px}.mark{border-radius:10px;font-weight:500}header .brand{letter-spacing:-1.1px}main{padding-top:32px;max-width:1510px}.intro{margin-bottom:28px}.eyebrow{letter-spacing:2.5px;font-size:10px}.intro h1{font-weight:600;font-size:clamp(34px,3.6vw,52px);letter-spacing:-2.4px;line-height:1.25}.intro h1 em{font-style:normal;color:var(--accent)}.intro p{font-size:12px}.hero-note{max-width:285px;padding:16px 0 16px 26px;border-left:1px solid #66765a;align-self:center}.hero-note strong{font-size:11px;font-weight:500;letter-spacing:2px;color:var(--accent)}.hero-note p{margin-top:10px;line-height:1.9;font-size:11px}.hero-note .tiny-line{width:50px;height:1px;background:var(--accent);margin-top:18px}.workspace{gap:22px;grid-template-columns:280px minmax(0,1fr)}.panel{box-shadow:0 12px 50px #0000000c;border-radius:13px}.panel h2{letter-spacing:-.3px}.upload{background:linear-gradient(135deg,#323e26a0,#21291c);border-color:#6f805c;padding:22px 12px}.upload:hover{border-color:var(--accent)}.canvas-panel{border-color:#414a3a}.toolbar{background:#1d231b;padding:14px 20px}.preview-grid{padding:20px;background:#282c24;background-image:radial-gradient(#6d775b47 .8px,transparent .8px);background-size:14px 14px;gap:20px}.art canvas{border-radius:6px;background:#f1e9dc;box-shadow:0 8px 25px #0003}.art-tag{font-size:9px;background:#fffdf6df;border-color:#ddd7cd;color:#5c614e}.caption{letter-spacing:1px}.canvas-footer{background:#1b2119}.btn.primary{background:var(--accent);border-color:var(--accent);border-radius:7px}.below{gap:12px;margin-top:16px}.mini{background:linear-gradient(145deg,#232c1d50,transparent);border-radius:8px}.mini b{font-weight:500;color:#dedfd4}.mini p{font-size:10px}.segmented button.active{background:#cdddaf14}.status{border:1px solid #cdddaf22}.video-app{--accent:#d4c6f2;--panel:#1e1c24;--line:#3c3646;--muted:#ada4ba;background:radial-gradient(ellipse at 20% 0,#43324440,transparent 45%),#151319}.video-app header{background:#151319e8}.video-app .intro{min-height:270px;border:1px solid #514457;border-radius:14px;padding:34px 38px;background:linear-gradient(90deg,#17131bf2 0%,#19151ec7 36%,#1d152935 66%,#20162a12),url('/assets/creator-studio-v2.png') center 52%/cover;align-items:center;position:relative;overflow:hidden}.video-app .intro h1{font-size:clamp(30px,3.2vw,48px)}.video-app .intro p{max-width:410px;color:#c1b8cb}.video-app .hero-note{border:0;align-self:flex-end;margin-bottom:0;padding:10px 14px;max-width:240px;background:#17121b95;backdrop-filter:blur(8px);border-radius:7px}.video-app .hero-note p{font-size:10px;color:#ddd4e7}.video-app .workspace{grid-template-columns:330px minmax(0,1fr)}.video-app .result{background:linear-gradient(135deg,#282330,#211e29);border-color:#443c4e}.video-app .result h3{color:#f1eaf9;font-weight:500}.video-app .title-option{background:#17141e;border:1px solid #42364e5c;border-radius:6px}.video-app .tabs{margin-bottom:26px}.video-app .upload{background:linear-gradient(135deg,#3c2f46a0,#251e30)}.video-app .tag{background:#d4c6f214}.video-app .panel{background:#201c27}.video-app .status{border-color:#d4c6f224}.feature-number{font-size:10px;letter-spacing:1px;color:var(--accent)}.price{font-weight:600}.legal-banner{margin-top:24px;padding:12px 16px;border-top:1px solid var(--line);font-size:10px;color:var(--muted);line-height:1.9}.pay-choice{transition:border-color .15s}.btn:focus-visible,.icon-btn:focus-visible{outline:2px solid var(--accent)}@media(max-width:1050px){.workspace,.video-app .workspace{grid-template-columns:255px minmax(0,1fr)}.hero-note{display:none}.preview-grid{grid-template-columns:1fr 1fr}.art:first-child{display:block}.video-app .intro{min-height:240px;background-position:64% center}}@media(max-width:760px){header{height:64px}main{padding:24px 18px 38px}.workspace,.video-app .workspace{grid-template-columns:minmax(0,1fr)}.intro h1{font-size:36px;letter-spacing:-1.6px}.intro{margin-bottom:24px}.video-app .intro{padding:25px 22px;min-height:260px;align-items:flex-end;background:linear-gradient(90deg,#17131be8,#19151eae 65%,#19151e55),url('/assets/creator-studio-v2.png') 68% center/cover}.video-app .intro h1{font-size:31px}.video-app .intro p{font-size:11px}.video-app .hero-note{display:none}.preview-grid{padding:14px;gap:12px}.canvas-footer{padding:14px}.tabs{gap:16px}.tabs button{font-size:11px}.below{grid-template-columns:1fr}.mini{padding:15px 18px}.art .caption{font-size:9px;letter-spacing:0}.art-tag{top:8px;left:8px}footer{font-size:9px}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}@media print{.legal-banner{display:none!important}}\r\n","js":"const APP_KIND=\"video\",APP_NAME=\"영상작업실\";\nconst $=s=>document.querySelector(s);const $$=s=>[...document.querySelectorAll(s)];\nfunction toast(message){let el=$('.toast');if(el)el.remove();el=document.createElement('div');el.className='toast';el.textContent=message;el.setAttribute('role','status');document.body.append(el);setTimeout(()=>el.remove(),3500)}\nasync function api(path,body){const r=await fetch(path,body!==undefined?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{});const j=await r.json();if(!r.ok)throw Error(j.error||'요청을 처리하지 못했습니다.');return j}\nfunction saveFile(data,name,type='text/plain;charset=utf-8'){const a=document.createElement('a');a.href=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}\nasync function copy(text){try{await navigator.clipboard.writeText(text);toast('복사했습니다.')}catch{toast('브라우저에서 클립보드 사용을 허용해 주세요.')}}\nfunction loadHistory(){try{return JSON.parse(localStorage.getItem(APP_KIND+'-history')||'[]')}catch{return []}}\nfunction addHistory(item){const list=loadHistory();list.unshift({...item,id:crypto.randomUUID(),at:new Date().toISOString()});try{localStorage.setItem(APP_KIND+'-history',JSON.stringify(list.slice(0,20)));toast('이 브라우저의 작업함에 저장했습니다.')}catch{toast('작업함이 가득 찼습니다. 일부 작업을 삭제해 주세요.')}}\nfunction showHistory(){const list=loadHistory(),box=$('#historyList');box.replaceChildren();if(!list.length)box.textContent='저장한 작업이 없습니다.';for(const item of list){const row=document.createElement('div');row.className='history-item';const title=document.createElement('span');title.textContent=(item.title||'도안 작업')+' · '+new Date(item.at).toLocaleDateString('ko-KR');const open=document.createElement('button');open.className='icon-btn';open.textContent='불러오기';open.onclick=()=>{restoreWork(item);$('#historyDialog').close()};const del=document.createElement('button');del.className='icon-btn';del.textContent='삭제';del.onclick=()=>{localStorage.setItem(APP_KIND+'-history',JSON.stringify(loadHistory().filter(x=>x.id!==item.id)));showHistory()};row.append(title,open,del);box.append(row)}$('#historyDialog').showModal()}\nfunction renderAccountUI(c){\n  window.serviceConfig=c;\n  const pill=$('#accountState');\n  if(pill){\n    if(c.entitlement)pill.textContent=(c.entitlement.planName||'이용권')+' 사용 중';\n    else if(c.user)pill.textContent=c.user.email.split('@')[0];\n    else pill.textContent='무료 작업실';\n  }\n  const authBtn=$('#authBtn');\n  if(authBtn){\n    authBtn.textContent=c.user?'내 계정':'로그인';\n    authBtn.title=c.user?c.user.email:'Firebase 계정 로그인';\n  }\n  const authView=$('#authFormBox'),profileView=$('#authProfileBox');\n  if(authView&&profileView){\n    const loggedIn=Boolean(c.user);\n    authView.classList.toggle('hidden',loggedIn);\n    profileView.classList.toggle('hidden',!loggedIn);\n    if(loggedIn){\n      $('#profileEmail').textContent=c.user.email;\n      $('#profilePlan').textContent=c.entitlement?(c.entitlement.planName+' · '+new Date(c.entitlement.expiresAt).toLocaleDateString('ko-KR')+'까지 (Firebase 동기화)'):'무료 작업실 이용 중';\n    }\n    const hint=$('#firebaseAuthHint');\n    if(hint){\n      hint.textContent=c.firebase?'Firebase 계정으로 로그인하면 결제한 이용권이 계정에 안전하게 저장됩니다.':'Firebase 시크릿을 아직 연결하지 않았습니다. 운영자가 설정하면 로그인을 사용할 수 있습니다.';\n      hint.classList.toggle('warn',!c.firebase);\n    }\n    const submit=$('#authSubmit');\n    if(submit)submit.disabled=!c.firebase;\n  }\n  window.dispatchEvent(new CustomEvent('config-updated',{detail:c}));\n}\nlet authMode='login';\nfunction setAuthMode(mode){\n  authMode=mode;\n  $$('[data-auth-tab]').forEach(b=>b.classList.toggle('active',b.dataset.authTab===mode));\n  const btn=$('#authSubmit');\n  if(btn)btn.textContent=mode==='signup'?'회원가입':'로그인';\n}\nfunction openAuthModal(){\n  setAuthMode('login');\n  $('#authDialog')?.showModal();\n}\n$('#authBtn')?.addEventListener('click',openAuthModal);\n$$('[data-auth-tab]').forEach(b=>b.onclick=()=>setAuthMode(b.dataset.authTab));\n$('#authForm')?.addEventListener('submit',async e=>{\n  e.preventDefault();\n  const submit=$('#authSubmit');\n  submit.disabled=true;\n  try{\n    const email=$('#authEmail').value.trim(),password=$('#authPassword').value;\n    await api(authMode==='signup'?'/api/auth/signup':'/api/auth/login',{email,password});\n    const fresh=await api('/api/config');\n    renderAccountUI(fresh);\n    $('#authPassword').value='';\n    $('#authDialog').close();\n    toast(authMode==='signup'?'회원가입과 로그인이 완료되었습니다.':'로그인되었습니다.');\n  }catch(err){\n    toast(err.message);\n  }finally{\n    submit.disabled=!window.serviceConfig?.firebase;\n  }\n});\n$('#logoutBtn')?.addEventListener('click',async()=>{\n  try{\n    await api('/api/auth/logout',{});\n    const fresh=await api('/api/config');\n    renderAccountUI(fresh);\n    $('#authDialog').close();\n    toast('로그아웃되었습니다.');\n  }catch(err){toast(err.message)}\n});\n$('#historyBtn')?.addEventListener('click',showHistory);\n$$('[data-close]').forEach(x=>x.onclick=()=>x.closest('dialog').close());\n$$('[data-legal]').forEach(x=>x.onclick=()=>{$('#legalTitle').textContent=x.dataset.legal==='privacy'?'개인정보 안내':'테스트 서비스 이용 안내';$('#legalText').textContent=x.dataset.legal==='privacy'?'사진과 영상 파일은 이 브라우저에서 처리하며 서버로 업로드하지 않습니다. 작업함에 저장한 자료는 현재 브라우저에 보관됩니다. 로그인과 결제 이용권 정보는 Firebase 인증 및 Firestore 데이터베이스에 안전하게 저장됩니다.':'현재 테스트 결제(PayPal Sandbox) 연동 버전입니다. 토스페이먼츠는 가입 준비 중입니다. 제공되는 영상 문구는 입력 대본 분석 초안이며 사진 도안은 브라우저 영상 처리 알고리즘으로 변환합니다. 테스트 결제는 실제 비용을 청구하지 않습니다.';$('#legalDialog').showModal()});\napi('/api/config').then(renderAccountUI).catch(()=>{});\n\nconst exampleTranscript='00:00 콘텐츠를 만들고 싶지만 퇴근하면 늘 지쳐 있죠. 오늘은 하루 30분으로 꾸준히 콘텐츠를 만드는 방법을 이야기합니다.\\n00:35 첫 번째는 주제를 좁히는 것입니다. 내 경험에서 한 가지 질문을 골라 보세요. 일주일에 하나의 주제만 정하면 준비 시간이 줄어듭니다.\\n01:20 두 번째는 대본입니다. 완벽한 문장보다 도입, 핵심 세 가지, 마무리로 구조를 먼저 적으세요. 휴대폰 메모장만 있어도 충분합니다.\\n02:15 세 번째는 촬영입니다. 창가의 자연광과 휴대폰으로 시작하세요. 비싼 장비를 준비하느라 첫 영상을 미루지 마세요.\\n03:10 긴 영상에서 핵심 문장을 골라 짧은 클립으로 재활용할 수 있습니다. 한 번 촬영한 이야기로 블로그와 짧은 게시글도 만들어 보세요.\\n04:00 오늘의 핵심은 작은 시작과 꾸준함입니다. 퇴근 후 30분, 이번 주에는 첫 번째 콘텐츠를 완성해 보세요.';\nlet currentResult=null;function parseSegments(text){const rows=text.replace(/\\r/g,'').split('\\n'),segments=[];let active=null;const stamp=/(\\d{1,2}:\\d{2}(?::\\d{2})?)(?:[,.]\\d{1,3})?/;for(const line of rows){const m=line.match(stamp);if(m){const parts=m[1].split(':').map(Number),seconds=parts.reduce((a,b)=>a*60+b,0);active={seconds,text:line.includes('-->')?'':line.slice((m.index||0)+m[0].length).trim()};segments.push(active)}else if(active&&line.trim()&&!/^\\d+$/.test(line)&&!/^WEBVTT/.test(line)){active.text+=' '+line.trim()}}return segments.filter(x=>x.text).sort((a,b)=>a.seconds-b.seconds)}\nfunction timestamp(seconds){seconds=Math.floor(seconds);return(seconds>=3600?Math.floor(seconds/3600)+':':'')+String(Math.floor(seconds/60)%60).padStart(2,'0')+':'+String(seconds%60).padStart(2,'0')}\nfunction analyzeTranscript(text,topic,audience,tone){const clean=text.replace(/\\d{1,2}:\\d{2}(?::\\d{2})?(?:[,.]\\d{1,3})?/g,' ').replace(/-->|WEBVTT|^\\d+$/gm,' ').replace(/\\s+/g,' ').trim();if(clean.length<40)throw Error('대본을 40자 이상 입력해 주세요.');const sentences=clean.match(/[^.!?。！？]+[.!?。！？]?/g)||[clean];const counts=new Map(),stop=new Set(['그리고','하지만','그래서','오늘은','입니다','합니다','있습니다','보세요','있는','것입니다','번째는','통해','대한','우리','이것은','이렇게','하나의','것이','먼저','다음','정말','조금','저는','하면','위한','만들어','만들고','싶지만','퇴근하','가지','골라','있어도','미루지','줄어듭니다','이야기합니다','충분합니다','시작하세요','완성해','정하면','적으세요','재활용할','마세요','같은','없는','하는','되는','오늘의','이번','주에는','하루','모든']);for(const raw of clean.match(/[가-힣A-Za-z][가-힣A-Za-z0-9]{1,18}/g)||[]){if(/(합니다|입니다|됩니다|습니다|하세요|세요|마세요|지만|하면|하고|해서|있죠|있어도|줄어|골라)$/.test(raw))continue;const word=raw.replace(/(에서는|으로는|에게는|에서|으로|까지|부터|이라|라는|에는|처럼|보다|은|는|이|가|을|를|의|와|과|도|만)$/,'');if(word.length>1&&!stop.has(raw)&&!stop.has(word))counts.set(word,(counts.get(word)||0)+1)}const keywords=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,10).map(x=>x[0]);const segments=parseSegments(text),base=(topic||sentences[0]).replace(/[.!?]/g,'').trim().slice(0,70),a=audience||'처음 시작하는 분',lead=sentences.slice(0,2).join(' ').trim(),summary=[...sentences].sort((a,b)=>score(b)-score(a)).slice(0,3).map(s=>'• '+s.trim()).join('\\n');function score(s){return keywords.reduce((n,k)=>n+(s.includes(k)?counts.get(k):0),0)/Math.sqrt(Math.max(s.length,1))}const titles=tone==='expert'?[base+': 핵심 원리와 실전 방법',base+' | '+a+'를 위한 안내',base+'의 핵심, 차근차근 살펴보기',base+' — 시작 전에 알아둘 것',base+' 실전 가이드']:tone==='bold'?[base+' · 지금 시작하세요',base+'? 핵심만 정리했습니다',a+'라면 꼭 볼 이야기',base+'의 시작은 이것',base+' | 오늘 한 걸음']: [base+' | 처음이라도 괜찮아요',a+'에게 전하고 싶은 이야기',base+' 이렇게 시작해 보세요',base+'의 핵심만 모았어요',base+' · 작게 시작하는 방법'];let lastChapter=-Infinity;const chapterItems=segments.filter(s=>{if(s.seconds-lastChapter>=10){lastChapter=s.seconds;return true}return false}).slice(0,10);const chapters=chapterItems.length?chapterItems.map(s=>timestamp(s.seconds)+' '+s.text.replace(/[.!?].*$/,'').slice(0,36)).join('\\n'):'시간 정보가 없는 대본입니다. SRT/VTT 또는 00:00 형식의 대본을 넣으면 챕터를 만들 수 있습니다.';return{topic:base,titles,keywords,tags:keywords.join(', ')+'\\n\\n'+keywords.slice(0,5).map(k=>'#'+k).join(' '),description:lead+'\\n\\n이번 영상에서 나누는 이야기\\n'+summary+'\\n\\n'+(segments.length?'영상 순서\\n'+chapters+'\\n\\n':'')+'여러분의 경험도 댓글로 나눠 주세요.\\n\\n'+keywords.slice(0,3).map(k=>'#'+k).join(' '),chapters,thumbnail:base.split(/[,，:：]/)[0].slice(0,22)+'\\n'+(keywords[0]||'시작')+'의 첫걸음',social:lead+'\\n\\n'+summary+'\\n\\n'+(tone==='expert'?'자세한 내용은 영상에서 확인하실 수 있습니다.':'여러분은 어떻게 시작하고 있나요?'),clips:segments.map((s,i)=>({start:s.seconds,end:Math.min(s.seconds+45,segments[i+1]?.seconds||s.seconds+30),text:s.text.slice(0,90)})).filter(s=>s.end-s.start>=5).slice(0,4),meta:clean.length.toLocaleString()+'자 · 핵심 키워드 '+keywords.length+'개 · '+(segments.length?'시간 정보 '+segments.length+'개':'시간 정보 없음'),transcript:text,audience,tone}}\nfunction displayResult(r){currentResult=r;$('#titleResults').replaceChildren();r.titles.forEach(t=>{const row=document.createElement('div');row.className='title-option';const span=document.createElement('span');span.textContent=t;const b=document.createElement('button');b.className='icon-btn';b.textContent='복사';b.onclick=()=>copy(t);row.append(span,b);$('#titleResults').append(row)});for(const key of ['description','tags','chapters','thumbnail','social'])$('#'+key+'Result').textContent=r[key];$('#analysisMeta').textContent=r.meta;$('#clipSuggestions').replaceChildren();if(!r.clips.length)$('#clipSuggestions').textContent='시간이 표시된 대본을 넣으면 클립 구간을 제안합니다.';for(const c of r.clips){const row=document.createElement('div');row.className='history-item';const text=document.createElement('span');text.textContent=timestamp(c.start)+'–'+timestamp(c.end)+' · '+c.text;const btn=document.createElement('button');btn.className='icon-btn';btn.textContent='클립 편집';btn.onclick=()=>{$('#clipStart').value=c.start;$('#clipEnd').value=c.end;showTab('clips');toast('해당 대본의 원본 영상을 불러와 주세요.')};row.append(text,btn);$('#clipSuggestions').append(row)}}\nfunction generate(){try{displayResult(analyzeTranscript($('#transcript').value,$('#topic').value,$('#audience').value,$('#tone').value))}catch(e){toast(e.message)}}$('#generateBtn').onclick=generate;$('#exampleBtn').onclick=()=>{$('#transcript').value=exampleTranscript;generate()};$('#transcriptFile').onchange=async e=>{const f=e.target.files[0];if(!f)return;if(f.size>1024*1024)return toast('1MB 이하의 자막 파일을 선택해 주세요.');$('#transcript').value=(await f.text()).slice(0,60000);toast('대본을 불러왔습니다.')};$$('[data-copy]').forEach(b=>b.onclick=()=>currentResult&&copy(currentResult[b.dataset.copy]));$('#saveVideoWork').onclick=()=>currentResult&&addHistory({title:currentResult.topic,result:currentResult});$('#exportAll').onclick=()=>{if(!currentResult)return;const r=currentResult;saveFile('# '+r.topic+'\\n\\n제목 제안\\n'+r.titles.join('\\n')+'\\n\\n영상 설명\\n'+r.description+'\\n\\n키워드\\n'+r.tags+'\\n\\n짧은 게시글\\n'+r.social,'영상작업실-업로드문구.txt')};function restoreWork(item){const r=item.result;$('#topic').value=r.topic;$('#audience').value=r.audience;$('#tone').value=r.tone;$('#transcript').value=r.transcript;displayResult(r);showTab('optimize')}\nfunction showTab(name){$$('#mainTabs button').forEach(b=>b.classList.toggle('active',b.dataset.tab===name));for(const t of ['optimize','clips','calendar'])$('#'+t+'View').classList.toggle('hidden',t!==name);if(name==='calendar')renderCalendar()}$('#mainTabs').onclick=e=>e.target.dataset.tab&&showTab(e.target.dataset.tab);\nlet videoUrl=null,previewEnd=null,exporting=false,cancelExport=false;const video=$('#videoPlayer');$('#videoInput').onchange=e=>{const f=e.target.files[0];if(!f)return;if(f.size>500*1024*1024)return toast('500MB 이하의 영상을 선택해 주세요.');if(videoUrl)URL.revokeObjectURL(videoUrl);videoUrl=URL.createObjectURL(f);video.src=videoUrl;$('#videoInfo').textContent=f.name};video.onloadedmetadata=()=>{$('#clipEnd').value=Math.min(15,video.duration).toFixed(1);$('#videoInfo').textContent+= ' · '+timestamp(video.duration)+' · '+video.videoWidth+'×'+video.videoHeight};video.onerror=()=>toast('브라우저에서 재생할 수 없는 영상입니다. MP4 또는 WEBM으로 변환해 주세요.');$('#setStart').onclick=()=>$('#clipStart').value=video.currentTime.toFixed(1);$('#setEnd').onclick=()=>$('#clipEnd').value=video.currentTime.toFixed(1);function range(){const start=+$('#clipStart').value,end=+$('#clipEnd').value;if(!video.src||!Number.isFinite(video.duration))throw Error('먼저 영상을 불러와 주세요.');if(!Number.isFinite(start)||!Number.isFinite(end)||start<0||end>video.duration+.1||end<=start)throw Error('영상 길이 안에서 올바른 시작과 끝 시간을 입력해 주세요.');if(end-start>90)throw Error('90초 이하의 구간을 선택해 주세요.');return{start,end}}async function seek(t){if(Math.abs(video.currentTime-t)<.03)return;await new Promise((res,rej)=>{const timer=setTimeout(()=>rej(Error('영상 탐색 시간이 초과되었습니다.')),5000);video.addEventListener('seeked',()=>{clearTimeout(timer);res()},{once:true});video.currentTime=t})}$('#previewClip').onclick=async()=>{try{const {start,end}=range();await seek(start);previewEnd=end;await video.play()}catch(e){toast(e.message)}};video.addEventListener('timeupdate',()=>{if(previewEnd!==null&&video.currentTime>=previewEnd){video.pause();previewEnd=null}});\n$('#cancelClip').onclick=()=>{cancelExport=true};let audioContext,audioSource;$('#exportClip').onclick=async()=>{let recorder,stream,raf,endTimer,dest;try{if(exporting)return;const {start,end}=range();if(!window.MediaRecorder||!HTMLCanvasElement.prototype.captureStream)throw Error('이 브라우저는 클립 저장을 지원하지 않습니다. 최신 크롬이나 엘도를 사용해 주세요.');exporting=true;cancelExport=false;previewEnd=null;$('#exportClip').disabled=true;$('#cancelClip').classList.remove('hidden');video.pause();await seek(start);const c=$('#clipCanvas'),cx=c.getContext('2d'),ratio=$('#aspect').value;c.width=ratio==='16:9'?1280:720;c.height=ratio==='9:16'?1280:720;stream=c.captureStream(30);if(!audioContext){audioContext=new AudioContext();audioSource=audioContext.createMediaElementSource(video);audioSource.connect(audioContext.destination)}await audioContext.resume();dest=audioContext.createMediaStreamDestination();audioSource.connect(dest);for(const track of dest.stream.getAudioTracks())stream.addTrack(track);const mime=['video/webm;codecs=vp9,opus','video/webm;codecs=vp8,opus','video/webm'].find(t=>MediaRecorder.isTypeSupported(t));if(!mime)throw Error('WEBM 녹화를 지원하지 않는 브라우저입니다.');recorder=new MediaRecorder(stream,{mimeType:mime,videoBitsPerSecond:4000000});const chunks=[];recorder.ondataavailable=e=>e.data.size&&chunks.push(e.data);const done=new Promise(resolve=>recorder.onstop=resolve);function draw(){const scale=Math.max(c.width/video.videoWidth,c.height/video.videoHeight),w=video.videoWidth*scale,h=video.videoHeight*scale;cx.fillStyle='#000';cx.fillRect(0,0,c.width,c.height);cx.drawImage(video,(c.width-w)/2,(c.height-h)/2,w,h);const caption=$('#clipCaption').value;if(caption){cx.fillStyle='#000b';cx.fillRect(0,c.height-170,c.width,170);cx.fillStyle='white';cx.font='bold '+(c.width===1280?42:31)+'px sans-serif';cx.textAlign='center';const lines=caption.match(/.{1,20}/g)||[];lines.slice(0,3).forEach((s,i)=>cx.fillText(s,c.width/2,c.height-115+i*40))}$('#clipStatus').textContent='클립 만드는 중 · '+Math.min(100,Math.round((video.currentTime-start)/(end-start)*100))+'%';if(video.currentTime>=end||video.ended||cancelExport){video.pause();if(recorder.state==='recording')recorder.stop();return}raf=requestAnimationFrame(draw)}recorder.start(250);await video.play();draw();endTimer=setTimeout(()=>{if(recorder.state==='recording'){cancelExport=true;recorder.stop()}},(end-start+15)*1000);await done;clearTimeout(endTimer);if(!cancelExport){saveFile(new Blob(chunks,{type:mime}),'영상작업실-클립.webm');$('#clipStatus').textContent='클립을 저장했습니다. 내려받은 영상을 확인해 주세요.'}else $('#clipStatus').textContent='내보내기를 중단했습니다.'}catch(e){toast(e.message);$('#clipStatus').textContent=e.message;if(recorder?.state==='recording')recorder.stop()}finally{exporting=false;cancelAnimationFrame(raf);clearTimeout(endTimer);if(dest)try{audioSource?.disconnect(dest)}catch{}video.pause();stream?.getTracks().forEach(t=>t.stop());$('#exportClip').disabled=false;$('#cancelClip').classList.add('hidden')}};\nfunction schedules(){try{return JSON.parse(localStorage.getItem('video-calendar')||'[]')}catch{return []}}function renderCalendar(){const box=$('#calendarList');box.replaceChildren();const items=schedules().sort((a,b)=>a.date.localeCompare(b.date));if(!items.length)box.textContent='아직 예정된 콘텐츠가 없습니다.';for(const s of items){const row=document.createElement('div');row.className='history-item';const label=document.createElement('span');label.textContent=s.date+' · '+s.platform+' · '+s.title;const b=document.createElement('button');b.className='icon-btn';b.textContent='삭제';b.onclick=()=>{localStorage.setItem('video-calendar',JSON.stringify(schedules().filter(x=>x.id!==s.id)));renderCalendar()};row.append(label,b);box.append(row)}}$('#scheduleDate').value=new Date().toLocaleDateString('en-CA');$('#addSchedule').onclick=()=>{const title=$('#scheduleTitle').value.trim(),date=$('#scheduleDate').value;if(!title||!/^\\d{4}-\\d{2}-\\d{2}$/.test(date))return toast('제목과 게시 예정일을 입력해 주세요.');const list=schedules();list.push({id:crypto.randomUUID(),title,date,platform:$('#schedulePlatform').value});try{localStorage.setItem('video-calendar',JSON.stringify(list));renderCalendar();toast('캘린더에 추가했습니다.')}catch{toast('브라우저 저장 공간이 부족합니다.')}};$('#exportCalendar').onclick=()=>{const escape=s=>s.replace(/\\\\/g,'\\\\\\\\').replace(/\\n/g,'\\\\n').replace(/,/g,'\\\\,').replace(/;/g,'\\\\;');const items=schedules();if(!items.length)return toast('먼저 콘텐츠를 추가해 주세요.');const lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Yahak//Video Studio//KO',...items.flatMap(s=>['BEGIN:VEVENT','UID:'+s.id+'@yahak','DTSTAMP:'+new Date().toISOString().replace(/[-:]/g,'').replace(/\\.\\d{3}/,''),'DTSTART;VALUE=DATE:'+s.date.replace(/-/g,''),'SUMMARY:'+escape(s.title),'DESCRIPTION:'+escape(s.platform),'END:VEVENT']),'END:VCALENDAR'];saveFile(lines.join('\\r\\n'),'영상작업실-캘린더.ics','text/calendar;charset=utf-8')};$('#transcript').value=exampleTranscript;generate();\n\n// 사용자가 대본을 바꾼 뒤 예전 결과를 잘못 저장하지 않도록 안내합니다.\r\nif(APP_KIND==='video'){let changed=false;for(const id of ['topic','audience','tone','transcript'])document.querySelector('#'+id)?.addEventListener('input',()=>{changed=true;document.querySelector('#analysisMeta').textContent='입력 내용이 바뀌었습니다. 업로드 문구를 다시 만들어 주세요.'});document.querySelector('#generateBtn')?.addEventListener('click',()=>changed=false)}\r\n// 로컬 작업을 한 번에 지울 수 있게 개인정보 안내에 삭제 버튼을 제공합니다.\r\nconst privacyDialog=document.querySelector('#legalDialog');if(privacyDialog){const button=document.createElement('button');button.type='button';button.className='btn';button.textContent='이 브라우저의 작업 기록 삭제';button.onclick=()=>{if(!window.confirm('저장한 작업함과 콘텐츠 캘린더를 삭제할까요? 이 작업은 되돌릴 수 없습니다.'))return;for(const key of ['stencil-history','video-history','video-calendar'])localStorage.removeItem(key);toast('이 브라우저의 작업 기록을 삭제했습니다.')};privacyDialog.append(button)}\r\n","paymentJs":"const APP_KIND=\"video\",APP_NAME=\"영상작업실\";\nconst $=s=>document.querySelector(s);const $$=s=>[...document.querySelectorAll(s)];\nfunction toast(message){let el=$('.toast');if(el)el.remove();el=document.createElement('div');el.className='toast';el.textContent=message;el.setAttribute('role','status');document.body.append(el);setTimeout(()=>el.remove(),3500)}\nasync function api(path,body){const r=await fetch(path,body!==undefined?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{});const j=await r.json();if(!r.ok)throw Error(j.error||'요청을 처리하지 못했습니다.');return j}\nfunction saveFile(data,name,type='text/plain;charset=utf-8'){const a=document.createElement('a');a.href=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}\nasync function copy(text){try{await navigator.clipboard.writeText(text);toast('복사했습니다.')}catch{toast('브라우저에서 클립보드 사용을 허용해 주세요.')}}\nfunction loadHistory(){try{return JSON.parse(localStorage.getItem(APP_KIND+'-history')||'[]')}catch{return []}}\nfunction addHistory(item){const list=loadHistory();list.unshift({...item,id:crypto.randomUUID(),at:new Date().toISOString()});try{localStorage.setItem(APP_KIND+'-history',JSON.stringify(list.slice(0,20)));toast('이 브라우저의 작업함에 저장했습니다.')}catch{toast('작업함이 가득 찼습니다. 일부 작업을 삭제해 주세요.')}}\nfunction showHistory(){const list=loadHistory(),box=$('#historyList');box.replaceChildren();if(!list.length)box.textContent='저장한 작업이 없습니다.';for(const item of list){const row=document.createElement('div');row.className='history-item';const title=document.createElement('span');title.textContent=(item.title||'도안 작업')+' · '+new Date(item.at).toLocaleDateString('ko-KR');const open=document.createElement('button');open.className='icon-btn';open.textContent='불러오기';open.onclick=()=>{restoreWork(item);$('#historyDialog').close()};const del=document.createElement('button');del.className='icon-btn';del.textContent='삭제';del.onclick=()=>{localStorage.setItem(APP_KIND+'-history',JSON.stringify(loadHistory().filter(x=>x.id!==item.id)));showHistory()};row.append(title,open,del);box.append(row)}$('#historyDialog').showModal()}\nfunction renderAccountUI(c){\n  window.serviceConfig=c;\n  const pill=$('#accountState');\n  if(pill){\n    if(c.entitlement)pill.textContent=(c.entitlement.planName||'이용권')+' 사용 중';\n    else if(c.user)pill.textContent=c.user.email.split('@')[0];\n    else pill.textContent='무료 작업실';\n  }\n  const authBtn=$('#authBtn');\n  if(authBtn){\n    authBtn.textContent=c.user?'내 계정':'로그인';\n    authBtn.title=c.user?c.user.email:'Firebase 계정 로그인';\n  }\n  const authView=$('#authFormBox'),profileView=$('#authProfileBox');\n  if(authView&&profileView){\n    const loggedIn=Boolean(c.user);\n    authView.classList.toggle('hidden',loggedIn);\n    profileView.classList.toggle('hidden',!loggedIn);\n    if(loggedIn){\n      $('#profileEmail').textContent=c.user.email;\n      $('#profilePlan').textContent=c.entitlement?(c.entitlement.planName+' · '+new Date(c.entitlement.expiresAt).toLocaleDateString('ko-KR')+'까지 (Firebase 동기화)'):'무료 작업실 이용 중';\n    }\n    const hint=$('#firebaseAuthHint');\n    if(hint){\n      hint.textContent=c.firebase?'Firebase 계정으로 로그인하면 결제한 이용권이 계정에 안전하게 저장됩니다.':'Firebase 시크릿을 아직 연결하지 않았습니다. 운영자가 설정하면 로그인을 사용할 수 있습니다.';\n      hint.classList.toggle('warn',!c.firebase);\n    }\n    const submit=$('#authSubmit');\n    if(submit)submit.disabled=!c.firebase;\n  }\n  window.dispatchEvent(new CustomEvent('config-updated',{detail:c}));\n}\nlet authMode='login';\nfunction setAuthMode(mode){\n  authMode=mode;\n  $$('[data-auth-tab]').forEach(b=>b.classList.toggle('active',b.dataset.authTab===mode));\n  const btn=$('#authSubmit');\n  if(btn)btn.textContent=mode==='signup'?'회원가입':'로그인';\n}\nfunction openAuthModal(){\n  setAuthMode('login');\n  $('#authDialog')?.showModal();\n}\n$('#authBtn')?.addEventListener('click',openAuthModal);\n$$('[data-auth-tab]').forEach(b=>b.onclick=()=>setAuthMode(b.dataset.authTab));\n$('#authForm')?.addEventListener('submit',async e=>{\n  e.preventDefault();\n  const submit=$('#authSubmit');\n  submit.disabled=true;\n  try{\n    const email=$('#authEmail').value.trim(),password=$('#authPassword').value;\n    await api(authMode==='signup'?'/api/auth/signup':'/api/auth/login',{email,password});\n    const fresh=await api('/api/config');\n    renderAccountUI(fresh);\n    $('#authPassword').value='';\n    $('#authDialog').close();\n    toast(authMode==='signup'?'회원가입과 로그인이 완료되었습니다.':'로그인되었습니다.');\n  }catch(err){\n    toast(err.message);\n  }finally{\n    submit.disabled=!window.serviceConfig?.firebase;\n  }\n});\n$('#logoutBtn')?.addEventListener('click',async()=>{\n  try{\n    await api('/api/auth/logout',{});\n    const fresh=await api('/api/config');\n    renderAccountUI(fresh);\n    $('#authDialog').close();\n    toast('로그아웃되었습니다.');\n  }catch(err){toast(err.message)}\n});\n$('#historyBtn')?.addEventListener('click',showHistory);\n$$('[data-close]').forEach(x=>x.onclick=()=>x.closest('dialog').close());\n$$('[data-legal]').forEach(x=>x.onclick=()=>{$('#legalTitle').textContent=x.dataset.legal==='privacy'?'개인정보 안내':'테스트 서비스 이용 안내';$('#legalText').textContent=x.dataset.legal==='privacy'?'사진과 영상 파일은 이 브라우저에서 처리하며 서버로 업로드하지 않습니다. 작업함에 저장한 자료는 현재 브라우저에 보관됩니다. 로그인과 결제 이용권 정보는 Firebase 인증 및 Firestore 데이터베이스에 안전하게 저장됩니다.':'현재 테스트 결제(PayPal Sandbox) 연동 버전입니다. 토스페이먼츠는 가입 준비 중입니다. 제공되는 영상 문구는 입력 대본 분석 초안이며 사진 도안은 브라우저 영상 처리 알고리즘으로 변환합니다. 테스트 결제는 실제 비용을 청구하지 않습니다.';$('#legalDialog').showModal()});\napi('/api/config').then(renderAccountUI).catch(()=>{});\n\nlet chosenPlan='pro',config=null;\nconst plans={\n  starter:{name:'스타터 이용권',krw:4900,usd:'3.90',days:7},\n  pro:{name:'프로 이용권',krw:14900,usd:'11.90',days:30},\n  studio:{name:'스튜디오 이용권',krw:29900,usd:'23.90',days:90}\n};\n\nfunction provider(){return $('input[name=provider]:checked').value}\n\nfunction updateCheckout(){\n  const p=plans[chosenPlan],v=provider(),ready=Boolean(config?.payments?.[v]);\n  const needLogin=Boolean(config?.firebase&&!config?.user);\n  $('#orderPlan').textContent=APP_NAME+' '+p.name;\n  $('#orderDuration').textContent=p.days+'일 이용권';\n  $('#orderPrice').textContent=v==='toss'?'₩'+p.krw.toLocaleString():'US$'+p.usd;\n\n  const acc=$('#accountCheckoutState');\n  if(acc){\n    if(config?.user){\n      acc.textContent='로그인 계정: '+config.user.email+' (결제 완료 시 Firebase 계정에 자동 저장됩니다.)';\n      acc.classList.remove('warn');\n    }else if(config?.firebase){\n      acc.textContent='Firebase 계정 로그인이 필요합니다. 아래 버튼을 누르거나 상단 로그인 버튼으로 먼저 로그인해 주세요.';\n      acc.classList.add('warn');\n    }else{\n      acc.textContent='Firebase 시크릿 연결 대기 중입니다. 설정 전에는 브라우저 쿠키 기준으로 동작합니다.';\n      acc.classList.add('warn');\n    }\n  }\n\n  $('#providerState').textContent=ready\n    ?(v==='toss'?'토스 테스트 결제로 연결됩니다.':'페이팔 샌드박스 결제로 연결됩니다.')\n    :(v==='toss'?'토스페이먼츠는 현재 가맹점 가입 준비 중입니다. 페이팔을 선택해 결제를 진행해 주세요.':'페이팔 샌드박스 키(PAYPAL_CLIENT_ID / SECRET)를 Cloudflare Workers 시크릿에 등록하면 결제가 활성화됩니다.');\n  $('#providerState').classList.toggle('warn',!ready);\n\n  if(needLogin&&ready){\n    $('#payBtn').disabled=false;\n    $('#payBtn').textContent='로그인하고 결제 진행하기 ↗';\n  }else{\n    $('#payBtn').disabled=!ready||!$('#agree').checked;\n    $('#payBtn').textContent=v==='toss'?'토스 결제 준비 중':'페이팔(Sandbox)로 이동 ↗';\n  }\n}\n\n$$('[data-plan]').forEach(b=>b.onclick=()=>{\n  chosenPlan=b.dataset.plan;\n  $('#pricingView').classList.add('hidden');\n  $('#checkoutView').classList.remove('hidden');\n  updateCheckout();\n});\n$$('input[name=provider]').forEach(x=>x.onchange=updateCheckout);\n$('#agree').onchange=updateCheckout;\n$('#changePlan').onclick=()=>{\n  $('#checkoutView').classList.add('hidden');\n  $('#pricingView').classList.remove('hidden');\n};\n\nfunction loadToss(){\n  if(window.TossPayments)return Promise.resolve();\n  return new Promise((resolve,reject)=>{\n    const s=document.createElement('script');\n    s.src='https://js.tosspayments.com/v2/standard';\n    s.onload=resolve;\n    s.onerror=()=>reject(Error('토스 결제 SDK를 불러오지 못했습니다.'));\n    document.head.append(s);\n  });\n}\n\n$('#payBtn').onclick=async()=>{\n  if(config?.firebase&&!config?.user){\n    toast('결제를 진행하려면 먼저 로그인해 주세요.');\n    openAuthModal();\n    return;\n  }\n  const p=provider();\n  $('#payBtn').disabled=true;\n  try{\n    const order=await api('/api/orders',{plan:chosenPlan,provider:p});\n    if(p==='paypal'){location.assign(order.approvalUrl);return}\n    await loadToss();\n    const payment=TossPayments(order.clientKey).payment({customerKey:order.customerKey});\n    await payment.requestPayment({\n      method:'CARD',\n      amount:{currency:'KRW',value:order.amount},\n      orderId:order.orderId,\n      orderName:order.orderName,\n      successUrl:location.origin+'/payment/success',\n      failUrl:location.origin+'/payment/fail'\n    });\n  }catch(e){\n    toast(e.message);\n    updateCheckout();\n  }\n};\n\nwindow.addEventListener('config-updated',e=>{\n  config=e.detail;\n  updateCheckout();\n});\n\nasync function initPayment(){\n  config=await api('/api/config');\n  renderAccountUI(config);\n  if(location.pathname==='/payment/fail'){\n    showResult('결제가 완료되지 않았습니다.','취소되었거나 결제 인증에 실패했습니다. 다시 시도할 수 있습니다.');\n    history.replaceState({},'','/payment/fail');\n    return;\n  }\n  if(location.pathname==='/payment/success'){\n    showResult('서버에서 결제를 확인하고 있습니다.','잠시만 기다려 주세요.');\n    const qs=new URLSearchParams(location.search);\n    try{\n      const result=await api('/api/payments/confirm',{\n        provider:qs.has('token')?'paypal':'toss',\n        paymentKey:qs.get('paymentKey'),\n        orderId:qs.get('orderId'),\n        amount:qs.get('amount'),\n        token:qs.get('token')\n      });\n      const where=result.savedToFirebase?' · Firebase 계정 저장 완료':'';\n      showResult('결제가 완료되었습니다.',result.planName+' · '+new Date(result.expiresAt).toLocaleDateString('ko-KR')+'까지'+where);\n      const fresh=await api('/api/config');\n      renderAccountUI(fresh);\n      history.replaceState({},'','/payment/success');\n    }catch(e){\n      showResult('결제 확인이 필요합니다.',e.message);\n    }\n    return;\n  }\n  updateCheckout();\n}\n\nfunction showResult(title,message){\n  $('#pricingView').classList.add('hidden');\n  $('#checkoutView').classList.add('hidden');\n  $('#paymentResult').classList.remove('hidden');\n  $('#resultTitle').textContent=title;\n  $('#resultMessage').textContent=message;\n}\n\ninitPayment().catch(e=>toast(e.message));\n\n// 사용자가 대본을 바꾼 뒤 예전 결과를 잘못 저장하지 않도록 안내합니다.\r\nif(APP_KIND==='video'){let changed=false;for(const id of ['topic','audience','tone','transcript'])document.querySelector('#'+id)?.addEventListener('input',()=>{changed=true;document.querySelector('#analysisMeta').textContent='입력 내용이 바뀌었습니다. 업로드 문구를 다시 만들어 주세요.'});document.querySelector('#generateBtn')?.addEventListener('click',()=>changed=false)}\r\n// 로컬 작업을 한 번에 지울 수 있게 개인정보 안내에 삭제 버튼을 제공합니다.\r\nconst privacyDialog=document.querySelector('#legalDialog');if(privacyDialog){const button=document.createElement('button');button.type='button';button.className='btn';button.textContent='이 브라우저의 작업 기록 삭제';button.onclick=()=>{if(!window.confirm('저장한 작업함과 콘텐츠 캘린더를 삭제할까요? 이 작업은 되돌릴 수 없습니다.'))return;for(const key of ['stencil-history','video-history','video-calendar'])localStorage.removeItem(key);toast('이 브라우저의 작업 기록을 삭제했습니다.')};privacyDialog.append(button)}\r\n\n// 실결제/샌드박스 표시는 실제 서버 환경과 일치시킵니다.\nfunction refreshLivePaymentLabels(c){if(!c)return;const live=c.paypalMode==='live';document.querySelectorAll('#pricingView .status.warn').forEach(el=>{el.textContent=live?'실제 결제 상품입니다. 결제 금액과 이용기간을 확인해 주세요. 자동 갱신되지 않습니다.':'테스트 환경입니다. 페이팔 샌드박스에서는 실제 비용이 청구되지 않습니다.'});const choice=document.querySelector('input[name=\"provider\"][value=\"paypal\"]')?.closest('label');if(choice){const small=choice.querySelector('small');if(small)small.textContent=live?'PayPal 실제 결제 / 미국 달러 (USD)':'PayPal 샌드박스 / 미국 달러 (USD)'}const agree=document.querySelector('#agree');if(agree?.parentElement){const text=[...agree.parentElement.childNodes].find(x=>x.nodeType===Node.TEXT_NODE&&x.textContent.trim());if(text)text.textContent=live?'표시된 금액의 실제 결제와 이용기간, 이용 안내에 동의합니다.':'샌드박스 테스트 결제와 이용기간에 동의합니다.'}if(typeof provider==='function'&&provider()==='paypal'){const ready=Boolean(c.payments?.paypal);const state=document.querySelector('#providerState');if(state){state.textContent=ready?(live?'페이팔 실제 결제창으로 이동합니다. 표시된 금액이 청구됩니다.':'페이팔 샌드박스 결제창으로 이동합니다.'):'페이팔 계정 연결을 마무리하고 있습니다.';state.classList.toggle('warn',!ready)}const pay=document.querySelector('#payBtn');if(pay&&(!c.firebase||c.user))pay.textContent=live?'페이팔로 실제 결제하기 ↗':'페이팔 테스트 결제하기 ↗'}document.querySelectorAll('#pricingView .price small').forEach(()=>{});if(live)document.querySelectorAll('#pricingView .list li').forEach(el=>el.textContent=el.textContent.replace('테스트 이용권','이용권'))}\nwindow.addEventListener('config-updated',e=>refreshLivePaymentLabels(e.detail));document.querySelectorAll('[data-plan],input[name=\"provider\"],#agree').forEach(el=>el.addEventListener('click',()=>setTimeout(()=>refreshLivePaymentLabels(window.serviceConfig),0)));setTimeout(()=>refreshLivePaymentLabels(window.serviceConfig),0);\n\nconst checkoutBeforeLive=updateCheckout;\nupdateCheckout=function(){checkoutBeforeLive();refreshLivePaymentLabels(window.serviceConfig||config)};\ndocument.querySelectorAll('[data-legal]').forEach(button=>button.addEventListener('click',()=>{if(window.serviceConfig?.paypalMode!=='live')return;const box=document.querySelector('#legalText');if(!box)return;box.textContent=button.dataset.legal==='privacy'?'사진·영상 원본은 브라우저에서 처리합니다. 로그인 계정과 이용권 기록은 Firebase 및 서버 데이터베이스에 저장되며 결제 정보는 PayPal이 처리합니다. 카드번호와 PayPal 비밀번호는 작업실 서버에 저장하지 않습니다.':'PayPal 실제 결제 환경입니다. 결제 전 표시된 달러 금액과 이용기간을 확인해 주세요. 자동 갱신되지 않습니다. 결제 완료 여부와 이용권은 서버에서 확인하며 로그인 계정에 연결됩니다. 사진 도안은 영상 처리 알고리즘, 영상 문구는 대본 분석 방식으로 동작합니다.'}));\nconst liveLabelRefresh=refreshLivePaymentLabels;\nrefreshLivePaymentLabels=function(c){liveLabelRefresh(c);if(c?.paypalMode!=='live')return;const intro=document.querySelector('.intro p:not(.eyebrow)');if(intro)intro.textContent='PayPal 실제 결제와 계정 이용권을 지원합니다. 금액과 이용기간을 확인해 주세요.';document.querySelectorAll('#pricingView p.muted,#checkoutView p.muted,#checkoutView .muted.small').forEach(el=>el.textContent=el.textContent.replace(/테스트 상품 가격/g,'상품 가격').replace(/테스트 환경/g,'실제 결제 환경').replace(/테스트 안내/g,'결제 안내'));};\n"});
