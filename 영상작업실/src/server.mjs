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

export function makeWorker(assets){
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
export {PLANS,HttpError,json,safeJson,sign,verify,cookies,cookie,readiness,input,paypalRequest,tossLookup,readTextLimited,firebaseReady,firebaseAuthRequest,fsGet,fsSet,fsCreateUnique};

// 실제 결제는 별도 Live 자격증명과 명시적인 활성화 설정이 함께 있을 때만 사용합니다.
function paypalEnvironment(env){return env.PAYPAL_ENV==='live'&&env.PAYPAL_LIVE_ENABLED==='true'?'live':'sandbox'}
function paypalApprovalHost(env){return paypalEnvironment(env)==='live'?'www.paypal.com':'www.sandbox.paypal.com'}
function paypalApiBase(env){if(env.PAYPAL_ENV==='live'&&env.PAYPAL_LIVE_ENABLED!=='true')throw new HttpError('실결제 활성화 설정이 필요합니다.',503);return paypalEnvironment(env)==='live'?'https://api-m.paypal.com':'https://api-m.sandbox.paypal.com'}
const sandboxReadinessV2=readiness;
readiness=function(env){const base=sandboxReadinessV2(env),secure=Boolean(env.SESSION_SECRET?.length>=32),live=paypalEnvironment(env)==='live',credentials=live?Boolean(env.PAYPAL_LIVE_CLIENT_ID&&env.PAYPAL_LIVE_CLIENT_SECRET):Boolean(env.PAYPAL_CLIENT_ID&&env.PAYPAL_CLIENT_SECRET),allowed=env.PAYPAL_ENV==='sandbox'||live;return{...base,firebase:firebaseReady(env).auth,paypal:secure&&allowed&&credentials,paypalWebhook:secure&&allowed&&credentials&&Boolean(live?env.PAYPAL_LIVE_WEBHOOK_ID:env.PAYPAL_WEBHOOK_ID),paypalMode:live?'live':'sandbox'}};
paypalToken=async function(env){const live=paypalEnvironment(env)==='live',client=live?env.PAYPAL_LIVE_CLIENT_ID:env.PAYPAL_CLIENT_ID,secret=live?env.PAYPAL_LIVE_CLIENT_SECRET:env.PAYPAL_CLIENT_SECRET;if(!client||!secret)throw new HttpError('페이팔 연결 설정이 필요합니다.',503);const r=await fetch(paypalApiBase(env)+'/v1/oauth2/token',{method:'POST',headers:{Authorization:'Basic '+btoa(client+':'+secret),'Content-Type':'application/x-www-form-urlencoded'},body:'grant_type=client_credentials',signal:AbortSignal.timeout(15000)});const j=await safeJson(r,'페이팔 인증 응답을 확인하지 못했습니다.');if(!r.ok||!j.access_token)throw new HttpError('페이팔 계정 연결을 확인해 주세요.',502);return j.access_token};
paypalRequest=async function(path,env,method='GET',body,requestId){if(!/^\/v[12]\/[a-zA-Z0-9/_-]+$/.test(path))throw new HttpError('허용되지 않은 페이팔 API 경로입니다.');const token=await paypalToken(env);const r=await fetch(paypalApiBase(env)+path,{method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',...(requestId?{'PayPal-Request-Id':requestId}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(20000)});return{ok:r.ok,value:await safeJson(r,'페이팔 응답을 확인하지 못했습니다.')}};
export {paypalEnvironment,paypalApprovalHost,paypalApiBase};

// 통합 검사에서 생성한 임시 계정 기록만 정리할 때 사용하는 서버 전용 유틸리티입니다.
async function fsDelete(env,docPath){const token=await googleAccessToken(env);const r=await fetch(fsBase(env)+'/'+docPath,{method:'DELETE',headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(15000)});if(!r.ok&&r.status!==404)throw new HttpError('Firestore 정리에 실패했습니다.',502)}
export {fsDelete};
