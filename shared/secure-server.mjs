import {makeWorker as legacyWorker,PLANS,HttpError,json,safeJson,sign,verify,cookies,cookie,readiness,input,paypalRequest,tossLookup,readTextLimited,firebaseReady,firebaseAuthRequest,fsGet,fsSet,fsCreateUnique,paypalApprovalHost,paypalEnvironment} from './server.mjs';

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

export function makeSecureWorker(assets){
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
