let chosenPlan='pro',config=null;
const plans={
  starter:{name:'스타터 이용권',krw:4900,usd:'3.90',days:7},
  pro:{name:'프로 이용권',krw:14900,usd:'11.90',days:30},
  studio:{name:'스튜디오 이용권',krw:29900,usd:'23.90',days:90}
};

function provider(){return $('input[name=provider]:checked').value}

function updateCheckout(){
  const p=plans[chosenPlan],v=provider(),ready=Boolean(config?.payments?.[v]);
  const needLogin=Boolean(config?.firebase&&!config?.user);
  $('#orderPlan').textContent=APP_NAME+' '+p.name;
  $('#orderDuration').textContent=p.days+'일 이용권';
  $('#orderPrice').textContent=v==='toss'?'₩'+p.krw.toLocaleString():'US$'+p.usd;

  const acc=$('#accountCheckoutState');
  if(acc){
    if(config?.user){
      acc.textContent='로그인 계정: '+config.user.email+' (결제 완료 시 Firebase 계정에 자동 저장됩니다.)';
      acc.classList.remove('warn');
    }else if(config?.firebase){
      acc.textContent='Firebase 계정 로그인이 필요합니다. 아래 버튼을 누르거나 상단 로그인 버튼으로 먼저 로그인해 주세요.';
      acc.classList.add('warn');
    }else{
      acc.textContent='Firebase 시크릿 연결 대기 중입니다. 설정 전에는 브라우저 쿠키 기준으로 동작합니다.';
      acc.classList.add('warn');
    }
  }

  $('#providerState').textContent=ready
    ?(v==='toss'?'토스 테스트 결제로 연결됩니다.':'페이팔 샌드박스 결제로 연결됩니다.')
    :(v==='toss'?'토스페이먼츠는 현재 가맹점 가입 준비 중입니다. 페이팔을 선택해 결제를 진행해 주세요.':'페이팔 샌드박스 키(PAYPAL_CLIENT_ID / SECRET)를 Cloudflare Workers 시크릿에 등록하면 결제가 활성화됩니다.');
  $('#providerState').classList.toggle('warn',!ready);

  if(needLogin&&ready){
    $('#payBtn').disabled=false;
    $('#payBtn').textContent='로그인하고 결제 진행하기 ↗';
  }else{
    $('#payBtn').disabled=!ready||!$('#agree').checked;
    $('#payBtn').textContent=v==='toss'?'토스 결제 준비 중':'페이팔(Sandbox)로 이동 ↗';
  }
}

$$('[data-plan]').forEach(b=>b.onclick=()=>{
  chosenPlan=b.dataset.plan;
  $('#pricingView').classList.add('hidden');
  $('#checkoutView').classList.remove('hidden');
  updateCheckout();
});
$$('input[name=provider]').forEach(x=>x.onchange=updateCheckout);
$('#agree').onchange=updateCheckout;
$('#changePlan').onclick=()=>{
  $('#checkoutView').classList.add('hidden');
  $('#pricingView').classList.remove('hidden');
};

function loadToss(){
  if(window.TossPayments)return Promise.resolve();
  return new Promise((resolve,reject)=>{
    const s=document.createElement('script');
    s.src='https://js.tosspayments.com/v2/standard';
    s.onload=resolve;
    s.onerror=()=>reject(Error('토스 결제 SDK를 불러오지 못했습니다.'));
    document.head.append(s);
  });
}

$('#payBtn').onclick=async()=>{
  if(config?.firebase&&!config?.user){
    toast('결제를 진행하려면 먼저 로그인해 주세요.');
    openAuthModal();
    return;
  }
  const p=provider();
  $('#payBtn').disabled=true;
  try{
    const order=await api('/api/orders',{plan:chosenPlan,provider:p});
    if(p==='paypal'){location.assign(order.approvalUrl);return}
    await loadToss();
    const payment=TossPayments(order.clientKey).payment({customerKey:order.customerKey});
    await payment.requestPayment({
      method:'CARD',
      amount:{currency:'KRW',value:order.amount},
      orderId:order.orderId,
      orderName:order.orderName,
      successUrl:location.origin+'/payment/success',
      failUrl:location.origin+'/payment/fail'
    });
  }catch(e){
    toast(e.message);
    updateCheckout();
  }
};

window.addEventListener('config-updated',e=>{
  config=e.detail;
  updateCheckout();
});

async function initPayment(){
  config=await api('/api/config');
  renderAccountUI(config);
  if(location.pathname==='/payment/fail'){
    showResult('결제가 완료되지 않았습니다.','취소되었거나 결제 인증에 실패했습니다. 다시 시도할 수 있습니다.');
    history.replaceState({},'','/payment/fail');
    return;
  }
  if(location.pathname==='/payment/success'){
    showResult('서버에서 결제를 확인하고 있습니다.','잠시만 기다려 주세요.');
    const qs=new URLSearchParams(location.search);
    try{
      const result=await api('/api/payments/confirm',{
        provider:qs.has('token')?'paypal':'toss',
        paymentKey:qs.get('paymentKey'),
        orderId:qs.get('orderId'),
        amount:qs.get('amount'),
        token:qs.get('token')
      });
      const where=result.savedToFirebase?' · Firebase 계정 저장 완료':'';
      showResult('결제가 완료되었습니다.',result.planName+' · '+new Date(result.expiresAt).toLocaleDateString('ko-KR')+'까지'+where);
      const fresh=await api('/api/config');
      renderAccountUI(fresh);
      history.replaceState({},'','/payment/success');
    }catch(e){
      showResult('결제 확인이 필요합니다.',e.message);
    }
    return;
  }
  updateCheckout();
}

function showResult(title,message){
  $('#pricingView').classList.add('hidden');
  $('#checkoutView').classList.add('hidden');
  $('#paymentResult').classList.remove('hidden');
  $('#resultTitle').textContent=title;
  $('#resultMessage').textContent=message;
}

initPayment().catch(e=>toast(e.message));
