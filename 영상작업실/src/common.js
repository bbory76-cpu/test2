const $=s=>document.querySelector(s);const $$=s=>[...document.querySelectorAll(s)];
function toast(message){let el=$('.toast');if(el)el.remove();el=document.createElement('div');el.className='toast';el.textContent=message;el.setAttribute('role','status');document.body.append(el);setTimeout(()=>el.remove(),3500)}
async function api(path,body){const r=await fetch(path,body!==undefined?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{});const j=await r.json();if(!r.ok)throw Error(j.error||'요청을 처리하지 못했습니다.');return j}
function saveFile(data,name,type='text/plain;charset=utf-8'){const a=document.createElement('a');a.href=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
async function copy(text){try{await navigator.clipboard.writeText(text);toast('복사했습니다.')}catch{toast('브라우저에서 클립보드 사용을 허용해 주세요.')}}
function loadHistory(){try{return JSON.parse(localStorage.getItem(APP_KIND+'-history')||'[]')}catch{return []}}
function addHistory(item){const list=loadHistory();list.unshift({...item,id:crypto.randomUUID(),at:new Date().toISOString()});try{localStorage.setItem(APP_KIND+'-history',JSON.stringify(list.slice(0,20)));toast('이 브라우저의 작업함에 저장했습니다.')}catch{toast('작업함이 가득 찼습니다. 일부 작업을 삭제해 주세요.')}}
function showHistory(){const list=loadHistory(),box=$('#historyList');box.replaceChildren();if(!list.length)box.textContent='저장한 작업이 없습니다.';for(const item of list){const row=document.createElement('div');row.className='history-item';const title=document.createElement('span');title.textContent=(item.title||'도안 작업')+' · '+new Date(item.at).toLocaleDateString('ko-KR');const open=document.createElement('button');open.className='icon-btn';open.textContent='불러오기';open.onclick=()=>{restoreWork(item);$('#historyDialog').close()};const del=document.createElement('button');del.className='icon-btn';del.textContent='삭제';del.onclick=()=>{localStorage.setItem(APP_KIND+'-history',JSON.stringify(loadHistory().filter(x=>x.id!==item.id)));showHistory()};row.append(title,open,del);box.append(row)}$('#historyDialog').showModal()}
function renderAccountUI(c){
  window.serviceConfig=c;
  const pill=$('#accountState');
  if(pill){
    if(c.entitlement)pill.textContent=(c.entitlement.planName||'이용권')+' 사용 중';
    else if(c.user)pill.textContent=c.user.email.split('@')[0];
    else pill.textContent='무료 작업실';
  }
  const authBtn=$('#authBtn');
  if(authBtn){
    authBtn.textContent=c.user?'내 계정':'로그인';
    authBtn.title=c.user?c.user.email:'Firebase 계정 로그인';
  }
  const authView=$('#authFormBox'),profileView=$('#authProfileBox');
  if(authView&&profileView){
    const loggedIn=Boolean(c.user);
    authView.classList.toggle('hidden',loggedIn);
    profileView.classList.toggle('hidden',!loggedIn);
    if(loggedIn){
      $('#profileEmail').textContent=c.user.email;
      $('#profilePlan').textContent=c.entitlement?(c.entitlement.planName+' · '+new Date(c.entitlement.expiresAt).toLocaleDateString('ko-KR')+'까지 (Firebase 동기화)'):'무료 작업실 이용 중';
    }
    const hint=$('#firebaseAuthHint');
    if(hint){
      hint.textContent=c.firebase?'Firebase 계정으로 로그인하면 결제한 이용권이 계정에 안전하게 저장됩니다.':'Firebase 시크릿을 아직 연결하지 않았습니다. 운영자가 설정하면 로그인을 사용할 수 있습니다.';
      hint.classList.toggle('warn',!c.firebase);
    }
    const submit=$('#authSubmit');
    if(submit)submit.disabled=!c.firebase;
  }
  window.dispatchEvent(new CustomEvent('config-updated',{detail:c}));
}
let authMode='login';
function setAuthMode(mode){
  authMode=mode;
  $$('[data-auth-tab]').forEach(b=>b.classList.toggle('active',b.dataset.authTab===mode));
  const btn=$('#authSubmit');
  if(btn)btn.textContent=mode==='signup'?'회원가입':'로그인';
}
function openAuthModal(){
  setAuthMode('login');
  $('#authDialog')?.showModal();
}
$('#authBtn')?.addEventListener('click',openAuthModal);
$$('[data-auth-tab]').forEach(b=>b.onclick=()=>setAuthMode(b.dataset.authTab));
$('#authForm')?.addEventListener('submit',async e=>{
  e.preventDefault();
  const submit=$('#authSubmit');
  submit.disabled=true;
  try{
    const email=$('#authEmail').value.trim(),password=$('#authPassword').value;
    await api(authMode==='signup'?'/api/auth/signup':'/api/auth/login',{email,password});
    const fresh=await api('/api/config');
    renderAccountUI(fresh);
    $('#authPassword').value='';
    $('#authDialog').close();
    toast(authMode==='signup'?'회원가입과 로그인이 완료되었습니다.':'로그인되었습니다.');
  }catch(err){
    toast(err.message);
  }finally{
    submit.disabled=!window.serviceConfig?.firebase;
  }
});
$('#logoutBtn')?.addEventListener('click',async()=>{
  try{
    await api('/api/auth/logout',{});
    const fresh=await api('/api/config');
    renderAccountUI(fresh);
    $('#authDialog').close();
    toast('로그아웃되었습니다.');
  }catch(err){toast(err.message)}
});
$('#historyBtn')?.addEventListener('click',showHistory);
$$('[data-close]').forEach(x=>x.onclick=()=>x.closest('dialog').close());
$$('[data-legal]').forEach(x=>x.onclick=()=>{$('#legalTitle').textContent=x.dataset.legal==='privacy'?'개인정보 안내':'테스트 서비스 이용 안내';$('#legalText').textContent=x.dataset.legal==='privacy'?'사진과 영상 파일은 이 브라우저에서 처리하며 서버로 업로드하지 않습니다. 작업함에 저장한 자료는 현재 브라우저에 보관됩니다. 로그인과 결제 이용권 정보는 Firebase 인증 및 Firestore 데이터베이스에 안전하게 저장됩니다.':'현재 테스트 결제(PayPal Sandbox) 연동 버전입니다. 토스페이먼츠는 가입 준비 중입니다. 제공되는 영상 문구는 입력 대본 분석 초안이며 사진 도안은 브라우저 영상 처리 알고리즘으로 변환합니다. 테스트 결제는 실제 비용을 청구하지 않습니다.';$('#legalDialog').showModal()});
api('/api/config').then(renderAccountUI).catch(()=>{});
