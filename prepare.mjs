import {readFile,writeFile,mkdir,cp} from 'node:fs/promises';
import path from 'node:path';import {fileURLToPath} from 'node:url';
const root=path.dirname(fileURLToPath(import.meta.url));
const stencilUrl=process.env.STENCIL_URL||'https://yahak-seonwork.bbory76.workers.dev';
const videoUrl=process.env.VIDEO_URL||'https://yahak-videowork.bbory76.workers.dev';
const configs=[
  {folder:'선작업실',workerName:'yahak-seonwork',kind:'stencil',name:'선작업실',sibling:'영상작업실',siblingUrl:videoUrl,page:'stencil',description:'사진을 선 도안으로 바꾸는 나만의 작업실'},
  {folder:'영상작업실',workerName:'yahak-videowork',kind:'video',name:'영상작업실',sibling:'선작업실',siblingUrl:stencilUrl,page:'video',description:'대본부터 짧은 클립까지, 크리에이터의 다음 작업실'}
];
const read=name=>readFile(path.join(root,'shared',name),'utf8');
const gitignoreContent='dist/\n.env\n.env.*\n!.env.example\n.dev.vars\nnode_modules/\n';
for(const c of configs){
  const target=path.join(root,c.folder),src=path.join(target,'src');
  await mkdir(src,{recursive:true});
  for(const f of ['style.css','common.js','payment.html','payment.js','server.mjs',c.page+'.html',c.page+'.js']){
    await cp(path.join(root,'shared',f),path.join(src,f));
  }
  const globals=`const APP_KIND=${JSON.stringify(c.kind)},APP_NAME=${JSON.stringify(c.name)};\n`;
  const dialogs='<dialog id="historyDialog"><div class="row between"><h2>내 작업함</h2><button class="icon-btn" data-close>닫기</button></div><p class="muted small">이 브라우저에 저장된 최근 20개 작업입니다.</p><div id="historyList"></div></dialog><dialog id="legalDialog"><div class="row between"><h2 id="legalTitle"></h2><button class="icon-btn" data-close>닫기</button></div><p id="legalText"></p></dialog>';
  const shell=(content,payment=false)=>`<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="${c.description}"><meta name="theme-color" content="${c.kind==='video'?'#1d1b22':'#111311'}"><title>${c.name} · ${payment?'요금 · 결제':c.description}</title><link rel="stylesheet" href="/style.css"></head><body class="${c.kind==='video'?'video-app':''}"><header><a class="brand" href="/"><span class="mark">${c.kind==='video'?'▷':'∿'}</span>${c.name}</a><nav><a href="/" class="${payment?'':'active'}">작업실</a><button id="historyBtn" class="icon-btn" ${payment?'hidden':''}>내 작업함</button><a href="/pricing" class="${payment?'active':''}">요금 · 결제</a><a class="sibling" href="${c.siblingUrl}">${c.sibling} ↗</a><span class="pill" id="accountState">무료 작업실</span></nav></header><main>${content}</main>${dialogs}<footer><span>© 2026 ${c.name} · 야학 스튜디오</span><span><button class="icon-btn" data-legal="terms">이용 안내</button> <button class="icon-btn" data-legal="privacy">개인정보 안내</button></span></footer><script type="module" src="${payment?'/payment.js':'/app.js'}"></script></body></html>`;
  await writeFile(path.join(src,'assets.json'),JSON.stringify({kind:c.kind,name:c.name,html:shell(await read(c.page+'.html')),paymentHtml:shell(await read('payment.html'),true),css:await read('style.css'),js:globals+await read('common.js')+'\n'+await read(c.page+'.js'),paymentJs:globals+await read('common.js')+'\n'+await read('payment.js')}));
  await writeFile(path.join(target,'scripts','build-app.mjs'),`import {readFile,mkdir,writeFile,copyFile} from 'node:fs/promises';\nconst assets=JSON.parse(await readFile(new URL('../src/assets.json',import.meta.url),'utf8'));\nconst server=await readFile(new URL('../src/server.mjs',import.meta.url),'utf8');\nconst bundle=server+'\\nexport default makeWorker('+JSON.stringify(assets)+');\\n';\nawait mkdir(new URL('../dist/server/',import.meta.url),{recursive:true});\nawait mkdir(new URL('../dist/.openai/',import.meta.url),{recursive:true});\nawait mkdir(new URL('../worker/',import.meta.url),{recursive:true});\nawait writeFile(new URL('../dist/server/index.js',import.meta.url),bundle);\nawait writeFile(new URL('../worker/index.js',import.meta.url),bundle);\nawait copyFile(new URL('../.openai/hosting.json',import.meta.url),new URL('../dist/.openai/hosting.json',import.meta.url));\nconsole.log('Built ${c.name}');\n`);
  await writeFile(path.join(target,'scripts','build.sh'),'#!/usr/bin/env bash\nset -euo pipefail\nproject_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)\nnode "$project_root/scripts/build-app.mjs"\n');
  await writeFile(path.join(target,'package.json'),JSON.stringify({name:c.workerName,private:true,type:'module',scripts:{build:'node scripts/build-app.mjs',validate:'node scripts/validate-artifact.mjs'}},null,2)+'\n');
  await writeFile(path.join(target,'wrangler.toml'),`name = "${c.workerName}"\nmain = "worker/index.js"\ncompatibility_date = "2026-11-30"\nworkers_dev = true\n`);
  await writeFile(path.join(target,'.gitignore'),gitignoreContent);
  await writeFile(path.join(target,'src','README.ko.md'),`# ${c.name}\n\n한글 서비스. src/assets.json은 화면과 클라이언트 코드, src/server.mjs는 결제 서버입니다.\n\n빌드: npm run build (node scripts/build-app.mjs)\n검증: npm run validate (node scripts/validate-artifact.mjs)\nCloudflare 배포: npx wrangler deploy\n\n토스는 test_ck_/test_sk_ 키만 허용하며 페이팔 API 주소는 sandbox로 고정되어 있습니다. 결제 완료는 서버 confirm/capture API로 검증하고, 가격과 통화를 확인합니다. 서명된 주문 쿠키와 제공업체 멱등성 키로 재처리를 방지하며, 승인 완료 후 주문 쿠키는 즉시 폐기합니다. 이용권은 서명된 HttpOnly 쿠키로 현재 브라우저에 보관됩니다.\n`);
  console.log(c.folder+' prepared');
}

// 기존 생성기를 보존하고 마지막에 보안·디자인 보강판을 준비합니다.
await import('./upgrade/prepare-v2.mjs');
