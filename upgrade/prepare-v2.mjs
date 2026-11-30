import {readFile,writeFile,mkdir,appendFile} from 'node:fs/promises';
import path from 'node:path';import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=f=>readFile(path.join(root,f),'utf8');
const css=await read('upgrade/visual-v2.css'),common=await read('upgrade/common-v2.js');
for(const [folder,kind,name,number] of [['선작업실','stencil','선작업실','01'],['영상작업실','video','영상작업실','02']]){
 const dir=path.join(root,folder),assets=JSON.parse(await read(folder+'/src/assets.json'));
 const intro=kind==='stencil'?'<section class="intro"><div><p class="eyebrow">선작업실 · 나만의 작은 아틀리에</p><h1>선으로 남기는,<br><em>당신의 영감.</em></h1><p>마음에 드는 사진 한 장. 선을 고르고 다듬으면, 나만의 도안이 됩니다.</p></div><div class="hero-note"><strong>사진에서 도안으로</strong><p>원본과 도안을 나란히 보며<br>내 취향에 맞는 선을 찾아보세요.</p><div class="tiny-line"></div></div></section>':'<section class="intro"><div><p class="eyebrow">영상작업실 · 이야기가 자라는 곳</p><h1>한 편의 영상,<br><em>더 많은 가능성.</em></h1><p>대본을 다듬고, 짧은 클립을 만들고.<br>다음 이야기에 집중할 수 있도록.</p></div><div class="hero-note"><strong>당신의 다음 콘텐츠를 위해</strong><p>업로드 문구 · 영상 클립 · 콘텐츠 캘린더</p></div></section>';
 assets.html=assets.html.replace(/<section class="intro">[\s\S]*?<\/section>/,intro);
 assets.css+='\n'+css;assets.js+='\n'+common+(kind==='stencil'?'\n'+await read('upgrade/stencil-v2.js'):'');assets.paymentJs+='\n'+common;
 await writeFile(path.join(dir,'src/assets-v2.json'),JSON.stringify(assets));
 await writeFile(path.join(dir,'scripts/build-v2.mjs'),`import {readFile,writeFile,mkdir} from 'node:fs/promises';\nconst root=new URL('../../',import.meta.url);\nconst legacy=await readFile(new URL('shared/server.mjs',root),'utf8');\nconst secure=(await readFile(new URL('shared/secure-server.mjs',root),'utf8')).replace(/^import[^\\n]*\\n/,'const legacyWorker=makeWorker;\\n');\nconst assets=JSON.parse(await readFile(new URL('../src/assets-v2.json',import.meta.url),'utf8'));\nconst bundle=legacy+'\\n'+secure+'\\nexport default makeSecureWorker('+JSON.stringify(assets)+');\\n';\nawait mkdir(new URL('../worker/',import.meta.url),{recursive:true});await mkdir(new URL('../dist/server/',import.meta.url),{recursive:true});\nawait writeFile(new URL('../worker/v2.mjs',import.meta.url),bundle);await writeFile(new URL('../dist/server/index.js',import.meta.url),bundle);\nconsole.log('${name} 보안·디자인 v2 빌드 완료');\n`);
 const config={name:kind==='stencil'?'yahak-seonwork':'yahak-videowork',main:'worker/v2.mjs',compatibility_date:'2026-11-30',workers_dev:true,assets:{directory:'../assets',binding:'ASSETS',run_worker_first:true},d1_databases:[{binding:'DB',database_name:'yahak-test2-orders',database_id:'2a62ff3e-4bb7-4a21-9bda-5378b48dcf34',migrations_dir:'../upgrade/migrations'}],observability:{enabled:true}};
 await writeFile(path.join(dir,'wrangler.v2.jsonc'),JSON.stringify(config,null,2)+'\n');
}

// 기존 npm build 경로에서도 보강된 서버만 배포되도록 생성된 진입점을 연결합니다.
for(const folder of ['선작업실','영상작업실']){
 const dir=path.join(root,folder);
 await appendFile(path.join(dir,'scripts/build-v2.mjs'),"\nconst runtimeBundle=bundle.replace(/^export \\{[^\\n]*\\};$/gm,'').replace(/^export function /gm,'function ');\nfor(const output of ['../worker/index.js','../worker/v2.mjs','../dist/server/index.js'])await writeFile(new URL(output,import.meta.url),runtimeBundle);\n");
 await writeFile(path.join(dir,'scripts/build-app.mjs'),"import './build-v2.mjs';\n");
 await writeFile(path.join(dir,'scripts/validate-artifact.mjs'),"import '../../upgrade/validate.mjs';\n");
}

// 결제 환경에 맞는 문구 보강은 기존 결제 스크립트 뒤에 적용합니다.
for(const folder of ['선작업실','영상작업실']){
 const file=path.join(root,folder,'src/assets-v2.json'),assets=JSON.parse(await readFile(file,'utf8'));
 assets.paymentJs+='\n'+await read('upgrade/payment-live-ui.js');
 await writeFile(file,JSON.stringify(assets));
}

// 이전 도안 코드는 보존하고 마지막에 선 전용 변환기를 추가합니다.
{
 const file=path.join(root,'선작업실','src/assets-v2.json'),assets=JSON.parse(await readFile(file,'utf8'));
 assets.js+='\n'+await read('upgrade/stencil-lines-v3.js');
 await writeFile(file,JSON.stringify(assets));
}
