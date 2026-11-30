// 개인 키 값은 명령 인수나 출력에 넣지 않고 Wrangler stdin으로만 전송합니다.
import {readFile} from 'node:fs/promises';import {spawnSync} from 'node:child_process';
const root=new URL('../',import.meta.url);const pub=JSON.parse(await readFile(new URL('.connect-ai-dev/firebase-public.json',root),'utf8'));
let account;try{account=JSON.parse(await readFile(new URL('.connect-ai-dev/firebase-admin.json',root),'utf8'))}catch{}
const cli=process.argv[2];if(!cli)throw Error('설치된 Wrangler 진입점 경로가 필요합니다.');
if(account&&account.project_id!==pub.projectId)throw Error('Firebase 프로젝트가 일치하지 않습니다.');
for(const folder of ['선작업실','영상작업실']){const values={FIREBASE_PROJECT_ID:pub.projectId,FIREBASE_API_KEY:pub.apiKey,...(account?{FIREBASE_CLIENT_EMAIL:account.client_email,FIREBASE_PRIVATE_KEY:account.private_key}:{})};for(const [name,value]of Object.entries(values)){const r=spawnSync(process.execPath,[cli,'secret','put',name,'--config',folder+'/wrangler.v2.jsonc'],{cwd:decodeURIComponent(root.pathname).replace(/^\/([A-Za-z]:)/,'$1'),input:value+'\n',encoding:'utf8'});if(r.status!==0)throw Error(name+' 보안 저장 실패')}console.log(folder+' Firebase '+(account?'인증·Firestore':'인증')+' 보안 설정 완료')}
