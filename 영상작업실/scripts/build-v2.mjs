import {readFile,writeFile,mkdir} from 'node:fs/promises';
const root=new URL('../../',import.meta.url);
const legacy=await readFile(new URL('shared/server.mjs',root),'utf8');
const secure=(await readFile(new URL('shared/secure-server.mjs',root),'utf8')).replace(/^import[^\n]*\n/,'const legacyWorker=makeWorker;\n');
const assets=JSON.parse(await readFile(new URL('../src/assets-v2.json',import.meta.url),'utf8'));
const bundle=legacy+'\n'+secure+'\nexport default makeSecureWorker('+JSON.stringify(assets)+');\n';
await mkdir(new URL('../worker/',import.meta.url),{recursive:true});await mkdir(new URL('../dist/server/',import.meta.url),{recursive:true});
await writeFile(new URL('../worker/v2.mjs',import.meta.url),bundle);await writeFile(new URL('../dist/server/index.js',import.meta.url),bundle);
console.log('영상작업실 보안·디자인 v2 빌드 완료');

const runtimeBundle=bundle.replace(/^export \{[^\n]*\};$/gm,'').replace(/^export function /gm,'function ');
for(const output of ['../worker/index.js','../worker/v2.mjs','../dist/server/index.js'])await writeFile(new URL(output,import.meta.url),runtimeBundle);
