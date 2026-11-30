import {spawnSync} from 'node:child_process';import path from 'node:path';import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
for(const script of ['prepare.mjs','선작업실/scripts/build-v2.mjs','영상작업실/scripts/build-v2.mjs','upgrade/validate.mjs']){const r=spawnSync(process.execPath,[script],{cwd:root,stdio:'inherit'});if(r.status!==0)process.exit(r.status||1)}
