import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('../', import.meta.url));
mkdirSync(`${root}public/wasm`, { recursive: true });
const result = spawnSync(process.env.EMXX || 'em++', [
  `${root}cpp/bindings.cpp`, `-I${root}../include`, '-std=c++20', '-O2',
  '--bind', '-fexceptions', '-sDISABLE_EXCEPTION_CATCHING=0',
  '-sMODULARIZE=1', '-sEXPORT_ES6=1', '-sENVIRONMENT=web,worker,node',
  '-sALLOW_MEMORY_GROWTH=1', '-sFILESYSTEM=0',
  // EXPORT_EXCEPTION_HANDLING_HELPERS does nothing since Emscripten 5.0.4; export the helpers by name.
  '-sEXPORTED_RUNTIME_METHODS=getExceptionMessage,decrementExceptionRefcount',
  '-o', `${root}public/wasm/schwi.js`,
], { stdio: 'inherit', env: process.env });
if (result.error) {
  console.error('Emscripten is required. Activate emsdk_env.sh or set EMXX to em++.');
  console.error(result.error.message);
}
if (result.status !== 0) process.exit(result.status ?? 1);
