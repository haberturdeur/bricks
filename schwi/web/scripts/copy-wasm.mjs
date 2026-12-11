import { copyFile, mkdir } from 'node:fs/promises';
const target = new URL('../dist/wasm/', import.meta.url);
await mkdir(target, { recursive: true });
for (const file of ['schwi.js', 'schwi.wasm']) await copyFile(new URL(`../public/wasm/${file}`, import.meta.url), new URL(file, target));
