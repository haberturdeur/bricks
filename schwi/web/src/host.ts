import type { WasmModule } from './catalog/types.js';
/** Static ESM deployments may use the shipped host. Bundlers can pass an asset URL. */
export async function loadDeviceHost(moduleUrl = new URL('./wasm/schwi.js', import.meta.url).href): Promise<WasmModule> {
  const imported = await import(/* @vite-ignore */ moduleUrl);
  return imported.default();
}
