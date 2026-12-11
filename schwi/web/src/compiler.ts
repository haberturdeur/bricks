import ts from 'typescript';
import type { DeviceDefinitions } from './catalog/types.js';
/** Optional compiler entry point. Uses TypeScript only when explicitly imported. */
export function compileDeviceDefinitions(source: string): DeviceDefinitions {
  const result = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS }, reportDiagnostics: true });
  const errors = result.diagnostics?.filter(d => d.category === ts.DiagnosticCategory.Error) ?? [];
  if (errors.length) throw new Error(errors.map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('\n'));
  const module = { exports: {} as { default?: unknown } };
  new Function('module', 'exports', result.outputText)(module, module.exports);
  const definitions = module.exports.default;
  if (!definitions || typeof definitions !== 'object' || Array.isArray(definitions)) throw new Error('Export default an object of device definitions');
  for (const [name, definition] of Object.entries(definitions)) {
    if (!definition || typeof definition.initialState !== 'function') throw new Error(`${name}: initialState must be a function`);
    for (const hook of ['onInput', 'onPacket']) if (definition[hook] !== undefined && typeof definition[hook] !== 'function') throw new Error(`${name}: ${hook} must be a function`);
  }
  return definitions as DeviceDefinitions;
}
