import { createWasmGame } from '../wasm.js';
import type { SimulationEvent, GameAdapter } from '../core.js';
import { validatePlan } from './layout.js';
import type { Plan, Snapshot, CheckResult, WasmModule, DeviceDefinitions, CppError } from './types.js';
export interface CatalogState extends Snapshot { checks: CheckResult[] }
export interface GameInput { target: number; text: string; hops?: number }

/** Adapter for the shipped device host; definitions are ordinary JS functions. */
export function createCatalogGame(loadModule: () => WasmModule | Promise<WasmModule>, definitions: DeviceDefinitions = {}): GameAdapter<Plan, CatalogState, GameInput> {
  const inputs: { time: number; input: GameInput }[] = [];
  const adapter = createWasmGame<WasmModule, Plan, CatalogState, GameInput>({
    loadModule,
    create(module, input) {
      const plan = validatePlan(input);
      const native = new module.Playground(plan.threshold, plan.delay);
      // Convert thrown C++ exceptions into useful errors at the boundary. Emscripten before 5.0.5 throws
      // the exception pointer as a number; later releases throw a CppException object carrying `excPtr`.
      const isCppError = (error: unknown): error is CppError =>
        typeof error === 'number' || (typeof error === 'object' && error !== null && 'excPtr' in error);
      const engine = new Proxy(native, { get(target, key) {
        const member = Reflect.get(target, key);
        if (typeof member !== 'function') return member;
        return (...args: unknown[]) => { try { return member.apply(target, args); } catch (error) {
          throw isCppError(error) ? new Error(module.getExceptionMessage(error).join(': ')) : error;
        } };
      } });
      const builtins = new Set(['beacon', 'relay', 'receiver']);
      for (const device of plan.devices) if (!builtins.has(device.kind) && !definitions[device.kind]) { engine.delete(); throw new Error(`Missing definition for ${device.kind}`); }
      try {
        for (const [kind, definition] of Object.entries(definitions)) engine.registerDeviceDefinition(kind, definition);
        for (const device of plan.devices) {
          const id = engine.addDevice(device.kind, device.name, device.x, device.y);
          if (device.processing) engine.setPacketProcessing(id, device.processing.arrivalDelay, device.processing.serviceTime, device.processing.capacity ?? -1);
        }
        for (const path of plan.paths) for (const frame of path.keyframes) engine.setKeyframe(frame.time, path.id, frame.x, frame.y);
        for (const command of plan.commands) engine.scheduleSend(command.time, command.id, command.text, command.hops);
        for (const entry of inputs) engine.scheduleSend(entry.time, entry.input.target, entry.input.text, entry.input.hops ?? 4);
      } catch (error) { engine.delete(); throw error; }
      let now = 0, cursor = 0;
      let pending: SimulationEvent[] = [], ready: SimulationEvent[] = [];
      const checks: CheckResult[] = [];
      const snapshot = (): Snapshot => JSON.parse(engine.snapshot());
      const instance = {
        advanceTo(time: number) {
          if (!Number.isFinite(time) || time < now || time > plan.duration) throw new Error('Invalid simulation time');
          const milestones = new Set([...plan.assertions.filter(a => a.time >= now && a.time <= time).map(a => a.time), time]);
          for (const at of [...milestones].sort((a, b) => a - b)) {
            engine.runUntil(at);
            for (const assertion of plan.assertions) if (assertion.time === at && !checks.some(c => c.index === assertion.index)) {
              const actual = snapshot().devices[assertion.id].received;
              checks.push({ ...assertion, actual, passed: actual >= assertion.minimum });
            }
          }
          now = time;
          const batch: { next: number; events: SimulationEvent[] } = JSON.parse(engine.readEvents(cursor));
          cursor = batch.next;
          pending.push(...batch.events);
          ready = pending.filter(e => e.time <= now);
          pending = pending.filter(e => e.time > now);
        },
        readFrame() { return { time: now, duration: plan.duration, state: { ...snapshot(), checks: structuredClone(checks) }, events: ready }; },
        // Inputs are delivered through the same predefined Send event as scenarios.
        dispatch(input: GameInput): void {
          if (!Number.isInteger(input.target) || input.target < 0 || input.target >= plan.devices.length ||
              typeof input.text !== 'string' || new TextEncoder().encode(input.text).length > 1024 ||
              (input.hops !== undefined && (!Number.isInteger(input.hops) || input.hops < 0 || input.hops > 8))) throw new Error('Invalid game input');
          if (inputs.length >= 2048) throw new Error('Maximum 2048 interactive inputs');
          engine.scheduleSend(now, input.target, input.text, input.hops ?? 4);
          inputs.push({ time: now, input: structuredClone(input) });
          this.advanceTo(now);
        },
        exportTrace() { return { visualization: JSON.parse(engine.exportJson()), snapshot: snapshot(), plan, checks, inputs: structuredClone(inputs) }; },
        dispose() { engine.delete(); },
      };
      return instance;
    },
  });
  return { ...adapter, async load(plan) {
    const previous = inputs.splice(0);
    try { return await adapter.load(plan); }
    catch (error) { inputs.push(...previous); throw error; }
  } };
}
