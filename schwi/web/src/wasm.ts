import type { Frame, GameAdapter, SimulationEvent } from './core.js';
export interface GameInstance<State, Input, Event extends SimulationEvent> {
  advanceTo(time: number): void | Promise<void>;
  readFrame(): Frame<State, Event>;
  dispatch?(input: Input): void | Promise<void>;
  exportTrace(): unknown | Promise<unknown>;
  dispose(): void;
}
export interface WasmGameDefinition<Module, Scenario, State, Input, Event extends SimulationEvent> {
  loadModule(): Module | Promise<Module>;
  create(module: Module, scenario: Scenario): GameInstance<State, Input, Event> | Promise<GameInstance<State, Input, Event>>;
}
/** No assumptions about your game's state schema, device classes or WASM bindings. */
export function createWasmGame<Module, Scenario, State, Input = never, Event extends SimulationEvent = SimulationEvent>(definition: WasmGameDefinition<Module, Scenario, State, Input, Event>): GameAdapter<Scenario, State, Input, Event> {
  let module: Module | undefined, instance: GameInstance<State, Input, Event> | undefined, scenario: Scenario;
  const rebuild = async () => {
    const next = await definition.create(module!, structuredClone(scenario));
    instance?.dispose(); instance = next;
  };
  return {
    async load(next) {
      module ??= await definition.loadModule();
      const candidateScenario = structuredClone(next);
      const candidate = await definition.create(module, structuredClone(candidateScenario));
      try { await candidate.advanceTo(0); } catch (error) { candidate.dispose(); throw error; }
      instance?.dispose(); instance = candidate; scenario = candidateScenario;
      return instance.readFrame();
    },
    async seek(time) {
      if (!instance) throw new Error('Load a scenario first');
      if (time < instance.readFrame().time) await rebuild();
      await instance!.advanceTo(time); return instance!.readFrame();
    },
    async dispatch(input) { if (!instance?.dispatch) throw new Error('This game does not accept inputs'); await instance.dispatch(input); return instance.readFrame(); },
    exportTrace() { if (!instance) throw new Error('Load a scenario first'); return instance.exportTrace(); },
    dispose() { instance?.dispose(); instance = undefined; },
  };
}
