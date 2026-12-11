# @bricks/schwi-web

A framework-independent simulator library for games built on Schwi. The package
provides a headless controller, typed state and event subscriptions, a WASM adapter
interface, and an optional visualizer/controller that mounts inside any element.
See the [feature doc](../docs/web-embedding.md).

The core entry point has no runtime dependencies and does not import Monaco or
TypeScript. The optional compiler entry point imports TypeScript. UI styles live
inside a Shadow DOM; multiple mounted games have independent state and controls.

## Build and embed

From this directory:

```sh
npm ci
source /path/to/emsdk/emsdk_env.sh
npm run build:wasm
npm run build
```

`dist/` contains ESM modules, declarations, and the generic Schwi device-host WASM.
Serve that directory as static assets, install this package from its local path,
or bundle its exports with your application. The package has not been published
to npm. A host bundler should copy `dist/wasm/` to its chosen asset path and pass
that URL to `loadDeviceHost`; direct static ESM deployments can use the default.

```ts
import { Simulator, mountVisualizer, loadDeviceHost } from '@bricks/schwi-web';
import { createCatalogGame, createScenario } from '@bricks/schwi-web/catalog';

const scenario = createScenario();
const source = scenario.api.addDevice('beacon', { x: 0, y: 0 });
const target = scenario.api.addDevice('receiver', { x: 80, y: 0 });
scenario.api.setPath(target, [{ time: 4000, x: 0, y: 0 }]);
scenario.api.setPacketProcessing(target, { arrivalDelay: 10, serviceTime: 50, capacity: 4 });
scenario.api.sendAt(3000, source, 'Hello');

const simulator = new Simulator(createCatalogGame(() =>
  loadDeviceHost('/assets/schwi/schwi.js')));
const view = mountVisualizer(document.querySelector('#game')!, simulator, {
  project: state => ({ devices: state.devices, range: state.range }),
});
const unsubscribe = simulator.on('PacketProcessingStarted', (event, context) => {
  console.log(event.time, event.target, context.replay);
});
await simulator.load(scenario.finish());
simulator.play();
// await simulator.seek(2500);
// await simulator.dispatch({ target: source, text: 'Host input' });
// const trace = await simulator.exportTrace();
// unsubscribe(); view.destroy(); simulator.dispose();
```

A visualizer does not own the simulator. `destroy()` removes only that view and
its subscriptions. `dispose()` stops the simulator and releases its adapter when
pending work completes. `pause`, `seek`, `load`, `dispatch`, `exportTrace`, `onFrame`,
`on`, and `onError` are also available without mounting a view.

`mountVisualizer` takes a `project` function so your game can use its own state
schema. An optional `onMove(device, position, time)` adds an Edit positions control;
your host decides how to update and reload its scenario. `onSelect` can connect
selection to host UI. The optional view is deliberately small: a map, playback,
time scrubber, device state inspector, and event list. Host pages own authoring UI.

## Define devices in the browser

The shipped generic WASM host supports classes whose state and synchronous
handlers are JavaScript functions. They still use the real C++ Schwi scheduler,
smooth movement callbacks, radio model, and per-device receive queues. State must
be JSON serializable. Each device gets its own `initialState()` result.

```ts
const definitions = {
  station: {
    initialState: () => ({ sent: 0 }),
    onInput(ctx, state, text) { ctx.broadcast(text); state.sent++; },
  },
  player: {
    initialState: () => ({ points: 0 }),
    onPacket(ctx, state, packet) { state.points += JSON.parse(packet.text).points; },
  },
};
const scenario = createScenario(Object.keys(definitions));
const station = scenario.api.addDevice('station', { x: 0, y: 0 });
const player = scenario.api.addDevice('player', { x: 20, y: 0 });
scenario.api.sendAt(100, station, JSON.stringify({ points: 3 }));
const simulator = new Simulator(createCatalogGame(() => loadDeviceHost(), definitions));
await simulator.load(scenario.finish());
await simulator.seek(200);
console.log(simulator.current!.state.devices[player].state); // { points: 3 }
```

`onInput(ctx, state, text)` receives predefined Send inputs. `onPacket(ctx, state,
{source, rssi, text})` runs when the receive worker starts processing. Both can
mutate state or return its replacement. `ctx.now()` is simulated milliseconds,
`ctx.self()` is the device ID, and `ctx.broadcast(text)` sends up to 1024 UTF-8
bytes. Contexts expire after the handler returns; handlers/factories must be
synchronous. Device names cannot shadow beacon/relay/receiver. Custom classes own
their protocol; the built-in relay's framing/deduplication is not applied to them.

To author these definitions as TypeScript in an editor, install `typescript` in
your host application and import the optional
`compileDeviceDefinitions` from `@bricks/schwi-web/compiler`. It transpiles a source
string containing `export default { ...definitions... }` and returns the functions.
It accepts self-contained code; imports and asynchronous handlers are not supported.
Only compilation uses TypeScript; the scheduler stays in WASM. Browser definitions
are application code and execute with the host page's capabilities. For execution
isolation or a watchdog, put a game adapter inside a worker.

## Hooks, queues and replay

`onFrame` receives `{time, duration, state, events}`. `on(kind, handler)` subscribes
to a lifecycle name, e.g. `PacketArrived`, `PacketProcessingStarted`,
`PacketProcessingCompleted`, `PacketQueueOverflow`, or `*` for all events. Events
have stable IDs, simulated times, source/target IDs and causal parent IDs. Incremental
reads preserve events even when the UI's recent log window rolls over. Future
scheduled deliveries are buffered until their simulated time.

Observers run after an advance, not inside a native packet handler. Authoritative
game reactions belong in device handlers, where they run at the event time. A hook
can submit a host input through `dispatch` for the current playhead. Manual seeks
and initial load report `context.replay = true`; playback and host inputs report
false. Rewind rebuilds the instance and emits replayed events again. Unsubscribe
or inspect `replay` before using hooks for external side effects.

Inputs submitted through the catalog adapter are retained for replay and included
in trace export. `load` starts a new scenario and clears input history. Keep
factories and handlers deterministic: external mutable closures, wall-clock time,
and `Math.random()` are outside Schwi's replay model. Listener failures go to
`onError` and do not prevent other listeners or corrupt the simulation command queue.

Queue settings are setup data. Changing them in an authoring UI should reload a
modified scenario; native Schwi rejects changing queue config with packets in
flight. Snapshots include per-device queue state, configuration and game state.

## Bring a compiled C++ game

Use `createWasmGame({loadModule, create})` around any precompiled game module.
`create(module, scenario)` returns an instance implementing:

- `advanceTo(time)` to advance simulated milliseconds;
- `readFrame()` to return `{time, duration, state, events}`;
- optional `dispatch(input)` for your game's input schema;
- `exportTrace()` and `dispose()`.

The adapter recreates your instance on rewind. Define event IDs and return each
relevant event at least once; the controller deduplicates IDs between advances.
Custom adapters own their input-replay policy. Neither your state nor input schema
must match the catalog. C++ device definitions can be compiled with Emscripten
outside the browser; no browser C++ compiler is bundled.

## Tests and demos

`npm test` runs integration tests against the built generic WASM host, including
browser-authored games, hooks, queues, input replay, state isolation, custom adapters,
and context lifetime. Build WASM and run `npm run build` first.

The source worktree `feat-schwi-playground` also contains the original playground
and `library.html` embedding demo. Those applications are not copied here. The library's own tests use
its `dist/wasm/` assets and do not depend on the sibling playground.
