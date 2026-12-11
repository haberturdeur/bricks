import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Simulator, createWasmGame } from '../dist/index.js';
import { createCatalogGame, createScenario } from '../dist/catalog/index.js';
import { compileDeviceDefinitions } from '../dist/compiler.js';
import createModule from '../dist/wasm/schwi.js';
const module = await createModule({ wasmBinary: await readFile(new URL('../dist/wasm/schwi.wasm', import.meta.url)) });

test('browser-defined game runs on Schwi queues, publishes event hooks and replays inputs', async () => {
  const definitions = compileDeviceDefinitions(`
    export default {
      station: { initialState: () => ({ sent: 0 }), onInput(ctx, state, text) { ctx.broadcast(text); state.sent++; } },
      player: { initialState: () => ({ points: 0, messages: [] }), onPacket(ctx, state, packet) { state.points += Number(packet.text); state.messages.push(packet.text); } },
    };
  `);
  const scenario = createScenario(Object.keys(definitions));
  const source = scenario.api.addDevice('station', { name: 'Station', x: 0, y: 0 });
  const player = scenario.api.addDevice('player', { name: 'Player', x: 10, y: 0 });
  scenario.api.setPacketProcessing(player, { arrivalDelay: 20, serviceTime: 100, capacity: 2 });
  scenario.api.sendAt(100, source, '3');
  scenario.api.sendAt(110, source, '4');
  const sim = new Simulator(createCatalogGame(() => module, definitions));
  const arrivals = [], starts = [], observedErrors = [];
  const off = sim.on('PacketArrived', (event, context) => arrivals.push({ event, context }));
  sim.on('PacketProcessingStarted', event => starts.push(event));
  sim.onError(error => observedErrors.push(error));
  await sim.load(scenario.finish());
  await sim.seek(125);
  assert.equal(sim.current.state.devices[player].state.points, 0, 'default radio delay is 20ms then receive delay is 20ms');
  await sim.seek(150);
  assert.equal(sim.current.state.devices[player].state.points, 3);
  assert.equal(starts.length, 1);
  await sim.seek(250);
  assert.equal(sim.current.state.devices[player].state.points, 7);
  assert.equal(arrivals.length, 2);
  await sim.dispatch({ target: source, text: '5' });
  await sim.seek(500);
  assert.equal(sim.current.state.devices[player].state.points, 12);
  await sim.seek(0);
  await sim.seek(500);
  assert.equal(sim.current.state.devices[player].state.points, 12, 'interactive inputs survive rewind');
  assert.equal(arrivals.length, 6, 'replay hooks are emitted with context');
  assert.ok(arrivals.every(a => typeof a.context.replay === 'boolean'));
  assert.equal((await sim.exportTrace()).inputs.length, 1);
  const previous = arrivals.length; off();
  await sim.seek(0); await sim.seek(500);
  assert.equal(arrivals.length, previous, 'unsubscribe removes hooks');
  assert.deepEqual(observedErrors, []);
  sim.dispose();
});

test('independent game instances and listener failures do not contaminate each other', async () => {
  const scenario = createScenario();
  const id = scenario.api.addDevice('receiver', { x: 0, y: 0 });
  const a = new Simulator(createCatalogGame(() => module));
  const b = new Simulator(createCatalogGame(() => module));
  await Promise.all([a.load(scenario.finish()), b.load(scenario.finish())]);
  const errors = [];
  a.onError(error => errors.push(error.message));
  a.onFrame(() => { throw new Error('Host callback failed'); });
  await a.seek(100);
  assert.equal(a.current.time, 100); assert.equal(b.current.time, 0);
  assert.ok(errors.includes('Host callback failed'));
  await assert.rejects(a.dispatch({ target: -1, text: 'bad' }), /Invalid/);
  await a.seek(200);
  assert.equal(a.current.state.devices[id].received, 0);
  a.dispose(); b.dispose();
  await assert.rejects(a.seek(1), /disposed/);
});

test('custom C++ game adapters can use an entirely different state and input schema', async () => {
  let deleted = 0;
  const game = createWasmGame({ loadModule: () => ({ engine: true }), create(_module, scenario) {
    let time = 0, score = scenario.score;
    return { advanceTo(t) { time = t; }, readFrame() { return { time, duration: 1000, state: { score }, events: [] }; }, dispatch(points) { score += points; }, exportTrace() { return { score }; }, dispose() { deleted++; } };
  } });
  const sim = new Simulator(game);
  await sim.load({ score: 10 }); await sim.dispatch(5);
  assert.equal(sim.current.state.score, 15);
  await sim.seek(500); await sim.seek(0);
  assert.equal(sim.current.state.score, 10, 'custom adapter controls reconstruction');
  sim.dispose(); await Promise.resolve(); await Promise.resolve();
  assert.ok(deleted >= 1);
});

test('browser device contexts expire and synchronous handlers are required', async () => {
  let retained;
  const definitions = { device: { initialState: () => ({ ok: true }), onInput(context) { retained = context; } } };
  const plan = createScenario(['device']); const id = plan.api.addDevice('device', { x: 0, y: 0 });
  plan.api.sendAt(0, id, 'test');
  const sim = new Simulator(createCatalogGame(() => module, definitions));
  await sim.load(plan.finish());
  let message;
  try { retained.now(); } catch (e) { message = typeof e === 'number' || e?.excPtr !== undefined ? module.getExceptionMessage(e).join(':') : String(e); }
  assert.match(message, /only valid during a handler/);
  retained.delete(); sim.dispose();
  const asyncDefinitions = { device: { initialState: () => ({}), onInput: () => Promise.resolve({}) } };
  const asyncGame = new Simulator(createCatalogGame(() => module, asyncDefinitions));
  await assert.rejects(asyncGame.load(plan.finish()), /synchronous/); asyncGame.dispose();
});

test('event hooks remain lossless beyond the inspector window and do not fire future deliveries early', async () => {
  const scenario = createScenario();
  scenario.api.configure({ duration: 10000 });
  const sender = scenario.api.addDevice('beacon', { x: 0, y: 0 });
  scenario.api.addDevice('receiver', { x: 10, y: 0 });
  for (let i = 0; i < 300; ++i) scenario.api.sendAt(i, sender, String(i));
  const sim = new Simulator(createCatalogGame(() => module));
  const arrivals = [], deliveries = [];
  sim.on('PacketArrived', event => arrivals.push(event));
  sim.on('PacketDelivered', event => deliveries.push(event));
  await sim.load(scenario.finish());
  await sim.seek(10);
  assert.equal(deliveries.length, 0, 'future radio delivery is buffered');
  await sim.seek(7000);
  assert.equal(arrivals.length, 300);
  assert.equal(deliveries.length, 300);
  assert.ok(sim.current.state.log.length <= 400);
  assert.equal(sim.current.state.devices[1].queue.arrived, 300);
  sim.dispose();
});

test('failed game loads preserve the current instance and its rewind scenario', async () => {
  const adapter = createWasmGame({ loadModule: () => ({}), create(_module, scenario) {
    if (scenario.fail) throw new Error('Invalid game setup');
    let time = 0;
    return { advanceTo(next) { time = next; }, readFrame() { return { time, duration: 1000, state: { label: scenario.label }, events: [] }; }, exportTrace() { return {}; }, dispose() {} };
  } });
  const sim = new Simulator(adapter);
  await sim.load({ label: 'original' }); await sim.seek(500);
  await assert.rejects(sim.load({ label: 'bad', fail: true }), /Invalid game setup/);
  assert.equal(sim.current.state.label, 'original');
  await sim.seek(0);
  assert.equal(sim.current.state.label, 'original');
  sim.dispose();
});
