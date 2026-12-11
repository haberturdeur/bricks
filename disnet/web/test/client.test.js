import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MeshClient, bindPageLifecycle } from '../src/client.js';
import { Session } from '../src/session.js';
import { Role, Scope, encodePacket } from '../src/protocol.js';
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
function setup(role = Role.Usb) {
  let now = 0, receive, closed;
  const peer = new Session({ self: '020000000002', boot: 2n, nonce: 22n, domain: 7, role });
  const transport = { role, start(r, c) { receive = r; closed = c; },
    async write(data) { peer.feed(data, now); this.pump(); }, async close() {},
    pump() { for (let w; (w = peer.takeWrite(now));) { peer.completeWrite(w.token, now); receive(w.bytes); } },
    inject(p) { assert.ok(peer.send(encodePacket(p), now)); this.pump(); }, closed: () => closed('unplug') };
  const client = new MeshClient({ self: '020000000001', boot: 1n, domain: 7, nonce: () => 11n, autoPoll: false, clock: () => now });
  client.connect(transport);
  return { client, peer, transport, time(t) { now = t; } };
}
const packet = (extra = {}) => ({ domain: 7, origin: '020000000002', target: 'ffffffffffff', boot: 2n, sequence: 1,
  scope: Scope.LocalExchange, costLimit: 2, cost: 0, positive: 0, physical: 0, physicalLimit: 32, payload: Uint8Array.of(9), ...extra });
test('client delivers cheaper neighborhood evidence once without repeating data', async () => {
  const { client, transport } = setup(); await flush(); assert.ok(client.ready);
  const data = [], evidence = [];
  client.addEventListener('message', e => data.push(e.detail)); client.addEventListener('neighborhood', e => evidence.push(e.detail));
  transport.inject(packet({ cost: 2, positive: 1, physical: 1 })); await flush();
  transport.inject(packet()); await flush(); transport.inject(packet()); await flush();
  assert.equal(data.length, 1); assert.equal(data[0].cost, 2); assert.equal(evidence.length, 1); assert.equal(evidence[0].cost, 0);
  transport.inject(packet({ payload: Uint8Array.of(7) })); assert.equal(client.stats.conflicts, 1);
  transport.inject(packet({ sequence: 2, boot: 999n })); assert.equal(client.stats.identityConflicts, 1);
  transport.inject(packet({ sequence: 2, scope: Scope.Mesh })); assert.equal(evidence.length, 1);
  assert.equal(data.length, 2); await client.disconnect();
});
test('Ethernet data is not neighborhood; USB and intermediary are cost zero', async () => {
  for (const [role, cost, count] of [[Role.Ethernet, 2, 0], [Role.Usb, 0, 1], [Role.BluetoothPeer, 1, 1], [Role.BluetoothIntermediary, 0, 1]]) {
    const { client, transport } = setup(role); await flush(); let data, evidence = 0;
    client.addEventListener('message', e => { data = e.detail; }); client.addEventListener('neighborhood', () => evidence++);
    transport.inject(packet()); assert.equal(data.cost, cost); assert.equal(evidence, count); await client.disconnect();
  }
});
test('admission copies payload; disconnect drops queues and old callbacks', async () => {
  const { client, peer, transport } = setup(); await flush();
  const payload = Uint8Array.of(4); assert.equal(client.send(payload), 'Queued'); payload[0] = 9; await flush();
  assert.equal(peer.receive().bytes[40], 4);
  assert.equal(client.send(new Uint8Array(185)), 'TooLarge');
  await client.disconnect(); transport.pump(); assert.equal(client.ready, false);
  assert.equal(client.send(payload), 'NotReady');
});
test('bounded admission, expiry and lifecycle release', async () => {
  const { client, transport, time } = setup(); await flush();
  transport.write = () => new Promise(() => {});
  assert.equal(client.send(Uint8Array.of(1)), 'Queued');
  for (let i = 0; i < 4; i++) assert.equal(client.send(Uint8Array.of(i)), 'Queued');
  assert.equal(client.send(Uint8Array.of(5)), 'Busy'); assert.equal(client.writable, false);
  time(2000); client.poll(); assert.equal(client.ready, false);
  const next = setup(); await flush();
  const document = new EventTarget(), window = new EventTarget(); const unbind = bindPageLifecycle(next.client, document, window);
  document.dispatchEvent(new Event('freeze')); assert.equal(next.client.ready, false); unbind(); await next.client.disconnect();
});
test('reconnect preserves station/sequence and ignores delayed old completion', async () => {
  const { client, peer, transport } = setup(); await flush();
  let finish;
  transport.write = () => new Promise(resolve => { finish = resolve; });
  client.send(Uint8Array.of(1)); await flush(); await client.disconnect();
  const nextPeer = new Session({ self: '020000000003', boot: 3n, nonce: 33n, domain: 7, role: Role.Usb });
  let receive;
  client.connect({ role: Role.Usb, start(r) { receive = r; }, async close() {}, async write(data) {
    nextPeer.feed(data, 0);
    for (let w; (w = nextPeer.takeWrite(0));) { nextPeer.completeWrite(w.token, 0); receive(w.bytes); }
  } });
  await flush(); finish(); await flush(); assert.ok(client.ready);
  assert.equal(client.send(Uint8Array.of(2)), 'Queued'); await flush();
  const received = nextPeer.receive();
  assert.equal(new DataView(received.bytes.buffer).getUint32(28, true), 1);
  assert.equal(peer.receive(), null); await client.disconnect();
});
