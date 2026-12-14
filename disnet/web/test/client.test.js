import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MeshClient, bindPageLifecycle } from '../src/client.js';
import { Session } from '../src/session.js';
import { Role, PacketKind, PAYLOAD_BYTES, HEADER_BYTES, encodePacket } from '../src/protocol.js';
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
const packet = (extra = {}) => ({ domain: 7, origin: '020000000002', targets: [], boot: 2, sequence: 1,
  kind: PacketKind.Flood, ttl: 3, priority: 0, payload: Uint8Array.of(9), ...extra });
test('client delivers once; every later copy is a duplicate', async () => {
  const { client, transport } = setup(); await flush(); assert.ok(client.ready);
  const data = [];
  client.addEventListener('message', e => data.push(e.detail));
  transport.inject(packet({ ttl: 2 })); await flush();
  transport.inject(packet({ ttl: 2 })); await flush();
  assert.equal(data.length, 1); assert.equal(data[0].ttl, 1); assert.equal(client.stats.duplicates, 1);
  transport.inject(packet({ ttl: 5, payload: Uint8Array.of(7) })); assert.equal(client.stats.conflicts, 1);
  transport.inject(packet({ sequence: 2, boot: 999 })); assert.equal(client.stats.identityConflicts, 1);
  transport.inject(packet({ sequence: 2 })); assert.equal(data.length, 2); await client.disconnect();
});
test('a message is delivered when it names no target, or this station among its targets', async () => {
  const { client, transport } = setup(); await flush(); const data = [];
  client.addEventListener('message', e => data.push(e.detail));
  transport.inject(packet({ sequence: 1, targets: ['020000000009'] }));
  transport.inject(packet({ sequence: 2, targets: ['020000000009', '020000000001'] }));
  transport.inject(packet({ sequence: 3 })); await flush();
  assert.deepEqual(data.map(d => d.sequence), [2, 3]); assert.deepEqual(data[0].targets, ['020000000009', '020000000001']);
  assert.throws(() => client.send(Uint8Array.of(1), { targets: Array(16).fill('020000000009') }));
  assert.equal(client.send(new Uint8Array(PAYLOAD_BYTES), { kind: PacketKind.Flood, ttl: 2,
    targets: ['020000000009', '02000000000a'] }), 'TooLarge');
  await client.disconnect();
});
test('a neighbourhood message crosses USB and Bluetooth but not Ethernet', async () => {
  for (const [role, count] of [[Role.Ethernet, 0], [Role.Usb, 1], [Role.Bluetooth, 1]]) {
    const { client, transport } = setup(role); await flush(); let data = 0;
    client.addEventListener('message', () => { data++; });
    transport.inject(packet({ kind: PacketKind.Neighborhood, ttl: 1 })); assert.equal(data, count); await client.disconnect();
  }
});
test('admission copies payload; disconnect drops queues and old callbacks', async () => {
  const { client, peer, transport } = setup(); await flush();
  const payload = Uint8Array.of(4); assert.equal(client.send(payload), 'Queued'); payload[0] = 9; await flush();
  assert.equal(peer.receive().bytes[HEADER_BYTES], 4);
  assert.equal(client.send(new Uint8Array(PAYLOAD_BYTES + 1)), 'TooLarge');
  assert.throws(() => client.send(Uint8Array.of(1), { kind: PacketKind.Root, ttl: 1 }));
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
  assert.equal(new DataView(received.bytes.buffer).getUint32(10, true), 1);
  assert.equal(peer.receive(), null); await client.disconnect();
});
