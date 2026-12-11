import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as p from '../src/protocol.js';
import { Session } from '../src/session.js';
export const packet = (overrides = {}) => ({ domain: 7, origin: '020000000001', target: p.BROADCAST,
  boot: 0xfedcba9876543210n, sequence: 42, scope: p.Scope.Neighborhood, costLimit: 1,
  cost: 0, positive: 0, physical: 0, physicalLimit: 32, payload: Uint8Array.of(0x7d, 0x7e, 0), ...overrides });
const config = (n, role = p.Role.Usb) => ({ self: `02000000000${n}`, boot: BigInt(n), domain: 7, role, nonce: BigInt(n + 10) });
export function exchange(a, b, now = 0) {
  for (let i = 0; i < 10; i++) {
    let progress = false;
    for (const [from, to] of [[a, b], [b, a]]) {
      const w = from.takeWrite(now);
      if (w) { from.completeWrite(w.token, now); to.feed(w.bytes, now); progress = true; }
    }
    if (!progress) return;
  }
  throw new Error('Unbounded handshake');
}
test('codec preserves 64-bit identity, rejects truncations and invalid paths', () => {
  const original = packet(), wire = p.encodePacket(original);
  assert.deepEqual(p.decodePacket(wire), original);
  for (let i = 0; i < wire.length; i++) assert.equal(p.decodePacket(wire.slice(0, i)), null);
  assert.equal(p.decodePacket(new Uint8Array([...wire, 0])), null);
  assert.equal(p.traverse(original, p.Role.Ethernet), null);
  assert.equal(p.traverse(original, p.Role.Usb).cost, 0);
  assert.equal(p.traverse(original, p.Role.BluetoothPeer).cost, 1);
  assert.equal(p.traverse(packet({ physical: 32 }), p.Role.Usb), null);
  assert.equal(p.traverse(packet({ scope: p.Scope.LocalExchange, costLimit: 2 }), p.Role.Ethernet).cost, 2);
});
test('CRC known vector, fragmented framing and bounded corruption recovery', () => {
  assert.equal(p.crc32c(new TextEncoder().encode('123456789')), 0xe3069283);
  const body = Uint8Array.from({ length: 249 }, (_, i) => i % 2 ? 0x7e : 0x7d);
  const wire = p.encodeRecord(p.Kind.Mesh, body);
  for (let split = 0; split <= wire.length; split++) {
    const decoder = new p.RecordDecoder(), records = [];
    decoder.feed(wire.slice(0, split), r => records.push(r)); decoder.feed(wire.slice(split), r => records.push(r));
    assert.deepEqual(records, [{ kind: p.Kind.Mesh, body }]);
  }
  const decoder = new p.RecordDecoder(), records = [];
  decoder.feed(Uint8Array.from([0x7e, 0xff, 0xff, ...new Uint8Array(10000), 0x7e]), r => records.push(r));
  const bad = wire.slice(); bad[5] ^= 1; decoder.feed(bad, r => records.push(r));
  decoder.feed(wire, r => records.push(r));
  assert.equal(records.length, 1); assert.equal(decoder.rejected, 2);
});
test('session admits both confirmations, carries full datagram, services heartbeat', () => {
  const a = new Session(config(1)), b = new Session(config(2));
  assert.equal(a.send(p.encodePacket(packet()), 0), false);
  exchange(a, b); assert.ok(a.ready && b.ready);
  const data = p.encodePacket(packet({ payload: new Uint8Array(184) }));
  assert.ok(a.send(data, 10)); exchange(a, b, 10);
  assert.deepEqual(b.receive().bytes, data);
  for (const now of [2000, 4000, 6000, 8000]) exchange(a, b, now);
  assert.ok(a.ready && b.ready);
});
test('session mismatches, stalled writes, suspension and stale reconnect nonce fail safely', () => {
  const a = new Session(config(1)), b = new Session(config(2, p.Role.Ethernet));
  exchange(a, b); a.takeWrite(6000); assert.equal(a.active, false); assert.equal(b.active, false);
  const stalled = new Session(config(1)); const write = stalled.takeWrite(0);
  stalled.completeWrite(write.token, 2000); assert.equal(stalled.active, false);
  const c = new Session(config(1)), d = new Session(config(2)); exchange(c, d);
  c.feed(p.encodeRecord(p.Kind.Ping, p.nonceBody(999n, 11n, p.counterBytes(1))), 10);
  assert.equal(c.stats.stale, 1);
  c.feed(p.encodeRecord(p.Kind.Ping, p.nonceBody(12n, 11n, p.counterBytes(1))), 6000);
  assert.equal(c.active, false);
});
test('session bounds receive queue and prioritizes heartbeat over continuous data', () => {
  const a = new Session(config(1)), b = new Session(config(2)); exchange(a, b);
  for (let i = 0; i < 6; i++) { assert.ok(a.send(p.encodePacket(packet()), 1)); exchange(a, b, 1); }
  assert.equal(b.stats.overflow, 2);
  assert.equal(a.send(p.encodePacket(packet()), 2000), false);
  exchange(a, b, 2000); assert.ok(a.send(p.encodePacket(packet()), 2000));
});
test('new session nonce rejects captured data from a previous connection', () => {
  const a = new Session(config(1)), b = new Session(config(2)); exchange(a, b);
  assert.ok(a.send(p.encodePacket(packet()), 0)); const old = a.takeWrite(0);
  const nextA = new Session({ ...config(1), nonce: 101n }), nextB = new Session({ ...config(2), nonce: 102n });
  exchange(nextA, nextB); nextB.feed(old.bytes, 1);
  assert.equal(nextB.receive(), null); assert.equal(nextB.stats.stale, 1);
});
test('raw boot/panic bytes are diagnostics, valid records remain separate at every split', () => {
  const boot = new TextEncoder().encode('ESP boot\n'), panic = new TextEncoder().encode('Guru Meditation\n');
  const frame = p.encodeRecord(p.Kind.Hello, p.encodeHello({ station: '020000000002', nonce: 12n, boot: 2n, domain: 7, role: p.Role.Usb }));
  const stream = Uint8Array.from([...boot, ...frame, ...panic, ...frame]);
  for (let split = 0; split <= stream.length; split++) {
    const decoder = new p.RecordDecoder(), raw = [], records = [];
    decoder.feed(stream.slice(0, split), r => records.push(r), x => raw.push(...x));
    decoder.feed(stream.slice(split), r => records.push(r), x => raw.push(...x));
    assert.deepEqual(raw, [...boot, ...panic]); assert.equal(records.length, 2);
  }
});
test('log records validate nonces and admission, bound queues, and do not replace heartbeat', () => {
  const a = new Session(config(1)), b = new Session(config(2));
  const record = p.encodeRecord(p.Kind.Log, p.nonceBody(12n, 11n, new TextEncoder().encode('test\n')));
  a.feed(record, 0); assert.equal(a.receiveLog(), null);
  exchange(a, b);
  a.feed(record, 10); assert.equal(a.receiveLog().framed, true); assert.equal(a.receive(), null);
  a.feed(p.encodeRecord(p.Kind.Log, p.nonceBody(999n, 11n, Uint8Array.of(1))), 10);
  assert.equal(a.receiveLog(), null);
  for (let i = 0; i < 10; i++) a.feed(record, 1000);
  assert.equal(a.stats.logOverflow, 10);
  for (let i = 0; i < 8; i++) assert.ok(a.receiveLog());
  assert.equal(a.receiveLog(), null);
  a.feed(record, 5999); a.takeWrite(6000); assert.equal(a.active, false);
});
