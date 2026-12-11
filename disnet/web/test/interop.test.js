import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MeshClient } from '../src/client.js';
import { encodePacket, encodeHello, encodeRecord, Scope, Role, Kind } from '../src/protocol.js';
let directory, executable;
before(() => {
  directory = mkdtempSync(join(tmpdir(), 'disnet-web-'));
  executable = join(directory, 'peer');
  execFileSync(process.env.CXX || 'c++', ['-std=c++20', '-Wall', '-Wextra', '-Wpedantic', '-O1',
    '-I' + fileURLToPath(new URL('../../include', import.meta.url)),
    fileURLToPath(new URL('./peer.cpp', import.meta.url)), '-o', executable]);
});
after(() => { if (directory) rmSync(directory, { recursive: true, force: true }); });
test('JavaScript wire vectors equal independently encoded C++ packets and records', () => {
  const boot = 0xfedcba9876543210n, station = '020000000002';
  const packet = encodePacket({ domain: 7, origin: station, target: 'ffffffffffff', boot, sequence: 42,
    scope: Scope.Neighborhood, costLimit: 1, cost: 0, positive: 0, physical: 0, physicalLimit: 32, payload: Uint8Array.of(0x7d, 0x7e, 0) });
  const hello = encodeHello({ nonce: 0xabcdef0123456789n, station, boot, domain: 7, role: Role.Usb });
  const expected = [packet, hello, encodeRecord(Kind.Hello, hello)].map(x => Buffer.from(x).toString('hex'));
  assert.deepEqual(execFileSync(executable, ['--vectors'], { encoding: 'utf8' }).trim().split('\n'), expected);
});
function event(target, type, predicate = () => true) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { target.removeEventListener(type, listener); reject(new Error(`Timed out: ${type}`)); }, 4000);
    function listener(e) { if (predicate(e.detail)) { clearTimeout(timer); target.removeEventListener(type, listener); resolve(e.detail); } }
    target.addEventListener(type, listener);
  });
}
for (const role of [Role.Usb, Role.Ethernet, Role.BluetoothPeer, Role.BluetoothIntermediary]) {
  test(`browser client exchanges maximum payload with C++ StreamLink/Mesh, role ${role}`, async t => {
    const child = spawn(executable, [String(role)], { stdio: ['pipe', 'pipe', 'pipe'] });
    let diagnostics = ''; child.stderr.on('data', x => { diagnostics += x; });
    const exit = new Promise(resolve => child.on('exit', code => resolve(code)));
    const client = new MeshClient({ self: '020000000001', boot: 0x123456789abcdef0n, domain: 7 });
    t.after(async () => { await client.disconnect(); child.kill(); await exit; });
    const ready = event(client, 'state', x => x.state === 'ready');
    client.connect({ role,
      start(receive, closed) { child.stdout.on('data', x => {
        // Force arbitrary byte fragmentation at the real protocol boundary.
        for (const byte of x) receive(Uint8Array.of(byte));
      }); child.stdout.on('end', () => closed('EOF')); },
      write(data) { return new Promise((resolve, reject) => child.stdin.write(data, error => error ? reject(error) : resolve())); },
      async close() { child.stdin.end(); },
    });
    await ready; assert.equal(client.peer.boot, 0xfedcba9876543210n);
    const payload = Uint8Array.from({ length: 184 }, (_, i) => i % 2 ? 0x7d : 0x7e);
    let evidence = 0; client.addEventListener('neighborhood', () => evidence++);
    const log = event(client, 'log', x => x.framed);
    const reply = event(client, 'message'); assert.equal(client.send(payload, { scope: Scope.LocalExchange }), 'Queued');
    assert.deepEqual((await reply).payload, payload); assert.equal(evidence, role === Role.Ethernet ? 0 : 1);
    assert.deepEqual((await log).bytes, new TextEncoder().encode('log\n~'));
    await client.disconnect(); assert.equal(await exit, 0, diagnostics);
  });
}
