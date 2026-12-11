// Run only with a held lease and this fixture installed. Never discovers hardware by itself.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { MeshClient } from '../../web/src/client.js';
import { PacketKind, Kind, PAYLOAD_BYTES, encodeRecord, nonceBody } from '../../web/src/protocol.js';

const [python, port] = process.argv.slice(2);
if (!python || !port) throw new Error('Usage: node check.mjs PYTHON_WITH_PYSERIAL BENCHD_CONSOLE_PATH');
const child = spawn(python, [fileURLToPath(new URL('./serial_bridge.py', import.meta.url)), port], { stdio: ['pipe', 'pipe', 'inherit'] });
let receive = null, raw = [], logs = [], states = [], errors = [];
let exitCode;
child.on('exit', code => { exitCode = code; });
child.stdout.on('data', data => {
  raw.push(Buffer.from(data));
  receive?.(new Uint8Array(data));
});
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function write(data) { return new Promise((resolve, reject) => child.stdin.write(data, error => error ? reject(error) : resolve())); }
const client = new MeshClient({ self: '02000000beef', domain: 7 });
client.addEventListener('log', e => logs.push(e.detail));
client.addEventListener('state', e => states.push(e.detail.state));
client.addEventListener('error', e => errors.push(String(e.detail)));
function connect() {
  client.connect({ role: 2, start(callback) { receive = callback; }, write,
    async close() { receive = null; } }); // Keep physical port open to test timeout without USB reset.
}
async function until(predicate, timeout = 8000) {
  const end = performance.now() + timeout;
  while (!predicate()) {
    if (exitCode !== undefined) throw new Error(`Serial bridge exited: ${exitCode}`);
    if (performance.now() > end) throw new Error('Condition timed out');
    await pause(10);
  }
}
try {
  await pause(1800);
  assert.match(Buffer.concat(raw).toString(), /DISNET_BENCH.*up=0/);
  raw = [];
  const damaged = encodeRecord(Kind.Mesh, nonceBody(1n, 2n, new Uint8Array(40)));
  damaged[5] ^= 1; await write(damaged);
  connect(); await until(() => client.ready);
  const boot = client.peer.boot;
  const timings = [];
  for (let i = 0; i < 100; i++) {
    const payload = Uint8Array.from({ length: PAYLOAD_BYTES }, (_, n) => n === 0 ? i : n % 2 ? 0x7d : 0x7e);
    const started = performance.now();
    const reply = new Promise((resolve, reject) => {
      const timer = setTimeout(() => { client.removeEventListener('message', handler); reject(new Error('Echo timeout')); }, 2000);
      function handler(event) { clearTimeout(timer); client.removeEventListener('message', handler); resolve(event.detail); }
      client.addEventListener('message', handler);
    });
    assert.equal(client.send(payload, { kind: PacketKind.Flood, ttl: 2 }), 'Queued');
    const received = await reply;
    assert.deepEqual(received.payload, payload); assert.equal(received.cost, 0);
    timings.push(performance.now() - started);
  }
  await pause(4500); assert.ok(client.ready);
  const framed = logs.filter(x => x.framed);
  const logText = Buffer.concat(framed.map(x => Buffer.from(x.bytes))).toString();
  assert.match(logText, /echo=100/); assert.match(logText, /malformed=1/);
  await client.disconnect(); raw = [];
  await pause(7500);
  const restored = Buffer.concat(raw).toString();
  assert.match(restored, /DISNET_BENCH.*up=0.*timeout=1/);
  connect(); await until(() => client.ready);
  assert.equal(client.peer.boot, boot, 'Re-admission must not reboot the ESP');
  await pause(300); assert.deepEqual(errors, []);
  timings.sort((a, b) => a - b);
  console.log(JSON.stringify({ passed: true, peer: client.peer.station, packets: timings.length,
    payloadBytes: PAYLOAD_BYTES, logRecords: framed.length, medianRoundTripMs: timings[50], maxRoundTripMs: timings.at(-1),
    malformedRecovered: true, timeoutReturnedPlain: true, readmittedWithoutReboot: true, states }, null, 2));
} finally {
  await client.disconnect(); child.stdin.end();
  await pause(200); if (exitCode === undefined) child.kill();
}
