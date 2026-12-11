import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openSerial, openUsb, openBluetooth, requestSerial, requestUsb, requestBluetooth, BLE_PROFILE } from '../src/transports.js';
import { Role } from '../src/protocol.js';
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
test('choosers propagate cancellation and do not open devices', async () => {
  const error = new Error('cancelled');
  await assert.rejects(requestSerial({}, { requestPort: async () => { throw error; } }), error);
  await assert.rejects(requestUsb({}, { requestDevice: async () => { throw error; } }), error);
  await assert.rejects(requestBluetooth({}, { requestDevice: async () => { throw error; } }), error);
});
test('serial streams copy bytes, serialize writes, release locks and close on unplug', async () => {
  let input, complete, opened, didClose = false;
  const written = [], serial = new EventTarget();
  const port = {
    readable: new ReadableStream({ start(c) { input = c; } }),
    writable: new WritableStream({ write(data) { written.push(data); return new Promise(r => { complete = r; }); } }),
    getInfo: () => ({ usbVendorId: 123 }), open: async options => { opened = options; },
    close: async () => { didClose = true; },
  };
  const transport = await openSerial(port, {}, serial), received = [];
  let closed; transport.start(x => received.push(x), reason => { closed = reason; });
  assert.equal(opened.baudRate, 115200); input.enqueue(Uint8Array.of(1, 2)); await flush();
  assert.deepEqual(received, [Uint8Array.of(1, 2)]);
  const payload = Uint8Array.of(3), write = transport.write(payload); payload[0] = 4; await flush();
  await assert.rejects(transport.write(payload), /pending/); assert.equal(written[0][0], 3); complete(); await write;
  const event = new Event('disconnect'); event.port = port; serial.dispatchEvent(event); await transport.close();
  assert.equal(closed, 'serial disconnected'); assert.ok(didClose); assert.ok(!port.readable.locked && !port.writable.locked);
});
function usbDevice() {
  const calls = [], writes = [];
  const configuration = { configurationValue: 1, interfaces: [
    { interfaceNumber: 0, alternates: [{ interfaceClass: 2, endpoints: [] }] },
    { interfaceNumber: 1, alternates: [{ interfaceClass: 10, alternateSetting: 0, endpoints: [
      { direction: 'in', type: 'bulk', endpointNumber: 1 }, { direction: 'out', type: 'bulk', endpointNumber: 2 },
    ] }] },
  ] };
  let resolveRead;
  const device = {
    opened: false, configuration: null, configurations: [configuration], calls, writes,
    async open() { this.opened = true; }, async close() { calls.push('close'); this.opened = false; resolveRead?.({ status: 'ok', data: new DataView(new ArrayBuffer(0)) }); },
    async selectConfiguration(n) { calls.push(['configuration', n]); this.configuration = configuration; },
    async claimInterface(n) { calls.push(['claim', n]); }, async releaseInterface(n) { calls.push(['release', n]); },
    async selectAlternateInterface(n, a) { calls.push(['alternate', n, a]); },
    async controlTransferOut(setup, data) { calls.push(['control', setup, [...data]]); return { status: 'ok' }; },
    async transferOut(endpoint, data) { assert.equal(endpoint, 2); writes.push(data.slice(0, 2)); return { status: 'ok', bytesWritten: Math.min(2, data.length) }; },
    transferIn() { return new Promise(r => { resolveRead = r; }); },
    input(data) { resolveRead({ status: 'ok', data }); },
  };
  return device;
}
test('WebUSB configures CDC, handles partial writes and view offsets, cleans claimed interfaces', async () => {
  const device = usbDevice(), usb = new EventTarget(), transport = await openUsb(device, {}, usb), received = [];
  transport.start(data => received.push(data), () => {});
  const backing = Uint8Array.of(99, 1, 2, 88); device.input(new DataView(backing.buffer, 1, 2)); await flush();
  assert.deepEqual(received, [Uint8Array.of(1, 2)]);
  await transport.write(Uint8Array.of(1, 2, 3, 4, 5)); assert.deepEqual(device.writes.flatMap(x => [...x]), [1, 2, 3, 4, 5]);
  const controls = device.calls.filter(x => x[0] === 'control');
  assert.equal(controls[0][1].request, 0x20); assert.deepEqual(controls[0][2], [0, 194, 1, 0, 0, 0, 8]);
  assert.equal(controls[1][1].value, 1);
  const event = new Event('disconnect'); event.device = device; usb.dispatchEvent(event); await transport.close();
  assert.deepEqual(device.calls.slice(-3), [['release', 1], ['release', 0], 'close']);
});
test('WebUSB setup failures release prior claims; explicit bulk profile sends no CDC controls', async () => {
  const failure = usbDevice(); failure.claimInterface = async n => { if (n === 1) throw new Error('driver owns interface'); };
  await assert.rejects(openUsb(failure), /driver owns/);
  assert.deepEqual(failure.calls.slice(-2), [['release', 0], 'close']);
  const device = usbDevice(), transport = await openUsb(device, { interfaceNumber: 1, cdc: false });
  assert.equal(device.calls.filter(x => x[0] === 'control').length, 0);
  device.transferOut = async () => ({ status: 'ok', bytesWritten: 0 });
  await assert.rejects(transport.write(Uint8Array.of(1)), /progress/); await transport.close();
});
function bluetoothDevice() {
  const device = new EventTarget(), notify = new EventTarget(), chunks = [];
  const write = { properties: { write: true }, async writeValueWithResponse(data) { chunks.push(data); } };
  notify.properties = { notify: true }; notify.startNotifications = async () => notify;
  device.gatt = { connected: false, async connect() { this.connected = true; return this; },
    async getPrimaryService(uuid) { assert.equal(uuid, BLE_PROFILE.service); return { async getCharacteristic(id) {
      if (id === BLE_PROFILE.write) return write; assert.equal(id, BLE_PROFILE.notify); return notify;
    } }; }, disconnect() { this.connected = false; },
  };
  return { device, notify, chunks, write, send(data) { notify.value = data; notify.dispatchEvent(new Event('characteristicvaluechanged')); } };
}
test('BLE fragments writes, buffers early notifications, preserves DataView offsets, and disconnects', async () => {
  const mock = bluetoothDevice();
  mock.notify.startNotifications = async () => { mock.send(new DataView(Uint8Array.of(99, 1, 2).buffer, 1, 2)); };
  const transport = await openBluetooth(mock.device, { role: Role.BluetoothIntermediary });
  const received = []; transport.start(x => received.push(x), () => {});
  assert.deepEqual(received, [Uint8Array.of(1, 2)]); assert.equal(transport.role, Role.BluetoothIntermediary);
  await transport.write(Uint8Array.from({ length: 51 }, (_, i) => i));
  assert.deepEqual(mock.chunks.map(x => x.length), [20, 20, 11]);
  mock.device.dispatchEvent(new Event('gattserverdisconnected')); await transport.close();
  assert.equal(mock.device.gatt.connected, false); mock.send(new DataView(new ArrayBuffer(1))); assert.equal(received.length, 1);
});
test('BLE setup errors and early notification overflow disconnect', async () => {
  const mock = bluetoothDevice(); mock.notify.startNotifications = async () => { throw new Error('GATT error'); };
  await assert.rejects(openBluetooth(mock.device), /GATT error/); assert.equal(mock.device.gatt.connected, false);
  const overflow = bluetoothDevice(); overflow.notify.startNotifications = async () => { overflow.send(new DataView(new ArrayBuffer(4097))); };
  await assert.rejects(openBluetooth(overflow.device), /disconnected/); assert.equal(overflow.device.gatt.connected, false);
});
