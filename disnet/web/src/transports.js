import { Role, roleCost, bytes, integer } from "./protocol.js";

// Application-specific service. Firmware must implement this profile; it is not a generic UART service.
export const BLE_PROFILE = Object.freeze({
  service: "a2d8d0c0-6c8b-4fa8-9d1c-31b7b7856e10",
  write: "a2d8d0c1-6c8b-4fa8-9d1c-31b7b7856e10",
  notify: "a2d8d0c2-6c8b-4fa8-9d1c-31b7b7856e10",
});
function secure() { if (globalThis.isSecureContext === false) throw new Error("Hardware access requires a secure context"); }
function available(api, name) { secure(); if (!api) throw new Error(`${name} is unavailable in this browser`); return api; }
const pause = () => new Promise(resolve => setTimeout(resolve, 0));
function asBytes(data) {
  if (!ArrayBuffer.isView(data)) throw new TypeError("Device returned invalid bytes");
  return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

/** An opened, exclusively owned connection. No unbounded write or pre-start notification queue. */
class Transport {
  #open = true; #closing; #started = false; #receive; #closed; #busy = false; #early = []; #earlyBytes = 0;
  constructor(role) { roleCost(role); this.role = role; }
  get open() { return this.#open; }
  start(receive, closed) {
    if (!this.#open || this.#started) throw new Error("Transport is closed or already started");
    this.#started = true; this.#receive = receive; this.#closed = closed;
    for (const data of this.#early) { if (this.open) receive(data); }
    this.#early.length = 0; this.#earlyBytes = 0;
    if (this.open) this.readLoop().catch(error => { void this.close(error).catch(() => {}); });
  }
  push(data) {
    if (!this.open) return;
    bytes(data, 65536);
    if (this.#started) this.#receive(data.slice());
    else {
      if (this.#earlyBytes + data.length > 4096) { void this.close(new Error("Notification queue overflow")).catch(() => {}); return; }
      this.#early.push(data.slice()); this.#earlyBytes += data.length;
    }
  }
  async write(data) {
    bytes(data, 514);
    if (!this.open || this.#busy) throw new Error("Transport is closed or a write is already pending");
    this.#busy = true;
    try { await this.writeBytes(data.slice()); }
    catch (error) { void this.close(error).catch(() => {}); throw error; }
    finally { this.#busy = false; }
  }
  close(reason = "closed") {
    if (this.#closing) return this.#closing;
    this.#open = false; this.#early.length = 0; this.#earlyBytes = 0;
    this.#closing = Promise.resolve().then(() => this.cleanup());
    this.#closed?.(reason);
    return this.#closing;
  }
  async readLoop() {}
  async cleanup() {}
}

class SerialTransport extends Transport {
  constructor(port, role, serial) {
    super(role); this.port = port; this.serial = serial;
    this.reader = port.readable.getReader();
    try { this.writer = port.writable.getWriter(); }
    catch (error) { this.reader.releaseLock(); throw error; }
    this.disconnected = event => {
      if (event.target === port || event.port === port) void this.close("serial disconnected").catch(() => {});
    };
    serial?.addEventListener("disconnect", this.disconnected);
  }
  async readLoop() {
    try {
      while (this.open) {
        const { value, done } = await this.reader.read();
        if (!this.open) break;
        if (done) { void this.close("serial EOF").catch(() => {}); break; }
        if (value?.length) this.push(value);
      }
    } finally { this.reader.releaseLock(); }
  }
  async writeBytes(data) { await this.writer.write(data); }
  async cleanup() {
    this.serial?.removeEventListener("disconnect", this.disconnected);
    try { await this.reader.cancel(); } catch { /* Already detached or read loop has released its lock. */ }
    try { this.reader.releaseLock(); } catch { /* A cancelled read is completing. */ }
    try { await this.writer.abort(); } catch { /* Disconnect may already have rejected the stream. */ }
    this.writer.releaseLock();
    await this.port.close();
  }
}
export async function openSerial(port, options = {}, serial = globalThis.navigator?.serial) {
  secure();
  const info = port.getInfo?.() ?? {};
  const role = options.role ?? Role.Usb;
  if (![Role.Usb, Role.BluetoothPeer, Role.BluetoothIntermediary].includes(role)) throw new RangeError("Invalid serial role");
  if (info.bluetoothServiceClassId && role === Role.Usb) throw new Error("Select a Bluetooth role for a Bluetooth serial port");
  if (info.usbVendorId !== undefined && role !== Role.Usb) throw new Error("A USB serial port must use the USB role");
  await port.open({ baudRate: integer(options.baudRate ?? 115200, 1, 0xffffffff, "baud rate"), bufferSize: 4096 });
  try {
    if (!port.readable || !port.writable) throw new Error("Serial port is not bidirectional");
    return new SerialTransport(port, role, serial);
  } catch (error) { await port.close().catch(() => {}); throw error; }
}
/** Invoke directly inside the user's click handler; never invoke a chooser on reconnect. */
export async function requestSerial(options = {}, serial = globalThis.navigator?.serial) {
  available(serial, "Web Serial");
  const port = await serial.requestPort(options.requestOptions ?? {});
  return openSerial(port, options, serial);
}

function usbProfile(device, options) {
  const interfaces = device.configuration.interfaces;
  let interfaceNumber = options.interfaceNumber;
  let controlInterface = options.controlInterface;
  let cdc = options.cdc ?? interfaceNumber === undefined;
  if (interfaceNumber === undefined) {
    const data = interfaces.filter(i => i.alternates.some(a => a.interfaceClass === 10));
    const control = interfaces.filter(i => i.alternates.some(a => a.interfaceClass === 2));
    if (data.length !== 1 || control.length !== 1) throw new Error("Select an explicit USB profile; no unambiguous CDC-ACM pair");
    interfaceNumber = data[0].interfaceNumber; controlInterface = control[0].interfaceNumber;
  }
  const selected = interfaces.find(i => i.interfaceNumber === interfaceNumber);
  if (!selected) throw new Error("USB data interface does not exist");
  const alternatives = selected.alternates.filter(a => a.endpoints.some(e => e.direction === "in" && e.type === "bulk") &&
    a.endpoints.some(e => e.direction === "out" && e.type === "bulk"));
  const alternate = options.alternateSetting === undefined
    ? (alternatives.length === 1 ? alternatives[0] : null)
    : alternatives.find(a => a.alternateSetting === options.alternateSetting);
  if (!alternate) throw new Error("Select an unambiguous USB bulk alternate setting");
  const endpoint = direction => {
    const chosen = direction === "in" ? options.inEndpoint : options.outEndpoint;
    const endpoints = alternate.endpoints.filter(e => e.direction === direction && e.type === "bulk" &&
      (chosen === undefined || e.endpointNumber === chosen));
    if (endpoints.length !== 1) throw new Error(`Select a USB ${direction} endpoint`);
    return endpoints[0].endpointNumber;
  };
  if (cdc) {
    const control = interfaces.find(i => i.interfaceNumber === controlInterface);
    if (controlInterface === interfaceNumber || !control?.alternates.some(a => a.interfaceClass === 2)) {
      throw new Error("CDC-ACM needs its separate communication interface");
    }
  }
  return { interfaceNumber, alternateSetting: alternate.alternateSetting, inEndpoint: endpoint("in"),
    outEndpoint: endpoint("out"), controlInterface, cdc };
}
class UsbTransport extends Transport {
  constructor(device, profile, claimed, usb, readSize) {
    super(Role.Usb); Object.assign(this, { device, profile, claimed, usb, readSize });
    this.disconnected = event => { if (event.device === device) void this.close("USB disconnected").catch(() => {}); };
    usb?.addEventListener("disconnect", this.disconnected);
  }
  async readLoop() {
    while (this.open) {
      const result = await this.device.transferIn(this.profile.inEndpoint, this.readSize);
      if (!this.open) break;
      if (result.status !== "ok" || !result.data) throw new Error(`USB read failed: ${result.status}`);
      const data = asBytes(result.data);
      if (data.length) this.push(data); else await pause();
    }
  }
  async writeBytes(data) {
    for (let offset = 0; offset < data.length;) {
      if (!this.open) throw new Error("USB disconnected during write");
      const result = await this.device.transferOut(this.profile.outEndpoint, data.subarray(offset));
      if (result.status !== "ok") throw new Error(`USB write failed: ${result.status}`);
      integer(result.bytesWritten, 1, data.length - offset, "USB transfer progress");
      offset += result.bytesWritten;
    }
  }
  async cleanup() {
    this.usb?.removeEventListener("disconnect", this.disconnected);
    for (const number of [...this.claimed].reverse()) {
      try { await this.device.releaseInterface(number); } catch { /* Unplug may already release it. */ }
    }
    await this.device.close();
  }
}
export async function openUsb(device, options = {}, usb = globalThis.navigator?.usb) {
  secure();
  if (device.opened) throw new Error("USB device is already owned by another connection");
  await device.open();
  const claimed = [];
  try {
    const configuration = options.configurationValue ?? device.configuration?.configurationValue ??
      (device.configurations.length === 1 ? device.configurations[0].configurationValue : undefined);
    if (configuration === undefined) throw new Error("Select a USB configuration");
    if (device.configuration?.configurationValue !== configuration) await device.selectConfiguration(configuration);
    const profile = usbProfile(device, options);
    for (const number of profile.cdc ? [profile.controlInterface, profile.interfaceNumber] : [profile.interfaceNumber]) {
      await device.claimInterface(number); claimed.push(number);
    }
    await device.selectAlternateInterface(profile.interfaceNumber, profile.alternateSetting);
    if (profile.cdc) {
      const lineCoding = new Uint8Array(7);
      new DataView(lineCoding.buffer).setUint32(0, integer(options.baudRate ?? 115200, 1, 0xffffffff), true);
      lineCoding[6] = 8; // 8 data bits, no parity, one stop bit.
      for (const [request, value, data] of [[0x20, 0, lineCoding], [0x22, integer(options.controlLines ?? 1, 0, 3), new Uint8Array()]]) {
        const result = await device.controlTransferOut({ requestType: "class", recipient: "interface", request, value,
          index: profile.controlInterface }, data);
        if (result.status !== "ok") throw new Error(`CDC control request failed: ${result.status}`);
      }
    }
    return new UsbTransport(device, profile, claimed, usb, integer(options.readSize ?? 512, 1, 4096));
  } catch (error) {
    for (const number of claimed.reverse()) { try { await device.releaseInterface(number); } catch {} }
    await device.close().catch(() => {}); throw error;
  }
}
export async function requestUsb(options = {}, usb = globalThis.navigator?.usb) {
  available(usb, "WebUSB");
  const device = await usb.requestDevice({ filters: options.filters ?? [] });
  return openUsb(device, options, usb);
}

class BluetoothTransport extends Transport {
  constructor(device, writeCharacteristic, notifyCharacteristic, role, chunkBytes) {
    super(role); Object.assign(this, { device, writeCharacteristic, notifyCharacteristic, chunkBytes });
    this.notification = event => {
      if (!this.open) return;
      try { this.push(asBytes(event.target.value)); } catch (error) { void this.close(error).catch(() => {}); }
    };
    this.disconnected = () => { void this.close("Bluetooth disconnected").catch(() => {}); };
    device.addEventListener("gattserverdisconnected", this.disconnected);
    notifyCharacteristic.addEventListener("characteristicvaluechanged", this.notification);
  }
  async writeBytes(data) {
    for (let offset = 0; offset < data.length; offset += this.chunkBytes) {
      if (!this.open || !this.device.gatt.connected) throw new Error("Bluetooth disconnected during write");
      await this.writeCharacteristic.writeValueWithResponse(data.slice(offset, offset + this.chunkBytes));
    }
  }
  async cleanup() {
    this.notifyCharacteristic.removeEventListener("characteristicvaluechanged", this.notification);
    this.device.removeEventListener("gattserverdisconnected", this.disconnected);
    // Disconnect cancels the subscription and outstanding GATT work without queueing another GATT operation.
    this.device.gatt.disconnect();
  }
}
export async function openBluetooth(device, options = {}) {
  secure();
  const role = options.role ?? Role.BluetoothPeer;
  if (![Role.BluetoothPeer, Role.BluetoothIntermediary].includes(role)) throw new RangeError("Invalid Bluetooth role");
  const chunkBytes = integer(options.chunkBytes ?? 20, 1, 512, "GATT write chunk size");
  const profile = options.profile ?? BLE_PROFILE;
  if (!device.gatt || device.gatt.connected) throw new Error("Bluetooth device is unavailable or already connected");
  let transport;
  try {
    const server = await device.gatt.connect();
    const service = await server.getPrimaryService(profile.service);
    const write = await service.getCharacteristic(profile.write);
    const notify = await service.getCharacteristic(profile.notify);
    if (!write.properties.write || typeof write.writeValueWithResponse !== "function" ||
        !(notify.properties.notify || notify.properties.indicate)) throw new Error("Incompatible Disnet GATT characteristics");
    transport = new BluetoothTransport(device, write, notify, role, chunkBytes);
    await notify.startNotifications();
    if (!transport.open || !device.gatt.connected) throw new Error("Bluetooth disconnected during setup");
    return transport;
  } catch (error) {
    if (transport) await transport.close(error).catch(() => {}); else device.gatt?.disconnect();
    throw error;
  }
}
export async function requestBluetooth(options = {}, bluetooth = globalThis.navigator?.bluetooth) {
  available(bluetooth, "Web Bluetooth");
  const profile = options.profile ?? BLE_PROFILE;
  const device = await bluetooth.requestDevice({ filters: [{ services: [profile.service] }] });
  return openBluetooth(device, options);
}
export function capabilities(navigator = globalThis.navigator) {
  return { serial: !!navigator?.serial, usb: !!navigator?.usb, bluetooth: !!navigator?.bluetooth,
    secure: globalThis.isSecureContext !== false };
}
