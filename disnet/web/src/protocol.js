/** Disnet v2/Profile-1 wire codec. No browser APIs or native object layouts. */
export const Scope = Object.freeze({ Neighborhood: 0, LocalExchange: 1, Mesh: 2 });
export const Role = Object.freeze({ Radio: 0, Ethernet: 1, Usb: 2, BluetoothPeer: 3, BluetoothIntermediary: 4 });
export const Kind = Object.freeze({ Hello: 1, Confirm: 2, Mesh: 3, Ping: 4, Pong: 5, Log: 6 });
export const BROADCAST = "ffffffffffff";
export const PAYLOAD_BYTES = 184;
export const DATAGRAM_BYTES = 224;
const U64_MAX = (1n << 64n) - 1n;

export function integer(value, min, max, name = "integer") {
  if (!Number.isInteger(value) || value < min || value > max) throw new RangeError(`Invalid ${name}`);
  return value;
}
export function u64(value) {
  if (typeof value !== "bigint" || value < 0n || value > U64_MAX) throw new RangeError("Expected unsigned 64-bit BigInt");
  return value;
}
export function stationId(value, allowBroadcast = false) {
  if (typeof value !== "string") throw new TypeError("Station ID must be a hex string");
  const id = value.toLowerCase();
  if (!/^[0-9a-f]{12}$/.test(id) || id === "000000000000" || (!allowBroadcast && id === BROADCAST)) {
    throw new RangeError("Station ID must be a nonreserved six-byte hex ID");
  }
  return id;
}
export function roleCost(role) {
  integer(role, 0, 4, "link role");
  return [1, 2, 0, 1, 0][role];
}
export function bytes(value, max = Infinity) {
  if (!(value instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
  if (value.length > max) throw new RangeError("Byte array exceeds protocol limit");
  return value;
}
const view = data => new DataView(data.buffer, data.byteOffset, data.byteLength);
function putId(out, offset, id) {
  for (let i = 0; i < 6; i++) out[offset + i] = parseInt(id.slice(i * 2, i * 2 + 2), 16);
}
function getId(input, offset) {
  return Array.from(input.subarray(offset, offset + 6), x => x.toString(16).padStart(2, "0")).join("");
}
export function validPacket(p) {
  try {
    integer(p.domain, 0, 0xffffffff, "domain"); stationId(p.origin); stationId(p.target, true);
    u64(p.boot); integer(p.sequence, 0, 0xffffffff, "sequence");
    integer(p.scope, 0, 2, "scope"); integer(p.costLimit, 0, 32, "cost limit");
    integer(p.cost, 0, p.costLimit, "path cost");
    integer(p.physicalLimit, 1, 32, "physical limit"); integer(p.physical, 0, p.physicalLimit, "physical hops");
    integer(p.positive, 0, p.physical, "positive hops"); bytes(p.payload, PAYLOAD_BYTES);
    return p.positive <= p.cost && p.cost <= 2 * p.positive &&
      (p.scope !== Scope.Neighborhood || p.costLimit === 1) &&
      (p.scope !== Scope.LocalExchange || (p.costLimit === 2 && p.positive <= 1));
  } catch { return false; }
}
export function encodePacket(packet) {
  if (!validPacket(packet)) throw new RangeError("Invalid mesh packet");
  const p = packet, out = new Uint8Array(40 + p.payload.length), d = view(out);
  out.set([0x44, 0x4d, 2, 0]); d.setUint32(4, p.domain, true);
  putId(out, 8, p.origin); putId(out, 14, p.target); d.setBigUint64(20, p.boot, true);
  d.setUint32(28, p.sequence, true);
  out.set([p.scope, p.costLimit, p.cost, p.positive, p.physicalLimit, p.physical], 32);
  d.setUint16(38, p.payload.length, true); out.set(p.payload, 40);
  return out;
}
export function decodePacket(input) {
  bytes(input);
  if (input.length < 40 || input.length > DATAGRAM_BYTES || input[0] !== 0x44 || input[1] !== 0x4d || input[2] !== 2 || input[3] !== 0) return null;
  const d = view(input);
  if (d.getUint16(38, true) !== input.length - 40) return null;
  const p = {
    domain: d.getUint32(4, true), origin: getId(input, 8), target: getId(input, 14),
    boot: d.getBigUint64(20, true), sequence: d.getUint32(28, true), scope: input[32],
    costLimit: input[33], cost: input[34], positive: input[35], physicalLimit: input[36], physical: input[37],
    payload: input.slice(40),
  };
  return validPacket(p) ? p : null;
}
export function traverse(packet, role) {
  const cost = roleCost(role);
  const next = { ...packet, cost: packet.cost + cost, positive: packet.positive + (cost !== 0 ? 1 : 0), physical: packet.physical + 1 };
  return validPacket(next) ? next : null;
}
/** Exact immutable bytes for duplicate/conflict detection; path metadata is excluded. */
export function immutablePacket(packet) {
  return encodePacket({ ...packet, cost: 0, positive: 0, physical: 0 });
}
export function equalBytes(a, b) { return a.length === b.length && a.every((byte, i) => byte === b[i]); }

export function crc32c(input) {
  let crc = 0xffffffff;
  for (const byte of input) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0x82f63b78 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}
export function encodeRecord(kind, body) {
  integer(kind, 0, 255, "record kind"); bytes(body, 249);
  const raw = new Uint8Array(body.length + 7), d = view(raw);
  d.setUint16(0, body.length + 1, true); raw[2] = kind; raw.set(body, 3);
  d.setUint32(raw.length - 4, crc32c(raw.subarray(0, raw.length - 4)), true);
  const out = new Uint8Array(514); let size = 0;
  out[size++] = 0x7e;
  for (let b of raw) {
    if (b === 0x7d || b === 0x7e) { out[size++] = 0x7d; b ^= 0x20; }
    out[size++] = b;
  }
  out[size++] = 0x7e;
  return out.slice(0, size);
}
export class RecordDecoder {
  #buffer = new Uint8Array(256); #raw = new Uint8Array(514); #rawSize = 0;
  #size = 0; #started = false; #escape = false; #bad = false;
  rejected = 0;
  reset() { this.#size = this.#rawSize = 0; this.#started = this.#escape = this.#bad = false; }
  /** Optional unframed callback exposes boot/panic text, not authenticated session logs. */
  feed(input, receive, unframed = () => {}) {
    bytes(input);
    const plain = new Uint8Array(224); let plainSize = 0;
    const flush = () => { if (plainSize) { const data = plain.slice(0, plainSize); plainSize = 0; unframed(data); } };
    const rawByte = byte => { plain[plainSize++] = byte; if (plainSize === plain.length) flush(); };
    const reject = () => {
      this.#bad = true;
      for (let i = 0; i < this.#rawSize; i++) rawByte(this.#raw[i]);
      this.#rawSize = 0;
    };
    for (let byte of input) {
      if (byte === 0x7e) {
        let record;
        if (this.#started && (this.#size || this.#escape || this.#bad)) {
          const d = view(this.#buffer), n = this.#size;
          if (!this.#bad && !this.#escape && n >= 7 && d.getUint16(0, true) === n - 6 &&
              crc32c(this.#buffer.subarray(0, n - 4)) === d.getUint32(n - 4, true)) {
            record = { kind: this.#buffer[2], body: this.#buffer.slice(3, n - 4) };
          } else { this.rejected++; if (!this.#bad) reject(); }
        }
        this.#size = this.#rawSize = 0; this.#escape = this.#bad = false; this.#started = true;
        flush();
        if (record) receive(record);
        continue;
      }
      if (!this.#started || this.#bad) { rawByte(byte); continue; }
      if (this.#rawSize === this.#raw.length) { reject(); rawByte(byte); continue; }
      this.#raw[this.#rawSize++] = byte;
      if (this.#escape) {
        if (byte !== 0x5d && byte !== 0x5e) { reject(); continue; }
        byte ^= 0x20; this.#escape = false;
      } else if (byte === 0x7d) { this.#escape = true; continue; }
      if (this.#size === 256) { reject(); continue; }
      this.#buffer[this.#size++] = byte;
      if (this.#size === 2) {
        const length = view(this.#buffer).getUint16(0, true);
        if (length < 1 || length > 250) reject();
      }
    }
    flush();
  }
}
export function encodeHello(h) {
  stationId(h.station); u64(h.nonce); u64(h.boot); integer(h.domain, 0, 0xffffffff);
  const out = new Uint8Array(33), d = view(out);
  d.setBigUint64(0, h.nonce, true); putId(out, 8, h.station); d.setBigUint64(14, h.boot, true);
  d.setUint32(22, h.domain, true); out[26] = 2; d.setUint16(27, 1, true);
  out[29] = h.role; out[30] = roleCost(h.role); d.setUint16(31, DATAGRAM_BYTES, true);
  return out;
}
export function decodeHello(input) {
  bytes(input); if (input.length !== 33) return null;
  const d = view(input);
  return { nonce: d.getBigUint64(0, true), station: getId(input, 8), boot: d.getBigUint64(14, true),
    domain: d.getUint32(22, true), version: input[26], profile: d.getUint16(27, true),
    role: input[29], cost: input[30], limit: d.getUint16(31, true) };
}
export function nonceBody(sender, receiver, extra = new Uint8Array()) {
  u64(sender); u64(receiver); bytes(extra, 224);
  const out = new Uint8Array(16 + extra.length), d = view(out);
  d.setBigUint64(0, sender, true); d.setBigUint64(8, receiver, true); out.set(extra, 16); return out;
}
export function nonceMatches(body, sender, receiver) {
  return body.length >= 16 && view(body).getBigUint64(0, true) === sender && view(body).getBigUint64(8, true) === receiver;
}
export function counterBytes(counter) {
  const out = new Uint8Array(4); view(out).setUint32(0, integer(counter, 0, 0xffffffff), true); return out;
}
export function readCounter(body) { return view(body).getUint32(16, true); }
export function randomNonce(crypto = globalThis.crypto) {
  if (!crypto?.getRandomValues) throw new Error("A cryptographic random source is required");
  const data = crypto.getRandomValues(new Uint32Array(2)); return (BigInt(data[0]) << 32n) | BigInt(data[1]);
}
export function loadStationId(storage = globalThis.localStorage, key = "disnet.station", crypto = globalThis.crypto) {
  const existing = storage.getItem(key);
  if (existing !== null) return stationId(existing);
  const data = crypto.getRandomValues(new Uint8Array(6)); data[0] = (data[0] | 2) & 0xfe;
  const id = getId(data, 0); storage.setItem(key, id); return id;
}
