/** Disnet v3/Profile-2 wire codec. No browser APIs or native object layouts. */
export const PacketKind = Object.freeze({ Neighborhood: 0, Flood: 1, Root: 2 });
export const Role = Object.freeze({ Radio: 0, Ethernet: 1, Usb: 2, Bluetooth: 3 });
export const Kind = Object.freeze({ Hello: 1, Confirm: 2, Mesh: 3, Ping: 4, Pong: 5, Log: 6 });
export const BROADCAST = "ffffffffffff";
export const HEADER_BYTES = 17;
export const PAYLOAD_BYTES = 1447;
export const DATAGRAM_BYTES = HEADER_BYTES + 6 + PAYLOAD_BYTES;
export const RECORD_BYTES = 1536;
export const BODY_BYTES = RECORD_BYTES - 7;
export const ENCODED_BYTES = 2 * RECORD_BYTES + 2;
export const LOG_BYTES = 224;
export const MAX_TTL = 63;
export const MAX_PHYSICAL = 63;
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
/** How far apart a link puts two stations, for the neighbourhood only: 0 one device, 1 close, 2 anywhere. */
export function roleCost(role) {
  integer(role, 0, 3, "link role");
  return [1, 2, 0, 1][role];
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
    integer(p.domain, 0, 255, "domain"); stationId(p.origin); stationId(p.target, true);
    integer(p.boot, 0, 0xffff, "boot"); integer(p.sequence, 0, 0xffffffff, "sequence");
    integer(p.kind, 0, 2, "kind"); integer(p.ttl, 0, p.kind === PacketKind.Neighborhood ? 1 : MAX_TTL, "TTL");
    integer(p.physical, 0, MAX_PHYSICAL, "physical hops"); integer(p.priority, 0, 15, "priority");
    bytes(p.payload, PAYLOAD_BYTES);
    return true;
  } catch { return false; }
}
export function encodePacket(packet) {
  if (!validPacket(packet)) throw new RangeError("Invalid mesh packet");
  const p = packet, unicast = p.target !== BROADCAST, header = HEADER_BYTES + (unicast ? 6 : 0);
  const out = new Uint8Array(header + p.payload.length), d = view(out);
  out[0] = 3 | (unicast ? 0x10 : 0); out[1] = p.domain; putId(out, 2, p.origin);
  d.setUint16(8, p.boot, true); d.setUint32(10, p.sequence, true);
  out[14] = p.kind | (p.ttl << 2); out[15] = p.physical; out[16] = p.priority;
  if (unicast) putId(out, HEADER_BYTES, p.target);
  out.set(p.payload, header);
  return out;
}
export function decodePacket(input) {
  bytes(input);
  if (input.length < HEADER_BYTES || input.length > DATAGRAM_BYTES || (input[0] & 0x0f) !== 3 || (input[0] & 0xe0)) return null;
  const unicast = (input[0] & 0x10) !== 0, header = HEADER_BYTES + (unicast ? 6 : 0);
  if (input.length < header) return null;
  const d = view(input);
  const p = {
    domain: input[1], origin: getId(input, 2), boot: d.getUint16(8, true), sequence: d.getUint32(10, true),
    kind: input[14] & 3, ttl: input[14] >> 2, physical: input[15], priority: input[16],
    target: unicast ? getId(input, HEADER_BYTES) : BROADCAST, payload: input.slice(header),
  };
  if (unicast && p.target === BROADCAST) return null;
  return validPacket(p) ? p : null;
}
/** Charges the link a packet arrived on: a hop, except a neighbourhood message's cost-0 links; none over cost 2. */
export function traverse(packet, role) {
  const cost = roleCost(role);
  if (packet.physical >= MAX_PHYSICAL) return null;
  if (packet.kind === PacketKind.Neighborhood && cost === 2) return null;
  const hop = packet.kind !== PacketKind.Neighborhood || cost !== 0;
  if (hop && packet.ttl === 0) return null;
  const next = { ...packet, ttl: packet.ttl - (hop ? 1 : 0), physical: packet.physical + 1 };
  return validPacket(next) ? next : null;
}
/** Exact immutable bytes for duplicate/conflict detection; TTL and hop count are excluded. */
export function immutablePacket(packet) {
  return encodePacket({ ...packet, ttl: 0, physical: 0 });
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
  integer(kind, 0, 255, "record kind"); bytes(body, BODY_BYTES);
  const raw = new Uint8Array(body.length + 7), d = view(raw);
  d.setUint16(0, body.length + 1, true); raw[2] = kind; raw.set(body, 3);
  d.setUint32(raw.length - 4, crc32c(raw.subarray(0, raw.length - 4)), true);
  const out = new Uint8Array(ENCODED_BYTES); let size = 0;
  out[size++] = 0x7e;
  for (let b of raw) {
    if (b === 0x7d || b === 0x7e) { out[size++] = 0x7d; b ^= 0x20; }
    out[size++] = b;
  }
  out[size++] = 0x7e;
  return out.slice(0, size);
}
export class RecordDecoder {
  #buffer = new Uint8Array(RECORD_BYTES); #raw = new Uint8Array(ENCODED_BYTES); #rawSize = 0;
  #size = 0; #started = false; #escape = false; #bad = false;
  rejected = 0;
  reset() { this.#size = this.#rawSize = 0; this.#started = this.#escape = this.#bad = false; }
  /** Optional unframed callback exposes boot/panic text, not authenticated session logs. */
  feed(input, receive, unframed = () => {}) {
    bytes(input);
    const plain = new Uint8Array(LOG_BYTES); let plainSize = 0;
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
      if (this.#size === RECORD_BYTES) { reject(); continue; }
      this.#buffer[this.#size++] = byte;
      if (this.#size === 2) {
        const length = view(this.#buffer).getUint16(0, true);
        if (length < 1 || length > BODY_BYTES + 1) reject();
      }
    }
    flush();
  }
}
export function encodeHello(h) {
  stationId(h.station); u64(h.nonce); u64(h.boot); integer(h.domain, 0, 0xffffffff);
  const out = new Uint8Array(33), d = view(out);
  d.setBigUint64(0, h.nonce, true); putId(out, 8, h.station); d.setBigUint64(14, h.boot, true);
  d.setUint32(22, h.domain, true); out[26] = 3; d.setUint16(27, 2, true);
  out[29] = h.role; out[30] = 0; d.setUint16(31, DATAGRAM_BYTES, true);
  return out;
}
export function decodeHello(input) {
  bytes(input); if (input.length !== 33) return null;
  const d = view(input);
  return { nonce: d.getBigUint64(0, true), station: getId(input, 8), boot: d.getBigUint64(14, true),
    domain: d.getUint32(22, true), version: input[26], profile: d.getUint16(27, true),
    role: input[29], reserved: input[30], limit: d.getUint16(31, true) };
}
export function nonceBody(sender, receiver, extra = new Uint8Array()) {
  u64(sender); u64(receiver); bytes(extra, DATAGRAM_BYTES);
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
