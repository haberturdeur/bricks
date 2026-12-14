import { Session } from "./session.js";
import { PacketKind, PAYLOAD_BYTES, HEADER_BYTES, DATAGRAM_BYTES, MAX_TARGETS, MAX_TTL, stationId, integer, u64, randomNonce, bytes,
  encodePacket, decodePacket, traverse, immutablePacket, equalBytes } from "./protocol.js";

/** A single-attachment leaf station. It receives routed packets but never forwards transit traffic. */
export class MeshClient extends EventTarget {
  #self; #boot; #domain; #clock; #nonce; #autoPoll;
  #session = null; #transport = null; #timer; #epoch = 0; #sequence = 0; #announced = false;
  #queue = []; #seen = new Map(); #pumping = false;
  stats = { malformed: 0, wrongDomain: 0, identityConflicts: 0, filtered: 0,
    conflicts: 0, duplicates: 0, seenEvicted: 0, expired: 0, sent: 0, data: 0 };
  constructor({ self, domain = 0, boot = randomNonce(),
    clock = () => performance.now(), nonce = randomNonce, autoPoll = true }) {
    super(); this.#self = stationId(self); this.#boot = u64(boot);
    this.#domain = integer(domain, 0, 255);
    this.#clock = clock; this.#nonce = nonce; this.#autoPoll = autoPoll;
  }
  get self() { return this.#self; }
  get boot() { return this.#boot; }
  get ready() { return this.#session?.ready ?? false; }
  get peer() { return this.#session?.peer ?? null; }
  get writable() { return this.ready && this.#queue.length < 4; }
  #event(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
  /** Takes ownership of an opened transport. A reconnect always creates a new session nonce. */
  connect(transport) {
    if (this.#transport) throw new Error("Disconnect the current attachment first");
    const session = new Session({ self: this.#self, boot: this.#boot, domain: this.#domain,
      role: transport.role, nonce: this.#nonce() }, this.#clock());
    this.#transport = transport; this.#session = session; this.#announced = false;
    const epoch = ++this.#epoch;
    try {
      transport.start(chunk => {
        if (epoch !== this.#epoch) return;
        session.feed(chunk, this.#clock()); this.poll();
      }, reason => { if (epoch === this.#epoch) void this.disconnect(reason); });
      if (epoch !== this.#epoch) return;
      if (this.#autoPoll) this.#timer = setInterval(() => this.poll(), 20);
      this.#event("state", { state: "connecting" }); this.poll();
    } catch (error) { void this.disconnect(error); throw error; }
  }
  /** Invalidates callbacks immediately; the returned promise waits for platform cleanup. */
  disconnect(reason = "disconnected") {
    const transport = this.#transport;
    ++this.#epoch; clearInterval(this.#timer); this.#timer = undefined;
    this.#session?.close(String(reason)); this.#session = null; this.#transport = null;
    this.#queue.length = 0; this.#announced = false;
    if (transport) this.#event("state", { state: "disconnected", reason });
    return Promise.resolve().then(() => transport?.close(reason)).catch(error => this.#event("error", error));
  }
  /** A neighbourhood message has TTL 1; one toward the root at least 2. */
  send(payload, { kind = PacketKind.Neighborhood, ttl = 1, targets = [], priority = 0 } = {}) {
    bytes(payload);
    if (!Array.isArray(targets) || targets.length > MAX_TARGETS) throw new RangeError("Invalid targets");
    if (payload.length > PAYLOAD_BYTES || HEADER_BYTES + 6 * targets.length + payload.length > DATAGRAM_BYTES) return "TooLarge";
    integer(kind, 0, 2, "kind");
    ttl = kind === PacketKind.Neighborhood ? 1 : integer(ttl, kind === PacketKind.Root ? 2 : 1, MAX_TTL, "TTL");
    const packet = { domain: this.#domain, origin: this.#self, boot: Number(this.#boot & 0xffffn), sequence: this.#sequence,
      targets: targets.map(t => stationId(t)), kind, ttl, priority: integer(priority, 0, 15, "priority"),
      payload: payload.slice() };
    const data = encodePacket(packet);
    if (!this.ready) return "NotReady";
    if (this.#queue.length >= 4) return "Busy";
    this.#queue.push({ packet, data, born: this.#clock() }); this.#sequence = (this.#sequence + 1) >>> 0;
    this.poll(); return "Queued";
  }
  poll() {
    if (!this.#session || this.#pumping) return;
    this.#pumping = true;
    try {
      const session = this.#session, transport = this.#transport, epoch = this.#epoch, now = this.#clock();
      let write = session.takeWrite(now); // Control always gets the next free slot.
      if (!session.active) { void this.disconnect(session.reason); return; }
      if (session.ready && !this.#announced) {
        this.#announced = true; this.#event("state", { state: "ready", peer: session.peer });
      }
      if (epoch !== this.#epoch) return;
      for (let log; (log = session.receiveLog());) {
        this.#event("log", log);
        if (epoch !== this.#epoch) return;
      }
      for (let input; (input = session.receive());) {
        this.#accept(input, transport.role);
        if (epoch !== this.#epoch) return;
      }
      while (this.#queue.length) {
        const pending = this.#queue[0];
        if (now - pending.born >= 2000) { this.#queue.shift(); this.stats.expired++; continue; }
        if (!pending.delivered && pending.packet.targets.includes(this.#self)) {
          pending.delivered = true; this.stats.data++;
          this.#event("message", { ...pending.packet, receivedAt: now });
          if (epoch !== this.#epoch) return;
        }
        // To this station alone, it goes no further.
        if (pending.delivered && pending.packet.targets.every(t => t === this.#self)) { this.#queue.shift(); continue; }
        if (!write && session.send(pending.data, now)) {
          this.#queue.shift(); write = session.takeWrite(now); this.stats.sent++;
        }
        break;
      }
      if (write) {
        Promise.resolve().then(() => {
          if (epoch === this.#epoch) return transport.write(write.bytes);
        }).then(() => {
          if (epoch !== this.#epoch) return;
          session.completeWrite(write.token, this.#clock()); this.poll();
        }, error => {
          if (epoch !== this.#epoch) return;
          session.failWrite(write.token, String(error)); this.#event("error", error); this.poll();
        });
      }
    } finally { this.#pumping = false; }
  }
  #accept(input, role) {
    const decoded = decodePacket(input.bytes);
    if (!decoded) { this.stats.malformed++; return; }
    if (decoded.domain !== this.#domain) { this.stats.wrongDomain++; return; }
    const boot = Number(this.#boot & 0xffffn);
    if (decoded.origin === this.#self && decoded.boot === boot) return;
    if (decoded.origin === this.#self ||
        (decoded.origin === input.previousHop && decoded.boot !== Number(input.peerBoot & 0xffffn))) {
      this.stats.identityConflicts++; return;
    }
    const p = traverse(decoded, role);
    if (!p) { this.stats.filtered++; return; }
    const key = `${p.origin}:${p.boot}:${p.sequence}`, fingerprint = immutablePacket(p);
    let seen = this.#seen.get(key);
    if (seen && !equalBytes(seen.fingerprint, fingerprint)) { this.stats.conflicts++; return; }
    if (!seen) {
      if (this.#seen.size === 128) { this.#seen.delete(this.#seen.keys().next().value); this.stats.seenEvicted++; }
      seen = { fingerprint, copied: false }; this.#seen.set(key, seen);
    }
    // Only the first copy counts, as in the C++ mesh.
    if (seen.copied) { this.stats.duplicates++; return; }
    seen.copied = true;
    const local = p.targets.length === 0 || p.targets.includes(this.#self);
    const data = local;
    if (data) { this.stats.data++; this.#event("message", { ...p, payload: p.payload.slice(), receivedAt: input.receivedAt }); }
  }
}

/** Disconnect on page freeze/navigation. Return an unregister function; reconnect requires an explicit action. */
export function bindPageLifecycle(client, document = globalThis.document, window = globalThis.window) {
  const close = () => { void client.disconnect("page suspended"); };
  document?.addEventListener("freeze", close); window?.addEventListener("pagehide", close);
  return () => { document?.removeEventListener("freeze", close); window?.removeEventListener("pagehide", close); };
}
