import { Session } from "./session.js";
import { Scope, BROADCAST, stationId, integer, u64, randomNonce, bytes,
  encodePacket, decodePacket, traverse, immutablePacket, equalBytes } from "./protocol.js";

/** A single-attachment leaf station. It receives routed packets but never forwards transit traffic. */
export class MeshClient extends EventTarget {
  #self; #boot; #domain; #physicalLimit; #clock; #nonce; #autoPoll;
  #session = null; #transport = null; #timer; #epoch = 0; #sequence = 0; #announced = false;
  #queue = []; #seen = new Map(); #pumping = false;
  stats = { malformed: 0, wrongDomain: 0, identityConflicts: 0, scopeDropped: 0,
    conflicts: 0, duplicates: 0, seenEvicted: 0, expired: 0, sent: 0, data: 0, evidence: 0 };
  constructor({ self, domain = 0, boot = randomNonce(), physicalLimit = 32,
    clock = () => performance.now(), nonce = randomNonce, autoPoll = true }) {
    super(); this.#self = stationId(self); this.#boot = u64(boot);
    this.#domain = integer(domain, 0, 0xffffffff); this.#physicalLimit = integer(physicalLimit, 1, 32);
    this.#clock = clock; this.#nonce = nonce; this.#autoPoll = autoPoll;
  }
  get self() { return this.#self; }
  get boot() { return this.#boot; }
  get ready() { return this.#session?.ready ?? false; }
  get peer() { return this.#session?.peer ?? null; }
  get writable() { return this.ready && this.#queue.length < 4 && this.#sequence <= 0xffffffff; }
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
  send(payload, { scope = Scope.Neighborhood, target = BROADCAST, costLimit = 17 } = {}) {
    bytes(payload);
    if (payload.length > 184) return "TooLarge";
    if (this.#sequence > 0xffffffff) return "Exhausted";
    const packet = { domain: this.#domain, origin: this.#self, boot: this.#boot, sequence: this.#sequence,
      target: stationId(target, true), scope, costLimit: scope === Scope.Neighborhood ? 1 : scope === Scope.LocalExchange ? 2 : costLimit,
      cost: 0, positive: 0, physical: 0, physicalLimit: this.#physicalLimit, payload: payload.slice() };
    const data = encodePacket(packet);
    if (!this.ready) return "NotReady";
    if (this.#queue.length >= 4) return "Busy";
    this.#queue.push({ packet, data, born: this.#clock() }); ++this.#sequence;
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
        if (pending.packet.target === this.#self) {
          this.#queue.shift(); this.stats.data++;
          this.#event("message", { ...pending.packet, receivedAt: now });
          if (epoch !== this.#epoch) return;
          continue;
        }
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
    if (decoded.origin === this.#self && decoded.boot === this.#boot) return;
    if (decoded.origin === this.#self || (decoded.origin === input.previousHop && decoded.boot !== input.peerBoot)) {
      this.stats.identityConflicts++; return;
    }
    const p = traverse(decoded, role);
    if (!p) { this.stats.scopeDropped++; return; }
    const key = `${p.origin}:${p.boot}:${p.sequence}`, fingerprint = immutablePacket(p);
    let seen = this.#seen.get(key);
    if (seen && !equalBytes(seen.fingerprint, fingerprint)) { this.stats.conflicts++; return; }
    if (!seen) {
      if (this.#seen.size === 128) { this.#seen.delete(this.#seen.keys().next().value); this.stats.seenEvicted++; }
      seen = { fingerprint, data: false, evidence: false }; this.#seen.set(key, seen);
    }
    const local = p.target === BROADCAST || p.target === this.#self;
    const data = local && !seen.data;
    const evidence = local && !seen.evidence && p.scope !== Scope.Mesh && p.cost <= 1;
    seen.data ||= data; seen.evidence ||= evidence;
    if (!data && !evidence) this.stats.duplicates++;
    const epoch = this.#epoch;
    if (data) { this.stats.data++; this.#event("message", { ...p, payload: p.payload.slice(), receivedAt: input.receivedAt }); }
    if (epoch === this.#epoch && evidence) { this.stats.evidence++; this.#event("neighborhood", { ...p, receivedAt: input.receivedAt }); }
  }
}

/** Disconnect on page freeze/navigation. Return an unregister function; reconnect requires an explicit action. */
export function bindPageLifecycle(client, document = globalThis.document, window = globalThis.window) {
  const close = () => { void client.disconnect("page suspended"); };
  document?.addEventListener("freeze", close); window?.addEventListener("pagehide", close);
  return () => { document?.removeEventListener("freeze", close); window?.removeEventListener("pagehide", close); };
}
