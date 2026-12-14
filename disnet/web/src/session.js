import {
  Kind, Role, PROTOCOL_VERSION, DATAGRAM_BYTES, HEADER_BYTES, LOG_BYTES, stationId, roleCost, integer, u64, bytes,
  encodeHello, decodeHello, encodeRecord, RecordDecoder, nonceBody, nonceMatches, counterBytes, readCounter,
} from "./protocol.js";

/** Deterministic peer-session state machine; the caller owns I/O and its monotonic clock. */
export class Session {
  #config; #nonce; #decoder = new RecordDecoder(); #now; #started; #lastRx; #lastProbe;
  #lastHello = -Infinity; #lastConfirm = -Infinity; #peer = null;
  #helloSent = false; #confirmSent = false; #gotConfirm = false; #confirmPending = false;
  #tx = null; #token = 0; #probe = 0; #pong = null; #received = [];
  #active = true; #reason = null; #logs = [];
  stats = { stale: 0, unknown: 0, overflow: 0, incompatible: 0, timeout: 0, logOverflow: 0 };

  constructor({ self, boot, domain, role, nonce }, now = 0) {
    stationId(self); u64(boot); u64(nonce); integer(domain, 0, 255); roleCost(role);
    if (role === Role.Radio) throw new RangeError("A stream cannot have the radio role");
    if (!Number.isFinite(now) || now < 0) throw new RangeError("Invalid clock");
    this.#config = { self: self.toLowerCase(), boot, domain, role };
    this.#nonce = nonce; this.#now = this.#started = this.#lastRx = this.#lastProbe = now;
  }
  get ready() { return this.#active && !!this.#peer && this.#helloSent && this.#confirmSent && this.#gotConfirm; }
  get active() { return this.#active; }
  get reason() { return this.#reason; }
  get peer() { return this.#peer ? { ...this.#peer } : null; }
  get malformed() { return this.#decoder.rejected; }
  close(reason = "closed") {
    this.#active = false; this.#reason = reason; this.#tx = null; this.#received.length = 0; this.#logs.length = 0; this.#decoder.reset();
  }
  #clock(now) {
    if (!Number.isFinite(now) || now < this.#now) throw new RangeError("Non-monotonic session clock");
    this.#now = now;
    if (this.#active && ((!this.ready && now - this.#started >= 6000) ||
        (this.ready && now - this.#lastRx >= 6000) || (this.#tx && now - this.#tx.since >= 2000))) {
      this.stats.timeout++; this.close("session timeout");
    }
  }
  feed(chunk, now) {
    this.#clock(now);
    if (!this.#active) return;
    this.#decoder.feed(chunk, record => { if (this.#active) this.#record(record); }, data => {
      if (this.#active) this.#log(data, false);
    });
  }
  #record({ kind, body }) {
    if (kind === Kind.Hello) {
      const h = decodeHello(body), c = this.#config;
      let validId = false;
      try { validId = !!h && stationId(h.station) !== c.self; } catch { /* Invalid remote ID. */ }
      if (!h || !validId || h.domain !== c.domain || h.version !== PROTOCOL_VERSION || h.profile !== 2 ||
          h.role !== c.role || h.reserved !== 0 || h.limit < DATAGRAM_BYTES ||
          (this.#peer && (h.station !== this.#peer.station || h.boot !== this.#peer.boot || h.nonce !== this.#peer.nonce))) {
        this.stats.incompatible++; this.close("incompatible peer"); return;
      }
      this.#peer = h; this.#confirmPending = true; this.#lastRx = this.#now; return;
    }
    if (![Kind.Confirm, Kind.Mesh, Kind.Ping, Kind.Pong, Kind.Log].includes(kind)) { this.stats.unknown++; return; }
    if (!this.#peer || !nonceMatches(body, this.#peer.nonce, this.#nonce)) { this.stats.stale++; return; }
    if (kind === Kind.Confirm) {
      if (body.length !== 16) { this.stats.stale++; return; }
      this.#gotConfirm = true; this.#lastRx = this.#now; return;
    }
    if (!this.ready) { this.stats.stale++; return; }
    if (kind === Kind.Log) {
      if (body.length < 17 || body.length > 16 + LOG_BYTES) { this.stats.stale++; return; }
      // Diagnostics must not substitute for the peer's heartbeat.
      this.#log(body.slice(16), true); return;
    }
    if (kind === Kind.Ping || kind === Kind.Pong) {
      if (body.length !== 20) { this.stats.stale++; return; }
      const probe = readCounter(body);
      if (kind === Kind.Ping) this.#pong = probe;
      else if (probe !== this.#probe) { this.stats.stale++; return; }
      this.#lastRx = this.#now; return;
    }
    if (body.length < 16 + HEADER_BYTES || body.length > 16 + DATAGRAM_BYTES) { this.stats.stale++; return; }
    this.#lastRx = this.#now;
    if (this.#received.length === 4) { this.stats.overflow++; return; }
    this.#received.push({ bytes: body.slice(16), receivedAt: this.#now, previousHop: this.#peer.station, peerBoot: this.#peer.boot });
  }
  #log(data, framed) {
    if (this.#logs.length === 8) { this.stats.logOverflow += data.length; return; }
    this.#logs.push({ bytes: data.slice(), framed, receivedAt: this.#now });
  }
  receiveLog() { return this.#logs.shift() ?? null; }
  receive() { return this.#received.shift() ?? null; }
  #stage(kind, body) {
    this.#tx = { kind, bytes: encodeRecord(kind, body), token: ++this.#token, since: this.#now, inFlight: false };
  }
  send(datagram, now) {
    bytes(datagram, DATAGRAM_BYTES); this.#clock(now);
    if (!this.ready || this.#tx || this.#confirmPending || this.#pong !== null || now - this.#lastProbe >= 2000) return false;
    this.#stage(Kind.Mesh, nonceBody(this.#nonce, this.#peer.nonce, datagram)); return true;
  }
  /** Returns a record at most once. completeWrite must follow actual asynchronous write completion. */
  takeWrite(now) {
    this.#clock(now);
    if (!this.#active) return null;
    if (!this.#tx) {
      if (!this.#helloSent || (!this.ready && now - this.#lastHello >= 1000)) {
        this.#stage(Kind.Hello, encodeHello({ ...this.#config, station: this.#config.self, nonce: this.#nonce }));
        this.#lastHello = now;
      } else if (this.#peer && (!this.#confirmSent || this.#confirmPending || (!this.ready && now - this.#lastConfirm >= 1000))) {
        this.#stage(Kind.Confirm, nonceBody(this.#nonce, this.#peer.nonce));
        this.#confirmPending = false; this.#lastConfirm = now;
      } else if (this.ready && this.#pong !== null) {
        this.#stage(Kind.Pong, nonceBody(this.#nonce, this.#peer.nonce, counterBytes(this.#pong))); this.#pong = null;
      } else if (this.ready && now - this.#lastProbe >= 2000) {
        this.#probe = (this.#probe + 1) >>> 0;
        this.#stage(Kind.Ping, nonceBody(this.#nonce, this.#peer.nonce, counterBytes(this.#probe))); this.#lastProbe = now;
      }
    }
    if (!this.#tx || this.#tx.inFlight) return null;
    this.#tx.inFlight = true;
    return { token: this.#tx.token, bytes: this.#tx.bytes.slice() };
  }
  completeWrite(token, now) {
    this.#clock(now);
    if (!this.#active || !this.#tx || this.#tx.token !== token || !this.#tx.inFlight) return;
    if (this.#tx.kind === Kind.Hello) this.#helloSent = true;
    if (this.#tx.kind === Kind.Confirm) this.#confirmSent = true;
    this.#tx = null;
  }
  failWrite(token, reason = "write failed") {
    if (this.#tx?.token === token) this.close(reason);
  }
}
