# Mixed-link mesh and weighted neighborhoods

Status: first implementation stage complete; physical USB/Bluetooth drivers remain
planned. Updated 2026-12-05. This is the single source of behavior and design for
the mixed-link mesh. The existing Flood/HWMP stack is still available; see
[transport](transport.md) and [routing](routing.md).

## Implemented stage

The new implementation lives in `bricks::disnet::mesh`:

- [`mesh_protocol.hpp`](../include/bricks/disnet/mesh_protocol.hpp): v2 codec,
  scope/counter validation and fixed 184-byte payloads.
- [`mesh.hpp`](../include/bricks/disnet/mesh.hpp): weighted flooding, separate data
  and neighborhood-evidence events, per-cost path tracking, bounded storage,
  local admission credit, cancellation and radio egress pacing.
- [`link.hpp`](../include/bricks/disnet/link.hpp): nonblocking datagram adapter seam.
- [`stream_protocol.hpp`](../include/bricks/disnet/stream_protocol.hpp) and
  [`stream_link.hpp`](../include/bricks/disnet/stream_link.hpp): bounded framing,
  peer admission, nonce binding, heartbeat/reconnect handling and byte-stream seam.
- [`radio_link.hpp`](../include/bricks/disnet/radio_link.hpp) and
  [`esp_now_link.hpp`](../include/bricks/disnet/esp_now_link.hpp): the existing
  transport's radio callback/packet wrapper adapted to Mesh. Initialize ESP-NOW
  first and give the adapter exclusive ownership of its receive callback.
- [`socket_stream.hpp`](../include/bricks/disnet/socket_stream.hpp): Linux host
  sockets, including nonblocking numeric-IPv4 TCP connection and adoption of an
  already connected socket. The owner accepts inbound sockets and retries failures;
  there is no LAN discovery or reconnect service.

This stage is exercised by host tests, including actual local sockets and TCP.
It does not change deployed firmware, provide a phone application, or claim a
physical USB, Bluetooth or Ethernet board test. A board/phone byte-stream driver
must implement `ByteStream` before it can use `StreamLink`.
Automatic sequence-wrap reincarnation also remains pending; the core fails closed at exhaustion as described below.

The client targets are **WebUSB, Web Serial, Web Bluetooth and Android**. The [browser and Android client implementation](browser-android.md)
records the platform constraints and how these adapters share this wire protocol.
The browser library is now implemented and interoperates with the C++ core in host
tests; firmware USB/BLE drivers and physical Android checks remain pending.

For host integration, construct `SocketStream`, initiate `connect_ipv4` (or
`adopt` a connected socket returned by an accept loop), and give it to `StreamLink`.
Each endpoint needs its own provisioned station ID and boot nonce; both use the
same domain, profile and role. For example, after creating `socket`, `self`, `boot`
and a fresh-session-nonce function `nonce`:

```cpp
using namespace bricks::disnet::mesh;
StreamLink peer(socket, {.self = self, .boot = boot, .domain = 7,
                         .role = Role::Ethernet}, nonce);
std::array<Link*, 1> links{&peer};
Mesh network({.self = self, .boot = boot, .domain = 7}, links);
// In the application loop, using a monotonic millisecond clock:
network.poll(now_ms, [](const Received& message) {
    // Data: ordinary message handling. NeighborhoodEvidence: presence only.
});
if (network.writable())
    network.send({.scope = Scope::LocalExchange}, application_bytes);
```

Add an initialized `EspNowLink` to the same link array to forward between that
radio and the stream. The complete executable socket/adapter examples are in
[`mesh_adapter_tests.cpp`](../test/mesh_adapter_tests.cpp). This wiring must use a
v2 deployment separate from unchanged legacy radio peers.

## Behavior and decisions

A network station has one persistent identity, regardless of its connections.
Ethernet devices and attached phones participate in the same abstract mesh as
radio devices. An attachment forwards a phone's packets without replacing the
phone's identity with its own. A station need not have radio hardware.
Here “station” means a network endpoint.

The costs of links:

| Link role | Cost |
| --- | ---: |
| Ethernet | 2 |
| USB attachment | 0 |
| Bluetooth peer | 1 |
| Bluetooth using the connected device as an intermediary | 0 |
| Existing ESP-NOW radio | 1 |

Radio cost 1 preserves the
existing one-radio-hop neighborhood.
Bluetooth cost 0 is an allowed attachment role, not the default for all Bluetooth.
The role is provisioned at both ends; a remote device cannot choose its own cost.

The cost of a path is the sum of its links. A neighborhood path costs at most 1.
A zero-cost attachment does not merge identities. Permanent means expected to
remain connected, not guaranteed availability. The mesh remains best effort;
application acknowledgments and replication still provide recovery.

```text
A -- radio:1 -- B -- USB:0 -- phone P
               |
           Ethernet:2
               |
               C -- Bluetooth peer:1 -- D
```

A and P are neighbors through B. B and P are neighbors at cost 0. Ethernet alone
makes C reachable without making it a neighbor of B or P. If a separate radio
path to C exists at cost 1, that path can establish neighborhood membership.
Replacing USB with Bluetooth peer mode makes A-to-P cost 2; intermediary mode
keeps it at 1. This works in both directions.

## Module and interface

Use one `Mesh` module per station. Its implementation owns link selection,
wire encoding, scope checks, packet identities, forwarding, duplicate state,
bounded queues and physical egress scheduling. Applications see scoped sends and receive
events; they do not select Ethernet, Bluetooth or radio themselves.

The implemented external interface, summarized here (the headers are authoritative
for C++ declarations), is:

```cpp
enum class Scope : uint8_t { Neighborhood = 0, LocalExchange = 1, Mesh = 2 };
enum class ReceiveKind { Data, NeighborhoodEvidence };
enum class SendResult { Queued, Busy, TooLarge, Exhausted };

struct SendOptions {
    Scope scope;
    StationId target = broadcast(); // final destination, never next hop
    uint8_t cost_limit = 17;       // used only for Mesh scope
    uint8_t priority = 0;          // local queue only; smaller runs first
    uint32_t generation = 0;       // local cancellation group; 0 = station lifetime
};
struct Received {
    ReceiveKind kind;
    MessageId id;                 // origin, boot nonce, sequence
    StationId target;
    Scope scope;
    uint8_t path_cost;
    uint64_t received_at_ms;       // local arrival observation, not origin time
    span<const uint8_t> payload;
};

class Mesh {
    // Constructor: station identity, boot nonce, limits, configured link adapters.
    bool writable() const;        // one maximum-size local message has queue credit
    SendResult send(SendOptions, span<const uint8_t>);
    void poll(uint64_t monotonic_ms, ReceiveHandler);
    void cancel_local(uint32_t generation); // drop this group's unsent local work
};
```

`Mesh::Config` supplies `self`, `boot`, `domain` and `physical_limit`; the constructor
also takes a span of `Link*`. Adapters must outlive the mesh. `send` copies accepted
bytes. `Queued` means local admission, not transmission or remote delivery.
`Busy`, `TooLarge` and `Exhausted` accept nothing. Reject invalid
scope/budget options with `std::invalid_argument`; callers cannot exceed the wire limits.
A unicast final destination uses the same scoped flood and is delivered only
there; broadcasts are delivered to every eligible station. A relay does not
stop forwarding a broadcast after local delivery. A unicast destination stops
forwarding that message.

All module operations run on the station's main loop. Adapters enqueue bounded
input from driver threads; no application callback runs inside a driver callback.
`poll` reads at most four datagrams and attempts at most four writes per link,
forwards, expires local queues and emits
receive events. Payload spans live only for the callback. Callbacks may enqueue
sends but may not recursively call `poll`. The injected monotonic clock and link
adapters make the same interface usable in host simulation. `send` timestamps
admission with the most recent poll time, so integrations poll before producing
work. Backward clock steps and recursive polls throw `std::logic_error`.
A receive callback timestamp just after the poll's clock sample is clamped to the
poll time, rather than exposing future observation time or dropping a valid frame.

`writable` is a strong admission guarantee, not a delivery prediction: the next
legal, at-most-184-byte send returns `Queued`, even if no eligible link is live.
That message waits for eligible egress within its local queue deadline, then is
dropped and counted if none is available. Link availability cannot invalidate
reserved local storage. With one main-loop caller, credit remains valid until a
send, cancellation or poll mutates the module. An application checks it
before asking a source to produce a frame, so queue saturation does not consume
source progress merely because it cannot enqueue.

### Adapter seam

Firmware supplies configured adapters; applications never manage attachment
handles. A link adapter reports complete datagrams, peer-session up/down events,
last-hop identity and local reception time. It accepts a bounded, nonblocking
transmit attempt, returning accepted/busy/down. It never routes or changes an
inner origin, message ID, scope or payload.

Radio is a shared-medium adapter with cost 1. Each USB or IP connection is a
point-to-point session. The selected browser/Android Bluetooth path will use BLE
GATT through the same seam; its service profile remains to be implemented. An
in-memory adapter supplies controlled
loss, delay, reorder, shared-medium delivery and disconnection in tests. Routing
and duplicate state are in-process dependencies; actual peer links are remote,
owned protocol endpoints behind this seam.

Each live attachment has a local generation, peer identity, agreed cost, payload
limit and independent bounded queues. Cost changes create a new generation and
flush old queued frames. A late callback from an old generation is discarded.
Several simultaneous links to the same station are allowed: they share one boot
nonce, sequence allocator and routing state, but retain their own costs and queues.

Do not suppress forwarding on an entire radio adapter because a packet arrived
there: other radio stations may not have heard its previous sender. Suppress only
reflection onto the exact incoming point-to-point session. At the origin, drop
copies of its own current-boot messages without delivering or forwarding them.

## Scopes

| Scope | Admission and forwarding | Main use |
| --- | --- | --- |
| `Neighborhood` | accumulated cost ≤ 1 | Pure advertisements and neighborhood traffic |
| `LocalExchange` | at most one positive-cost link, with zero-cost links before/after | State anti-entropy, cache transfers, registers |
| `Mesh` | accumulated cost ≤ the sender's cost limit | Uplinks, acknowledgments, history and pushes |

`LocalExchange` is needed because an Ethernet peer must receive control and
replicated state without becoming a neighbor. Its paths cost at most 2,
but cost alone is insufficient: two radio links cost 2 and are not a local
exchange; one Ethernet link costs 2 and is. It extends an exchange through USB
attachments without flooding every cache advertisement across the entire mesh.
Application anti-entropy can still propagate state farther by re-originating its
own exchanges, as it does today.

All scopes also have an independent physical traversal limit. The initial
limit: 32 transmissions along a path (configurable downward), including the first; zero-cost links count
here. This is a safety bound, not a neighborhood cost. It deliberately limits
coverage of extraordinarily long chains of zero-cost attachments. No scope is a
promise that every mathematically reachable station receives a packet under
loss, resource saturation or the traversal limit.

`Mesh` cost limits are 0–32. Coming from Flood, whose TTL counts hops, a TTL
`t` becomes `cost_limit = t`, which preserves reach on a radio-only path. A
TTL-1 neighborhood send is a cost-1 send, not a cost-zero one.

## Forwarding algorithm and duplicate state

Each packet identifies its origin, boot and sequence. Its immutable fields also
include final target, scope, cost limit, physical limit and payload. The mutable
path fields are accumulated cost, positive-link count and physical-link count.
They start at zero at the origin.

For every receive:

1. Validate version, domain, sizes, immutable fields and the live ingress session.
   Charge the ingress cost exactly once using local agreed link policy: increment
   cost by 0/1/2, positive count by `cost != 0`, and physical count by 1. The wire
   fields describe the path **before** this receiving link. Use checked arithmetic.
2. Reject a path outside its scope or physical limit **before** it touches duplicate
   state. Reject inconsistent counters (positive ≤ physical, positive ≤ cost ≤
   twice positive). Costs supported by this version are only 0, 1 and 2.
3. Find the duplicate record keyed by `(origin, boot, sequence)`. Detect conflicting
   immutable content using a stored 64-bit fingerprint; drop and count conflicts.
   This is accidental-conflict detection, not cryptographic authentication.
4. Check whether a retained label dominates this path. A label dominates if its
   cost and physical count are both no greater. Otherwise record the new label.
5. Only when the final target is local or broadcast, emit `Data` on first delivery.
   For the first eligible path of a
   `Neighborhood` or `LocalExchange` packet with cost ≤ 1, also emit
   `NeighborhoodEvidence`. Emit data before evidence when both occur together.
   Mesh-scope traffic never refreshes neighborhood presence.
6. Forward a useful path on every eligible egress, including cost-0 links after
   the weighted budget is exhausted. Precheck the next link's cost and physical
   count, but leave the actual charge to its receiver. Queue the current path
   metadata plus unchanged immutable fields. Stop at a unicast destination.

The previous cheapest-only idea is insufficient. A cost-0 copy arriving after 32
physical links cannot forward; a cost-1 copy arriving after 2 links may still reach
more zero-cost attachments. Retain the fewest physical links seen **at each cost**.
With maximum cost 32, this is a fixed array of 33 bytes (`unseen` is 255), not a
heap of unbounded route alternatives. A scan of lower/equal costs determines
dominance. Neighborhood needs two meaningful buckets and LocalExchange three.
For admitted LocalExchange paths, cost 0 has zero positive links and costs 1/2
have one, so no additional dominance dimension is needed.

A dominated copy is neither forwarded nor delivered. Non-dominated copies may
still forward even after local delivery. Two flags per message separately record
data delivery and neighborhood evidence. An Ethernet exchange arriving first can
therefore deliver replicated state; a later radio copy of the same exchange can admit
its beacon without executing the state or command handlers again. A repeated
copy of one message must not renew a neighborhood lease. A new periodic beacon
has a new network message ID even if its application revision is unchanged.

Seen records are bounded FIFO records, initially 128. Eviction or reboot removes
the duplicate guarantee; this is not application exactly-once delivery. Payloads
are not retained in every record or label. Queued work references a shared owned
packet buffer. The physical limit bounds individual paths even after eviction.
Finite buffers and rate limits bound a zero-cost cycle's resource use.

## Identity, attachment and admission

Keep six-byte `StationId` values, preserving existing radio MAC values. Provision persistent IDs for non-radio stations;
reserve all-zero and all-ones (broadcast). Provisioning must avoid collisions;
connection handles, IP addresses and a gateway's ID are not station identities.
A phone keeps its identity when switching USB/Bluetooth or reconnecting.

A station generates a 64-bit random boot nonce once per process/boot and allocates
one increasing u32 sequence across all links and scopes. Currently, after emitting
sequence `UINT32_MAX`, `writable()` is false and `send` returns `Exhausted`; the
core never silently reuses a sequence. The integration must rebuild its mesh and
sessions with a fresh boot nonce to resume. Automatic coordinated reincarnation
is not implemented. It must quiesce local sends, close peer sessions, discard
queued local-origin frames and re-admit attachments with new Hello records, not
change a live session's identity silently. These choices make accidental
reuse unlikely, not mathematically impossible. Reconnecting a link does not reset
this allocator. Each radio station still uses its actual MAC as its last-hop
source; the mesh origin may be a phone's provisioned ID.

Point-to-point session setup exchanges `Hello` records containing protocol and
application profile versions, network domain, station ID, boot nonce, configured
link role/cost, maximum datagram and a random u64 session nonce. Activate only after
both sides confirm matching domain/profile/cost and a sufficient datagram limit.
A mismatch stays down and is visible in diagnostics; never silently downgrade
cost or fragmentation policy. Bind records to the current session nonces.

Multiple attachments of the same ID/boot are valid. A different boot claiming a
still-live ID is a conflict: Mesh quarantines both conflicting attachments until
only one incarnation remains. Symmetric quarantine avoids making identity depend
on adapter registration order. This catches local conflicts, not duplicates
hidden elsewhere in the mesh. Link loss purges that session's queues immediately;
no transport replay after reconnect. End-to-end retries originate fresh network
messages. Initially use a 2 s idle heartbeat and a 6 s no-progress timeout for
stream sessions; these are tunable design defaults, not phone power measurements.
Radio ingress uses a provisioned domain/profile and fixed cost rather than
requiring a connection handshake per broadcast listener.

The design trusts its transport: session nonce checks and IDs are not authentication. Provisioned
trusted peers may speak the mesh protocol. Deployments requiring hostile-peer
resistance must add authenticated admission and end-to-end record integrity;
authenticating a link alone does not prove a forwarded origin or remote path cost.
No external phone OS or Bluetooth capability is assumed by this protocol design.

## Wire contract and compatibility

Use a new mesh envelope rather than extending unversioned Flood bytes in place.
All multibyte integers are unsigned little-endian; IDs are six bytes in existing
MAC display order. No native object representation or C++ struct padding goes on
the wire. Implemented v2 header:

| Field | Bytes | Rule |
| --- | ---: | --- |
| Magic | 2 | ASCII `DM` |
| Version | 1 | 2 |
| Kind | 1 | 0 = routed data; reject unknown kinds |
| Network domain | 4 | Provisioned deployment ID, not a secret |
| Origin, final target | 6 + 6 | All-ones target means broadcast |
| Origin boot nonce | 8 | Immutable |
| Origin sequence | 4 | Immutable |
| Scope | 1 | 0/1/2 as above |
| Cost limit | 1 | 1 for Neighborhood, 2 for LocalExchange, 0–32 for Mesh |
| Cost so far | 1 | Before receiving link |
| Positive links so far | 1 | Before receiving link |
| Physical limit | 1 | 1–32; default 32 |
| Physical links so far | 1 | Before receiving link |
| Payload length | 2 | Must exactly match remaining bytes |

The header is 40 bytes. Initial profile: 184-byte application payload, so a mesh
datagram is at most 224 bytes. It deliberately reduces the larger capacity currently offered by
[`EspNow::max_payload_size`](../include/bricks/disnet/esp_now.hpp) to a common
interoperable limit. No IP/USB
endpoint may inject a larger application frame. A profile change requires an
explicit compatibility change, not per-path truncation.

The radio adapter may reuse the existing 16-byte ESP-NOW transport wrapper,
always addressed to radio broadcast; total application bytes handed to that
adapter are then at most 240. Inner final targets do not become radio next hops.
The wrapper's sequence is not used for mesh duplicate identity. A native phone
implements the specified envelope, not the C++ `TransportPacket` memory layout.

A stream adapter frames records with `0x7e` delimiters; escape `0x7e` and `0x7d`
using `0x7d` followed by the byte XOR `0x20`. The decoded record is u16 length,
u8 record kind, body and u32 CRC-32C over length/kind/body (reflected polynomial
`0x82f63b78`, initial/final XOR `0xffffffff`). Length counts kind plus body,
excluding the length field and checksum; accept 1–250. All integers, including
the checksum, are little-endian. Bound decoded records to 256 bytes;
reject overlength, invalid escaping, CRC or exact-length mismatch and resume at
next delimiter. Mesh records carry the sender's u64 session nonce, then the
receiver's u64 session nonce, followed by the envelope (at most 247 decoded bytes).
Hello/Confirm/heartbeat are separate link records and never enter mesh routing.
Their record bodies, in wire order, are:

| Kind | Body |
| --- | --- |
| 1: Hello | sender nonce u64, station ID 6 bytes, boot u64, domain u32, mesh version u8, profile u16, role u8, cost u8, maximum mesh datagram u16 |
| 2: Confirm | sender nonce u64, receiver nonce u64 |
| 3: Mesh | sender nonce u64, receiver nonce u64, complete mesh datagram |
| 4: Ping | sender nonce u64, receiver nonce u64, probe counter u32 |
| 5: Pong | same fields, echoing the received probe counter |
| 6: Log | sender nonce u64, receiver nonce u64, 1–224 diagnostic bytes; optional console extension |

Profile 1 is the 184-byte application profile. Stream roles are Ethernet=1,
USB=2, Bluetooth-peer=3, Bluetooth-intermediary=4, with fixed costs 2/0/1/0.
Confirm is valid only after compatible Hellos in both directions. Both sending
and receiving Confirm are required before mesh data is accepted. Repeat Hello
and Confirm once per second during admission, with a 6 s attempt timeout;
duplicate control records are idempotent. Ping/Pong validate current nonces and
never generate mesh events. Ignore unknown record kinds and count them. A raw
stream reconnect starts a new admission with fresh nonces and parser state.

Arbitrary read splits and several records per read are supported. Link adapters
with smaller physical chunks must reassemble one bounded record below the seam.
Optional [console sharing](console-sharing.md) serializes plain logs before
admission and nonce-bound Log records afterward. Arbitrary direct console writers
must be routed through its single writer; interleaving raw logs inside a frame is
still unsafe. The first Ethernet adapter uses configured IP stream peers;
LAN discovery and a chosen mobile Bluetooth profile are later adapter work.

This is a coordinated wire migration. Legacy Flood/HWMP and v2 Mesh must not share
a deployment radio channel during rollout: legacy Flood has no version guard
that guarantees it will reject a new envelope. A new magic inside old payloads
is not sufficient isolation. Upgrade the whole deployment while stopped or use
a separate channel/domain for the new deployment. New receivers reject legacy
frames; no automatic translator preserves neighborhood semantics. Do not describe
v2 as compatible with existing unmodified peers.

## Queues, fairness and freshness

Initial resource limits are named constants in `Mesh` (the physical limit is a
constructor setting); changing other limits currently requires a source change:

| Resource | Initial limit / policy |
| --- | --- |
| Active adapters/sessions | 8 slots; reject additional sessions visibly |
| Packet storage | 16 maximum-size shared buffers; no allocation from untrusted lengths |
| Local-send reserve | 4 buffers unavailable to ingress/forwarded traffic |
| Duplicate records | 128 with 33 cost buckets each; FIFO replacement |
| Egress descriptors | 8 per link, at most 4 forwarded; shared packet buffers carry pending-link bits |
| Queued frame age | At most 2 s locally, starting at admission; drop expired descriptors |
| Radio egress | 4 frames/s, burst 4, local/forwarded alternation when both have work |
| Stream egress | Independent bounded queue; busy never blocks another link |

The radio cap includes **all** mesh transmissions, local and forwarded. When both
classes remain busy each gets alternating opportunities; when one is idle the
other uses them. Reserve local storage so a fast Ethernet producer cannot consume
all originating capacity. Within the local class, select the lowest numeric
priority among admitted messages, then FIFO for ties; an application
passes its source priority as local send metadata. This metadata never crosses the wire, so a peer
cannot claim the local reserve or priorities. Backpressure can still delay polling
new sources; this is not a hard latency guarantee. Link control/heartbeats need
bounded service rather than an unmetered bypass. The stream adapter reserves the
next free transmit record for due confirmation/heartbeat traffic before accepting
another data record; a continuously sending peer cannot starve the reverse-path
heartbeat. `Mesh::stats`, stream stats and radio queue counters expose drops,
expiry, high-water marks, duplicate conflicts/evictions and session/protocol errors.
The egress descriptor limit is total across local
and forwarded classes, not eight for each. At 4 frames/s, eight descriptors take
about 2 s to drain without a burst; expiry deliberately sheds overload and may
drop lower-priority work. Test that policy under sustained load rather than
assuming every admitted frame transmits.

These are initial engineering choices. An application's own scheduler limits
originating traffic only, while `Flood::handle_packet` forwards directly. Adding
this physical radio cap intentionally changes congestion behavior; test it under
sustained relay load before shipping. Estimate the
new network state before deployment rather than treating the design estimate as
measured target fit. On this x86-64 build, `sizeof(Mesh)` is 15,176 bytes and
`sizeof(StreamLink)` is 2,096 bytes per stream; the radio also owns a bounded
four-packet callback queue. Measure allocator overhead, all active adapters and
heap on target. These host sizes are not a measured board fit.

Freshness is explicitly **last eligible reception**, not a guarantee of the time
the origin sampled a sensor. `received_at_ms` is of the arrival that
first established neighborhood evidence. A duplicate cannot refresh it. Disconnect need not immediately remove remote members:
without complete topology state, they disappear when their evidence expires.

Local queue deadlines and session reset prevent indefinite software backlog and
replay by our forwarding implementation. They do not prove a bound on hidden
OS/driver transit time. Do not expose a fabricated end-to-end age by summing only
local queue residence. Strict source-age guarantees would require an additional
freshness protocol or verified bearer delay bounds; they are outside this first
mesh design.

## Why this design

Three interface shapes were considered:

1. **Minimal scoped datagrams:** split beacons and replicated state into separate
   Neighborhood and link-local packets. This gives one receive event and very
   high depth, but splits combined frames and increases radio sends when
   both change together.
2. **Fully configurable ports and routing:** expose attach/detach, ingress, egress,
   observers and path policies. This supports many routers but pushes lifecycle
   and path concerns into every caller; useful as an internal adapter seam.
3. **Scoped sends and evidence:** preserve combined frames and expose
   a separate neighborhood-evidence event. It adds LocalExchange and one event
   distinction, while keeping forwarding and link policy in one module.

Choose the third external interface with the second's internal adapter seam.
This concentrates link and routing changes in Disnet and neighborhood admission
in the application. Application gateways or identity proxies would
reimplement each application protocol and are unnecessary for independent peers.
An invisible composite satisfying the old `Transport` concept is insufficient:
the current callback loses ingress and path information and cannot express the
new evidence semantics. Do not pretend this is only an extra physical driver.

Start with weighted flooding, not HWMP. HWMP's fixed `+1` route metrics, route expiry and missing
link-down dependency invalidation need separate work. The proposed Mesh interface
can later hide a routed implementation, but that implementation must still provide
scope-correct neighborhood discovery; choosing one fast route cannot prove that
no cheaper neighborhood path exists. No extra HWMP protocol is designed here.

## Code map and delivery sequence

Steps 1–3 now have the implementations listed above; physical driver bring-up and
step 4 remain pending.

1. `disnet/include/bricks/disnet/mesh_protocol.hpp`: fixed-width codec, enums,
   header validation and golden byte vectors. Define profile/version constants
   before a phone implementation is written. The v2/Profile-1 constants are now in the codec.
2. `.../mesh.hpp`: scoped send/poll interface, per-cost forwarding labels,
   delivery/evidence state, bounded packet pool and queues. `.../link.hpp` is the
   internal adapter seam. Host tests use a deterministic fake clock/link graph.
3. `.../stream_link.hpp` and `.../esp_now_link.hpp`: framing, session admission,
   existing radio-wrapper integration and nonblocking egress. Add a configured
   host IP adapter and one real USB endpoint before Bluetooth platform work. The Linux
   socket adapter is implemented; the real USB endpoint and Bluetooth driver are not.
4. Bring up one attached endpoint with a distinct ID, then an Ethernet group and
   a second gateway. Implement the BLE GATT service profile for the selected
   browser/Android targets before bringing up the Bluetooth driver. Upgrade
   deployments as one wire-version change, with updated current
   feature docs and glossary in the implementation commits.

The sources behind the current-state findings are
[`transport.hpp`](../include/bricks/disnet/transport.hpp),
[`flood.hpp`](../include/bricks/disnet/flood.hpp),
[`hwmp.hpp`](../include/bricks/disnet/hwmp.hpp) and
[`esp_now.hpp`](../include/bricks/disnet/esp_now.hpp).

## Acceptance and evidence

Before calling the implementation complete, verify through Mesh's interface:

- USB–radio and radio–USB both establish neighbors; peer Bluetooth–radio does
  not; intermediary Bluetooth–radio does; Ethernet exchanges state without
  neighborhood admission; parallel radio to that same peer admits it.
- A cost-zero cycle, a shared radio medium and two gateways on one Ethernet group
  terminate forwarding; dropping duplicate state still respects the physical cap.
- A cheaper exhausted path does not suppress a costlier path with physical
  capacity left. Reordered arrivals produce the same eligible recipients when
  there is no loss, queue expiry, duplicate eviction or resource saturation.
- Expensive-first and cheap-first copies execute ordinary payload handlers once;
  at most one evidence event per retained ID; a fresh advertisement with unchanged
  application revision can renew presence. Eviction limits are explicit.
- Point-to-point reflection is suppressed, shared-radio forwarding remains,
  unicast destination filtering works and origins are unchanged across adapters.
- Invalid counters, payload lengths, versions, domains, role changes, wrong session
  nonces, corrupt/split/coalesced stream records and identity conflicts fail closed.
- Unplug, sleep, reconnect, reboot and delayed old-generation callbacks recover
  without replaying queued transport frames. Application retries still recover.
- Backpressure never consumes source progress without queue admission. Cancelling
  a generation removes its unsent local frames. Sequence rollover re-admits sessions consistently.
- Wired saturation cannot exceed the radio cap, starve local queue admission or
  block another stream. Actual memory fits alongside the application. Measure
  byte/packet rates, latency, expiry and drops, not just eventual delivery.
- Run all existing Disnet host suites and hardware tests after implementation.

Evidence collected so far: the existing Disnet suite was configured with
`cmake -S disnet/test -B /tmp/disnet-permanent-links-check`, built with
`cmake --build /tmp/disnet-permanent-links-check -j 4`, and run with CTest:
all 10 tests passed during investigation. A temporary Python model subsequently
compared the per-cost/minimum-physical-hop algorithm with exhaustive bounded walks
on 1,000 random undirected graphs (2–8 stations, costs 0/1/2, seed 7419), across
all three scopes: 3,000 comparisons passed for recipients and cost-≤1 evidence.
The model used physical limit 6 and Mesh budget 5, with reordered arrivals and
unlimited storage; it did not validate the codec, bounded queues or
hardware. The implemented tests add the following evidence:

- `disnet_mesh_protocol_tests`: golden little-endian bytes, every truncated prefix,
  exact sizes, invalid counters/scopes/identities and maximum payloads.
- `disnet_mesh_tests`: weighted chains in both directions, expensive-first evidence,
  useful alternate paths, zero-cost cycles, final-target filtering, conflict and
  generation checks, cancellation, pacing, overload and disconnected admission.
  It also compares production forwarding against exhaustive bounded walks across
  200 seeded graphs and three scopes: all 600 comparisons pass without saturation.
- `disnet_stream_link_tests`: CRC check vector, every split of a maximally escaped
  record, corruption/resynchronization, one-byte I/O, nonce rejection, role mismatch,
  reconnect, idle and saturated-stream heartbeats, and a mesh exchange over the stream.
- `disnet_mesh_adapter_tests`: shared-radio forwarding, bounded callback input,
  callback lifetime, ESP-NOW shim instantiation, actual Unix sockets and loopback
  TCP admission/reconnection. Socket tests require permission for local socket I/O.

The full Disnet suite now has 14 tests. Run with
`cmake -S disnet/test -B /tmp/disnet-mesh-implementation`, build that directory,
then `ctest --test-dir /tmp/disnet-mesh-implementation --output-on-failure`.
All 14 passed for this stage. The four new test executables also passed with
AddressSanitizer and UndefinedBehaviorSanitizer (`-fsanitize=address,undefined
-fno-omit-frame-pointer -g -O1`). Formatting, whitespace and local documentation
links were checked. Real socket tests ran with local networking enabled after
the restricted sandbox rejected socket I/O with `EPERM`.
Physical link drivers, loaded-board memory and radio throughput
remain unvalidated by this stage.
