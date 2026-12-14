# Mixed-link mesh

Status: implemented and host-tested. Physical USB/Bluetooth drivers for a board
remain planned. Updated 2026-12-11. This is the single source of behavior and
design for the mesh. The older Flood/HWMP stack is kept in the tree; see
[transport](transport.md) and [routing](routing.md).

## Layers

Each layer wraps the one below and can be tested with Schwi under it:

1. **Transport** — a radio that carries raw frames: `esp_now::EspNow`'s raw path on
   the board, `test::SchwiRadio` in simulation. The `Radio` concept in
   [`radio_link.hpp`](../include/bricks/disnet/radio_link.hpp) names what a raw
   radio offers: `my_address`, `broadcast_raw`, `register_raw_callback`,
   `max_raw_bytes`.
2. **Link** — [`link.hpp`](../include/bricks/disnet/link.hpp)'s nonblocking datagram
   seam: `RadioLink<Radio>` for a shared radio medium, `StreamLink` over any
   `ByteStream` (USB serial, sockets, Bluetooth) in
   [`stream_link.hpp`](../include/bricks/disnet/stream_link.hpp).
3. **Mesh** — [`mesh.hpp`](../include/bricks/disnet/mesh.hpp): flooding with hop
   limits, duplicate suppression, priorities and bounded memory over any set of links.
4. **Network** — [`network.hpp`](../include/bricks/disnet/network.hpp): the
   `Network` concept an application depends on (`writable`, `send`, `poll`,
   `my_address`) and its types `SendOptions`, `SendResult`, `Received`. `Mesh` models
   it, so a different implementation can replace it later.

This nesting stays; the mesh's internals and API are otherwise free to change, as Tet is its only user.

```cpp
using namespace bricks::disnet::mesh;
RadioLink radio(esp_now::EspNow::singleton(), now_ms);
std::array<Link*, 1> links{&radio};
Mesh network({.self = mac, .boot = random_u16, .domain = 7}, links);
// Each main-loop pass, with a monotonic millisecond clock:
network.poll(now_ms(), [](const Received& message) { /* handle message.payload */ });
if (network.writable())
    network.send({.kind = Kind::Flood, .ttl = 3, .priority = 2}, application_bytes);
```

The socket and stream examples are in
[`mesh_adapter_tests.cpp`](../test/mesh_adapter_tests.cpp) and
[`stream_link_tests.cpp`](../test/stream_link_tests.cpp).

## Stations and links

A station has one persistent identity, a six-byte `StationId`, whatever its links:
its radio MAC, or a provisioned ID for a station without radio. Each boot takes a
random 16-bit boot number; a message is identified by (origin, boot, sequence).

A station may have a second identity, `Mesh::Config::alias`, for a part of it that
others know as a station of its own: Tet's gateway board carries both the device
that plays on it and the root on the computer at its USB. `send(options, payload,
Mesh::From::Alias)` sends from the alias, with the station's boot and its one
sequence counter. Everywhere else the alias counts as the station itself: copies of
its own messages are dropped, another boot claiming it is an identity conflict, a
message naming it among its targets is delivered, and a stream peer claiming it is
refused. Without an alias (all zero), the mesh is as before.

Link kinds (`Role`) and their **cost**:

| Kind | Cost | Meaning of the cost |
| --- | ---: | --- |
| USB | 0 | parts of one device |
| Radio (ESP-NOW) | 1 | stations close in the world |
| Bluetooth | 1 | close in the world |
| Ethernet / internet | 2 | anywhere |

Costs define the neighbourhood and nothing else; everything else counts hops. There are no cost sums, cost limits or per-cost
duplicate records.

## Kinds, hop limits and priorities

Every message carries a **kind**, a **TTL** in hops and a **priority**:

| Kind | TTL | Links |
| --- | --- | --- |
| `Neighborhood` (0) | 1 | never a cost-2 link; one cost-0 link carries it as part of the device without taking its hop |
| `Flood` (1) | 1–63 | every link takes one hop |
| `Root` (2) | 2–63 at the origin | every link takes one hop |
| 3 | reserved | rejected |

A TTL counts hops as Flood's did (bricks `c027d422`): TTL 1 reaches the neighbours
and nobody passes it on. `send` throws `std::invalid_argument` for a TTL of 0, or
below 2 for `Root`; a TTL above 63 goes out as 63, and a `Neighborhood` send always
gets TTL 1. An application that raises its TTL thus never fails in the middle of a
send. A kind and a 6-bit TTL share one byte, the priority has its own, and a message toward the root never goes out with TTL 1.

Which links a kind may use is station configuration, `Mesh::Config::routes`, one
bit per link kind for each message kind, checked on arrival and going out. The
default allows every link for every known kind. The kind replaced an earlier
per-message link bitset.

A **priority** of 0 is the most urgent and 15 the least. The mesh sends the most
urgent first and, when full, drops the least urgent forwarded datagram first. Own
messages are never dropped. One that does not fit evicts forwarded datagrams less
urgent than itself; if that is not enough it is refused (`Busy`), and the application
keeps it.

The wire carries the TTL left before the receiving link. `traverse` charges the
link it arrived on one hop, none for a neighbourhood message on a cost-0 link.

The TTL is the hop count; the kind decides which links a message may use and what
they cost it. The one crossing that costs nothing is a neighbourhood message on a
cost-0 link, and without a bound a ring of such links would carry it round for as
long as duplicate records last, then again once they are gone. So `forwards`, given
the link a message came over, never sends a neighbourhood message that came over a
cost-0 link out on another one: it crosses at most one, which joins the two parts
of a device (a board and the computer at its USB) and no more. Duplicate records
stop a copy that loops back sooner. A message's own sender may still send it on
every cost-0 link it has.

The header used to carry a count of transmissions, at most 63, as the fuse for this
one case. Nothing decided anything on it, and a station heard straight from the
origin over radio is already known from the last hop, so it was dropped from the
wire with its byte. Bounding the free crossings to one is simpler and also keeps a
chain of devices joined by USB from widening the neighbourhood; the cost is that
a computer with two boards does not pass a neighbourhood message from one board's
radio to the other's.

## Forwarding and duplicates

For every datagram received:

1. Check the live link session, decode, check domain and identity. Drop own
   current-boot copies; count a different boot claiming this station, or a stream
   peer's ID with another boot, as an identity conflict.
2. Refuse a kind the link may not carry, or a copy with no hop left
   (`Stats::filtered`).
3. Find the duplicate record of (origin, boot, sequence); a different fingerprint of
   the immutable fields is a conflict. Only the first copy is delivered. A later
   copy is a duplicate, unless no copy has gone on yet and this one can: the first
   may have come with no hop left, or found no room in the queue. Such a copy is
   forwarded and not delivered (`Stats::late_forwarded`).
4. Deliver if the message names no target, or names this station (or its alias)
   among its targets; forward unless this station is its only target, if some link
   may still carry it.

A duplicate record keeps the ID, a 32-bit fingerprint, when the first copy came and
whether a copy went on. Records last `Config::seen_ms` (4 s), twice the time a
forwarded copy may wait in a queue, so a copy that waited at its sender and at one
relay still finds its record. At most `Config::seen` (512) are kept; beyond that the
oldest goes early (`Stats::seen_evicted`). Only messages that can come again take
one: over radio alone, a copy heard straight from its origin that goes no further
cannot, which keeps every station's neighbourhood advertisements out of the records.
Eviction or reboot removes the duplicate guarantee; the mesh does not promise
exactly-once delivery, and applications keep their own sequence numbers.

Forwarding a later copy only when none went on is narrower than passing on every
copy with more hops left, which cost 380 frames a minute in Tet's fixed-TTL grid
(see Evidence). It mends the reach a first copy lost, at most one more
transmission per message and station.

`Received` gives the ID, targets, kind, TTL left, priority, local arrival time and
payload; the targets view bytes valid only during the callback. `rssi` is set only for a message heard over radio straight from its origin
(last hop = origin; a station never passes on its own messages).

Over radio, forwarding is never suppressed because a datagram arrived on that radio:
other stations may not have heard its sender. On a point-to-point link the datagram
is not reflected back.

## Targets

A message names up to 15 final **targets** (`SendOptions::targets`), or none for
everyone its kind and TTL reach. Targets are final destinations, never next hops:
a targeted message travels as any other, every station on its way passes it on,
and only the stations it names deliver it. One that names only this station goes no
further from here, and an own message to this station is delivered at once.

The original disnet carried a list of targets in its header; the mesh first kept a
single optional one, and the list came back because one frame to several
neighbours (Tet's answers to the initiators of several transactions) saves the
airtime of a frame each. Each target takes six bytes of the datagram, and from the
second on of the payload's room: a datagram is never larger than one with one
target and the largest payload, so memory sized by `datagram_bytes` still holds
any. `send` refuses more than 15 targets (`std::invalid_argument`) and a payload
that does not fit beside them (`TooLarge`).

## Queues, memory and pacing

All sizes are runtime configuration, allocated once at construction, except the
duplicate records, which grow and shrink with traffic up to `seen`:

| `Mesh::Config` | Default | |
| --- | ---: | --- |
| `arena_bytes` | 5,120 | one byte arena for every queued datagram, each taking its own length |
| `packets` | 16 | queued datagrams, own and forwarded |
| `local_packets` | 4 | own datagrams queued at once |
| `seen` | 512 | most duplicate records at once |
| `seen_ms` | 4,000 | how long a duplicate record lasts; at least `queue_lifetime_ms` |
| `input_per_link`, `output_per_link` | 8, 4 | per poll |
| `forwarded_per_link` | 8 | forwarded datagrams waiting for one link |
| `queue_lifetime_ms` | 2,000 | a forwarded datagram not sent by then is dropped |
| `forward_bytes_per_second`, `forward_burst_bytes` | 2,000, 3,000 | pace of forwarding over radio |

`writable()` guarantees that the next own send of up to 1,447 bytes is `Queued`:
fewer than `local_packets` own datagrams wait, a slot is free and a largest
datagram fits. `writable(priority)` says the same for a message of that priority,
counting the room of forwarded datagrams less urgent than it, which `send` evicts. A forwarded datagram is admitted only if it leaves that much room
and a slot; otherwise it evicts less urgent forwarded ones or is dropped. The arena
packs itself when only its gaps are large enough.

The mesh does not pace own messages: the application's scheduler does (Tet's
`Airtime` checks `writable()` before asking a source for a frame). It paces only
what it forwards over radio, by bytes, so relaying cannot fill the air. The credit
is kept in thousandths of a byte, so a station polled every millisecond forwards
at the configured rate, also below 1,000 B/s. Among
datagrams of equal priority, own and forwarded take turns, then first in first out.

A link reconnect or state change drops forwarded datagrams waiting for it; own
datagrams wait for a link again.

`RadioLink::Config::queue` and `StreamLink::Config::queue` size the received-datagram
queues, also byte rings (`PacketQueue`, 4,096 bytes and 32 / 8 datagrams by default).
The default radio ring holds only 2 datagrams of 1,464 bytes; a firmware that hears
large frames sizes it larger. `input_per_link` caps what one poll reads; a firmware
that polls once per main-loop pass sets it to its ring's datagram count, so each
pass empties the ring. A datagram handed out by `receive()` stays
valid until the next `receive` or `poll` of its link. `RadioLink::heard()` counts
every frame the radio delivered while up, and its bytes, also those the ring had no
room for: an application judges from it how busy the channel is, as the mesh
delivers each message once however many copies were on the air.

Measured on x86-64 (host tests print them): `sizeof(Mesh)` 456 bytes and 6,976 bytes
of heap at construction with one link at the defaults; duplicate records add 32
bytes each while they last, at most 16 KB at 512. `RadioLink` adds its 4,096-byte
ring and 33 entries of about 48 bytes, about 5.7 KB. A radio-only station thus
takes about 13 KB, and up to 29 KB with every duplicate record taken. `sizeof(StreamLink)` is 7,512 bytes plus its 4 KB ring. Heap on a board is
measured with Tet's firmware.

## Wire format (version 4, profile 2)

All integers are little-endian; IDs are six bytes in MAC display order.

| Bytes | Field |
| ---: | --- |
| 1 | version (bits 0–3, = 4), target count (bits 4–7, 0–15) |
| 1 | domain |
| 6 | origin |
| 2 | boot |
| 4 | sequence |
| 1 | kind (bits 0–1), TTL left (bits 2–7) |
| 1 | priority, at most 15 |
| 6 each | final targets, as many as the count says |

The header is 16 bytes and 6 more per target. The payload follows; its length comes
from the frame. **One payload limit on every link: 1,447 bytes**, so a message to one
target with the largest payload fits one ESP-NOW v2 frame (1,470 bytes) with a byte to
spare; each further target takes six bytes of that payload. The count takes the
bits where version 4 first had its unicast flag, so one target is the same byte as
that flag. When
the transmission count left the header the payload kept its size rather than grow
by that byte: applications are sized to 1,447 (Tet's frames among them), and one
byte is not worth changing them. Version 4 differs from version 3 by that byte and
by the target count; a station refuses datagrams and stream Hellos of another version. It replaced the earlier fixed 184-byte profile. Splitting a message over
frames was turned down: one 1,470-byte frame takes about 12.5 ms on air, eight
240-byte frames about 22 ms, and all eight must arrive.

`EspNowLink` (`RadioLink<EspNow>`) sends the datagram as the whole ESP-NOW payload,
without `EspNow`'s 16-byte header: the last hop is ESP-NOW's source MAC, the signal
strength comes from `rx_ctrl`. The radio always broadcasts; a final target is never
a radio next hop.

### Streams

A stream link frames records with `0x7e` delimiters, escaping `0x7e` and `0x7d` as
`0x7d` followed by the byte XOR `0x20`. A decoded record is u16 length, u8 kind,
body and u32 CRC-32C over length/kind/body (reflected polynomial `0x82f63b78`,
initial/final XOR `0xffffffff`). Length counts kind plus body: 1–1,530. Records are
bounded to 1,536 decoded bytes, 3,074 encoded; overlength, bad escapes, CRC or length
mismatches are rejected and decoding resumes at the next delimiter. A stream thus
carries the same 1,447 bytes as the radio in one larger record over many reads or
writes; one bad byte now loses up to 1.5 KB, which USB and BLE retransmission make
rare.

| Kind | Body |
| --- | --- |
| 1: Hello | sender nonce u64, station 6 bytes, boot u64, domain u32, version u8 (4), profile u16 (2), role u8, zero u8, largest datagram u16 |
| 2: Confirm | sender nonce u64, receiver nonce u64 |
| 3: Mesh | the two nonces, then a mesh datagram |
| 4: Ping / 5: Pong | the two nonces, probe counter u32 |
| 6: Log | the two nonces, 1–224 diagnostic bytes ([console sharing](console-sharing.md)) |

Both sides must send and receive a compatible Hello (same domain, version, profile
and role, enough datagram room) and Confirm before mesh data is accepted. Hello and
Confirm repeat each second during admission, with a 6 s timeout; an idle session
pings every 2 s and fails after 6 s without progress. The stream reserves its next
record for due control traffic, so continuous data cannot starve the heartbeat. A
reconnect starts a new admission with fresh nonces; old-session records fail the
nonce binding.

Stream roles are Ethernet = 1, USB = 2, Bluetooth = 3; Radio = 0 is for
`RadioLink` only.

The design trusts its links: nonces and IDs are not authentication.

### Migration

Version 3 shares nothing with Flood or the 184-byte profile: a deployment changes
every device at once, never mixing Flood and the mesh on one channel.

## Why this design

Weighted flooding with path costs, a `LocalExchange` scope and neighbourhood
evidence events were the first design; hop counts replaced costs, which now define only the neighbourhood, and the evidence events went with them.
HWMP was not used: its fixed route metrics and expiry need separate work, and Tet
floods. The byte arena replaced 16 buffers of the largest size (23.5 KB) because
most Tet frames are under 250 bytes; memory is sized by actual frame lengths and by the links a device has.

## Evidence

Host tests, run with `cmake -S disnet/test -B <dir>`, build, `ctest`:

- `disnet_mesh_protocol_tests`: golden bytes, truncations, reserved kind and flags,
  neighbourhood TTL, largest unicast in one ESP-NOW frame, the previous version
  refused, hop charging, the one-cost-0-link fuse, three targets round trip, at most
  fifteen, and each target after the first taking payload room.
- `disnet_mesh_tests`: single delivery, a message for another passed on and not
  delivered, one for this station alone not passed on, one for it among others
  delivered and passed on, own messages to the alias and another, a later copy forwarded only when no copy
  went on, duplicate records by time and their cap, conflicts, rssi only
  from the origin, unicast filtering, sessions and identity conflicts, kind routes,
  TTL ranges and the cap at 63, own messages refused and never dropped or expired,
  own urgent messages evicting less urgent forwarded ones, byte-paced
  forwarding with fractional credit at 900 B/s, priorities and eviction, zero-cost cycles, a neighbourhood message crossing one
  USB link and not a second, and 400 random graphs
  for TTL 1 and TTL 3 where every station receives at most once, only where an
  exhaustive walk reaches, and always when it is the origin's neighbour.
- `disnet_stream_link_tests`: CRC vector, every split of a fully escaped largest
  record, resynchronisation, nonce binding, role mismatch, heartbeats under
  saturation, a largest payload through two meshes over a stream.
- `disnet_mesh_adapter_tests`: a 1,447-byte payload across three radio hops with
  rssi only on the first, bounded and configurable radio queues, callback lifetime,
  ESP-NOW shim, real sockets and TCP.
- `disnet/web` `npm test`: the JavaScript codec against C++ golden bytes and a
  C++ `StreamLink`/`Mesh` peer exchanging largest payloads on each stream role.

Tet's flag-race measurements on Schwi's ns-3 ESP-NOW radio compared Flood with
the mesh in the same scenarios (Tet `mesh` branch, 2026-12-11): with 100 devices in
one collision domain (seed 1), air use 55.9 % against 55.0 % and every value
delivered in both; on a 50-device grid 11 hops across with Tet's adaptive TTL,
every claim acknowledged in both, at 127 against 128 frames per device a minute
(123 against 118 ms on air); with a fixed TTL 3 on the grid, 142 against 143
frames, 136 against 130 ms on air, 23 against 24 of 49 claims acknowledged. Before
the mesh counted only a message's first copy, passing on later copies with more
hops left cost 380 frames a minute in the fixed-TTL case.

Those runs read each frame the moment it arrived. Run as Tet's firmware runs the
mesh instead, one poll per 20 ms loop pass with the firmware's 48-frame radio ring
(Tet's `Cadence::Firmware`), the same 100-device crowd on ns-3 (seeds 1 to 3, 120 s)
showed what the mesh lost. With a ring of 64 duplicate records and 8 datagrams read
per poll, records were evicted 0.1 to 1.1 million times a run, late copies went out
again, and the air reached 109 to 321 % at 9 to 34 frames per device a second;
shared values took up to 5.7 s to reach every device. With records kept by time
(`seen_ms`), later copies only where the first went nowhere, and fractional credit,
no record was evicted early, the air fell to 113 to 119 % at 9.5 to 10 frames, and
values arrived within 1.8 s; the ring still overflowed 0.7 million times a run, as
8 reads per poll leave most of it. Reading the whole ring each pass
(`input_per_link` 48), with Tet's own changes to what it sends, brought the air to
57 % at 2.9 frames, overflow to at most 38 frames, and values within 1.6 s (Tet's
docs/radio.md has the table).

Not yet measured on boards: 1,470-byte raw ESP-NOW frames and rssi, heap with a
loaded game, receive-queue overflow during long ticks.
