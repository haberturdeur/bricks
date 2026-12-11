# Mesh routing

Devices can communicate beyond one radio hop using either bounded flooding or
HWMP-style routes. Both wrap a transport; neither is a promise of application
exactly-once delivery.

The separate [mixed-link mesh](mixed-link-mesh.md) implements
weighted neighborhoods, scoped forwarding and a versioned wire format over link
adapters. Neither router described here implements that protocol.

[`Flood`](../include/bricks/disnet/flood.hpp) adds a TTL byte, suppresses recently
seen source/sequence pairs, delivers packets addressed locally or to broadcast,
and forwards eligible traffic with decremented TTL. Its payload capacity is the
underlying transport capacity minus its header. Oversized sends are dropped.

A Flood TTL is the number of hops a packet travels: TTL 1 reaches the sender's
neighbors and nobody passes it on, TTL `n` reaches `n` hops. A receiver
forwards a packet only if it arrived with a TTL above 1, with one less
(`_should_forward`). `send` drops a packet with TTL 0, which would reach nobody.
`Config::ttl` (15) is the TTL of `send` without one. Before, a receiver forwarded while the TTL was
above 0, so TTL 0 reached the neighbors and TTL `n` travelled `n + 1` hops.

`Hwmp` frames keep the older count: a frame is forwarded while its TTL is above
0, so its TTLs count forwards, not hops. Whether HWMP should follow Flood is not
decided.

[`Hwmp`](../include/bricks/disnet/hwmp.hpp) discovers routes through PREQ/PREP,
optionally emits proactive root announcements, invalidates routes with PERR,
and queues bounded pending traffic during discovery. `Config` controls TTLs,
root mode, intermediate replies, queue limits, route lifetime and retry interval.
The clock is a template parameter, allowing tests to drive route expiry and
retries. Header space reduces application payload capacity. Cleanup/discovery retry work is driven by API traffic rather than a background
timer; callers explicitly invoke `announce_root` for proactive announcements.

Flooding trades repeated transmissions for a simple forwarding policy. HWMP adds
route state, expiry and discovery traffic to avoid flooding every data packet.
Those trade-offs follow from the algorithms; an owner decision choosing one for
a particular deployment is not recorded. This is HWMP-style routing rather than
a claim of full IEEE mesh interoperability. It belongs to the generic rewrite
in commit `ebf9061`, separate from `disnet_old`.

The [host suite](../test/CMakeLists.txt) covers protocol handling, route lifecycle,
errors/deduplication, and reactive/root scenarios in Schwi. Configure with
`cmake -S disnet/test -B /tmp/disnet-doc-check`, build, then run CTest there.
Simulation validates routing decisions under the selected model; hardware radio
behaviour requires separate bench evidence.
