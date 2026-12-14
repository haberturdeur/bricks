#include "bricks/disnet/mesh_protocol.hpp"

#include <cstdlib>
#include <iostream>
#include <vector>

using namespace bricks::disnet::mesh;

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << '\n';
        std::abort();
    }
}

int main() {
    const std::array<std::uint8_t, 2> two{0xaa, 0xbb};
    Packet p;
    p.domain = 0x07;
    p.id = {{{1, 2, 3, 4, 5, 6}}, 0x0201, 0x06050403};
    p.target = {{7, 8, 9, 10, 11, 12}};
    p.kind = Kind::Flood;
    p.ttl = 3;
    p.priority = 5;
    p.payload = two;
    // flags: version 4, unicast; kind Flood and TTL 3 in one byte; priority 5.
    const std::vector<std::uint8_t> golden = {0x14, 7, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6, 1 | 3 << 2, 5,
                                              7,    8, 9, 10, 11, 12, 0xaa, 0xbb};
    std::array<std::uint8_t, datagram_bytes> bytes{};
    auto size = encode(p, bytes);
    require(size == golden.size() && std::equal(golden.begin(), golden.end(), bytes.begin()), "golden wire bytes");

    const auto decoded = decode(golden);
    require(decoded && decoded->id == p.id && decoded->domain == p.domain && decoded->target == p.target &&
                decoded->kind == Kind::Flood && decoded->ttl == 3 &&
                decoded->priority == 5 && decoded->payload.size() == 2 &&
                decoded->payload[1] == 0xbb,
            "golden decoded");

    for (std::size_t n = 0; n < header_bytes + target_bytes; ++n)
        require(!decode(std::span(golden).first(n)), "every truncated header rejected");

    for (const auto offset : {0, 15}) {
        auto bad = golden;
        bad[offset] = 255;
        require(!decode(bad), "malformed flags or priority rejected");
    }

    auto version3 = golden;
    version3[0] = 0x13;
    require(!decode(version3), "a datagram of the previous version is rejected");

    auto bad = golden;
    bad[14] = static_cast<std::uint8_t>(3 | 3 << 2);
    require(!decode(bad), "the reserved kind is rejected");

    bad = golden;
    bad[14] = static_cast<std::uint8_t>(0 | 2 << 2);
    require(!decode(bad), "a neighbourhood message with two hops is rejected");

    bad = golden;
    std::fill_n(bad.begin() + 2, 6, 255);
    require(!decode(bad), "broadcast origin rejected");

    bad = golden;
    std::fill_n(bad.begin() + header_bytes, 6, 255);
    require(!decode(bad), "broadcast spelled as a unicast target rejected");

    p.target = broadcast();
    size = encode(p, bytes);
    require(size == header_bytes + 2 && decode(std::span(bytes).first(*size))->target == broadcast(),
            "a broadcast carries no target");

    const std::vector<std::uint8_t> most(payload_bytes, 42);
    p.payload = most;
    p.target = {{7, 8, 9, 10, 11, 12}};
    size = encode(p, bytes);
    require(size == datagram_bytes && decode(bytes)->payload.size() == payload_bytes,
            "a unicast of the largest payload fits one ESP-NOW frame");
    require(datagram_bytes == 1469, "a byte to spare in the 1,470 of an ESP-NOW v2 frame");

    const std::vector<std::uint8_t> too_many(payload_bytes + 1, 42);
    p.payload = too_many;
    require(!encode(p, bytes), "oversized source rejected");

    p.payload = two;
    const auto original_hash = fingerprint(p);
    require(traverse(p, Role::Radio) && p.ttl == 2 && fingerprint(p) == original_hash,
            "a hop takes one of the hop limit and is not identity");

    require(traverse(p, Role::Usb) && p.ttl == 1, "a flooded message counts every link as a hop");

    require(traverse(p, Role::Radio) && p.ttl == 0 && !traverse(p, Role::Radio), "the hop limit runs out");

    Packet near;
    near.id.origin = {{2, 0, 0, 0, 0, 1}};
    near.payload = two;
    require(traverse(near, Role::Usb) && traverse(near, Role::Radio) && traverse(near, Role::Usb) && near.ttl == 0,
            "a neighbourhood message crosses cost-0 links freely and one cost-1 link");
    require(!traverse(near, Role::Bluetooth), "no second cost-1 link");

    near.ttl = 1;
    require(!traverse(near, Role::Ethernet), "a neighbourhood message never crosses a cost-2 link");

    near.ttl = 2;
    require(!valid(near), "a neighbourhood message carries at most one hop");

    Packet root = near;
    root.kind = Kind::Root;
    require(traverse(root, Role::Usb) && root.ttl == 1, "a message toward the root counts every link");

    // The loop fuse: a neighbourhood message crosses at most one cost-0 link, as only those charge it no hop.
    near.ttl = 1;
    require(forwards(near, Role::Usb) && forwards(near, Role::Usb, Role::Radio) && forwards(near, Role::Radio, Role::Usb),
            "own, or come over a cost-1 link, it may cross a cost-0 link; come over one, a cost-1 link");
    require(!forwards(near, Role::Usb, Role::Usb), "come over a cost-0 link, never another");

    Packet flood = near;
    flood.kind = Kind::Flood;
    flood.ttl = 2;
    require(forwards(flood, Role::Usb, Role::Usb), "other kinds pay every hop: the TTL bounds them");
    require(link_cost(Role::Ethernet) == 2 && link_cost(Role::Usb) == 0 && link_cost(Role::Bluetooth) == 1 &&
                !known(static_cast<Role>(4)),
            "roles validated");

    std::cout << "mesh protocol checks passed\n";
}
