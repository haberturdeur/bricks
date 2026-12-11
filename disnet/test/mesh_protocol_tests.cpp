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
    Packet p;
    p.domain = 0x04030201;
    p.id = {{{1, 2, 3, 4, 5, 6}}, 0x0807060504030201ull, 0x0c0b0a09};
    p.target = {{7, 8, 9, 10, 11, 12}};
    p.size = 2;
    p.data[0] = 0xaa;
    p.data[1] = 0xbb;
    const std::vector<std::uint8_t> golden = {'D', 'M', 2,  0,  1,  2,  3, 4, 1,  2, 3, 4, 5,    6,
                                              7,   8,   9,  10, 11, 12, 1, 2, 3,  4, 5, 6, 7,    8,
                                              9,   10,  11, 12, 0,  1,  0, 0, 32, 0, 2, 0, 0xaa, 0xbb};
    std::array<std::uint8_t, datagram_bytes> bytes{};
    auto size = encode(p, bytes);
    require(size == golden.size() && std::equal(golden.begin(), golden.end(), bytes.begin()), "golden wire bytes");
    const auto decoded = decode(golden);
    require(decoded && decoded->id == p.id && decoded->domain == p.domain && decoded->target == p.target &&
                decoded->size == 2 && decoded->data[1] == 0xbb,
            "golden decoded");
    for (std::size_t n = 0; n < golden.size(); ++n)
        require(!decode(std::span(golden).first(n)), "every truncation rejected");

    auto bad = golden;
    bad.push_back(0);
    require(!decode(bad), "trailing byte rejected");
    for (const auto offset : {0, 1, 2, 3, 32, 33, 34, 35, 36, 37, 38, 39}) {
        bad = golden;
        bad[offset] = 255;
        require(!decode(bad), "malformed envelope field rejected");
    }

    bad = golden;
    std::fill_n(bad.begin() + 8, 6, 255);
    require(!decode(bad), "broadcast origin rejected");
    bad = golden;
    std::fill_n(bad.begin() + 14, 6, 0);
    require(!decode(bad), "zero target rejected");
    require(!encode(p, std::span(bytes).first(41)), "short output rejected");
    p.size = payload_bytes;
    p.data.fill(42);
    size = encode(p, bytes);
    require(size == datagram_bytes && decode(bytes)->size == payload_bytes, "maximum datagram");
    p.size = payload_bytes + 1;
    require(!encode(p, bytes), "oversized source rejected");
    p.size = 2;

    const auto original_hash = fingerprint(p);
    require(traverse(p, 0) && traverse(p, 1) && traverse(p, 0), "USB-radio-USB neighborhood");
    require(p.path.cost == 1 && p.path.physical == 3 && fingerprint(p) == original_hash, "path is not identity");
    const auto previous = p.path;
    require(!traverse(p, 1) && p.path.physical == previous.physical, "failed traversal does not mutate");
    p.data[0] ^= 1;
    require(fingerprint(p) != original_hash, "payload conflicts detected");
    p.path = {};
    p.scope = Scope::LocalExchange;
    p.cost_limit = 2;
    require(traverse(p, 0) && traverse(p, 2) && traverse(p, 0), "USB-Ethernet-USB exchange");
    require(!traverse(p, 1), "exchange cannot cross another positive link");
    p.path = {};
    require(traverse(p, 1) && !traverse(p, 1), "two radios are not one exchange");
    p.path = {};
    p.scope = Scope::Mesh;
    p.cost_limit = 0;
    for (unsigned i = 0; i < 32; ++i)
        require(traverse(p, 0), "zero-cost physical traversal");

    require(!traverse(p, 0), "physical fuse independent of weighted budget");
    require(link_cost(Role::Ethernet) == 2 && link_cost(Role::Usb) == 0 && link_cost(Role::BluetoothPeer) == 1 &&
                link_cost(Role::BluetoothIntermediary) == 0 && !link_cost(static_cast<Role>(255)),
            "roles validated");
    std::cout << "mesh protocol checks passed\n";
}
