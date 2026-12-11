#include "bricks/disnet/stream_link.hpp"
#include "bricks/disnet/mesh.hpp"

#include <cstdlib>
#include <deque>
#include <iostream>
#include <vector>

using namespace bricks::disnet::mesh;
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << '\n';
        std::abort();
    }
}

StationId id(unsigned n) {
    return {{2, 0, 0, 0, 0, static_cast<std::uint8_t>(n)}};
}

struct Pipe : ByteStream {
    State connection{true, 1};
    Pipe* peer = nullptr;
    std::deque<std::uint8_t> bytes;
    std::size_t chunk = 1;
    bool blocked = false;
    State state() const override {
        return connection;
    }

    std::ptrdiff_t read(std::span<std::uint8_t> out) override {
        if (!connection.connected)
            return -1;

        auto n = std::min({out.size(), bytes.size(), chunk});
        for (std::size_t i = 0; i < n; ++i) {
            out[i] = bytes.front();
            bytes.pop_front();
        }

        return n;
    }

    std::ptrdiff_t write(std::span<const std::uint8_t> in) override {
        if (!connection.connected || !peer->connection.connected)
            return -1;

        if (blocked)
            return 0;

        auto n = std::min(in.size(), chunk);
        peer->bytes.insert(peer->bytes.end(), in.begin(), in.begin() + n);
        return n;
    }

    void close() override {
        connection.connected = false;
        ++connection.generation;
        bytes.clear();
    }

    void reconnect() {
        connection.connected = true;
        ++connection.generation;
        bytes.clear();
    }
};

void framing() {
    const std::string check = "123456789";
    require(stream::crc32c({reinterpret_cast<const std::uint8_t*>(check.data()), check.size()}) == 0xe3069283,
            "CRC-32C check vector");
    std::array<std::uint8_t, stream::body_bytes> body{};
    body.fill(0x7e);
    body[1] = 0x7d;
    std::array<std::uint8_t, stream::encoded_bytes> encoded{};
    const auto size = stream::encode(stream::Kind::Mesh, body, encoded);
    require(size.has_value(), "max escaped record fits");
    for (std::size_t split = 0; split <= *size; ++split) {
        stream::Decoder parser;
        unsigned delivered = 0;
        auto handler = [&](auto kind, auto bytes) {
            require(kind == stream::Kind::Mesh && std::equal(bytes.begin(), bytes.end(), body.begin(), body.end()),
                    "framing preserves bytes");
            ++delivered;
        };
        parser.feed(std::span(encoded).first(split), handler);
        parser.feed(std::span(encoded).subspan(split, *size - split), handler);
        require(delivered == 1, "every stream split decodes once");
    }

    stream::Decoder parser;
    unsigned delivered = 0;
    const auto handler = [&](auto, auto) { ++delivered; };
    auto corrupt = encoded;
    corrupt[3] ^= 1;
    parser.feed(std::span(corrupt).first(*size), handler);
    require(delivered == 0 && parser.rejected == 1, "corrupt record rejected");
    std::vector<std::uint8_t> overflow(stream::record_bytes + 100, 1);
    overflow.front() = 0x7e;
    overflow.back() = 0x7e;
    parser.feed(overflow, handler);
    const std::array<std::uint8_t, 5> escape{0x7e, 0x7d, 0, 1, 0x7e};
    parser.feed(escape, handler);
    parser.feed(std::span(encoded).first(*size), handler);
    parser.feed(std::span(encoded).first(*size), handler);
    require(delivered == 2 && parser.rejected == 3, "malformed records resynchronize");
}

struct Pair {
    Pipe a, b;
    std::uint64_t nonce = 1000;
    StreamLink left, right;
    Pair(Role left_role = Role::Usb, Role right_role = Role::Usb)
        : left(a, {.self = id(1), .boot = 101, .role = left_role}, [&] { return ++nonce; }),
          right(b, {.self = id(2), .boot = 102, .role = right_role}, [&] { return ++nonce; }) {
        a.peer = &b;
        b.peer = &a;
    }

    void poll(std::uint64_t begin, std::uint64_t end) {
        for (auto t = begin; t < end; ++t) {
            left.poll(t);
            right.poll(t);
        }
    }
};

const std::array<std::uint8_t, 2> escaped{0x7d, 0x7e};

Packet packet() {
    Packet p;
    p.id = {id(1), 101, 1};
    p.payload = escaped;
    return p;
}

void sessions() {
    Pair pair;
    pair.poll(0, 500);
    require(pair.left.state().up && pair.right.state().up, "one-byte reads/writes admit both peers");
    std::array<std::uint8_t, datagram_bytes> encoded{};
    const auto size = encode(packet(), encoded);
    require(pair.left.transmit(std::span(encoded).first(*size), 500) == TransmitResult::Accepted,
            "queue framed datagram");
    require(pair.left.transmit(std::span(encoded).first(*size), 500) == TransmitResult::Busy, "bounded TX buffer");
    pair.poll(500, 1000);
    const auto received = pair.right.receive();
    require(received && received->previous_hop == id(1) &&
                decode(received->data)->payload[1] == 0x7e,
            "session supplies bound last-hop identity");
    const auto generation = pair.right.state().generation;
    pair.a.close();
    pair.b.close();
    pair.poll(1000, 1001);
    pair.a.reconnect();
    pair.b.reconnect();
    pair.poll(1001, 1500);
    require(pair.right.state().up && pair.right.state().generation != generation && !pair.right.receive(),
            "reconnect discards old queue and changes generation");
    // A correctly checksummed record from the old session must not pass the nonce binding.
    std::array<std::uint8_t, 16 + datagram_bytes> stale{};
    wire::put(stale, 0, 1001, 8);
    wire::put(stale, 8, 1002, 8);
    std::copy_n(encoded.begin(), *size, stale.begin() + 16);
    std::array<std::uint8_t, stream::encoded_bytes> framed{};
    const auto framed_size = stream::encode(stream::Kind::Mesh, std::span(stale).first(16 + *size), framed);
    pair.b.bytes.insert(pair.b.bytes.end(), framed.begin(), framed.begin() + *framed_size);
    pair.poll(1500, 1800);
    require(!pair.right.receive() && pair.right.stats().stale > 0, "old nonce pair rejected after reconnect");
    pair.poll(1800, 8000);
    require(pair.left.state().up && pair.right.state().up, "heartbeats keep idle session alive");
    pair.a.blocked = true;
    pair.b.blocked = true;
    pair.poll(8000, 16000);
    require(!pair.left.state().up && !pair.right.state().up, "stalled streams fail boundedly");

    Pair mismatch(Role::Usb, Role::Bluetooth);
    mismatch.poll(0, 500);
    require(!mismatch.left.state().up && !mismatch.right.state().up &&
                mismatch.left.stats().incompatible + mismatch.right.stats().incompatible > 0,
            "wrong role rejected");
}

void busy_stream_heartbeats() {
    Pair pair;
    pair.a.chunk = pair.b.chunk = 1024;
    pair.poll(0, 10);
    std::array<std::uint8_t, datagram_bytes> bytes{};
    const auto size = encode(packet(), bytes);
    unsigned sent = 0;
    for (unsigned now = 10; now < 15000; ++now) {
        pair.left.poll(now);
        pair.right.poll(now);
        pair.right.receive();
        if (pair.left.transmit(std::span(bytes).first(*size), now) == TransmitResult::Accepted)
            ++sent;
    }

    require(sent > 10000 && pair.left.state().up && pair.right.state().up,
            "one-way saturated traffic cannot starve the heartbeat proving reverse-path liveness");
}

void stream_mesh() {
    Pair pair(Role::Ethernet, Role::Ethernet);
    pair.a.chunk = 1024;
    pair.b.chunk = 1024;
    std::array<Link*, 1> a{&pair.left}, b{&pair.right};
    Mesh left({.self = id(1), .boot = 101}, a), right({.self = id(2), .boot = 102}, b);
    unsigned data = 0;
    std::size_t largest = 0;
    const auto receive = [&](const Received& r) {
        ++data;
        largest = std::max<std::size_t>(largest, r.payload.size());
    };
    for (unsigned t = 0; t < 10; ++t) {
        left.poll(t, {});
        right.poll(t, receive);
    }

    const std::vector<std::uint8_t> payload(payload_bytes, 0x7e);
    require(left.send({.kind = Kind::Flood, .ttl = 2}, payload) == SendResult::Queued, "mesh accepts a largest message over Ethernet");
    for (unsigned t = 10; t < 20; ++t) {
        left.poll(t, {});
        right.poll(t, receive);
    }

    require(data == 1 && largest == payload_bytes, "a stream carries the largest payload, escaped, in one record");
    left.send({.kind = Kind::Neighborhood}, payload);
    for (unsigned t = 20; t < 30; ++t) {
        left.poll(t, {});
        right.poll(t, receive);
    }

    require(data == 1, "Ethernet carries no message with a hop limit of 1");
}

int main() {
    framing();
    sessions();
    busy_stream_heartbeats();
    stream_mesh();
    std::cout << "stream checks passed; sizeof(StreamLink)=" << sizeof(StreamLink) << " bytes\n";
}
