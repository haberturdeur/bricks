#include "bricks/disnet/esp_now_link.hpp"
#include "bricks/disnet/mesh.hpp"
#ifdef __linux__
#include "bricks/disnet/socket_stream.hpp"
#endif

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

StationId id(unsigned n) {
    return {{2, 0, 0, 0, 0, static_cast<std::uint8_t>(n)}};
}

struct FakeRadio {
    using RawCallback = std::function<void(StationId, std::span<const std::uint8_t>, std::optional<std::int8_t>)>;
    static constexpr std::size_t max_raw_bytes = datagram_bytes;
    StationId self;
    RawCallback callback;
    std::function<void(std::span<const std::uint8_t>)> output;
    std::vector<std::vector<std::uint8_t>> sent;
    explicit FakeRadio(StationId station) : self(station) {}

    StationId my_address() const {
        return self;
    }

    void register_raw_callback(RawCallback cb) {
        callback = std::move(cb);
    }

    bool broadcast_raw(std::span<const std::uint8_t> frame) {
        sent.emplace_back(frame.begin(), frame.end());
        if (output)
            output(frame);

        return true;
    }
};

/// A chain A - B - C - D on radio, each hearing only its neighbours; B also on a stream to E.
void shared_radio() {
    std::uint64_t clock = 0;
    FakeRadio a(id(1)), b(id(2)), c(id(3)), d(id(4));
    RadioLink ra(a, [&] { return clock; }), rb(b, [&] { return clock; }), rc(c, [&] { return clock; }),
        rd(d, [&] { return clock; });
    a.output = [&](auto f) { b.callback(id(1), f, -41); };
    b.output = [&](auto f) {
        a.callback(id(2), f, -42);
        c.callback(id(2), f, -42);
    };
    c.output = [&](auto f) {
        b.callback(id(3), f, -43);
        d.callback(id(3), f, -43);
    };
    d.output = [&](auto f) { c.callback(id(4), f, -44); };
    std::array<Link*, 1> aa{&ra}, bb{&rb}, cc{&rc}, dd{&rd};
    Mesh ma({.self = id(1), .boot = 101}, aa), mb({.self = id(2), .boot = 102}, bb),
        mc({.self = id(3), .boot = 103}, cc), md({.self = id(4), .boot = 104}, dd);

    std::vector<std::pair<unsigned, std::optional<std::int8_t>>> heard;
    const auto at = [&](unsigned n) {
        return [&heard, n](const Received& r) {
            require(r.id.origin == id(1) && r.payload.size() == payload_bytes && r.payload.back() == 0x5a,
                    "radio preserves origin and the largest payload");
            heard.push_back({n, r.rssi});
        };
    };

    const std::vector<std::uint8_t> payload(payload_bytes, 0x5a);
    require(ma.send({.kind = Kind::Flood, .ttl = 3}, payload) == SendResult::Queued, "largest payload admitted");
    for (clock = 0; clock < 40; ++clock) {
        ma.poll(clock, {});
        mb.poll(clock, at(2));
        mc.poll(clock, at(3));
        md.poll(clock, at(4));
    }

    require(heard.size() == 3, "a largest payload crosses three radio hops");
    for (const auto& [n, rssi] : heard)
        require(n == 2 ? rssi == -41 : !rssi, "signal strength only from the origin itself");

    require(a.sent[0].size() == header_bytes + payload_bytes, "a broadcast frame is header and payload");

    const auto previous = rb.state().generation;
    rb.available(false);
    rb.available(true);
    require(rb.state().generation != previous, "radio restart changes ingress generation");

    for (unsigned n = 0; n < 10; ++n)
        b.callback(id(1), a.sent[0], std::nullopt);

    require(rb.overflow() == 8, "radio queue holds what its bytes allow");
    require(rb.heard().frames >= 10 && rb.heard().bytes >= 10 * a.sent[0].size(),
            "every frame heard is counted, also those the queue had no room for");

    RadioLink<FakeRadio> large(c, [] { return 0; }, {.queue = {.bytes = 16 * datagram_bytes, .packets = 64}});
    for (unsigned n = 0; n < 10; ++n)
        c.callback(id(1), a.sent[0], std::nullopt);

    require(large.overflow() == 0, "a larger configured queue holds a long tick's frames");

    auto callback_copy = b.callback;
    {
        FakeRadio temporary(id(9));
        {
            RadioLink link(temporary, [] { return 0; });
            callback_copy = temporary.callback;
        }

        require(!temporary.callback, "adapter detaches callback");
    }

    callback_copy(id(1), a.sent[0], std::nullopt); // Already-copied callback owns its queue, not the destroyed adapter.
}

void esp_now_instantiates() {
    auto& transport = bricks::disnet::esp_now::EspNow::singleton();
    EspNowLink link(transport, [] { return 0; });
    require(link.state().up && link.state().role == Role::Radio, "ESP-NOW mesh adapter available over shim");
}

#ifdef __linux__
void sockets() {
    int descriptors[2];
    require(::socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors) == 0, "create host socket pair");
    SocketStream a, b;
    require(a.adopt(descriptors[0]) && b.adopt(descriptors[1]), "adopt host sockets");
    std::uint64_t nonce = 100;
    StreamLink la(a, {.self = id(1), .boot = 101, .role = Role::Ethernet}, [&] { return ++nonce; }),
        lb(b, {.self = id(2), .boot = 102, .role = Role::Ethernet}, [&] { return ++nonce; });
    std::array<Link*, 1> aa{&la}, bb{&lb};
    Mesh ma({.self = id(1), .boot = 101}, aa), mb({.self = id(2), .boot = 102}, bb);
    unsigned data = 0;
    const auto receive = [&](const Received&) { ++data; };
    for (unsigned t = 0; t < 20; ++t) {
        ma.poll(t, {});
        mb.poll(t, receive);
    }

    if (!la.state().up || !lb.state().up) {
        std::cerr << "socket state " << a.state().connected << ',' << b.state().connected << " errno " << a.last_error()
                  << ',' << b.last_error() << " incompatible " << la.stats().incompatible << ','
                  << lb.stats().incompatible << " stale " << la.stats().stale << ',' << lb.stats().stale
                  << " malformed " << la.malformed_records() << ',' << lb.malformed_records() << '\n';
    }

    require(la.state().up && lb.state().up, "real socket peer handshake");
    const std::array<std::uint8_t, 1> bytes{9};
    ma.send({.kind = Kind::Flood, .ttl = 2}, bytes);
    for (unsigned t = 20; t < 40; ++t) {
        ma.poll(t, {});
        mb.poll(t, receive);
    }

    require(data == 1, "real socket exchange");
    a.close();
    mb.poll(40, receive);
    require(!lb.state().up, "socket EOF tears down peer session");
    require(!a.connect_ipv4("not an IP", 1234) && a.last_error() == EINVAL, "numeric address validation");

    const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    require(listener >= 0, "create TCP listener");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 && ::listen(listener, 1) == 0,
            "listen on local ephemeral port");
    socklen_t length = sizeof(address);
    require(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) == 0, "get TCP port");
    require(a.connect_ipv4("127.0.0.1", ntohs(address.sin_port)), "initiate nonblocking TCP connection");
    int accepted = -1;
    for (unsigned t = 0; t < 100 && (accepted < 0 || !a.state().connected); ++t) {
        a.poll(t);
        if (accepted < 0)
            accepted = ::accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    }

    require(a.state().connected && accepted >= 0, "complete nonblocking TCP connection");
    require(b.adopt(accepted), "adopt accepted TCP connection");
    for (unsigned t = 41; t < 100; ++t) {
        ma.poll(t, {});
        mb.poll(t, receive);
    }

    require(la.state().up && lb.state().up, "mesh peers re-admit over TCP with fresh sessions");
    ::close(listener);
}
#endif

int main() {
    shared_radio();
    esp_now_instantiates();
#ifdef __linux__
    sockets();
#endif
    std::cout << "mesh adapter checks passed\n";
}
