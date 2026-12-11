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

struct Radio {
    using Address = StationId;
    static constexpr std::size_t max_payload_size = datagram_bytes;
    Address self;
    bricks::disnet::TransportReceiveCallback<Address> callback;
    std::function<void(bricks::disnet::TransportPacket<Address>)> output;
    std::vector<bricks::disnet::TransportPacket<Address>> sent;
    explicit Radio(Address station) : self(station) {}
    static Address broadcast_address() {
        return broadcast();
    }

    Address my_address() const {
        return self;
    }

    void register_callback(bricks::disnet::TransportReceiveCallback<Address> cb) {
        callback = std::move(cb);
    }

    void send(bricks::disnet::TransportPacket<Address> packet) {
        sent.push_back(packet);
        if (output)
            output(std::move(packet));
    }
};

void shared_radio() {
    std::uint64_t clock = 0;
    Radio a(id(1)), b(id(2)), c(id(3));
    RadioLink ra(a, [&] { return clock; }), rb(b, [&] { return clock; }), rc(c, [&] { return clock; });
    a.output = [&](auto p) { b.callback(p); };
    b.output = [&](auto p) {
        a.callback(p);
        c.callback(p);
    };
    c.output = [&](auto p) { b.callback(p); };
    std::array<Link*, 1> aa{&ra}, bb{&rb}, cc{&rc};
    Mesh ma({.self = id(1), .boot = 101}, aa), mb({.self = id(2), .boot = 102}, bb),
        mc({.self = id(3), .boot = 103}, cc);
    unsigned at_b = 0, at_c = 0;
    const auto collect_b = [&](const Received& r) {
        if (r.kind == ReceiveKind::Data)
            ++at_b;
    };
    const auto collect_c = [&](const Received& r) {
        if (r.kind == ReceiveKind::Data) {
            ++at_c;
            require(r.id.origin == id(1), "radio preserves origin");
        }
    };
    const std::array<std::uint8_t, 1> payload{9};
    ma.send({.scope = Scope::Mesh}, payload);
    for (clock = 0; clock < 20; ++clock) {
        ma.poll(clock, {});
        mb.poll(clock, collect_b);
        mc.poll(clock, collect_c);
    }

    require(at_b == 1 && at_c == 1 && !b.sent.empty(), "radio forwards onto the same medium");
    require(b.sent[0].source == id(2) && b.sent[0].target == broadcast(),
            "outer radio addresses describe hop and broadcast");
    const auto previous = rb.state().generation;
    rb.available(false);
    rb.available(true);
    require(rb.state().generation != previous, "radio restart changes ingress generation");
    for (unsigned n = 0; n < 10; ++n)
        b.callback(a.sent[0]);

    require(rb.overflow() == 6, "radio callback queue is bounded");
    auto callback_copy = b.callback;
    {
        Radio temporary(id(9));
        {
            RadioLink link(temporary, [] { return 0; });
            callback_copy = temporary.callback;
        }

        require(!temporary.callback, "adapter detaches callback");
    }

    callback_copy(a.sent[0]); // Already-copied callback owns its queue, not the destroyed adapter.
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
    unsigned data = 0, evidence = 0;
    const auto receive = [&](const Received& r) {
        if (r.kind == ReceiveKind::Data)
            ++data;
        else
            ++evidence;
    };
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
    ma.send({.scope = Scope::LocalExchange}, bytes);
    for (unsigned t = 20; t < 40; ++t) {
        ma.poll(t, {});
        mb.poll(t, receive);
    }

    require(data == 1 && evidence == 0, "real socket exchange is outside neighborhood");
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
