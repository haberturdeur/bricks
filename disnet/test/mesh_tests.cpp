#include "bricks/disnet/mesh.hpp"

#include <cstdlib>
#include <deque>
#include <iostream>
#include <memory>
#include <random>
#include <set>
#include <tuple>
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

struct Sent {
    MessageId id;
    std::uint8_t ttl, priority;
    std::size_t size;
};

struct FakeLink : Link {
    struct Input {
        std::vector<std::uint8_t> bytes;
        LinkPacket meta;
    };

    LinkState current{.up = true, .role = Role::Usb, .generation = 1};
    std::deque<Input> incoming;
    std::optional<Input> held;
    std::vector<Sent> sent;
    std::function<void(std::span<const std::uint8_t>, std::uint64_t)> output;
    TransmitResult result = TransmitResult::Accepted;

    LinkState state() const override {
        return current;
    }

    std::optional<LinkPacket> receive() override {
        held.reset();
        if (incoming.empty())
            return std::nullopt;

        held = std::move(incoming.front());
        incoming.pop_front();
        auto meta = held->meta;
        meta.data = held->bytes;
        return meta;
    }

    TransmitResult transmit(std::span<const std::uint8_t> bytes, std::uint64_t now) override {
        if (result != TransmitResult::Accepted)
            return result;

        const auto p = *decode(bytes);
        sent.push_back({p.id, p.ttl, p.priority, bytes.size()});
        if (output)
            output(bytes, now);

        return result;
    }

    void inject_bytes(std::span<const std::uint8_t> bytes, StationId previous, std::uint64_t at = 0,
                      std::uint64_t generation = 1, std::optional<std::int8_t> rssi = std::nullopt) {
        incoming.push_back({{bytes.begin(), bytes.end()},
                            {.previous_hop = previous, .generation = generation, .received_at_ms = at, .rssi = rssi}});
    }

    void inject(const Packet& p, StationId previous, std::uint64_t at = 0, std::uint64_t generation = 1,
                std::optional<std::int8_t> rssi = std::nullopt) {
        std::array<std::uint8_t, datagram_bytes> bytes{};
        const auto size = *encode(p, bytes);
        inject_bytes(std::span(bytes).first(size), previous, at, generation, rssi);
    }
};

struct Event {
    unsigned origin;
    unsigned ttl;
    unsigned payload;
    std::optional<std::int8_t> rssi;
};

ReceiveHandler collect(std::vector<Event>& events) {
    return [&](const Received& r) {
        events.push_back({r.id.origin.data()[5], r.ttl, r.payload.empty() ? 0u : r.payload[0], r.rssi});
    };
}

const std::array<std::uint8_t, 1> forty_two{42};

/// Targets naming `stations`, viewing `storage`.
Targets targets(std::initializer_list<StationId> stations, std::array<std::uint8_t, max_targets * target_bytes>& storage) {
    return *encode_targets(std::span(stations.begin(), stations.size()), storage);
}

Packet packet(unsigned origin = 1, std::uint8_t ttl = 3) {
    Packet p;
    p.id = {id(origin), static_cast<std::uint16_t>(100 + origin), 0};
    p.ttl = ttl;
    p.kind = ttl == 1 ? Kind::Neighborhood : Kind::Flood;
    p.payload = forty_two;
    return p;
}

void delivery() {
    FakeLink ethernet, radio;
    ethernet.current.role = Role::Ethernet;
    ethernet.current.peer = id(1);
    ethernet.current.peer_boot = 101;
    radio.current.role = Role::Radio;
    std::array<Link*, 2> links{&ethernet, &radio};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    std::vector<Event> events;

    auto p = packet();
    ethernet.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.size() == 1 && events[0].ttl == 2 && !events[0].rssi, "delivered once, no signal over Ethernet");

    radio.inject(p, id(1), 10, 1, -40);
    mesh.poll(10, collect(events));
    require(events.size() == 1 && mesh.stats().duplicates == 1, "a copy with no more hops left is a duplicate");

    const std::array<std::uint8_t, 1> other{43};
    p.payload = other;
    p.ttl = 5;
    radio.inject(p, id(1), 30);
    mesh.poll(30, collect(events));
    require(mesh.stats().conflicts == 1 && events.size() == 1, "same ID different bytes rejected");

    p.payload = forty_two;
    p.ttl = 3;
    ++p.id.sequence;
    radio.inject(p, id(1), 40, 1, -40);
    mesh.poll(40, collect(events));
    require(events.size() == 2 && events[1].rssi == -40, "signal strength of a message heard from its origin");

    ++p.id.sequence;
    radio.inject(p, id(3), 45, 1, -50);
    mesh.poll(45, collect(events));
    require(events.size() == 3 && !events[2].rssi && events[2].ttl == 2, "no signal strength through a relay");

    std::array<std::uint8_t, max_targets * target_bytes> storage{};
    ++p.id.sequence;
    p.targets = targets({id(9)}, storage);
    radio.inject(p, id(1), 50);
    auto before = mesh.stats().sent;
    mesh.poll(50, collect(events));
    require(events.size() == 3 && mesh.stats().sent > before, "a message for another is passed on, not delivered");

    ++p.id.sequence;
    p.targets = targets({id(2)}, storage);
    radio.inject(p, id(1), 60);
    before = mesh.stats().sent;
    mesh.poll(60, collect(events));
    require(events.size() == 4 && mesh.stats().sent == before, "a message for this station alone goes no further");

    ++p.id.sequence;
    p.targets = targets({id(9), id(2), id(8)}, storage);
    radio.inject(p, id(1), 65);
    before = mesh.stats().sent;
    mesh.poll(65, collect(events));
    require(events.size() == 5 && mesh.stats().sent > before,
            "a message for this station among others is delivered and passed on");
    p.targets = {};

    ++p.id.sequence;
    radio.inject(p, id(1), 71);
    unsigned delivered = 0;
    mesh.poll(70, [&](const Received& received) {
        require(received.received_at_ms == 70, "callbacks after clock sampling do not expose future time");
        ++delivered;
    });
    require(delivered == 1, "callback clock race does not discard a valid packet");
}

void sessions() {
    FakeLink eth, usb;
    eth.current = {true, Role::Ethernet, 1, id(1), 101};
    usb.current = {true, Role::Usb, 1, id(1), 101};
    std::array<Link*, 2> links{&eth, &usb};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    std::vector<Event> events;

    auto p = packet(1, 1);
    eth.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.empty() && mesh.stats().filtered == 1, "Ethernet carries no neighbourhood message");

    usb.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.size() == 1, "a refused copy leaves no duplicate record");

    ++p.id.sequence;
    p.domain = 1;
    usb.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.size() == 1 && mesh.stats().wrong_domain == 1, "wrong domain");

    p.domain = 0;
    usb.current.generation = 2;
    usb.inject(p, id(1), 0, 1);
    mesh.poll(0, collect(events));
    require(mesh.stats().stale_session == 1, "old session callback rejected");

    usb.inject(p, id(9), 0, 2);
    mesh.poll(0, collect(events));
    require(mesh.stats().stale_session == 2, "peer binding checked");

    usb.current.peer_boot = 999;
    mesh.poll(0, collect(events));
    require(mesh.stats().identity_conflicts == 2, "conflicting live incarnations quarantined on both links");

    usb.current.up = false;
    ++p.id.sequence;
    eth.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(mesh.stats().filtered == 2, "remaining session resumes once conflict leaves");

    FakeLink radio_only, ethernet;
    radio_only.current.role = Role::Radio;
    ethernet.current = {true, Role::Ethernet, 1, id(1), 101};
    std::array<Link*, 2> routed{&radio_only, &ethernet};
    Mesh::Config config{.self = id(2), .boot = 102};
    config.routes[static_cast<unsigned>(Kind::Root)] = link(Role::Radio);
    Mesh limited(config, routed);
    auto root = packet();
    root.kind = Kind::Root;
    ethernet.inject(root, id(1));
    limited.poll(0, collect(events));
    require(limited.stats().filtered == 1, "a link its kind may not use refuses a message");

    radio_only.inject(root, id(1));
    limited.poll(1, collect(events));
    require(radio_only.sent.size() == 1 && ethernet.sent.empty(), "and it goes out only on the links its kind may use");

    const auto refused = [&](Kind kind, std::uint8_t ttl) {
        try {
            limited.send({.kind = kind, .ttl = ttl}, forty_two);
        } catch (const std::invalid_argument&) {
            return true;
        }

        return false;
    };

    require(refused(Kind::Root, 0) && refused(Kind::Root, 1) && refused(Kind::Flood, 0),
            "a message toward the root has a TTL of at least 2, any other at least 1");
    require(limited.send({.kind = Kind::Root, .ttl = 2}, forty_two) == SendResult::Queued &&
                limited.send({.kind = Kind::Flood, .ttl = 63}, forty_two) == SendResult::Queued,
            "TTLs in range are taken");

    require(limited.send({.kind = Kind::Neighborhood, .ttl = 5}, forty_two) == SendResult::Queued,
            "a neighbourhood message ignores the TTL it is given");

    require(limited.send({.kind = Kind::Flood, .ttl = 200}, forty_two) == SendResult::Queued,
            "a TTL above 63 is taken");
    radio_only.sent.clear();
    limited.poll(2, collect(events));
    require(radio_only.sent.size() == 4 && radio_only.sent.back().ttl == max_ttl, "and goes out as 63");
}

void more_hops_left() {
    FakeLink incoming, outgoing;
    incoming.current = {true, Role::Ethernet, 1, id(3), 103};
    outgoing.current = {true, Role::Ethernet, 1, id(4), 104};
    std::array<Link*, 2> links{&incoming, &outgoing};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    std::vector<Event> events;

    auto p = packet(1, 3);
    p.ttl = 1;
    incoming.inject(p, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 1 && outgoing.sent.empty(), "a copy with its last hop is delivered and not passed on");

    p.ttl = 3;
    incoming.inject(p, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 1 && outgoing.sent.size() == 1 && mesh.stats().late_forwarded == 1,
            "a later copy with hops left goes on when no copy went on before, and is not delivered again");

    p.ttl = 3;
    incoming.inject(p, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 1 && outgoing.sent.size() == 1 && mesh.stats().duplicates == 1,
            "once a copy went on, every later one is a duplicate");

    auto q = packet(1, 3);
    q.id.sequence = 1;
    incoming.inject(q, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 2 && outgoing.sent.size() == 2, "a first copy with hops left goes on");
    require(outgoing.sent[1].ttl == 2, "the receiver charged the hop once");
    require(incoming.sent.empty(), "point-to-point ingress is not reflected");

    q.ttl = 5;
    incoming.inject(q, id(3));
    mesh.poll(0, collect(events));
    require(outgoing.sent.size() == 2 && mesh.stats().duplicates == 2, "a copy with more hops left than one that went on is a duplicate");
}

/// Duplicate records last `Config::seen_ms`, however many messages come in between, up to `Config::seen`.
void duplicates_by_time() {
    FakeLink incoming, outgoing;
    incoming.current = {true, Role::Ethernet, 1, id(3), 103};
    outgoing.current = {true, Role::Ethernet, 1, id(4), 104};
    std::array<Link*, 2> links{&incoming, &outgoing};
    Mesh mesh({.self = id(2), .boot = 102, .seen = 200}, links);

    // A hundred messages in 300 ms: more than the 64 records a fixed ring of the old default held.
    for (unsigned n = 0; n < 100; ++n) {
        auto p = packet(1, 3);
        p.id.sequence = n;
        incoming.inject(p, id(3), n * 3);
        mesh.poll(n * 3, {});
    }

    const auto sent = outgoing.sent.size();
    auto first = packet(1, 3);
    incoming.inject(first, id(3));
    mesh.poll(3500, {});
    require(outgoing.sent.size() == sent && mesh.stats().duplicates == 1 && mesh.stats().seen_evicted == 0,
            "a late copy within the time is a duplicate");

    incoming.inject(first, id(3));
    mesh.poll(4001, {});
    require(outgoing.sent.size() == sent + 1, "after it, the record is gone and the copy is new");

    for (unsigned n = 0; n < 250; ++n) {
        auto p = packet(5, 3);
        p.id.sequence = n;
        incoming.inject(p, id(3));
    }

    while (!incoming.incoming.empty())
        mesh.poll(4002, {});

    require(mesh.stats().seen_evicted == 150, "beyond `seen` records the oldest go early");
}

/// Forwarding credit keeps fractions of a byte, so a rate under 1,000 B/s still forwards when polled every millisecond.
void fractional_credit() {
    FakeLink ingress, radio;
    ingress.current = {true, Role::Ethernet, 1, id(9), 109};
    radio.current.role = Role::Radio;
    std::array<Link*, 2> links{&ingress, &radio};
    Mesh mesh({.self = id(2), .boot = 102, .forward_bytes_per_second = 900, .forward_burst_bytes = 1500}, links);
    const std::vector<std::uint8_t> payload(100 - 17, 1);
    std::size_t bytes = 0;
    for (unsigned ms = 0; ms <= 10'000; ++ms) {
        if (ms % 50 == 0) {
            auto p = packet(9);
            p.id.sequence = ms;
            p.payload = payload;
            ingress.inject(p, id(9), ms);
        }

        mesh.poll(ms, {});
    }

    for (const auto& sent : radio.sent)
        bytes += sent.size;

    require(bytes >= 1500 + 9 * 900 - 100 && bytes <= 1500 + 10 * 900, "900 B/s polled every millisecond forwards 900 B/s");
}

/// An own message that does not fit takes the room of less urgent forwarded ones; a less urgent one is refused.
void own_messages_evict_forwarded() {
    FakeLink ingress, radio;
    ingress.current = {true, Role::Ethernet, 1, id(9), 109};
    radio.current.role = Role::Radio;
    radio.result = TransmitResult::Busy;
    std::array<Link*, 2> links{&ingress, &radio};
    Mesh mesh({.self = id(2), .boot = 102, .arena_bytes = 4500}, links);
    const std::vector<std::uint8_t> large(payload_bytes, 1);
    for (unsigned n = 0; n < 2; ++n) {
        auto p = packet(9);
        p.id.sequence = n;
        p.priority = 8;
        p.payload = large;
        ingress.inject(p, id(9));
    }

    mesh.poll(0, {});
    require(mesh.send({.kind = Kind::Root, .ttl = 3, .priority = 4}, large) == SendResult::Queued, "an own uplink fits");
    require(!mesh.writable() && !mesh.writable(9) && mesh.writable(0), "no room but by evicting a less urgent one");
    require(mesh.send({.kind = Kind::Flood, .ttl = 3, .priority = 9}, forty_two) == SendResult::Busy,
            "a less urgent own message is refused");
    require(mesh.send({.kind = Kind::Flood, .ttl = 3, .priority = 0}, forty_two) == SendResult::Queued &&
                mesh.stats().evicted == 1,
            "an urgent own message evicts a forwarded one");
}

void own_messages() {
    FakeLink radio;
    radio.current.role = Role::Radio;
    radio.result = TransmitResult::Busy;
    std::array<Link*, 1> links{&radio};
    Mesh mesh({.self = id(1), .boot = 101}, links);
    const std::array<std::uint8_t, 1> payload{7};
    mesh.poll(100, {});
    require(mesh.writable() && mesh.send({.kind = Kind::Flood, .ttl = 3, .generation = 9}, payload) ==
                                   SendResult::Queued,
            "local admission");

    mesh.poll(100, {});
    mesh.cancel_local(9);
    radio.result = TransmitResult::Accepted;
    mesh.poll(100, {});
    require(radio.sent.empty() && mesh.stats().cancelled == 1, "cancel pending run traffic");

    for (unsigned i = 0; i < 4; ++i)
        require(mesh.send({.kind = Kind::Flood, .ttl = 3, .priority = static_cast<std::uint8_t>(8 - i)}, payload) ==
                    SendResult::Queued,
                "queue frame");

    require(!mesh.writable() && mesh.send({}, payload) == SendResult::Busy, "own messages beyond the share are refused");

    mesh.poll(100, {});
    require(radio.sent.size() == 4, "own messages are not paced by the mesh");
    require(radio.sent.front().priority == 5 && radio.sent.back().priority == 8, "the most urgent goes first");

    const std::vector<std::uint8_t> large(payload_bytes, 1);
    require(mesh.send({}, large) == SendResult::Queued, "a largest message is admitted");
    require(mesh.send({}, std::vector<std::uint8_t>(payload_bytes + 1)) == SendResult::TooLarge, "too large");

    FakeLink down;
    down.current = {false, Role::Usb, 1, id(2), 102};
    std::array<Link*, 1> disconnected{&down};
    Mesh waiting({.self = id(1), .boot = 101}, disconnected);
    waiting.poll(0, {});
    for (unsigned i = 0; i < 4; ++i)
        require(waiting.send({}, payload) == SendResult::Queued, "admission with no live link");

    waiting.poll(60000, {});
    require(!waiting.writable() && waiting.stats().expired == 0, "own messages never expire");

    down.current.up = true;
    ++down.current.generation;
    down.result = TransmitResult::Busy;
    waiting.poll(60001, {});
    down.current.up = false;
    ++down.current.generation;
    waiting.poll(60002, {});
    down.current.up = true;
    ++down.current.generation;
    down.result = TransmitResult::Accepted;
    waiting.poll(60003, {});
    require(down.sent.size() == 4 && waiting.writable(), "own messages survive a reconnect and go out");
}

void forwarding_budget_and_priorities() {
    FakeLink ingress, radio;
    ingress.current = {true, Role::Ethernet, 1, id(9), 109};
    radio.current.role = Role::Radio;
    std::array<Link*, 2> links{&ingress, &radio};
    Mesh mesh({.self = id(2), .boot = 102, .forward_bytes_per_second = 1000, .forward_burst_bytes = 1600}, links);
    mesh.poll(0, {});

    const std::vector<std::uint8_t> big(500, 5);
    for (unsigned n = 0; n < 6; ++n) {
        auto p = packet(9);
        p.id.sequence = n;
        p.priority = static_cast<std::uint8_t>(n % 2 ? 3 : 6);
        p.payload = big;
        ingress.inject(p, id(9));
    }

    mesh.poll(0, {});
    require(radio.sent.size() == 3, "forwarding is paced by bytes: a burst of 1,600 sends three of 517");
    require(radio.sent[0].priority == 3 && radio.sent[1].priority == 3 && radio.sent[2].priority == 3,
            "the most urgent forwarded go first");

    const std::array<std::uint8_t, 1> bytes{7};
    require(mesh.send({.kind = Kind::Flood, .ttl = 3, .priority = 9}, bytes) == SendResult::Queued, "own message");
    mesh.poll(10, {});
    require(radio.sent.size() == 4 && radio.sent[3].id.origin == id(2), "own messages pass a spent budget");

    mesh.poll(600, {});
    require(radio.sent.size() == 5, "the budget refills");

    mesh.poll(5000, {});
    require(mesh.stats().expired == 2, "forwarded datagrams expire");

    // A full pool drops the least urgent forwarded first.
    FakeLink in2, out2;
    in2.current = {true, Role::Ethernet, 1, id(9), 109};
    out2.current = {true, Role::Ethernet, 1, id(8), 108};
    out2.result = TransmitResult::Busy;
    std::array<Link*, 2> pair{&in2, &out2};
    Mesh full({.self = id(2), .boot = 102, .arena_bytes = 4000, .packets = 8, .local_packets = 2}, pair);
    for (unsigned n = 0; n < 8; ++n) {
        auto p = packet(9);
        p.id.sequence = n;
        p.priority = static_cast<std::uint8_t>(n < 4 ? 9 : 2);
        p.payload = big;
        in2.inject(p, id(9));
    }

    full.poll(0, {});
    require(full.stats().evicted > 0 && full.writable(), "urgent forwarded evict less urgent ones; own room stays");

    out2.result = TransmitResult::Accepted;
    full.poll(1, {});
    for (const auto& s : out2.sent)
        require(s.priority == 2, "only the urgent ones remain");
}

struct Graph {
    struct Node {
        std::vector<std::unique_ptr<FakeLink>> ports;
        std::unique_ptr<Mesh> mesh;
        std::vector<Event> events;
    };

    std::vector<Node> nodes;
    explicit Graph(unsigned n) : nodes(n) {}

    void edge(unsigned a, unsigned b, Role role) {
        auto x = std::make_unique<FakeLink>(), y = std::make_unique<FakeLink>();
        x->current = {true, role, 1, id(b + 1), 101 + b};
        y->current = {true, role, 1, id(a + 1), 101 + a};
        auto* xp = x.get();
        auto* yp = y.get();
        xp->output = [=](auto bytes, auto now) { yp->inject_bytes(bytes, id(a + 1), now); };
        yp->output = [=](auto bytes, auto now) { xp->inject_bytes(bytes, id(b + 1), now); };
        nodes[a].ports.push_back(std::move(x));
        nodes[b].ports.push_back(std::move(y));
    }

    void start() {
        for (unsigned i = 0; i < nodes.size(); ++i) {
            std::vector<Link*> ports;
            for (auto& p : nodes[i].ports)
                ports.push_back(p.get());

            nodes[i].mesh = std::make_unique<Mesh>(
                Mesh::Config{.self = id(i + 1), .boot = static_cast<std::uint16_t>(101 + i)}, ports);
        }
    }

    void run(unsigned from = 0) {
        for (unsigned step = from; step < from + 40; ++step)
            for (auto& node : nodes)
                node.mesh->poll(step * 250, collect(node.events));
    }
};

void graphs() {
    for (Role role : {Role::Usb, Role::Bluetooth, Role::Ethernet}) {
        Graph net(3);
        net.edge(0, 1, Role::Radio);
        net.edge(1, 2, role);
        net.start();
        const std::array<std::uint8_t, 1> bytes{9};
        net.nodes[0].mesh->send({.kind = Kind::Neighborhood}, bytes);
        net.run();
        const bool same_device = role == Role::Usb;
        require(net.nodes[2].events.size() == (same_device ? 1u : 0u), "radio then attachment");

        net.nodes[2].mesh->send({.kind = Kind::Neighborhood}, bytes);
        net.run(40);
        require(net.nodes[0].events.size() == (same_device ? 1u : 0u), "attachment then radio");

        net.nodes[0].mesh->send({.kind = Kind::Flood, .ttl = 2}, bytes);
        net.run(80);
        require(net.nodes[2].events.size() == (same_device ? 2u : 1u), "a mesh message counts every link");
    }

    Graph cycle(4);
    cycle.edge(0, 1, Role::Usb);
    cycle.edge(1, 2, Role::Usb);
    cycle.edge(2, 0, Role::Usb);
    cycle.edge(2, 3, Role::Radio);
    cycle.start();
    const std::array<std::uint8_t, 1> bytes{8};
    cycle.nodes[0].mesh->send({.kind = Kind::Neighborhood}, bytes);
    cycle.run();
    require(cycle.nodes[0].events.empty(), "origin ignores reflected copies");
    require(cycle.nodes[1].events.size() == 1 && cycle.nodes[2].events.size() == 1 && cycle.nodes[3].events.size() == 1,
            "a zero-cost cycle terminates and the radio neighbour hears it once");

    std::uint64_t sent = 0;
    for (auto& node : cycle.nodes)
        sent += node.mesh->stats().sent;

    require(sent < 20, "zero cycle finite forwarding");

    // The loop fuse: a neighbourhood message that came over a cost-0 link goes out on no other, so it crosses one.
    Graph chain(4);
    chain.edge(0, 1, Role::Usb);
    chain.edge(1, 2, Role::Usb);
    chain.edge(1, 3, Role::Radio);
    chain.start();
    chain.nodes[0].mesh->send({.kind = Kind::Neighborhood}, bytes);
    chain.run();
    require(chain.nodes[1].events.size() == 1 && chain.nodes[3].events.size() == 1,
            "across one cost-0 link, then on to the radio neighbour");
    require(chain.nodes[2].events.empty(), "never across a second cost-0 link");

    Graph heard(3);
    heard.edge(0, 1, Role::Radio);
    heard.edge(1, 2, Role::Usb);
    heard.start();
    heard.nodes[0].mesh->send({.kind = Kind::Neighborhood}, bytes);
    heard.run();
    require(heard.nodes[1].mesh->stats().sent == 1 && heard.nodes[2].events.size() == 1,
            "heard over radio, it crosses one cost-0 link");
}

void randomized_graphs() {
    std::mt19937 random(7419);
    unsigned compared = 0;
    for (unsigned trial = 0; trial < 200; ++trial) {
        const unsigned n = 2 + random() % 6;
        struct Edge {
            unsigned a, b;
            Role role;
        };

        std::vector<Edge> edges;
        for (unsigned a = 0; a < n; ++a)
            for (unsigned b = a + 1; b < n; ++b)
                if (random() % 100 < 35)
                    edges.push_back({a, b, static_cast<Role>(random() % role_count)});

        for (const std::uint8_t ttl : {1, 3}) {
            Graph graph(n);
            for (auto e : edges)
                graph.edge(e.a, e.b, e.role);

            graph.start();
            const std::array<std::uint8_t, 1> payload{1};
            graph.nodes[0].mesh->send({.kind = ttl == 1 ? Kind::Neighborhood : Kind::Flood, .ttl = ttl}, payload);

            // Vary poll ordering as well as topology; reception order must not select the wrong path.
            std::vector<unsigned> order(n);
            for (unsigned i = 0; i < n; ++i)
                order[i] = i;

            for (unsigned step = 0; step < 40; ++step) {
                std::shuffle(order.begin(), order.end(), random);
                for (auto i : order)
                    graph.nodes[i].mesh->poll(step * 10, collect(graph.nodes[i].events));
            }

            bool dropped = false;
            for (auto& node : graph.nodes) {
                const auto& stats = node.mesh->stats();
                dropped |= stats.pool_dropped || stats.egress_dropped || stats.expired || stats.seen_evicted;
            }

            if (dropped)
                continue;

            // Exhaustive walks: the most hops left at each station. Only a first copy goes on, so a station may miss a
            // message that a slower copy with more hops left would have brought; the walks bound who receives it.
            std::vector<int> best(n, -1);
            std::deque<std::pair<unsigned, int>> pending{{0, ttl}};
            best[0] = pending.front().second;
            std::set<unsigned> recipients;
            while (!pending.empty()) {
                auto [at, left] = pending.front();
                pending.pop_front();
                for (auto edge : edges) {
                    if (edge.a != at && edge.b != at)
                        continue;

                    const unsigned to = edge.a == at ? edge.b : edge.a;
                    if (to == 0)
                        continue;

                    const auto cost = link_cost(edge.role);
                    if (ttl == 1 && cost == 2)
                        continue;

                    const bool hop = ttl != 1 || cost != 0;
                    if (hop && left == 0)
                        continue;

                    const int next = left - hop;
                    recipients.insert(to);
                    if (next > best[to]) {
                        best[to] = next;
                        pending.push_back({to, next});
                    }
                }
            }

            std::set<unsigned> neighbours;
            for (auto edge : edges)
                if ((edge.a == 0 || edge.b == 0) && !(ttl == 1 && link_cost(edge.role) == 2))
                    neighbours.insert(edge.a == 0 ? edge.b : edge.a);

            for (unsigned i = 0; i < n; ++i) {
                const auto got = graph.nodes[i].events.size();
                if (got > recipients.count(i) || got < neighbours.count(i)) {
                    std::cerr << "trial " << trial << " ttl " << int(ttl)  << " node " << i
                              << " got " << graph.nodes[i].events.size() << " want " << recipients.count(i) << "\n";
                    for (auto e : edges)
                        std::cerr << e.a << "-" << e.b << " role " << int(e.role) << "\n";
                }
                require(got <= recipients.count(i) && got >= neighbours.count(i),
                        "random graph: at most once, only where a walk reaches, always the origin's neighbours");
            }

            ++compared;
        }
    }

    require(compared >= 300, "randomized comparison did not silently skip most topologies");
    std::cout << compared << " bounded graph/scope comparisons passed\n";
}

/// A station with an alias sends as either address, and takes both as its own: echoes of either are dropped, messages to
/// either are delivered and not passed on.
void alias() {
    FakeLink radio;
    radio.current.role = Role::Radio;
    std::array<Link*, 1> links{&radio};
    Mesh mesh({.self = id(2), .alias = id(12), .boot = 102}, links);
    std::vector<Event> events;
    const std::array<std::uint8_t, 1> payload{7};
    mesh.poll(0, collect(events));
    require(mesh.alias() == id(12), "the alias is kept");
    require(mesh.send({.kind = Kind::Flood, .ttl = 3}, payload) == SendResult::Queued &&
                mesh.send({.kind = Kind::Flood, .ttl = 3}, payload, Mesh::From::Alias) == SendResult::Queued,
            "sends as either address");
    mesh.poll(1, collect(events));
    require(radio.sent.size() == 2 && radio.sent[0].id.origin == id(2) && radio.sent[1].id.origin == id(12) &&
                radio.sent[0].id.sequence != radio.sent[1].id.sequence,
            "each from its own address");

    Packet echo;
    echo.id = radio.sent[1].id;
    echo.kind = Kind::Flood;
    echo.ttl = 2;
    echo.payload = payload;
    radio.inject(echo, id(3), 2);
    mesh.poll(2, collect(events));
    require(events.empty() && radio.sent.size() == 2 && mesh.stats().identity_conflicts == 0,
            "an echo of the alias's own message is dropped");

    echo.id.boot = 7;
    radio.inject(echo, id(3), 3);
    mesh.poll(3, collect(events));
    require(events.empty() && mesh.stats().identity_conflicts == 1, "another boot claiming the alias is a conflict");

    auto p = packet(1);
    std::array<std::uint8_t, max_targets * target_bytes> storage{};
    p.targets = targets({id(12)}, storage);
    radio.inject(p, id(1), 4);
    mesh.poll(4, collect(events));
    require(events.size() == 1 && radio.sent.size() == 2, "a message to the alias is delivered and not passed on");

    const std::array<StationId, 1> to_alias{id(12)};
    require(mesh.send({.kind = Kind::Flood, .ttl = 3, .targets = to_alias}, payload) == SendResult::Queued, "to itself");
    mesh.poll(5, collect(events));
    require(events.size() == 2 && radio.sent.size() == 2, "an own message to the alias is delivered here");

    const std::array<StationId, 2> to_both{id(12), id(5)};
    require(mesh.send({.kind = Kind::Flood, .ttl = 3, .targets = to_both}, payload) == SendResult::Queued, "to two");
    mesh.poll(6, collect(events));
    require(events.size() == 3 && radio.sent.size() == 3, "to the alias and another: delivered here and sent");

    std::array<StationId, max_targets + 1> crowd{};
    bool refused = false;
    try {
        mesh.send({.targets = crowd}, payload);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    require(refused, "at most fifteen targets");

    Mesh plain({.self = id(4), .boot = 104}, links);
    refused = false;
    try {
        plain.send({}, payload, Mesh::From::Alias);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    require(refused && plain.alias() == StationId{}, "no alias, no sending from one");

    for (const auto& bad : {id(2), broadcast()}) {
        refused = false;
        try {
            Mesh wrong({.self = id(2), .alias = bad, .boot = 102}, links);
        } catch (const std::invalid_argument&) {
            refused = true;
        }
        require(refused, "an alias is another station id");
    }
}

int main() {
    delivery();
    alias();
    sessions();
    more_hops_left();
    duplicates_by_time();
    fractional_credit();
    own_messages_evict_forwarded();
    own_messages();
    forwarding_budget_and_priorities();
    graphs();
    randomized_graphs();

    FakeLink radio;
    radio.current.role = Role::Radio;
    std::array<Link*, 1> one{&radio};
    const Mesh::Config config{.self = id(1)};
    Mesh mesh(config, one);
    std::cout << "mesh checks passed; sizeof(Mesh)=" << sizeof(Mesh) << " bytes, heap with one link "
              << mesh.heap_bytes() << " bytes\n";
}
