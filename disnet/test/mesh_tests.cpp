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

struct FakeLink : Link {
    LinkState current{.up = true, .role = Role::Usb, .generation = 1};
    std::deque<LinkPacket> incoming;
    std::vector<Packet> sent;
    std::function<void(std::span<const std::uint8_t>, std::uint64_t)> output;
    TransmitResult result = TransmitResult::Accepted;
    LinkState state() const override {
        return current;
    }

    std::optional<LinkPacket> receive() override {
        if (incoming.empty())
            return std::nullopt;

        auto p = incoming.front();
        incoming.pop_front();
        return p;
    }

    TransmitResult transmit(std::span<const std::uint8_t> bytes, std::uint64_t now) override {
        if (result != TransmitResult::Accepted)
            return result;

        sent.push_back(*decode(bytes));
        if (output)
            output(bytes, now);

        return result;
    }

    void inject(const Packet& p, StationId previous, std::uint64_t at = 0, std::uint64_t generation = 1) {
        LinkPacket input;
        input.size = static_cast<std::uint16_t>(*encode(p, input.data));
        input.previous_hop = previous;
        input.generation = generation;
        input.received_at_ms = at;
        incoming.push_back(input);
    }
};
struct Event {
    ReceiveKind kind;
    unsigned origin;
    unsigned cost;
    unsigned payload;
};
std::function<void(const Received&)> collect(std::vector<Event>& events) {
    return [&](const Received& r) {
        events.push_back({r.kind, r.id.origin.data()[5], r.path_cost, r.payload.empty() ? 0u : r.payload[0]});
    };
}

Packet packet(unsigned origin = 1, Scope scope = Scope::LocalExchange) {
    Packet p;
    p.id = {id(origin), 100 + origin, 0};
    p.scope = scope;
    p.cost_limit = scope == Scope::Neighborhood ? 1 : scope == Scope::LocalExchange ? 2 : 17;
    p.size = 1;
    p.data[0] = 42;
    return p;
}

void delivery_and_evidence() {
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
    require(events.size() == 1 && events[0].kind == ReceiveKind::Data && events[0].cost == 2,
            "Ethernet gives data only");
    radio.inject(p, id(1), 10);
    mesh.poll(10, collect(events));
    require(events.size() == 2 && events[1].kind == ReceiveKind::NeighborhoodEvidence && events[1].cost == 1,
            "cheaper duplicate gives evidence without second data delivery");
    radio.inject(p, id(1), 20);
    mesh.poll(20, collect(events));
    require(events.size() == 2, "duplicate does not refresh evidence");
    p.data[0] = 43;
    radio.inject(p, id(1), 30);
    mesh.poll(30, collect(events));
    require(mesh.stats().conflicts == 1 && events.size() == 2, "same ID different bytes rejected");
    ++p.id.sequence;
    radio.inject(p, id(1), 40);
    mesh.poll(40, collect(events));
    require(events.size() == 4, "new announcement renews evidence");
    ++p.id.sequence;
    p.target = id(9);
    radio.inject(p, id(1), 50);
    mesh.poll(50, collect(events));
    require(events.size() == 4, "unicast relays do not deliver data or evidence");
    ++p.id.sequence;
    p.target = id(2);
    radio.inject(p, id(1), 60);
    const auto before = mesh.stats().sent;
    mesh.poll(60, collect(events));
    require(events.size() == 6 && mesh.stats().sent == before, "unicast destination does not forward");
    ++p.id.sequence;
    radio.inject(p, id(1), 71);
    unsigned delivered = 0;
    mesh.poll(70, [&](const Received& received) {
        require(received.received_at_ms == 70, "callbacks after clock sampling do not expose future time");
        ++delivered;
    });
    require(delivered == 2, "callback clock race does not discard a valid packet");
}

void scope_rejection_precedes_dedupe_and_sessions() {
    FakeLink eth, usb;
    eth.current = {true, Role::Ethernet, 1, id(1), 101};
    usb.current = {true, Role::Usb, 1, id(1), 101};
    std::array<Link*, 2> links{&eth, &usb};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    std::vector<Event> events;
    auto p = packet(1, Scope::Neighborhood);
    eth.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.empty() && mesh.stats().scope_dropped == 1, "Ethernet neighborhood rejected");
    usb.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.size() == 2, "rejected path cannot poison duplicate state");
    ++p.id.sequence;
    p.domain = 1;
    usb.inject(p, id(1));
    mesh.poll(0, collect(events));
    require(events.size() == 2 && mesh.stats().wrong_domain == 1, "wrong domain");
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
    require(mesh.stats().scope_dropped == 2, "remaining session resumes once conflict leaves");
}

void nondominated_paths() {
    FakeLink incoming, outgoing;
    incoming.current = {true, Role::Usb, 1, id(3), 103};
    outgoing.current = {true, Role::Usb, 1, id(4), 104};
    std::array<Link*, 2> links{&incoming, &outgoing};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    auto p = packet(1, Scope::Neighborhood);
    p.physical_limit = 4;
    p.path = {0, 0, 3};
    std::vector<Event> events;
    incoming.inject(p, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 2 && outgoing.sent.empty(), "cheapest exhausted path delivered but cannot forward");
    p.path = {1, 1, 1};
    incoming.inject(p, id(3));
    mesh.poll(0, collect(events));
    require(events.size() == 2 && outgoing.sent.size() == 1, "costlier path with physical capacity remains useful");
    require(outgoing.sent[0].path.physical == 2 && outgoing.sent[0].path.cost == 1, "receiver charges the hop once");
    require(incoming.sent.empty(), "point-to-point ingress is not reflected");
}

void queues_and_pacing() {
    FakeLink radio;
    radio.current.role = Role::Radio;
    radio.result = TransmitResult::Busy;
    std::array<Link*, 1> links{&radio};
    Mesh mesh({.self = id(1), .boot = 101}, links);
    const std::array<std::uint8_t, 1> payload{7};
    mesh.poll(100, {});
    require(mesh.writable() && mesh.send({.scope = Scope::Mesh, .generation = 9}, payload) == SendResult::Queued,
            "local admission");
    mesh.poll(100, {});
    mesh.cancel_local(9);
    radio.result = TransmitResult::Accepted;
    mesh.poll(100, {});
    require(radio.sent.empty() && mesh.stats().cancelled == 1, "cancel pending run traffic");
    for (unsigned i = 0; i < 8; ++i)
        require(mesh.send({.scope = Scope::Mesh, .priority = static_cast<std::uint8_t>(8 - i)}, payload) ==
                    SendResult::Queued,
                "queue frame");

    mesh.poll(100, {});
    require(radio.sent.size() == 4, "radio burst limited to four");
    mesh.poll(100, {});
    require(radio.sent.size() == 4, "repeated poll does not mint tokens");
    mesh.poll(350, {});
    require(radio.sent.size() == 5, "four frames per second");
    require(radio.sent.front().id.sequence == 8, "local priority precedes FIFO");
    mesh.poll(2100, {});
    require(mesh.stats().expired == 3, "expired queued work is dropped");

    FakeLink down;
    down.current = {false, Role::Usb, 1, id(2), 102};
    std::array<Link*, 1> disconnected{&down};
    Mesh waiting({.self = id(1), .boot = 101}, disconnected);
    waiting.poll(0, {});
    for (unsigned i = 0; i < Mesh::packet_capacity; ++i) {
        require(waiting.writable(), "credit before send");
        require(waiting.send({}, payload) == SendResult::Queued, "credit guarantees admission with no live link");
    }

    require(!waiting.writable() && waiting.send({}, payload) == SendResult::Busy, "pool bounded");
    waiting.poll(2000, {});
    require(waiting.writable() && waiting.stats().expired == 16, "disconnected backlog expires");
    waiting.send({}, payload);
    down.current.up = true;
    ++down.current.generation;
    waiting.poll(2001, {});
    require(down.sent.size() == 1, "unscheduled local work can use a newly available link");
    down.result = TransmitResult::Busy;
    waiting.send({}, payload);
    waiting.poll(2001, {});
    down.current.up = false;
    ++down.current.generation;
    waiting.poll(2002, {});
    down.current.up = true;
    ++down.current.generation;
    down.result = TransmitResult::Accepted;
    waiting.poll(2003, {});
    require(down.sent.size() == 1, "scheduled transport work is not replayed after reconnect");
}

struct Network {
    struct Node {
        std::vector<std::unique_ptr<FakeLink>> ports;
        std::unique_ptr<Mesh> mesh;
        std::vector<Event> events;
    };
    std::vector<Node> nodes;
    explicit Network(unsigned n) : nodes(n) {}
    void edge(unsigned a, unsigned b, Role role) {
        auto x = std::make_unique<FakeLink>(), y = std::make_unique<FakeLink>();
        x->current = {true, role, 1, id(b + 1), 101 + b};
        y->current = {true, role, 1, id(a + 1), 101 + a};
        auto* xp = x.get();
        auto* yp = y.get();
        xp->output = [=](auto bytes, auto now) { yp->inject(*decode(bytes), id(a + 1), now); };
        yp->output = [=](auto bytes, auto now) { xp->inject(*decode(bytes), id(b + 1), now); };
        nodes[a].ports.push_back(std::move(x));
        nodes[b].ports.push_back(std::move(y));
    }

    void start(std::uint8_t cap = 32) {
        for (unsigned i = 0; i < nodes.size(); ++i) {
            std::vector<Link*> ports;
            for (auto& p : nodes[i].ports)
                ports.push_back(p.get());

            nodes[i].mesh =
                std::make_unique<Mesh>(Mesh::Config{.self = id(i + 1), .boot = 101 + i, .physical_limit = cap}, ports);
        }
    }

    void run() {
        for (unsigned step = 0; step < 40; ++step)
            for (auto& node : nodes)
                node.mesh->poll(step * 250, collect(node.events));
    }
};

void graphs() {
    for (Role role : {Role::Usb, Role::BluetoothIntermediary, Role::BluetoothPeer, Role::Ethernet}) {
        Network net(3);
        net.edge(0, 1, Role::Radio);
        net.edge(1, 2, role);
        net.start();
        const std::array<std::uint8_t, 1> bytes{9};
        net.nodes[0].mesh->send({.scope = Scope::Neighborhood}, bytes);
        net.run();
        const bool cheap = role == Role::Usb || role == Role::BluetoothIntermediary;
        require(net.nodes[2].events.size() == (cheap ? 2u : 0u), "radio then attachment costs");
        net.nodes[2].mesh->send({.scope = Scope::Neighborhood}, bytes);
        // Continue a monotonic clock for the reverse direction.
        for (unsigned step = 40; step < 80; ++step)
            for (auto& node : net.nodes)
                node.mesh->poll(step * 250, collect(node.events));

        require(net.nodes[0].events.size() == (cheap ? 2u : 0u), "attachment then radio costs");
    }

    Network cycle(4);
    cycle.edge(0, 1, Role::Usb);
    cycle.edge(1, 2, Role::Usb);
    cycle.edge(2, 0, Role::Usb);
    cycle.edge(2, 3, Role::Ethernet);
    cycle.start();
    const std::array<std::uint8_t, 1> bytes{8};
    cycle.nodes[0].mesh->send({.scope = Scope::LocalExchange}, bytes);
    cycle.run();
    require(cycle.nodes[0].events.empty(), "origin ignores reflected copies");
    require(cycle.nodes[1].events.size() == 2 && cycle.nodes[2].events.size() == 2 && cycle.nodes[3].events.size() == 1,
            "zero cycle terminates and Ethernet gets data only");
    std::uint64_t sent = 0;
    for (auto& node : cycle.nodes)
        sent += node.mesh->stats().sent;

    require(sent < 20, "zero cycle finite forwarding");
}

void local_reserve_and_fairness() {
    FakeLink ingress, radio;
    ingress.current = {true, Role::Ethernet, 1, id(9), 109};
    radio.current.role = Role::Radio;
    radio.result = TransmitResult::Busy;
    std::array<Link*, 2> links{&ingress, &radio};
    Mesh mesh({.self = id(2), .boot = 102}, links);
    mesh.poll(0, {});
    for (unsigned n = 0; n < 8; ++n) {
        auto p = packet(9, Scope::Mesh);
        p.id.sequence = n;
        ingress.inject(p, id(9));
    }

    mesh.poll(0, {});
    mesh.poll(0, {});
    require(mesh.writable(), "forwarded traffic leaves local reserve");
    const std::array<std::uint8_t, 1> bytes{7};
    mesh.send({.scope = Scope::Mesh}, bytes);
    radio.result = TransmitResult::Accepted;
    mesh.poll(0, {});
    require(mesh.stats().egress_dropped == 4 && radio.sent.size() == 4,
            "forwarded egress is bounded and reserves local slots");
    require(radio.sent.front().id.origin == id(2) && radio.sent[1].id.origin == id(9),
            "local traffic is served despite wired saturation");
}

void randomized_graphs() {
    std::mt19937 random(7419);
    unsigned compared = 0;
    for (unsigned trial = 0; trial < 200; ++trial) {
        const unsigned n = 2 + random() % 6;
        struct Edge {
            unsigned a, b, cost;
        };
        std::vector<Edge> edges;
        for (unsigned a = 0; a < n; ++a)
            for (unsigned b = a + 1; b < n; ++b)
                if (random() % 100 < 35)
                    edges.push_back({a, b, static_cast<unsigned>(random() % 3)});

        for (const auto scope : {Scope::Neighborhood, Scope::LocalExchange, Scope::Mesh}) {
            Network network(n);
            for (auto e : edges)
                network.edge(e.a, e.b, e.cost == 0 ? Role::Usb : e.cost == 1 ? Role::BluetoothPeer : Role::Ethernet);

            network.start(6);
            const std::array<std::uint8_t, 1> payload{1};
            network.nodes[0].mesh->send({.scope = scope, .cost_limit = 5}, payload);
            // Vary poll ordering as well as topology; reception order must not select the wrong path.
            std::vector<unsigned> order;
            for (unsigned i = 0; i < n; ++i)
                order.push_back(i);

            for (unsigned step = 0; step < 40; ++step) {
                std::shuffle(order.begin(), order.end(), random);
                for (auto i : order)
                    network.nodes[i].mesh->poll(step * 10, collect(network.nodes[i].events));
            }

            bool dropped = false;
            for (auto& node : network.nodes) {
                const auto& stats = node.mesh->stats();
                dropped |= stats.pool_dropped || stats.egress_dropped || stats.expired || stats.seen_evicted;
            }

            if (dropped)
                continue; // Queue shedding is deliberately best effort, not a shortest-path guarantee.

            std::set<std::tuple<unsigned, unsigned, unsigned, unsigned>> seen;
            std::deque<std::tuple<unsigned, unsigned, unsigned, unsigned>> pending{{0, 0, 0, 0}};
            std::set<unsigned> recipients, neighbors;
            while (!pending.empty()) {
                auto [at, cost, hops, positive] = pending.front();
                pending.pop_front();
                if (!seen.insert({at, cost, hops, positive}).second)
                    continue;

                if (at) {
                    recipients.insert(at);
                    if (cost <= 1 && scope != Scope::Mesh)
                        neighbors.insert(at);
                }

                if (hops == 6)
                    continue;

                for (auto edge : edges) {
                    unsigned to;
                    if (edge.a == at)
                        to = edge.b;
                    else if (edge.b == at)
                        to = edge.a;
                    else
                        continue;

                    if (!to)
                        continue;

                    const auto next_cost = cost + edge.cost, next_positive = positive + (edge.cost != 0);
                    const unsigned limit = scope == Scope::Neighborhood ? 1 : scope == Scope::LocalExchange ? 2 : 5;
                    if (next_cost > limit || (scope == Scope::LocalExchange && next_positive > 1))
                        continue;

                    pending.push_back({to, next_cost, hops + 1, next_positive});
                }
            }

            for (unsigned i = 0; i < n; ++i) {
                unsigned data = 0, evidence = 0;
                for (const auto& event : network.nodes[i].events) {
                    if (event.kind == ReceiveKind::Data)
                        ++data;
                    else
                        ++evidence;
                }

                require(data == recipients.count(i), "random graph recipients match exhaustive walks");
                require(evidence == neighbors.count(i), "random graph evidence matches exhaustive walks");
            }

            ++compared;
        }
    }

    require(compared >= 500, "randomized comparison did not silently skip most topologies");
    std::cout << compared << " bounded graph/scope comparisons passed\n";
}

int main() {
    delivery_and_evidence();
    scope_rejection_precedes_dedupe_and_sessions();
    nondominated_paths();
    queues_and_pacing();
    graphs();
    local_reserve_and_fairness();
    randomized_graphs();
    std::cout << "mesh checks passed; sizeof(Mesh)=" << sizeof(Mesh) << " bytes\n";
}
