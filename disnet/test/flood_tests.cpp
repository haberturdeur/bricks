#include "bricks/disnet/flood.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <utility>
#include <vector>

namespace {

struct Address {
    std::uint8_t value = 0;

    auto operator<=>(const Address&) const = default;

    friend std::ostream& operator<<(std::ostream& os, const Address& address) {
        return os << static_cast<unsigned>(address.value);
    }
};

class RecordingTransport {
  public:
    using Address = ::Address;
    using Packet = bricks::disnet::TransportPacket<Address>;
    static constexpr std::size_t max_payload_size = 64;

    std::vector<Packet> _sent;

    explicit RecordingTransport(Address self) : m_self(self) {}

    static constexpr Address broadcast_address() {
        return Address{0xFF};
    }

    Address my_address() const {
        return m_self;
    }

    void send(Packet packet) {
        _sent.push_back(std::move(packet));
    }

    void register_callback(bricks::disnet::TransportReceiveCallback<Address>) {}

  private:
    Address m_self;
};

using Flood = bricks::disnet::Flood<RecordingTransport>;
using Packet = RecordingTransport::Packet;

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "flood check failed: " << message << '\n';
        std::abort();
    }
}

Packet broadcast(std::uint8_t byte) {
    return {.source = {}, .target = RecordingTransport::broadcast_address(), .source_seq = 0, .payload = {byte}};
}

void rebooted_sender_is_heard() {
    RecordingTransport sender_transport(Address{1}), receiver_transport(Address{2});
    Flood receiver(receiver_transport);
    std::size_t delivered = 0;
    receiver.register_callback([&](Packet) { ++delivered; });

    for (int boot = 0; boot < 3; ++boot) {
        Flood sender(sender_transport);

        for (std::uint8_t i = 0; i < 5; ++i)
            sender.send(broadcast(i));
    }

    for (const auto& packet : sender_transport._sent)
        receiver.handle_packet(packet);

    require(delivered == 15, "packets of a rebooted sender must not be taken for duplicates");

    for (const auto& packet : sender_transport._sent)
        receiver.handle_packet(packet);

    require(delivered == 15, "duplicates must still be dropped");
}

/// Counts the hops a packet sent with `ttl` travels along a line of nodes, each hearing only its neighbors.
std::size_t hops_along_a_line(std::uint8_t ttl) {
    constexpr std::size_t length = 8;
    std::vector<std::unique_ptr<RecordingTransport>> transports;
    std::vector<std::unique_ptr<Flood>> nodes;
    std::size_t farthest = 0;

    for (std::uint8_t i = 0; i < length; ++i) {
        transports.push_back(std::make_unique<RecordingTransport>(Address{static_cast<std::uint8_t>(i + 1)}));
        nodes.push_back(std::make_unique<Flood>(*transports[i]));
        nodes[i]->register_callback([&, i](Packet) { farthest = std::max<std::size_t>(farthest, i); });
    }

    nodes[0]->send(broadcast(1), ttl);

    for (std::size_t from = 0; from + 1 < length; ++from) {
        for (const auto& packet : transports[from]->_sent)
            nodes[from + 1]->handle_packet(packet);
    }

    return farthest;
}

/// A TTL counts hops: 1 reaches the neighbors only, and nobody passes it on.
void ttl_is_the_number_of_hops() {
    RecordingTransport sender_transport(Address{1}), receiver_transport(Address{2});
    Flood sender(sender_transport), receiver(receiver_transport);
    std::size_t delivered = 0;
    receiver.register_callback([&](Packet) { ++delivered; });

    sender.send(broadcast(1), 1);
    receiver.handle_packet(sender_transport._sent.back());
    require(delivered == 1 && receiver_transport._sent.empty(), "a packet with TTL 1 is delivered but not forwarded");

    sender.send(broadcast(2));
    receiver.handle_packet(sender_transport._sent.back());
    require(delivered == 2 && receiver_transport._sent.size() == 1, "other packets are forwarded");

    const auto sent = sender_transport._sent.size();
    sender.send(broadcast(3), 0);
    require(sender_transport._sent.size() == sent, "a packet with TTL 0 is not sent");

    require(hops_along_a_line(1) == 1, "TTL 1 travels one hop");
    require(hops_along_a_line(2) == 2, "TTL 2 travels two hops");
    require(hops_along_a_line(5) == 5, "TTL 5 travels five hops");
}

/// A packet keeps its signal strength only when it came straight from its origin, not through a forwarder.
void signal_strength_only_from_the_origin() {
    RecordingTransport sender_transport(Address{1}), forwarder_transport(Address{2}), receiver_transport(Address{3});
    Flood sender(sender_transport), forwarder(forwarder_transport), receiver(receiver_transport);
    std::vector<Packet> delivered;
    receiver.register_callback([&](Packet packet) { delivered.push_back(std::move(packet)); });

    sender.send(broadcast(1));
    auto direct = sender_transport._sent.back();
    direct.rssi = -40;
    forwarder.handle_packet(direct);
    receiver.handle_packet(direct);
    require(delivered.size() == 1 && delivered[0].rssi == std::int8_t{-40}, "a direct packet keeps its strength");

    sender.send(broadcast(2));
    forwarder.handle_packet(sender_transport._sent.back());
    auto relayed = forwarder_transport._sent.back();
    relayed.rssi = -55;
    receiver.handle_packet(relayed);
    require(delivered.size() == 2 && delivered[1].source == Address{1} && !delivered[1].rssi,
            "a forwarded packet's strength is the forwarder's, so it is dropped");
}

/// Three nodes that all hear each other, over a transport that reports the last hop as the source.
void origin_is_known_behind_forwarders() {
    std::vector<std::unique_ptr<RecordingTransport>> transports;
    std::vector<std::unique_ptr<Flood>> nodes;
    std::vector<std::size_t> delivered(3);
    std::vector<Address> sources;

    for (std::uint8_t i = 0; i < 3; ++i) {
        transports.push_back(std::make_unique<RecordingTransport>(Address{static_cast<std::uint8_t>(i + 1)}));
        nodes.push_back(std::make_unique<Flood>(*transports[i]));
        nodes[i]->register_callback([&, i](Packet packet) {
            ++delivered[i];
            sources.push_back(packet.source);
        });
    }

    nodes[0]->send(broadcast(7));
    std::size_t sent = 0;

    for (bool quiet = false; !quiet;) {
        quiet = true;

        for (std::size_t from = 0; from < 3; ++from) {
            const auto packets = std::move(transports[from]->_sent);
            transports[from]->_sent.clear();

            for (auto packet : packets) {
                ++sent;
                quiet = false;
                packet.source = transports[from]->my_address();

                for (std::size_t to = 0; to < 3; ++to) {
                    if (to != from)
                        nodes[to]->handle_packet(packet);
                }
            }
        }

        require(sent < 100, "a flood must end");
    }

    require(delivered[0] == 0, "the author does not receive its own packet");
    require(delivered[1] == 1 && delivered[2] == 1, "everyone else receives it once");
    require(sent == 3, "everyone sends it once");

    for (const auto& source : sources)
        require(source == Address{1}, "and knows who wrote it");
}

} // namespace

int main() {
    origin_is_known_behind_forwarders();
    rebooted_sender_is_heard();
    ttl_is_the_number_of_hops();
    signal_strength_only_from_the_origin();
    std::cout << "Flood tests passed\n";
}
