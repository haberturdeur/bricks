#pragma once

#include "bricks/disnet/transport.hpp"

#include <cstring>
#include <deque>
#include <mutex>
#include <type_traits>
#include <utility>

#ifdef ESP_PLATFORM
#include <esp_random.h>
#else
#include <random>
#endif

namespace bricks::disnet {

template <Transport TransportT> class Flood {
  public:
    struct Config {
        /// Hops a packet travels: 1 reaches the neighbors only.
        std::uint8_t ttl = 15;
    };
    using Transport = TransportT;
    using Address = typename Transport::Address;

    // Transports may report the last hop as the source, so the header carries the origin.
    static constexpr std::size_t s_header_size = sizeof(std::uint8_t) + sizeof(Address);
    static_assert(std::is_trivially_copyable_v<Address>);

    static constexpr std::size_t max_payload_size = Transport::max_payload_size - s_header_size;
    static_assert(Transport::max_payload_size > s_header_size,
                  "Transport::max_payload_size is too small to hold a Flood packet");

    static Address broadcast_address() {
        return Transport::broadcast_address();
    }

    explicit Flood(Transport& transport, Config config = {}) : m_transport(transport), m_config(config) {}

    Address my_address() const {
        return m_transport.my_address();
    }

    void send(TransportPacket<Address> packet) {
        send(std::move(packet), m_config.ttl);
    }

    /// Sends a packet `ttl` hops far; a TTL of 0 would reach nobody, so the packet is dropped.
    void send(TransportPacket<Address> packet, std::uint8_t ttl) {
        if (ttl == 0 || packet.payload.size() > max_payload_size)
            return;

        TransportPacket<Address> to_send{
            .source = my_address(),
            .target = packet.target,
            .source_seq = 0,
            .payload = _encode_payload(ttl, my_address(), packet.payload),
        };

        {
            std::lock_guard lock(m_mutex);
            to_send.source_seq = m_source_seq++;
        }

        m_transport.send(std::move(to_send));
    }

    void handle_packet(const TransportPacket<Address>& packet) {
        bool should_forward = false;
        bool should_deliver = false;
        TransportPacket<Address> forwarded;
        TransportPacket<Address> delivered;
        TransportReceiveCallback<Address> cb;

        {
            std::lock_guard lock(m_mutex);

            DecodedPayload decoded;
            if (!_decode_payload(packet.payload, decoded))
                return;

            if (decoded.origin == m_transport.my_address())
                return;

            if (_check_seen_and_mark(decoded.origin, packet.source_seq))
                return;

            if (_should_forward(packet.target, decoded.ttl)) {
                forwarded = packet;
                forwarded.source = m_transport.my_address();
                forwarded.payload =
                    _encode_payload(static_cast<std::uint8_t>(decoded.ttl - 1), decoded.origin, decoded.payload);
                should_forward = true;
            }

            if (_should_deliver_locally(packet.target)) {
                // The signal strength is the last hop's: it says how far the origin is only if it sent the packet.
                delivered = TransportPacket<Address>{
                    .source = decoded.origin,
                    .target = packet.target,
                    .source_seq = packet.source_seq,
                    .payload = std::move(decoded.payload),
                    .rssi = packet.source == decoded.origin ? packet.rssi : std::nullopt,
                };
                should_deliver = true;
            }

            cb = m_callback;
        }

        if (should_forward)
            m_transport.send(std::move(forwarded));

        if (should_deliver && cb)
            cb(std::move(delivered));
    }

    void register_callback(TransportReceiveCallback<Address> callback) {
        std::lock_guard lock(m_mutex);
        m_callback = std::move(callback);
    }

  private:
    static constexpr std::size_t s_dedupe_capacity = 100;

    using PacketId = std::pair<Address, std::uint32_t>;
    struct DecodedPayload {
        std::uint8_t ttl = 0;
        Address origin{};
        std::vector<std::uint8_t> payload;
    };

    Transport& m_transport;
    Config m_config;
    TransportReceiveCallback<Address> m_callback;
    std::deque<PacketId> m_seen_packets;
    std::uint32_t m_source_seq = _random_seq();
    mutable std::mutex m_mutex;

    // Peers remember the sequence numbers of the previous boot, so a reboot must not reuse them.
    static std::uint32_t _random_seq() {
#ifdef ESP_PLATFORM
        return esp_random();
#else
        return std::random_device{}();
#endif
    }

    static std::vector<std::uint8_t> _encode_payload(std::uint8_t ttl, const Address& origin,
                                                     const std::vector<std::uint8_t>& payload) {
        std::vector<std::uint8_t> encoded(s_header_size + payload.size());
        encoded[0] = ttl;
        std::memcpy(encoded.data() + 1, &origin, sizeof(Address));
        if (!payload.empty()) {
            std::memcpy(encoded.data() + s_header_size, payload.data(), payload.size());
        }

        return encoded;
    }

    static bool _decode_payload(const std::vector<std::uint8_t>& encoded, DecodedPayload& decoded) {
        if (encoded.size() < s_header_size)
            return false;

        decoded.ttl = encoded[0];
        std::memcpy(&decoded.origin, encoded.data() + 1, sizeof(Address));
        decoded.payload.assign(encoded.begin() + static_cast<std::ptrdiff_t>(s_header_size), encoded.end());
        return true;
    }

    bool _is_broadcast(const Address& target) const {
        return target == Transport::broadcast_address();
    }

    bool _should_deliver_locally(const Address& target) const {
        return target == my_address() || _is_broadcast(target);
    }

    // The arriving hop was one of the TTL's hops, so only a TTL above 1 has hops left.
    bool _should_forward(const Address& target, std::uint8_t ttl) const {
        return ttl > 1 && target != my_address();
    }

    bool _check_seen_and_mark(const Address& source, std::uint32_t source_seq) {
        const PacketId id{source, source_seq};
        for (const PacketId& seen : m_seen_packets) {
            if (seen == id)
                return true;
        }

        if (m_seen_packets.size() >= s_dedupe_capacity)
            m_seen_packets.pop_front();

        m_seen_packets.push_back(id);
        return false;
    }
};

} // namespace bricks::disnet
