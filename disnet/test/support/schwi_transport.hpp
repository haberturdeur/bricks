#pragma once

#include "bricks/disnet/mac_address.hpp"
#include "bricks/disnet/transport.hpp"
#include "bricks/schwi.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <span>
#include <ostream>
#include <utility>
#include <vector>

namespace bricks::disnet::test {

struct SchwiAddress {
    std::uint8_t value = 0;

    auto operator<=>(const SchwiAddress&) const = default;

    friend std::ostream& operator<<(std::ostream& os, const SchwiAddress& addr) {
        return os << static_cast<unsigned>(addr.value);
    }
};

class SchwiTransport {
  public:
    using Address = SchwiAddress;
    /// As `esp_now::EspNow`: ESP-NOW v2's 1470 bytes less its 16-byte header, so that a datagram that fits the
    /// firmware's transport fits this one.
    static constexpr std::size_t max_payload_size = 1470 - 16;

    explicit SchwiTransport(Address self) : m_self(self) {}

    static constexpr Address broadcast_address() {
        return Address{.value = 0xFF};
    }

    Address my_address() const {
        return m_self;
    }

    void bind(bricks::schwi::Context& ctx) {
        m_ctx.emplace(ctx);
    }

    void send(TransportPacket<Address> packet) {
        assert(m_ctx.has_value());

        std::vector<std::byte> payload(k_header_size + packet.payload.size());
        payload[0] = static_cast<std::byte>(packet.source.value);
        payload[1] = static_cast<std::byte>(packet.target.value);
        std::memcpy(payload.data() + 2, &packet.source_seq, sizeof(packet.source_seq));
        if (!packet.payload.empty()) {
            std::memcpy(payload.data() + k_header_size, packet.payload.data(), packet.payload.size());
        }

        m_ctx->broadcast(std::move(payload));
    }

    void register_callback(TransportReceiveCallback<Address> callback) {
        m_callback = std::move(callback);
    }

    /// `rssi`: the signal strength Schwi delivered the frame with, if the test passes it on.
    void handle_radio_receive(const std::vector<std::byte>& payload,
                              std::optional<std::int8_t> rssi = std::nullopt) const {
        if (!m_callback || payload.size() < k_header_size) {
            return;
        }

        TransportPacket<Address> packet{
            .source = Address{.value = static_cast<std::uint8_t>(payload[0])},
            .target = Address{.value = static_cast<std::uint8_t>(payload[1])},
            .source_seq = 0,
            .payload = {},
            .rssi = rssi,
        };
        std::memcpy(&packet.source_seq, payload.data() + 2, sizeof(packet.source_seq));
        packet.payload.resize(payload.size() - k_header_size);
        if (!packet.payload.empty()) {
            std::memcpy(packet.payload.data(), payload.data() + k_header_size, packet.payload.size());
        }

        m_callback(std::move(packet));
    }

  private:
    static constexpr std::size_t k_header_size = 2 + sizeof(std::uint32_t);

    Address m_self{};
    std::optional<bricks::schwi::Context> m_ctx;
    TransportReceiveCallback<Address> m_callback;
};

static_assert(Transport<SchwiTransport>);

/**
 * @brief A raw radio on Schwi, as `esp_now::EspNow`'s raw path: each frame is the whole broadcast, and the receiver
 * learns the last hop from Schwi's event, as ESP-NOW gives its source MAC.
 */
class SchwiRadio {
  public:
    using Address = MacAddress;
    using RawCallback =
        std::function<void(Address source, std::span<const std::uint8_t> frame, std::optional<std::int8_t> rssi)>;
    static constexpr std::size_t max_raw_bytes = 1470;

    explicit SchwiRadio(Address self) : m_self(self) {}

    Address my_address() const {
        return m_self;
    }

    void bind(bricks::schwi::Context& ctx) {
        m_ctx.emplace(ctx);
    }

    bool broadcast_raw(std::span<const std::uint8_t> frame) {
        assert(m_ctx.has_value());

        std::vector<std::byte> payload(frame.size());
        std::memcpy(payload.data(), frame.data(), frame.size());
        m_ctx->broadcast(std::move(payload));
        return true;
    }

    void register_raw_callback(RawCallback callback) {
        m_callback = std::move(callback);
    }

    /// A frame Schwi delivered from the device of MAC `source`, with its signal strength if the test passes it on.
    void handle_radio_receive(Address source, const std::vector<std::byte>& payload,
                              std::optional<std::int8_t> rssi = std::nullopt) const {
        if (m_callback)
            m_callback(source, {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()}, rssi);
    }

  private:
    Address m_self{};
    std::optional<bricks::schwi::Context> m_ctx;
    RawCallback m_callback;
};

} // namespace bricks::disnet::test
