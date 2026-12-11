#pragma once

#include "bricks/disnet/link.hpp"
#include "bricks/disnet/transport.hpp"

#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <type_traits>

namespace bricks::disnet::mesh {

/// Shared-medium adapter for the existing ESP-NOW Transport shape. Owns its callback slot.
/// Initialize the radio first. The transport must outlive this adapter.
template <Transport TransportT> class RadioLink final : public Link {
  public:
    static_assert(std::is_same_v<typename TransportT::Address, StationId>);
    static_assert(TransportT::max_payload_size >= datagram_bytes);
    static constexpr std::size_t receive_capacity = 4;

    RadioLink(TransportT& transport, std::function<std::uint64_t()> clock)
        : m_transport(transport), m_queue(std::make_shared<Queue>()) {
        if (!clock)
            throw std::invalid_argument("radio link needs reception clock");

        // A callback already copied by the driver may finish after destruction. It owns only the queue.
        transport.register_callback([queue = m_queue, clock = std::move(clock)](TransportPacket<StationId> packet) {
            const auto now = clock();
            std::lock_guard lock(queue->mutex);
            if (!queue->up)
                return;

            if (packet.payload.size() > datagram_bytes || !station_id(packet.source)) {
                ++queue->malformed;
                return;
            }

            if (queue->count == receive_capacity) {
                ++queue->overflow;
                return;
            }

            auto& received = queue->packets[(queue->head + queue->count) % receive_capacity];
            received.size = static_cast<std::uint16_t>(packet.payload.size());
            std::copy(packet.payload.begin(), packet.payload.end(), received.data.begin());
            received.previous_hop = packet.source;
            received.generation = queue->generation;
            received.received_at_ms = now;
            ++queue->count;
        });
    }

    ~RadioLink() override {
        m_transport.register_callback({});
    }

    RadioLink(const RadioLink&) = delete;
    RadioLink& operator=(const RadioLink&) = delete;

    LinkState state() const override {
        std::lock_guard lock(m_queue->mutex);
        return {.up = m_queue->up, .role = Role::Radio, .generation = m_queue->generation};
    }

    void available(bool up) {
        std::lock_guard lock(m_queue->mutex);
        if (up != m_queue->up) {
            m_queue->up = up;
            ++m_queue->generation;
            m_queue->head = m_queue->count = 0;
        }
    }

    std::optional<LinkPacket> receive() override {
        std::lock_guard lock(m_queue->mutex);
        if (!m_queue->count)
            return std::nullopt;

        const auto packet = m_queue->packets[m_queue->head];
        m_queue->head = (m_queue->head + 1) % receive_capacity;
        --m_queue->count;
        return packet;
    }

    TransmitResult transmit(std::span<const std::uint8_t> bytes, std::uint64_t) override {
        if (!state().up)
            return TransmitResult::Down;

        if (bytes.size() > datagram_bytes)
            return TransmitResult::Busy;

        // The inner target remains a final mesh destination; the radio always broadcasts.
        m_transport.send({.source = m_transport.my_address(),
                          .target = TransportT::broadcast_address(),
                          .source_seq = m_sequence++,
                          .payload = {bytes.begin(), bytes.end()}});
        return TransmitResult::Accepted;
    }

    std::uint64_t overflow() const {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->overflow;
    }

    std::uint64_t malformed() const {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->malformed;
    }

  private:
    struct Queue {
        std::mutex mutex;
        std::array<LinkPacket, receive_capacity> packets{};
        std::size_t head = 0, count = 0;
        std::uint64_t generation = 1, overflow = 0, malformed = 0;
        bool up = true;
    };
    TransportT& m_transport;
    std::shared_ptr<Queue> m_queue;
    std::uint32_t m_sequence = 0;
};

} // namespace bricks::disnet::mesh
