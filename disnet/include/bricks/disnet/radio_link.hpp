#pragma once

#include "bricks/disnet/link.hpp"

#include <concepts>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace bricks::disnet::mesh {

/**
 * @brief A broadcast radio that carries raw frames: each datagram is the whole frame, and the radio names the last hop
 * and, if it can, the signal strength.
 */
template <typename T>
concept Radio = requires(T radio, std::span<const std::uint8_t> frame, typename T::RawCallback callback) {
    { radio.my_address() } -> std::same_as<StationId>;
    { radio.broadcast_raw(frame) } -> std::same_as<bool>;
    { radio.register_raw_callback(std::move(callback)) };
    requires T::max_raw_bytes >= datagram_bytes;
};

/// Shared-medium adapter over a raw radio. Owns its callback slot.
/// Initialize the radio first. The radio must outlive this adapter.
template <Radio RadioT> class RadioLink final : public Link {
  public:
    /// Frames the radio delivered while the link was up, and their bytes, whether the queue held them or not: what the
    /// station heard on the air, every copy counted, to judge how busy the channel is.
    struct Heard {
        std::uint64_t frames = 0, bytes = 0;
    };

    struct Config {
        /// Frames held between the radio's callback and the mesh's poll: enough for the longest main-loop pass.
        PacketQueue::Config queue{.bytes = 4096, .packets = 32};
    };

    RadioLink(RadioT& radio, std::function<std::uint64_t()> clock, Config config = {})
        : m_radio(radio), m_queue(std::make_shared<Queue>(config.queue)) {
        if (!clock)
            throw std::invalid_argument("radio link needs reception clock");

        // A callback already copied by the driver may finish after destruction. It owns only the queue.
        radio.register_raw_callback([queue = m_queue, clock = std::move(clock)](
                                        StationId source, std::span<const std::uint8_t> frame,
                                        std::optional<std::int8_t> rssi) {
            const auto now = clock();
            std::lock_guard lock(queue->mutex);
            if (!queue->up)
                return;

            if (frame.size() > datagram_bytes || !station_id(source)) {
                ++queue->malformed;
                return;
            }

            ++queue->heard.frames;
            queue->heard.bytes += frame.size();

            const LinkPacket meta{
                .previous_hop = source, .generation = queue->generation, .received_at_ms = now, .rssi = rssi};
            if (!queue->packets.push(frame, meta))
                ++queue->overflow;
        });
    }

    ~RadioLink() override {
        m_radio.register_raw_callback({});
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
            m_queue->packets.clear();
        }
    }

    std::optional<LinkPacket> receive() override {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->packets.pop();
    }

    TransmitResult transmit(std::span<const std::uint8_t> bytes, std::uint64_t) override {
        if (!state().up)
            return TransmitResult::Down;

        if (bytes.size() > datagram_bytes)
            return TransmitResult::Busy;

        // The inner target remains a final mesh destination; the radio always broadcasts.
        return m_radio.broadcast_raw(bytes) ? TransmitResult::Accepted : TransmitResult::Busy;
    }

    std::uint64_t overflow() const {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->overflow;
    }

    std::uint64_t malformed() const {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->malformed;
    }

    Heard heard() const {
        std::lock_guard lock(m_queue->mutex);
        return m_queue->heard;
    }

  private:
    struct Queue {
        explicit Queue(PacketQueue::Config config) : packets(config) {}

        std::mutex mutex;
        PacketQueue packets;
        std::uint64_t generation = 1, overflow = 0, malformed = 0;
        Heard heard;
        bool up = true;
    };

    RadioT& m_radio;
    std::shared_ptr<Queue> m_queue;
};

} // namespace bricks::disnet::mesh
