#pragma once

#include "bricks/disnet/mesh_protocol.hpp"

#include <memory>
#include <stdexcept>

namespace bricks::disnet::mesh {

struct LinkState {
    bool up = false;
    Role role = Role::Radio;
    std::uint64_t generation = 0;
    StationId peer{}; // Radio is shared; each receive supplies its last hop.
    std::uint64_t peer_boot = 0;
    bool operator==(const LinkState&) const = default;
};

/// A received datagram. `data` stays valid until the next `receive` or `poll` of its link.
struct LinkPacket {
    std::span<const std::uint8_t> data{};
    StationId previous_hop{};
    std::uint64_t generation = 0;
    std::uint64_t received_at_ms = 0;
    std::optional<std::int8_t> rssi{}; ///< Of the last hop, in dBm, when the link measures it.
};

enum class TransmitResult { Accepted, Busy, Down };

/// Main-loop adapter seam. Drivers must bound their own callback/byte queues.
/// A successful transmit copies the bytes before returning. None of these calls may block.
class Link {
  public:
    virtual ~Link() = default;
    virtual void poll(std::uint64_t) {}
    virtual LinkState state() const = 0;
    virtual std::optional<LinkPacket> receive() = 0;
    virtual TransmitResult transmit(std::span<const std::uint8_t>, std::uint64_t now_ms) = 0;
};

/**
 * @brief Received datagrams in one byte ring, each taking only its own length.
 *
 * `pop` hands out the oldest datagram and keeps its bytes until the next `pop` or `clear`.
 */
class PacketQueue {
  public:
    struct Config {
        std::size_t bytes = 4096;
        std::size_t packets = 16;
    };

    explicit PacketQueue(Config config)
        : m_config(config), m_bytes(std::make_unique<std::uint8_t[]>(config.bytes)),
          m_entries(std::make_unique<Entry[]>(config.packets + 1)) {
        if (config.bytes < datagram_bytes || !config.packets)
            throw std::invalid_argument("a packet queue holds at least one datagram");
    }

    /** @brief Copies a datagram in; false when it does not fit. */
    bool push(std::span<const std::uint8_t> data, const LinkPacket& meta) {
        if (count() - m_held == m_config.packets || count() == m_config.packets + 1)
            return false;

        const auto offset = place(data.size());
        if (!offset)
            return false;

        std::copy(data.begin(), data.end(), m_bytes.get() + *offset);
        auto& entry = m_entries[(m_first + count()) % capacity()];
        entry.offset = *offset;
        entry.meta = meta;
        entry.meta.data = std::span<const std::uint8_t>(m_bytes.get() + *offset, data.size());
        ++m_count;
        return true;
    }

    /** @brief Releases the datagram handed out last and hands out the next. */
    std::optional<LinkPacket> pop() {
        release();
        if (!m_count)
            return std::nullopt;

        m_held = true;
        return m_entries[m_first].meta;
    }

    void clear() {
        m_first = m_count = 0;
        m_held = false;
    }

    /** @brief Datagrams waiting, the one handed out last excluded. */
    std::size_t size() const {
        return m_count - m_held;
    }

  private:
    struct Entry {
        std::size_t offset = 0;
        LinkPacket meta;
    };

    Config m_config;
    std::unique_ptr<std::uint8_t[]> m_bytes;
    std::unique_ptr<Entry[]> m_entries;
    std::size_t m_first = 0, m_count = 0;
    bool m_held = false;

    std::size_t capacity() const {
        return m_config.packets + 1;
    }

    std::size_t count() const {
        return m_count;
    }

    void release() {
        if (!m_held)
            return;

        m_held = false;
        m_first = (m_first + 1) % capacity();
        --m_count;
        if (!m_count)
            m_first = 0;
    }

    std::optional<std::size_t> place(std::size_t size) const {
        if (!m_count)
            return size <= m_config.bytes ? std::optional<std::size_t>(0) : std::nullopt;

        const auto& first = m_entries[m_first];
        const auto& last = m_entries[(m_first + m_count - 1) % capacity()];
        const auto start = first.offset;
        const auto end = last.offset + last.meta.data.size();
        if (last.offset >= start) {
            if (end + size <= m_config.bytes)
                return end;

            if (size <= start)
                return 0;

            return std::nullopt;
        }

        if (end + size <= start)
            return end;

        return std::nullopt;
    }
};

} // namespace bricks::disnet::mesh
