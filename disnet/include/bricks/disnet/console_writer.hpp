#pragma once

#include "bricks/disnet/stream_link.hpp"

#include <mutex>

namespace bricks::disnet::mesh {

/// Bounded handoff from logging tasks to the single StreamLink owner. No I/O under the producer lock.
/// Route ALL ordinary console writers here, including printf; an ESP log hook alone is insufficient.
/// Not ISR/panic-safe: emergency/ROM output bypasses this queue and may interrupt a frame.
class ConsoleWriter {
  public:
    static constexpr std::size_t capacity = 8;
    struct Stats {
        std::uint64_t dropped_bytes = 0, expired_bytes = 0;
    };

    /// Copy as much as fits, preserving byte order across calls; the remainder is explicitly dropped.
    std::size_t write(std::span<const std::uint8_t> bytes, std::uint64_t now) {
        std::lock_guard lock(m_mutex);
        std::size_t accepted = 0;
        while (!bytes.empty() && m_count < capacity) {
            auto& item = m_queue[(m_head + m_count) % capacity];
            item.size = std::min(bytes.size(), item.bytes.size());
            std::copy_n(bytes.begin(), item.size, item.bytes.begin());
            item.born = now;
            bytes = bytes.subspan(item.size);
            accepted += item.size;
            ++m_count;
        }

        m_stats.dropped_bytes += bytes.size();
        return accepted;
    }

    /// Call after link.poll() and mesh.poll() so control and mesh admission precede diagnostics.
    void poll(StreamLink& link, std::uint64_t now) {
        std::lock_guard lock(m_mutex);
        while (m_count) {
            const auto& item = m_queue[m_head];
            if (now >= item.born && now - item.born >= 2000) {
                m_stats.expired_bytes += item.size;
                pop();
                continue;
            }

            // console_write stages bytes only; it performs no platform I/O or callbacks.
            if (link.console_write(std::span(item.bytes).first(item.size), now) == TransmitResult::Accepted)
                pop();

            return;
        }
    }

    Stats stats() const {
        std::lock_guard lock(m_mutex);
        return m_stats;
    }

  private:
    struct Item {
        std::array<std::uint8_t, stream::log_bytes> bytes{};
        std::size_t size = 0;
        std::uint64_t born = 0;
    };
    mutable std::mutex m_mutex;
    std::array<Item, capacity> m_queue{};
    std::size_t m_head = 0, m_count = 0;
    Stats m_stats;

    void pop() {
        m_head = (m_head + 1) % capacity;
        --m_count;
    }
};

} // namespace bricks::disnet::mesh
