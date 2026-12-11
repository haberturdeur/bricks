#pragma once

#include "bricks/disnet/mesh_protocol.hpp"

namespace bricks::disnet::mesh::stream {

/// A decoded record: length, kind, body and checksum. A mesh record (two nonces and a datagram) fits.
inline constexpr std::size_t record_bytes = 1536;
inline constexpr std::size_t body_bytes = record_bytes - 7;
static_assert(body_bytes >= 16 + datagram_bytes);
/// A record with every byte escaped, between two delimiters.
inline constexpr std::size_t encoded_bytes = 2 * record_bytes + 2;
/// The most diagnostic bytes in one log record.
inline constexpr std::size_t log_bytes = 224;
enum class Kind : std::uint8_t { Hello = 1, Confirm = 2, Mesh = 3, Ping = 4, Pong = 5, Log = 6 };

inline std::uint32_t crc32c(std::span<const std::uint8_t> bytes) {
    std::uint32_t crc = 0xffffffff;
    for (const auto byte : bytes) {
        crc ^= byte;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1) ? 0x82f63b78u : 0u);
    }

    return crc ^ 0xffffffff;
}

inline std::optional<std::size_t> encode(Kind kind, std::span<const std::uint8_t> body, std::span<std::uint8_t> out) {
    if (body.size() > body_bytes)
        return std::nullopt;

    std::array<std::uint8_t, record_bytes> record{};
    wire::put(record, 0, body.size() + 1, 2);
    record[2] = static_cast<std::uint8_t>(kind);
    std::copy(body.begin(), body.end(), record.begin() + 3);
    const auto checked = std::span(record).first(body.size() + 3);
    wire::put(record, checked.size(), crc32c(checked), 4);
    const auto bytes = std::span(record).first(body.size() + 7);
    const auto needed =
        bytes.size() + 2 + std::count_if(bytes.begin(), bytes.end(), [](auto b) { return b == 0x7d || b == 0x7e; });
    if (out.size() < needed)
        return std::nullopt;

    std::size_t cursor = 0;
    out[cursor++] = 0x7e;
    for (auto byte : bytes) {
        if (byte == 0x7d || byte == 0x7e) {
            out[cursor++] = 0x7d;
            byte ^= 0x20;
        }

        out[cursor++] = byte;
    }

    out[cursor++] = 0x7e;
    return cursor;
}

/// One bounded record, irrespective of how a byte stream splits/coalesces reads.
class Decoder {
  public:
    std::uint64_t rejected = 0;
    void reset() {
        m_size = 0;
        m_started = m_escape = m_bad = false;
    }

    template <typename Handler> void feed(std::span<const std::uint8_t> bytes, Handler&& handler) {
        for (auto byte : bytes) {
            if (byte == 0x7e) {
                if (m_started && (m_size || m_bad || m_escape)) {
                    if (!m_bad && !m_escape && m_size >= 7 && wire::get(m_bytes, 0, 2) == m_size - 6 &&
                        crc32c(std::span(m_bytes).first(m_size - 4)) == wire::get(m_bytes, m_size - 4, 4)) {
                        handler(static_cast<Kind>(m_bytes[2]),
                                std::span<const std::uint8_t>(m_bytes).subspan(3, m_size - 7));
                    } else {
                        ++rejected;
                    }
                }

                m_size = 0;
                m_escape = m_bad = false;
                m_started = true;
                continue;
            }

            if (!m_started || m_bad)
                continue;

            if (m_escape) {
                if (byte != 0x5d && byte != 0x5e) {
                    m_bad = true;
                    continue;
                }

                byte ^= 0x20;
                m_escape = false;
            } else if (byte == 0x7d) {
                m_escape = true;
                continue;
            }

            if (m_size == m_bytes.size()) {
                m_bad = true;
                continue;
            }

            m_bytes[m_size++] = byte;
            if (m_size == 2 && (wire::get(m_bytes, 0, 2) < 1 || wire::get(m_bytes, 0, 2) > body_bytes + 1))
                m_bad = true;
        }
    }

  private:
    std::array<std::uint8_t, record_bytes> m_bytes{};
    std::size_t m_size = 0;
    bool m_started = false, m_escape = false, m_bad = false;
};

struct Hello {
    std::uint64_t nonce = 0;
    StationId station{};
    std::uint64_t boot = 0;
    std::uint32_t domain = 0;
    std::uint8_t version = protocol_version;
    std::uint16_t application_profile = profile;
    Role role = Role::Usb;
    std::uint8_t reserved = 0; ///< Zero.
    std::uint16_t limit = datagram_bytes;
};
inline constexpr std::size_t hello_bytes = 33;

inline std::array<std::uint8_t, hello_bytes> encode_hello(const Hello& h) {
    std::array<std::uint8_t, hello_bytes> out{};
    wire::put(out, 0, h.nonce, 8);
    std::copy_n(h.station.data(), 6, out.begin() + 8);
    wire::put(out, 14, h.boot, 8);
    wire::put(out, 22, h.domain, 4);
    out[26] = h.version;
    wire::put(out, 27, h.application_profile, 2);
    out[29] = static_cast<std::uint8_t>(h.role);
    out[30] = h.reserved;
    wire::put(out, 31, h.limit, 2);
    return out;
}

inline std::optional<Hello> decode_hello(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != hello_bytes)
        return std::nullopt;

    Hello h;
    h.nonce = wire::get(bytes, 0, 8);
    std::copy_n(bytes.begin() + 8, 6, h.station.data());
    h.boot = wire::get(bytes, 14, 8);
    h.domain = static_cast<std::uint32_t>(wire::get(bytes, 22, 4));
    h.version = bytes[26];
    h.application_profile = static_cast<std::uint16_t>(wire::get(bytes, 27, 2));
    h.role = static_cast<Role>(bytes[29]);
    h.reserved = bytes[30];
    h.limit = static_cast<std::uint16_t>(wire::get(bytes, 31, 2));
    return h;
}

} // namespace bricks::disnet::mesh::stream
