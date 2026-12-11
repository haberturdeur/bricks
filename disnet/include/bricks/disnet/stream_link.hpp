#pragma once

#include "bricks/disnet/link.hpp"
#include "bricks/disnet/stream_protocol.hpp"

#include <functional>
#include <stdexcept>

namespace bricks::disnet::mesh {

/// Nonblocking serial/socket seam. 0 means would-block; -1 means disconnected/error.
/// A new connection MUST increment generation, even if it replaced one between polls.
class ByteStream {
  public:
    struct State {
        bool connected = false;
        std::uint64_t generation = 0;
        bool operator==(const State&) const = default;
    };
    virtual ~ByteStream() = default;
    virtual void poll(std::uint64_t) {}
    virtual State state() const = 0;
    virtual std::ptrdiff_t read(std::span<std::uint8_t>) = 0;
    virtual std::ptrdiff_t write(std::span<const std::uint8_t>) = 0;
    virtual void close() = 0;
};

/// Platform-independent peer session over a bounded framed stream. The owner reconnects ByteStream.
class StreamLink final : public Link {
  public:
    static constexpr std::size_t receive_capacity = 4;
    struct Config {
        StationId self{};
        std::uint64_t boot = 0;
        std::uint32_t domain = 0;
        Role role = Role::Usb;
        /// Wait for a compatible Hello; serialize plain console output until admission.
        bool console = false;
    };
    struct Stats {
        std::uint64_t incompatible = 0, stale = 0, unknown = 0, overflow = 0, timeout = 0;
    };

    StreamLink(ByteStream& io, Config config, std::function<std::uint64_t()> nonce)
        : m_io(io), m_config(config), m_nonce_source(std::move(nonce)) {
        if (!station_id(config.self) || config.role == Role::Radio || !link_cost(config.role) || !m_nonce_source)
            throw std::invalid_argument("invalid stream link configuration");
    }

    StreamLink(const StreamLink&) = delete;
    StreamLink& operator=(const StreamLink&) = delete;

    LinkState state() const override {
        return {ready(), m_config.role, m_generation, m_peer.station, m_peer.boot};
    }

    const Stats& stats() const {
        return m_stats;
    }

    std::uint64_t malformed_records() const {
        return m_decoder.rejected;
    }

    std::optional<LinkPacket> receive() override {
        if (!m_count)
            return std::nullopt;

        auto packet = m_received[m_head];
        m_head = (m_head + 1) % receive_capacity;
        --m_count;
        return packet;
    }

    TransmitResult transmit(std::span<const std::uint8_t> bytes, std::uint64_t now) override {
        if (!ready() || m_io.state() != m_connection)
            return TransmitResult::Down;

        // Leave the next free record slot for control, even under continuous application sends.
        if (m_tx_size || m_confirm_pending || m_pong || now - m_last_probe >= 2000 || bytes.size() > datagram_bytes)
            return TransmitResult::Busy;

        std::array<std::uint8_t, 16 + datagram_bytes> body{};
        nonces(body);
        std::copy(bytes.begin(), bytes.end(), body.begin() + 16);
        stage(stream::Kind::Mesh, std::span(body).first(16 + bytes.size()), now);
        return TransmitResult::Accepted;
    }

    /// Console owner calls this after mesh scheduling, on the polling thread. No direct raw writes.
    /// A bounded caller-owned queue may retry Busy. Logs are local diagnostics, never mesh data.
    TransmitResult console_write(std::span<const std::uint8_t> bytes, std::uint64_t now) {
        if (!m_config.console || !m_active || m_io.state() != m_connection)
            return TransmitResult::Down;

        if (bytes.empty() || bytes.size() > datagram_bytes || m_tx_size || control_due(now))
            return TransmitResult::Busy;

        if (ready()) {
            std::array<std::uint8_t, 16 + datagram_bytes> body{};
            nonces(body);
            std::copy(bytes.begin(), bytes.end(), body.begin() + 16);
            stage(stream::Kind::Log, std::span(body).first(16 + bytes.size()), now);
        } else {
            std::copy(bytes.begin(), bytes.end(), m_tx.begin());
            m_tx_size = bytes.size();
            m_tx_cursor = 0;
            m_tx_kind = stream::Kind::Log;
            m_tx_born = now;
        }

        return TransmitResult::Accepted;
    }

    void poll(std::uint64_t now) override {
        if (now < m_now)
            throw std::logic_error("non-monotonic stream clock");

        m_now = now;
        m_io.poll(now);
        const auto connection = m_io.state();
        if (connection != m_connection) {
            reset();
            m_connection = connection;
            if (connection.connected) {
                m_active = true;
                m_nonce = m_nonce_source();
                m_started = m_last_rx = m_last_probe = now;
            }
        }

        if (!m_active)
            return;

        std::array<std::uint8_t, 1024> input{};
        const auto count = m_io.read(input);
        if (count < 0 || static_cast<std::size_t>(count) > input.size()) {
            fail();
            return;
        }

        const auto generation = m_generation;
        m_decoder.feed(std::span(input).first(static_cast<std::size_t>(count)), [&](auto kind, auto body) {
            if (m_active && m_generation == generation)
                handle(kind, body);
        });
        if (!m_active || m_generation != generation)
            return;

        if ((!ready() && (!m_config.console || m_have_peer) && now - m_started >= 6000) ||
            (ready() && now - m_last_rx >= 6000) || (m_tx_size && now - m_tx_born >= 2000)) {
            ++m_stats.timeout;
            fail();
            return;
        }

        if (!m_tx_size) {
            if ((!m_config.console || m_have_peer) && (!m_hello_sent || (!ready() && now - m_last_hello >= 1000))) {
                const stream::Hello hello{.nonce = m_nonce,
                                          .station = m_config.self,
                                          .boot = m_config.boot,
                                          .domain = m_config.domain,
                                          .role = m_config.role,
                                          .cost = *link_cost(m_config.role)};
                stage(stream::Kind::Hello, stream::encode_hello(hello), now);
                m_last_hello = now;
            } else if (m_have_peer &&
                       (!m_confirm_sent || m_confirm_pending || (!ready() && now - m_last_confirm >= 1000))) {
                std::array<std::uint8_t, 16> body{};
                nonces(body);
                stage(stream::Kind::Confirm, body, now);
                m_confirm_pending = false;
                m_last_confirm = now;
            } else if (ready() && m_pong) {
                std::array<std::uint8_t, 20> body{};
                nonces(body);
                wire::put(body, 16, *m_pong, 4);
                stage(stream::Kind::Pong, body, now);
                m_pong.reset();
            } else if (ready() && now - m_last_probe >= 2000) {
                std::array<std::uint8_t, 20> body{};
                nonces(body);
                wire::put(body, 16, ++m_probe, 4);
                stage(stream::Kind::Ping, body, now);
                m_last_probe = now;
            }
        }

        if (!m_tx_size)
            return;

        const auto remaining = std::span<const std::uint8_t>(m_tx).subspan(m_tx_cursor, m_tx_size - m_tx_cursor);
        const auto written = m_io.write(remaining);
        if (written < 0 || static_cast<std::size_t>(written) > remaining.size()) {
            fail();
            return;
        }

        m_tx_cursor += static_cast<std::size_t>(written);
        if (m_tx_cursor == m_tx_size) {
            if (m_tx_kind == stream::Kind::Hello)
                m_hello_sent = true;

            if (m_tx_kind == stream::Kind::Confirm)
                m_confirm_sent = true;

            m_tx_size = m_tx_cursor = 0;
        }
    }

  private:
    ByteStream& m_io;
    Config m_config;
    std::function<std::uint64_t()> m_nonce_source;
    ByteStream::State m_connection{};
    stream::Decoder m_decoder;
    stream::Hello m_peer;
    std::array<std::uint8_t, stream::encoded_bytes> m_tx{};
    std::size_t m_tx_size = 0, m_tx_cursor = 0;
    stream::Kind m_tx_kind = stream::Kind::Hello;
    std::array<LinkPacket, receive_capacity> m_received{};
    std::size_t m_head = 0, m_count = 0;
    std::uint64_t m_now = 0, m_generation = 0, m_nonce = 0, m_started = 0, m_last_rx = 0, m_last_probe = 0;
    std::uint64_t m_last_hello = 0, m_last_confirm = 0, m_tx_born = 0;
    std::uint32_t m_probe = 0;
    std::optional<std::uint32_t> m_pong;
    bool m_active = false, m_have_peer = false, m_hello_sent = false, m_confirm_sent = false, m_got_confirm = false,
         m_confirm_pending = false;
    Stats m_stats;

    bool ready() const {
        return m_active && m_have_peer && m_hello_sent && m_confirm_sent && m_got_confirm;
    }

    void reset() {
        ++m_generation;
        m_active = m_have_peer = m_hello_sent = m_confirm_sent = m_got_confirm = m_confirm_pending = false;
        m_peer = {};
        m_head = m_count = m_tx_size = m_tx_cursor = 0;
        m_pong.reset();
        m_decoder.reset();
    }

    void fail() {
        if (!m_config.console)
            m_io.close();

        reset();
        m_connection = m_io.state();
        if (m_config.console && m_connection.connected) {
            // Return to ordinary console without changing USB or taking down its JTAG interface.
            m_active = true;
            m_nonce = m_nonce_source();
            m_started = m_last_rx = m_last_probe = m_now;
        }
    }

    bool control_due(std::uint64_t now) const {
        if (!m_config.console || m_have_peer) {
            if (!m_hello_sent || (!ready() && now - m_last_hello >= 1000))
                return true;
        }

        return (m_have_peer && (!m_confirm_sent || m_confirm_pending || (!ready() && now - m_last_confirm >= 1000))) ||
               (ready() && (m_pong || now - m_last_probe >= 2000));
    }

    void nonces(std::span<std::uint8_t> out) const {
        wire::put(out, 0, m_nonce, 8);
        wire::put(out, 8, m_peer.nonce, 8);
    }

    void stage(stream::Kind kind, std::span<const std::uint8_t> body, std::uint64_t now) {
        m_tx_size = *stream::encode(kind, body, m_tx);
        m_tx_cursor = 0;
        m_tx_kind = kind;
        m_tx_born = now;
    }

    void handle(stream::Kind kind, std::span<const std::uint8_t> body) {
        if (kind == stream::Kind::Hello) {
            const auto h = stream::decode_hello(body);
            if (!h || !station_id(h->station) || h->station == m_config.self || h->domain != m_config.domain ||
                h->version != protocol_version || h->application_profile != profile || h->role != m_config.role ||
                h->cost != *link_cost(m_config.role) || h->limit < datagram_bytes ||
                (m_have_peer && (h->station != m_peer.station || h->boot != m_peer.boot || h->nonce != m_peer.nonce))) {
                ++m_stats.incompatible;
                fail();
                return;
            }

            if (m_config.console && !m_have_peer)
                m_started = m_now;

            m_peer = *h;
            m_have_peer = true;
            m_confirm_pending = true;
            m_last_rx = m_now;
            return;
        }

        if (kind != stream::Kind::Confirm && kind != stream::Kind::Mesh && kind != stream::Kind::Ping &&
            kind != stream::Kind::Pong) {
            ++m_stats.unknown;
            return;
        }

        if (!m_have_peer || body.size() < 16 || wire::get(body, 0, 8) != m_peer.nonce ||
            wire::get(body, 8, 8) != m_nonce) {
            ++m_stats.stale;
            return;
        }

        if (kind == stream::Kind::Confirm) {
            if (body.size() != 16) {
                ++m_stats.stale;
                return;
            }

            m_got_confirm = true;
            m_last_rx = m_now;
            return;
        }

        if (!ready()) {
            ++m_stats.stale;
            return;
        }

        if (kind == stream::Kind::Ping || kind == stream::Kind::Pong) {
            if (body.size() != 20) {
                ++m_stats.stale;
                return;
            }

            const auto probe = static_cast<std::uint32_t>(wire::get(body, 16, 4));
            if (kind == stream::Kind::Ping)
                m_pong = probe;
            else if (probe != m_probe) {
                ++m_stats.stale;
                return;
            }

            m_last_rx = m_now;
            return;
        }

        if (body.size() < 16 + header_bytes || body.size() > 16 + datagram_bytes) {
            ++m_stats.stale;
            return;
        }

        m_last_rx = m_now;
        if (m_count == receive_capacity) {
            ++m_stats.overflow;
            return;
        }

        auto& packet = m_received[(m_head + m_count) % receive_capacity];
        packet.size = static_cast<std::uint16_t>(body.size() - 16);
        std::copy(body.begin() + 16, body.end(), packet.data.begin());
        packet.previous_hop = m_peer.station;
        packet.generation = m_generation;
        packet.received_at_ms = m_now;
        ++m_count;
    }
};

} // namespace bricks::disnet::mesh
