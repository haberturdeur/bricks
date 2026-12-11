#pragma once

#include "bricks/disnet/link.hpp"

#include <functional>
#include <stdexcept>

namespace bricks::disnet::mesh {

enum class ReceiveKind { Data, NeighborhoodEvidence };
enum class SendResult { Queued, Busy, TooLarge, Exhausted };

struct SendOptions {
    Scope scope = Scope::Neighborhood;
    StationId target = broadcast();
    std::uint8_t cost_limit = 17;
    std::uint8_t priority = 0;
    std::uint32_t generation = 0;
};

struct Received {
    ReceiveKind kind;
    MessageId id;
    StationId target;
    Scope scope;
    std::uint8_t path_cost;
    std::uint64_t received_at_ms;
    std::span<const std::uint8_t> payload;
};

/// Bounded weighted flooding. See docs/mixed-link-mesh.md.
/// All methods, including adapter access, run on one main-loop thread.
class Mesh {
  public:
    static constexpr std::size_t link_capacity = 8;
    static constexpr std::size_t packet_capacity = 16;
    static constexpr std::size_t local_reserve = 4;
    static constexpr std::size_t seen_capacity = 128;
    static constexpr std::size_t egress_capacity = 8;
    static constexpr std::size_t input_per_link = 4;
    static constexpr std::size_t output_per_link = 4;
    static constexpr std::uint64_t queue_lifetime_ms = 2000;

    struct Config {
        StationId self{};
        std::uint64_t boot = 0;
        std::uint32_t domain = 0;
        std::uint8_t physical_limit = max_physical_hops;
    };
    struct Stats {
        std::uint64_t malformed = 0, wrong_domain = 0, stale_session = 0, scope_dropped = 0;
        std::uint64_t duplicates = 0, conflicts = 0, seen_evicted = 0, identity_conflicts = 0;
        std::uint64_t pool_dropped = 0, egress_dropped = 0, expired = 0, cancelled = 0;
        std::uint64_t sent = 0, data = 0, evidence = 0;
        std::size_t packet_high_water = 0;
    };
    using ReceiveHandler = std::function<void(const Received&)>;

    Mesh(Config config, std::span<Link* const> links) : m_config(config), m_link_count(links.size()) {
        if (!station_id(config.self) || config.physical_limit == 0 || config.physical_limit > max_physical_hops ||
            links.size() > link_capacity)
            throw std::invalid_argument("invalid mesh configuration");

        for (std::size_t i = 0; i < links.size(); ++i) {
            if (!links[i] || std::find(links.begin(), links.begin() + i, links[i]) != links.begin() + i)
                throw std::invalid_argument("null or repeated mesh link");

            m_links[i].adapter = links[i];
        }
    }

    Mesh(const Mesh&) = delete;
    Mesh& operator=(const Mesh&) = delete;

    StationId my_address() const {
        return m_config.self;
    }

    const Stats& stats() const {
        return m_stats;
    }

    bool writable() const {
        return !exhausted() && free_slot(true).has_value();
    }

    SendResult send(SendOptions options, std::span<const std::uint8_t> payload) {
        if (payload.size() > payload_bytes)
            return SendResult::TooLarge;

        Packet packet;
        packet.domain = m_config.domain;
        packet.id = {m_config.self, m_config.boot, static_cast<std::uint32_t>(m_sequence)};
        packet.target = options.target;
        packet.scope = options.scope;
        packet.cost_limit = options.scope == Scope::Neighborhood    ? 1
                            : options.scope == Scope::LocalExchange ? 2
                                                                    : options.cost_limit;
        packet.physical_limit = m_config.physical_limit;
        packet.size = static_cast<std::uint16_t>(payload.size());
        if (!valid(packet))
            throw std::invalid_argument("invalid mesh send options");

        if (exhausted())
            return SendResult::Exhausted;

        const auto slot = free_slot(true);
        if (!slot)
            return SendResult::Busy;

        std::copy(payload.begin(), payload.end(), packet.data.begin());
        ++m_sequence;
        m_packets[*slot] = {.used = true,
                            .local = true,
                            .packet = packet,
                            .born = m_now,
                            .order = m_order++,
                            .priority = options.priority,
                            .generation = options.generation};
        high_water();
        return SendResult::Queued;
    }

    void cancel_local(std::uint32_t generation) {
        for (auto& pending : m_packets) {
            if (pending.used && pending.local && pending.generation == generation) {
                pending.used = false;
                ++m_stats.cancelled;
            }
        }
    }

    /// send() timestamps admission with the most recent poll time. Poll before producing work.
    void poll(std::uint64_t now_ms, const ReceiveHandler& receive) {
        if (m_polling || now_ms < m_now)
            throw std::logic_error("recursive mesh poll or non-monotonic clock");

        m_polling = true;
        struct Guard {
            bool& flag;
            ~Guard() {
                flag = false;
            }
        } guard{m_polling};
        m_now = now_ms;
        refresh_links();
        expire();
        for (std::size_t i = 0; i < m_link_count; ++i) {
            for (std::size_t n = 0; n < input_per_link; ++n) {
                const auto input = m_links[i].adapter->receive();
                if (!input)
                    break;

                accept(i, *input, receive);
            }
        }

        for (auto& pending : m_packets) {
            if (!pending.used || pending.scheduled)
                continue;

            if (pending.packet.target == m_config.self) {
                const Packet packet = pending.packet;
                pending.used = false;
                deliver(packet, ReceiveKind::Data, m_now, receive);
            } else {
                schedule(pending, std::nullopt);
            }
        }

        for (std::size_t i = 0; i < m_link_count; ++i)
            transmit(i);
    }

  private:
    struct Pending {
        bool used = false, local = false, scheduled = false;
        Packet packet;
        std::uint64_t born = 0, order = 0;
        std::uint8_t priority = 0, pending_links = 0;
        std::uint32_t generation = 0;
    };
    struct Seen {
        bool used = false, delivered = false, evidence = false;
        MessageId id;
        std::uint64_t fingerprint = 0;
        std::array<std::uint8_t, max_cost + 1> physical{};
    };
    struct Port {
        Link* adapter = nullptr;
        LinkState state{};
        bool active = false, conflict = false, prefer_local = true;
        std::uint64_t token_time = 0;
        unsigned credits = 1000; // 250 ms of credit buys one frame; at most a four-frame burst.
    };

    Config m_config;
    std::size_t m_link_count;
    std::array<Port, link_capacity> m_links{};
    std::array<Pending, packet_capacity> m_packets{};
    std::array<Seen, seen_capacity> m_seen{};
    std::size_t m_next_seen = 0;
    std::uint64_t m_sequence = 0, m_now = 0, m_order = 0;
    bool m_polling = false;
    Stats m_stats;

    bool exhausted() const {
        return m_sequence > std::numeric_limits<std::uint32_t>::max();
    }

    std::optional<std::size_t> free_slot(bool local) const {
        for (std::size_t i = local ? 0 : local_reserve; i < m_packets.size(); ++i)
            if (!m_packets[i].used)
                return i;

        return std::nullopt;
    }

    void high_water() {
        const auto used = std::count_if(m_packets.begin(), m_packets.end(), [](const auto& p) { return p.used; });
        m_stats.packet_high_water = std::max(m_stats.packet_high_water, static_cast<std::size_t>(used));
    }

    static std::uint8_t bit(std::size_t link) {
        return static_cast<std::uint8_t>(1u << link);
    }

    void purge_link(std::size_t index) {
        for (auto& p : m_packets) {
            if (!p.used || !p.scheduled)
                continue;

            p.pending_links &= static_cast<std::uint8_t>(~bit(index));
            if (!p.pending_links)
                p.used = false;
        }
    }

    void refresh_links() {
        for (std::size_t i = 0; i < m_link_count; ++i) {
            auto& port = m_links[i];
            port.adapter->poll(m_now);
            const auto state = port.adapter->state();
            if (state != port.state) {
                purge_link(i);
                port.state = state;
                // Reconnects do not mint a new radio burst: pacing belongs to this physical adapter.
            }

            port.active = state.up && link_cost(state.role).has_value() &&
                          (state.role == Role::Radio || (station_id(state.peer) && state.peer != m_config.self));
        }

        // Reject colliding live incarnations symmetrically; no registration-order winner.
        for (std::size_t i = 0; i < m_link_count; ++i) {
            auto& port = m_links[i];
            bool conflict = false;
            if (port.state.up && port.state.role != Role::Radio) {
                for (std::size_t j = 0; j < m_link_count; ++j) {
                    const auto& other = m_links[j].state;
                    if (i != j && other.up && other.role != Role::Radio && other.peer == port.state.peer &&
                        other.peer_boot != port.state.peer_boot)
                        conflict = true;
                }
            }

            if (conflict) {
                port.active = false;
                purge_link(i);
                if (!port.conflict)
                    ++m_stats.identity_conflicts;
            }

            port.conflict = conflict;
        }
    }

    void expire() {
        for (auto& pending : m_packets) {
            if (pending.used && m_now - pending.born >= queue_lifetime_ms) {
                pending.used = false;
                ++m_stats.expired;
            }
        }
    }

    Seen& remember(const Packet& packet) {
        for (auto& seen : m_seen)
            if (seen.used && seen.id == packet.id)
                return seen;

        auto& seen = m_seen[m_next_seen];
        m_next_seen = (m_next_seen + 1) % seen_capacity;
        if (seen.used)
            ++m_stats.seen_evicted;

        seen = {};
        seen.used = true;
        seen.id = packet.id;
        seen.fingerprint = fingerprint(packet);
        seen.physical.fill(255);
        return seen;
    }

    void accept(std::size_t index, const LinkPacket& input, const ReceiveHandler& receive) {
        const auto& port = m_links[index];
        if (!port.active || input.generation != port.state.generation || !station_id(input.previous_hop) ||
            (port.state.role != Role::Radio && input.previous_hop != port.state.peer)) {
            ++m_stats.stale_session;
            return;
        }

        if (input.size > input.data.size()) {
            ++m_stats.malformed;
            return;
        }

        auto packet = decode(std::span(input.data).first(input.size));
        if (!packet) {
            ++m_stats.malformed;
            return;
        }

        if (packet->domain != m_config.domain) {
            ++m_stats.wrong_domain;
            return;
        }

        if (packet->id.origin == m_config.self && packet->id.boot == m_config.boot)
            return;

        if (packet->id.origin == m_config.self ||
            (port.state.role != Role::Radio && packet->id.origin == port.state.peer &&
             packet->id.boot != port.state.peer_boot)) {
            ++m_stats.identity_conflicts;
            return;
        }

        if (!traverse(*packet, *link_cost(port.state.role))) {
            ++m_stats.scope_dropped;
            return;
        }

        auto& seen = remember(*packet);
        if (seen.fingerprint != fingerprint(*packet)) {
            ++m_stats.conflicts;
            return;
        }

        for (unsigned cost = 0; cost <= packet->path.cost; ++cost) {
            if (seen.physical[cost] <= packet->path.physical) {
                ++m_stats.duplicates;
                return;
            }
        }

        seen.physical[packet->path.cost] = packet->path.physical;
        const bool local = packet->target == broadcast() || packet->target == m_config.self;
        const bool data = local && !seen.delivered;
        const bool evidence = local && !seen.evidence && packet->scope != Scope::Mesh && packet->path.cost <= 1;
        seen.delivered |= data;
        seen.evidence |= evidence;
        // Schedule before callbacks, which may reserve local storage or cancel queued work.
        if (packet->target != m_config.self) {
            const auto slot = free_slot(false);
            if (slot) {
                auto& pending = m_packets[*slot];
                pending = {.used = true, .packet = *packet, .born = m_now, .order = m_order++};
                schedule(pending, index);
                // Forwarded packets never wait for a future attachment.
                if (!pending.scheduled)
                    pending.used = false;

                high_water();
            } else {
                ++m_stats.pool_dropped;
            }
        }

        // A callback may run just after this poll sampled its clock. Never expose a future timestamp.
        const auto received_at = std::min(input.received_at_ms, m_now);
        if (data)
            deliver(*packet, ReceiveKind::Data, received_at, receive);

        if (evidence)
            deliver(*packet, ReceiveKind::NeighborhoodEvidence, received_at, receive);
    }

    void deliver(const Packet& p, ReceiveKind kind, std::uint64_t received_at, const ReceiveHandler& handler) {
        if (kind == ReceiveKind::Data)
            ++m_stats.data;
        else
            ++m_stats.evidence;

        if (handler)
            handler({kind, p.id, p.target, p.scope, p.path.cost, received_at, p.payload()});
    }

    void schedule(Pending& pending, std::optional<std::size_t> ingress) {
        for (std::size_t i = 0; i < m_link_count; ++i) {
            const auto& port = m_links[i];
            if (!port.active || (ingress == i && port.state.role != Role::Radio))
                continue;

            Packet next = pending.packet;
            if (!traverse(next, *link_cost(port.state.role)))
                continue;

            pending.scheduled = true;
            const auto count = std::count_if(m_packets.begin(), m_packets.end(),
                                             [i](const auto& p) { return p.used && (p.pending_links & bit(i)); });
            const auto forwarded = std::count_if(m_packets.begin(), m_packets.end(), [i](const auto& p) {
                return p.used && !p.local && (p.pending_links & bit(i));
            });
            if (count < static_cast<int>(egress_capacity) &&
                (pending.local || forwarded < static_cast<int>(egress_capacity / 2)))
                pending.pending_links |= bit(i);
            else
                ++m_stats.egress_dropped;
        }

        if (pending.scheduled && !pending.pending_links)
            pending.used = false;
    }

    std::optional<std::size_t> choose(std::size_t index, bool local) const {
        std::optional<std::size_t> best;
        for (std::size_t i = 0; i < m_packets.size(); ++i) {
            const auto& p = m_packets[i];
            if (!p.used || p.local != local || !(p.pending_links & bit(index)))
                continue;

            if (!best || (local && p.priority < m_packets[*best].priority) ||
                ((!local || p.priority == m_packets[*best].priority) && p.order < m_packets[*best].order))
                best = i;
        }

        return best;
    }

    void transmit(std::size_t index) {
        auto& port = m_links[index];
        if (!port.active)
            return;

        const bool radio = port.state.role == Role::Radio;
        if (radio) {
            const auto gained = std::min<std::uint64_t>(1000, m_now - port.token_time);
            port.credits = static_cast<unsigned>(std::min<std::uint64_t>(1000, port.credits + gained));
            port.token_time = m_now;
        }

        for (std::size_t n = 0; n < output_per_link && (!radio || port.credits >= 250); ++n) {
            auto selected = choose(index, port.prefer_local);
            if (!selected)
                selected = choose(index, !port.prefer_local);

            if (!selected)
                break;

            auto& p = m_packets[*selected];
            std::array<std::uint8_t, datagram_bytes> bytes{};
            const auto size = encode(p.packet, bytes);
            const auto result = port.adapter->transmit(std::span(bytes).first(*size), m_now);
            if (result == TransmitResult::Busy)
                break;

            if (result == TransmitResult::Down) {
                port.active = false;
                purge_link(index);
                break;
            }

            if (radio)
                port.credits -= 250;

            port.prefer_local = !p.local;
            ++m_stats.sent;
            p.pending_links &= static_cast<std::uint8_t>(~bit(index));
            if (!p.pending_links)
                p.used = false;
        }
    }
};

} // namespace bricks::disnet::mesh
