#pragma once

#include "bricks/disnet/link.hpp"
#include "bricks/disnet/network.hpp"

#include <cstring>
#include <deque>
#include <stdexcept>
#include <vector>

namespace bricks::disnet::mesh {

/**
 * @brief Bounded flooding with hop limits and link-kind filters over any set of links. See docs/mixed-link-mesh.md.
 *
 * Queued datagrams live in one byte arena, each taking its own length. Own messages are never dropped: one that does
 * not fit evicts less urgent forwarded datagrams, or is refused (`Busy`). Forwarded ones are dropped least urgent first
 * and expire. All methods, adapter access included, run on one main-loop thread.
 */
class Mesh {
  public:
    static constexpr std::size_t max_links = 8;

    struct Config {
        StationId self{};
        /// A second address of this station, all zero for none: it sends as either (`send`'s `from`), and takes messages
        /// from either as its own and to either as to itself.
        StationId alias{};
        std::uint16_t boot = 0;
        std::uint8_t domain = 0;
        std::size_t arena_bytes = 5120;     ///< Bytes of every queued datagram together.
        std::size_t packets = 16;           ///< Queued datagrams, own and forwarded.
        std::size_t local_packets = 4;      ///< Own datagrams queued at once.
        std::size_t seen = 512;             ///< Most messages remembered against duplicates at once.
        std::uint64_t seen_ms = 4000;       ///< How long a message is remembered: two forwarding queue lifetimes.
        std::size_t input_per_link = 8;     ///< Datagrams read from a link per poll.
        std::size_t output_per_link = 4;    ///< Datagrams written to a link per poll.
        std::size_t forwarded_per_link = 8; ///< Forwarded datagrams waiting for one link.
        std::uint64_t queue_lifetime_ms = 2000; ///< A forwarded datagram not sent by then is dropped.
        /// Pace of forwarding over radio, in bytes a second and the burst; own messages are paced by their sender.
        std::uint32_t forward_bytes_per_second = 2000;
        std::uint32_t forward_burst_bytes = 3000;
        /// The link kinds each message kind may use, here: on arrival and going out.
        std::array<Links, kind_count> routes{all_links, all_links, all_links, 0};
    };

    struct Stats {
        std::uint64_t malformed = 0, wrong_domain = 0, stale_session = 0, filtered = 0;
        std::uint64_t duplicates = 0, conflicts = 0, seen_evicted = 0, identity_conflicts = 0, late_forwarded = 0;
        std::uint64_t pool_dropped = 0, evicted = 0, egress_dropped = 0, expired = 0, cancelled = 0;
        std::uint64_t sent = 0, data = 0;
        std::size_t packet_high_water = 0, arena_high_water = 0;
    };

    Mesh(Config config, std::span<Link* const> links)
        : m_config(config), m_ports(links.size()), m_packets(config.packets), m_order(config.packets),
          m_arena(std::make_unique<std::uint8_t[]>(config.arena_bytes)) {
        if (!station_id(config.self) || (config.alias != StationId{} && (!station_id(config.alias) ||
                                                                          config.alias == config.self)) ||
            links.size() > max_links || config.arena_bytes < datagram_bytes ||
            config.packets < 2 || !config.local_packets || config.local_packets >= config.packets || !config.seen ||
            config.seen_ms < config.queue_lifetime_ms ||
            !config.input_per_link || !config.output_per_link || !config.forwarded_per_link ||
            config.forward_burst_bytes < datagram_bytes || !config.forward_bytes_per_second)
            throw std::invalid_argument("invalid mesh configuration");

        for (std::size_t i = 0; i < links.size(); ++i) {
            if (!links[i] || std::find(links.begin(), links.begin() + i, links[i]) != links.begin() + i)
                throw std::invalid_argument("null or repeated mesh link");

            m_ports[i].adapter = links[i];
            m_ports[i].credit = std::uint64_t{config.forward_burst_bytes} * 1000;
        }
    }

    Mesh(const Mesh&) = delete;
    Mesh& operator=(const Mesh&) = delete;

    StationId my_address() const {
        return m_config.self;
    }

    /// The second address, all zero for none.
    StationId alias() const {
        return m_config.alias;
    }

    const Stats& stats() const {
        return m_stats;
    }

    /**
     * @brief Bytes this mesh holds on the heap, allocator overhead excluded: what it took at construction and the
     * duplicate records it keeps now, at most `Config::seen`.
     */
    std::size_t heap_bytes() const {
        return m_config.arena_bytes + m_packets.size() * (sizeof(Pending) + sizeof(std::size_t)) +
               m_seen.size() * sizeof(Seen) + m_ports.size() * sizeof(Port);
    }

    /** @brief Whether the next own message of up to `payload_bytes` is `Queued` without evicting anything. */
    bool writable() const {
        return m_local < m_config.local_packets && free_slot() && m_config.arena_bytes - m_used >= datagram_bytes;
    }

    /**
     * @brief Whether the next own message of up to `payload_bytes` and this priority is `Queued`, evicting forwarded
     * datagrams less urgent than it if need be.
     */
    bool writable(std::uint8_t priority) const {
        if (writable())
            return true;

        if (m_local >= m_config.local_packets)
            return false;

        auto slots = free_slots();
        auto room = m_config.arena_bytes - m_used;
        for (const auto& p : m_packets) {
            if (p.used && !p.local && p.packet.priority > priority) {
                ++slots;
                room += p.size;
            }
        }

        return slots && room >= datagram_bytes;
    }

    /// Which of the station's addresses an own message is from.
    enum class From : std::uint8_t { Self, Alias };

    /// @throws std::invalid_argument For invalid options, or `From::Alias` without an alias.
    SendResult send(const SendOptions& options, std::span<const std::uint8_t> payload, From from = From::Self) {
        if (payload.size() > payload_bytes ||
            header_bytes + options.targets.size() * target_bytes + payload.size() > datagram_bytes)
            return SendResult::TooLarge;

        if (from == From::Alias && m_config.alias == StationId{})
            throw std::invalid_argument("mesh send from an alias it does not have");

        std::array<std::uint8_t, max_targets * target_bytes> targets{};
        const auto encoded = encode_targets(options.targets, targets);
        if (!encoded)
            throw std::invalid_argument("more mesh targets than a message carries");

        Packet packet;
        packet.domain = m_config.domain;
        packet.id = {from == From::Alias ? m_config.alias : m_config.self, m_config.boot, m_sequence};
        packet.targets = *encoded;
        packet.kind = options.kind;
        packet.ttl = options.ttl;
        packet.priority = options.priority;
        packet.payload = payload;
        packet.ttl = packet.kind == Kind::Neighborhood ? 1 : std::min(packet.ttl, max_ttl);

        if (!valid(packet) || packet.ttl == 0 || (packet.kind == Kind::Root && packet.ttl < min_root_ttl))
            throw std::invalid_argument("invalid mesh send options");

        if (!writable(packet.priority))
            return SendResult::Busy;

        // An own message is never dropped, so it takes the room of less urgent forwarded ones.
        while (!writable()) {
            release(*victim(packet.priority));
            ++m_stats.evicted;
        }

        ++m_sequence;
        auto& pending = admit(packet, *free_slot());
        pending.local = true;
        pending.generation = options.generation;
        ++m_local;
        return SendResult::Queued;
    }

    void cancel_local(std::uint32_t generation) {
        for (auto& pending : m_packets) {
            if (pending.used && pending.local && pending.generation == generation) {
                release(pending);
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
        for (std::size_t i = 0; i < m_ports.size(); ++i) {
            for (std::size_t n = 0; n < m_config.input_per_link; ++n) {
                const auto input = m_ports[i].adapter->receive();
                if (!input)
                    break;

                accept(i, *input, receive);
            }
        }

        for (auto& pending : m_packets) {
            if (!pending.used || pending.scheduled)
                continue;

            // An own message to this station is delivered here; one to it alone goes no further.
            if (!pending.packet.targets.empty() && to_me(pending.packet))
                deliver(pending.packet, pending.packet.payload, m_now, std::nullopt, receive);

            if (to_me_alone(pending.packet))
                release(pending);
            else
                schedule(pending, std::nullopt);
        }

        for (std::size_t i = 0; i < m_ports.size(); ++i)
            transmit(i);
    }

  private:
    struct Pending {
        bool used = false, local = false, scheduled = false;
        Packet packet; ///< As it goes out; its payload lives in the arena.
        std::size_t offset = 0, size = 0, header = 0;
        std::uint64_t born = 0, order = 0;
        std::uint8_t links = 0; ///< Ports it still waits for.
        std::uint32_t generation = 0;
    };

    /// A message whose copies may come again, from its first copy for `Config::seen_ms`.
    struct Seen {
        MessageId id;
        std::uint32_t fingerprint = 0;
        std::uint64_t at = 0;   ///< When its first copy came.
        bool forwarded = false; ///< A copy of it went into the queue to be passed on.
    };

    struct Port {
        Link* adapter = nullptr;
        LinkState state{};
        bool active = false, conflict = false, prefer_local = true;
        std::uint64_t refilled = 0;
        std::uint64_t credit = 0; ///< Forwarding it may send now, radio only, in thousandths of a byte.
    };

    Config m_config;
    std::vector<Port> m_ports;
    std::vector<Pending> m_packets;
    std::vector<std::size_t> m_order;
    std::deque<Seen> m_seen; ///< Oldest first.
    std::unique_ptr<std::uint8_t[]> m_arena;
    std::size_t m_used = 0, m_local = 0;
    std::uint32_t m_sequence = 0;
    std::uint64_t m_now = 0, m_order_counter = 0;
    bool m_polling = false;
    Stats m_stats;

    static std::uint8_t bit(std::size_t link) {
        return static_cast<std::uint8_t>(1u << link);
    }

    std::span<std::uint8_t> bytes(const Pending& pending) const {
        return {m_arena.get() + pending.offset, pending.size};
    }

    std::optional<std::size_t> free_slot() const {
        for (std::size_t i = 0; i < m_packets.size(); ++i)
            if (!m_packets[i].used)
                return i;

        return std::nullopt;
    }

    std::size_t free_slots() const {
        return static_cast<std::size_t>(
            std::count_if(m_packets.begin(), m_packets.end(), [](const auto& p) { return !p.used; }));
    }

    /// Where `size` bytes fit in the arena, packing it if only the gaps between datagrams are large enough.
    std::optional<std::size_t> allocate(std::size_t size) {
        if (m_config.arena_bytes - m_used < size)
            return std::nullopt;

        std::size_t count = 0;
        for (std::size_t i = 0; i < m_packets.size(); ++i)
            if (m_packets[i].used)
                m_order[count++] = i;

        std::sort(m_order.begin(), m_order.begin() + static_cast<std::ptrdiff_t>(count),
                  [&](auto a, auto b) { return m_packets[a].offset < m_packets[b].offset; });

        std::size_t cursor = 0;
        for (std::size_t n = 0; n < count; ++n) {
            const auto& p = m_packets[m_order[n]];
            if (p.offset - cursor >= size)
                return cursor;

            cursor = p.offset + p.size;
        }

        if (m_config.arena_bytes - cursor >= size)
            return cursor;

        cursor = 0;
        for (std::size_t n = 0; n < count; ++n) {
            auto& p = m_packets[m_order[n]];
            std::memmove(m_arena.get() + cursor, m_arena.get() + p.offset, p.size);
            p.offset = cursor;
            point(p);
            cursor += p.size;
        }

        return cursor;
    }

    /// Copies a packet into the arena; the caller made sure it fits.
    Pending& admit(const Packet& packet, std::size_t slot) {
        const auto size = packet.encoded_size();
        const auto offset = *allocate(size);
        auto& pending = m_packets[slot];
        pending = {.used = true, .packet = packet, .offset = offset, .size = size, .header = size - packet.payload.size(),
                   .born = m_now, .order = m_order_counter++};
        encode(packet, bytes(pending));
        point(pending);
        m_used += size;
        m_stats.packet_high_water = std::max(m_stats.packet_high_water, m_packets.size() - free_slots());
        m_stats.arena_high_water = std::max(m_stats.arena_high_water, m_used);
        return pending;
    }

    /// Points a queued packet's targets and payload at its bytes in the arena.
    void point(Pending& pending) {
        const auto encoded = bytes(pending);
        pending.packet.targets = {encoded.subspan(header_bytes, pending.header - header_bytes)};
        pending.packet.payload = encoded.subspan(pending.header);
    }

    void release(Pending& pending) {
        if (!pending.used)
            return;

        pending.used = false;
        m_used -= pending.size;
        if (pending.local)
            --m_local;
    }

    /// Room for a forwarded datagram of `size` bytes that leaves one own datagram's room and slot.
    bool fits_forwarded(std::size_t size) const {
        return free_slots() >= 2 && m_config.arena_bytes - m_used >= size + datagram_bytes;
    }

    /// The least urgent forwarded datagram, the oldest among equals, if less urgent than `priority`.
    Pending* victim(std::uint8_t priority, std::optional<std::size_t> port = std::nullopt) {
        Pending* worst = nullptr;
        for (auto& p : m_packets) {
            if (!p.used || p.local || (port && !(p.links & bit(*port))))
                continue;

            if (p.packet.priority <= priority)
                continue;

            if (!worst || p.packet.priority > worst->packet.priority ||
                (p.packet.priority == worst->packet.priority && p.order < worst->order))
                worst = &p;
        }

        return worst;
    }

    void purge_link(std::size_t index) {
        for (auto& p : m_packets) {
            if (!p.used || !(p.links & bit(index)))
                continue;

            p.links &= static_cast<std::uint8_t>(~bit(index));
            if (p.links)
                continue;

            // Own messages are never dropped: they wait for any link again.
            if (p.local)
                p.scheduled = false;
            else
                release(p);
        }
    }

    void refresh_links() {
        for (std::size_t i = 0; i < m_ports.size(); ++i) {
            auto& port = m_ports[i];
            port.adapter->poll(m_now);
            const auto state = port.adapter->state();
            if (state != port.state) {
                purge_link(i);
                port.state = state;
            }

            port.active = state.up && known(state.role) &&
                          (state.role == Role::Radio || (station_id(state.peer) && !own(state.peer)));
        }

        // Reject colliding live incarnations symmetrically; no registration-order winner.
        for (std::size_t i = 0; i < m_ports.size(); ++i) {
            auto& port = m_ports[i];
            bool conflict = false;
            if (port.state.up && port.state.role != Role::Radio) {
                for (std::size_t j = 0; j < m_ports.size(); ++j) {
                    const auto& other = m_ports[j].state;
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
            if (pending.used && !pending.local && m_now - pending.born >= m_config.queue_lifetime_ms) {
                release(pending);
                ++m_stats.expired;
            }
        }
    }

    /// The record of a message, and whether this is its first copy. Records outlive every queued copy of theirs.
    std::pair<Seen*, bool> remember(const Packet& packet) {
        while (!m_seen.empty() && m_now - m_seen.front().at >= m_config.seen_ms)
            m_seen.pop_front();

        for (auto& seen : m_seen)
            if (seen.id == packet.id)
                return {&seen, false};

        if (m_seen.size() >= m_config.seen) {
            m_seen.pop_front();
            ++m_stats.seen_evicted;
        }

        m_seen.push_back({.id = packet.id, .fingerprint = fingerprint(packet), .at = m_now});
        return {&m_seen.back(), true};
    }

    /// Whether a packet is for this station: for everyone, or naming it, by its address or its alias, among its targets.
    bool to_me(const Packet& packet) const {
        if (packet.targets.empty())
            return true;

        for (std::size_t i = 0; i < packet.targets.size(); ++i)
            if (own(packet.targets[i]))
                return true;

        return false;
    }

    /// Whether a packet is for this station and no other.
    bool to_me_alone(const Packet& packet) const {
        if (packet.targets.empty())
            return false;

        for (std::size_t i = 0; i < packet.targets.size(); ++i)
            if (!own(packet.targets[i]))
                return false;

        return true;
    }

    /// Whether this station is `station`, by its address or its alias.
    bool own(const StationId& station) const {
        return station == m_config.self || (station == m_config.alias && m_config.alias != StationId{});
    }

    /// Whether a packet as it is may go out on a link of this kind, having come over `arrived` (none if own).
    bool routes(const Packet& packet, Role role, std::optional<Role> arrived = std::nullopt) const {
        return (m_config.routes[static_cast<unsigned>(packet.kind)] & link(role)) && forwards(packet, role, arrived);
    }

    std::optional<Role> arrival(std::optional<std::size_t> ingress) const {
        if (!ingress)
            return std::nullopt;

        return m_ports[*ingress].state.role;
    }

    bool radio_only() const {
        return std::all_of(m_ports.begin(), m_ports.end(), [](const Port& p) { return p.state.role == Role::Radio; });
    }

    /// Whether a packet as received may still go out on one of this station's links.
    bool forwardable(const Packet& packet, std::optional<std::size_t> ingress) const {
        for (std::size_t i = 0; i < m_ports.size(); ++i) {
            const auto& port = m_ports[i];
            if (port.active && !(ingress == i && port.state.role != Role::Radio) &&
                routes(packet, port.state.role, arrival(ingress)))
                return true;
        }

        return false;
    }

    void accept(std::size_t index, const LinkPacket& input, const ReceiveHandler& receive) {
        const auto& port = m_ports[index];
        if (!port.active || input.generation != port.state.generation || !station_id(input.previous_hop) ||
            (port.state.role != Role::Radio && input.previous_hop != port.state.peer)) {
            ++m_stats.stale_session;
            return;
        }

        auto packet = decode(input.data);
        if (!packet) {
            ++m_stats.malformed;
            return;
        }

        if (packet->domain != m_config.domain) {
            ++m_stats.wrong_domain;
            return;
        }

        if (own(packet->id.origin) && packet->id.boot == m_config.boot)
            return;

        if (own(packet->id.origin) ||
            (port.state.role != Role::Radio && packet->id.origin == port.state.peer &&
             packet->id.boot != static_cast<std::uint16_t>(port.state.peer_boot))) {
            ++m_stats.identity_conflicts;
            return;
        }

        if (!(m_config.routes[static_cast<unsigned>(packet->kind)] & link(port.state.role)) ||
            !traverse(*packet, port.state.role)) {
            ++m_stats.filtered;
            return;
        }

        const bool local = to_me(*packet);
        const bool onward = !to_me_alone(*packet) && forwardable(*packet, index);
        bool data = local;
        Seen* seen = nullptr;
        const bool heard_from_origin = port.state.role == Role::Radio && input.previous_hop == packet->id.origin;
        // Over radio alone, a copy straight from its origin that goes no further cannot come again: nothing to remember.
        if (onward || !heard_from_origin || !radio_only()) {
            const auto [record, first] = remember(*packet);
            if (record->fingerprint != fingerprint(*packet)) {
                ++m_stats.conflicts;
                return;
            }

            // Only the first copy is delivered. A later one goes on only if no copy went on before, as the first came
            // with no hop left or found no room, and this one can.
            if (!first) {
                if (record->forwarded || !onward) {
                    ++m_stats.duplicates;
                    return;
                }

                data = false;
                ++m_stats.late_forwarded;
            }

            seen = record;
        }

        // Schedule before callbacks, which may send or cancel queued work.
        if (onward && forward(*packet, index) && seen)
            seen->forwarded = true;

        // A callback may run just after this poll sampled its clock. Never expose a future timestamp.
        const auto received_at = std::min(input.received_at_ms, m_now);
        if (data)
            deliver(*packet, packet->payload, received_at, heard_from_origin ? input.rssi : std::nullopt, receive);
    }

    /// Whether the packet was queued for at least one link.
    bool forward(const Packet& packet, std::size_t ingress) {
        const auto size = packet.encoded_size();
        while (!fits_forwarded(size)) {
            auto* worst = victim(packet.priority);
            if (!worst) {
                ++m_stats.pool_dropped;
                return false;
            }

            release(*worst);
            ++m_stats.evicted;
        }

        auto& pending = admit(packet, *free_slot());
        schedule(pending, ingress);
        // Forwarded packets never wait for a future attachment.
        if (!pending.links) {
            release(pending);
            return false;
        }

        return true;
    }

    void deliver(const Packet& p, std::span<const std::uint8_t> payload, std::uint64_t received_at,
                 std::optional<std::int8_t> rssi, const ReceiveHandler& handler) {
        ++m_stats.data;
        if (handler)
            handler({p.id, p.targets, p.kind, p.ttl, p.priority, received_at, rssi, payload});
    }

    void schedule(Pending& pending, std::optional<std::size_t> ingress) {
        for (std::size_t i = 0; i < m_ports.size(); ++i) {
            const auto& port = m_ports[i];
            if (!port.active || (ingress == i && port.state.role != Role::Radio) ||
                !routes(pending.packet, port.state.role, arrival(ingress)))
                continue;

            pending.scheduled = true;
            if (pending.local) {
                pending.links |= bit(i);
                continue;
            }

            const auto waiting = std::count_if(m_packets.begin(), m_packets.end(), [i](const auto& p) {
                return p.used && !p.local && (p.links & bit(i));
            });
            if (waiting < static_cast<std::ptrdiff_t>(m_config.forwarded_per_link)) {
                pending.links |= bit(i);
                continue;
            }

            auto* worst = victim(pending.packet.priority, i);
            if (!worst) {
                ++m_stats.egress_dropped;
                continue;
            }

            worst->links &= static_cast<std::uint8_t>(~bit(i));
            if (!worst->links)
                release(*worst);

            ++m_stats.egress_dropped;
            pending.links |= bit(i);
        }
    }

    /// The most urgent datagram waiting for a port; local and forwarded take turns among equals, then FIFO.
    Pending* choose(std::size_t index, bool forwarded_allowed) {
        auto& port = m_ports[index];
        Pending* best = nullptr;
        for (auto& p : m_packets) {
            if (!p.used || !(p.links & bit(index)) || (!p.local && !forwarded_allowed))
                continue;

            if (!best || p.packet.priority < best->packet.priority) {
                best = &p;
                continue;
            }

            if (p.packet.priority > best->packet.priority)
                continue;

            if (p.local != best->local) {
                if (p.local == port.prefer_local)
                    best = &p;

                continue;
            }

            if (p.order < best->order)
                best = &p;
        }

        return best;
    }

    void transmit(std::size_t index) {
        auto& port = m_ports[index];
        if (!port.active)
            return;

        const bool radio = port.state.role == Role::Radio;
        if (radio) {
            // Kept in thousandths of a byte, so that frequent polls lose no fraction of the rate.
            const auto gained = (m_now - port.refilled) * m_config.forward_bytes_per_second;
            port.credit = std::min<std::uint64_t>(std::uint64_t{m_config.forward_burst_bytes} * 1000, port.credit + gained);
            port.refilled = m_now;
        }

        for (std::size_t n = 0; n < m_config.output_per_link; ++n) {
            auto* selected = choose(index, true);
            if (selected && !selected->local && radio && port.credit < selected->size * 1000)
                selected = choose(index, false);

            if (!selected)
                break;

            auto& p = *selected;
            const auto result = port.adapter->transmit(bytes(p), m_now);
            if (result == TransmitResult::Busy)
                break;

            if (result == TransmitResult::Down) {
                port.active = false;
                purge_link(index);
                break;
            }

            if (radio && !p.local)
                port.credit -= p.size * 1000;

            port.prefer_local = !p.local;
            ++m_stats.sent;
            p.links &= static_cast<std::uint8_t>(~bit(index));
            if (!p.links)
                release(p);
        }
    }
};

static_assert(Network<Mesh>);

} // namespace bricks::disnet::mesh
