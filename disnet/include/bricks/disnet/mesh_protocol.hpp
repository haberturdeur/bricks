#pragma once

#include "bricks/disnet/mac_address.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace bricks::disnet::mesh {

using StationId = MacAddress;
/// Fixed header: version with the target count, domain, origin, boot, sequence, kind with TTL, and priority.
inline constexpr std::size_t header_bytes = 16;
/// Each final target follows the header, six bytes.
inline constexpr std::size_t target_bytes = 6;
/// Final targets of one message at most: the count takes the high four bits of the header's first byte.
inline constexpr std::size_t max_targets = 15;
/// The application payload limit: a datagram with one target fits one ESP-NOW v2 frame (1470 bytes) with a byte to
/// spare. It stays 1447 so applications sized to it are unaffected.
inline constexpr std::size_t payload_bytes = 1447;
/// The largest datagram, on every link: each target after the first takes six bytes of the payload's room.
inline constexpr std::size_t datagram_bytes = header_bytes + target_bytes + payload_bytes;
inline constexpr std::uint8_t protocol_version = 4;
inline constexpr std::uint16_t profile = 2;
/// The least TTL a message toward the root is sent with.
inline constexpr std::uint8_t min_root_ttl = 2;
/// The largest TTL, in hops.
inline constexpr std::uint8_t max_ttl = 63;
inline constexpr std::uint8_t max_priority = 15;

inline StationId broadcast() {
    return {{255, 255, 255, 255, 255, 255}};
}

inline bool station_id(StationId id) {
    return id != StationId{} && id != broadcast();
}

/// The kind of a link; a message names the kinds it may go out on.
enum class Role : std::uint8_t { Radio = 0, Ethernet = 1, Usb = 2, Bluetooth = 3 };
inline constexpr std::uint8_t role_count = 4;

/// A set of link kinds, one bit per `Role`.
using Links = std::uint8_t;
inline constexpr Links all_links = (1u << role_count) - 1;

inline constexpr Links link(Role role) {
    return static_cast<Links>(1u << static_cast<unsigned>(role));
}

/// What a message is for; it selects the links the message may use (`Mesh::Config::routes`).
enum class Kind : std::uint8_t {
    Neighborhood = 0, ///< To the neighbours: TTL 1, never over a cost-2 link; cost-0 links carry it within the device.
    Flood = 1,        ///< To everyone within its TTL.
    Root = 2,         ///< Toward the root: sent with a TTL of at least 2.
};
inline constexpr std::uint8_t kind_count = 4;
inline constexpr std::uint8_t known_kinds = 3;

inline bool known(Role role) {
    return static_cast<unsigned>(role) < role_count;
}

/**
 * @brief How far apart a link puts two stations, for the neighbourhood only: 0 for parts of one device (USB), 1 for
 * stations close in the world (radio, Bluetooth), 2 for anywhere (Ethernet).
 */
inline std::uint8_t link_cost(Role role) {
    switch (role) {
    case Role::Usb:
        return 0;
    case Role::Radio:
    case Role::Bluetooth:
        return 1;
    case Role::Ethernet:
        return 2;
    }

    return 2;
}

struct MessageId {
    StationId origin{};
    std::uint16_t boot = 0;
    std::uint32_t sequence = 0;
    bool operator==(const MessageId&) const = default;
};

/// A message's final targets as they are on the wire, six bytes each; none for everyone in reach. Views its bytes.
struct Targets {
    std::span<const std::uint8_t> bytes{};

    std::size_t size() const {
        return bytes.size() / target_bytes;
    }

    bool empty() const {
        return bytes.empty();
    }

    StationId operator[](std::size_t index) const {
        StationId out;
        std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(index * target_bytes), target_bytes, out.data());
        return out;
    }
};

/// A mesh datagram; `targets` and `payload` view bytes owned by the caller or by the decoded input.
struct Packet {
    std::uint8_t domain = 0;
    MessageId id{};
    Targets targets{};
    /// Hops the message may still take, the one it is on included: 1 reaches the neighbours only.
    std::uint8_t ttl = 1;
    Kind kind = Kind::Neighborhood;
    std::uint8_t priority = 0; ///< 0 is the most urgent.
    std::span<const std::uint8_t> payload{};

    std::size_t encoded_size() const {
        return header_bytes + targets.bytes.size() + payload.size();
    }
};

/// The bytes of `stations` as a packet's targets, into `out`; none if there are more than `max_targets`.
inline std::optional<Targets> encode_targets(std::span<const StationId> stations,
                                             std::span<std::uint8_t, max_targets * target_bytes> out) {
    if (stations.size() > max_targets)
        return std::nullopt;

    for (std::size_t i = 0; i < stations.size(); ++i)
        std::copy_n(stations[i].data(), target_bytes, out.begin() + static_cast<std::ptrdiff_t>(i * target_bytes));

    return Targets{std::span<const std::uint8_t>(out).first(stations.size() * target_bytes)};
}

inline bool valid_targets(const Packet& p) {
    if (p.targets.bytes.size() % target_bytes || p.targets.size() > max_targets)
        return false;

    for (std::size_t i = 0; i < p.targets.size(); ++i)
        if (!station_id(p.targets[i]))
            return false;

    return true;
}

inline bool valid(const Packet& p) {
    return station_id(p.id.origin) && valid_targets(p) && p.payload.size() <= payload_bytes &&
           p.encoded_size() <= datagram_bytes &&
           static_cast<unsigned>(p.kind) < known_kinds && p.ttl <= (p.kind == Kind::Neighborhood ? 1 : max_ttl) &&
           p.priority <= max_priority;
}

/**
 * @brief Charges the link a packet arrived on its hop: none for a neighbourhood message on a cost-0 link.
 * @return False if the packet had no hop left for that link, unchanged.
 */
inline bool traverse(Packet& packet, Role role) {
    if (!valid(packet) || !known(role))
        return false;

    const auto cost = link_cost(role);
    if (packet.kind == Kind::Neighborhood && cost == 2)
        return false;

    const bool hop = packet.kind != Kind::Neighborhood || cost != 0;
    if (hop && packet.ttl == 0)
        return false;

    packet.ttl = static_cast<std::uint8_t>(packet.ttl - hop);
    return true;
}

/**
 * @brief Whether a packet as received may still go out on a link of this kind, `arrived` naming the link it came
 * over (none for an own message).
 *
 * A neighbourhood message crosses cost-0 links without paying a hop, so it crosses at most one: one that came over a
 * cost-0 link never goes out on another.
 */
inline bool forwards(const Packet& packet, Role role, std::optional<Role> arrived = std::nullopt) {
    if (packet.kind == Kind::Neighborhood && arrived && link_cost(*arrived) == 0 && link_cost(role) == 0)
        return false;

    Packet next = packet;
    return traverse(next, role);
}

namespace wire {
inline void put(std::span<std::uint8_t> out, std::size_t offset, std::uint64_t value, std::size_t bytes) {
    for (std::size_t i = 0; i < bytes; ++i)
        out[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

inline std::uint64_t get(std::span<const std::uint8_t> in, std::size_t offset, std::size_t bytes) {
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < bytes; ++i)
        result |= std::uint64_t{in[offset + i]} << (8 * i);

    return result;
}

/// Offset of the byte of kind (2 bits) and TTL (6 bits), followed by the priority.
inline constexpr std::size_t counters = 14;

inline std::uint8_t pack(const Packet& p) {
    return static_cast<std::uint8_t>(static_cast<unsigned>(p.kind) | unsigned{p.ttl} << 2);
}
} // namespace wire

/// Writes the whole datagram into `out`; the bytes it takes, or none.
inline std::optional<std::size_t> encode(const Packet& p, std::span<std::uint8_t> out) {
    const auto size = p.encoded_size();
    if (!valid(p) || out.size() < size)
        return std::nullopt;

    out[0] = static_cast<std::uint8_t>(protocol_version | p.targets.size() << 4);
    out[1] = p.domain;
    std::copy_n(p.id.origin.data(), 6, out.begin() + 2);
    wire::put(out, 8, p.id.boot, 2);
    wire::put(out, 10, p.id.sequence, 4);
    out[wire::counters] = wire::pack(p);
    out[wire::counters + 1] = p.priority;
    std::copy(p.targets.bytes.begin(), p.targets.bytes.end(), out.begin() + header_bytes);

    std::copy(p.payload.begin(), p.payload.end(), out.begin() + static_cast<std::ptrdiff_t>(size - p.payload.size()));
    return size;
}

/// Decodes a datagram; the payload views `in`.
inline std::optional<Packet> decode(std::span<const std::uint8_t> in) {
    if (in.size() < header_bytes || in.size() > datagram_bytes || (in[0] & 0x0f) != protocol_version)
        return std::nullopt;

    Packet p;
    const auto header = header_bytes + (in[0] >> 4) * target_bytes;
    if (in.size() < header)
        return std::nullopt;

    p.domain = in[1];
    std::copy_n(in.begin() + 2, 6, p.id.origin.data());
    p.id.boot = static_cast<std::uint16_t>(wire::get(in, 8, 2));
    p.id.sequence = static_cast<std::uint32_t>(wire::get(in, 10, 4));
    const auto counters = in[wire::counters];
    p.kind = static_cast<Kind>(counters & 3);
    p.ttl = static_cast<std::uint8_t>(counters >> 2);
    p.priority = in[wire::counters + 1];
    p.targets = {in.subspan(header_bytes, header - header_bytes)};
    p.payload = in.subspan(header);
    if (!valid(p))
        return std::nullopt;

    return p;
}

/// FNV-1a of the fields no hop changes. Accidental-conflict detection, NOT authentication.
inline std::uint32_t fingerprint(const Packet& p) {
    std::uint32_t hash = 2166136261u;
    const auto mix = [&](std::uint8_t byte) {
        hash ^= byte;
        hash *= 16777619u;
    };

    mix(static_cast<std::uint8_t>(p.kind));
    mix(p.domain);
    for (unsigned i = 0; i < 6; ++i)
        mix(p.id.origin.data()[i]);

    for (unsigned i = 0; i < 2; ++i)
        mix(static_cast<std::uint8_t>(p.id.boot >> (8 * i)));

    for (unsigned i = 0; i < 4; ++i)
        mix(static_cast<std::uint8_t>(p.id.sequence >> (8 * i)));

    mix(p.priority);
    mix(static_cast<std::uint8_t>(p.targets.size()));
    for (const auto byte : p.targets.bytes)
        mix(byte);

    for (const auto byte : p.payload)
        mix(byte);

    return hash;
}

} // namespace bricks::disnet::mesh
