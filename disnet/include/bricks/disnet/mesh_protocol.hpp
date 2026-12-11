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
inline constexpr std::size_t header_bytes = 40;
inline constexpr std::size_t payload_bytes = 184;
inline constexpr std::size_t datagram_bytes = header_bytes + payload_bytes;
inline constexpr std::uint8_t protocol_version = 2;
inline constexpr std::uint16_t profile = 1;
inline constexpr std::uint8_t max_cost = 32;
inline constexpr std::uint8_t max_physical_hops = 32;

inline StationId broadcast() {
    return {{255, 255, 255, 255, 255, 255}};
}

inline bool station_id(StationId id) {
    return id != StationId{} && id != broadcast();
}

enum class Scope : std::uint8_t { Neighborhood = 0, LocalExchange = 1, Mesh = 2 };
enum class Role : std::uint8_t { Radio = 0, Ethernet = 1, Usb = 2, BluetoothPeer = 3, BluetoothIntermediary = 4 };

inline std::optional<std::uint8_t> link_cost(Role role) {
    switch (role) {
    case Role::Radio:
    case Role::BluetoothPeer:
        return 1;
    case Role::Ethernet:
        return 2;
    case Role::Usb:
    case Role::BluetoothIntermediary:
        return 0;
    }

    return std::nullopt;
}

struct MessageId {
    StationId origin{};
    std::uint64_t boot = 0;
    std::uint32_t sequence = 0;
    bool operator==(const MessageId&) const = default;
};

struct Path {
    std::uint8_t cost = 0;
    std::uint8_t positive = 0;
    std::uint8_t physical = 0;
};

struct Packet {
    std::uint32_t domain = 0;
    MessageId id{};
    StationId target = broadcast();
    Scope scope = Scope::Neighborhood;
    std::uint8_t cost_limit = 1;
    std::uint8_t physical_limit = max_physical_hops;
    Path path{};
    std::uint16_t size = 0;
    std::array<std::uint8_t, payload_bytes> data{};

    std::span<const std::uint8_t> payload() const {
        return std::span(data).first(size);
    }
};

inline bool valid(const Packet& p) {
    if (!station_id(p.id.origin) || p.target == StationId{} || p.size > payload_bytes || p.physical_limit == 0 ||
        p.physical_limit > max_physical_hops || p.path.physical > p.physical_limit ||
        p.path.positive > p.path.physical || p.path.cost < p.path.positive || p.path.cost > 2u * p.path.positive ||
        p.path.cost > p.cost_limit)
        return false;

    switch (p.scope) {
    case Scope::Neighborhood:
        return p.cost_limit == 1;
    case Scope::LocalExchange:
        return p.cost_limit == 2 && p.path.positive <= 1;
    case Scope::Mesh:
        return p.cost_limit <= max_cost;
    }

    return false;
}

/// The wire path is BEFORE the receiving link. Charge the locally agreed cost once.
inline bool traverse(Packet& packet, std::uint8_t cost) {
    if (cost > 2 || !valid(packet) || packet.path.physical == packet.physical_limit)
        return false;

    const auto previous = packet.path;
    packet.path.cost = static_cast<std::uint8_t>(packet.path.cost + cost);
    packet.path.positive += cost != 0;
    ++packet.path.physical;
    if (valid(packet))
        return true;

    packet.path = previous;
    return false;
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
} // namespace wire

inline std::optional<std::size_t> encode(const Packet& p, std::span<std::uint8_t> out) {
    if (!valid(p) || out.size() < header_bytes + p.size)
        return std::nullopt;

    out[0] = 'D';
    out[1] = 'M';
    out[2] = protocol_version;
    out[3] = 0;
    wire::put(out, 4, p.domain, 4);
    std::copy_n(p.id.origin.data(), 6, out.begin() + 8);
    std::copy_n(p.target.data(), 6, out.begin() + 14);
    wire::put(out, 20, p.id.boot, 8);
    wire::put(out, 28, p.id.sequence, 4);
    out[32] = static_cast<std::uint8_t>(p.scope);
    out[33] = p.cost_limit;
    out[34] = p.path.cost;
    out[35] = p.path.positive;
    out[36] = p.physical_limit;
    out[37] = p.path.physical;
    wire::put(out, 38, p.size, 2);
    std::copy_n(p.data.begin(), p.size, out.begin() + header_bytes);
    return header_bytes + p.size;
}

inline std::optional<Packet> decode(std::span<const std::uint8_t> in) {
    if (in.size() < header_bytes || in.size() > datagram_bytes || in[0] != 'D' || in[1] != 'M' ||
        in[2] != protocol_version || in[3] != 0)
        return std::nullopt;

    Packet p;
    p.size = static_cast<std::uint16_t>(wire::get(in, 38, 2));
    if (p.size > payload_bytes || in.size() != header_bytes + p.size)
        return std::nullopt;

    p.domain = static_cast<std::uint32_t>(wire::get(in, 4, 4));
    std::copy_n(in.begin() + 8, 6, p.id.origin.data());
    std::copy_n(in.begin() + 14, 6, p.target.data());
    p.id.boot = wire::get(in, 20, 8);
    p.id.sequence = static_cast<std::uint32_t>(wire::get(in, 28, 4));
    p.scope = static_cast<Scope>(in[32]);
    p.cost_limit = in[33];
    p.path = {in[34], in[35], in[37]};
    p.physical_limit = in[36];
    std::copy(in.begin() + header_bytes, in.end(), p.data.begin());
    if (!valid(p))
        return std::nullopt;

    return p;
}

/// FNV-1a of immutable wire fields. Accidental-conflict detection, NOT authentication.
inline std::uint64_t fingerprint(const Packet& p) {
    std::array<std::uint8_t, datagram_bytes> bytes{};
    const auto size = encode(p, bytes);
    if (!size)
        return 0;

    std::uint64_t hash = 14695981039346656037ull;
    for (std::size_t i = 0; i < *size; ++i) {
        if (i != 34 && i != 35 && i != 37) {
            hash ^= bytes[i];
            hash *= 1099511628211ull;
        }
    }

    return hash;
}

} // namespace bricks::disnet::mesh
