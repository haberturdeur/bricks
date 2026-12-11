#pragma once

#include "bricks/disnet/mesh_protocol.hpp"

namespace bricks::disnet::mesh {

struct LinkState {
    bool up = false;
    Role role = Role::Radio;
    std::uint64_t generation = 0;
    StationId peer{}; // Radio is shared; each receive supplies its last hop.
    std::uint64_t peer_boot = 0;
    bool operator==(const LinkState&) const = default;
};

struct LinkPacket {
    std::array<std::uint8_t, datagram_bytes> data{};
    std::uint16_t size = 0;
    StationId previous_hop{};
    std::uint64_t generation = 0;
    std::uint64_t received_at_ms = 0;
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

} // namespace bricks::disnet::mesh
