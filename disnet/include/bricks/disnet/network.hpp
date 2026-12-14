#pragma once

#include "bricks/disnet/mesh_protocol.hpp"

#include <concepts>
#include <functional>

namespace bricks::disnet::mesh {

enum class SendResult { Queued, Busy, TooLarge };

struct SendOptions {
    /// What it is for: it selects the links the message may use.
    Kind kind = Kind::Neighborhood;
    /// Hops it may take, up to 63: at least 2 toward the root. A neighbourhood message has 1.
    std::uint8_t ttl = 1;
    /// Final destinations, never next hops, up to `max_targets`; none: everyone in reach. Copied by `send`.
    std::span<const StationId> targets{};
    /// 0 is the most urgent, 15 the least: sent first, dropped last.
    std::uint8_t priority = 0;
    /// Local cancellation group; 0 = station lifetime.
    std::uint32_t generation = 0;
};

struct Received {
    MessageId id;
    Targets targets; ///< None if it is for everyone in reach. Valid only during the callback.
    Kind kind;
    std::uint8_t ttl;      ///< Hops it had left on arrival.
    std::uint8_t priority;
    std::uint64_t received_at_ms;
    /// Signal strength in dBm, only for a message heard over radio straight from its origin.
    std::optional<std::int8_t> rssi;
    std::span<const std::uint8_t> payload;
};

using ReceiveHandler = std::function<void(const Received&)>;

/**
 * @brief What an application needs of a network: admission, sending, and polling for what arrived.
 *
 * `writable()` promises that the next `send` of at most `payload_bytes` is `Queued`. `poll` runs the network at a
 * monotonic millisecond time and hands each message received to the handler.
 */
template <typename T>
concept Network = requires(T& network, const T& view, const SendOptions& options, std::span<const std::uint8_t> bytes,
                           std::uint64_t now, const ReceiveHandler& handler) {
    { view.writable() } -> std::same_as<bool>;
    { network.send(options, bytes) } -> std::same_as<SendResult>;
    { network.poll(now, handler) };
    { view.my_address() } -> std::same_as<StationId>;
};

} // namespace bricks::disnet::mesh
