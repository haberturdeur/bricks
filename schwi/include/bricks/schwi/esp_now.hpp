#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace bricks::schwi {

enum class EspNowVersion : std::uint8_t { V1 = 1, V2 = 2 };

namespace detail {

struct EspNowFrame {
    EspNowVersion version = EspNowVersion::V1;
    std::uint32_t random_value = 0;
    std::vector<std::byte> payload;
};

/**
 * Encode the unencrypted vendor action body, excluding the MAC header and FCS.
 * Layout: https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html
 * The random field is opaque on the wire; the integer convenience interface uses
 * little-endian byte order. V2 elements remain within one action frame.
 */
inline std::vector<std::byte> encode_esp_now(std::span<const std::byte> payload, EspNowVersion version,
                                             std::uint32_t random_value) {
    if (version != EspNowVersion::V1 && version != EspNowVersion::V2)
        throw std::invalid_argument("unsupported ESP-NOW version");
    const std::size_t limit = version == EspNowVersion::V1 ? 250 : 1470;
    if (payload.size() > limit)
        throw std::invalid_argument("ESP-NOW payload exceeds the selected version's limit");

    std::vector<std::byte> body;
    const std::size_t elements = std::max<std::size_t>(1, (payload.size() + 249) / 250);
    body.reserve(8 + 7 * elements + payload.size());
    const auto append = [&body](std::uint8_t value) { body.push_back(static_cast<std::byte>(value)); };
    append(127);
    append(0x18);
    append(0xfe);
    append(0x34);
    for (unsigned int shift = 0; shift < 32; shift += 8)
        append(static_cast<std::uint8_t>(random_value >> shift));

    std::size_t offset = 0;
    do {
        const auto count = std::min<std::size_t>(250, payload.size() - offset);
        const bool more = offset + count < payload.size();
        append(221);
        append(static_cast<std::uint8_t>(5 + count));
        append(0x18);
        append(0xfe);
        append(0x34);
        append(4);
        append(static_cast<std::uint8_t>(version) | (more ? 0x10 : 0));
        body.insert(body.end(), payload.begin() + offset, payload.begin() + offset + count);
        offset += count;
    } while (offset < payload.size());
    return body;
}

/** Decode the supported v1/v2 body, rejecting unrelated or malformed frames. */
inline std::optional<EspNowFrame> decode_esp_now(std::span<const std::byte> body) {
    if (body.size() < 15 || body.size() > 1520)
        return std::nullopt;
    const auto at = [body](std::size_t index) { return std::to_integer<std::uint8_t>(body[index]); };
    if (at(0) != 127 || at(1) != 0x18 || at(2) != 0xfe || at(3) != 0x34)
        return std::nullopt;
    EspNowFrame result;
    for (unsigned int index = 0; index < 4; ++index)
        result.random_value |= static_cast<std::uint32_t>(at(4 + index)) << (8 * index);

    std::size_t offset = 8;
    std::size_t elements = 0;
    while (offset < body.size()) {
        if (++elements > 6 || body.size() - offset < 7)
            return std::nullopt;
        const std::size_t length = at(offset + 1);
        if (at(offset) != 221 || length < 5 || length + 2 > body.size() - offset || at(offset + 2) != 0x18 ||
            at(offset + 3) != 0xfe || at(offset + 4) != 0x34 || at(offset + 5) != 4)
            return std::nullopt;
        const auto flags = at(offset + 6);
        const auto version = static_cast<EspNowVersion>(flags & 0x0f);
        if ((version != EspNowVersion::V1 && version != EspNowVersion::V2) ||
            (version == EspNowVersion::V1 && (flags & 0xf0) != 0) ||
            (version == EspNowVersion::V2 && (flags & 0xe0) != 0))
            return std::nullopt;
        if (elements == 1)
            result.version = version;
        else if (version != result.version)
            return std::nullopt;
        const std::size_t limit = version == EspNowVersion::V1 ? 250 : 1470;
        if (result.payload.size() + length - 5 > limit)
            return std::nullopt;
        result.payload.insert(result.payload.end(), body.begin() + offset + 7, body.begin() + offset + 2 + length);
        offset += 2 + length;
        const bool more = version == EspNowVersion::V2 && (flags & 0x10) != 0;
        if (!more)
            return offset == body.size() ? std::optional{std::move(result)} : std::nullopt;
    }
    // A final element with More Data set is incomplete.
    return std::nullopt;
}

} // namespace detail
} // namespace bricks::schwi
