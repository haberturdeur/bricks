#include "bricks/schwi/esp_now.hpp"

#include <array>
#include <iostream>
#include <stdexcept>

namespace {
using namespace bricks::schwi;

void check(bool condition, const char* message) {
    if (!condition)
        throw std::runtime_error(message);
}

std::vector<std::byte> bytes(std::initializer_list<unsigned int> values) {
    std::vector<std::byte> result;
    for (auto value : values)
        result.push_back(static_cast<std::byte>(value));
    return result;
}

void test_known_wire_bytes() {
    const auto payload = bytes({0x11, 0x22, 0x33});
    // Independent v1 fixture from the documented field layout, not a round trip.
    const auto expected =
        bytes({127, 0x18, 0xfe, 0x34, 0x44, 0x33, 0x22, 0x11, 221, 8, 0x18, 0xfe, 0x34, 4, 1, 0x11, 0x22, 0x33});
    check(detail::encode_esp_now(payload, EspNowVersion::V1, 0x11223344) == expected,
          "v1 fields differ from the documented wire layout");
    const auto parsed = detail::decode_esp_now(expected);
    check(parsed && parsed->version == EspNowVersion::V1 && parsed->random_value == 0x11223344 &&
              parsed->payload == payload,
          "independent v1 fixture did not decode");

    auto expected_v2 = expected;
    expected_v2[14] = std::byte{2};
    check(detail::encode_esp_now(payload, EspNowVersion::V2, 0x11223344) == expected_v2,
          "single-element v2 fields differ from the documented wire layout");
}

void test_limits_and_segmentation() {
    for (const std::size_t count : std::array<std::size_t, 7>{0, 1, 249, 250, 251, 1469, 1470}) {
        std::vector<std::byte> payload(count);
        for (std::size_t i = 0; i < count; ++i)
            payload[i] = static_cast<std::byte>(i % 251);
        const auto wire = detail::encode_esp_now(payload, EspNowVersion::V2, 19);
        const std::size_t elements = std::max<std::size_t>(1, (count + 249) / 250);
        check(wire.size() == count + 8 + 7 * elements, "wrong v2 action frame length");
        const auto decoded = detail::decode_esp_now(wire);
        check(decoded && decoded->payload == payload && decoded->version == EspNowVersion::V2,
              "v2 segmentation lost application bytes");
        std::size_t offset = 8;
        std::size_t remaining = count;
        for (std::size_t index = 0; index < elements; ++index) {
            const auto chunk = std::min<std::size_t>(remaining, 250);
            check(wire[offset] == std::byte{221} && wire[offset + 1] == static_cast<std::byte>(5 + chunk),
                  "incorrect vendor IE header or length");
            check(wire[offset + 6] == (index + 1 < elements ? std::byte{0x12} : std::byte{2}),
                  "incorrect v2 More Data flag");
            remaining -= chunk;
            offset += 7 + chunk;
        }
        check(offset == wire.size(), "v2 segmentation left trailing data");
    }
    check(detail::encode_esp_now(std::vector<std::byte>(250), EspNowVersion::V1, 0).size() == 265,
          "v1 maximum frame size is wrong");
    for (const auto version : {EspNowVersion::V1, EspNowVersion::V2}) {
        bool rejected = false;
        try {
            (void)detail::encode_esp_now(std::vector<std::byte>(version == EspNowVersion::V1 ? 251 : 1471), version, 0);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected, "oversize ESP-NOW application data was accepted");
    }
    bool rejected = false;
    try {
        (void)detail::encode_esp_now({}, static_cast<EspNowVersion>(3), 0);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "unsupported ESP-NOW version was accepted");
}

void test_malformed_frames() {
    const auto valid = detail::encode_esp_now(bytes({1, 2, 3}), EspNowVersion::V1, 0);
    for (std::size_t length = 0; length < valid.size(); ++length)
        check(!detail::decode_esp_now(std::span(valid).first(length)), "truncated action body was accepted");
    for (const auto [index, value] : std::array<std::pair<std::size_t, unsigned int>, 10>{
             {{0, 126}, {1, 0}, {8, 1}, {9, 4}, {9, 255}, {10, 0}, {13, 5}, {14, 3}, {14, 0x11}, {14, 0x21}}}) {
        auto invalid = valid;
        invalid[index] = static_cast<std::byte>(value);
        check(!detail::decode_esp_now(invalid), "unrelated or malformed vendor element was accepted");
    }
    auto trailing = valid;
    trailing.push_back(std::byte{0});
    check(!detail::decode_esp_now(trailing), "trailing garbage was accepted");
    auto multi = detail::encode_esp_now(std::vector<std::byte>(251), EspNowVersion::V2, 0);
    multi[14] = std::byte{2};
    check(!detail::decode_esp_now(multi), "extra IE after a final element was accepted");
    multi[14] = std::byte{0x12};
    multi[271] = std::byte{1}; // Second element version.
    check(!detail::decode_esp_now(multi), "mixed ESP-NOW versions were accepted");
    multi[271] = std::byte{0x12};
    check(!detail::decode_esp_now(multi), "unterminated v2 More Data sequence was accepted");
}
} // namespace

int main() {
    try {
        test_known_wire_bytes();
        test_limits_and_segmentation();
        test_malformed_frames();
    } catch (const std::exception& error) {
        std::cerr << "ESP-NOW framing validation failed: " << error.what() << '\n';
        return 1;
    }
}
