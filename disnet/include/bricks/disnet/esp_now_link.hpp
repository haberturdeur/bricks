#pragma once

#include "bricks/disnet/esp_now.hpp"
#include "bricks/disnet/radio_link.hpp"

namespace bricks::disnet::mesh {
using EspNowLink = RadioLink<esp_now::EspNow>;
} // namespace bricks::disnet::mesh
