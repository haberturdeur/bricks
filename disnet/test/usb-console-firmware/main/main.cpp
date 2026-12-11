// Temporary bench fixture. No radio, NVS writes, or partition erasure.
#include "bricks/disnet/console_writer.hpp"
#include "bricks/disnet/mesh.hpp"
#include "driver/usb_serial_jtag.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cstdarg>
#include <cstdio>

using namespace bricks::disnet::mesh;
namespace {
ConsoleWriter console;
std::uint64_t now_ms() {
    return esp_timer_get_time() / 1000;
}

std::uint64_t nonce() {
    return (std::uint64_t{esp_random()} << 32) | esp_random();
}

int log_output(const char* format, va_list args) {
    std::array<char, 224> data{};
    const auto size = vsnprintf(data.data(), data.size(), format, args);
    if (size > 0)
        console.write({reinterpret_cast<const std::uint8_t*>(data.data()),
                       std::min(static_cast<std::size_t>(size), data.size() - 1)},
                      now_ms());

    return size;
}

class Usb final : public ByteStream {
  public:
    // Native USB stays usable even when the host closes a port. Session timeout handles that case.
    State state() const override {
        return {true, 1};
    }

    std::ptrdiff_t read(std::span<std::uint8_t> data) override {
        return usb_serial_jtag_read_bytes(data.data(), data.size(), 0);
    }

    std::ptrdiff_t write(std::span<const std::uint8_t> data) override {
        return usb_serial_jtag_write_bytes(data.data(), data.size(), 0);
    }

    void close() override {} // Console mode never requests physical closure.
};
} // namespace
extern "C" void app_main() {
    usb_serial_jtag_driver_config_t config{.tx_buffer_size = 4096, .rx_buffer_size = 2048};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&config));
    // Only ESP logging follows this point.
    esp_log_set_vprintf(log_output);
    StationId self;
    ESP_ERROR_CHECK(esp_read_mac(self.data(), ESP_MAC_WIFI_STA));
    const auto boot = nonce();
    static Usb usb;
    static StreamLink link(usb, {.self = self, .boot = boot, .domain = 7, .console = true}, nonce);
    std::array<Link*, 1> links{&link};
    static Mesh mesh({.self = self, .boot = boot, .domain = 7}, links);
    std::uint64_t next_log = 0;
    unsigned echoed = 0;
    while (true) {
        const auto now = now_ms();
        link.poll(now);
        mesh.poll(now, [&](const Received& received) {
            if (received.kind == ReceiveKind::Data &&
                mesh.send({.scope = Scope::LocalExchange, .target = received.id.origin}, received.payload) ==
                    SendResult::Queued)
                ++echoed;
        });
        if (now >= next_log) {
            ESP_LOGI("DISNET_BENCH", "up=%d echo=%u malformed=%llu timeout=%llu", link.state().up, echoed,
                     static_cast<unsigned long long>(link.malformed_records()),
                     static_cast<unsigned long long>(link.stats().timeout));
            next_log = now + 250;
        }

        console.poll(link, now);
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
