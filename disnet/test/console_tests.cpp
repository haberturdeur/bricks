#include "bricks/disnet/console_writer.hpp"

#include <cstdlib>
#include <deque>
#include <iostream>
#include <vector>

using namespace bricks::disnet::mesh;
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << '\n';
        std::abort();
    }
}

struct Pipe : ByteStream {
    State connection{true, 1};
    Pipe* peer = nullptr;
    std::deque<std::uint8_t> input;
    std::vector<std::uint8_t> output;
    std::size_t chunk = 1;
    State state() const override {
        return connection;
    }

    std::ptrdiff_t read(std::span<std::uint8_t> data) override {
        const auto size = std::min(data.size(), input.size());
        for (std::size_t i = 0; i < size; ++i) {
            data[i] = input.front();
            input.pop_front();
        }

        return size;
    }

    std::ptrdiff_t write(std::span<const std::uint8_t> data) override {
        const auto size = std::min(chunk, data.size());
        output.insert(output.end(), data.begin(), data.begin() + size);
        if (peer)
            peer->input.insert(peer->input.end(), data.begin(), data.begin() + size);

        return size;
    }

    void close() override {
        connection.connected = false;
        ++connection.generation;
    }
};
StationId id(unsigned n) {
    return {{2, 0, 0, 0, 0, static_cast<std::uint8_t>(n)}};
}

int main() {
    Pipe device, browser;
    device.peer = &browser;
    browser.peer = &device;
    std::uint64_t nonce = 100;
    StreamLink console(device, {.self = id(1), .boot = 1, .console = true}, [&] { return ++nonce; });
    ConsoleWriter writer;
    console.poll(0);
    console.poll(10000);
    require(device.output.empty() && device.state().connected, "idle console emits no Hello or timeout");
    const std::array<std::uint8_t, 4> log{'l', 'o', 'g', '\n'};
    writer.write(log, 10000);
    writer.poll(console, 10000);
    for (unsigned t = 10001; t < 10010; ++t)
        console.poll(t);

    require(device.output == std::vector<std::uint8_t>(log.begin(), log.end()), "plain logs before admission");
    device.output.clear();
    browser.input.clear();
    StreamLink client(browser, {.self = id(2), .boot = 2}, [&] { return ++nonce; });
    for (unsigned t = 10010; t < 10500; ++t) {
        client.poll(t);
        console.poll(t);
    }

    require(console.state().up && client.state().up, "passive console admits an initiating client");
    device.output.clear();
    writer.write(log, 10500);
    writer.poll(console, 10500);
    require(console.transmit(log, 10500) == TransmitResult::Busy, "partial log and mesh share one TX slot");
    for (unsigned t = 10500; t < 10600; ++t) {
        console.poll(t);
        client.poll(t);
    }

    stream::Decoder decoder;
    unsigned logs = 0;
    decoder.feed(device.output, [&](auto kind, auto body) {
        if (kind == stream::Kind::Log) {
            require(body.size() == 20 && std::equal(body.begin() + 16, body.end(), log.begin()),
                    "nonce-bound log frame");
            ++logs;
        }
    });
    require(logs == 1 && decoder.rejected == 0, "short writes never interleave log/frame bytes");
    // Older readers ignore the additive record kind without invalidating the session.
    require(client.state().up && client.stats().unknown == 1, "old receiver can ignore logs");
    console.poll(17000);
    require(!console.state().up && device.state().connected, "heartbeat expiry returns to console without closing USB");
    device.output.clear();
    writer.write(log, 17000);
    writer.poll(console, 17000);
    for (unsigned t = 17001; t < 17010; ++t)
        console.poll(t);

    require(device.output == std::vector<std::uint8_t>(log.begin(), log.end()), "plain logging resumes after expiry");
    std::array<std::uint8_t, 4096> flood{};
    const auto accepted = writer.write(flood, 18000);
    require(accepted == 8 * stream::log_bytes, "bounded task-to-owner log queue");
    require(writer.stats().dropped_bytes == flood.size() - accepted, "log flood drops are counted");
    writer.poll(console, 20000);
    require(writer.stats().expired_bytes == accepted, "old diagnostics expire");
    // Reset generation and resume with a new peer session; no application command handling is implied.
    browser.input.clear();
    device.input.clear();
    ++browser.connection.generation;
    for (unsigned t = 20000; t < 20500; ++t) {
        client.poll(t);
        console.poll(t);
    }

    require(console.state().up && client.state().up, "re-admission after returning to console");
}
