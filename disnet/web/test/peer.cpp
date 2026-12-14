// Actual C++ StreamLink/Mesh peer over pipes, for browser wire interoperability tests.
#include "bricks/disnet/mesh.hpp"
#include "bricks/disnet/console_writer.hpp"
#include "bricks/disnet/stream_link.hpp"

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <iostream>
#include <thread>
#include <unistd.h>

using namespace bricks::disnet::mesh;
struct Pipes : ByteStream {
    bool connected = true;
    Pipes() {
        fcntl(STDIN_FILENO, F_SETFL, fcntl(STDIN_FILENO, F_GETFL) | O_NONBLOCK);
        fcntl(STDOUT_FILENO, F_SETFL, fcntl(STDOUT_FILENO, F_GETFL) | O_NONBLOCK);
    }

    State state() const override {
        return {connected, 1};
    }

    std::ptrdiff_t read(std::span<std::uint8_t> data) override {
        const auto n = ::read(STDIN_FILENO, data.data(), data.size());
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return 0;

        if (n <= 0) {
            connected = false;
            return -1;
        }

        return n;
    }

    std::ptrdiff_t write(std::span<const std::uint8_t> data) override {
        const auto n = ::write(STDOUT_FILENO, data.data(), data.size());
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return 0;

        return n;
    }

    void close() override {
        connected = false;
    }
};
void hex(std::span<const std::uint8_t> data) {
    constexpr char alphabet[] = "0123456789abcdef";
    for (auto b : data)
        std::cout << alphabet[b >> 4] << alphabet[b & 15];

    std::cout << '\n';
}

int main(int argc, char** argv) {
    const StationId self{{2, 0, 0, 0, 0, 2}};
    constexpr std::uint64_t boot = 0xfedcba9876543210ULL, nonce = 0xabcdef0123456789ULL;
    if (argc > 1 && std::string(argv[1]) == "--vectors") {
        const std::array<std::uint8_t, 3> payload{0x7d, 0x7e, 0};
        Packet p;
        p.domain = 7;
        p.id = {self, static_cast<std::uint16_t>(boot), 42};
        p.kind = Kind::Root;
        p.ttl = 10;
        p.priority = 4;
        p.payload = payload;
        std::array<std::uint8_t, datagram_bytes> wire{};
        hex(std::span(wire).first(*encode(p, wire)));
        const auto hello = stream::encode_hello(
            {.nonce = nonce, .station = self, .boot = boot, .domain = 7, .role = Role::Usb});
        hex(hello);
        std::array<std::uint8_t, stream::encoded_bytes> framed{};
        hex(std::span(framed).first(*stream::encode(stream::Kind::Hello, hello, framed)));
        return 0;
    }

    const auto role = argc > 1 ? static_cast<Role>(std::stoi(argv[1])) : Role::Usb;
    Pipes io;
    StreamLink link(io, {.self = self, .boot = boot, .domain = 7, .role = role, .console = true}, [] { return nonce; });
    std::array<Link*, 1> links{&link};
    Mesh mesh({.self = self, .boot = static_cast<std::uint16_t>(boot), .domain = 7}, links);
    ConsoleWriter console;
    const std::array<std::uint8_t, 5> log{'l', 'o', 'g', '\n', '~'};
    console.write(log, 0);
    const auto started = std::chrono::steady_clock::now();
    while (io.connected) {
        const auto now =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        link.poll(now);
        mesh.poll(now, [&](const Received& r) {
            const std::array<StationId, 1> back{r.id.origin};
            mesh.send({.kind = Kind::Flood, .ttl = 2, .targets = back}, r.payload);
            console.write(log, now);
        });
        if (now > 10000)
            return 2;

        console.poll(link, now);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
