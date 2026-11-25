#include <bricks/schwi.hpp>

#include <iostream>

using namespace bricks::schwi;
using namespace std::chrono_literals;

struct ReceiverState { std::size_t processed = 0; };

int main() {
    Simulation sim;
    auto receiver_class = sim.add_device_class([] { return ReceiverState{}; },
        on<PacketReceived>([](Context& ctx, ReceiverState& state, const PacketReceived& packet) {
            ++state.processed;
            std::cout << "started sequence " << std::to_integer<int>(packet.payload.front())
                      << " at " << std::chrono::duration_cast<std::chrono::milliseconds>(ctx.now().time_since_epoch()).count()
                      << " ms\n";
        }));
    const auto receiver = sim.add_device(receiver_class);
    sim.set_packet_processing_config(receiver, {
        .arrival_to_start_delay = 2ms,
        .service_time = 5ms,
        .capacity = 2,
    });
    for (int sequence = 1; sequence <= 3; ++sequence) {
        sim.at(std::chrono::milliseconds{sequence - 1}, receiver,
               PacketReceived{.source = {}, .rssi = -40.0, .payload = {std::byte(sequence)}});
    }
    sim.run();
    std::cout << "processed " << sim.state(receiver).processed << " of 3 packets; "
              << "one overflowed the two-packet capacity\n";
}
