#include "bricks/schwi.hpp"
#include "bricks/schwi/ns3_radio.hpp"

#include <ns3/constant-position-mobility-model.h>
#include <ns3/double.h>
#include <ns3/interference-helper.h>
#include <ns3/mac48-address.h>
#include <ns3/nist-error-rate-model.h>
#include <ns3/packet.h>
#include <ns3/propagation-delay-model.h>
#include <ns3/propagation-loss-model.h>
#include <ns3/rng-seed-manager.h>
#include <ns3/simulator.h>
#include <ns3/threshold-preamble-detection-model.h>
#include <ns3/wifi-mac-header.h>
#include <ns3/wifi-psdu.h>
#include <ns3/yans-wifi-channel.h>
#include <ns3/yans-wifi-phy.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <utility>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace bricks::schwi;
static_assert(!std::is_move_constructible_v<Simulation>);

void check(bool condition, const char* message) {
    if (!condition)
        throw std::runtime_error(message);
}

struct Send {
    std::uint8_t id = 1;
    std::size_t size = 1000;
};

struct Received {
    std::uint8_t id;
    Simulation::Duration at;
    double rssi;
    std::size_t payload_size;
};

struct State {
    std::vector<Received> received;
    bool reply = false;
};

auto node_class(Simulation& sim) {
    return sim.add_device_class([] { return State{}; }, on<Send>([](Context& ctx, State&, const Send& event) {
                                    ctx.broadcast(std::vector<std::byte>(event.size, static_cast<std::byte>(event.id)));
                                }),
                                on<PacketReceived>([](Context& ctx, State& state, const PacketReceived& packet) {
                                    check(!packet.payload.empty(), "radio delivered an empty payload");
                                    state.received.push_back({std::to_integer<std::uint8_t>(packet.payload.front()),
                                                              ctx.now().time_since_epoch(), packet.rssi,
                                                              packet.payload.size()});
                                    if (state.reply) {
                                        state.reply = false;
                                        ctx.broadcast({std::byte{99}});
                                    }
                                }));
}

std::vector<Received> two_sender_run(Simulation::Duration offset, Position a, Position b) {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto first = sim.add_device(nodes);
    auto second = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(first, a);
    sim.set_position(second, b);
    sim.set_position(receiver, {0, 0});
    sim.at(10ms, first, Send{1});
    sim.at(10ms + offset, second, Send{2});
    sim.run();
    return sim.state<State>(receiver).received;
}

// This fixture runs the original ns-3 event loop directly. It shares no backend
// implementation or scheduler bridge, so parity covers the integration itself.
class UpstreamReference {
  public:
    std::vector<Received> run(Simulation::Duration offset, Position a, Position b) {
        ns3::RngSeedManager::SetSeed(43); // Schwi seed 42 maps to this valid ns-3 seed.
        ns3::RngSeedManager::SetRun(1);
        auto channel = ns3::CreateObject<ns3::YansWifiChannel>();
        auto loss = ns3::CreateObject<ns3::FriisPropagationLossModel>();
        loss->SetFrequency(2412e6);
        channel->SetPropagationLossModel(loss);
        channel->SetPropagationDelayModel(ns3::CreateObject<ns3::ConstantSpeedPropagationDelayModel>());
        const std::array positions{a, b, Position{0, 0}};
        for (std::size_t i = 0; i < m_phys.size(); ++i) {
            auto mobility = ns3::CreateObject<ns3::ConstantPositionMobilityModel>();
            mobility->SetPosition(ns3::Vector(positions[i].x, positions[i].y, 0));
            auto phy = ns3::CreateObject<ns3::YansWifiPhy>();
            phy->SetMobility(mobility);
            phy->SetChannel(channel);
            phy->SetInterferenceHelper(ns3::CreateObject<ns3::InterferenceHelper>());
            phy->SetErrorRateModel(ns3::CreateObject<ns3::NistErrorRateModel>());
            phy->SetPreambleDetectionModel(ns3::CreateObject<ns3::ThresholdPreambleDetectionModel>());
            phy->SetAttribute("TxPowerStart", ns3::DoubleValue(20));
            phy->SetAttribute("TxPowerEnd", ns3::DoubleValue(20));
            phy->SetAttribute("RxNoiseFigure", ns3::DoubleValue(7));
            phy->SetAttribute("RxSensitivity", ns3::DoubleValue(-101));
            phy->ConfigureStandard(ns3::WIFI_STANDARD_80211b);
            phy->SetOperatingChannel(ns3::WifiPhy::ChannelTuple{1, 22, ns3::WIFI_PHY_BAND_2_4GHZ, 0});
            phy->AssignStreams(static_cast<std::int64_t>(i) * 4);
            phy->Initialize();
            m_phys[i] = phy;
        }
        m_phys[2]->SetReceiveOkCallback(ns3::MakeCallback(&UpstreamReference::receive, this));
        ns3::Simulator::Schedule(ns3::MilliSeconds(10), &UpstreamReference::send, this, 0U);
        // Convert explicitly: chrono's common duration need not be nanoseconds.
        const auto second_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(10ms + offset).count();
        ns3::Simulator::Schedule(ns3::NanoSeconds(second_ns), &UpstreamReference::send, this, 1U);
        ns3::Simulator::Run();
        for (auto& phy : m_phys)
            phy->Dispose();
        ns3::Simulator::Destroy();
        return m_received;
    }

  private:
    void send(unsigned int index) {
        std::vector<std::uint8_t> bytes(1015, 0);
        std::fill_n(bytes.begin(), 1000, static_cast<std::uint8_t>(index + 1));
        auto packet = ns3::Create<ns3::Packet>(bytes.data(), bytes.size());
        ns3::WifiMacHeader header;
        header.SetType(ns3::WIFI_MAC_MGT_ACTION);
        header.SetAddr1(ns3::Mac48Address::GetBroadcast());
        header.SetAddr2(index == 0 ? ns3::Mac48Address("02:00:00:00:00:00") : ns3::Mac48Address("02:00:00:00:00:01"));
        header.SetAddr3(ns3::Mac48Address::GetBroadcast());
        ns3::WifiTxVector tx;
        tx.SetMode(ns3::WifiMode("DsssRate1Mbps"));
        tx.SetPreambleType(ns3::WIFI_PREAMBLE_LONG);
        tx.SetChannelWidth(22);
        tx.SetTxPowerLevel(0);
        m_phys[index]->Send(ns3::Create<ns3::WifiPsdu>(packet, header), tx);
    }
    void receive(ns3::Ptr<const ns3::WifiPsdu> psdu, ns3::RxSignalInfo signal, const ns3::WifiTxVector&,
                 const std::vector<bool>& status) {
        if (status.empty() || !status[0])
            return;
        std::uint8_t id = 0;
        psdu->GetPayload(0)->CopyData(&id, 1);
        m_received.push_back({id, std::chrono::nanoseconds(ns3::Simulator::Now().GetNanoSeconds()), signal.rssi,
                              psdu->GetPayload(0)->GetSize() - 15});
    }
    std::array<ns3::Ptr<ns3::YansWifiPhy>, 3> m_phys;
    std::vector<Received> m_received;
};

void test_upstream_parity() {
    struct Scenario {
        Simulation::Duration offset;
        Position first;
        Position second;
    };
    for (const Scenario scenario :
         {Scenario{15ms, {-10, 0}, {10, 0}}, Scenario{0ns, {-10, 0}, {10, 0}}, Scenario{1ms, {-10, 0}, {1, 0}},
          Scenario{1ms, {-1, 0}, {10, 0}}, Scenario{1ms, {-10, 0}, {6, 0}}}) {
        const auto integrated = two_sender_run(scenario.offset, scenario.first, scenario.second);
        const auto direct = UpstreamReference{}.run(scenario.offset, scenario.first, scenario.second);
        check(integrated.size() == direct.size(), "delivery count differs from unmodified upstream PHY");
        for (std::size_t i = 0; i < direct.size(); ++i)
            check(integrated[i].id == direct[i].id && integrated[i].at == direct[i].at &&
                      integrated[i].payload_size == direct[i].payload_size &&
                      std::abs(integrated[i].rssi - direct[i].rssi) < 1e-9,
                  "packet, timestamp, or RSSI differs from unmodified upstream PHY");
    }
}

void test_airtime_and_horizon() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.at(10ms, sender, Send{7});
    sim.run_until(Simulation::TimePoint{11ms});
    check(sim.state<State>(receiver).received.empty(), "frame delivered before its airtime elapsed");
    sim.run_until(Simulation::TimePoint{20ms});
    const auto& received = sim.state<State>(receiver).received;
    check(received.size() == 1 && received[0].id == 7, "isolated frame did not arrive");
    check(received[0].payload_size == 1000, "action-frame overhead leaked into application payload");
    check(received[0].at > 18ms && received[0].at < 20ms, "unexpected 1Mbps frame completion time");
    check(std::isfinite(received[0].rssi), "received RSSI is not finite");
    sim.run_until(Simulation::TimePoint{1h});
    sim.at(1h + 1s, sender, Send{8, 10});
    sim.run();
    check(received.size() == 2 && received[1].id == 8 && received[1].at > 1h + 1s,
          "transmission after a large empty horizon used a stale ns-3 clock");
}

void test_collisions_and_interference() {
    auto spaced = two_sender_run(15ms, {-10, 0}, {10, 0});
    check(spaced.size() == 2, "spaced isolated transmissions did not both arrive");
    auto simultaneous = two_sender_run(0ns, {-10, 0}, {10, 0});
    check(simultaneous.size() < spaced.size(), "equal-power overlapping frames caused no collision loss");

    // At 1 Mbps the DSSS processing gain can tolerate an equal-power interferer.
    // A substantially stronger signal arriving during the payload must matter.
    auto strong = two_sender_run(1ms, {-10, 0}, {1, 0});
    for (const auto& packet : strong)
        check(packet.id != 1, "strong mid-payload interference did not corrupt the original frame");
    auto weak = two_sender_run(1ms, {-1, 0}, {10, 0});
    bool first_survived = false;
    for (const auto& packet : weak)
        first_survived |= packet.id == 1;
    check(first_survived, "weak overlap destroyed the stronger frame unconditionally");
}

void test_local_serialization_and_feedback() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.at(10ms, sender, Send{1});
    sim.at(10ms, sender, Send{2});
    // The second FIFO entry begins precisely here for a 1000-byte payload,
    // 15-byte action overhead, 24-byte MAC header, 4-byte FCS, long DSSS preamble.
    // Application movement at that timestamp must precede the deferred TX.
    sim.at(18536000ns, [receiver](Simulation& current) { current.set_position(receiver, {10, 0}); });
    sim.run();
    const auto& packets = sim.state<State>(receiver).received;
    check(packets.size() == 2, "same-device broadcasts were not serialized");
    check(packets[0].id == 1 && packets[1].id == 2, "same-device transmit FIFO reordered packets");
    check(packets[1].at - packets[0].at > 8ms, "same-device frames overlapped");
    check(std::abs((packets[0].rssi - packets[1].rssi) - 20.0) < 0.1,
          "movement at deferred transmit time was not visible to the radio");
    sim.state<State>(receiver).reply = true;
    sim.at(40ms, sender, Send{3});
    sim.run();
    const auto& response = sim.state<State>(sender).received;
    check(response.size() == 1 && response[0].id == 99, "receive-triggered broadcast did not feed back");
    check(response[0].payload_size == 1, "small payload was changed by action-frame framing");
}

void test_movement_and_processing() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.set_packet_processing_config(receiver, {.arrival_to_start_delay = 3ms});
    sim.at(10ms, sender, Send{1, 10});
    sim.at(20ms, [receiver](Simulation& current) { current.set_position(receiver, {10, 0}); });
    sim.at(30ms, sender, Send{2, 10});
    sim.run();
    const auto& received = sim.state<State>(receiver).received;
    check(received.size() == 2, "movement or processing queue lost isolated packets");
    check(received[0].at > 13ms && received[0].at < 14ms, "processing delay did not start after PHY reception");
    check(std::abs((received[0].rssi - received[1].rssi) - 20.0) < 0.1,
          "receiver movement was not reflected in Friis RSSI");
}

void test_dynamic_placement_at_transmit_time() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    DeviceHandle receiver;
    sim.set_position(sender, {0, 0});
    sim.at(10ms, sender, Send{1});
    sim.at(10ms, [&](Simulation& current) {
        receiver = current.add_device(nodes);
        current.set_position(receiver, {1, 0});
    });
    sim.run();
    check(sim.state<State>(receiver).received.size() == 1,
          "receiver positioned at TX timestamp missed the later radio dispatch");
}

void test_integrated_movement_during_tx_fifo() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.register_movement_callback(
        nodes, [receiver](Simulation&, DeviceHandle device, Simulation::Duration, std::any&) -> Position {
            return device == receiver ? Position{1000, 0} : Position{};
        });
    sim.at(10ms, sender, Send{1});
    sim.at(10ms, sender, Send{2});
    sim.run_for(30ms, 30ms);
    const auto& received = sim.state<State>(receiver).received;
    check(received.size() == 2, "integrated movement lost queued isolated frames");
    const double expected_delta = 20 * std::log10(19.536 / 11.0);
    check(std::abs((received[0].rssi - received[1].rssi) - expected_delta) < 0.01,
          "radio FIFO transmission did not use movement integrated to that event time");
}

void test_replay_and_ownership() {
    auto first = two_sender_run(15ms, {-10, 0}, {10, 0});
    auto second = two_sender_run(15ms, {-10, 0}, {10, 0});
    check(first.size() == second.size(), "seeded sequential simulations changed delivery count");
    for (std::size_t i = 0; i < first.size(); ++i)
        check(first[i].id == second[i].id && first[i].at == second[i].at && first[i].rssi == second[i].rssi,
              "seeded sequential simulations changed radio outcomes");
    Simulation owner({.radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    bool rejected = false;
    try {
        Simulation conflicting({.radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    } catch (const std::exception&) {
        rejected = true;
    }
    check(rejected, "multiple owners of the process-global ns-3 simulator were accepted");
}

void test_external_engine_is_preserved() {
    int destroyed = 0;
    ns3::Simulator::ScheduleDestroy([&destroyed] { ++destroyed; });
    bool rejected = false;
    try {
        Simulation conflicting({.radio_backend_factory = ns3_radio({.mode = Ns3RadioMode::PhyOnly})});
    } catch (const std::exception&) {
        rejected = true;
    }
    check(rejected, "an external ns-3 engine with destroy events was accepted");
    check(destroyed == 0, "rejecting an external engine destroyed its events");
    ns3::Simulator::Destroy();
    check(destroyed == 1, "external destroy event was lost");
}

// Log-distance loss from the 1 m free-space reference shortens the reach, and
// Nakagami fading turns its edge into a margin that seeded runs repeat.
void test_path_loss_and_fading() {
    const auto heard = [](Ns3RadioConfig config, double distance, int frames) {
        Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio(config)});
        auto nodes = node_class(sim);
        auto sender = sim.add_device(nodes);
        auto near = sim.add_device(nodes);
        auto far = sim.add_device(nodes);
        sim.set_position(sender, {0, 0});
        sim.set_position(near, {0, 1});
        sim.set_position(far, {distance, 0});
        for (int i = 0; i < frames; ++i)
            sim.at(10ms + i * 20ms, sender, Send{1, 150});
        sim.run();
        return std::pair{sim.state<State>(near).received, sim.state<State>(far).received};
    };

    const Ns3RadioConfig free_space{.mode = Ns3RadioMode::PhyOnly, .tx_power_dbm = 20.0};
    auto log_distance = free_space;
    log_distance.path_loss_exponent = 5.5;
    const auto [friis_near, friis_far] = heard(free_space, 20.0, 1);
    const auto [log_near, log_far] = heard(log_distance, 20.0, 1);
    check(friis_near.size() == 1 && log_near.size() == 1, "a frame at 1 m did not arrive");
    check(std::abs(friis_near[0].rssi - log_near[0].rssi) < 0.01, "log-distance loss at 1 m is not free space's");
    check(friis_far.size() == 1, "free space did not reach 20 m at 20 dBm");
    check(log_far.empty(), "exponent 5.5 reached 20 m at 20 dBm");

    const auto four = heard(log_distance, 4.0, 1).second;
    check(four.size() == 1, "exponent 5.5 did not reach 4 m");
    check(std::abs((log_near[0].rssi - four[0].rssi) - 5.5 * 10.0 * std::log10(4.0)) < 0.01,
          "log-distance loss from 1 m to 4 m is not 10 n log10(4)");

    auto faded = log_distance;
    faded.fading_m = 1.0;
    const auto first = heard(faded, 10.0, 100).second.size();
    const auto again = heard(faded, 10.0, 100).second.size();
    check(first > 0 && first < 100, "Rayleigh fading at the reach's edge did not lose some frames and keep others");
    check(first == again, "seeded fading changed between runs");

    for (const auto& bad : {Ns3RadioConfig{.path_loss_exponent = 0.0}, Ns3RadioConfig{.fading_m = 0.1}}) {
        bool rejected = false;
        try {
            (void)ns3_radio(bad);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected, "an invalid path loss or fading was accepted");
    }
}
} // namespace

int main() {
    try {
        test_airtime_and_horizon();
        test_collisions_and_interference();
        test_local_serialization_and_feedback();
        test_movement_and_processing();
        test_dynamic_placement_at_transmit_time();
        test_integrated_movement_during_tx_fifo();
        test_replay_and_ownership();
        test_upstream_parity();
        test_external_engine_is_preserved();
        test_path_loss_and_fading();
    } catch (const std::exception& error) {
        std::cerr << "ns-3 radio validation failed: " << error.what() << '\n';
        return 1;
    }
}
