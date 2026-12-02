#include "bricks/schwi.hpp"
#include "bricks/schwi/ns3_radio.hpp"

#include <ns3/config.h>
#include <ns3/adhoc-wifi-mac.h>
#include <ns3/boolean.h>
#include <ns3/constant-position-mobility-model.h>
#include <ns3/constant-rate-wifi-manager.h>
#include <ns3/double.h>
#include <ns3/frame-exchange-manager.h>
#include <ns3/interference-helper.h>
#include <ns3/nist-error-rate-model.h>
#include <ns3/node.h>
#include <ns3/node-list.h>
#include <ns3/packet.h>
#include <ns3/propagation-delay-model.h>
#include <ns3/propagation-loss-model.h>
#include <ns3/rng-seed-manager.h>
#include <ns3/queue-size.h>
#include <ns3/simulator.h>
#include <ns3/string.h>
#include <ns3/threshold-preamble-detection-model.h>
#include <ns3/txop.h>
#include <ns3/wifi-mac-helper.h>
#include <ns3/wifi-mac-queue.h>
#include <ns3/wifi-mac-header.h>
#include <ns3/wifi-mac-trailer.h>
#include <ns3/wifi-mpdu.h>
#include <ns3/wifi-net-device.h>
#include <ns3/wifi-phy-common.h>
#include <ns3/wifi-tx-vector.h>
#include <ns3/yans-wifi-channel.h>
#include <ns3/yans-wifi-phy.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace bricks::schwi;

void check(bool condition, const char* message) {
    if (!condition)
        throw std::runtime_error(message);
}

std::vector<std::byte> payload(std::size_t size, std::uint8_t salt = 0) {
    std::vector<std::byte> result(size);
    for (std::size_t i = 0; i < size; ++i)
        result[i] = static_cast<std::byte>((i * 73 + salt) & 255);
    return result;
}

struct Send {
    std::vector<std::byte> bytes;
};
struct Reception {
    DeviceHandle source;
    Simulation::TimePoint time;
    std::vector<std::byte> bytes;
    double rssi;
};
struct State {
    std::vector<Reception> received;
    bool reply = false;
};

auto node_class(Simulation& sim) {
    return sim.add_device_class([] { return State{}; },
                                on<Send>([](Context& ctx, State&, const Send& event) { ctx.broadcast(event.bytes); }),
                                on<PacketReceived>([](Context& ctx, State& state, const PacketReceived& packet) {
                                    state.received.push_back({packet.source, ctx.now(), packet.payload, packet.rssi});
                                    if (state.reply) {
                                        state.reply = false;
                                        ctx.broadcast({std::byte{99}});
                                    }
                                }));
}

struct WireFrame {
    ns3::WifiMacHeader header;
    std::vector<std::uint8_t> body;
    ns3::WifiTxVector tx;
    Simulation::TimePoint time;
};

class WireCapture {
  public:
    void connect() {
        check(ns3::Config::ConnectWithoutContextFailSafe(
                  "/NodeList/*/DeviceList/*/$ns3::WifiNetDevice/Phy/MonitorSnifferTx",
                  ns3::MakeCallback(&WireCapture::capture, this)),
              "could not connect to upstream on-air transmit trace");
    }
    std::vector<WireFrame> frames;

  private:
    void capture(ns3::Ptr<const ns3::Packet> original, std::uint16_t, ns3::WifiTxVector tx, ns3::MpduInfo,
                 std::uint16_t) {
        auto packet = original->Copy();
        ns3::WifiMacHeader header;
        check(packet->RemoveHeader(header) == 24, "unexpected ESP-NOW MAC header size");
        ns3::WifiMacTrailer trailer;
        check(packet->RemoveTrailer(trailer) == 4, "missing on-air FCS trailer");
        std::vector<std::uint8_t> bytes(packet->GetSize());
        packet->CopyData(bytes.data(), bytes.size());
        frames.push_back({header, std::move(bytes), tx,
                          Simulation::TimePoint{std::chrono::nanoseconds(ns3::Simulator::Now().GetNanoSeconds())}});
    }
};

// Original ns-3 MAC/PHY with only an application-level vendor-action consumer.
// Transmission uses unmodified Txop, FrameExchangeManager and channel access.
class ReferenceVendorMac final : public ns3::AdhocWifiMac {
  public:
    static ns3::TypeId GetTypeId() {
        static ns3::TypeId id = ns3::TypeId("schwi::test::ReferenceVendorMac")
                                    .SetParent<ns3::AdhocWifiMac>()
                                    .AddConstructor<ReferenceVendorMac>();
        return id;
    }
    std::function<void(ns3::Ptr<const ns3::WifiMpdu>)> action;

  private:
    void Receive(ns3::Ptr<const ns3::WifiMpdu> mpdu, std::uint8_t link) override {
        if (mpdu->GetHeader().IsAction()) {
            if (action)
                action(mpdu);
            return;
        }
        ns3::WifiMac::Receive(mpdu, link);
    }
};

struct MacResult {
    std::vector<WireFrame> frames;
    std::vector<Reception> receptions;
};

ns3::Mac48Address reference_address(unsigned index) {
    const std::array addresses{ns3::Mac48Address("02:00:00:00:00:00"), ns3::Mac48Address("02:00:00:00:00:01"),
                               ns3::Mac48Address("02:00:00:00:00:02")};
    return addresses.at(index);
}

MacResult upstream_mac_run(double separation, Simulation::Duration offset) {
    ns3::RngSeedManager::SetSeed(43);
    ns3::RngSeedManager::SetRun(1);
    auto channel = ns3::CreateObject<ns3::YansWifiChannel>();
    auto loss = ns3::CreateObject<ns3::FriisPropagationLossModel>();
    loss->SetFrequency(2412e6);
    channel->SetPropagationLossModel(loss);
    channel->SetPropagationDelayModel(ns3::CreateObject<ns3::ConstantSpeedPropagationDelayModel>());
    std::array<ns3::Ptr<ns3::Node>, 3> nodes;
    std::array<ns3::Ptr<ReferenceVendorMac>, 3> macs;
    const std::array positions{Position{-separation, 0}, Position{separation, 0}, Position{0, 0}};
    for (unsigned i = 0; i < nodes.size(); ++i) {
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
        phy->SetOperatingChannel(ns3::WifiPhy::ChannelTuple{1, 22, ns3::WIFI_PHY_BAND_2_4GHZ, 0});
        phy->ConfigureStandard(ns3::WIFI_STANDARD_80211b);
        phy->AssignStreams(i * 16);
        phy->Initialize();
        auto node = ns3::CreateObject<ns3::Node>();
        node->AggregateObject(mobility);
        auto device = ns3::CreateObject<ns3::WifiNetDevice>();
        node->AddDevice(device);
        device->SetStandard(ns3::WIFI_STANDARD_80211b);
        phy->SetDevice(device);
        device->SetPhy(phy);
        auto manager = ns3::CreateObject<ns3::ConstantRateWifiManager>();
        for (const char* attribute : {"DataMode", "ControlMode", "NonUnicastMode"})
            manager->SetAttribute(attribute, ns3::StringValue("DsssRate1Mbps"));
        manager->SetShortPreambleEnabled(false);
        device->SetRemoteStationManager(manager);
        ns3::WifiMacHelper helper;
        helper.SetType(ReferenceVendorMac::GetTypeId().GetName(), "QosSupported", ns3::BooleanValue(false));
        auto mac = ns3::DynamicCast<ReferenceVendorMac>(helper.Create(device, ns3::WIFI_STANDARD_80211b));
        mac->SetAddress(reference_address(i));
        mac->SetBssid(ns3::Mac48Address::GetBroadcast(), 0);
        mac->GetFrameExchangeManager()->SetAddress(reference_address(i));
        mac->GetFrameExchangeManager()->SetBssid(ns3::Mac48Address::GetBroadcast());
        manager->AddBasicMode(ns3::WifiMode("DsssRate1Mbps"));
        mac->GetTxop()->AssignStreams(i * 16 + 4);
        device->Initialize();
        nodes[i] = node;
        macs[i] = mac;
    }
    MacResult result;
    macs[2]->action = [&result](ns3::Ptr<const ns3::WifiMpdu> mpdu) {
        std::vector<std::uint8_t> body(mpdu->GetPacket()->GetSize());
        mpdu->GetPacket()->CopyData(body.data(), body.size());
        check(body.size() == 265 && body[0] == 127 && body[8] == 0xdd && body[14] == 2,
              "reference did not receive the submitted vendor action");
        std::vector<std::byte> bytes;
        for (std::size_t i = 15; i < body.size(); ++i)
            bytes.push_back(static_cast<std::byte>(body[i]));
        std::uint8_t address[6];
        mpdu->GetHeader().GetAddr2().CopyTo(address);
        result.receptions.push_back(
            {DeviceHandle{address[5]},
             Simulation::TimePoint{std::chrono::nanoseconds(ns3::Simulator::Now().GetNanoSeconds())}, std::move(bytes),
             0});
    };
    WireCapture capture;
    capture.connect();
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned source = 0; source < 2; ++source) {
            const auto time = 10ms + i * 20ms + (source ? offset : 0ns);
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(time).count();
            ns3::Simulator::Schedule(ns3::NanoSeconds(ns), [&, i, source] {
                // Independent byte fixture, not the production ESP-NOW encoder.
                std::vector<std::uint8_t> body{127, 0x18, 0xfe, 0x34, 1, 2, 3, 4, 0xdd, 255, 0x18, 0xfe, 0x34, 4, 2};
                for (auto byte : payload(250, static_cast<std::uint8_t>(2 * i + source)))
                    body.push_back(std::to_integer<std::uint8_t>(byte));
                ns3::WifiMacHeader header;
                header.SetType(ns3::WIFI_MAC_MGT_ACTION);
                header.SetAddr1(ns3::Mac48Address::GetBroadcast());
                header.SetAddr2(reference_address(source));
                header.SetAddr3(ns3::Mac48Address::GetBroadcast());
                header.SetDsNotFrom();
                header.SetDsNotTo();
                auto packet = ns3::Create<ns3::Packet>(body.data(), body.size());
                macs[source]->GetTxop()->Queue(ns3::Create<ns3::WifiMpdu>(packet, header));
            });
        }
    }
    ns3::Simulator::Run();
    result.frames = std::move(capture.frames);
    for (auto node : nodes)
        node->Dispose();
    ns3::Simulator::Destroy();
    return result;
}

MacResult integrated_mac_run(double separation, Simulation::Duration offset) {
    WireCapture capture;
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio()});
    auto nodes = node_class(sim);
    auto first = sim.add_device(nodes);
    auto second = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(first, {-separation, 0});
    sim.set_position(second, {separation, 0});
    sim.set_position(receiver, {0, 0});
    sim.run_until(Simulation::TimePoint{0ns});
    capture.connect();
    for (unsigned i = 0; i < 6; ++i) {
        sim.at(10ms + i * 20ms, first, Send{payload(250, 2 * i)});
        sim.at(10ms + i * 20ms + offset, second, Send{payload(250, 2 * i + 1)});
    }
    sim.run();
    return {std::move(capture.frames), sim.state<State>(receiver).received};
}

void test_upstream_mac_parity() {
    for (double separation : {10.0, 800.0}) {
        for (Simulation::Duration offset : {Simulation::Duration{0ns}, Simulation::Duration{100us}}) {
            const auto integrated = integrated_mac_run(separation, offset);
            const auto direct = upstream_mac_run(separation, offset);
            check(integrated.frames.size() == direct.frames.size(), "upstream MAC transmit count differs");
            for (std::size_t i = 0; i < direct.frames.size(); ++i) {
                const auto& a = integrated.frames[i];
                const auto& b = direct.frames[i];
                check(a.time == b.time && a.header.GetAddr2() == b.header.GetAddr2() &&
                          a.header.GetSequenceNumber() == b.header.GetSequenceNumber(),
                      "DCF transmission time, source, or sequence differs from upstream normal Run");
                auto body_a = a.body;
                auto body_b = b.body;
                // Vendor random bytes are application data and cannot affect DCF.
                std::fill(body_a.begin() + 4, body_a.begin() + 8, 0);
                std::fill(body_b.begin() + 4, body_b.begin() + 8, 0);
                check(body_a == body_b, "on-air action differs from independent upstream byte fixture");
            }
            check(integrated.receptions.size() == direct.receptions.size(), "upstream MAC delivery count differs");
            for (std::size_t i = 0; i < direct.receptions.size(); ++i)
                check(integrated.receptions[i].time == direct.receptions[i].time &&
                          integrated.receptions[i].source == direct.receptions[i].source &&
                          integrated.receptions[i].bytes == direct.receptions[i].bytes,
                      "upstream MAC delivery timestamp, source, or payload differs");
        }
    }
}

void check_wire(const WireFrame& frame, const std::vector<std::byte>& application, unsigned version) {
    check(frame.header.IsAction(), "ESP-NOW was transmitted as a data frame instead of a management action");
    check(!frame.header.IsFromDs() && !frame.header.IsToDs(), "ESP-NOW DS address flags must both be zero");
    check(frame.header.GetAddr1().IsBroadcast() && frame.header.GetAddr3().IsBroadcast(),
          "ESP-NOW broadcast addresses are incorrect");
    check(!frame.header.IsRetry() && frame.header.GetDuration().IsZero(),
          "broadcast ESP-NOW requested ACK reservation or was retried");
    check(frame.tx.GetMode().GetUniqueName() == "DsssRate1Mbps" &&
              frame.tx.GetPreambleType() == ns3::WIFI_PREAMBLE_LONG,
          "management action did not use the configured 1Mbps long-preamble PHY");
    const auto& body = frame.body;
    check(body.size() >= 15 && body[0] == 127 && body[1] == 0x18 && body[2] == 0xfe && body[3] == 0x34,
          "on-air vendor-specific action category or Espressif OUI is missing");
    std::vector<std::byte> decoded;
    std::size_t at = 8; // Category, OUI, and four random bytes.
    std::size_t elements = 0;
    while (at < body.size()) {
        check(at + 7 <= body.size() && body[at] == 0xdd, "missing vendor-specific information element");
        const std::size_t length = body[at + 1];
        check(length >= 5 && at + 2 + length <= body.size(), "incorrect vendor element length");
        check(body[at + 2] == 0x18 && body[at + 3] == 0xfe && body[at + 4] == 0x34 && body[at + 5] == 4,
              "vendor element OUI or ESP-NOW type is incorrect");
        check((body[at + 6] & 15) == version, "vendor element ESP-NOW version is incorrect");
        const bool more = at + 2 + length < body.size();
        check((body[at + 6] & 0x10) == ((version == 2 && more) ? 0x10 : 0),
              "ESP-NOW v2 continuation flag does not match the element sequence");
        if (version == 1)
            check(!more, "ESP-NOW v1 frame contains multiple vendor elements");
        for (std::size_t i = at + 7; i < at + 2 + length; ++i)
            decoded.push_back(static_cast<std::byte>(body[i]));
        at += 2 + length;
        ++elements;
    }
    check(decoded == application, "on-air ESP-NOW body differs from the application payload");
    check(elements == std::max<std::size_t>(1, (application.size() + 249) / 250),
          "ESP-NOW body has the wrong number of vendor elements");
}

void test_actual_wire_boundaries(EspNowVersion version, std::size_t maximum) {
    WireCapture capture;
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.esp_now_version = version})});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.run_until(Simulation::TimePoint{0ns});
    capture.connect();
    std::vector<std::vector<std::byte>> expected;
    for (const auto size : {std::size_t{0}, std::size_t{1}, std::size_t{250}, maximum}) {
        expected.push_back(payload(size));
        sim.at(10ms + 30ms * (expected.size() - 1), sender, Send{expected.back()});
    }
    sim.run();
    check(capture.frames.size() == expected.size(), "broadcast MAC produced extra ACKs/retries or lost queued frames");
    const auto& received = sim.state<State>(receiver).received;
    check(received.size() == expected.size(), "ESP-NOW boundary payload was not delivered");
    for (std::size_t i = 0; i < expected.size(); ++i) {
        check_wire(capture.frames[i], expected[i], static_cast<unsigned>(version));
        check(received[i].bytes == expected[i] && received[i].source == sender,
              "ESP-NOW receive path did not restore the original payload/source");
    }
    bool rejected = false;
    sim.at(1s, sender, Send{payload(maximum + 1)});
    try {
        sim.run();
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "ESP-NOW oversized payload was silently sent");
}

std::size_t contention_run(double separation) {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio()});
    auto nodes = node_class(sim);
    auto first = sim.add_device(nodes);
    auto second = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(first, {-separation, 0});
    sim.set_position(second, {separation, 0});
    sim.set_position(receiver, {0, 0});
    for (unsigned i = 0; i < 20; ++i) {
        sim.at(10ms + i * 20ms, first, Send{payload(250, 2 * i)});
        sim.at(10ms + i * 20ms + 100us, second, Send{payload(250, 2 * i + 1)});
    }
    sim.run();
    return sim.state<State>(receiver).received.size();
}

void test_carrier_sense_and_hidden_terminals() {
    const auto visible = contention_run(10);
    // At 2.4GHz/20dBm, 800m links to the sink exceed preamble sensitivity,
    // but the 1600m sender-to-sender link falls below it. Energy is also below CCA-ED.
    const auto hidden = contention_run(800);
    if (visible < 36 || hidden >= visible || hidden >= 32)
        std::cerr << "DCF contention validation: visible=" << visible << "/40 hidden=" << hidden << "/40\n";
    check(visible >= 36, "upstream DCF did not defer carrier-visible transmissions while the channel was busy");
    check(hidden < visible && hidden < 32, "hidden transmitters caused no additional collision loss");
}

void test_fifo_feedback_and_runtime_devices() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio()});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    DeviceHandle receiver;
    sim.set_position(sender, {0, 0});
    sim.at(10ms, sender, Send{payload(20, 1)});
    sim.at(10ms, [&](Simulation& current) {
        receiver = current.add_device(nodes);
        current.set_position(receiver, {1, 0});
    });
    sim.run_until(Simulation::TimePoint{10ms});
    check(sim.state<State>(receiver).received.empty(), "DCF frame arrived before access and airtime");
    sim.run();
    check(sim.state<State>(receiver).received.size() == 1, "runtime ESP-NOW receiver missed the transmission");
    for (unsigned i = 0; i < 5; ++i)
        sim.at(20ms, sender, Send{payload(20, i + 10)});
    sim.run();
    const auto& received = sim.state<State>(receiver).received;
    check(received.size() == 6, "MAC queue or feedback lost isolated broadcast frames");
    for (unsigned i = 0; i < 5; ++i)
        check(received[i + 1].bytes == payload(20, i + 10), "upstream MAC queue reordered broadcasts");
    sim.state<State>(receiver).reply = true;
    sim.at(40ms, sender, Send{payload(20, 42)});
    sim.run();
    const auto& responses = sim.state<State>(sender).received;
    check(responses.size() == 1 && responses[0].bytes == std::vector{std::byte{99}},
          "ESP-NOW receive-triggered response did not traverse MAC/PHY");
    sim.run_until(Simulation::TimePoint{1h});
    DeviceHandle late_receiver;
    sim.at(1h + 1s, sender, Send{payload(20, 99)});
    sim.at(1h + 1s, [&](Simulation& current) {
        current.set_position(receiver, {10, 0});
        late_receiver = current.add_device(nodes);
        current.set_position(late_receiver, {1, 0});
    });
    sim.run();
    check(received.size() == 8 && received.back().time > Simulation::TimePoint{1h + 1s},
          "ESP-NOW radio used a stale clock after an empty run_until horizon");
    check(std::abs((received.front().rssi - received.back().rssi) - 20) < 0.1,
          "ESP-NOW MAC transmission did not use updated device positions");
    check(sim.state<State>(late_receiver).received.size() == 1,
          "new MAC/PHY initialized against a stale clock after an empty horizon");
}

void test_upstream_mac_queue_overflow() {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio()});
    auto nodes = node_class(sim);
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.run_until(Simulation::TimePoint{0ns});
    check(ns3::NodeList::GetNNodes() == 2, "unexpected node count before MAC queue limit test");
    auto device = ns3::DynamicCast<ns3::WifiNetDevice>(ns3::NodeList::GetNode(0)->GetDevice(0));
    check(static_cast<bool>(device), "could not locate upstream sender device");
    device->GetMac()->GetTxop()->GetWifiMacQueue()->SetMaxSize(ns3::QueueSize("1p"));
    for (unsigned i = 0; i < 10; ++i)
        sim.at(10ms, sender, Send{payload(250, i)});
    sim.run();
    std::size_t queue_drops = 0;
    for (const auto& entry : sim.log()) {
        check(entry.kind != LogEntry::Kind::PacketQueueOverflow,
              "upstream MAC queue drops were confused with application processing overflow");
        if (entry.kind == LogEntry::Kind::PacketDropped && entry.target == receiver && std::isnan(entry.rssi))
            ++queue_drops;
    }
    const auto& received = sim.state<State>(receiver).received;
    if (queue_drops == 0 || queue_drops + received.size() != 10)
        std::cerr << "MAC queue validation: delivered=" << received.size() << "/10 dropped=" << queue_drops << "/10\n";
    check(queue_drops > 0 && queue_drops + received.size() == 10,
          "upstream MAC queue overflow did not account for all submitted broadcasts");
}
} // namespace

int main() {
    try {
        test_actual_wire_boundaries(EspNowVersion::V1, 250);
        test_actual_wire_boundaries(EspNowVersion::V2, 1470);
        test_carrier_sense_and_hidden_terminals();
        test_fifo_feedback_and_runtime_devices();
        test_upstream_mac_parity();
        test_upstream_mac_queue_overflow();
    } catch (const std::exception& error) {
        std::cerr << "ESP-NOW MAC/PHY validation failed: " << error.what() << '\n';
        return 1;
    }
}
