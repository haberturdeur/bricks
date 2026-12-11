#include "bricks/schwi/ns3_radio.hpp"

#include <ns3/constant-position-mobility-model.h>

#include <cmath>
#include <ns3/adhoc-wifi-mac.h>
#include <ns3/boolean.h>
#include <ns3/constant-rate-wifi-manager.h>
#include <ns3/default-simulator-impl.h>
#include <ns3/double.h>
#include <ns3/global-value.h>
#include <ns3/interference-helper.h>
#include <ns3/frame-exchange-manager.h>
#include <ns3/mac48-address.h>
#include <ns3/map-scheduler.h>
#include <ns3/nist-error-rate-model.h>
#include <ns3/node.h>
#include <ns3/object-factory.h>
#include <ns3/packet.h>
#include <ns3/phy-entity.h>
#include <ns3/propagation-delay-model.h>
#include <ns3/propagation-loss-model.h>
#include <ns3/rng-seed-manager.h>
#include <ns3/random-variable-stream.h>
#include <ns3/simulator.h>
#include <ns3/string.h>
#include <ns3/threshold-preamble-detection-model.h>
#include <ns3/wifi-mac-header.h>
#include <ns3/wifi-mac-helper.h>
#include <ns3/wifi-mpdu.h>
#include <ns3/wifi-net-device.h>
#include <ns3/wifi-psdu.h>
#include <ns3/yans-wifi-channel.h>
#include <ns3/yans-wifi-phy.h>
#include <ns3/txop.h>

#include <atomic>
#include <deque>
#include <limits>
#include <map>

namespace bricks::schwi {
namespace {

// Keep ns-3's event execution, reference counting, and cancellation unchanged.
// Stop is observed by Run() after this one event has finished executing.
class SteppingSimulator final : public ns3::DefaultSimulatorImpl {
  public:
    static ns3::TypeId GetTypeId() {
        static ns3::TypeId id = ns3::TypeId("bricks::schwi::SteppingSimulator")
                                    .SetParent<ns3::DefaultSimulatorImpl>()
                                    .AddConstructor<SteppingSimulator>();
        return id;
    }
    void PreEventHook(const ns3::EventId&) override {
        Stop();
    }
};

class ObservedScheduler final : public ns3::MapScheduler {
  public:
    static ns3::TypeId GetTypeId() {
        static ns3::TypeId id = ns3::TypeId("bricks::schwi::ObservedScheduler")
                                    .SetParent<ns3::MapScheduler>()
                                    .AddConstructor<ObservedScheduler>();
        return id;
    }
    ObservedScheduler() {
        instance = this;
    }
    ~ObservedScheduler() override {
        if (instance == this)
            instance = nullptr;
    }
    static inline ObservedScheduler* instance = nullptr;
};

std::atomic_bool backend_in_use = false;

// Only the application-specific management action is handled here. Upstream
// Txop, channel access, frame exchange, and PHY implementations remain intact.
class EspNowWifiMac final : public ns3::AdhocWifiMac {
  public:
    static ns3::TypeId GetTypeId() {
        static ns3::TypeId id =
            ns3::TypeId("bricks::schwi::EspNowWifiMac").SetParent<ns3::AdhocWifiMac>().AddConstructor<EspNowWifiMac>();
        return id;
    }
    std::function<void(ns3::Ptr<const ns3::WifiMpdu>)> on_action;

  private:
    void Receive(ns3::Ptr<const ns3::WifiMpdu> mpdu, std::uint8_t link) override {
        const auto& header = mpdu->GetHeader();
        if (header.IsAction() && header.GetAddr1().IsBroadcast()) {
            if (on_action)
                on_action(mpdu);
            return;
        }
        ns3::WifiMac::Receive(mpdu, link);
    }
};

class Ns3Radio final : public RadioBackend {
    struct Radio {
        ns3::Ptr<ns3::YansWifiPhy> phy;
        ns3::Ptr<ns3::ConstantPositionMobilityModel> mobility;
        ns3::Ptr<ns3::Node> node;
        ns3::Ptr<ns3::WifiNetDevice> device;
        ns3::Ptr<EspNowWifiMac> mac;
        ns3::Ptr<ns3::UniformRandomVariable> esp_random;
        bool mac_setup_scheduled = false;
        std::optional<std::uint64_t> enqueuing_uid;
        bool enqueue_drop_reported = false;
        std::deque<std::vector<std::byte>> queue;
    };
    using ReceptionKey = std::pair<std::size_t, std::uint64_t>;

  public:
    explicit Ns3Radio(Ns3RadioConfig config) : m_config(config) {}

    ~Ns3Radio() override {
        if (!m_owned)
            return;
        for (auto& [id, radio] : m_radios) {
            if (radio.device)
                radio.device->Dispose();
            if (radio.phy)
                radio.phy->Dispose();
        }
        m_radios.clear();
        ns3::Simulator::Destroy();
        ns3::RngSeedManager::SetSeed(m_old_seed);
        ns3::RngSeedManager::SetRun(m_old_run);
        backend_in_use = false;
    }

    void initialize(std::uint64_t seed, std::function<void(RadioOutcome)> report) override {
        if (m_owned)
            throw std::logic_error("ns-3 radio is already initialized");
        if (ns3::Time::GetResolution() != ns3::Time::NS)
            throw std::logic_error("ns-3 radio requires nanosecond time resolution");
        if (backend_in_use.exchange(true))
            throw std::logic_error("only one ns-3 radio backend may be alive per process");
        // GetImplementation creates our engine only if no engine exists. A
        // pre-existing engine is detected without running or destroying it,
        // even if its only registered work is a ScheduleDestroy callback.
        ns3::StringValue old_implementation;
        ns3::GlobalValue::GetValueByName("SimulatorImplementationType", old_implementation);
        ns3::GlobalValue::Bind("SimulatorImplementationType",
                               ns3::StringValue(SteppingSimulator::GetTypeId().GetName()));
        const auto implementation = ns3::Simulator::GetImplementation();
        ns3::GlobalValue::Bind("SimulatorImplementationType", old_implementation);
        if (!ns3::DynamicCast<SteppingSimulator>(implementation)) {
            backend_in_use = false;
            throw std::logic_error("ns-3 radio requires exclusive ownership of the ns-3 simulator");
        }
        m_old_seed = ns3::RngSeedManager::GetSeed();
        m_old_run = ns3::RngSeedManager::GetRun();
        m_owned = true;
        ns3::RngSeedManager::SetSeed(static_cast<std::uint32_t>(seed % 4294967086ULL) + 1);
        ns3::RngSeedManager::SetRun(m_config.rng_run);
        ns3::ObjectFactory scheduler;
        scheduler.SetTypeId(ObservedScheduler::GetTypeId());
        ns3::Simulator::SetScheduler(scheduler);
        m_scheduler = ObservedScheduler::instance;
        m_report = std::move(report);

        m_channel = ns3::CreateObject<ns3::YansWifiChannel>();
        const double frequency = (2412.0 + 5.0 * (m_config.channel - 1)) * 1e6;
        ns3::Ptr<ns3::PropagationLossModel> loss;

        if (m_config.path_loss_exponent) {
            // Free-space loss at the 1 m reference: 20 log10(4 pi f / c).
            constexpr double pi = 3.14159265358979323846;
            const double reference = 20.0 * std::log10(4.0 * pi * frequency / 299'792'458.0);
            auto distance = ns3::CreateObject<ns3::LogDistancePropagationLossModel>();
            distance->SetAttribute("Exponent", ns3::DoubleValue(*m_config.path_loss_exponent));
            distance->SetAttribute("ReferenceDistance", ns3::DoubleValue(1.0));
            distance->SetAttribute("ReferenceLoss", ns3::DoubleValue(reference));
            loss = distance;
        } else {
            auto friis = ns3::CreateObject<ns3::FriisPropagationLossModel>();
            friis->SetFrequency(frequency);
            loss = friis;
        }

        if (m_config.fading_m) {
            auto fading = ns3::CreateObject<ns3::NakagamiPropagationLossModel>();

            for (const char* m : {"m0", "m1", "m2"})
                fading->SetAttribute(m, ns3::DoubleValue(*m_config.fading_m));

            fading->AssignStreams(0);
            loss->SetNext(fading);
        }

        m_channel->SetPropagationLossModel(loss);
        m_channel->SetPropagationDelayModel(ns3::CreateObject<ns3::ConstantSpeedPropagationDelayModel>());
        m_tx_vector.SetMode(ns3::WifiMode("DsssRate1Mbps"));
        m_tx_vector.SetPreambleType(ns3::WIFI_PREAMBLE_LONG);
        m_tx_vector.SetChannelWidth(ns3::MHz_u{22});
        m_tx_vector.SetTxPowerLevel(0);
    }

    void set_position(TimePoint time, DeviceHandle device, Position position) override {
        if (!std::isfinite(position.x) || !std::isfinite(position.y))
            throw std::invalid_argument("ns-3 radio positions must be finite metres");
        if (time < TimePoint{std::chrono::nanoseconds(ns3::Simulator::Now().GetNanoSeconds())})
            throw std::invalid_argument("cannot update ns-3 radio positions in the past");
        // Schwi has drained all earlier radio events. Fresh idle PHY setup and
        // ConstantPositionMobilityModel updates schedule no ns-3 work, so both
        // new and existing radios are visible before any pending TX at T.
        auto& radio = get_radio(device);
        radio.mobility->SetPosition(ns3::Vector(position.x, position.y, 0));
        if (m_config.mode == Ns3RadioMode::EspNow && !radio.mac_setup_scheduled) {
            radio.mac_setup_scheduled = true;
            // Node and MAC initialization may schedule ns-3 work. Run it at
            // host time while making the PHY visible synchronously above.
            schedule(time, [this, device] { ensure_mac(device); });
        }
    }

    void transmit(TimePoint time, DeviceHandle source, std::vector<std::byte> payload) override {
        if (m_config.mode == Ns3RadioMode::EspNow) {
            const auto maximum = m_config.esp_now_version == EspNowVersion::V1 ? 250u : 1470u;
            if (payload.size() > maximum)
                throw std::invalid_argument("ESP-NOW payload exceeds the selected version's limit");
        } else if (payload.size() > 2304 - m_config.frame_overhead_bytes) {
            throw std::invalid_argument("ns-3 radio action body exceeds 2304 bytes");
        }
        schedule(time, [this, source, payload = std::move(payload)]() mutable {
            if (m_config.mode == Ns3RadioMode::EspNow) {
                send_esp_now(source, std::move(payload));
                return;
            }
            auto& radio = m_radios.at(source.value);
            radio.queue.push_back(std::move(payload));
            if (radio.queue.size() == 1)
                send(source);
        });
    }

    std::optional<TimePoint> next_event_time() const override {
        if (!m_scheduler || m_scheduler->IsEmpty())
            return std::nullopt;
        return TimePoint{std::chrono::nanoseconds(m_scheduler->PeekNext().key.m_ts)};
    }

    void dispatch_next() override {
        if (!next_event_time())
            throw std::logic_error("ns-3 radio has no pending event");
        ns3::Simulator::Run();
    }

    std::string_view name() const override {
        if (m_config.mode == Ns3RadioMode::PhyOnly)
            return "ns-3.44/yans-802.11b-1Mbps";
        return m_config.esp_now_version == EspNowVersion::V1 ? "ns-3.44/esp-now-v1/dcf-802.11b-1Mbps"
                                                             : "ns-3.44/esp-now-v2/dcf-802.11b-1Mbps";
    }

  private:
    template <class Action> void schedule(TimePoint time, Action action) {
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
        if (ns < ns3::Simulator::Now().GetNanoSeconds())
            throw std::invalid_argument("cannot schedule ns-3 radio work in the past");
        ns3::Simulator::Schedule(ns3::NanoSeconds(ns) - ns3::Simulator::Now(), std::move(action));
    }

    Radio& get_radio(DeviceHandle device) {
        if (device.value >= 0xffffff)
            throw std::invalid_argument("ns-3 radio supports fewer than 2^24 devices");
        auto [it, inserted] = m_radios.try_emplace(device.value);
        if (!inserted)
            return it->second;
        auto& radio = it->second;
        radio.mobility = ns3::CreateObject<ns3::ConstantPositionMobilityModel>();
        radio.phy = ns3::CreateObject<ns3::YansWifiPhy>();
        radio.phy->SetInterferenceHelper(ns3::CreateObject<ns3::InterferenceHelper>());
        radio.phy->SetErrorRateModel(ns3::CreateObject<ns3::NistErrorRateModel>());
        radio.phy->SetPreambleDetectionModel(ns3::CreateObject<ns3::ThresholdPreambleDetectionModel>());
        radio.phy->SetAttribute("TxPowerStart", ns3::DoubleValue(m_config.tx_power_dbm));
        radio.phy->SetAttribute("TxPowerEnd", ns3::DoubleValue(m_config.tx_power_dbm));
        radio.phy->SetAttribute("RxNoiseFigure", ns3::DoubleValue(m_config.rx_noise_figure_db));
        radio.phy->SetAttribute("RxSensitivity", ns3::DoubleValue(m_config.rx_sensitivity_dbm));
        radio.phy->SetMobility(radio.mobility);
        radio.phy->SetChannel(m_channel);
        radio.phy->SetOperatingChannel(
            ns3::WifiPhy::ChannelTuple{m_config.channel, ns3::MHz_u{22}, ns3::WIFI_PHY_BAND_2_4GHZ, 0});
        radio.phy->ConfigureStandard(ns3::WIFI_STANDARD_80211b);
        const auto stream = static_cast<std::int64_t>(device.value) * (m_config.mode == Ns3RadioMode::EspNow ? 16 : 4);
        radio.phy->AssignStreams(stream);
        if (m_config.mode == Ns3RadioMode::PhyOnly)
            radio.phy->SetReceiveOkCallback(ns3::MakeCallback(&Ns3Radio::receive, this).Bind(device));
        radio.phy->TraceConnectWithoutContext("SignalArrival",
                                              ns3::MakeCallback(&Ns3Radio::signal_arrival, this).Bind(device));
        radio.phy->Initialize();
        return radio;
    }

    void ensure_mac(DeviceHandle device) {
        auto& radio = m_radios.at(device.value);
        if (radio.mac)
            return;
        radio.node = ns3::CreateObject<ns3::Node>();
        radio.node->AggregateObject(radio.mobility);
        radio.device = ns3::CreateObject<ns3::WifiNetDevice>();
        radio.node->AddDevice(radio.device);
        radio.device->SetStandard(ns3::WIFI_STANDARD_80211b);
        radio.phy->SetDevice(radio.device);
        radio.device->SetPhy(radio.phy);
        auto manager = ns3::CreateObject<ns3::ConstantRateWifiManager>();
        manager->SetAttribute("DataMode", ns3::StringValue("DsssRate1Mbps"));
        manager->SetAttribute("ControlMode", ns3::StringValue("DsssRate1Mbps"));
        manager->SetAttribute("NonUnicastMode", ns3::StringValue("DsssRate1Mbps"));
        manager->SetShortPreambleEnabled(false);
        radio.device->SetRemoteStationManager(manager);
        ns3::WifiMacHelper helper;
        helper.SetType(EspNowWifiMac::GetTypeId().GetName(), "QosSupported", ns3::BooleanValue(false));
        radio.mac = ns3::DynamicCast<EspNowWifiMac>(helper.Create(radio.device, ns3::WIFI_STANDARD_80211b));
        radio.mac->SetAddress(address(device));
        radio.mac->SetBssid(ns3::Mac48Address::GetBroadcast(), 0);
        radio.mac->GetFrameExchangeManager()->SetAddress(address(device));
        radio.mac->GetFrameExchangeManager()->SetBssid(ns3::Mac48Address::GetBroadcast());
        manager->AddBasicMode(ns3::WifiMode("DsssRate1Mbps"));
        radio.mac->GetTxop()->AssignStreams(static_cast<std::int64_t>(device.value) * 16 + 4);
        radio.esp_random = ns3::CreateObject<ns3::UniformRandomVariable>();
        radio.esp_random->SetStream(static_cast<std::int64_t>(device.value) * 16 + 8);
        radio.mac->on_action = [this, device](ns3::Ptr<const ns3::WifiMpdu> mpdu) {
            const auto decoded = decode_packet(mpdu->GetPacket());
            if (!decoded)
                return;
            report_received(device, mpdu->GetPacket()->GetUid());
        };
        radio.mac->TraceConnectWithoutContext("DroppedMpdu", ns3::MakeCallback(&Ns3Radio::mac_drop, this).Bind(device));
        // The scheduled Node/NetDevice Initialize calls are idempotent. Explicit
        // initialization here lets an already queued same-time TX use the stack.
        radio.device->Initialize();
    }

    static std::optional<detail::EspNowFrame> decode_packet(ns3::Ptr<const ns3::Packet> packet) {
        std::vector<std::byte> bytes(packet->GetSize());
        packet->CopyData(reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size());
        return detail::decode_esp_now(bytes);
    }

    void send_esp_now(DeviceHandle source, std::vector<std::byte> payload) {
        ensure_mac(source);
        auto& radio = m_radios.at(source.value);
        auto body =
            detail::encode_esp_now(payload, m_config.esp_now_version, radio.esp_random->GetInteger(0, 0xffffffff));
        auto packet = ns3::Create<ns3::Packet>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
        ns3::WifiMacHeader header;
        header.SetType(ns3::WIFI_MAC_MGT_ACTION);
        header.SetAddr1(ns3::Mac48Address::GetBroadcast());
        header.SetAddr2(address(source));
        header.SetAddr3(ns3::Mac48Address::GetBroadcast());
        header.SetDsNotFrom();
        header.SetDsNotTo();
        auto mpdu = ns3::Create<ns3::WifiMpdu>(packet, header);
        radio.enqueuing_uid = packet->GetUid();
        radio.enqueue_drop_reported = false;
        struct EnqueueReportScope {
            Radio& radio;
            ~EnqueueReportScope() {
                radio.enqueuing_uid.reset();
            }
        } scope{radio};
        radio.mac->GetTxop()->Queue(mpdu);
        // In ns-3.44 the queue scheduler may reject this incoming MPDU without
        // emitting DropBeforeEnqueue; Txop::Queue ignores that return value.
        // Access is scheduled after Queue returns, so an accepted MPDU is still
        // queued here. Observe rejection without altering the upstream policy.
        if (!mpdu->IsQueued() && !radio.enqueue_drop_reported)
            mac_drop(source, ns3::WIFI_MAC_DROP_FAILED_ENQUEUE, mpdu);
    }

    void mac_drop(DeviceHandle source, ns3::WifiMacDropReason, ns3::Ptr<const ns3::WifiMpdu> mpdu) {
        auto& sender = m_radios.at(source.value);
        if (sender.enqueuing_uid == mpdu->GetPacket()->GetUid()) {
            if (sender.enqueue_drop_reported)
                return;
            sender.enqueue_drop_reported = true;
        }
        const auto decoded = decode_packet(mpdu->GetPacket());
        if (!decoded)
            return;
        for (const auto& [index, radio] : m_radios) {
            if (index == source.value)
                continue;
            m_report(RadioOutcome{.source = source,
                                  .target = DeviceHandle{index},
                                  .rssi = std::numeric_limits<double>::quiet_NaN(),
                                  .payload = decoded->payload,
                                  .received = false});
        }
    }

    static ns3::Mac48Address address(DeviceHandle device) {
        std::uint8_t bytes[6]{2,
                              0,
                              0,
                              static_cast<std::uint8_t>(device.value >> 16),
                              static_cast<std::uint8_t>(device.value >> 8),
                              static_cast<std::uint8_t>(device.value)};
        ns3::Mac48Address result;
        result.CopyFrom(bytes);
        return result;
    }

    static DeviceHandle source_of(const ns3::WifiMacHeader& header) {
        std::uint8_t bytes[6];
        header.GetAddr2().CopyTo(bytes);
        return {static_cast<std::size_t>(bytes[3]) << 16 | static_cast<std::size_t>(bytes[4]) << 8 | bytes[5]};
    }

    void send(DeviceHandle source) {
        auto& radio = m_radios.at(source.value);
        // A sender's preceding TX may still be ending at this timestamp.
        if (radio.phy->IsStateTx()) {
            ns3::Simulator::Schedule(radio.phy->GetDelayUntilIdle(), &Ns3Radio::send, this, source);
            return;
        }
        auto bytes = radio.queue.front();
        bytes.resize(bytes.size() + m_config.frame_overhead_bytes);
        auto packet = ns3::Create<ns3::Packet>(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
        ns3::WifiMacHeader header;
        header.SetType(ns3::WIFI_MAC_MGT_ACTION);
        header.SetAddr1(ns3::Mac48Address::GetBroadcast());
        header.SetAddr2(address(source));
        header.SetAddr3(ns3::Mac48Address::GetBroadcast());
        auto psdu = ns3::Create<ns3::WifiPsdu>(packet, header);
        const auto airtime = ns3::WifiPhy::CalculateTxDuration(psdu, m_tx_vector, ns3::WIFI_PHY_BAND_2_4GHZ);
        radio.phy->Send(psdu, m_tx_vector);
        ns3::Simulator::Schedule(airtime, [this, source] {
            auto& queue = m_radios.at(source.value).queue;
            queue.pop_front();
            if (!queue.empty())
                send(source);
        });
    }

    void signal_arrival(DeviceHandle target, ns3::Ptr<const ns3::WifiPpdu> ppdu, double rssi, ns3::Time duration) {
        const auto psdu = ppdu->GetPsdu();
        const auto packet = psdu->GetPayload(0);
        RadioOutcome outcome;
        outcome.source = source_of(psdu->GetHeader(0));
        outcome.target = target;
        outcome.rssi = rssi;
        if (m_config.mode == Ns3RadioMode::EspNow) {
            const auto decoded = decode_packet(packet);
            if (!decoded)
                return;
            outcome.payload = decoded->payload;
        } else {
            outcome.payload.resize(packet->GetSize() - m_config.frame_overhead_bytes);
            packet->CopyData(reinterpret_cast<std::uint8_t*>(outcome.payload.data()), outcome.payload.size());
        }
        const ReceptionKey key{target.value, packet->GetUid()};
        m_receptions.emplace(key, std::move(outcome));
        // Includes signals below sensitivity and frames discarded before decode.
        ns3::Simulator::Schedule(duration + ns3::NanoSeconds(1), [this, key] {
            auto it = m_receptions.find(key);
            if (it == m_receptions.end())
                return;
            auto outcome = std::move(it->second);
            m_receptions.erase(it);
            m_report(std::move(outcome));
        });
    }

    void receive(DeviceHandle target, ns3::Ptr<const ns3::WifiPsdu> psdu, ns3::RxSignalInfo, const ns3::WifiTxVector&,
                 const std::vector<bool>& status) {
        if (status.empty() || !status.front())
            return;
        report_received(target, psdu->GetPayload(0)->GetUid());
    }

    void report_received(DeviceHandle target, std::uint64_t packet_uid) {
        const ReceptionKey key{target.value, packet_uid};
        auto it = m_receptions.find(key);
        if (it == m_receptions.end())
            throw std::logic_error("ns-3 decoded a frame without a signal arrival");
        auto outcome = std::move(it->second);
        m_receptions.erase(it);
        outcome.received = true;
        m_report(std::move(outcome));
    }

    Ns3RadioConfig m_config;
    bool m_owned = false;
    std::uint32_t m_old_seed = 1;
    std::uint64_t m_old_run = 1;
    ObservedScheduler* m_scheduler = nullptr;
    ns3::Ptr<ns3::YansWifiChannel> m_channel;
    ns3::WifiTxVector m_tx_vector;
    std::map<std::size_t, Radio> m_radios;
    std::map<ReceptionKey, RadioOutcome> m_receptions;
    std::function<void(RadioOutcome)> m_report;
};

} // namespace

std::function<std::unique_ptr<RadioBackend>()> ns3_radio(Ns3RadioConfig config) {
    if ((config.mode != Ns3RadioMode::EspNow && config.mode != Ns3RadioMode::PhyOnly) ||
        (config.esp_now_version != EspNowVersion::V1 && config.esp_now_version != EspNowVersion::V2) ||
        config.channel < 1 || config.channel > 13 || !std::isfinite(config.tx_power_dbm) ||
        !std::isfinite(config.rx_noise_figure_db) || config.rx_noise_figure_db < 0 ||
        !std::isfinite(config.rx_sensitivity_dbm) || config.frame_overhead_bytes > 2304 ||
        (config.path_loss_exponent && !(std::isfinite(*config.path_loss_exponent) && *config.path_loss_exponent > 0)) ||
        (config.fading_m && !(std::isfinite(*config.fading_m) && *config.fading_m >= 0.5)))
        throw std::invalid_argument("invalid ns-3 radio configuration");
    return [config] { return std::make_unique<Ns3Radio>(config); };
}

} // namespace bricks::schwi
