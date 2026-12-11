#include "playground.hpp"
#include <emscripten/bind.h>

namespace {
using namespace emscripten;
using namespace schwi_playground;

// A retained JS context cannot refer to a C++ stack frame after a handler returns.
struct DeviceContext {
    Context* context = nullptr;
    Context& active() const { if (!context) throw std::logic_error("Device context is only valid during a handler"); return *context; }
    double now() const { return std::chrono::duration<double, std::milli>(active().now().time_since_epoch()).count(); }
    int self() const { return static_cast<int>(active().self().value); }
    void broadcast(std::string text) const {
        if (text.size() > 1024) throw std::invalid_argument("Broadcast limit is 1024 UTF-8 bytes");
        transmit(active(), text);
    }
};
std::string json_state(val state) {
    if (!state.isNull() && !state.isUndefined() && state["then"].typeOf().as<std::string>() == "function")
        throw std::invalid_argument("Device state factories and handlers must be synchronous");
    const auto text = val::global("JSON").call<val>("stringify", state);
    if (text.isUndefined()) throw std::invalid_argument("Device state must be JSON serializable");
    return text.as<std::string>();
}
void invoke(val handler, Context& ctx, Node& node, val event) {
    const auto context = std::make_shared<DeviceContext>();
    context->context = &ctx;
    struct Expire { std::shared_ptr<DeviceContext> context; ~Expire() { context->context = nullptr; } } expire{context};
    auto state = val::global("JSON").call<val>("parse", node.state_json);
    auto result = handler(val(context), state, event);
    if (!result.isNull() && !result.isUndefined() && result["then"].typeOf().as<std::string>() == "function")
        throw std::invalid_argument("Device handlers must be synchronous");
    node.state_json = json_state(result.isUndefined() ? state : result);
}
void register_definition(Playground& game, std::string kind, val definition) {
    const auto initial = definition["initialState"], input = definition["onInput"], packet = definition["onPacket"];
    if (initial.typeOf().as<std::string>() != "function") throw std::invalid_argument("initialState must be a function");
    for (const auto& handler : {input, packet})
        if (!handler.isUndefined() && handler.typeOf().as<std::string>() != "function") throw std::invalid_argument("Device handlers must be functions");
    BrowserBehavior behavior;
    behavior.initial = [initial] { return json_state(initial()); };
    if (!input.isUndefined()) behavior.input = [input](Context& ctx, Node& node, const Send& event) { invoke(input, ctx, node, val(event.text)); };
    if (!packet.isUndefined()) behavior.packet = [handler = packet](Context& ctx, Node& node, const PacketReceived& event) {
        val packet = val::object();
        std::string text;
        for (const auto byte : event.payload) text.push_back(static_cast<char>(byte));
        packet.set("source", event.source.value); packet.set("rssi", event.rssi); packet.set("text", text);
        invoke(handler, ctx, node, packet);
    };
    game.registerDeviceDefinition(std::move(kind), std::move(behavior));
}
} // namespace

EMSCRIPTEN_BINDINGS(schwi_playground) {
    emscripten::class_<DeviceContext>("DeviceContext")
        .smart_ptr<std::shared_ptr<DeviceContext>>("DeviceContextHandle")
        .function("now", &DeviceContext::now)
        .function("self", &DeviceContext::self)
        .function("broadcast", &DeviceContext::broadcast);
    emscripten::class_<schwi_playground::Playground>("Playground")
        .constructor<double, double>()
        .function("registerDeviceDefinition", &register_definition)
        .function("addDevice", &schwi_playground::Playground::addDevice)
        .function("setPacketProcessing", &schwi_playground::Playground::setPacketProcessing)
        .function("setKeyframe", &schwi_playground::Playground::setKeyframe)
        .function("scheduleSend", &schwi_playground::Playground::scheduleSend)
        .function("runUntil", &schwi_playground::Playground::runUntil)
        .function("snapshot", &schwi_playground::Playground::snapshot)
        .function("readEvents", &schwi_playground::Playground::readEvents)
        .function("exportJson", &schwi_playground::Playground::exportJson);
}
