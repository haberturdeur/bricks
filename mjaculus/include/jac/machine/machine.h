#pragma once
#include "values.h"

namespace jac {
// mQuickJS evaluates synchronous scripts. Module syntax must be bundled ahead of time.
enum class EvalFlags { Global, Module };
class Module {
    Object exports_;

  public:
    explicit Module(ContextRef ctx) : exports_(Object::create(ctx)) {}
    void addExport(const std::string& name, Value value) {
        exports_.set(name, value);
    }

    Object exports() const {
        return exports_;
    }
};
class MachineBase {
    std::shared_ptr<detail::State> state_ = std::make_shared<detail::State>();
    std::size_t memory_limit_ = 16 * 1024 * sizeof(JSWord);

  public:
    MachineBase() = default;
    MachineBase(const MachineBase&) = delete;
    MachineBase& operator=(const MachineBase&) = delete;
    virtual ~MachineBase() {
        state_->callbacks.clear();
    }

    void setMemoryLimit(std::size_t bytes) {
        if (state_->ctx)
            throw Exception("set memory limit before initialize");

        if (bytes < 8192)
            throw Exception("memory limit must be at least 8192 bytes");

        memory_limit_ = bytes;
    }

    void initialize();
    ContextRef context() const {
        if (!state_->ctx)
            throw Exception("machine is not initialized");

        return ContextRef(state_);
    }

    Value eval(const std::string& code, const std::string& filename = "<eval>", EvalFlags flags = EvalFlags::Global);
    void newModule(const std::string& name, const std::function<void(Module&)>& builder);
    void setWatchdogTimeout(std::chrono::milliseconds timeout) {
        state_->timeout = timeout;
        resetWatchdog();
    }

    void setWatchdogHandler(std::function<bool()> handler) {
        state_->watchdog = std::move(handler);
    }

    void resetWatchdog() {
        state_->deadline = std::chrono::steady_clock::now() + state_->timeout;
        state_->interrupted = false;
    }

    void interrupt() {
        state_->interrupted = true;
    }
};
template <class Base, template <class> class... Features> struct ComposeMachine;
template <class Base> struct ComposeMachine<Base> : Base {};
template <class Base, template <class> class First, template <class> class... Rest>
struct ComposeMachine<Base, First, Rest...> : ComposeMachine<First<Base>, Rest...> {};
} // namespace jac
