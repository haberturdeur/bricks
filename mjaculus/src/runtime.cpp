#include <jac/machine/machine.h>
#include <cstdio>

extern "C" const JSSTDLibraryDef* mjaculus_stdlib();
namespace jac {
namespace detail {
State::~State() {
    if (ctx)
        JS_FreeContext(ctx);
}

Root::Root(std::shared_ptr<State> s, JSValue value) : state(std::move(s)) {
    if (JS_IsException(value))
        throw ContextRef(state).getException();

    JS_AddGCRef(state->ctx, &ref);
    ref.val = value;
}

Root::~Root() {
    JS_DeleteGCRef(state->ctx, &ref);
}
} // namespace detail
Exception ContextRef::getException() const {
    // Straight to the engine: a thrown value's own toString may throw, and Value would come back here.
    const auto text = JS_ToString(get(), JS_GetException(get()));
    JSCStringBuf buffer;
    const auto* data = JS_IsException(text) ? nullptr : JS_ToCString(get(), text, &buffer);
    if (data)
        return Exception(data);

    JS_GetException(get());
    return Exception("JavaScript exception (unable to format)");
}

Object ContextRef::getGlobalObject() const {
    return Object(*this, JS_GetGlobalObject(get()));
}

std::string Value::toString() const {
    auto string = Value(context(), JS_ToString(context(), getVal()));
    JSCStringBuf buf;
    size_t size;
    auto data = JS_ToCStringLen(context(), &size, string.getVal(), &buf);
    if (!data)
        throw context().getException();

    return std::string(data, size);
}

Value Value::fromJSON(ContextRef ctx, const std::string& json, const std::string& filename) {
    return Value(ctx, JS_Parse(ctx, json.data(), json.size(), filename.c_str(), JS_EVAL_JSON));
}

void MachineBase::initialize() {
    if (state_->ctx)
        throw Exception("machine is already initialized");

    state_->memory.resize(memory_limit_ / sizeof(JSWord));
    state_->ctx = JS_NewContext(state_->memory.data(), state_->memory.size() * sizeof(JSWord), mjaculus_stdlib());
    if (!state_->ctx)
        throw Exception("cannot initialize mQuickJS");

    JS_SetContextOpaque(state_->ctx, state_.get());
    JS_SetInterruptHandler(state_->ctx, [](JSContext*, void* opaque) -> int {
        auto& state = *static_cast<detail::State*>(opaque);
        if (state.interrupted)
            return 1;

        if (state.timeout.count() <= 0 || std::chrono::steady_clock::now() < state.deadline)
            return 0;

        try {
            bool stop = !state.watchdog || state.watchdog();
            state.deadline = std::chrono::steady_clock::now() + state.timeout;
            return stop;
        } catch (...) {
            return 1;
        }
    });
    resetWatchdog();
    context().getGlobalObject().set("__mjaculusModules", Object::create(context()));
}

Value MachineBase::eval(const std::string& code, const std::string& filename, EvalFlags flags) {
    auto ctx = context();
    if (flags != EvalFlags::Global)
        throw Exception("mQuickJS has no ES modules; bundle as a script");

    return Value(ctx, JS_Eval(ctx, code.data(), code.size(), filename.c_str(), JS_EVAL_RETVAL));
}

void MachineBase::newModule(const std::string& name, const std::function<void(Module&)>& builder) {
    auto registry = context().getGlobalObject().get<Object>("__mjaculusModules");
    if (!registry.get(name).isUndefined())
        throw Exception("duplicate native module");

    Module module(context());
    builder(module);
    registry.set(name, module.exports());
}
} // namespace jac

extern "C" JSValue mjaculus_dispatch(JSContext* ctx, JSValue*, int argc, JSValue* argv, JSValue params) {
    try {
        auto* state = static_cast<jac::detail::State*>(JS_GetContextOpaque(ctx));
        // All incoming values must be rooted before any conversion allocates.
        auto context = jac::ContextRef(state->shared_from_this());
        uint32_t index;
        if (JS_ToUint32(ctx, &index, params))
            return JS_EXCEPTION;

        state->data = index >> 16;
        index &= 0xffff;
        if (index >= state->callbacks.size())
            return JS_ThrowTypeError(ctx, "native function is no longer available");

        std::vector<jac::Value> args;
        args.reserve(argc);
        for (int i = 0; i < argc; ++i)
            args.emplace_back(context, argv[i]);

        // A callback may register more functions and reallocate the table.
        auto callback = state->callbacks[index];
        return callback(args).getVal();
    } catch (const std::exception& e) {
        return JS_ThrowInternalError(ctx, "%s", e.what());
    } catch (...) {
        return JS_ThrowInternalError(ctx, "native callback threw");
    }
}
