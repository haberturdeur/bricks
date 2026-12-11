#pragma once
#include "values.h"

namespace jac {
namespace detail {
template <class T> struct Signature : Signature<decltype(&T::operator())> {};
template <class R, class... Args> struct Signature<R (*)(Args...)> {
    using Arguments = std::tuple<Args...>;
};
template <class C, class R, class... Args> struct Signature<R (C::*)(Args...) const> : Signature<R (*)(Args...)> {};
template <class C, class R, class... Args> struct Signature<R (C::*)(Args...)> : Signature<R (*)(Args...)> {};
template <class F, class Tuple, size_t... I>
Value invokeNative(ContextRef ctx, F& f, const std::vector<Value>& values, std::index_sequence<I...>) {
    auto arguments = std::tuple{(I < values.size() ? values[I] : Value::undefined(ctx))
                                    .template to<std::remove_cvref_t<std::tuple_element_t<I, Tuple>>>()...};
    if constexpr (std::is_void_v<decltype(std::apply(f, arguments))>) {
        std::apply(f, arguments);
        return Value::undefined(ctx);
    } else
        return Value::from(ctx, std::apply(f, arguments));
}
} // namespace detail
class FunctionFactory {
    ContextRef ctx_;

  public:
    explicit FunctionFactory(ContextRef ctx) : ctx_(std::move(ctx)) {}
    template <class F> Function newFunction(F f) {
        return make(add(std::move(f)));
    }

    /// Registers `f` without making a function of it, and returns the index `make` takes.
    template <class F> std::uint32_t add(F f) {
        using Args = typename detail::Signature<F>::Arguments;
        // Capture weakly: callbacks are owned by State, not the FunctionFactory.
        auto weak = std::weak_ptr<detail::State>(ctx_.state());
        auto index = ctx_.state()->callbacks.size();
        ctx_.state()->callbacks.emplace_back([weak, f = std::move(f)](const std::vector<Value>& args) mutable {
            auto state = weak.lock();
            if (!state)
                throw Exception("expired native function");

            return detail::invokeNative<F, Args>(ContextRef(state), f, args,
                                                 std::make_index_sequence<std::tuple_size_v<Args>>{});
        });
        return static_cast<std::uint32_t>(index);
    }

    /// The same for a function that takes any number of arguments.
    std::uint32_t addVariadic(std::function<Value(const std::vector<Value>&)> f) {
        ctx_.state()->callbacks.push_back(std::move(f));
        return static_cast<std::uint32_t>(ctx_.state()->callbacks.size() - 1);
    }

    /// A function that calls native function `index` with `data`, below 2^14, in `State::data`: many for one `add`.
    Function make(std::uint32_t index, std::uint32_t data = 0) {
        if (index > 0xffff || data >= 1u << 14)
            throw Exception("native function out of range");

        auto params = Value::from(ctx_, static_cast<std::int32_t>(index | data << 16));
        return Function(ctx_, JS_NewCFunctionParams(ctx_, JS_CFUNCTION_USER, params.getVal()));
    }
};
} // namespace jac
