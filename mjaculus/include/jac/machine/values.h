#pragma once

#include <cstddef>
#include <cstdint>
extern "C" {
#include <mquickjs.h>
}
#include <chrono>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace jac {
class Value;
class Object;
class Array;
class Function;
using Exception = std::runtime_error;
namespace detail {
struct State : std::enable_shared_from_this<State> {
    std::vector<JSWord> memory;
    JSContext* ctx = nullptr;
    std::vector<std::function<Value(const std::vector<Value>&)>> callbacks;
    std::chrono::milliseconds timeout{0};
    std::chrono::steady_clock::time_point deadline;
    std::function<bool()> watchdog;
    bool interrupted = false;
    std::uint32_t data = 0; ///< That of the native function called last (`FunctionFactory::make`).
    ~State();
};
struct Root {
    std::shared_ptr<State> state;
    JSGCRef ref{};
    Root(std::shared_ptr<State> state, JSValue value);
    ~Root();
};
} // namespace detail
class ContextRef {
    std::shared_ptr<detail::State> state_;

  public:
    explicit ContextRef(std::shared_ptr<detail::State> state) : state_(std::move(state)) {}
    JSContext* get() const {
        return state_->ctx;
    }

    operator JSContext*() const {
        return get();
    }

    const std::shared_ptr<detail::State>& state() const {
        return state_;
    }

    Exception getException() const;
    Object getGlobalObject() const;
};
class Value {
    std::shared_ptr<detail::Root> root_;

  public:
    Value(ContextRef ctx, JSValue value) : root_(std::make_shared<detail::Root>(ctx.state(), value)) {}
    JSValue getVal() const {
        return root_->ref.val;
    }

    ContextRef context() const {
        return ContextRef(root_->state);
    }

    bool isUndefined() const {
        return JS_IsUndefined(getVal());
    }

    bool isNull() const {
        return JS_IsNull(getVal());
    }

    bool isBool() const {
        return JS_IsBool(getVal());
    }

    bool isNumber() const {
        return JS_IsNumber(context(), getVal());
    }

    bool isString() const {
        return JS_IsString(context(), getVal());
    }

    bool isObject() const {
        return JS_GetClassID(context(), getVal()) >= 0 || isFunction();
    }

    bool isArray() const {
        return JS_IsArray(context(), getVal());
    }

    bool isFunction() const {
        return JS_IsFunction(context(), getVal());
    }

    std::string toString() const;
    template <class T> T to() const;
    template <class T> static Value from(ContextRef ctx, T&& value);
    static Value fromJSON(ContextRef ctx, const std::string& json, const std::string& filename = "<json>");
    static Value undefined(ContextRef ctx) {
        return Value(ctx, JS_UNDEFINED);
    }

    static Value null(ContextRef ctx) {
        return Value(ctx, JS_NULL);
    }
};
class Object : public Value {
  public:
    explicit Object(Value value) : Value(std::move(value)) {
        if (!isObject())
            throw Exception("expected object");
    }

    Object(ContextRef ctx, JSValue value) : Object(Value(ctx, value)) {}
    static Object create(ContextRef ctx) {
        return Object(ctx, JS_NewObject(ctx));
    }

    template <class T = Value> T get(const std::string& key) const {
        return Value(context(), JS_GetPropertyStr(context(), getVal(), key.c_str())).template to<T>();
    }

    template <class T = Value> T get(uint32_t index) const {
        return Value(context(), JS_GetPropertyUint32(context(), getVal(), index)).template to<T>();
    }

    template <class T> void set(const std::string& key, T&& value) const {
        auto v = Value::from(context(), std::forward<T>(value));
        if (JS_IsException(JS_SetPropertyStr(context(), getVal(), key.c_str(), v.getVal())))
            throw context().getException();
    }

    template <class T> void set(uint32_t index, T&& value) const {
        auto v = Value::from(context(), std::forward<T>(value));
        if (JS_IsException(JS_SetPropertyUint32(context(), getVal(), index, v.getVal())))
            throw context().getException();
    }

    template <class R = Value, class... Args> R invoke(const std::string& key, Args&&... args) const;
};
class Array : public Object {
  public:
    explicit Array(Value value) : Object(std::move(value)) {
        if (!isArray())
            throw Exception("expected array");
    }

    Array(ContextRef ctx, JSValue value) : Array(Value(ctx, value)) {}
    static Array create(ContextRef ctx) {
        return Array(ctx, JS_NewArray(ctx, 0));
    }

    uint32_t length() const {
        return get<uint32_t>("length");
    }
};
class Function : public Object {
  public:
    explicit Function(Value value) : Object(std::move(value)) {
        if (!isFunction())
            throw Exception("expected function");
    }

    Function(ContextRef ctx, JSValue value) : Function(Value(ctx, value)) {}
    template <class R = Value, class... Args> R callThis(Value self, Args&&... args) const {
        if (self.context().get() != context().get())
            throw Exception("cross-context receiver");

        std::vector<Value> values;
        values.reserve(sizeof...(Args));
        (values.push_back(Value::from(context(), std::forward<Args>(args))), ...);
        if (JS_StackCheck(context(), values.size() + 2))
            throw context().getException();

        for (auto it = values.rbegin(); it != values.rend(); ++it)
            JS_PushArg(context(), it->getVal());

        JS_PushArg(context(), getVal());
        JS_PushArg(context(), self.getVal());
        auto result = Value(context(), JS_Call(context(), values.size()));
        if constexpr (!std::is_void_v<R>)
            return result.template to<R>();
    }

    template <class R = Value, class... Args> R call(Args&&... args) const {
        return callThis<R>(Value::undefined(context()), std::forward<Args>(args)...);
    }
};
template <class R, class... Args> R Object::invoke(const std::string& key, Args&&... args) const {
    return get<Function>(key).template callThis<R>(*this, std::forward<Args>(args)...);
}

template <class T, class = void> struct ConvTraits;
template <class T> T Value::to() const {
    if constexpr (std::is_same_v<T, Value>)
        return *this;

    else if constexpr (std::is_base_of_v<Value, T>)
        return T(*this);
    else if constexpr (std::is_same_v<T, std::string>)
        return toString();
    else if constexpr (std::is_same_v<T, bool>) {
        if (isUndefined() || isNull())
            return false;

        if (isBool())
            return getVal() == JS_NewBool(1);

        if (isNumber()) {
            auto n = to<double>();
            return n != 0 && n == n;
        }

        if (isString())
            return !toString().empty();

        return true;
    } else if constexpr (std::is_integral_v<T> && sizeof(T) <= 4) {
        if constexpr (std::is_unsigned_v<T>) {
            uint32_t n;
            if (JS_ToUint32(context(), &n, getVal()))
                throw context().getException();

            return static_cast<T>(n);
        } else {
            int n;
            if (JS_ToInt32(context(), &n, getVal()))
                throw context().getException();

            return static_cast<T>(n);
        }
    } else if constexpr (std::is_floating_point_v<T>) {
        double n;
        if (JS_ToNumber(context(), &n, getVal()))
            throw context().getException();

        return static_cast<T>(n);
    } else
        return ConvTraits<T>::from(context(), *this);
}

template <class T> Value Value::from(ContextRef ctx, T&& value) {
    using U = std::remove_cvref_t<T>;
    if constexpr (std::is_base_of_v<Value, U>) {
        if (ctx.get() != value.context().get())
            throw Exception("cross-context value");

        return value;
    } else if constexpr (std::is_same_v<U, std::nullptr_t>)
        return null(ctx);

    else if constexpr (std::is_same_v<U, bool>)
        return Value(ctx, JS_NewBool(value));
    else if constexpr (std::is_arithmetic_v<U>)
        return Value(ctx, JS_NewFloat64(ctx, static_cast<double>(value)));
    else if constexpr (std::is_convertible_v<T, std::string_view>) {
        std::string_view s(value);
        return Value(ctx, JS_NewStringLen(ctx, s.data(), s.size()));
    } else
        return ConvTraits<U>::to(ctx, std::forward<T>(value));
}
} // namespace jac
