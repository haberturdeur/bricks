#pragma once

#include "bricks/utility/typelist.hpp"

#include <concepts>
#include <string_view>
#include <type_traits>

/**
 * Portable contracts for event sources and receivers, without the ESP-IDF event loop. See events/docs/dispatch.md.
 */
namespace bricks::events {

namespace detail {

template <typename Event>
struct event_handler_probe {
    void operator()(const Event&) const {}
};

} // namespace detail

/// An event that names itself, `static constexpr std::string_view name`.
template <typename Event>
concept NamedEvent = requires {
    { Event::name } -> std::convertible_to<std::string_view>;
};

template <NamedEvent Event>
constexpr std::string_view event_name() {
    return Event::name;
}

/// `target` takes a handler of `Event` through `on<Event>(handler)` or `registerHandler<Event>(handler)`.
template <typename T, typename Event>
concept HandlesEvent = requires(T target, detail::event_handler_probe<Event> handler) {
    target.template on<Event>(handler);
} || requires(T target, detail::event_handler_probe<Event> handler) {
    target.template registerHandler<Event>(handler);
};

/// `target` receives an `Event` through `send(event)`.
template <typename T, typename Event>
concept SendsEvent = requires(T target, const Event& event) {
    { target.send(event) } -> std::same_as<void>;
};

template <typename T>
struct handles_event_predicate {
    template <typename Event>
    struct type : std::bool_constant<HandlesEvent<T, Event>> {};
};

template <typename T>
struct sends_event_predicate {
    template <typename Event>
    struct type : std::bool_constant<SendsEvent<T, Event>> {};
};

/// A source generates events by letting users register handlers for each of `Events`.
template <typename T, typename Events>
concept GeneratesEvents = bricks::utility::type_list::type_list_like<Events> &&
                          bricks::utility::type_list::all<Events, handles_event_predicate<T>::template type>;

/// A receiver accepts each of `Events` through `send(event)`.
template <typename T, typename Events>
concept AcceptsEvents = bricks::utility::type_list::type_list_like<Events> &&
                        bricks::utility::type_list::all<Events, sends_event_predicate<T>::template type>;

} // namespace bricks::events
