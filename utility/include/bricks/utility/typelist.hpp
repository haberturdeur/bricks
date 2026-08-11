#pragma once

#include <concepts>
#include <cstddef>
#include <type_traits>
#include <utility>
#include <variant>

namespace bricks::utility::type_list {

template <typename... Ts>
struct type;

template <typename... Ts>
using TypeList = type<Ts...>;

namespace detail {

template <typename>
inline constexpr bool dependent_false_v = false;

template <typename T>
struct is_type_list : std::false_type {};

template <typename... Ts>
struct is_type_list<type<Ts...>> : std::true_type {};

template <typename T, typename List>
struct contains_trait;

template <typename T, typename... Ts>
struct contains_trait<T, type<Ts...>> : std::bool_constant<(std::same_as<T, Ts> || ...)> {};

template <typename T, typename... Ts>
struct type_index;

template <typename T, typename... Ts>
struct type_index<T, T, Ts...> : std::integral_constant<std::size_t, 0> {};

template <typename T, typename U, typename... Ts>
struct type_index<T, U, Ts...>
    : std::integral_constant<std::size_t, 1 + type_index<T, Ts...>::value> {};

template <typename T>
struct type_index<T> {
    static_assert(dependent_false_v<T>, "Type is not present in the type list");
};

template <typename T, typename List>
struct index_trait;

template <typename T, typename... Ts>
struct index_trait<T, type<Ts...>> : type_index<T, Ts...> {};

template <typename List>
struct to_variant;

template <typename... Ts>
struct to_variant<type<Ts...>> {
    using type = std::variant<Ts...>;
};

template <typename List, typename T>
struct push_back;

template <typename... Ts, typename T>
struct push_back<type<Ts...>, T> {
    using type = ::bricks::utility::type_list::type<Ts..., T>;
};

template <typename List, typename T>
using push_back_t = typename push_back<List, T>::type;

template <typename List, typename T>
struct push_back_unique {
    using type = std::conditional_t<contains_trait<T, List>::value, List, push_back_t<List, T>>;
};

template <typename List, typename T>
using push_back_unique_t = typename push_back_unique<List, T>::type;

template <typename... Lists>
struct concat;

template <>
struct concat<> {
    using type = ::bricks::utility::type_list::type<>;
};

template <typename... Ts>
struct concat<type<Ts...>> {
    using type = ::bricks::utility::type_list::type<Ts...>;
};

template <typename... As, typename... Bs, typename... Rest>
struct concat<type<As...>, type<Bs...>, Rest...>
    : concat<type<As..., Bs...>, Rest...> {};

template <typename... Lists>
using concat_t = typename concat<Lists...>::type;

template <typename Acc, typename... Ts>
struct unique_acc;

template <typename Acc>
struct unique_acc<Acc> {
    using type = Acc;
};

template <typename Acc, typename T, typename... Ts>
struct unique_acc<Acc, T, Ts...>
    : unique_acc<push_back_unique_t<Acc, T>, Ts...> {};

template <typename Acc, typename NeedleList, typename... Ts>
struct intersection_acc;

template <typename Acc, typename NeedleList>
struct intersection_acc<Acc, NeedleList> {
    using type = Acc;
};

template <typename Acc, typename NeedleList, typename T, typename... Ts>
struct intersection_acc<Acc, NeedleList, T, Ts...>
    : intersection_acc<
          std::conditional_t<contains_trait<T, NeedleList>::value, push_back_unique_t<Acc, T>, Acc>,
          NeedleList,
          Ts...> {};

template <typename Acc, typename RemoveList, typename... Ts>
struct difference_acc;

template <typename Acc, typename RemoveList>
struct difference_acc<Acc, RemoveList> {
    using type = Acc;
};

template <typename Acc, typename RemoveList, typename T, typename... Ts>
struct difference_acc<Acc, RemoveList, T, Ts...>
    : difference_acc<
          std::conditional_t<contains_trait<T, RemoveList>::value, Acc, push_back_unique_t<Acc, T>>,
          RemoveList,
          Ts...> {};

template <typename List>
struct unique;

template <typename... Ts>
struct unique<type<Ts...>> : unique_acc<type<>, Ts...> {};

template <typename First, typename Second>
struct union_ : unique<concat_t<First, Second>> {};

template <typename First, typename Second>
struct intersection;

template <typename... As, typename Second>
struct intersection<type<As...>, Second>
    : intersection_acc<type<>, Second, As...> {};

template <typename First, typename Second>
struct difference;

template <typename... As, typename Second>
struct difference<type<As...>, Second>
    : difference_acc<type<>, Second, As...> {};

template <typename Subset, typename Superset>
struct is_subset_trait;

template <typename... Ts, typename Superset>
struct is_subset_trait<type<Ts...>, Superset>
    : std::bool_constant<(contains_trait<Ts, Superset>::value && ...)> {};

template <typename First, typename Second>
struct set_equal_trait
    : std::bool_constant<is_subset_trait<First, Second>::value && is_subset_trait<Second, First>::value> {};

template <typename List, template <typename> typename Predicate>
struct all_trait;

template <template <typename> typename Predicate, typename... Ts>
struct all_trait<type<Ts...>, Predicate> : std::bool_constant<(Predicate<Ts>::value && ...)> {};

template <typename List, template <typename> typename Predicate>
struct any_trait;

template <template <typename> typename Predicate, typename... Ts>
struct any_trait<type<Ts...>, Predicate> : std::bool_constant<(Predicate<Ts>::value || ...)> {};

template <typename List, template <typename> typename Mapper>
struct map;

template <template <typename> typename Mapper, typename... Ts>
struct map<type<Ts...>, Mapper> {
    using type = ::bricks::utility::type_list::type<typename Mapper<Ts>::type...>;
};

template <typename... Ts>
struct overloaded : Ts... {
    using Ts::operator()...;
};

template <typename... Ts>
overloaded(Ts...) -> overloaded<Ts...>;

} // namespace detail

template <typename T>
concept type_list_like = detail::is_type_list<T>::value;

template <typename T, typename... Ts>
concept contains_type = (std::same_as<T, Ts> || ...);

template <typename T, typename List>
concept contains = type_list_like<List> && detail::contains_trait<T, List>::value;

template <typename T, type_list_like List>
inline constexpr std::size_t index_v = detail::index_trait<T, List>::value;

template <type_list_like List>
using to_variant_t = typename detail::to_variant<List>::type;

template <type_list_like List, typename T>
using push_back_t = typename detail::push_back<List, T>::type;

template <type_list_like List, typename T>
using push_back_unique_t = typename detail::push_back_unique<List, T>::type;

template <type_list_like... Lists>
using concat_t = typename detail::concat<Lists...>::type;

template <type_list_like List>
using unique_t = typename detail::unique<List>::type;

template <type_list_like First, type_list_like Second>
using union_t = typename detail::union_<First, Second>::type;

template <type_list_like First, type_list_like Second>
using intersection_t = typename detail::intersection<First, Second>::type;

template <type_list_like First, type_list_like Second>
using difference_t = typename detail::difference<First, Second>::type;

template <typename Subset, typename Superset>
concept is_subset = type_list_like<Subset> && type_list_like<Superset> && detail::is_subset_trait<Subset, Superset>::value;

template <typename First, typename Second>
concept set_equal = type_list_like<First> && type_list_like<Second> && detail::set_equal_trait<First, Second>::value;

template <template <typename> typename Predicate, typename T>
concept predicate = requires {
    { Predicate<T>::value } -> std::convertible_to<bool>;
};

template <typename List, template <typename> typename Predicate>
concept all = type_list_like<List> && requires {
    typename detail::all_trait<List, Predicate>;
} && detail::all_trait<List, Predicate>::value;

template <typename List, template <typename> typename Predicate>
concept any = type_list_like<List> && requires {
    typename detail::any_trait<List, Predicate>;
} && detail::any_trait<List, Predicate>::value;

template <template <typename> typename Mapper, typename T>
concept mapper = requires {
    typename Mapper<T>::type;
};

template <type_list_like List, template <typename> typename Mapper>
    requires requires { typename detail::map<List, Mapper>::type; }
using map_t = typename detail::map<List, Mapper>::type;

template <typename T, typename... Ts>
inline constexpr std::size_t type_index_v = detail::type_index<T, Ts...>::value;

template <type_list_like List, typename Value, typename... Cases>
    requires contains<std::remove_cvref_t<Value>, List>
constexpr decltype(auto) match(Value&& value, Cases&&... cases) {
    return detail::overloaded{std::forward<Cases>(cases)...}(std::forward<Value>(value));
}

template <typename... Ts>
struct type {
    static constexpr std::size_t size = sizeof...(Ts);

    using unique = unique_t<type>;
    using variant_type = to_variant_t<type>;

    template <type_list_like Other>
    using union_with = union_t<type, Other>;

    template <type_list_like Other>
    using intersection_with = intersection_t<type, Other>;

    template <type_list_like Other>
    using difference_with = difference_t<type, Other>;

    template <typename T>
    static consteval bool contains() {
        return contains_type<T, Ts...>;
    }

    template <typename T>
    static consteval std::size_t index_of() {
        static_assert(contains<T>(), "Type is not present in this type_list");
        return type_index_v<T, Ts...>;
    }

    template <type_list_like Other>
    static consteval bool is_subset_of() {
        return is_subset<type, Other>;
    }

    template <type_list_like Other>
    static consteval bool set_equal() {
        return ::bricks::utility::type_list::set_equal<type, Other>;
    }

    template <template <typename> typename Predicate>
    static consteval bool all() {
        return ::bricks::utility::type_list::all<type, Predicate>;
    }

    template <template <typename> typename Predicate>
    static consteval bool any() {
        return ::bricks::utility::type_list::any<type, Predicate>;
    }

    template <template <typename> typename Mapper>
    using map = map_t<type, Mapper>;

    template <typename Value, typename... Cases>
        requires ::bricks::utility::type_list::contains<std::remove_cvref_t<Value>, type>
    static constexpr decltype(auto) match(Value&& value, Cases&&... cases) {
        return ::bricks::utility::type_list::match<type>(std::forward<Value>(value), std::forward<Cases>(cases)...);
    }
};

} // namespace bricks::utility::type_list

namespace bricks::utility {

template <typename... Ts>
using TypeList = type_list::TypeList<Ts...>;

} // namespace bricks::utility
