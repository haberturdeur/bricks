#include "bricks/utility/typelist.hpp"

#include <cstddef>
#include <type_traits>
#include <variant>
#include <utility>

namespace {

struct A {};
struct B {};
struct C {};
struct D {};

using List = bricks::utility::TypeList<A, B, C>;

struct MatchResult {
    int value;
};
using NamespacedList = bricks::utility::type_list::TypeList<A, B, C>;
static_assert(std::is_same_v<List, NamespacedList>);

template <typename T>
struct IsClass : std::bool_constant<std::is_class_v<T>> {};

template <typename T>
struct IsIntegral : std::bool_constant<std::is_integral_v<T>> {};

template <typename T>
struct AddPointer {
    using type = T*;
};

static_assert(List::size == 3);
static_assert(bricks::utility::type_list::type_list_like<List>);
static_assert(!bricks::utility::type_list::type_list_like<int>);
static_assert(bricks::utility::type_list::type_list_like<List>);
static_assert(!bricks::utility::type_list::type_list_like<int>);
static_assert(List::contains<A>());
static_assert(List::contains<B>());
static_assert(!List::contains<int>());
static_assert(List::index_of<A>() == 0);
static_assert(List::index_of<B>() == 1);
static_assert(List::index_of<C>() == 2);

static_assert(bricks::utility::type_list::contains_type<B, A, B, C>);
static_assert(!bricks::utility::type_list::contains_type<int, A, B, C>);
static_assert(bricks::utility::type_list::type_index_v<C, A, B, C> == 2);

static_assert(bricks::utility::type_list::contains<A, List>);
static_assert(!bricks::utility::type_list::contains<int, List>);
static_assert(bricks::utility::type_list::index_v<C, List> == 2);
static_assert(std::is_same_v<bricks::utility::type_list::to_variant_t<List>, std::variant<A, B, C>>);
static_assert(std::is_same_v<List::variant_type, std::variant<A, B, C>>);

using DuplicateList = bricks::utility::type_list::type<A, B, A, C, B>;
using UniqueList = bricks::utility::type_list::type<A, B, C>;
static_assert(std::is_same_v<bricks::utility::type_list::unique_t<DuplicateList>, UniqueList>);
static_assert(std::is_same_v<DuplicateList::unique, UniqueList>);

using OtherList = bricks::utility::type_list::type<C, D>;
using UnionList = bricks::utility::type_list::type<A, B, C, D>;
static_assert(std::is_same_v<bricks::utility::type_list::union_t<List, OtherList>, UnionList>);
static_assert(std::is_same_v<List::union_with<OtherList>, UnionList>);

using IntersectionList = bricks::utility::type_list::type<C>;
static_assert(std::is_same_v<bricks::utility::type_list::intersection_t<List, OtherList>, IntersectionList>);
static_assert(std::is_same_v<List::intersection_with<OtherList>, IntersectionList>);

using DifferenceList = bricks::utility::type_list::type<A, B>;
static_assert(std::is_same_v<bricks::utility::type_list::difference_t<List, OtherList>, DifferenceList>);
static_assert(std::is_same_v<List::difference_with<OtherList>, DifferenceList>);

static_assert(bricks::utility::type_list::is_subset<IntersectionList, List>);
static_assert(!bricks::utility::type_list::is_subset<OtherList, List>);
static_assert(IntersectionList::is_subset_of<List>());
static_assert(bricks::utility::type_list::set_equal<DuplicateList, UniqueList>);
static_assert(DuplicateList::set_equal<UniqueList>());

using MixedList = bricks::utility::type_list::type<A, int>;
static_assert(bricks::utility::type_list::all<List, IsClass>);
static_assert(!bricks::utility::type_list::all<MixedList, IsClass>);
static_assert(List::all<IsClass>());
static_assert(!MixedList::all<IsClass>());
static_assert(bricks::utility::type_list::any<MixedList, IsIntegral>);
static_assert(!bricks::utility::type_list::any<List, IsIntegral>);
static_assert(MixedList::any<IsIntegral>());
static_assert(!List::any<IsIntegral>());

using PointerList = bricks::utility::type_list::type<A*, B*, C*>;
static_assert(std::is_same_v<bricks::utility::type_list::map_t<List, AddPointer>, PointerList>);
static_assert(std::is_same_v<List::map<AddPointer>, PointerList>);

static_assert(List::match(B{},
                          [](const A&) { return MatchResult{1}; },
                          [](const B&) { return MatchResult{2}; },
                          [](const C&) { return MatchResult{3}; })
                  .value == 2);
static_assert(bricks::utility::type_list::match<List>(C{},
                                                       [](const A&) { return MatchResult{1}; },
                                                       [](const B&) { return MatchResult{2}; },
                                                       [](const C&) { return MatchResult{3}; })
                  .value == 3);

} // namespace

int main() {}
