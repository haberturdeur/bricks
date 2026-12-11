#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace bricks::chronicler {

/**
 * @brief An append-only journal with Chronicler's semantics and API, on whatever storage it implements.
 *
 * `Chronicler` is the implementation on flash partitions; another may keep the same records on other storage (an SD
 * card on a bigger device). What an implementation must keep, beyond these signatures, is Chronicler's behaviour: sessions
 * on one ring (`load` and `create`, optionally disposing the other sessions), `push_preserving` refusing without a
 * change when a record it would overwrite is not discardable, `iterate` by scope and order, durable sync flags, and
 * handles and ids that name a record for its life. See chronicler/docs/journal.md.
 */
template <class J>
concept Journal = std::move_constructible<J> &&
                  requires(J& log, const J& view, typename J::Partition partition, std::uint8_t session, bool flag,
                           std::span<const std::uint8_t> bytes, std::span<std::uint8_t> out, std::size_t index,
                           typename J::EntryHandle handle, typename J::IterateCallback callback, void* context) {
                      typename J::IterationEntry;
                      typename J::IterationScope;
                      typename J::IterationOrder;
                      { J::load(partition, session, flag) } -> std::same_as<std::optional<J>>;
                      { J::create(partition, session, flag) } -> std::same_as<J>;
                      { J::data_sector_count(partition) } -> std::convertible_to<std::size_t>;
                      { log.push_preserving(bytes, flag, index, callback, context) }
                          -> std::same_as<std::optional<typename J::EntryHandle>>;
                      { view.iterate(callback, context, typename J::IterationScope{}, typename J::IterationOrder{}) }
                          -> std::convertible_to<std::size_t>;
                      { log.mark_synced(handle) } -> std::convertible_to<bool>;
                      log.mark_synced(index);
                      { view.is_synced(index) } -> std::convertible_to<bool>;
                      { view.get_unsynced() } -> std::same_as<std::optional<std::size_t>>;
                      { view.read(index, out) } -> std::convertible_to<std::size_t>;
                      { view.entry_id(index) } -> std::convertible_to<std::uint32_t>;
                      { view.session_id() } -> std::convertible_to<std::uint8_t>;
                      { view.size() } -> std::convertible_to<std::size_t>;
                      { view.max_record_size() } -> std::convertible_to<std::size_t>;
                  };

} // namespace bricks::chronicler
