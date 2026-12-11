#pragma once

#include "bricks/chronicler/data_sector.hpp"
#include "bricks/chronicler/journal.hpp"
#include "bricks/chronicler/metadata.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace bricks::chronicler {

class Chronicler {
  public:
    /// Where a journal lives: a flash partition.
    using Partition = PartitionHandle;

    struct EntryHandle {
        std::uint16_t sector;
        std::uint16_t index;
        std::uint32_t entry_id;
    };

    enum class IterationScope : std::uint8_t {
        CurrentSession,
        AllSessions,
    };

    enum class IterationOrder : std::uint8_t {
        OldestFirst,
        NewestFirst,
    };

    struct IterationEntry {
        EntryHandle handle;
        std::uint8_t session_id;
        std::size_t ordinal;
    };

    using SyncCallback = void (*)(Chronicler&, std::span<const std::uint8_t>, void*);
    using IterateCallback = bool (*)(const IterationEntry&, std::span<const std::uint8_t>, void*);

    static std::optional<Chronicler> load(PartitionHandle partition, std::uint8_t session_id,
                                          bool dispose_other_sessions);
    static Chronicler create(PartitionHandle partition, std::uint8_t session_id, bool dispose_other_sessions);
    static Chronicler load_or_create(PartitionHandle partition, std::uint8_t session_id, bool dispose_other_sessions);

    void push(std::span<const std::uint8_t> data, bool should_sync);
    /// Data sectors of a journal on `partition`: the ring a session's records share.
    static std::size_t data_sector_count(PartitionHandle partition) {
        return detail::Geometry(partition).data_sector_count;
    }

    /// Largest payload that fits one complete record in this partition's sector.
    std::size_t max_record_size() const {
        return std::min<std::size_t>(detail::Geometry::max_entry_size, m_geometry.sector_size - m_geometry.data_offset -
                                                                           detail::Geometry::record_overhead);
    }

    EntryHandle push_with_handle(std::span<const std::uint8_t> data, bool should_sync);
    /**
     * Append only if every record in a sector to be overwritten is discardable.
     * A nonzero reserve_size also checks that a record of that size can be
     * appended in the physical sector after the write sector. The reserve is
     * checked for this call and does not change flash.
     *
     * The predicate runs under the log mutex and must not call this instance.
     * Its ordinal is the record's index within its sector. A null predicate
     * protects all records. The predicate must rely on durable discard evidence.
     * A refusal leaves flash unchanged. After a flash failure, reload the log
     * before attempting another append.
     */
    std::optional<EntryHandle> push_preserving(std::span<const std::uint8_t> data, bool should_sync,
                                               std::size_t reserve_size, IterateCallback may_discard, void* ctx);
    std::size_t read(std::size_t idx, std::span<std::uint8_t> data) const;
    std::size_t entry_size(std::size_t idx) const;
    std::uint32_t entry_id(std::size_t idx) const;

    void mark_synced(std::size_t idx);
    bool mark_synced(EntryHandle handle);
    bool is_synced(std::size_t idx) const;
    std::optional<std::size_t> get_unsynced() const;
    bool mark_entry_disposable(std::size_t idx);
    bool mark_disposable(std::size_t idx);

    void set_sync_callback(SyncCallback callback, void* ctx);
    void set_sector_flags(std::uint8_t flags);
    std::uint8_t session_id() const;
    std::uint8_t sector_flags() const;
    std::size_t size() const;
    std::size_t iterate(IterateCallback callback, void* ctx, IterationScope scope = IterationScope::CurrentSession,
                        IterationOrder order = IterationOrder::OldestFirst) const;
    bool sweep_synced_sector();
    bool sweep_disposable_sector();

    template <typename Mapper>
    auto map_entries(Mapper&& mapper, IterationScope scope = IterationScope::CurrentSession,
                     IterationOrder order = IterationOrder::OldestFirst) const
        -> std::vector<
            std::decay_t<std::invoke_result_t<Mapper&, const IterationEntry&, std::span<const std::uint8_t>>>> {
        using mapped_t =
            std::decay_t<std::invoke_result_t<Mapper&, const IterationEntry&, std::span<const std::uint8_t>>>;
        struct Context {
            Mapper* mapper;
            std::vector<mapped_t>* out;
        };

        std::vector<mapped_t> out;
        Context context{&mapper, &out};
        const auto thunk = [](const IterationEntry& entry, std::span<const std::uint8_t> data, void* raw) {
            auto* typed = static_cast<Context*>(raw);
            typed->out->push_back(std::invoke(*typed->mapper, entry, data));
            return true;
        };

        iterate(thunk, &context, scope, order);
        return out;
    }

    Chronicler(const Chronicler&) = delete;
    Chronicler& operator=(const Chronicler&) = delete;

    Chronicler(Chronicler&&) noexcept;
    Chronicler& operator=(Chronicler&&) noexcept = delete;

    ~Chronicler() = default;

  private:
    detail::Geometry m_geometry;
    PartitionHandle m_partition;
    detail::Metadata m_metadata;
    std::optional<detail::DataSector> m_active_sector;
    mutable std::optional<detail::DataSector> m_cached_sector;
    mutable std::size_t m_cached_sector_idx = std::numeric_limits<std::size_t>::max();
    mutable std::vector<std::size_t> m_sector_sizes;
    mutable std::vector<bool> m_sector_sizes_valid;
    mutable std::mutex m_mutex;
    SyncCallback m_sync_callback = nullptr;
    void* m_sync_ctx = nullptr;
    std::size_t m_last_gc_sector = 0;
    std::size_t m_last_disposable_sector = 0;
    std::uint8_t m_session_id = 0;
    std::uint8_t m_next_sector_flags = 0;
    bool m_append_faulted = false;

    Chronicler(detail::Geometry geometry, PartitionHandle partition, detail::Metadata&& metadata,
               detail::DataSector&& data_sector, std::uint8_t session_id);

    void _invalidate_cache();
    std::optional<EntryHandle> _push(std::span<const std::uint8_t> data, bool should_sync, bool preserve,
                                     std::size_t reserve_size, IterateCallback may_discard, void* ctx);
    bool _may_overwrite(std::size_t idx, IterateCallback may_discard, void* ctx) const;
    detail::DataSector& _cached_sector(std::size_t idx) const;
    std::uint8_t _read_sector_session_id(std::size_t idx) const;
    bool _sector_matches_session(std::size_t idx) const;
    void _mark_other_sessions_disposable();
};

static_assert(Journal<Chronicler>);

} // namespace bricks::chronicler
