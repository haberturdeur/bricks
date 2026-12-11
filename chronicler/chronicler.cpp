#include "bricks/chronicler.hpp"

#include <algorithm>

namespace bricks::chronicler {

using detail::collect_used_sector_indices;

Chronicler::Chronicler(detail::Geometry geometry, PartitionHandle partition, detail::Metadata&& metadata,
                       detail::DataSector&& data_sector, std::uint8_t session_id)
    : m_geometry(geometry), m_partition(partition), m_metadata(std::move(metadata)),
      m_active_sector(std::move(data_sector)), m_sector_sizes(geometry.data_sector_count, 0),
      m_sector_sizes_valid(geometry.data_sector_count, false) {
    m_session_id = session_id;
    if (m_active_sector) {
        if (m_active_sector->session_id() == m_session_id)
            m_next_sector_flags = m_active_sector->sector_flags();

        if (m_metadata.head() < m_sector_sizes.size()) {
            m_sector_sizes[m_metadata.head()] = m_active_sector->size();
            m_sector_sizes_valid[m_metadata.head()] = true;
        }
    }
}

Chronicler::Chronicler(Chronicler&& other) noexcept
    : m_geometry(other.m_geometry), m_partition(other.m_partition), m_metadata(std::move(other.m_metadata)),
      m_active_sector(std::move(other.m_active_sector)), m_cached_sector(std::move(other.m_cached_sector)),
      m_cached_sector_idx(other.m_cached_sector_idx), m_sector_sizes(std::move(other.m_sector_sizes)),
      m_sector_sizes_valid(std::move(other.m_sector_sizes_valid)), m_sync_callback(other.m_sync_callback),
      m_sync_ctx(other.m_sync_ctx), m_last_gc_sector(other.m_last_gc_sector),
      m_last_disposable_sector(other.m_last_disposable_sector), m_session_id(other.m_session_id),
      m_next_sector_flags(other.m_next_sector_flags), m_append_faulted(other.m_append_faulted) {}

void Chronicler::_invalidate_cache() {
    m_cached_sector.reset();
    m_cached_sector_idx = std::numeric_limits<std::size_t>::max();
}

detail::DataSector& Chronicler::_cached_sector(std::size_t idx) const {
    if (!m_cached_sector || m_cached_sector_idx != idx) {
        m_cached_sector_idx = idx;
        m_cached_sector.emplace(detail::DataSector::load(m_geometry, m_partition, idx));
        if (idx < m_sector_sizes.size()) {
            m_sector_sizes[idx] = m_cached_sector->size();
            m_sector_sizes_valid[idx] = true;
        }
    }

    return *m_cached_sector;
}

std::uint8_t Chronicler::_read_sector_session_id(std::size_t idx) const {
    const std::size_t partition_sector = idx + m_geometry.metadata_sector_count;
    SectorHandle sector(m_partition, partition_sector);
    return sector.read_byte(0);
}

bool Chronicler::_sector_matches_session(std::size_t idx) const {
    if (idx == m_metadata.head() && m_active_sector)
        return m_active_sector->session_id() == m_session_id;

    return _read_sector_session_id(idx) == m_session_id;
}

void Chronicler::_mark_other_sessions_disposable() {
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (_read_sector_session_id(sector_idx) == m_session_id)
            continue;

        m_metadata.mark_disposable(sector_idx);
    }
}

std::optional<Chronicler> Chronicler::load(PartitionHandle partition, std::uint8_t session_id,
                                           bool dispose_other_sessions) {
    detail::Geometry geometry(partition);
    std::optional<detail::Metadata> metadata = detail::Metadata::load(geometry, partition);
    if (!metadata)
        return std::nullopt;

    detail::DataSector active = detail::DataSector::load(geometry, partition, metadata->head());
    const auto indices = collect_used_sector_indices(*metadata, geometry);
    std::optional<std::uint32_t> expected_first_entry_id;
    if (indices.size() == 1 && !metadata->has_wrapped()) {
        expected_first_entry_id = 1;
    } else if (indices.size() >= 2) {
        const auto previous = detail::DataSector::load(geometry, partition, indices[indices.size() - 2]);
        if (previous.committed())
            expected_first_entry_id = previous.next_entry_id();
    }

    const bool entry_id_matches = !expected_first_entry_id || active.first_entry_id() == *expected_first_entry_id;
    if (!active.committed(metadata->generation()) || !entry_id_matches) {
        const std::uint32_t recovered_first_entry_id =
            expected_first_entry_id.value_or(active.first_entry_id() != 0 ? active.first_entry_id() : 1);
        const bool fields_are_complete =
            active.session_id() == session_id && active.first_entry_id() == recovered_first_entry_id;
        const std::uint8_t sector_flags = fields_are_complete ? active.sector_flags() : 0;
        if (fields_are_complete && active.can_complete_commit(metadata->generation())) {
            active.complete_commit(metadata->generation());
        } else {
            active = detail::DataSector::create(geometry, partition, metadata->head(), session_id, sector_flags,
                                                recovered_first_entry_id, metadata->generation());
        }
    }

    Chronicler out(geometry, partition, std::move(*metadata), std::move(active), session_id);
    if (dispose_other_sessions)
        out._mark_other_sessions_disposable();

    return out;
}

Chronicler Chronicler::create(PartitionHandle partition, std::uint8_t session_id, bool dispose_other_sessions) {
    detail::Geometry geometry(partition);
    detail::Metadata metadata = detail::Metadata::create(geometry, partition);
    const auto head = metadata.head();
    const auto generation = metadata.generation();
    auto active = detail::DataSector::create(geometry, partition, head, session_id, 0, 1, generation);

    Chronicler out(geometry, partition, std::move(metadata), std::move(active), session_id);
    if (dispose_other_sessions)
        out._mark_other_sessions_disposable();

    return out;
}

Chronicler Chronicler::load_or_create(PartitionHandle partition, std::uint8_t session_id, bool dispose_other_sessions) {
    std::optional<Chronicler> loaded = load(partition, session_id, dispose_other_sessions);
    if (loaded)
        return std::move(*loaded);

    return create(partition, session_id, dispose_other_sessions);
}

void Chronicler::push(std::span<const std::uint8_t> data, bool should_sync) {
    (void)push_with_handle(data, should_sync);
}

Chronicler::EntryHandle Chronicler::push_with_handle(std::span<const std::uint8_t> data, bool should_sync) {
    assert(data.size() > 0);
    assert(data.size() <= detail::Geometry::max_entry_size);
    return _push(data, should_sync, false, 0, nullptr, nullptr).value();
}

std::optional<Chronicler::EntryHandle> Chronicler::push_preserving(std::span<const std::uint8_t> data, bool should_sync,
                                                                   std::size_t reserve_size,
                                                                   IterateCallback may_discard, void* ctx) {
    const auto fits = [this](std::size_t size) {
        return size != 0 && size <= detail::Geometry::max_entry_size &&
               m_geometry.data_offset + detail::Geometry::record_overhead + size <= m_geometry.sector_size;
    };
    constexpr std::size_t handle_capacity = std::size_t{std::numeric_limits<std::uint16_t>::max()} + 1;
    if (m_geometry.data_sector_count > handle_capacity ||
        m_geometry.sector_size / (detail::Geometry::record_overhead + 1) > handle_capacity || !fits(data.size()) ||
        (reserve_size != 0 && !fits(reserve_size)))
        return std::nullopt;

    return _push(data, should_sync, true, reserve_size, may_discard, ctx);
}

bool Chronicler::_may_overwrite(std::size_t idx, IterateCallback may_discard, void* ctx) const {
    if (!m_metadata.has_wrapped() && !m_metadata.is_sector_used(idx))
        return true;

    const auto& sector = idx == m_metadata.head() ? *m_active_sector : _cached_sector(idx);
    if (sector.size() == 0)
        return true;

    if (!may_discard)
        return false;

    std::vector<std::uint8_t> scratch;
    for (std::size_t index = 0; index < sector.size(); ++index) {
        scratch.resize(sector.entry_size(index));
        sector.read(index, scratch);
        const EntryHandle handle{.sector = static_cast<std::uint16_t>(idx),
                                 .index = static_cast<std::uint16_t>(index),
                                 .entry_id = sector.entry_id(index)};
        if (!may_discard({.handle = handle, .session_id = sector.session_id(), .ordinal = index}, scratch, ctx))
            return false;
    }

    return true;
}

std::optional<Chronicler::EntryHandle> Chronicler::_push(std::span<const std::uint8_t> data, bool should_sync,
                                                         bool preserve, std::size_t reserve_size,
                                                         IterateCallback may_discard, void* ctx) {

    SyncCallback callback = nullptr;
    void* callback_ctx = nullptr;
    EntryHandle handle{};
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        if (m_append_faulted)
            return std::nullopt;

        const auto head = m_metadata.head();
        const auto successor = [this](std::size_t index) { return (index + 1) % m_geometry.data_sector_count; };
        const bool current_session = m_active_sector->session_id() == m_session_id;
        // A torn first record seals a sector without committing any entries.
        // Reuse it for a checked append instead of consuming the next sector.
        const bool repair_empty_head =
            preserve && current_session && m_active_sector->sealed() && m_active_sector->size() == 0;
        const bool rollover = !repair_empty_head && (!current_session || !m_active_sector->can_append(data.size()));
        if (preserve) {
            const auto write_sector = rollover ? successor(head) : head;
            if (rollover && !_may_overwrite(write_sector, may_discard, ctx))
                return std::nullopt;

            const auto reserve_sector = successor(write_sector);
            if (reserve_size != 0 &&
                (reserve_sector == write_sector || !_may_overwrite(reserve_sector, may_discard, ctx)))
                return std::nullopt;
        }

        // A failed flash write can leave the in-memory head ahead of its
        // committed data. Only a fresh load can resolve that condition.
        m_append_faulted = true;
        if (rollover || repair_empty_head) {
            const auto first_entry_id = m_active_sector->next_entry_id();
            _invalidate_cache();
            if (rollover)
                m_metadata.advance_head();

            m_active_sector.emplace(detail::DataSector::create(m_geometry, m_partition, m_metadata.head(), m_session_id,
                                                               m_next_sector_flags, first_entry_id,
                                                               m_metadata.generation()));
            const auto head_idx = m_metadata.head();
            if (head_idx < m_sector_sizes.size()) {
                m_sector_sizes[head_idx] = 0;
                m_sector_sizes_valid[head_idx] = true;
            }
        }

        const std::size_t local_index = m_active_sector->size();
        assert(m_metadata.head() <= std::numeric_limits<std::uint16_t>::max());
        assert(local_index <= std::numeric_limits<std::uint16_t>::max());
        handle.sector = static_cast<std::uint16_t>(m_metadata.head());
        handle.index = static_cast<std::uint16_t>(local_index);

        m_active_sector->push(data, should_sync);
        handle.entry_id = m_active_sector->entry_id(local_index);
        if (m_metadata.head() < m_sector_sizes.size()) {
            m_sector_sizes[m_metadata.head()] = m_active_sector->size();
            m_sector_sizes_valid[m_metadata.head()] = true;
        }

        if (m_active_sector->sealed() && m_active_sector->all_entries_disposable())
            m_metadata.mark_disposable(m_metadata.head());

        m_append_faulted = false;

        if (should_sync && m_sync_callback) {
            callback = m_sync_callback;
            callback_ctx = m_sync_ctx;
        }
    }

    if (should_sync && callback)
        callback(*this, data, callback_ctx);

    return handle;
}

std::size_t Chronicler::read(std::size_t idx, std::span<std::uint8_t> data) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        bool is_head = sector_idx == m_metadata.head();
        if (is_head) {
            const std::size_t sector_size = m_active_sector->size();
            if (remaining >= sector_size) {
                remaining -= sector_size;
                continue;
            }

            return m_active_sector->read(remaining, data);
        }

        detail::DataSector* sector = nullptr;
        std::size_t sector_size = 0;
        if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector = &_cached_sector(sector_idx);
            sector_size = sector->size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        if (!sector)
            sector = &_cached_sector(sector_idx);

        return sector->read(remaining, data);
    }

    assert(false && "index out of range");
    return 0;
}

std::size_t Chronicler::entry_size(std::size_t idx) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        const bool is_head = sector_idx == m_metadata.head();
        if (is_head) {
            const std::size_t sector_size = m_active_sector->size();
            if (remaining >= sector_size) {
                remaining -= sector_size;
                continue;
            }

            return m_active_sector->entry_size(remaining);
        }

        detail::DataSector* sector = nullptr;
        std::size_t sector_size = 0;
        if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector = &_cached_sector(sector_idx);
            sector_size = sector->size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        if (!sector)
            sector = &_cached_sector(sector_idx);

        return sector->entry_size(remaining);
    }

    assert(false && "index out of range");
    return 0;
}

std::uint32_t Chronicler::entry_id(std::size_t idx) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        const bool is_head = sector_idx == m_metadata.head();

        // A sector whose size is known isn't loaded for its first id: that reads all its records, and drops the one
        // cached, which a search by id among several would do again and again.
        const bool sized = !is_head && sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx];
        const detail::DataSector* sector = is_head ? &*m_active_sector : sized ? nullptr : &_cached_sector(sector_idx);
        const std::size_t size = sector ? sector->size() : m_sector_sizes[sector_idx];

        if (remaining >= size) {
            remaining -= size;
            continue;
        }

        if (sector)
            return sector->entry_id(remaining);

        const SectorHandle flash(m_partition, sector_idx + m_geometry.metadata_sector_count);
        return detail::DataSector::advance_entry_id(flash.read(detail::Geometry::sector_first_entry_id_offset),
                                                    remaining);
    }

    assert(false && "index out of range");
    return 0;
}

void Chronicler::mark_synced(std::size_t idx) {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        bool is_head = sector_idx == m_metadata.head();
        if (is_head) {
            const std::size_t sector_size = m_active_sector->size();
            if (remaining >= sector_size) {
                remaining -= sector_size;
                continue;
            }

            m_active_sector->mark_synced(remaining);
            return;
        }

        detail::DataSector* sector = nullptr;
        std::size_t sector_size = 0;
        if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector = &_cached_sector(sector_idx);
            sector_size = sector->size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        if (!sector)
            sector = &_cached_sector(sector_idx);

        sector->mark_synced(remaining);
        return;
    }

    assert(false && "index out of range");
}

bool Chronicler::mark_synced(EntryHandle handle) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (handle.sector >= m_geometry.data_sector_count)
        return false;

    if (!m_metadata.is_sector_used(handle.sector))
        return false;

    if (_read_sector_session_id(handle.sector) != m_session_id)
        return false;

    detail::DataSector* sector = nullptr;
    if (handle.sector == m_metadata.head()) {
        sector = &*m_active_sector;
    } else {
        sector = &_cached_sector(handle.sector);
    }

    if (handle.index >= sector->size())
        return false;

    if (handle.entry_id != sector->entry_id(handle.index))
        return false;

    sector->mark_synced(handle.index);
    return true;
}

bool Chronicler::is_synced(std::size_t idx) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        bool is_head = sector_idx == m_metadata.head();
        if (is_head) {
            const std::size_t sector_size = m_active_sector->size();
            if (remaining >= sector_size) {
                remaining -= sector_size;
                continue;
            }

            return m_active_sector->is_synced(remaining);
        }

        detail::DataSector* sector = nullptr;
        std::size_t sector_size = 0;
        if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector = &_cached_sector(sector_idx);
            sector_size = sector->size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        if (!sector)
            sector = &_cached_sector(sector_idx);

        return sector->is_synced(remaining);
    }

    assert(false && "index out of range");
    return false;
}

std::optional<std::size_t> Chronicler::get_unsynced() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t base = 0;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        bool is_head = sector_idx == m_metadata.head();
        if (is_head) {
            if (auto local = m_active_sector->find_unsynced())
                return base + *local;

            base += m_active_sector->size();
        } else {
            detail::DataSector& sector = _cached_sector(sector_idx);
            if (auto local = sector.find_unsynced())
                return base + *local;

            base += sector.size();
        }
    }

    return std::nullopt;
}

bool Chronicler::mark_entry_disposable(std::size_t idx) {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        const bool is_head = sector_idx == m_metadata.head();
        detail::DataSector* sector = nullptr;
        std::size_t sector_size = 0;
        if (is_head) {
            sector = &*m_active_sector;
            sector_size = sector->size();
        } else if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector = &_cached_sector(sector_idx);
            sector_size = sector->size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        if (!sector)
            sector = &_cached_sector(sector_idx);

        sector->mark_entry_disposable(remaining);
        if (sector->all_entries_disposable() && (!is_head || sector->sealed()))
            m_metadata.mark_disposable(sector_idx);

        return true;
    }

    assert(false && "index out of range");
    return false;
}

bool Chronicler::mark_disposable(std::size_t idx) {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::size_t remaining = idx;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        const bool is_head = sector_idx == m_metadata.head();
        std::size_t sector_size = 0;
        if (is_head) {
            sector_size = m_active_sector->size();
        } else if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            sector_size = m_sector_sizes[sector_idx];
        } else {
            sector_size = _cached_sector(sector_idx).size();
        }

        if (remaining >= sector_size) {
            remaining -= sector_size;
            continue;
        }

        return m_metadata.mark_disposable(sector_idx);
    }

    assert(false && "index out of range");
    return false;
}

void Chronicler::set_sync_callback(SyncCallback callback, void* ctx) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_sync_callback = callback;
    m_sync_ctx = ctx;
}

void Chronicler::set_sector_flags(std::uint8_t flags) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_next_sector_flags = flags;
}

std::uint8_t Chronicler::session_id() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_session_id;
}

std::uint8_t Chronicler::sector_flags() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_active_sector && m_active_sector->session_id() == m_session_id)
        return m_active_sector->sector_flags();

    return m_next_sector_flags;
}

std::size_t Chronicler::size() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_geometry.data_sector_count == 0)
        return 0;

    std::size_t total = 0;
    for (auto sector_idx : collect_used_sector_indices(m_metadata, m_geometry)) {
        if (!_sector_matches_session(sector_idx))
            continue;

        if (sector_idx == m_metadata.head()) {
            total += m_active_sector->size();
        } else if (sector_idx < m_sector_sizes_valid.size() && m_sector_sizes_valid[sector_idx]) {
            total += m_sector_sizes[sector_idx];
        } else {
            total += _cached_sector(sector_idx).size();
        }
    }

    return total;
}

std::size_t Chronicler::iterate(IterateCallback callback, void* ctx, IterationScope scope, IterationOrder order) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!callback || !m_active_sector)
        return 0;

    struct SectorView {
        std::size_t idx;
        std::uint8_t session_id;
        bool is_head;
    };

    std::vector<SectorView> sectors;
    const auto indices = collect_used_sector_indices(m_metadata, m_geometry);
    sectors.reserve(indices.size());
    for (const auto idx : indices) {
        const bool is_head = idx == m_metadata.head();
        const auto session_id = is_head ? m_active_sector->session_id() : _read_sector_session_id(idx);

        if (scope == IterationScope::CurrentSession && session_id != m_session_id)
            continue;

        sectors.push_back(SectorView{.idx = idx, .session_id = session_id, .is_head = is_head});
    }

    std::size_t emitted = 0;

    // False once the callback has had enough. The sector is read at once: boot goes over the journal several times, and
    // a few flash reads for each record made that 2.3 s for each thousand records on an ESP32-S3.
    const auto emit = [&](const SectorView& view) {
        const detail::DataSector& sector = view.is_head ? *m_active_sector : _cached_sector(view.idx);
        const auto contents = sector.contents();
        const auto records = sector.records(contents);

        for (std::size_t i = 0; i < records.size(); ++i) {
            const auto at = order == IterationOrder::OldestFirst ? i : records.size() - 1 - i;
            assert(view.idx <= std::numeric_limits<std::uint16_t>::max());
            assert(at <= std::numeric_limits<std::uint16_t>::max());
            IterationEntry entry{};
            entry.handle.sector = static_cast<std::uint16_t>(view.idx);
            entry.handle.index = static_cast<std::uint16_t>(at);
            entry.handle.entry_id = sector.entry_id(at);
            entry.session_id = view.session_id;
            entry.ordinal = emitted;

            if (!callback(entry, records[at], ctx))
                return false;

            ++emitted;
        }

        return true;
    };

    if (order == IterationOrder::NewestFirst)
        std::ranges::reverse(sectors);

    for (const auto& view : sectors) {
        if (!emit(view))
            break;
    }

    return emitted;
}

bool Chronicler::sweep_synced_sector() {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto indices = collect_used_sector_indices(m_metadata, m_geometry);
    if (indices.empty())
        return false;

    std::size_t start = m_last_gc_sector % indices.size();
    for (std::size_t offset = 0; offset < indices.size(); ++offset) {
        const std::size_t idx = indices[(start + offset) % indices.size()];
        if (!_sector_matches_session(idx))
            continue;

        bool is_head = idx == m_metadata.head();

        bool ready = false;
        if (is_head)
            ready = m_active_sector->all_required_synced();
        else {
            detail::DataSector& sector = _cached_sector(idx);
            ready = sector.all_required_synced();
        }

        if (ready && m_metadata.mark_full_and_synced(idx)) {
            m_last_gc_sector = (start + offset + 1) % indices.size();
            return true;
        }
    }

    m_last_gc_sector = 0;
    return false;
}

bool Chronicler::sweep_disposable_sector() {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto indices = collect_used_sector_indices(m_metadata, m_geometry);
    if (indices.empty())
        return false;

    std::vector<std::size_t> filtered;
    filtered.reserve(indices.size());
    for (auto idx : indices) {
        if (_sector_matches_session(idx))
            filtered.push_back(idx);
    }

    if (filtered.empty())
        return false;

    std::size_t cursor = m_last_disposable_sector;
    if (cursor >= filtered.size())
        cursor = 0;

    const std::size_t sector_idx = filtered[cursor];
    if (sector_idx == m_metadata.head())
        return false;

    if (!m_metadata.is_disposable(sector_idx))
        return false;

    const std::size_t partition_sector = sector_idx + m_geometry.metadata_sector_count;
    m_partition.erase_sectors(partition_sector, 1);
    if (m_cached_sector && m_cached_sector_idx == sector_idx)
        _invalidate_cache();

    if (sector_idx < m_sector_sizes.size()) {
        m_sector_sizes[sector_idx] = 0;
        m_sector_sizes_valid[sector_idx] = true;
    }

    m_last_disposable_sector = (cursor + 1) % filtered.size();
    return true;
}

} // namespace bricks::chronicler
