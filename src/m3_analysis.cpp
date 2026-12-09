#include "m3_analysis.hpp"

#include <algorithm>
#include <cstring>
#include <numeric>

namespace kernscope {

std::uint64_t histogramPercentile(const ks_m3_sched_stats& stats, unsigned perMille)
{
    const auto total = std::accumulate(std::begin(stats.wait_hist_us), std::end(stats.wait_hist_us),
                                       std::uint64_t{0});
    if (!total)
        return 0;
    const auto fraction = std::clamp(perMille, 1U, 1000U);
    const auto rank = total / 1000 * fraction + (total % 1000 * fraction + 999) / 1000;
    std::uint64_t seen = 0;
    for (unsigned i = 0; i < KS_M3_HIST_BUCKETS; ++i) {
        seen += stats.wait_hist_us[i];
        if (seen >= rank) {
            // Report the exclusive bucket upper bound. The saturated bucket
            // uses the observed maximum rounded up to whole microseconds.
            return i == KS_M3_HIST_BUCKETS - 1 ?
                stats.max_wait_ns / 1000 + (stats.max_wait_ns % 1000 != 0) : 1ULL << i;
        }
    }
    return 0;
}

bool validCharge(const ks_m3_spike_event& event) noexcept
{
    if (event.hardirq_ns > event.wait_ns ||
        event.softirq_ns > event.wait_ns - event.hardirq_ns ||
        event.preemptor_ns != event.wait_ns - event.hardirq_ns - event.softirq_ns)
        return false;
    const bool migrated = event.wake_cpu != event.run_cpu;
    return migrated == ((event.flags & KS_M3_FLAG_RUNQ_MIGRATED) != 0) &&
           (!migrated || (!event.hardirq_ns && !event.softirq_ns));
}

namespace {

bool moreSevere(const ks_m3_spike_event& a, const ks_m3_spike_event& b)
{
    return a.wait_ns > b.wait_ns || (a.wait_ns == b.wait_ns && a.ts_ns < b.ts_ns);
}

} // namespace

M3Analysis::M3Analysis(std::size_t limit) : limit_(limit)
{
    heap_.reserve(limit);
}

void M3Analysis::record(const ks_m3_spike_event& event)
{
    irqAttributed += (event.flags & KS_M3_FLAG_IRQ_ATTRIBUTED) != 0;
    softirqAttributed += event.softirq_ns != 0;
    runqMigrated += (event.flags & KS_M3_FLAG_RUNQ_MIGRATED) != 0;
    snapshotsUnavailable += (event.flags & KS_M3_FLAG_IRQ_SNAPSHOT_UNAVAILABLE) != 0;

    std::string comm(event.prev_comm, strnlen(event.prev_comm, sizeof(event.prev_comm)));
    if (comm.empty())
        comm = event.flags & KS_M3_FLAG_PREV_IDLE ? "(idle)" : "(unknown)";
    auto& preemptor = preemptors_.try_emplace(comm, M3Preemptor {comm, 0, 0}).first->second;
    ++preemptor.count;
    preemptor.totalNs += event.preemptor_ns;

    if (!limit_)
        return;
    if (heap_.size() < limit_) {
        heap_.push_back(event);
        std::push_heap(heap_.begin(), heap_.end(), moreSevere);
    } else if (moreSevere(event, heap_.front())) {
        std::pop_heap(heap_.begin(), heap_.end(), moreSevere);
        heap_.back() = event;
        std::push_heap(heap_.begin(), heap_.end(), moreSevere);
    }
}

std::vector<ks_m3_spike_event> M3Analysis::spikes() const
{
    auto result = heap_;
    std::sort(result.begin(), result.end(), moreSevere);
    return result;
}

std::vector<M3Preemptor> M3Analysis::preemptors() const
{
    std::vector<M3Preemptor> result;
    result.reserve(preemptors_.size());
    for (const auto& entry : preemptors_)
        result.push_back(entry.second);
    const auto count = std::min(result.size(), limit_);
    std::partial_sort(result.begin(), result.begin() + count, result.end(), [](const auto& a, const auto& b) {
        if (a.count != b.count)
            return a.count > b.count;
        if (a.totalNs != b.totalNs)
            return a.totalNs > b.totalNs;
        return a.comm < b.comm;
    });
    result.resize(count);
    return result;
}

} // namespace kernscope
