#include "m2_analysis.hpp"

#include <algorithm>
#include <map>
#include <utility>

namespace kernscope {

void StreamTracker::record(const ks_m2_event& event, const ks_m2_config& filter)
{
    if (event.type == KS_M2_KMALLOC_STREAM) {
        const auto allocation = ks_m2_alloc_info {event.ts_ns, event.bytes_req, event.bytes_alloc,
            event.pid, event.tid, event.stack_id, event.cpu, event.call_site, event.gfp_flags};
        if (!live.insert_or_assign(event.ptr, allocation).second)
            ++replaced;
    } else if (event.type == KS_M2_KFREE_STREAM) {
        const bool selected = (!filter.target_pid || filter.target_pid == event.pid) &&
                              (!filter.target_tid || filter.target_tid == event.tid);
        const auto found = live.find(event.ptr);
        if (found != live.end() && found->second.ts_ns <= event.ts_ns) {
            ++matched;
            if (found->second.cpu != event.cpu)
                ++crossCpu;
            if (!selected)
                ++foreignMatched;
            live.erase(found);
        } else if (selected) {
            ++unmatched;
        }
    }
}

namespace {

using GroupMap = std::map<std::pair<std::int32_t, std::uint64_t>, M2Group>;

void accumulate(GroupMap& groups, const ks_m2_alloc_info& allocation, std::uint64_t age)
{
    const auto stackId = allocation.stack_id >= 0 ? allocation.stack_id : -1;
    const auto key = std::make_pair(stackId, stackId >= 0 ? 0 : allocation.call_site);
    auto& group = groups.try_emplace(key, M2Group {stackId, allocation.call_site, 0, 0, 0}).first->second;
    if (allocation.call_site < group.callSite)
        group.callSite = allocation.call_site;
    ++group.count;
    group.bytes += allocation.bytes_alloc;
    group.maxAgeNs = std::max(group.maxAgeNs, age);
}

std::vector<M2Group> topGroups(const GroupMap& groups, std::size_t limit)
{
    std::vector<M2Group> sorted;
    sorted.reserve(groups.size());
    for (const auto& item : groups)
        sorted.push_back(item.second);
    const auto count = std::min(sorted.size(), limit);
    std::partial_sort(sorted.begin(), sorted.begin() + count, sorted.end(),
        [](const auto& a, const auto& b) {
            if (a.bytes != b.bytes)
                return a.bytes > b.bytes;
            if (a.count != b.count)
                return a.count > b.count;
            if (a.callSite != b.callSite)
                return a.callSite < b.callSite;
            return a.stackId < b.stackId;
        });
    sorted.resize(count);
    return sorted;
}

} // namespace

M2Snapshot summarizeLive(const LiveAllocations& allocations, std::uint64_t now,
                         std::uint64_t minimumAgeNs, std::size_t topN)
{
    M2Snapshot snapshot;
    GroupMap leaks;
    GroupMap live;
    for (const auto& item : allocations) {
        const auto& allocation = item.second;
        const auto age = allocation.ts_ns <= now ? now - allocation.ts_ns : 0;
        accumulate(live, allocation, age);
        if (age >= minimumAgeNs) {
            ++snapshot.candidateCount;
            snapshot.candidateBytes += allocation.bytes_alloc;
            accumulate(leaks, allocation, age);
        }
    }
    snapshot.topLeaks = topGroups(leaks, topN);
    snapshot.topLive = topGroups(live, topN);
    return snapshot;
}

} // namespace kernscope
