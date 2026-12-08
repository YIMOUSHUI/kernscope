#pragma once

#include "kernscope/m2_types.h"

#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace kernscope {

using LiveAllocations = std::unordered_map<std::uint64_t, ks_m2_alloc_info>;

struct M2Group {
    std::int32_t stackId;
    std::uint64_t callSite;
    std::uint64_t count;
    std::uint64_t bytes;
    std::uint64_t maxAgeNs;
};

struct StreamTracker {
    LiveAllocations live;
    std::uint64_t matched = 0;
    std::uint64_t unmatched = 0;
    std::uint64_t foreignMatched = 0;
    std::uint64_t crossCpu = 0;
    std::uint64_t replaced = 0;

    void record(const ks_m2_event& event, const ks_m2_config& filter);
};

struct M2Snapshot {
    std::uint64_t candidateCount = 0;
    std::uint64_t candidateBytes = 0;
    std::vector<M2Group> topLeaks;
    std::vector<M2Group> topLive;
};

M2Snapshot summarizeLive(const LiveAllocations& allocations, std::uint64_t now,
                         std::uint64_t minimumAgeNs, std::size_t topN);

} // namespace kernscope
