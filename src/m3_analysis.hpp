#pragma once

#include "kernscope/m3_types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace kernscope {

std::uint64_t histogramPercentile(const ks_m3_sched_stats& stats, unsigned perMille);
bool validCharge(const ks_m3_spike_event& event) noexcept;

struct M3Preemptor {
    std::string comm;
    std::uint64_t count = 0;
    std::uint64_t totalNs = 0;
};

class M3Analysis {
public:
    explicit M3Analysis(std::size_t limit);
    void record(const ks_m3_spike_event& event);
    std::vector<ks_m3_spike_event> spikes() const;
    std::vector<M3Preemptor> preemptors() const;

    std::uint64_t irqAttributed = 0;
    std::uint64_t softirqAttributed = 0;
    std::uint64_t runqMigrated = 0;
    std::uint64_t snapshotsUnavailable = 0;

private:
    std::size_t limit_;
    std::vector<ks_m3_spike_event> heap_;
    std::unordered_map<std::string, M3Preemptor> preemptors_;
};

} // namespace kernscope
