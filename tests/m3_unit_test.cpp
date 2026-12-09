#include "irq_names.hpp"
#include "kernscope/m3_math.h"
#include "m3_analysis.hpp"
#include "m3_options.hpp"

#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <type_traits>

static_assert(sizeof(ks_m3_config) == 24 && alignof(ks_m3_config) == 8);
static_assert(offsetof(ks_m3_config, thresh_ns) == 16);
static_assert(sizeof(ks_m3_cpu_irq_stats) == 320 && alignof(ks_m3_cpu_irq_stats) == 64);
static_assert(offsetof(ks_m3_cpu_irq_stats, last_irq) == 44);
static_assert(offsetof(ks_m3_cpu_irq_stats, softirq_total_ns) == 64);
static_assert(offsetof(ks_m3_cpu_irq_stats, softirq_nested_hardirq_base) == 88);
static_assert(offsetof(ks_m3_cpu_irq_stats, softirq_vec_count) == 128);
static_assert(offsetof(ks_m3_cpu_irq_stats, softirq_vec_ns) == 208);
static_assert(sizeof(ks_m3_wakeup) == 72 && alignof(ks_m3_wakeup) == 8);
static_assert(offsetof(ks_m3_wakeup, wake_cpu) == 32 && offsetof(ks_m3_wakeup, waker_comm) == 52);
static_assert(sizeof(ks_m3_sched_stats) == 328 && alignof(ks_m3_sched_stats) == 8);
static_assert(offsetof(ks_m3_sched_stats, wait_hist_us) == 72);
static_assert(sizeof(ks_m3_spike_event) == 152 && alignof(ks_m3_spike_event) == 8);
static_assert(offsetof(ks_m3_spike_event, target_tgid) == 56);
static_assert(offsetof(ks_m3_spike_event, top_irq) == 92);
static_assert(offsetof(ks_m3_spike_event, target_comm) == 100);
static_assert(offsetof(ks_m3_spike_event, prev_comm) == 132);
static_assert(std::is_trivially_copyable_v<ks_m3_spike_event>);

namespace {

void require(bool condition, const char* message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void testHistogram()
{
    require(ks_m3_hist_bucket(0) == 0 && ks_m3_hist_bucket(999) == 0, "sub-us bucket");
    for (unsigned i = 1; i < KS_M3_HIST_BUCKETS - 1; ++i) {
        const std::uint64_t lower = (1ULL << (i - 1)) * 1000;
        const std::uint64_t upper = (1ULL << i) * 1000;
        require(ks_m3_hist_bucket(lower - 1) == i - 1, "below bucket boundary");
        require(ks_m3_hist_bucket(lower) == i && ks_m3_hist_bucket(upper - 1) == i, "bucket edges");
    }
    require(ks_m3_hist_bucket((1ULL << 30) * 1000) == 31 &&
            ks_m3_hist_bucket(std::numeric_limits<std::uint64_t>::max()) == 31, "histogram saturation");

    ks_m3_sched_stats stats {};
    require(kernscope::histogramPercentile(stats, 500) == 0, "empty histogram");
    stats.wait_hist_us[0] = 50;
    stats.wait_hist_us[3] = 45;
    stats.wait_hist_us[5] = 4;
    stats.wait_hist_us[31] = 1;
    stats.max_wait_ns = (1ULL << 30) * 1000 + 5001;
    require(kernscope::histogramPercentile(stats, 500) == 1 &&
            kernscope::histogramPercentile(stats, 950) == 8 &&
            kernscope::histogramPercentile(stats, 990) == 32 &&
            kernscope::histogramPercentile(stats, 999) == (1ULL << 30) + 6, "nearest-rank bucket bounds");
}

void testMetering()
{
    const auto activeHard = ks_m3_effective_hardirq(150, 1300, 1, 1400);
    require(activeHard == 250 && ks_m3_effective_hardirq(150, 1300, 0, 1400) == 150,
            "in-progress hardirq");
    require(ks_m3_effective_hardirq(150, 1450, 1, 1400) == 150, "future enter timestamp");
    require(ks_m3_effective_softirq(400, 1000, 1, 100, activeHard, 1400) == 650,
            "subtract completed and in-progress hardirq from active softirq");
    require(ks_m3_effective_softirq(0, 1000, 1, 100, 400, 1300) == 0,
            "nested duration consumes whole softirq");
    require(ks_m3_effective_softirq(0, 1000, 1, 100, 150, 1400) == 350,
            "completed nested hardirq subtraction");

    const auto exact = ks_m3_charge_wait(100, 100, 2, 2, 200, 225, 50, 80);
    require(exact.hard == 25 && exact.soft == 30 && exact.residual == 45, "same-core charge");
    const auto rebased = ks_m3_charge_wait(100, 40, 2, 2, 200, 225, 50, 80);
    require(rebased.hard == 25 && rebased.soft == 15 && rebased.residual == 60, "migration rebase window");
    const auto migrated = ks_m3_charge_wait(100, 100, 1, 2, 200, 225, 50, 80);
    require(migrated.hard == 0 && migrated.soft == 0 && migrated.residual == 100, "no cross-CPU subtraction");
    const auto backwards = ks_m3_charge_wait(100, 100, 2, 2, 225, 200, 80, 50);
    require(backwards.hard == 0 && backwards.soft == 0 && backwards.residual == 100, "negative deltas clamp");
    const auto max = std::numeric_limits<std::uint64_t>::max();
    require(ks_m3_effective_hardirq(max - 2, 1, 1, 100) == max &&
            ks_m3_effective_softirq(max - 2, 1, 1, 0, 0, 100) == max,
            "effective counters saturate without wrapping");
    const auto huge = ks_m3_charge_wait(100, max, 2, 2, 0, 80, 0, max);
    require(huge.hard == 80 && huge.soft == 20 && huge.residual == 0, "upper clamp without overflow");
}

void testSpikes()
{
    kernscope::M3Analysis analysis(2);
    ks_m3_spike_event event {};
    std::memcpy(event.prev_comm, "m3_cpu_hog", 11);
    event.wait_ns = event.preemptor_ns = 400;
    event.flags = KS_M3_FLAG_RUNQ_MIGRATED;
    event.wake_cpu = 1;
    event.run_cpu = 2;
    require(kernscope::validCharge(event), "valid migrated sample");
    event.hardirq_ns = 3;
    require(!kernscope::validCharge(event), "reject migrated IRQ charge");
    event.hardirq_ns = 0;
    analysis.record(event);
    event.wait_ns = event.preemptor_ns = 100;
    analysis.record(event);
    event.wait_ns = event.preemptor_ns = 800;
    analysis.record(event);
    const auto spikes = analysis.spikes();
    const auto preemptors = analysis.preemptors();
    require(spikes.size() == 2 && spikes[0].wait_ns == 800 && spikes[1].wait_ns == 400,
            "bounded top-spike order");
    require(preemptors.size() == 1 && preemptors[0].comm == "m3_cpu_hog" &&
            preemptors[0].count == 3 && preemptors[0].totalNs == 1300, "aggregate all observed spikes");
}

void testNames()
{
    std::istringstream text(
        "           CPU0       CPU1       CPU2\n"
        " 44:         15          0          1    GICv2 231 Level  accelerator device\n"
        " 59:      18534          0          4    IR-PCI-MSIX 262144-edge enp3s0 Rx Queue 0\n"
        " 99:          0          0          0    GICv2 292 Level\n"
        " NMI:         2          0          0    Non-maskable interrupts\n");
    const kernscope::IrqNames names(text);
    require(names.hard(44) == "accelerator device" && names.hard(59) == "enp3s0 Rx Queue 0",
            "CPU count columns and device name spaces");
    require(names.hard(99) == "irq#99" && names.hard(200) == "irq#200", "missing name fallback");
    require(kernscope::IrqNames::soft(3) == "NET_RX" && kernscope::IrqNames::soft(9) == "RCU",
            "softirq names");
}

kernscope::M3Options parse(std::initializer_list<const char*> args, std::size_t page = 4096)
{
    return kernscope::parseM3Options(static_cast<int>(args.size()), args.begin(), page);
}

void invalid(std::initializer_list<const char*> args, std::size_t page = 4096)
{
    try {
        parse(args, page);
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("invalid CLI value accepted");
}

void testOptions()
{
    const auto defaults = parse({"m3"});
    require(defaults.config.thresh_ns == 200000 && defaults.ringBytes == 4194304 &&
            defaults.maxSpikes == 20 && defaults.duration == 0, "M3 defaults");
    const auto options = parse({"m3", "--pid", "95", "--tid", "99", "--thresh-us", "0",
        "--ringbuf-kb", "128", "--btf", "core.btf", "--duration", "4", "--max-spikes", "5",
        "--json-out", "test.json"}, 65536);
    require(options.config.target_tgid == 95 && options.config.target_tid == 99 &&
            options.config.thresh_ns == 0 && options.ringBytes == 131072 && options.duration == 4 &&
            options.maxSpikes == 5 && options.btfPath == "core.btf" && options.jsonOutput == "test.json",
            "M3 explicit CLI options");
    invalid({"m3", "--pid", "-1"});
    invalid({"m3", "--tid", "4294967296"});
    invalid({"m3", "--duration", "--pid"});
    invalid({"m3", "--thresh-us", "18446744073709551615"});
    invalid({"m3", "--ringbuf-kb", "17"});
    invalid({"m3", "--ringbuf-kb", "32"}, 65536);
    invalid({"m3", "--max-spikes", "0"});
    invalid({"m3", "--btf", ""});
    invalid({"m3", "--json-out", ""});
    invalid({"m3", "--unknown", "1"});
}

} // namespace

int main()
{
    try {
        testHistogram();
        testMetering();
        testSpikes();
        testNames();
        testOptions();
        std::cout << "M3 ABI, histogram, nested IRQ metering, attribution and CLI passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
