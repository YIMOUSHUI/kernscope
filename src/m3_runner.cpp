#include "m3_runner.hpp"

#include "btf_target.hpp"
#include "irq_names.hpp"
#include "m3_analysis.hpp"
#include "m3_options.hpp"
#include "m3_sched.skel.h"

#include <bpf/bpf.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <sys/resource.h>

namespace kernscope {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

volatile std::sig_atomic_t stopRequested = 0;

void stopHandler(int) noexcept
{
    stopRequested = 1;
}

class Signals {
public:
    Signals()
    {
        struct sigaction action {};
        action.sa_handler = stopHandler;
        sigemptyset(&action.sa_mask);
        stopRequested = 0;
        if (sigaction(SIGINT, &action, &oldInt_) != 0)
            throw std::system_error(errno, std::generic_category(), "SIGINT");
        if (sigaction(SIGTERM, &action, &oldTerm_) != 0) {
            const int error = errno;
            sigaction(SIGINT, &oldInt_, nullptr);
            throw std::system_error(error, std::generic_category(), "SIGTERM");
        }
    }

    ~Signals()
    {
        sigaction(SIGTERM, &oldTerm_, nullptr);
        sigaction(SIGINT, &oldInt_, nullptr);
    }

    Signals(const Signals&) = delete;
    Signals& operator=(const Signals&) = delete;

private:
    struct sigaction oldInt_ {}, oldTerm_ {};
};

void check(int result, const char* what)
{
    if (result < 0) {
        char detail[256] {};
        libbpf_strerror(result, detail, sizeof(detail));
        throw std::runtime_error(std::string(what) + ": " + detail + " (" + std::to_string(result) + ")");
    }
}

template<typename T>
T* checked(T* pointer, const char* what)
{
    check(pointer ? static_cast<int>(libbpf_get_error(pointer)) : -(errno ? errno : EINVAL), what);
    return pointer;
}

void setRingSize(bpf_map* map, std::uint32_t bytes)
{
#if KERNSCOPE_LIBBPF_MAJOR == 0 && KERNSCOPE_LIBBPF_MINOR < 7
    check(bpf_map__resize(map, bytes), "resize RingBuffer");
#else
    check(bpf_map__set_max_entries(map, bytes), "resize RingBuffer");
#endif
}

std::uint32_t cpuIdLimit()
{
    // The regular IRQ array is indexed by Linux CPU ID, not the possible CPU count.
    std::ifstream file("/sys/devices/system/cpu/possible");
    std::string ranges;
    if (!(file >> ranges))
        throw std::runtime_error("cannot read /sys/devices/system/cpu/possible");
    std::string_view remaining(ranges);
    std::uint32_t highest = 0;
    while (!remaining.empty()) {
        const auto comma = remaining.find(',');
        const auto range = remaining.substr(0, comma);
        const auto dash = range.find('-');
        const auto end = dash == std::string_view::npos ? range : range.substr(dash + 1);
        const auto cpu = parseM3Number(end, std::numeric_limits<std::uint32_t>::max());
        if (cpu >= KS_M3_MAX_CPUS)
            throw std::runtime_error("possible CPU ID exceeds the M3 IRQ array capacity");
        highest = std::max(highest, static_cast<std::uint32_t>(cpu));
        if (comma == std::string_view::npos)
            break;
        remaining.remove_prefix(comma + 1);
    }
    return highest + 1;
}

void writeConfig(int fd, ks_m3_config config, bool enabled)
{
    const std::uint32_t key = 0;
    config.enabled = enabled;
    if (bpf_map_update_elem(fd, &key, &config, BPF_ANY) != 0)
        throw std::system_error(errno, std::generic_category(), "update m3_cfg");
}

struct Consumer {
    explicit Consumer(std::size_t top) : analysis(top) {}

    M3Analysis analysis;
    std::uint64_t received = 0;
    std::uint64_t invalid = 0;
    Clock::time_point deadline = Clock::time_point::max();
    bool draining = false;
    std::exception_ptr error;
};

int sample(void* context, void* data, std::size_t size) noexcept
{
    auto& consumer = *static_cast<Consumer*>(context);
    if (consumer.error)
        return -ECANCELED;
    ++consumer.received;
    if (size == sizeof(ks_m3_spike_event)) {
        ks_m3_spike_event event;
        std::memcpy(&event, data, sizeof(event));
        if (validCharge(event)) {
            try {
                consumer.analysis.record(event);
            } catch (...) {
                consumer.error = std::current_exception();
                return -ECANCELED;
            }
        } else {
            ++consumer.invalid;
        }
    } else {
        ++consumer.invalid;
    }
    if (!consumer.draining && (stopRequested ||
        ((consumer.received & 255U) == 0 && Clock::now() >= consumer.deadline)))
        return -ECANCELED;
    return 0;
}

ks_m3_sched_stats readSched(int fd, int cpus)
{
    const std::uint32_t key = 0;
    static_assert(sizeof(ks_m3_sched_stats) % 8 == 0, "per-CPU map value stride");
    std::vector<ks_m3_sched_stats> values(static_cast<std::size_t>(cpus));
    if (bpf_map_lookup_elem(fd, &key, values.data()) != 0)
        throw std::system_error(errno, std::generic_category(), "read sched_stats");

    constexpr ks_u64 ks_m3_sched_stats::* sums[] = {
        &ks_m3_sched_stats::wakeup_count, &ks_m3_sched_stats::over_thresh_count,
        &ks_m3_sched_stats::migrated_count, &ks_m3_sched_stats::total_wait_ns,
        &ks_m3_sched_stats::ringbuf_emitted, &ks_m3_sched_stats::ringbuf_dropped,
        &ks_m3_sched_stats::wakeup_map_drops,
    };
    ks_m3_sched_stats result {};
    for (const auto& cpu : values) {
        if (cpu.wakeup_count && (!result.wakeup_count || cpu.min_wait_ns < result.min_wait_ns))
            result.min_wait_ns = cpu.min_wait_ns;
        for (auto field : sums)
            result.*field += cpu.*field;
        for (std::size_t i = 0; i < KS_M3_HIST_BUCKETS; ++i)
            result.wait_hist_us[i] += cpu.wait_hist_us[i];
        result.max_wait_ns = std::max(result.max_wait_ns, cpu.max_wait_ns);
    }
    return result;
}

ks_m3_cpu_irq_stats readIrq(int fd, std::uint32_t cpuLimit)
{
    ks_m3_cpu_irq_stats total {};
    for (std::uint32_t cpu = 0; cpu < cpuLimit; ++cpu) {
        ks_m3_cpu_irq_stats meter {};
        if (bpf_map_lookup_elem(fd, &cpu, &meter) != 0)
            throw std::system_error(errno, std::generic_category(), "read cpu_irq_stats");
        total.hardirq_count += meter.hardirq_count;
        total.hardirq_total_ns += meter.hardirq_total_ns;
        total.softirq_count += meter.softirq_count;
        total.softirq_total_ns += meter.softirq_total_ns;
        for (std::size_t i = 0; i < KS_M3_SOFTIRQS; ++i) {
            total.softirq_vec_count[i] += meter.softirq_vec_count[i];
            total.softirq_vec_ns[i] += meter.softirq_vec_ns[i];
        }
    }
    return total;
}

rusage usage()
{
    rusage value {};
    if (getrusage(RUSAGE_SELF, &value) != 0)
        throw std::system_error(errno, std::generic_category(), "getrusage");
    return value;
}

double seconds(const timeval& value)
{
    return static_cast<double>(value.tv_sec) + static_cast<double>(value.tv_usec) / 1e6;
}

void quote(std::ostream& out, std::string_view value)
{
    constexpr char hex[] = "0123456789abcdef";
    out << '"';
    for (const unsigned char byte : value) {
        if (byte == '\\' || byte == '"')
            out << '\\' << static_cast<char>(byte);
        else if (byte < 0x20 || byte >= 0x7f)
            out << "\\u00" << hex[byte >> 4] << hex[byte & 15];
        else
            out << static_cast<char>(byte);
    }
    out << '"';
}

void quoteComm(std::ostream& out, const char (&comm)[16])
{
    quote(out, {comm, strnlen(comm, sizeof(comm))});
}

void printSpikes(std::ostream& out, const M3Analysis& analysis, const IrqNames& names)
{
    const char* delimiter = "";
    out << '[';
    for (const auto& e : analysis.spikes()) {
        out << delimiter << "{\"ts_ns\":" << e.ts_ns << ",\"wait_ns\":" << e.wait_ns
            << ",\"hardirq_ns\":" << e.hardirq_ns << ",\"softirq_ns\":" << e.softirq_ns
            << ",\"preemptor_ns\":" << e.preemptor_ns << ",\"target_tgid\":" << e.target_tgid
            << ",\"target_tid\":" << e.target_tid << ",\"target_prio\":" << e.target_prio
            << ",\"target_comm\":";
        quoteComm(out, e.target_comm);
        out << ",\"waker_pid\":" << e.waker_pid << ",\"waker_comm\":";
        quoteComm(out, e.waker_comm);
        out << ",\"prev_pid\":" << e.prev_pid << ",\"prev_prio\":" << e.prev_prio
            << ",\"prev_comm\":";
        quoteComm(out, e.prev_comm);
        out << ",\"wake_cpu\":" << e.wake_cpu << ",\"run_cpu\":" << e.run_cpu
            << ",\"flags\":" << e.flags << ",\"migrated\":"
            << (e.flags & (KS_M3_FLAG_WAKEUP_MIGRATED | KS_M3_FLAG_RUNQ_MIGRATED) ? "true" : "false")
            << ",\"runq_migrated\":" << (e.flags & KS_M3_FLAG_RUNQ_MIGRATED ? "true" : "false")
            << ",\"top_irq\":" << e.top_irq << ",\"top_irq_ns\":" << e.top_irq_ns
            << ",\"top_irq_name\":";
        if (e.top_irq >= 0)
            quote(out, names.hard(e.top_irq));
        else
            out << "null";
        out << ",\"top_softirq_vec\":" << e.top_softirq_vec
            << ",\"top_softirq_ns\":" << e.top_softirq_ns << ",\"top_softirq_name\":";
        if (e.top_softirq_vec >= 0)
            quote(out, IrqNames::soft(e.top_softirq_vec));
        else
            out << "null";
        out << '}';
        delimiter = ",\n    ";
    }
    out << ']';
}

std::string report(const ks_m3_config& config, const ks_m3_sched_stats& stats,
                   const ks_m3_cpu_irq_stats& irq, const Consumer& consumer, const IrqNames& names,
                   double elapsed, const rusage& before, const rusage& after)
{
    const auto histogramCount = std::accumulate(std::begin(stats.wait_hist_us),
                                                std::end(stats.wait_hist_us), std::uint64_t{0});
    const bool complete = histogramCount == stats.wakeup_count &&
        stats.over_thresh_count == stats.ringbuf_emitted + stats.ringbuf_dropped &&
        stats.ringbuf_emitted == consumer.received && !stats.ringbuf_dropped &&
        !stats.wakeup_map_drops && !consumer.invalid;
    const auto& analysis = consumer.analysis;
    std::ostringstream out;
    out << std::fixed << std::setprecision(6)
        << "{\n  \"target_tgid\": " << config.target_tgid << ",\n  \"target_tid\": " << config.target_tid
        << ",\n  \"thresh_ns\": " << config.thresh_ns << ",\n  \"duration_seconds\": " << elapsed
        << ",\n  \"wakeup_count\": " << stats.wakeup_count
        << ",\n  \"over_thresh_count\": " << stats.over_thresh_count
        << ",\n  \"migrated_count\": " << stats.migrated_count
        << ",\n  \"min_wait_ns\": " << stats.min_wait_ns
        << ",\n  \"avg_wait_ns\": "
        << (stats.wakeup_count ? static_cast<double>(stats.total_wait_ns) / stats.wakeup_count : 0.0)
        << ",\n  \"max_wait_ns\": " << stats.max_wait_ns << ",\n  \"wait_hist_us\": [";
    for (std::size_t i = 0; i < KS_M3_HIST_BUCKETS; ++i)
        out << (i ? ", " : "") << stats.wait_hist_us[i];
    out << ']'
        << ",\n  \"hist_p50_us\": " << histogramPercentile(stats, 500)
        << ",\n  \"hist_p95_us\": " << histogramPercentile(stats, 950)
        << ",\n  \"hist_p99_us\": " << histogramPercentile(stats, 990)
        << ",\n  \"hist_p999_us\": " << histogramPercentile(stats, 999)
        << ",\n  \"ringbuf_emitted\": " << stats.ringbuf_emitted
        << ",\n  \"ringbuf_dropped\": " << stats.ringbuf_dropped
        << ",\n  \"received_spikes\": " << consumer.received
        << ",\n  \"invalid_samples\": " << consumer.invalid
        << ",\n  \"wakeup_map_drops\": " << stats.wakeup_map_drops
        << ",\n  \"accounting_complete\": " << (complete ? "true" : "false")
        << ",\n  \"user_cpu_seconds\": " << seconds(after.ru_utime) - seconds(before.ru_utime)
        << ",\n  \"system_cpu_seconds\": " << seconds(after.ru_stime) - seconds(before.ru_stime)
        << ",\n  \"hardirq_total_count\": " << irq.hardirq_count
        << ",\n  \"hardirq_total_ns\": " << irq.hardirq_total_ns
        << ",\n  \"softirq_total_count\": " << irq.softirq_count
        << ",\n  \"softirq_total_ns\": " << irq.softirq_total_ns
        << ",\n  \"irq_attributed_spikes\": " << analysis.irqAttributed
        << ",\n  \"softirq_attributed_spikes\": " << analysis.softirqAttributed
        << ",\n  \"runq_migrated_spikes\": " << analysis.runqMigrated
        << ",\n  \"irq_snapshot_unavailable_spikes\": " << analysis.snapshotsUnavailable
        << ",\n  \"softirq_by_vec\": [";
    for (std::size_t i = 0; i < KS_M3_SOFTIRQS; ++i) {
        out << (i ? ", " : "") << "{\"vec\":" << i << ",\"name\":";
        quote(out, IrqNames::soft(static_cast<std::int32_t>(i)));
        out << ",\"count\":" << irq.softirq_vec_count[i] << ",\"ns\":" << irq.softirq_vec_ns[i] << '}';
    }
    out << "],\n  \"top_preemptors\": [";
    const char* delimiter = "";
    for (const auto& group : analysis.preemptors()) {
        out << delimiter << "{\"prev_comm\":";
        quote(out, group.comm);
        out << ",\"count\":" << group.count << ",\"preemptor_ns\":" << group.totalNs << '}';
        delimiter = ", ";
    }
    out << "],\n  \"top_spikes\": ";
    printSpikes(out, analysis, names);
    out << "\n}\n";
    return out.str();
}

} // namespace

int runM3(const M3Options& options)
{
    const Signals signals;
    const int cpus = libbpf_num_possible_cpus();
    check(cpus, "count possible CPUs");
    if (!cpus)
        throw std::runtime_error("libbpf reported zero possible CPUs");

    auto config = options.config;
    config.max_cpus = cpuIdLimit();
    std::ifstream nameFile("/proc/interrupts");
    const IrqNames names(nameFile);
    std::size_t bytes = 0;
    const void* object = m3_sched__elf_bytes(&bytes);
    BtfTarget target;
    target.prepare(options.btfPath, object, bytes, "kernscope_m3");
    if (stopRequested)
        return 0;
    bpf_object_open_opts openOpts {};
    openOpts.sz = sizeof(openOpts);
    openOpts.btf_custom_path = target.customPath();
    const std::unique_ptr<m3_sched, decltype(&m3_sched__destroy)> skeleton(
        checked(m3_sched__open_opts(&openOpts), "open M3 skeleton"), m3_sched__destroy);
    setRingSize(skeleton->maps.rb, options.ringBytes);
    check(m3_sched__load(skeleton.get()), "load M3 BPF");

    Consumer consumer(options.maxSpikes);
    const std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring(
        checked(ring_buffer__new(bpf_map__fd(skeleton->maps.rb), sample, &consumer, nullptr),
                "open M3 RingBuffer"), ring_buffer__free);
    const int cfgFd = bpf_map__fd(skeleton->maps.m3_cfg);
    check(m3_sched__attach(skeleton.get()), "attach M3 tracepoints");
    const auto before = usage();
    const auto start = Clock::now();
    if (options.duration)
        consumer.deadline = start + std::chrono::seconds(options.duration);
    writeConfig(cfgFd, config, true);
    std::cerr << "kernscope_m3: ready\n";

    int polled = 0;
    while (!stopRequested) {
        const auto now = Clock::now();
        if (now >= consumer.deadline)
            break;
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(
            std::min(Clock::duration(100ms), consumer.deadline - now));
        polled = ring_buffer__poll(ring.get(), static_cast<int>(wait.count()));
        if (polled < 0 && polled != -EINTR)
            break;
    }

    writeConfig(cfgFd, config, false);
    const auto end = Clock::now();
    m3_sched__detach(skeleton.get());
    consumer.draining = true;
    const int drained = ring_buffer__consume(ring.get());
    if (consumer.error)
        std::rethrow_exception(consumer.error);
    if (polled < 0 && polled != -EINTR && polled != -ECANCELED)
        check(polled, "poll M3 RingBuffer");
    check(drained, "drain M3 RingBuffer");
    const auto stats = readSched(bpf_map__fd(skeleton->maps.sched_stats), cpus);
    const auto irq = readIrq(bpf_map__fd(skeleton->maps.cpu_irq_stats), config.max_cpus);
    const auto after = usage();
    const auto json = report(config, stats, irq, consumer, names,
                             std::chrono::duration<double>(end - start).count(), before, after);
    std::cout << json;
    if (!options.jsonOutput.empty()) {
        std::ofstream file(options.jsonOutput);
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file << json;
        file.close();
    }
    return 0;
}

} // namespace kernscope
