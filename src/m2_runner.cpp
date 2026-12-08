#include "m2_runner.hpp"

#include "btf_target.hpp"
#include "kallsyms.hpp"
#include "m2_analysis.hpp"
#include "m2_mem.skel.h"
#include "m2_options.hpp"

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
#include <memory>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>
#include <sys/resource.h>
#include <time.h>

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

void setConfig(int fd, ks_m2_config config, bool enabled)
{
    const std::uint32_t key = 0;
    config.enabled = enabled;
    if (bpf_map_update_elem(fd, &key, &config, BPF_ANY) != 0)
        throw std::system_error(errno, std::generic_category(), "update config_map");
}

struct Consumer {
    explicit Consumer(const ks_m2_config& settings) : filter(settings) {}

    const ks_m2_config& filter;
    StreamTracker stream;
    std::array<ks_m2_event, 256> alerts;
    std::size_t alertCount = 0;
    std::uint64_t alertOmitted = 0;
    std::uint64_t invalid = 0;
    std::uint64_t received = 0;
    Clock::time_point deadline = Clock::time_point::max();
    bool draining = false;
    std::exception_ptr error;
};

int consumeSample(void* context, void* data, std::size_t bytes) noexcept
{
    auto& consumer = *static_cast<Consumer*>(context);
    if (consumer.error)
        return -ECANCELED;

    if (bytes != sizeof(ks_m2_event)) {
        ++consumer.invalid;
        return 0;
    }
    ks_m2_event event;
    std::memcpy(&event, data, sizeof(event));
    ++consumer.received;
    try {
        if (event.type == KS_M2_KMALLOC_STREAM || event.type == KS_M2_KFREE_STREAM) {
            consumer.stream.record(event, consumer.filter);
        } else if (event.type == KS_M2_LARGE_ALLOC_ALERT || event.type == KS_M2_DIRECT_RECLAIM_ALERT) {
            if (consumer.alertCount < consumer.alerts.size())
                consumer.alerts[consumer.alertCount++] = event;
            else
                ++consumer.alertOmitted;
        } else {
            ++consumer.invalid;
        }
    } catch (...) {
        consumer.error = std::current_exception();
        return -ECANCELED;
    }

    // A continuously active ring can keep libbpf inside one poll call.
    if (!consumer.draining && (stopRequested ||
        ((consumer.received & 511U) == 0 && Clock::now() >= consumer.deadline)))
        return -ECANCELED;
    return 0;
}

ks_m2_stats readStats(int fd, int cpus)
{
    const std::uint32_t key = 0;
    static_assert(sizeof(ks_m2_stats) % 8 == 0, "per-CPU map value stride");
    std::vector<ks_m2_stats> values(static_cast<std::size_t>(cpus));
    if (bpf_map_lookup_elem(fd, &key, values.data()) != 0)
        throw std::system_error(errno, std::generic_category(), "read stats_map");

    constexpr ks_u64 ks_m2_stats::* sums[] = {
        &ks_m2_stats::kmalloc_count, &ks_m2_stats::kfree_count, &ks_m2_stats::kfree_matched,
        &ks_m2_stats::kfree_unmatched, &ks_m2_stats::kfree_cross_cpu,
        &ks_m2_stats::total_bytes_req, &ks_m2_stats::total_bytes_alloc, &ks_m2_stats::page_alloc_count,
        &ks_m2_stats::page_free_count, &ks_m2_stats::reclaim_count, &ks_m2_stats::reclaim_total_ns,
        &ks_m2_stats::ringbuf_emitted, &ks_m2_stats::ringbuf_dropped, &ks_m2_stats::alloc_map_full_drops,
        &ks_m2_stats::reclaim_map_drops,
    };

    ks_m2_stats result {};
    for (const auto& cpu : values) {
        for (auto field : sums)
            result.*field += cpu.*field;
        for (std::size_t i = 0; i < KS_M2_PAGE_ORDERS; ++i)
            result.page_order_hist[i] += cpu.page_order_hist[i];
        result.reclaim_max_ns = std::max(result.reclaim_max_ns, cpu.reclaim_max_ns);
    }
    return result;
}

LiveAllocations readLive(int fd)
{
    LiveAllocations live;
    std::uint64_t key = 0;
    std::uint64_t next = 0;
    const void* current = nullptr;
    while (bpf_map_get_next_key(fd, current, &next) == 0) {
        ks_m2_alloc_info allocation {};
        if (bpf_map_lookup_elem(fd, &next, &allocation) != 0)
            throw std::system_error(errno, std::generic_category(), "read alloc_map");
        live.emplace(next, allocation);
        key = next;
        current = &key;
    }
    if (errno != ENOENT)
        throw std::system_error(errno, std::generic_category(), "iterate alloc_map");
    return live;
}

rusage usage()
{
    rusage value {};
    if (getrusage(RUSAGE_SELF, &value) != 0)
        throw std::system_error(errno, std::generic_category(), "getrusage");
    return value;
}

double seconds(const timeval& time)
{
    return static_cast<double>(time.tv_sec) + static_cast<double>(time.tv_usec) / 1e6;
}

std::uint64_t monotonicNs()
{
    timespec time {};
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0)
        throw std::system_error(errno, std::generic_category(), "read CLOCK_MONOTONIC");
    return static_cast<std::uint64_t>(time.tv_sec) * 1000000000 + time.tv_nsec;
}

void quote(std::ostream& out, std::string_view value)
{
    constexpr char digits[] = "0123456789abcdef";
    out << '"';
    for (const unsigned char byte : value) {
        if (byte == '"' || byte == '\\')
            out << '\\' << static_cast<char>(byte);
        else if (byte < 0x20 || byte >= 0x7f)
            out << "\\u00" << digits[byte >> 4] << digits[byte & 0x0f];
        else
            out << static_cast<char>(byte);
    }
    out << '"';
}

void printStack(std::ostream& out, int fd, std::int32_t stackId, Kallsyms& symbols)
{
    std::array<std::uint64_t, KS_M2_STACK_DEPTH> frames {};
    out << '[';
    if (stackId >= 0 && bpf_map_lookup_elem(fd, &stackId, frames.data()) == 0) {
        const char* delimiter = "";
        for (auto frame : frames) {
            if (!frame)
                break;
            out << delimiter;
            quote(out, symbols.resolve(frame));
            delimiter = ",";
        }
    }
    out << ']';
}

void printGroups(std::ostream& out, const std::vector<M2Group>& groups, int stackFd, Kallsyms& symbols)
{
    out << '[';
    const char* delimiter = "";
    for (const auto& group : groups) {
        out << delimiter << "{\"stack_id\":" << group.stackId << ",\"call_site\":";
        quote(out, hexAddress(group.callSite));
        out << ",\"symbol\":";
        quote(out, symbols.resolve(group.callSite));
        out << ",\"count\":" << group.count << ",\"bytes\":" << group.bytes
            << ",\"max_age_ns\":" << group.maxAgeNs << ",\"stack\":";
        printStack(out, stackFd, group.stackId, symbols);
        out << '}';
        delimiter = ",";
    }
    out << ']';
}

void printAlerts(std::ostream& out, const Consumer& consumer, int stackFd, Kallsyms& symbols)
{
    out << '[';
    for (std::size_t i = 0; i < consumer.alertCount; ++i) {
        if (i != 0)
            out << ',';
        const auto& item = consumer.alerts[i];
        out << "{\"type\":\"" << (item.type == KS_M2_LARGE_ALLOC_ALERT ? "large_alloc" : "direct_reclaim")
            << "\",\"ts_ns\":" << item.ts_ns << ",\"pid\":" << item.pid << ",\"tid\":" << item.tid
            << ",\"cpu\":" << item.cpu << ",\"ptr\":";
        quote(out, hexAddress(item.ptr));
        out << ",\"bytes_req\":" << item.bytes_req << ",\"bytes_alloc\":" << item.bytes_alloc
            << ",\"duration_ns\":" << item.duration_ns << ",\"stack_id\":" << item.stack_id
            << ",\"call_site\":";
        quote(out, hexAddress(item.call_site));
        out << ",\"symbol\":";
        if (item.call_site)
            quote(out, symbols.resolve(item.call_site));
        else
            out << "null";
        out << ",\"comm\":";
        quote(out, {item.comm, strnlen(item.comm, sizeof(item.comm))});
        out << ",\"stack\":";
        printStack(out, stackFd, item.stack_id, symbols);
        out << '}';
    }
    out << ']';
}

void printReport(const M2Options& options, const ks_m2_stats& stats, const Consumer& consumer,
                 const M2Snapshot& snapshot, std::size_t liveCount, int stackFd, double elapsed,
                 double userSeconds, double systemSeconds)
{
    std::ifstream addresses("/proc/kallsyms");
    Kallsyms symbols(addresses);
    const auto fragmentation = stats.total_bytes_alloc >= stats.total_bytes_req ?
        stats.total_bytes_alloc - stats.total_bytes_req : 0;
    const auto ringAttempts = stats.ringbuf_emitted + stats.ringbuf_dropped;
    const bool stream = options.config.mode == KS_M2_MODE_STREAM;
    const auto& streams = consumer.stream;
    const bool pairingComplete = stats.alloc_map_full_drops == 0 &&
        (!stream || (stats.ringbuf_dropped == 0 && consumer.invalid == 0 &&
                     consumer.received == stats.ringbuf_emitted && streams.replaced == 0));
    if (!options.json) {
        std::cout << "KernScope M2 " << (stream ? "stream" : "kernel_agg") << '\n'
                  << "Possible leaks: " << snapshot.candidateCount << " allocations ("
                  << snapshot.candidateBytes << " bytes), " << liveCount << " live.\n";
    }
    auto& out = std::cout;
    out << std::fixed << std::setprecision(6)
        << "{\n  \"mode\": \"" << (stream ? "stream" : "kernel_agg") << "\""
        << ",\n  \"target_pid\": " << options.config.target_pid
        << ",\n  \"target_tid\": " << options.config.target_tid
        << ",\n  \"duration_seconds\": " << elapsed
        << ",\n  \"kmalloc_count\": " << stats.kmalloc_count
        << ",\n  \"kfree_count\": " << stats.kfree_count + streams.foreignMatched
        << ",\n  \"kfree_matched\": " << (stream ? streams.matched : stats.kfree_matched)
        << ",\n  \"kfree_unmatched\": " << (stream ? streams.unmatched : stats.kfree_unmatched)
        << ",\n  \"kfree_cross_cpu\": " << (stream ? streams.crossCpu : stats.kfree_cross_cpu)
        << ",\n  \"triggers_per_sec\": "
        << (elapsed > 0 ? static_cast<double>(stats.kmalloc_count + stats.kfree_count + streams.foreignMatched) /
            elapsed : 0.0)
        << ",\n  \"total_bytes_req\": " << stats.total_bytes_req
        << ",\n  \"total_bytes_alloc\": " << stats.total_bytes_alloc
        << ",\n  \"slub_internal_frag_bytes\": " << fragmentation
        << ",\n  \"slub_internal_frag_ratio\": "
        << (stats.total_bytes_alloc ? static_cast<double>(fragmentation) / stats.total_bytes_alloc : 0.0)
        << ",\n  \"page_alloc_count\": " << stats.page_alloc_count
        << ",\n  \"page_free_count\": " << stats.page_free_count
        << ",\n  \"page_order_hist\": [";
    for (std::size_t i = 0; i < KS_M2_PAGE_ORDERS; ++i)
        out << (i ? ", " : "") << stats.page_order_hist[i];
    out << ']'
        << ",\n  \"reclaim_count\": " << stats.reclaim_count
        << ",\n  \"reclaim_total_ns\": " << stats.reclaim_total_ns
        << ",\n  \"reclaim_max_ns\": " << stats.reclaim_max_ns
        << ",\n  \"ringbuf_emitted\": " << stats.ringbuf_emitted
        << ",\n  \"ringbuf_dropped\": " << stats.ringbuf_dropped
        << ",\n  \"ringbuf_drop_ratio\": "
        << (ringAttempts ? static_cast<double>(stats.ringbuf_dropped) / ringAttempts : 0.0)
        << ",\n  \"alloc_map_full_drops\": " << stats.alloc_map_full_drops
        << ",\n  \"reclaim_map_drops\": " << stats.reclaim_map_drops
        << ",\n  \"received_events\": " << consumer.received
        << ",\n  \"invalid_samples\": " << consumer.invalid
        << ",\n  \"pairing_complete\": " << (pairingComplete ? "true" : "false")
        << ",\n  \"user_cpu_seconds\": " << userSeconds
        << ",\n  \"system_cpu_seconds\": " << systemSeconds
        << ",\n  \"live_alloc_count\": " << liveCount
        << ",\n  \"suspected_leak_count\": " << snapshot.candidateCount
        << ",\n  \"suspected_leak_bytes\": " << snapshot.candidateBytes
        << ",\n  \"top_leaks\": ";
    printGroups(out, snapshot.topLeaks, stackFd, symbols);
    out << ",\n  \"top_live\": ";
    printGroups(out, snapshot.topLive, stackFd, symbols);
    out << ",\n  \"alerts\": ";
    printAlerts(out, consumer, stackFd, symbols);
    out << ",\n  \"alerts_omitted\": " << consumer.alertOmitted
        << ",\n  \"symbol_resolve_rate\": " << symbols.resolveRate() << "\n}\n";
}

} // namespace

int runM2(const M2Options& options)
{
    const Signals signals;
    std::size_t objectSize = 0;
    const void* object = m2_mem__elf_bytes(&objectSize);
    BtfTarget target;
    target.prepare(options.btfPath, object, objectSize, "kernscope_m2");
    bpf_object_open_opts openOpts {};
    openOpts.sz = sizeof(openOpts);
    openOpts.btf_custom_path = target.customPath();

    const std::unique_ptr<m2_mem, decltype(&m2_mem__destroy)> skeleton(
        checked(m2_mem__open_opts(&openOpts), "open M2 skeleton"), m2_mem__destroy);
    setRingSize(skeleton->maps.rb, options.ringBytes);
    check(m2_mem__load(skeleton.get()), "load M2 BPF");
    const int cpus = libbpf_num_possible_cpus();
    check(cpus, "get possible CPUs");
    if (!cpus)
        throw std::runtime_error("libbpf reported zero possible CPUs");

    Consumer consumer(options.config);
    const std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring(
        checked(ring_buffer__new(bpf_map__fd(skeleton->maps.rb), consumeSample, &consumer, nullptr),
                "open M2 RingBuffer"), ring_buffer__free);
    const int configFd = bpf_map__fd(skeleton->maps.config_map);
    check(m2_mem__attach(skeleton.get()), "attach M2 tracepoints");
    const auto before = usage();
    const auto start = Clock::now();
    if (options.duration)
        consumer.deadline = start + std::chrono::seconds(options.duration);
    setConfig(configFd, options.config, true);
    std::cerr << "kernscope_m2: ready\n";

    int polled = 0;
    while (!stopRequested && Clock::now() < consumer.deadline) {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(
            std::min(Clock::duration(100ms), consumer.deadline - Clock::now()));
        if (wait.count() <= 0)
            break;
        polled = ring_buffer__poll(ring.get(), static_cast<int>(wait.count()));
        if (polled < 0 && polled != -EINTR)
            break;
    }

    setConfig(configFd, options.config, false);
    const auto end = Clock::now();
    const auto endNs = monotonicNs();
    m2_mem__detach(skeleton.get());
    consumer.draining = true;
    const int drained = ring_buffer__consume(ring.get());
    if (consumer.error)
        std::rethrow_exception(consumer.error);
    if (polled < 0 && polled != -EINTR && polled != -ECANCELED)
        check(polled, "poll M2 RingBuffer");
    check(drained, "drain M2 RingBuffer");
    const auto stats = readStats(bpf_map__fd(skeleton->maps.stats_map), cpus);
    const auto live = options.config.mode == KS_M2_MODE_STREAM ? std::move(consumer.stream.live) :
                      readLive(bpf_map__fd(skeleton->maps.alloc_map));
    const auto after = usage();
    const auto snapshot = summarizeLive(live, endNs, options.leakAgeNs, options.topN);
    printReport(options, stats, consumer, snapshot, live.size(), bpf_map__fd(skeleton->maps.stack_map),
                std::chrono::duration<double>(end - start).count(),
                seconds(after.ru_utime) - seconds(before.ru_utime),
                seconds(after.ru_stime) - seconds(before.ru_stime));
    return 0;
}

} // namespace kernscope
