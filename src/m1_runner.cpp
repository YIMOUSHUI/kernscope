#include "m1_runner.hpp"

#include "btf_target.hpp"
#include "cli_options.hpp"
#include "m1_sample.hpp"
#include "m1_smoke.skel.h"

#include <bpf/bpf.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <sys/resource.h>
#include <vector>

namespace kernscope {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

volatile std::sig_atomic_t stopRequested = 0;
bool verboseLibbpf = false;

void requestStop(int) noexcept
{
    stopRequested = 1;
}

class SignalHandlers {
public:
    SignalHandlers()
    {
        struct sigaction action {};
        action.sa_handler = requestStop;
        sigemptyset(&action.sa_mask);
        stopRequested = 0;
        if (sigaction(SIGINT, &action, &oldInt_) != 0) {
            throw std::system_error(errno, std::generic_category(), "sigaction SIGINT");
        }
        if (sigaction(SIGTERM, &action, &oldTerm_) != 0) {
            const int error = errno;
            sigaction(SIGINT, &oldInt_, nullptr);
            throw std::system_error(error, std::generic_category(), "sigaction SIGTERM");
        }
    }

    ~SignalHandlers()
    {
        sigaction(SIGTERM, &oldTerm_, nullptr);
        sigaction(SIGINT, &oldInt_, nullptr);
    }

    SignalHandlers(const SignalHandlers&) = delete;
    SignalHandlers& operator=(const SignalHandlers&) = delete;

private:
    struct sigaction oldInt_ {};
    struct sigaction oldTerm_ {};
};

int printLibbpf(enum libbpf_print_level level, const char* format, va_list args)
{
    if (level == LIBBPF_DEBUG && !verboseLibbpf) {
        return 0;
    }
    return std::vfprintf(stderr, format, args);
}

void checkLibbpf(int result, const char* operation)
{
    if (result < 0) {
        char error[256] {};
        libbpf_strerror(result, error, sizeof(error));
        throw std::runtime_error(std::string(operation) + ": " + error +
                                 " (" + std::to_string(result) + ")");
    }
}

template<typename T>
T* checkPointer(T* pointer, const char* operation)
{
    const int error = pointer ? static_cast<int>(libbpf_get_error(pointer)) :
                                -(errno ? errno : EINVAL);
    checkLibbpf(error, operation);
    return pointer;
}

void resizeRingbuf(bpf_map* map, std::uint32_t bytes)
{
#if KERNSCOPE_LIBBPF_MAJOR == 0 && KERNSCOPE_LIBBPF_MINOR < 7
    checkLibbpf(bpf_map__resize(map, bytes), "resize ring buffer");
#else
    checkLibbpf(bpf_map__set_max_entries(map, bytes), "resize ring buffer");
#endif
}

struct ConsumerStats {
    std::uint64_t received = 0;
    std::uint64_t perfLostEvents = 0;
    std::uint64_t perfLostNotifications = 0;
    std::uint64_t invalidSamples = 0;
    std::uint64_t outOfOrder = 0;
    std::uint64_t maxTimestamp = 0;
    std::uint64_t maxReorder = 0;

    void record(ks_channel_mode channel, const void* data, std::size_t size) noexcept
    {
        ks_m1_event event;
        if (!decodeSample(channel, data, size, event)) {
            ++invalidSamples;
            return;
        }
        ++received;
        if (event.ts_ns < maxTimestamp) {
            ++outOfOrder;
            maxReorder = std::max(maxReorder, maxTimestamp - event.ts_ns);
        } else {
            maxTimestamp = event.ts_ns;
        }
    }
};

int ringSample(void* context, void* data, std::size_t size) noexcept
{
    static_cast<ConsumerStats*>(context)->record(KS_CH_RINGBUF, data, size);
    return 0;
}

void perfSample(void* context, int, void* data, __u32 size) noexcept
{
    static_cast<ConsumerStats*>(context)->record(KS_CH_PERFBUF, data, size);
}

void perfLost(void* context, int, __u64 count) noexcept
{
    auto& stats = *static_cast<ConsumerStats*>(context);
    stats.perfLostEvents += count;
    ++stats.perfLostNotifications;
}

perf_buffer* openPerfbuf(int fd, std::size_t pages, ConsumerStats* stats)
{
#if KERNSCOPE_LIBBPF_MAJOR == 0 && KERNSCOPE_LIBBPF_MINOR < 6
    perf_buffer_opts options {};
    options.sample_cb = perfSample;
    options.lost_cb = perfLost;
    options.ctx = stats;
    return perf_buffer__new(fd, pages, &options);
#else
    return perf_buffer__new(fd, pages, perfSample, perfLost, stats, nullptr);
#endif
}

void setConfig(int mapFd, const CliOptions& options, bool enabled)
{
    const std::uint32_t key = 0;
    const ks_m1_config config {options.pid, static_cast<std::uint32_t>(options.channel),
                               enabled ? 1U : 0U, 0};
    if (bpf_map_update_elem(mapFd, &key, &config, BPF_ANY) != 0) {
        throw std::system_error(errno, std::generic_category(), "update config_map");
    }
}

ks_m1_stats readStats(int mapFd, int possibleCpus)
{
    const std::uint32_t key = 0;
    static_assert(sizeof(ks_m1_stats) % 8 == 0, "per-CPU map values have 8-byte stride");
    std::vector<ks_m1_stats> values(static_cast<std::size_t>(possibleCpus));
    if (bpf_map_lookup_elem(mapFd, &key, values.data()) != 0) {
        throw std::system_error(errno, std::generic_category(), "read stats_map");
    }

    ks_m1_stats total {};
    // Include all possible CPU slots, also retaining counters across CPU hotplug.
    for (const auto& value : values) {
        total.total_events += value.total_events;
        total.emitted_events += value.emitted_events;
        total.dropped_events += value.dropped_events;
    }
    return total;
}

rusage getUsage()
{
    rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        throw std::system_error(errno, std::generic_category(), "getrusage");
    }
    return usage;
}

double seconds(const timeval& value)
{
    return static_cast<double>(value.tv_sec) + static_cast<double>(value.tv_usec) / 1e6;
}

void printReport(const CliOptions& options, const ks_m1_stats& kernel,
                 const ConsumerStats& consumer, int possibleCpus, double elapsed,
                 const rusage& before, const rusage& after)
{
    std::cout << std::fixed << std::setprecision(6)
              << "{\n"
              << "  \"channel\": \"" << channelName(options.channel) << "\",\n"
              << "  \"target_pid\": " << options.pid << ",\n"
              << "  \"custom_btf_requested\": " << (options.btfPath.empty() ? "false" : "true") << ",\n"
              << "  \"duration_seconds\": " << elapsed << ",\n"
              << "  \"possible_cpus\": " << possibleCpus << ",\n"
              << "  \"ringbuf_bytes\": " << options.ringbufBytes << ",\n"
              << "  \"perf_pages_per_cpu\": " << options.perfPages << ",\n"
              << "  \"total_events\": " << kernel.total_events << ",\n"
              << "  \"emitted_events\": " << kernel.emitted_events << ",\n"
              << "  \"dropped_events\": " << kernel.dropped_events << ",\n"
              << "  \"received_events\": " << consumer.received << ",\n"
              << "  \"perf_lost_callbacks\": " << consumer.perfLostEvents << ",\n"
              << "  \"perf_lost_notifications\": " << consumer.perfLostNotifications << ",\n"
              << "  \"invalid_samples\": " << consumer.invalidSamples << ",\n"
              << "  \"out_of_order_events\": " << consumer.outOfOrder << ",\n"
              << "  \"max_reorder_ns\": " << consumer.maxReorder << ",\n"
              << "  \"user_cpu_seconds\": " << seconds(after.ru_utime) - seconds(before.ru_utime) << ",\n"
              << "  \"system_cpu_seconds\": " << seconds(after.ru_stime) - seconds(before.ru_stime) << '\n'
              << "}\n";
}

} // namespace

int runM1(const CliOptions& options)
{
    SignalHandlers signals;
    verboseLibbpf = options.verbose;
    libbpf_set_print(printLibbpf);

    std::size_t objectSize = 0;
    const void* object = m1_smoke__elf_bytes(&objectSize);
    BtfTarget target;
    target.prepare(options.btfPath, object, objectSize);
    if (stopRequested) {
        return 0;
    }

    bpf_object_open_opts openOpts {};
    openOpts.sz = sizeof(openOpts);
    openOpts.btf_custom_path = target.customPath();
    const std::unique_ptr<m1_smoke, decltype(&m1_smoke__destroy)> skeleton(
        checkPointer(m1_smoke__open_opts(&openOpts), "open M1 skeleton"), m1_smoke__destroy);
    resizeRingbuf(skeleton->maps.rb, options.ringbufBytes);
    checkLibbpf(m1_smoke__load(skeleton.get()), "load M1 BPF");

    const int possibleCpus = libbpf_num_possible_cpus();
    checkLibbpf(possibleCpus, "count possible CPUs");
    if (possibleCpus == 0) {
        throw std::runtime_error("no possible CPUs reported by libbpf");
    }

    ConsumerStats consumer;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring(nullptr, ring_buffer__free);
    std::unique_ptr<perf_buffer, decltype(&perf_buffer__free)> perf(nullptr, perf_buffer__free);
    if (options.channel == KS_CH_RINGBUF) {
        const int fd = bpf_map__fd(skeleton->maps.rb);
        ring.reset(checkPointer(ring_buffer__new(fd, ringSample, &consumer, nullptr), "open ring buffer"));
    } else {
        perf.reset(checkPointer(openPerfbuf(bpf_map__fd(skeleton->maps.pb), options.perfPages, &consumer),
                                "open perf buffer"));
    }

    const int configFd = bpf_map__fd(skeleton->maps.config_map);
    checkLibbpf(m1_smoke__attach(skeleton.get()), "attach sched_switch");
    const auto before = getUsage();
    const auto start = Clock::now();
    const auto deadline = options.durationSeconds == 0 ? Clock::time_point::max() :
                         start + std::chrono::seconds(options.durationSeconds);
    setConfig(configFd, options, true);
    int pollResult = 0;
    while (!stopRequested) {
        const auto now = Clock::now();
        if (now >= deadline) {
            break;
        }
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(
            std::min(Clock::duration(100ms), deadline - now));
        pollResult = ring ? ring_buffer__poll(ring.get(), static_cast<int>(wait.count())) :
                            perf_buffer__poll(perf.get(), static_cast<int>(wait.count()));
        if (pollResult < 0 && pollResult != -EINTR) {
            break;
        }
    }

    setConfig(configFd, options, false);
    const auto stop = Clock::now();
    m1_smoke__detach(skeleton.get());
    const int drainResult = ring ? ring_buffer__consume(ring.get()) : perf_buffer__consume(perf.get());
    if (pollResult != -EINTR) {
        checkLibbpf(pollResult, "poll buffer");
    }
    checkLibbpf(drainResult, "drain buffer");
    const auto stats = readStats(bpf_map__fd(skeleton->maps.stats_map), possibleCpus);
    const auto after = getUsage();
    printReport(options, stats, consumer, possibleCpus,
                std::chrono::duration<double>(stop - start).count(), before, after);
    return 0;
}

} // namespace kernscope
