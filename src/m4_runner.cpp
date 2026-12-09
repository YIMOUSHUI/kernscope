#include "m4_runner.hpp"

#include "btf_target.hpp"
#include "flamegraph_svg.hpp"
#include "kallsyms.hpp"
#include "m4_analysis.hpp"
#include "m4_offcpu.skel.h"
#include "m4_options.hpp"
#include "user_syms.hpp"

#include <bpf/bpf.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <vector>
#include <poll.h>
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

void writeConfig(int fd, ks_m4_config config, bool enabled)
{
    const std::uint32_t key = 0;
    config.enabled = enabled;
    if (bpf_map_update_elem(fd, &key, &config, BPF_ANY) != 0)
        throw std::system_error(errno, std::generic_category(), "update m4_cfg");
}

struct Alerts {
    std::array<ks_m4_alert, 256> shown;
    std::size_t used = 0;
    std::uint64_t received = 0;
    std::uint64_t invalid = 0;
    Clock::time_point deadline = Clock::time_point::max();
    bool draining = false;
};

int consumeAlert(void* context, void* data, std::size_t size) noexcept
{
    auto& alerts = *static_cast<Alerts*>(context);
    ++alerts.received;
    if (size != sizeof(ks_m4_alert)) {
        ++alerts.invalid;
    } else if (alerts.used < alerts.shown.size()) {
        std::memcpy(&alerts.shown[alerts.used++], data, sizeof(ks_m4_alert));
    }
    if (!alerts.draining && (stopRequested ||
        ((alerts.received & 255U) == 0 && Clock::now() >= alerts.deadline)))
        return -ECANCELED;
    return 0;
}

ks_m4_stats readStats(int fd)
{
    const int cpus = libbpf_num_possible_cpus();
    check(cpus, "count possible CPUs");
    if (!cpus)
        throw std::runtime_error("libbpf reported zero possible CPUs");
    static_assert(sizeof(ks_m4_stats) % 8 == 0, "per-CPU value stride");
    std::vector<ks_m4_stats> values(static_cast<std::size_t>(cpus));
    const std::uint32_t key = 0;
    if (bpf_map_lookup_elem(fd, &key, values.data()) != 0)
        throw std::system_error(errno, std::generic_category(), "read offcpu_stats");
    constexpr ks_u64 ks_m4_stats::* fields[] = {
        &ks_m4_stats::total_events, &ks_m4_stats::s_state_events, &ks_m4_stats::d_state_events,
        &ks_m4_stats::total_block_ns, &ks_m4_stats::s_state_ns, &ks_m4_stats::d_state_ns,
        &ks_m4_stats::start_map_drops, &ks_m4_stats::agg_map_drops, &ks_m4_stats::agg_max_update_drops,
        &ks_m4_stats::kstack_failures, &ks_m4_stats::ustack_failures, &ks_m4_stats::alert_count,
        &ks_m4_stats::ringbuf_emitted, &ks_m4_stats::ringbuf_dropped,
    };
    ks_m4_stats total {};
    for (const auto& value : values) {
        for (auto field : fields)
            total.*field += value.*field;
        total.max_block_ns = std::max(total.max_block_ns, value.max_block_ns);
        for (std::size_t i = 0; i < KS_M4_HIST_BUCKETS; ++i)
            total.block_hist_us[i] += value.block_hist_us[i];
    }
    return total;
}

template <typename Key, typename Visitor>
void visitKeys(int fd, Visitor visitor)
{
    Key key {}, next {};
    const void* previous = nullptr;
    while (bpf_map_get_next_key(fd, previous, &next) == 0) {
        visitor(next);
        key = next;
        previous = &key;
    }
    if (errno != ENOENT)
        throw std::system_error(errno, std::generic_category(), "iterate M4 map snapshot");
}

std::vector<OffCpuStack> readGroups(int fd)
{
    std::vector<OffCpuStack> rows;
    visitKeys<ks_m4_key>(fd, [&](const auto& key) {
        OffCpuStack row;
        row.key = key;
        if (bpf_map_lookup_elem(fd, &key, &row.value) != 0)
            throw std::system_error(errno, std::generic_category(), "read offcpu_agg");
        row.comm = cleanFrame({row.value.comm, strnlen(row.value.comm, sizeof(row.value.comm))});
        rows.push_back(std::move(row));
    });
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
        if (a.value.total_ns != b.value.total_ns)
            return a.value.total_ns > b.value.total_ns;
        if (a.key.tgid != b.key.tgid)
            return a.key.tgid < b.key.tgid;
        if (a.key.state_class != b.key.state_class)
            return a.key.state_class < b.key.state_class;
        if (a.key.kstack_id != b.key.kstack_id)
            return a.key.kstack_id < b.key.kstack_id;
        return a.key.ustack_id < b.key.ustack_id;
    });
    return rows;
}

using Frames = std::vector<std::uint64_t>;

class StackReader {
public:
    explicit StackReader(int fd) : fd_(fd) {}

    const Frames& lookup(std::int32_t id)
    {
        auto inserted = frames_.try_emplace(id);
        auto& frames = inserted.first->second;
        if (id >= 0 && inserted.second) {
            std::array<std::uint64_t, KS_M4_STACK_DEPTH> raw {};
            if (bpf_map_lookup_elem(fd_, &id, raw.data()) == 0) {
                const auto last = std::find(raw.begin(), raw.end(), 0);
                frames.assign(raw.begin(), last);
                std::reverse(frames.begin(), frames.end());
            }
        }
        return frames;
    }

private:
    int fd_;
    std::unordered_map<std::int32_t, Frames> frames_;
};

void symbolize(std::vector<OffCpuStack>& rows, int fd, UserSymbols& user, Kallsyms& kernel)
{
    StackReader stacks(fd);
    for (auto& row : rows) {
        for (auto addr : stacks.lookup(row.key.ustack_id))
            row.user.push_back(user.resolve(row.key.tgid, addr));
        for (auto addr : stacks.lookup(row.key.kstack_id))
            row.kernel.push_back(kernel.resolve(addr));
        if (row.kernel.empty())
            row.kernel.emplace_back("[kernel stack unavailable]");
    }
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

void quote(std::ostream& out, std::string_view text)
{
    constexpr char hex[] = "0123456789abcdef";
    out << '"';
    for (const unsigned char byte : text) {
        if (byte == '"' || byte == '\\')
            out << '\\' << static_cast<char>(byte);
        else if (byte < 32)
            out << "\\u00" << hex[byte >> 4] << hex[byte & 15];
        else
            out << static_cast<char>(byte);
    }
    out << '"';
}

void printStack(std::ostream& out, const std::vector<std::string>& stack)
{
    const char* separator = "";
    out << '[';
    for (const auto& item : stack) {
        out << separator;
        quote(out, cleanFrame(item));
        separator = ",";
    }
    out << ']';
}

bool accounted(const ks_m4_stats& stats, const Alerts& alerts,
               const std::vector<OffCpuStack>& rows, std::uint64_t foldedNs)
{
    ks_m4_value s {}, d {};
    for (const auto& row : rows) {
        if (row.key.state_class != KS_M4_STATE_S && row.key.state_class != KS_M4_STATE_D)
            return false;
        auto& state = row.key.state_class == KS_M4_STATE_S ? s : d;
        state.total_ns += row.value.total_ns;
        state.count += row.value.count;
        state.max_ns = std::max(state.max_ns, row.value.max_ns);
    }
    const auto histogram = std::accumulate(std::begin(stats.block_hist_us), std::end(stats.block_hist_us),
                                           std::uint64_t{0});
    return s.count == stats.s_state_events && d.count == stats.d_state_events &&
           s.count + d.count == stats.total_events && histogram == stats.total_events &&
           s.total_ns == stats.s_state_ns && d.total_ns == stats.d_state_ns &&
           s.total_ns + d.total_ns == stats.total_block_ns && foldedNs == stats.total_block_ns &&
           std::max(s.max_ns, d.max_ns) == stats.max_block_ns &&
           stats.alert_count == stats.ringbuf_emitted + stats.ringbuf_dropped &&
           alerts.received == stats.ringbuf_emitted && !stats.ringbuf_dropped && !alerts.invalid &&
           !stats.start_map_drops && !stats.agg_map_drops && !stats.agg_max_update_drops;
}

std::string report(const M4Options& options, const ks_m4_stats& s, const Alerts& alerts,
                   const std::vector<OffCpuStack>& rows, std::uint64_t foldedNs,
                   std::uint64_t pending, const UserSymbols& user, const Kallsyms& kernel,
                   double elapsed, const rusage& before, const rusage& after)
{
    std::ostringstream out;
    out << std::fixed << std::setprecision(6)
        << "{\n  \"target_tgid\": " << options.config.target_tgid
        << ",\n  \"target_tid\": " << options.config.target_tid
        << ",\n  \"state_mask\": " << options.config.state_mask
        << ",\n  \"duration_seconds\": " << elapsed
        << ",\n  \"min_block_ns\": " << options.config.min_block_ns
        << ",\n  \"alert_ns\": " << options.config.alert_ns
        << ",\n  \"total_events\": " << s.total_events
        << ",\n  \"s_state_events\": " << s.s_state_events
        << ",\n  \"d_state_events\": " << s.d_state_events
        << ",\n  \"total_block_ns\": " << s.total_block_ns
        << ",\n  \"s_state_ns\": " << s.s_state_ns
        << ",\n  \"d_state_ns\": " << s.d_state_ns
        << ",\n  \"max_block_ns\": " << s.max_block_ns
        << ",\n  \"pending_at_stop\": " << pending
        << ",\n  \"start_map_drops\": " << s.start_map_drops
        << ",\n  \"agg_map_drops\": " << s.agg_map_drops
        << ",\n  \"agg_max_update_drops\": " << s.agg_max_update_drops
        << ",\n  \"kstack_failures\": " << s.kstack_failures
        << ",\n  \"ustack_failures\": " << s.ustack_failures
        << ",\n  \"alert_count\": " << s.alert_count
        << ",\n  \"ringbuf_emitted\": " << s.ringbuf_emitted
        << ",\n  \"ringbuf_dropped\": " << s.ringbuf_dropped
        << ",\n  \"received_alerts\": " << alerts.received
        << ",\n  \"invalid_samples\": " << alerts.invalid
        << ",\n  \"accounting_complete\": " << (accounted(s, alerts, rows, foldedNs) ? "true" : "false")
        << ",\n  \"user_cpu_seconds\": " << seconds(after.ru_utime) - seconds(before.ru_utime)
        << ",\n  \"system_cpu_seconds\": " << seconds(after.ru_stime) - seconds(before.ru_stime)
        << ",\n  \"kernel_symbol_resolve_rate\": " << kernel.resolveRate()
        << ",\n  \"user_symbol_resolve_rate\": " << user.resolveRate()
        << ",\n  \"user_maps_tgids\": " << user.trackedProcesses()
        << ",\n  \"folded_path\": ";
    quote(out, options.foldedPath);
    out << ",\n  \"svg_path\": ";
    quote(out, options.svgPath);
    out << ",\n  \"total_folded_us\": " << foldedNs / 1000 << '.' << std::setw(3)
        << std::setfill('0') << foldedNs % 1000 << std::setfill(' ')
        << ",\n  \"block_hist_us\": [";
    for (std::size_t i = 0; i < KS_M4_HIST_BUCKETS; ++i)
        out << (i ? ", " : "") << s.block_hist_us[i];
    out << "],\n  \"top_stacks\": [";
    for (std::size_t i = 0; i < std::min(rows.size(), options.top); ++i) {
        const auto& row = rows[i];
        out << (i ? ",\n    " : "") << "{\"tgid\":" << row.key.tgid
            << ",\"state\":\"" << (row.key.state_class == KS_M4_STATE_D ? 'D' : 'S')
            << "\",\"count\":" << row.value.count << ",\"total_ns\":" << row.value.total_ns
            << ",\"max_ns\":" << row.value.max_ns << ",\"comm\":";
        quote(out, row.comm);
        out << ",\"user_stack\":";
        printStack(out, row.user);
        out << ",\"kernel_stack\":";
        printStack(out, row.kernel);
        out << '}';
    }
    out << "],\n  \"alerts\": [";
    for (std::size_t i = 0; i < alerts.used; ++i) {
        const auto& item = alerts.shown[i];
        out << (i ? "," : "") << "{\"ts_ns\":" << item.ts_ns << ",\"block_ns\":" << item.block_ns
            << ",\"tgid\":" << item.tgid << ",\"tid\":" << item.tid << ",\"comm\":";
        quote(out, cleanFrame({item.comm, strnlen(item.comm, sizeof(item.comm))}));
        out << ",\"state\":\"" << (item.state_class == KS_M4_STATE_D ? 'D' : 'S')
            << "\",\"kstack_id\":" << item.kstack_id << ",\"ustack_id\":" << item.ustack_id << '}';
    }
    out << "]\n}\n";
    return out.str();
}

template<typename Writer>
void outputFile(const std::string& path, Writer writer)
{
    if (path.empty())
        return;
    std::ofstream file(path);
    file.exceptions(std::ios::failbit | std::ios::badbit);
    writer(file);
    file.close();
}

} // namespace

int runM4(const M4Options& options)
{
    const Signals signals;
    std::size_t size = 0;
    const void* object = m4_offcpu__elf_bytes(&size);
    BtfTarget target;
    target.prepare(options.btfPath, object, size, "kernscope_m4");
    if (stopRequested)
        return 0;
    bpf_object_open_opts openOpts {};
    openOpts.sz = sizeof(openOpts);
    openOpts.btf_custom_path = target.customPath();
    const std::unique_ptr<m4_offcpu, decltype(&m4_offcpu__destroy)> skeleton(
        checked(m4_offcpu__open_opts(&openOpts), "open M4 skeleton"), m4_offcpu__destroy);
    check(m4_offcpu__load(skeleton.get()), "load M4 BPF");
    Alerts alerts;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring(nullptr, ring_buffer__free);
    if (options.config.alert_ns) {
        ring.reset(checked(ring_buffer__new(bpf_map__fd(skeleton->maps.rb), consumeAlert, &alerts, nullptr),
                           "open M4 RingBuffer"));
    }

    UserSymbols user;
    auto tgid = options.config.target_tgid;
    const auto refreshMaps = [&] {
        if (!options.config.capture_user_stack)
            return;
        if (!tgid && options.config.target_tid)
            tgid = threadGroupOf(options.config.target_tid);
        if (tgid)
            user.snapshot(tgid);
        else if (!options.config.target_tid)
            user.snapshotAll();
    };

    const int cfg = bpf_map__fd(skeleton->maps.m4_cfg);
    check(m4_offcpu__attach(skeleton.get()), "attach M4 sched_switch");
    const auto before = usage();
    const auto start = Clock::now();
    if (options.duration)
        alerts.deadline = start + std::chrono::seconds(options.duration);
    writeConfig(cfg, options.config, true);
    refreshMaps();
    auto refreshAt = Clock::now() + 1s;
    std::cerr << "kernscope_m4: ready\n";

    int polled = 0;
    while (!stopRequested) {
        const auto now = Clock::now();
        if (now >= alerts.deadline)
            break;
        if (now >= refreshAt) {
            refreshMaps();
            refreshAt = Clock::now() + 1s;
        }
        const auto remaining = alerts.deadline - Clock::now();
        if (remaining <= Clock::duration::zero())
            break;
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(
            std::min(Clock::duration(100ms), remaining));
        polled = ring ? ring_buffer__poll(ring.get(), static_cast<int>(wait.count())) :
                       poll(nullptr, 0, static_cast<int>(wait.count()));
        if (!ring && polled < 0)
            polled = -errno;
        if (polled < 0 && polled != -EINTR)
            break;
    }

    writeConfig(cfg, options.config, false);
    const auto end = Clock::now();
    m4_offcpu__detach(skeleton.get());
    if (ring) {
        alerts.draining = true;
        check(ring_buffer__consume(ring.get()), "drain M4 alerts");
    }
    if (polled < 0 && polled != -EINTR && polled != -ECANCELED)
        check(polled, "poll M4");

    const auto stats = readStats(bpf_map__fd(skeleton->maps.offcpu_stats));
    auto rows = readGroups(bpf_map__fd(skeleton->maps.offcpu_agg));
    std::uint64_t pending = 0;
    visitKeys<std::uint32_t>(bpf_map__fd(skeleton->maps.offcpu_start), [&](auto) { ++pending; });
    refreshMaps();
    const auto after = usage();

    std::ifstream addresses("/proc/kallsyms");
    Kallsyms kernel(addresses);
    symbolize(rows, bpf_map__fd(skeleton->maps.stacks), user, kernel);
    const auto folded = foldStacks(rows);
    outputFile(options.foldedPath, [&](auto& file) { writeFolded(file, folded); });
    outputFile(options.svgPath, [&](auto& file) { writeFlamegraphSvg(file, folded); });
    const auto elapsed = std::chrono::duration<double>(end - start).count();
    const auto json = report(options, stats, alerts, rows, foldedTotal(folded), pending,
                             user, kernel, elapsed, before, after);
    outputFile(options.jsonPath, [&](auto& file) { file << json; });
    std::cout << json;
    return 0;
}

} // namespace kernscope
