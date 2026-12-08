#include "kallsyms.hpp"
#include "kernscope/m2_types.h"
#include "m2_analysis.hpp"
#include "m2_options.hpp"

#include <cstddef>
#include <initializer_list>
#include <iostream>
#include <stdexcept>
#include <type_traits>

static_assert(sizeof(ks_m2_config) == 40 && alignof(ks_m2_config) == 8);
static_assert(offsetof(ks_m2_config, target_tid) == 4 && offsetof(ks_m2_config, large_alloc_bytes) == 16);
static_assert(offsetof(ks_m2_config, reclaim_thresh_ns) == 24 && offsetof(ks_m2_config, capture_stack) == 32);
static_assert(sizeof(ks_m2_alloc_info) == 56 && alignof(ks_m2_alloc_info) == 8);
static_assert(offsetof(ks_m2_alloc_info, pid) == 24 && offsetof(ks_m2_alloc_info, stack_id) == 32);
static_assert(offsetof(ks_m2_alloc_info, cpu) == 36 && offsetof(ks_m2_alloc_info, call_site) == 40);
static_assert(offsetof(ks_m2_alloc_info, gfp_flags) == 48);
static_assert(sizeof(ks_m2_stats) == 216 && alignof(ks_m2_stats) == 8);
static_assert(offsetof(ks_m2_stats, page_order_hist) == 72 && offsetof(ks_m2_stats, reclaim_count) == 160);
static_assert(offsetof(ks_m2_stats, ringbuf_emitted) == 184 && offsetof(ks_m2_stats, reclaim_map_drops) == 208);
static_assert(sizeof(ks_m2_event) == 96 && alignof(ks_m2_event) == 8);
static_assert(offsetof(ks_m2_event, type) == 8 && offsetof(ks_m2_event, ptr) == 24);
static_assert(offsetof(ks_m2_event, duration_ns) == 48 && offsetof(ks_m2_event, stack_id) == 56);
static_assert(offsetof(ks_m2_event, call_site) == 64 && offsetof(ks_m2_event, comm) == 80);
static_assert(std::is_trivially_copyable_v<ks_m2_alloc_info> && std::is_trivially_copyable_v<ks_m2_event>);

namespace {

void require(bool condition, const char* message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void testSymbols()
{
    auto symbols = kernscope::Kallsyms::fromText(
        "4000 T last [driver]\n"
        "0000 t hidden\n"
        "1000 T first\n"
        "1000 t alias\n"
        "2000 t second [net]\n"
        "3000 D data\n"
        "invalid T malformed\n");
    require(symbols.size() == 3, "filter zero, data, malformed and duplicate symbols");
    require(symbols.resolve(0x1000) == "first+0x0", "first alias on function boundary");
    require(symbols.resolve(0x1038) == "first+0x38", "offset inside function");
    require(symbols.resolve(0x2000) == "second+0x0 [net]", "module at next boundary");
    require(symbols.resolve(0x3000) == "second+0x1000 [net]", "non-text symbols ignored");
    require(symbols.resolve(0x4000) == "last+0x0 [driver]", "last symbol boundary");
    require(symbols.resolve(0xfff) == "0xfff", "address before first symbol");
    require(symbols.resolveRate() > 0.83 && symbols.resolveRate() < 0.84, "resolution coverage");
    auto hidden = kernscope::Kallsyms::fromText("000000 T masked\n");
    require(hidden.resolve(0x5555) == "0x5555" && hidden.resolveRate() == 0, "restricted kallsyms");
}

void testTracking()
{
    ks_m2_config filter {};
    filter.target_pid = 10;
    kernscope::StreamTracker tracker;
    ks_m2_event event {};
    event.pid = 10;
    event.cpu = 0;
    event.ptr = 0x100;
    event.type = KS_M2_KMALLOC_STREAM;
    event.ts_ns = 100;
    event.stack_id = 3;
    event.call_site = 0x900;
    event.bytes_alloc = 128;
    tracker.record(event, filter);
    event.type = KS_M2_KFREE_STREAM;
    event.cpu = 1;
    event.pid = 20;
    event.ts_ns = 110;
    tracker.record(event, filter);
    require(tracker.live.empty() && tracker.matched == 1 && tracker.crossCpu == 1 &&
            tracker.foreignMatched == 1, "pointer pairing across CPUs and TGIDs");
    tracker.record(event, filter);
    require(tracker.unmatched == 0, "ignore unrelated frees");
    event.pid = 10;
    tracker.record(event, filter);
    require(tracker.unmatched == 1, "selected unmatched free");

    event.type = KS_M2_KMALLOC_STREAM;
    event.ptr = 0x200;
    event.ts_ns = 100;
    tracker.record(event, filter);
    event.ptr = 0x300;
    event.ts_ns = 120;
    event.call_site = 0x908;
    tracker.record(event, filter);
    event.ptr = 0x400;
    event.stack_id = -12;
    event.call_site = 0x300;
    event.ts_ns = 140;
    event.bytes_alloc = 64;
    tracker.record(event, filter);
    event.ptr = 0x500;
    event.ts_ns = 195;
    tracker.record(event, filter);
    const auto snapshot = kernscope::summarizeLive(tracker.live, 200, 60, 2);
    require(snapshot.candidateCount == 3 && snapshot.candidateBytes == 320, "inclusive age boundary");
    require(snapshot.topLeaks.size() == 2 && snapshot.topLeaks[0].stackId == 3 &&
            snapshot.topLeaks[0].count == 2 && snapshot.topLeaks[0].bytes == 256 &&
            snapshot.topLeaks[0].maxAgeNs == 100, "stack aggregation and maximum age");
    require(snapshot.topLeaks[1].stackId == -1 && snapshot.topLeaks[1].callSite == 0x300 &&
            snapshot.topLive[1].count == 2, "call-site fallback and unaged live hotspots");
}

kernscope::M2Options parse(std::initializer_list<const char*> args, std::size_t page = 4096)
{
    return kernscope::parseM2Options(static_cast<int>(args.size()), args.begin(), page);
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

void testCli()
{
    const auto defaults = parse({"m2"});
    require(defaults.config.mode == KS_M2_MODE_KERNEL_AGG && defaults.leakAgeNs == 1000000000 &&
            defaults.topN == 10 && defaults.duration == 0, "CLI defaults");
    const auto options = parse({"m2", "--pid", "82", "--tid", "83", "--mode", "stream",
        "--duration", "5", "--leak-age-ms", "50", "--large-alloc-bytes", "8192",
        "--reclaim-thresh-us", "22", "--top-n", "7", "--ringbuf-kb", "128",
        "--btf", "/valid/path", "--no-stack", "--json"}, 65536);
    require(options.config.target_pid == 82 && options.config.target_tid == 83 &&
            options.config.mode == KS_M2_MODE_STREAM && options.duration == 5 &&
            options.leakAgeNs == 50000000 && options.config.large_alloc_bytes == 8192 &&
            options.config.reclaim_thresh_ns == 22000 && options.topN == 7 &&
            options.ringBytes == 131072 && options.btfPath == "/valid/path" &&
            options.config.capture_stack == 0 && options.json, "all CLI options");
    invalid({"m2", "--pid", "-1"});
    invalid({"m2", "--tid", "4294967296"});
    invalid({"m2", "--tid", "--no-stack"});
    invalid({"m2", "--mode", "invalid"});
    invalid({"m2", "--ringbuf-kb", "48"});
    invalid({"m2", "--ringbuf-kb", "32"}, 65536);
    invalid({"m2", "--top-n", "0"});
    invalid({"m2", "--leak-age-ms", "18446744073709551615"});
    invalid({"m2", "--reclaim-thresh-us", "18446744073709551615"});
    invalid({"m2", "--btf", ""});
}

} // namespace

int main()
{
    try {
        testSymbols();
        testTracking();
        testCli();
        std::cout << "M2 ABI, kallsyms, paired lifetimes and CLI passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
