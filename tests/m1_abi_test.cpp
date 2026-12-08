#include "cli_options.hpp"
#include "kernscope/common_types.h"
#include "m1_sample.hpp"

#include <array>
#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <stdexcept>
#include <type_traits>

using kernscope::parseOptions;

static_assert(KS_CH_RINGBUF == 0 && KS_CH_PERFBUF == 1);
static_assert(std::is_standard_layout_v<ks_m1_config> && std::is_trivially_copyable_v<ks_m1_config>);
static_assert(sizeof(ks_m1_config) == 16 && alignof(ks_m1_config) == 4);
static_assert(offsetof(ks_m1_config, target_pid) == 0);
static_assert(offsetof(ks_m1_config, channel_mode) == 4);
static_assert(offsetof(ks_m1_config, enabled) == 8);
static_assert(offsetof(ks_m1_config, _pad) == 12);

static_assert(std::is_standard_layout_v<ks_m1_stats> && std::is_trivially_copyable_v<ks_m1_stats>);
static_assert(sizeof(ks_m1_stats) == 24 && alignof(ks_m1_stats) == 8);
static_assert(offsetof(ks_m1_stats, total_events) == 0);
static_assert(offsetof(ks_m1_stats, emitted_events) == 8);
static_assert(offsetof(ks_m1_stats, dropped_events) == 16);

static_assert(std::is_standard_layout_v<ks_m1_event> && std::is_trivially_copyable_v<ks_m1_event>);
static_assert(sizeof(ks_m1_event) == 56 && alignof(ks_m1_event) == 8);
static_assert(offsetof(ks_m1_event, ts_ns) == 0);
static_assert(offsetof(ks_m1_event, cpu) == 8);
static_assert(offsetof(ks_m1_event, prev_pid) == 12);
static_assert(offsetof(ks_m1_event, next_pid) == 16);
static_assert(offsetof(ks_m1_event, prev_state) == 20);
static_assert(offsetof(ks_m1_event, prev_comm) == 24);
static_assert(offsetof(ks_m1_event, next_comm) == 40);

namespace {

kernscope::CliOptions parse(std::initializer_list<const char*> argv, std::size_t pageSize = 4096)
{
    return parseOptions(static_cast<int>(argv.size()), argv.begin(), pageSize);
}

void require(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void testSampleLengths()
{
    constexpr std::size_t padding = 4;
    constexpr std::size_t rawSizeField = sizeof(ks_u32);
    alignas(ks_m1_event) std::array<unsigned char, rawSizeField + sizeof(ks_m1_event) + padding> raw;
    raw.fill(0xa5);
    auto* payload = raw.data() + rawSizeField;
    const ks_m1_event expected {123456789, 3, 100, 101, -2, "prev", "next"};
    std::memcpy(payload, &expected, sizeof(expected));

    struct {
        ks_m1_event event {};
        std::array<unsigned char, padding> guard {1, 2, 3, 4};
    } output;

    require(kernscope::decodeSample(KS_CH_PERFBUF, payload, sizeof(expected) + padding,
                                  output.event), "perf sample with four padding bytes");
    require(std::memcmp(&output.event, &expected, sizeof(expected)) == 0, "perf payload contents");
    require(output.guard == std::array<unsigned char, padding>{1, 2, 3, 4}, "ignore tail padding");
    require(kernscope::decodeSample(KS_CH_PERFBUF, payload, sizeof(expected), output.event),
            "unpadded perf sample");
    require(!kernscope::decodeSample(KS_CH_PERFBUF, payload, sizeof(expected) - 1, output.event),
            "short perf sample");
    require(kernscope::decodeSample(KS_CH_RINGBUF, payload, sizeof(expected), output.event),
            "exact ring sample");
    require(!kernscope::decodeSample(KS_CH_RINGBUF, payload, sizeof(expected) + padding, output.event),
            "oversized ring sample");
    require(!kernscope::decodeSample(KS_CH_RINGBUF, payload, sizeof(expected) - 1, output.event),
            "short ring sample");
}

void expectInvalid(std::initializer_list<const char*> argv, std::size_t pageSize = 4096)
{
    try {
        parse(argv, pageSize);
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("invalid CLI arguments were accepted");
}

} // namespace

int main()
{
    try {
        const auto defaults = parse({"kernscope_m1"});
        require(defaults.channel == KS_CH_RINGBUF && defaults.pid == 0 &&
                defaults.durationSeconds == 0 && defaults.ringbufBytes == 262144 &&
                defaults.perfPages == 64 && defaults.btfPath.empty() && !defaults.verbose,
                "CLI defaults");

        const auto chosen = parse({"kernscope_m1", "--channel", "perfbuf", "--pid", "123",
            "--duration", "5", "--ringbuf-kb", "512", "--perf-pages", "128",
            "--btf", "/sys/kernel/btf/vmlinux", "--verbose"});
        require(chosen.channel == KS_CH_PERFBUF && chosen.pid == 123 &&
                chosen.durationSeconds == 5 && chosen.ringbufBytes == 524288 &&
                chosen.perfPages == 128 && chosen.btfPath == "/sys/kernel/btf/vmlinux" &&
                chosen.verbose, "explicit CLI options");
        require(parse({"kernscope_m1", "--duration", "0", "--pid", "0"}).durationSeconds == 0,
                "unlimited duration");
        require(parse({"kernscope_m1", "--help"}).help, "help option");
        require(parse({"kernscope_m1", "--ringbuf-kb", "64"}, 65536).ringbufBytes == 65536,
                "64 KiB page alignment");
        require(parse({"kernscope_m1", "--ringbuf-kb", "4", "--perf-pages", "1"}).perfPages == 1,
                "minimum valid ring and perf buffer");

        expectInvalid({"kernscope_m1", "--channel", "socket"});
        expectInvalid({"kernscope_m1", "--ringbuf-kb", "384"});
        expectInvalid({"kernscope_m1", "--ringbuf-kb", "2"});
        expectInvalid({"kernscope_m1", "--ringbuf-kb", "32"}, 65536);
        expectInvalid({"kernscope_m1", "--ringbuf-kb", "4194304"});
        expectInvalid({"kernscope_m1", "--perf-pages", "0"});
        expectInvalid({"kernscope_m1", "--perf-pages", "3"});
        expectInvalid({"kernscope_m1", "--perf-pages", "9223372036854775808"});
        expectInvalid({"kernscope_m1", "--pid", "-1"});
        expectInvalid({"kernscope_m1", "--pid", "4294967296"});
        expectInvalid({"kernscope_m1", "--duration", "1.5"});
        expectInvalid({"kernscope_m1", "--btf", ""});
        expectInvalid({"kernscope_m1", "--channel", "--verbose"});
        expectInvalid({"kernscope_m1", "--duration"});
        expectInvalid({"kernscope_m1", "--unknown"});
        testSampleLengths();
        std::cout << "M1 ABI layout, sample lengths and CLI validation passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
