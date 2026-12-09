#include "flamegraph_svg.hpp"
#include "kernscope/m4_types.h"
#include "m4_analysis.hpp"
#include "m4_options.hpp"
#include "user_syms.hpp"

#include <cstddef>
#include <initializer_list>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <type_traits>
#include <unistd.h>

static_assert(sizeof(ks_m4_config) == 40 && alignof(ks_m4_config) == 8);
static_assert(offsetof(ks_m4_config, min_block_ns) == 16 && offsetof(ks_m4_config, capture_user_stack) == 32);
static_assert(sizeof(ks_m4_start) == 40 && alignof(ks_m4_start) == 8);
static_assert(offsetof(ks_m4_start, state_class) == 20 && offsetof(ks_m4_start, comm) == 24);
static_assert(sizeof(ks_m4_key) == 16 && alignof(ks_m4_key) == 4);
static_assert(offsetof(ks_m4_key, state_class) == 12);
static_assert(sizeof(ks_m4_value) == 40 && alignof(ks_m4_value) == 8);
static_assert(offsetof(ks_m4_value, max_ns) == 16 && offsetof(ks_m4_value, comm) == 24);
static_assert(sizeof(ks_m4_stats) == 376 && alignof(ks_m4_stats) == 8);
static_assert(offsetof(ks_m4_stats, block_hist_us) == 56);
static_assert(offsetof(ks_m4_stats, start_map_drops) == 312);
static_assert(sizeof(ks_m4_alert) == 56 && alignof(ks_m4_alert) == 8);
static_assert(offsetof(ks_m4_alert, state_class) == 32 && offsetof(ks_m4_alert, comm) == 40);
static_assert(std::is_trivially_copyable_v<ks_m4_start> && std::is_trivially_copyable_v<ks_m4_alert>);

extern "C" __attribute__((noinline)) int m4_symbol_probe(int number)
{
    return number * 3 + 1;
}

namespace {

void require(bool correct, const char* message)
{
    if (!correct)
        throw std::runtime_error(message);
}

void testState()
{
    require(ks_m4_classify(1, 2, 3) == 0, "preempt is never off-CPU blocking");
    require(ks_m4_classify(0, 0, 3) == 0 && ks_m4_classify(0, 128, 3) == 0, "running and dead states");
    require(ks_m4_classify(0, 1, 3) == KS_M4_STATE_S, "interruptible sleep");
    require(ks_m4_classify(0, 2, 3) == KS_M4_STATE_D && ks_m4_classify(0, 3, 3) == KS_M4_STATE_D,
            "uninterruptible sleep has precedence");
    require(ks_m4_classify(0, 1, 2) == 0 && ks_m4_classify(0, 2, 1) == 0, "state masks");
    require(ks_m4_classify(0, 0x402, 2) == KS_M4_STATE_D, "compound uninterruptible state");
}

void testSymbols()
{
    std::istringstream source(
        "5500-6600 r-xp 00001000 08:03 42 /opt/spaced name/bin\n"
        "6600-7700 r--p 00002000 08:03 42 /opt/spaced name/bin\n"
        "1000-2000 --xp 00000000 00:00 0 [vdso]\n"
        "malformed r-xp 00000000 00:00 0 ignored\n");
    const auto parsed = kernscope::readUserMaps(source);
    require(parsed.size() == 2 && parsed[0].path == "[vdso]" && parsed[1].path == "/opt/spaced name/bin" &&
            parsed[1].start == 0x5500 && parsed[1].end == 0x6600 && parsed[1].offset == 0x1000 &&
            parsed[1].device == "08:03" && parsed[1].inode == 42, "maps columns and executable filter");

    kernscope::UserSymbols symbols;
    const auto pid = static_cast<std::uint32_t>(getpid());
    require(kernscope::threadGroupOf(pid) == pid && symbols.snapshot(pid), "live maps snapshot");
    require(m4_symbol_probe(4) == 13, "retain probe symbol");
    const auto address = reinterpret_cast<std::uintptr_t>(&m4_symbol_probe);
    require(symbols.resolve(pid, address) == "m4_symbol_probe", "resolve function in real PIE ELF");
    require(!symbols.snapshot(0) && symbols.resolve(pid, address) == "m4_symbol_probe",
            "cache survives an unavailable proc entry");
    require(symbols.resolve(0, 0x1234) == "0x1234" && symbols.resolveRate() > .66 &&
            symbols.resolveRate() < .67, "raw fallback and resolution rate");
}

void testFlame()
{
    kernscope::OffCpuStack first;
    first.key.state_class = KS_M4_STATE_S;
    first.value.total_ns = 1234;
    first.comm = "worker";
    first.user = {"shared", "fun<&\"'>"};
    first.kernel = {"futex_wait"};
    auto second = first;
    second.value.total_ns = 1766;
    auto third = first;
    third.value.total_ns = 7000;
    third.key.state_class = KS_M4_STATE_D;
    third.user.pop_back();
    third.kernel = {"io_schedule"};

    const auto folded = kernscope::foldStacks({first, second, third});
    require(folded.size() == 2 && kernscope::foldedTotal(folded) == 10000, "merge identical stacks exactly");
    require(kernscope::cleanFrame("a;b\nc") == "a b c", "folded separators sanitized");
    std::ostringstream text;
    kernscope::writeFolded(text, folded);
    require(text.str().find("worker [S];shared;fun<&\"'>;[kernel];futex_wait 3.000\n") != std::string::npos,
            "user/kernel stack order and precise weight");

    std::ostringstream svg;
    kernscope::writeFlamegraphSvg(svg, folded);
    const auto rendered = svg.str();
    require(rendered.find("<svg ") != std::string::npos && rendered.find("<rect ") != std::string::npos &&
            rendered.find("data-total=\"10000\"") != std::string::npos &&
            rendered.find("width=\"350.40000000\"") != std::string::npos, "SVG node widths");
    require(rendered.find("fun&lt;&amp;&quot;&apos;&gt;") != std::string::npos,
            "escape SVG attribute and text content");
    require(rendered.find("Reset Zoom") != std::string::npos && rendered.find("function search") != std::string::npos &&
            rendered.find("d-state") != std::string::npos, "interactive UI and state style");
    std::ostringstream zero;
    kernscope::writeFlamegraphSvg(zero, {{{"empty"}, 0}});
    require(zero.str().find("No completed blocking intervals") != std::string::npos &&
            zero.str().find("<rect ") == std::string::npos, "valid zero-time SVG");
}

kernscope::M4Options parse(std::initializer_list<const char*> args)
{
    return kernscope::parseM4Options(static_cast<int>(args.size()), args.begin());
}

void invalid(std::initializer_list<const char*> args)
{
    try {
        parse(args);
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("invalid CLI arguments accepted");
}

void testOptions()
{
    const auto defaults = parse({"m4"});
    require(defaults.config.state_mask == 3 && defaults.config.min_block_ns == 1000 &&
            defaults.config.alert_ns == 0 && defaults.config.capture_user_stack && defaults.top == 20,
            "M4 defaults");
    const auto options = parse({"m4", "--duration", "3", "--pid", "55", "--tid", "56", "--state", "d",
        "--min-block-us", "0", "--alert-ms", "5", "--top", "11", "--btf", "kernel.btf", "--no-user-stack",
        "--folded-out", "trace.folded", "--svg-out", "trace.svg", "--json-out", "trace.json"});
    require(options.duration == 3 && options.config.target_tgid == 55 && options.config.target_tid == 56 &&
            options.config.state_mask == KS_M4_STATE_D && !options.config.min_block_ns &&
            options.config.alert_ns == 5000000 && !options.config.capture_user_stack &&
            options.top == 11 && options.btfPath == "kernel.btf" &&
            options.foldedPath == "trace.folded" && options.svgPath == "trace.svg" &&
            options.jsonPath == "trace.json", "M4 CLI fields");
    invalid({"m4", "--state", "r"});
    invalid({"m4", "--tid", "-1"});
    invalid({"m4", "--pid", "4294967296"});
    invalid({"m4", "--alert-ms", "18446744073709551615"});
    invalid({"m4", "--min-block-us", "18446744073709551615"});
    invalid({"m4", "--top", "0"});
    invalid({"m4", "--btf", ""});
    invalid({"m4", "--svg-out", "--json-out"});
    invalid({"m4", "--svg-out", "same", "--json-out", "same"});
}

} // namespace

int main()
{
    try {
        testState();
        testSymbols();
        testFlame();
        testOptions();
        std::cout << "M4 ABI, task states, live ELF symbols, folded stacks, SVG and CLI passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
