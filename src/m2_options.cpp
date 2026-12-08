#include "m2_options.hpp"

#include <charconv>
#include <limits>
#include <stdexcept>

namespace kernscope {

std::uint64_t parseM2Number(std::string_view value, std::uint64_t max)
{
    std::uint64_t number = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), number);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || number > max)
        throw std::invalid_argument("invalid number: " + std::string(value));
    return number;
}

M2Options parseM2Options(int argc, const char* const* argv, std::size_t pageSize)
{
    constexpr auto max32 = std::numeric_limits<std::uint32_t>::max();
    constexpr auto max64 = std::numeric_limits<std::uint64_t>::max();
    M2Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view flag = argv[i];
        if (flag == "--help") {
            options.help = true;
        } else if (flag == "--json") {
            options.json = true;
        } else if (flag == "--no-stack") {
            options.config.capture_stack = 0;
        } else {
            if (i + 1 == argc || std::string_view(argv[i + 1]).substr(0, 2) == "--")
                throw std::invalid_argument("missing value for " + std::string(flag));
            const std::string_view value = argv[++i];
            if (flag == "--mode") {
                if (value == "stream")
                    options.config.mode = KS_M2_MODE_STREAM;
                else if (value == "kernel_agg")
                    options.config.mode = KS_M2_MODE_KERNEL_AGG;
                else
                    throw std::invalid_argument("--mode must be stream or kernel_agg");
            } else if (flag == "--pid") {
                options.config.target_pid = parseM2Number(value, max32);
            } else if (flag == "--tid") {
                options.config.target_tid = parseM2Number(value, max32);
            } else if (flag == "--duration") {
                options.duration = parseM2Number(value, max32);
            } else if (flag == "--leak-age-ms") {
                options.leakAgeNs = parseM2Number(value, max64 / 1000000) * 1000000;
            } else if (flag == "--large-alloc-bytes") {
                options.config.large_alloc_bytes = parseM2Number(value, max64);
            } else if (flag == "--reclaim-thresh-us") {
                options.config.reclaim_thresh_ns = parseM2Number(value, max64 / 1000) * 1000;
            } else if (flag == "--top-n") {
                options.topN = parseM2Number(value, 1000);
                if (options.topN == 0)
                    throw std::invalid_argument("--top-n must be greater than zero");
            } else if (flag == "--ringbuf-kb") {
                options.ringBytes = parseM2Number(value, max32 / 1024) * 1024;
            } else if (flag == "--btf" && !value.empty()) {
                options.btfPath = value;
            } else {
                throw std::invalid_argument("invalid argument: " + std::string(flag));
            }
        }
    }
    const auto bytes = options.ringBytes;
    if (!pageSize || !bytes || (bytes & (bytes - 1)) || bytes % pageSize)
        throw std::invalid_argument("--ringbuf-kb must be a power of two and page-aligned");
    return options;
}

} // namespace kernscope
