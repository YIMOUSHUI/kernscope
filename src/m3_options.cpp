#include "m3_options.hpp"

#include <charconv>
#include <limits>
#include <stdexcept>

namespace kernscope {

std::uint64_t parseM3Number(std::string_view value, std::uint64_t maximum)
{
    std::uint64_t number = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), number);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || number > maximum)
        throw std::invalid_argument("invalid unsigned number: " + std::string(value));
    return number;
}

M3Options parseM3Options(int argc, const char* const* argv, std::size_t pageSize)
{
    constexpr auto max32 = std::numeric_limits<std::uint32_t>::max();
    constexpr auto max64 = std::numeric_limits<std::uint64_t>::max();
    M3Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view flag = argv[i];
        if (flag == "--help" || flag == "-h") {
            options.help = true;
            continue;
        }
        if (i + 1 == argc || std::string_view(argv[i + 1]).substr(0, 2) == "--")
            throw std::invalid_argument("missing value for " + std::string(flag));
        const std::string_view value = argv[++i];
        if (flag == "--duration")
            options.duration = parseM3Number(value, max32);
        else if (flag == "--pid")
            options.config.target_tgid = parseM3Number(value, max32);
        else if (flag == "--tid")
            options.config.target_tid = parseM3Number(value, max32);
        else if (flag == "--thresh-us")
            options.config.thresh_ns = parseM3Number(value, max64 / 1000) * 1000;
        else if (flag == "--ringbuf-kb")
            options.ringBytes = parseM3Number(value, max32 / 1024) * 1024;
        else if (flag == "--max-spikes")
            options.maxSpikes = parseM3Number(value, 100000);
        else if (flag == "--btf" && !value.empty())
            options.btfPath = value;
        else if (flag == "--json-out" && !value.empty())
            options.jsonOutput = value;
        else
            throw std::invalid_argument("invalid argument: " + std::string(flag));
    }
    if (!options.maxSpikes)
        throw std::invalid_argument("--max-spikes must be at least one");
    const auto bytes = options.ringBytes;
    if (!pageSize || !bytes || (bytes & (bytes - 1)) || bytes % pageSize)
        throw std::invalid_argument("--ringbuf-kb must specify a power of two and a page-aligned size");
    return options;
}

} // namespace kernscope
