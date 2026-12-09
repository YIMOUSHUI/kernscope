#include "m4_options.hpp"

#include <charconv>
#include <limits>
#include <stdexcept>

namespace kernscope {

std::uint64_t parseM4Number(std::string_view text, std::uint64_t max)
{
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || value > max)
        throw std::invalid_argument("invalid unsigned number: " + std::string(text));
    return value;
}

M4Options parseM4Options(int argc, const char* const* argv)
{
    constexpr auto max32 = std::numeric_limits<std::uint32_t>::max();
    constexpr auto max64 = std::numeric_limits<std::uint64_t>::max();
    M4Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view key = argv[i];
        if (key == "--help" || key == "-h") {
            options.help = true;
            continue;
        }
        if (key == "--no-user-stack") {
            options.config.capture_user_stack = 0;
            continue;
        }
        if (i + 1 == argc || std::string_view(argv[i + 1]).substr(0, 2) == "--")
            throw std::invalid_argument("missing value for " + std::string(key));
        const std::string_view value = argv[++i];
        if (key == "--duration")
            options.duration = parseM4Number(value, max32);
        else if (key == "--pid")
            options.config.target_tgid = parseM4Number(value, max32);
        else if (key == "--tid")
            options.config.target_tid = parseM4Number(value, max32);
        else if (key == "--state") {
            if (value == "s")
                options.config.state_mask = KS_M4_STATE_S;
            else if (value == "d")
                options.config.state_mask = KS_M4_STATE_D;
            else if (value == "all")
                options.config.state_mask = KS_M4_STATE_S | KS_M4_STATE_D;
            else
                throw std::invalid_argument("--state must be all, s or d");
        } else if (key == "--min-block-us")
            options.config.min_block_ns = parseM4Number(value, max64 / 1000) * 1000;
        else if (key == "--alert-ms")
            options.config.alert_ns = parseM4Number(value, max64 / 1000000) * 1000000;
        else if (key == "--top")
            options.top = parseM4Number(value, 32768);
        else if (key == "--btf" && !value.empty())
            options.btfPath = value;
        else if (key == "--folded-out" && !value.empty())
            options.foldedPath = value;
        else if (key == "--svg-out" && !value.empty())
            options.svgPath = value;
        else if (key == "--json-out" && !value.empty())
            options.jsonPath = value;
        else
            throw std::invalid_argument("invalid argument: " + std::string(key));
    }
    if (!options.top)
        throw std::invalid_argument("--top must be at least one");
    if ((!options.foldedPath.empty() &&
         (options.foldedPath == options.svgPath || options.foldedPath == options.jsonPath)) ||
        (!options.svgPath.empty() && options.svgPath == options.jsonPath))
        throw std::invalid_argument("output paths must be distinct");
    return options;
}

} // namespace kernscope
