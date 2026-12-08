#include "cli_options.hpp"

#include <charconv>
#include <limits>
#include <ostream>
#include <stdexcept>
#include <string_view>

namespace kernscope {
namespace {

bool isPowerOfTwo(std::uint64_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

std::uint64_t parseUnsigned(std::string_view text, std::string_view option,
                            std::uint64_t max)
{
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || value > max) {
        throw std::invalid_argument(std::string(option) + " requires a nonnegative integer in range");
    }
    return value;
}

} // namespace

CliOptions parseOptions(int argc, const char* const* argv, std::size_t pageSize)
{
    if (!isPowerOfTwo(pageSize)) {
        throw std::invalid_argument("invalid system page size");
    }

    CliOptions options;
    for (int index = 1; index < argc; ++index) {
        const std::string_view arg = argv[index];
        if (arg == "--help" || arg == "-h") {
            options.help = true;
        } else if (arg == "--verbose") {
            options.verbose = true;
        } else if (arg == "--channel" || arg == "--pid" || arg == "--duration" ||
                   arg == "--ringbuf-kb" || arg == "--perf-pages" || arg == "--btf") {
            if (index + 1 == argc || std::string_view(argv[index + 1]).substr(0, 2) == "--") {
                throw std::invalid_argument("missing value for " + std::string(arg));
            }
            const std::string_view value = argv[++index];
            if (arg == "--channel") {
                if (value == "ringbuf") {
                    options.channel = KS_CH_RINGBUF;
                } else if (value == "perfbuf") {
                    options.channel = KS_CH_PERFBUF;
                } else {
                    throw std::invalid_argument("--channel must be ringbuf or perfbuf");
                }
            } else if (arg == "--pid") {
                options.pid = static_cast<std::uint32_t>(
                    parseUnsigned(value, arg, std::numeric_limits<std::uint32_t>::max()));
            } else if (arg == "--duration") {
                options.durationSeconds = static_cast<std::uint32_t>(
                    parseUnsigned(value, arg, std::numeric_limits<std::uint32_t>::max()));
            } else if (arg == "--ringbuf-kb") {
                const auto kb = parseUnsigned(value, arg, std::numeric_limits<std::uint32_t>::max() / 1024);
                options.ringbufBytes = static_cast<std::uint32_t>(kb * 1024);
            } else if (arg == "--perf-pages") {
                const auto pages = parseUnsigned(value, arg,
                    std::numeric_limits<std::size_t>::max() / pageSize - 1);
                if (!isPowerOfTwo(pages)) {
                    throw std::invalid_argument("--perf-pages must be a power of two");
                }
                options.perfPages = static_cast<std::size_t>(pages);
            } else {
                if (value.empty()) {
                    throw std::invalid_argument("--btf requires a path");
                }
                options.btfPath = value;
            }
        } else {
            throw std::invalid_argument("unknown option: " + std::string(arg));
        }
    }
    if (!isPowerOfTwo(options.ringbufBytes) || options.ringbufBytes % pageSize != 0) {
        throw std::invalid_argument("--ringbuf-kb must specify a power of two and a page-aligned size");
    }
    return options;
}

const char* channelName(ks_channel_mode channel) noexcept
{
    return channel == KS_CH_RINGBUF ? "ringbuf" : "perfbuf";
}

void printUsage(std::ostream& output)
{
    output << "Usage: kernscope_m1 [options]\n"
           << "  --channel ringbuf|perfbuf   default: ringbuf\n"
           << "  --pid N                    tracepoint TID, 0 selects all tasks\n"
           << "  --duration SEC             default: 0 (until SIGINT or SIGTERM)\n"
           << "  --ringbuf-kb N             default: 256, power of two and page-aligned\n"
           << "  --perf-pages N             default: 64 power-of-two pages per CPU\n"
           << "  --btf PATH                 override the CO-RE target BTF\n"
           << "  --verbose                  include libbpf debug messages\n"
           << "  --help                     show this help\n";
}

} // namespace kernscope
