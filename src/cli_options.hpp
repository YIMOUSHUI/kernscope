#pragma once

#include "kernscope/common_types.h"

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <string>

namespace kernscope {

struct CliOptions {
    ks_channel_mode channel = KS_CH_RINGBUF;
    std::uint32_t pid = 0;
    std::uint32_t durationSeconds = 0;
    std::uint32_t ringbufBytes = 256U * 1024U;
    std::size_t perfPages = 64;
    std::string btfPath;
    bool verbose = false;
    bool help = false;
};

CliOptions parseOptions(int argc, const char* const* argv, std::size_t pageSize);
const char* channelName(ks_channel_mode channel) noexcept;
void printUsage(std::ostream& output);

} // namespace kernscope
