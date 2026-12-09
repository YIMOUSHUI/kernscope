#pragma once

#include "kernscope/m3_types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace kernscope {

struct M3Options {
    ks_m3_config config {0, 0, 0, KS_M3_MAX_CPUS, 200000};
    std::uint32_t duration = 0;
    std::uint32_t ringBytes = 4 * 1024 * 1024;
    std::size_t maxSpikes = 20;
    std::string btfPath;
    std::string jsonOutput;
    bool help = false;
};

std::uint64_t parseM3Number(std::string_view value, std::uint64_t maximum);
M3Options parseM3Options(int argc, const char* const* argv, std::size_t pageSize);

} // namespace kernscope
