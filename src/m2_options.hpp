#pragma once

#include "kernscope/m2_types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace kernscope {

struct M2Options {
    ks_m2_config config {0, 0, KS_M2_MODE_KERNEL_AGG, 0, 0, 0, 1, 0};
    std::uint32_t duration = 0;
    std::uint64_t leakAgeNs = 1000000000;
    std::size_t topN = 10;
    std::uint32_t ringBytes = 1024 * 1024;
    std::string btfPath;
    bool json = false;
    bool help = false;
};

std::uint64_t parseM2Number(std::string_view value, std::uint64_t max);
M2Options parseM2Options(int argc, const char* const* argv, std::size_t pageSize);

} // namespace kernscope
