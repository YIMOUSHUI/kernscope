#pragma once

#include "kernscope/m4_types.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace kernscope {

struct M4Options {
    ks_m4_config config {0, 0, 0, KS_M4_STATE_S | KS_M4_STATE_D, 1000, 0, 1, 0};
    std::uint32_t duration = 0;
    std::size_t top = 20;
    std::string btfPath;
    std::string foldedPath;
    std::string svgPath;
    std::string jsonPath;
    bool help = false;
};

std::uint64_t parseM4Number(std::string_view text, std::uint64_t max);
M4Options parseM4Options(int argc, const char* const* argv);

} // namespace kernscope
