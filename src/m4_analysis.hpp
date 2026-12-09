#pragma once

#include "kernscope/m4_types.h"

#include <cstdint>
#include <iosfwd>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace kernscope {

struct OffCpuStack {
    ks_m4_key key {};
    ks_m4_value value {};
    std::string comm;
    std::vector<std::string> user;
    std::vector<std::string> kernel;
};

using FoldedStacks = std::map<std::vector<std::string>, std::uint64_t>;

std::string cleanFrame(std::string_view frame);
FoldedStacks foldStacks(const std::vector<OffCpuStack>& stacks);
std::uint64_t foldedTotal(const FoldedStacks& stacks);
void writeFolded(std::ostream& output, const FoldedStacks& stacks);

} // namespace kernscope
