#pragma once

#include "m4_analysis.hpp"

#include <iosfwd>

namespace kernscope {

void writeFlamegraphSvg(std::ostream& output, const FoldedStacks& stacks);

} // namespace kernscope
