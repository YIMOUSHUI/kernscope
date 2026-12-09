#include "m4_analysis.hpp"

#include <iomanip>
#include <ostream>

namespace kernscope {

std::string cleanFrame(std::string_view frame)
{
    std::string result;
    result.reserve(frame.size());
    for (std::size_t i = 0; i < frame.size();) {
        const auto ch = static_cast<unsigned char>(frame[i]);
        if (ch < 128) {
            result.push_back(ch < 32 || ch == 127 || ch == ';' ? ' ' : static_cast<char>(ch));
            ++i;
            continue;
        }
        const unsigned length = ch >= 0xc2 && ch <= 0xdf ? 2 :
                                ch >= 0xe0 && ch <= 0xef ? 3 :
                                ch >= 0xf0 && ch <= 0xf4 ? 4 : 0;
        std::uint32_t point = ch & (0x7fU >> length);
        bool valid = length && i + length <= frame.size();
        for (unsigned j = 1; valid && j < length; ++j) {
            const auto next = static_cast<unsigned char>(frame[i + j]);
            valid = (next & 0xc0) == 0x80;
            point = (point << 6) | (next & 0x3f);
        }
        valid = valid && (length == 2 ? point >= 0x80 : length == 3 ? point >= 0x800 : point >= 0x10000) &&
            point <= 0x10ffff && (point < 0xd800 || point > 0xdfff) && point != 0xfffe && point != 0xffff;
        if (valid) {
            result.append(frame.substr(i, length));
            i += length;
        } else {
            result += "\xef\xbf\xbd";
            ++i;
        }
    }
    return result.empty() ? "[unknown]" : result;
}

FoldedStacks foldStacks(const std::vector<OffCpuStack>& stacks)
{
    FoldedStacks folded;
    for (const auto& row : stacks) {
        if (!row.value.total_ns)
            continue;
        std::vector<std::string> chain;
        chain.reserve(row.user.size() + row.kernel.size() + 2);
        chain.push_back(cleanFrame(row.comm) + (row.key.state_class == KS_M4_STATE_D ? " [D]" : " [S]"));
        for (const auto& frame : row.user)
            chain.push_back(cleanFrame(frame));
        chain.push_back("[kernel]");
        for (const auto& frame : row.kernel)
            chain.push_back(cleanFrame(frame));
        folded[std::move(chain)] += row.value.total_ns;
    }
    return folded;
}

std::uint64_t foldedTotal(const FoldedStacks& stacks)
{
    std::uint64_t total = 0;
    for (const auto& entry : stacks)
        total += entry.second;
    return total;
}

void writeFolded(std::ostream& output, const FoldedStacks& stacks)
{
    for (const auto& entry : stacks) {
        if (!entry.second)
            continue;
        const char* separator = "";
        for (const auto& frame : entry.first) {
            output << separator << frame;
            separator = ";";
        }
        // Decimal microseconds retain every nanosecond in the source map.
        output << ' ' << entry.second / 1000 << '.' << std::setw(3) << std::setfill('0')
               << entry.second % 1000 << std::setfill(' ') << '\n';
    }
}

} // namespace kernscope
