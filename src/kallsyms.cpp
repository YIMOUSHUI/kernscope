#include "kallsyms.hpp"

#include <algorithm>
#include <charconv>
#include <sstream>

namespace kernscope {

std::string hexAddress(std::uint64_t address)
{
    char buffer[16];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), address, 16);
    return "0x" + std::string(buffer, result.ptr);
}

Kallsyms::Kallsyms(std::istream& input)
{
    for (std::string line; std::getline(input, line);) {
        std::istringstream row(line);
        std::string addressText;
        char type;
        Symbol symbol {};
        if (!(row >> addressText >> type >> symbol.name) || (type != 'T' && type != 't'))
            continue;
        const char* end = addressText.data() + addressText.size();
        const auto parsed = std::from_chars(addressText.data(), end, symbol.address, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != end || !symbol.address)
            continue;
        if (row >> symbol.module) {
            if (symbol.module.front() != '[' || symbol.module.back() != ']')
                symbol.module.clear();
        }
        symbols_.push_back(std::move(symbol));
    }

    // Keep the first text alias listed by the kernel for duplicate addresses.
    std::stable_sort(symbols_.begin(), symbols_.end(), [](const auto& a, const auto& b) {
        return a.address < b.address;
    });
    const auto last = std::unique(symbols_.begin(), symbols_.end(), [](const auto& a, const auto& b) {
        return a.address == b.address;
    });
    symbols_.erase(last, symbols_.end());
}

Kallsyms Kallsyms::fromText(std::string_view text)
{
    std::istringstream source {std::string(text)};
    return Kallsyms(source);
}

std::string Kallsyms::resolve(std::uint64_t address)
{
    ++queries_;
    const auto next = std::upper_bound(symbols_.begin(), symbols_.end(), address,
        [](std::uint64_t target, const auto& symbol) { return target < symbol.address; });
    if (next == symbols_.begin())
        return hexAddress(address);

    const auto& symbol = *std::prev(next);
    ++resolved_;
    std::string result = symbol.name + "+" + hexAddress(address - symbol.address);
    if (!symbol.module.empty())
        result += " " + symbol.module;
    return result;
}

double Kallsyms::resolveRate() const
{
    return queries_ ? static_cast<double>(resolved_) / static_cast<double>(queries_) : 0.0;
}

} // namespace kernscope
