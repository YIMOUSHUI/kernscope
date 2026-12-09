#include "irq_names.hpp"

#include <charconv>
#include <istream>
#include <string_view>

namespace kernscope {
namespace {

std::string_view trim(std::string_view value)
{
    const auto first = value.find_first_not_of(" \r\t");
    if (first == std::string_view::npos)
        return {};
    return value.substr(first, value.find_last_not_of(" \r\t") - first + 1);
}

std::string_view takeToken(std::string_view& value)
{
    value = trim(value);
    const auto end = value.find_first_of(" \t");
    const auto token = value.substr(0, end);
    value = end == std::string_view::npos ? std::string_view{} : trim(value.substr(end));
    return token;
}

bool digits(std::string_view value)
{
    return !value.empty() && value.find_first_not_of("0123456789") == std::string_view::npos;
}

} // namespace

IrqNames::IrqNames(std::istream& input)
{
    for (std::string line; std::getline(input, line);) {
        const auto colon = line.find(':');
        if (colon == std::string::npos)
            continue;
        const auto number = trim(std::string_view(line).substr(0, colon));
        std::int32_t irq = -1;
        if (!digits(number) || std::from_chars(number.data(), number.data() + number.size(), irq).ec != std::errc{})
            continue;

        auto rest = trim(std::string_view(line).substr(colon + 1));
        auto suffix = rest;
        while (digits(takeToken(rest)))
            suffix = rest;
        // Common layouts: "GICv2 292 Level device" and "IR-PCI-MSI 1024-edge device".
        auto metadata = suffix;
        takeToken(metadata);
        const auto hwirq = takeToken(metadata);
        if (digits(hwirq.substr(0, hwirq.find('-')))) {
            suffix = metadata;
            const auto trigger = takeToken(metadata);
            if (trigger == "Edge" || trigger == "Level" || trigger == "edge" || trigger == "level")
                suffix = metadata;
        }
        if (!suffix.empty())
            names_.emplace(irq, suffix);
    }
}

std::string IrqNames::hard(std::int32_t irq) const
{
    const auto found = names_.find(irq);
    return found == names_.end() ? "irq#" + std::to_string(irq) : found->second;
}

std::string IrqNames::soft(std::int32_t vector)
{
    static constexpr const char* names[] = {
        "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU",
    };
    return vector >= 0 && vector < static_cast<std::int32_t>(sizeof(names) / sizeof(*names)) ?
        names[vector] : "softirq#" + std::to_string(vector);
}

} // namespace kernscope
