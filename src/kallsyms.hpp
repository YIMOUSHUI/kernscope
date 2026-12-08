#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace kernscope {

class Kallsyms {
public:
    explicit Kallsyms(std::istream& input);
    static Kallsyms fromText(std::string_view text);

    std::string resolve(std::uint64_t address);
    double resolveRate() const;
    std::size_t size() const { return symbols_.size(); }

private:
    struct Symbol {
        std::uint64_t address;
        std::string name;
        std::string module;
    };

    std::vector<Symbol> symbols_;
    std::uint64_t queries_ = 0;
    std::uint64_t resolved_ = 0;
};

std::string hexAddress(std::uint64_t address);

} // namespace kernscope
