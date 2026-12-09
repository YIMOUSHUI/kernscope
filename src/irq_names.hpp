#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <unordered_map>

namespace kernscope {

class IrqNames {
public:
    explicit IrqNames(std::istream& input);
    std::string hard(std::int32_t irq) const;
    static std::string soft(std::int32_t vector);

private:
    std::unordered_map<std::int32_t, std::string> names_;
};

} // namespace kernscope
