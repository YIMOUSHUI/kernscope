#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

namespace kernscope {

class BtfTarget {
public:
    BtfTarget() = default;
    ~BtfTarget();
    BtfTarget(const BtfTarget&) = delete;
    BtfTarget& operator=(const BtfTarget&) = delete;

    void prepare(const std::string& requested, const void* object, std::size_t objectSize,
                 const char* program = "kernscope_m1");
    const char* customPath() const noexcept;

private:
    std::string path_;
    std::filesystem::path temporaryDirectory_;
};

} // namespace kernscope
