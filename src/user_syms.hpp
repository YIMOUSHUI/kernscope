#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <unordered_map>
#include <vector>

namespace kernscope {

struct UserMapping {
    std::uint64_t start;
    std::uint64_t end;
    std::uint64_t offset;
    std::string device;
    std::uint64_t inode;
    std::string path;
};

std::vector<UserMapping> readUserMaps(std::istream& input);
std::uint32_t threadGroupOf(std::uint32_t tid);

class UserSymbols {
public:
    bool snapshot(std::uint32_t tgid);
    void snapshotAll();
    std::string resolve(std::uint32_t tgid, std::uint64_t address);
    double resolveRate() const;
    std::size_t trackedProcesses() const { return maps_.size(); }

private:
    struct LoadSegment {
        std::uint64_t offset;
        std::uint64_t size;
        std::uint64_t vaddr;
    };

    struct Symbol {
        std::uint64_t address;
        std::uint64_t size;
        std::string name;
    };

    struct Image {
        std::vector<LoadSegment> segments;
        std::vector<Symbol> symbols;

        bool load(const std::string& path);
        std::string resolve(std::uint64_t fileOffset) const;
    };

    std::unordered_map<std::uint32_t, std::vector<UserMapping>> maps_;
    std::unordered_map<std::string, Image> images_;
    std::uint64_t queries_ = 0;
    std::uint64_t resolved_ = 0;
};

} // namespace kernscope
