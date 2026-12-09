#include "user_syms.hpp"

#include "kallsyms.hpp"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <sstream>
#include <string_view>
#include <cxxabi.h>
#include <elf.h>

namespace kernscope {
namespace {

template<typename T>
bool number(std::string_view text, T& value, int base = 10)
{
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}

std::string demangle(const std::string& name)
{
    int status = 0;
    const std::unique_ptr<char, decltype(&std::free)> decoded(
        abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status), std::free);
    return decoded && status == 0 ? decoded.get() : name;
}

bool inside(std::uint64_t offset, std::uint64_t bytes, std::uint64_t length)
{
    return offset <= length && bytes <= length - offset;
}

class ElfFile {
public:
    explicit ElfFile(const std::string& path) : stream_(path, std::ios::binary | std::ios::ate)
    {
        const auto end = stream_.tellg();
        if (end >= 0)
            size_ = end;
    }

    bool read(std::uint64_t offset, void* bytes, std::uint64_t length)
    {
        if (!inside(offset, length, size_) || length > std::numeric_limits<std::streamsize>::max())
            return false;
        stream_.clear();
        stream_.seekg(static_cast<std::streamoff>(offset));
        return static_cast<bool>(stream_.read(static_cast<char*>(bytes), static_cast<std::streamsize>(length)));
    }

    std::uint64_t size() const { return size_; }

private:
    std::ifstream stream_;
    std::uint64_t size_ = 0;
};

} // namespace

std::vector<UserMapping> readUserMaps(std::istream& input)
{
    std::vector<UserMapping> result;
    for (std::string line; std::getline(input, line);) {
        std::istringstream row(line);
        std::string range, flags, offset;
        UserMapping map {};
        if (!(row >> range >> flags >> offset >> map.device >> map.inode) ||
            flags.size() < 3 || flags[2] != 'x')
            continue;
        const auto split = range.find('-');
        if (split == std::string::npos || !number(std::string_view(range).substr(0, split), map.start, 16) ||
            !number(std::string_view(range).substr(split + 1), map.end, 16) || map.start >= map.end ||
            !number(offset, map.offset, 16))
            continue;
        std::getline(row >> std::ws, map.path);
        if (map.path.empty())
            map.path = "[anonymous]";
        result.push_back(std::move(map));
    }
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.start < b.start; });
    return result;
}

std::uint32_t threadGroupOf(std::uint32_t tid)
{
    std::ifstream status("/proc/" + std::to_string(tid) + "/status");
    for (std::string line; std::getline(status, line);) {
        if (line.compare(0, 5, "Tgid:") == 0) {
            std::uint32_t tgid = 0;
            std::istringstream value(line.substr(5));
            value >> tgid;
            return tgid;
        }
    }
    return 0;
}

bool UserSymbols::snapshot(std::uint32_t tgid)
{
    std::ifstream file("/proc/" + std::to_string(tgid) + "/maps");
    auto fresh = readUserMaps(file);
    if (fresh.empty())
        return false;

    auto& cached = maps_[tgid];
    // Keep vanished non-overlapping mappings for the final snapshot. On a
    // reused virtual range, prefer the latest observed mapping.
    std::vector<UserMapping> retained;
    std::size_t index = 0;
    for (auto& previous : cached) {
        while (index < fresh.size() && fresh[index].end <= previous.start)
            ++index;
        if (index == fresh.size() || previous.end <= fresh[index].start)
            retained.push_back(std::move(previous));
    }
    cached.clear();
    cached.reserve(fresh.size() + retained.size());
    std::merge(std::make_move_iterator(fresh.begin()), std::make_move_iterator(fresh.end()),
               std::make_move_iterator(retained.begin()), std::make_move_iterator(retained.end()),
               std::back_inserter(cached), [](const auto& a, const auto& b) { return a.start < b.start; });
    return true;
}

void UserSymbols::snapshotAll()
{
    std::error_code error;
    for (std::filesystem::directory_iterator it("/proc", error), end; !error && it != end;
         it.increment(error)) {
        std::uint32_t pid = 0;
        if (number(it->path().filename().string(), pid) && pid)
            snapshot(pid);
    }
}

bool UserSymbols::Image::load(const std::string& path)
{
    ElfFile file(path);
    Elf64_Ehdr header {};
    if (!file.read(0, &header, sizeof(header)) ||
        std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 || header.e_ident[EI_DATA] != ELFDATA2LSB ||
        (header.e_type != ET_EXEC && header.e_type != ET_DYN) ||
        header.e_phentsize != sizeof(Elf64_Phdr))
        return false;

    const auto phBytes = static_cast<std::uint64_t>(header.e_phnum) * sizeof(Elf64_Phdr);
    if (!inside(header.e_phoff, phBytes, file.size()))
        return false;
    std::vector<Elf64_Phdr> programs(header.e_phnum);
    if (!file.read(header.e_phoff, programs.data(), phBytes))
        return false;
    for (const auto& entry : programs) {
        if (entry.p_type == PT_LOAD && (entry.p_flags & PF_X) && entry.p_filesz &&
            inside(entry.p_offset, entry.p_filesz, file.size()))
            segments.push_back({entry.p_offset, entry.p_filesz, entry.p_vaddr});
    }
    if (segments.empty())
        return false;

    // A valid stripped ELF can still supply segment-relative fallback even
    // when its symbol sections are missing.
    const auto shBytes = static_cast<std::uint64_t>(header.e_shnum) * sizeof(Elf64_Shdr);
    if (header.e_shentsize != sizeof(Elf64_Shdr) || !header.e_shnum ||
        !inside(header.e_shoff, shBytes, file.size()))
        return true;
    std::vector<Elf64_Shdr> sections(header.e_shnum);
    if (!file.read(header.e_shoff, sections.data(), shBytes))
        return true;

    for (const auto& table : sections) {
        if ((table.sh_type != SHT_SYMTAB && table.sh_type != SHT_DYNSYM) ||
            table.sh_entsize != sizeof(Elf64_Sym) || table.sh_link >= sections.size() ||
            !inside(table.sh_offset, table.sh_size, file.size()))
            continue;
        const auto& strings = sections[table.sh_link];
        if (strings.sh_type != SHT_STRTAB || !strings.sh_size ||
            !inside(strings.sh_offset, strings.sh_size, file.size()))
            continue;
        std::vector<char> names(strings.sh_size);
        std::vector<Elf64_Sym> entries(table.sh_size / sizeof(Elf64_Sym));
        if (!file.read(strings.sh_offset, names.data(), names.size()) ||
            !file.read(table.sh_offset, entries.data(), entries.size() * sizeof(Elf64_Sym)))
            continue;
        for (const auto& entry : entries) {
            const auto type = ELF64_ST_TYPE(entry.st_info);
            if ((type != STT_FUNC && type != STT_GNU_IFUNC) || entry.st_shndx == SHN_UNDEF ||
                !entry.st_name || entry.st_name >= names.size())
                continue;
            const char* begin = names.data() + entry.st_name;
            const auto* end = static_cast<const char*>(std::memchr(begin, 0, names.size() - entry.st_name));
            if (end && end != begin)
                symbols.push_back({entry.st_value, entry.st_size, std::string(begin, end)});
        }
    }
    std::sort(symbols.begin(), symbols.end(), [](const auto& a, const auto& b) {
        if (a.address != b.address)
            return a.address < b.address;
        if (a.size != b.size)
            return a.size > b.size;
        return a.name < b.name;
    });
    symbols.erase(std::unique(symbols.begin(), symbols.end(), [](const auto& a, const auto& b) {
        return a.address == b.address;
    }), symbols.end());
    return true;
}

std::string UserSymbols::Image::resolve(std::uint64_t fileOffset) const
{
    for (const auto& segment : segments) {
        if (fileOffset < segment.offset || fileOffset - segment.offset >= segment.size)
            continue;
        const auto offset = fileOffset - segment.offset;
        if (offset > std::numeric_limits<std::uint64_t>::max() - segment.vaddr)
            return {};
        const auto address = segment.vaddr + offset;
        const auto it = std::upper_bound(symbols.begin(), symbols.end(), address,
            [](auto value, const auto& symbol) { return value < symbol.address; });
        if (it == symbols.begin())
            return {};
        const auto& symbol = *std::prev(it);
        const auto delta = address - symbol.address;
        if (delta && (!symbol.size || delta >= symbol.size))
            return {};
        return demangle(symbol.name) + (delta ? "+" + hexAddress(delta) : "");
    }
    return {};
}

std::string UserSymbols::resolve(std::uint32_t tgid, std::uint64_t address)
{
    ++queries_;
    const auto proc = maps_.find(tgid);
    if (proc == maps_.end())
        return hexAddress(address);
    const auto& list = proc->second;
    const auto it = std::upper_bound(list.begin(), list.end(), address,
        [](auto value, const auto& map) { return value < map.start; });
    if (it == list.begin())
        return hexAddress(address);
    const auto& map = *std::prev(it);
    if (address >= map.end || address - map.start > std::numeric_limits<std::uint64_t>::max() - map.offset)
        return hexAddress(address);

    const auto offset = map.offset + (address - map.start);
    std::string label = map.path;
    constexpr std::string_view deleted = " (deleted)";
    const bool unlinked = label.size() >= deleted.size() &&
        std::string_view(label).substr(label.size() - deleted.size()) == deleted;
    if (unlinked)
        label.resize(label.size() - deleted.size());
    if (!label.empty() && label.front() == '/') {
        const auto identity = map.device + ":" + std::to_string(map.inode) + ":" + map.path;
        auto inserted = images_.try_emplace(identity);
        auto& image = inserted.first->second;
        if (inserted.second) {
            const auto procPath = "/proc/" + std::to_string(tgid);
            if (unlinked) {
                const auto first = hexAddress(map.start).substr(2);
                const auto last = hexAddress(map.end).substr(2);
                image.load(procPath + "/map_files/" + first + "-" + last);
            } else if (!image.load(procPath + "/root" + label)) {
                image.load(label);
            }
        }
        auto name = image.resolve(offset);
        if (!name.empty()) {
            ++resolved_;
            return name;
        }
    }
    const auto slash = label.find_last_of('/');
    return (slash == std::string::npos ? label : label.substr(slash + 1)) + "+" + hexAddress(offset);
}

double UserSymbols::resolveRate() const
{
    return queries_ ? static_cast<double>(resolved_) / static_cast<double>(queries_) : 0.0;
}

} // namespace kernscope
