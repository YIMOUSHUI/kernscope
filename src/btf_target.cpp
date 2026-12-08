#include "btf_target.hpp"

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <sys/wait.h>
#include <unistd.h>

namespace kernscope {

BtfTarget::~BtfTarget()
{
    if (!temporaryDirectory_.empty()) {
        std::error_code error;
        std::filesystem::remove_all(temporaryDirectory_, error);
    }
}

const char* BtfTarget::customPath() const noexcept
{
    return path_.empty() ? nullptr : path_.c_str();
}

void BtfTarget::prepare(const std::string& requested, const void* object, std::size_t objectSize,
                        const char* program)
{
#if KERNSCOPE_LIBBPF_MAJOR == 0
    const auto input = std::filesystem::absolute(
        requested.empty() ? "/sys/kernel/btf/vmlinux" : requested);
    if (access(input.c_str(), R_OK) != 0) {
        throw std::system_error(errno, std::generic_category(), "read BTF " + input.string());
    }

    btf* parsed = btf__parse(input.c_str(), nullptr);
    if (parsed && libbpf_get_error(parsed) == 0) {
        btf__free(parsed);
        path_ = input.string();
        return;
    }

    // Some 6.1/6.8 kernels emit BTF kinds libbpf 0.x cannot parse.
    // bpftool keeps only the types and fields this object's CO-RE relocations use.
    char directory[] = "/tmp/kernscope-btf.XXXXXX";
    if (!mkdtemp(directory)) {
        throw std::system_error(errno, std::generic_category(), "mkdtemp for compatible BTF");
    }
    temporaryDirectory_ = directory;
    const auto objectPath = temporaryDirectory_ / "object.bpf.o";
    const auto minimalPath = temporaryDirectory_ / "vmlinux.min.btf";
    {
        std::ofstream file(objectPath, std::ios::binary);
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file.write(static_cast<const char*>(object), static_cast<std::streamsize>(objectSize));
        file.close();
    }

    const pid_t child = fork();
    if (child < 0) {
        throw std::system_error(errno, std::generic_category(), "fork bpftool");
    }
    if (child == 0) {
        execlp("bpftool", "bpftool", "gen", "min_core_btf",
               input.c_str(), minimalPath.c_str(), objectPath.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) == -1) {
        if (errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "wait for bpftool");
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw std::runtime_error("bpftool gen min_core_btf failed for " + input.string() +
                                 " (a bpftool with min_core_btf support is required)");
    }
    parsed = btf__parse(minimalPath.c_str(), nullptr);
    if (!parsed || libbpf_get_error(parsed) != 0) {
        throw std::runtime_error("system libbpf cannot parse the minimal CO-RE BTF");
    }
    btf__free(parsed);
    path_ = minimalPath.string();
    std::cerr << program << ": using minimal CO-RE BTF for " << input.string() << '\n';
#else
    (void)object;
    (void)objectSize;
    (void)program;
    path_ = requested;
#endif
}

} // namespace kernscope
