#include "m2_options.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <exception>
#include <fcntl.h>
#include <iostream>
#include <sched.h>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct Options {
    std::string_view workload = "short_burst";
    std::uint32_t threads = 4;
    std::uint32_t duration = 6;
    std::uint32_t holdCount = 256;
    std::size_t messageBytes = 1024;
    std::size_t mmapMiB = 32;
    bool waitSignal = false;
};

class Fd {
public:
    explicit Fd(int fd) : fd_(fd) {}
    ~Fd() { close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const { return fd_; }

private:
    int fd_;
};

class SocketPair {
public:
    SocketPair()
    {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, fds_) < 0)
            throw std::system_error(errno, std::generic_category(), "socketpair");
    }

    ~SocketPair()
    {
        for (int fd : fds_)
            close(fd);
    }

    SocketPair(const SocketPair&) = delete;
    SocketPair& operator=(const SocketPair&) = delete;
    int sender() const { return fds_[0]; }
    int receiver() const { return fds_[1]; }

private:
    int fds_[2] {};
};

Options parse(int argc, char** argv)
{
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view flag = argv[i];
        if (flag == "--wait-signal") {
            options.waitSignal = true;
            continue;
        }
        if (++i == argc)
            throw std::invalid_argument("missing value for " + std::string(flag));
        const std::string_view value = argv[i];
        if (flag == "--workload")
            options.workload = value;
        else if (flag == "--threads")
            options.threads = kernscope::parseM2Number(value, 64);
        else if (flag == "--duration")
            options.duration = kernscope::parseM2Number(value, 3600);
        else if (flag == "--hold-count")
            options.holdCount = kernscope::parseM2Number(value, 8192);
        else if (flag == "--message-bytes")
            options.messageBytes = kernscope::parseM2Number(value, 4096);
        else if (flag == "--mmap-mib")
            options.mmapMiB = kernscope::parseM2Number(value, 256);
        else
            throw std::invalid_argument("unknown option " + std::string(flag));
    }
    if (!options.threads || !options.duration || !options.holdCount ||
        !options.messageBytes || !options.mmapMiB)
        throw std::invalid_argument("workload sizes and duration must be positive");
    if (options.workload != "short_burst" && options.workload != "held_leak" &&
        options.workload != "page_burst" && options.workload != "cross_cpu")
        throw std::invalid_argument("unknown workload " + std::string(options.workload));
    return options;
}

void ready(const Options& options)
{
    if (!options.waitSignal)
        return;
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &signals, nullptr) != 0)
        throw std::system_error(errno, std::generic_category(), "block SIGUSR1");
    std::cerr << "m2_mem_bench: ready\n";
    int signal = 0;
    const int error = sigwait(&signals, &signal);
    if (error != 0)
        throw std::system_error(error, std::generic_category(), "sigwait");
}

std::uint64_t shortBurst(const Options& options)
{
    const Fd fd(open("/dev/null", O_WRONLY | O_CLOEXEC));
    if (fd.get() < 0)
        throw std::system_error(errno, std::generic_category(), "open /dev/null");
    const auto end = Clock::now() + std::chrono::seconds(options.duration);
    std::atomic<std::uint64_t> total {0};
    std::atomic<int> error {0};
    std::vector<std::thread> threads;
    try {
        for (std::uint32_t i = 0; i < options.threads; ++i) {
            threads.emplace_back([&] {
                char byte = 'a';
                iovec iov[16];
                for (auto& part : iov)
                    part = {&byte, 1};
                std::uint64_t count = 0;
                while (!error.load(std::memory_order_relaxed) && Clock::now() < end) {
                    if (writev(fd.get(), iov, 16) != 16) {
                        if (errno == EINTR)
                            continue;
                        error.store(errno ? errno : EIO, std::memory_order_relaxed);
                        break;
                    }
                    ++count;
                }
                total.fetch_add(count, std::memory_order_relaxed);
            });
        }
    } catch (...) {
        error.store(EAGAIN, std::memory_order_relaxed);
        for (auto& thread : threads)
            thread.join();
        throw;
    }
    for (auto& thread : threads)
        thread.join();
    if (error)
        throw std::system_error(error, std::generic_category(), "writev");
    return total;
}

std::uint64_t heldLeak(const Options& options)
{
    const std::vector<char> payload(options.messageBytes, 'a');
    // Spread the backlog across sockets to stay below each sender's SO_SNDBUF.
    constexpr std::size_t perSocket = 16;
    std::size_t left = options.holdCount;
    std::vector<SocketPair> sockets((left + perSocket - 1) / perSocket);
    for (const auto& pair : sockets) {
        const auto count = std::min(perSocket, left);
        for (std::size_t i = 0; i < count; ++i) {
            if (send(pair.sender(), payload.data(), payload.size(), MSG_NOSIGNAL) !=
                static_cast<ssize_t>(payload.size()))
                throw std::system_error(errno ? errno : EIO, std::generic_category(), "queue held datagram");
        }
        left -= count;
    }
    std::cerr << "m2_mem_bench: held " << options.holdCount << " datagrams\n";
    std::this_thread::sleep_for(std::chrono::seconds(options.duration));
    return options.holdCount;
}

std::uint64_t pageBurst(const Options& options)
{
    const std::size_t bytes = options.mmapMiB * 1024 * 1024;
    const long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0)
        throw std::runtime_error("cannot determine page size");
    void* address = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (address == MAP_FAILED)
        throw std::system_error(errno, std::generic_category(), "mmap");
    struct Unmap {
        void* address;
        std::size_t bytes;
        ~Unmap() { munmap(address, bytes); }
    } mapping {address, bytes};
    if (madvise(address, bytes, MADV_NOHUGEPAGE) != 0)
        throw std::system_error(errno, std::generic_category(), "disable THP for workload");

    auto* memory = static_cast<volatile char*>(address);
    std::uint64_t cycles = 0;
    const auto end = Clock::now() + std::chrono::seconds(options.duration);
    do {
        for (std::size_t offset = 0; offset < bytes; offset += static_cast<std::size_t>(pageSize))
            memory[offset] = 1;
        if (madvise(address, bytes, MADV_DONTNEED) < 0)
            throw std::system_error(errno, std::generic_category(), "MADV_DONTNEED");
        ++cycles;
    } while (Clock::now() < end);
    return cycles;
}

int pin(int cpu)
{
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    return sched_setaffinity(0, sizeof(mask), &mask) == 0 ? 0 : errno;
}

std::uint64_t crossCpu(const Options& options)
{
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) < 0)
        throw std::system_error(errno, std::generic_category(), "get CPU affinity");
    if (!CPU_ISSET(0, &allowed) || !CPU_ISSET(1, &allowed))
        throw std::runtime_error("cross_cpu requires access to CPU 0 and CPU 1");
    const SocketPair pair;
    const std::vector<char> payload(options.messageBytes, 'a');
    std::vector<char> receiveBuffer(payload.size());
    std::atomic<bool> done {false};
    std::atomic<int> error {pin(0)};
    std::uint64_t received = 0;
    std::thread receiver([&] {
        const int affinityError = pin(1);
        if (affinityError) {
            error.store(affinityError);
            return;
        }
        while (!error.load()) {
            const bool sendingFinished = done.load();
            const auto result = recv(pair.receiver(), receiveBuffer.data(), receiveBuffer.size(), 0);
            if (result > 0) {
                ++received;
            } else if (result < 0 && errno == EAGAIN) {
                if (sendingFinished)
                    break;
                std::this_thread::sleep_for(50us);
            } else if (result < 0 && errno != EINTR) {
                error.store(errno);
            }
        }
    });

    const auto end = Clock::now() + std::chrono::seconds(options.duration);
    std::uint64_t sent = 0;
    while (!error.load() && Clock::now() < end) {
        const auto result = send(pair.sender(), payload.data(), payload.size(), MSG_NOSIGNAL);
        if (result > 0) {
            ++sent;
        } else if (errno == EAGAIN) {
            std::this_thread::sleep_for(50us);
        } else if (errno != EINTR) {
            error.store(errno ? errno : EIO);
        }
    }
    done.store(true);
    receiver.join();
    if (error)
        throw std::system_error(error, std::generic_category(), "cross_cpu");
    if (received != sent)
        throw std::runtime_error("cross_cpu datagrams did not drain");
    return received;
}

double seconds(const timeval& tv)
{
    return static_cast<double>(tv.tv_sec) + static_cast<double>(tv.tv_usec) / 1e6;
}

} // namespace

int main(int argc, char** argv)
{
    try {
        const auto options = parse(argc, argv);
        ready(options);
        rusage start {}, end {};
        getrusage(RUSAGE_SELF, &start);
        std::uint64_t operations;
        if (options.workload == "short_burst")
            operations = shortBurst(options);
        else if (options.workload == "held_leak")
            operations = heldLeak(options);
        else if (options.workload == "page_burst")
            operations = pageBurst(options);
        else
            operations = crossCpu(options);
        getrusage(RUSAGE_SELF, &end);
        std::cout << "{\"workload\":\"" << options.workload << "\",\"operations\":" << operations
                  << ",\"user_cpu_seconds\":" << seconds(end.ru_utime) - seconds(start.ru_utime)
                  << ",\"system_cpu_seconds\":" << seconds(end.ru_stime) - seconds(start.ru_stime)
                  << "}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "m2_mem_bench: " << error.what() << '\n';
        return 1;
    }
}
