#include "m4_options.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>
#include <linux/futex.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr std::uint64_t second = 1000000000;
using Mutex = std::atomic<std::uint32_t>;
static_assert(Mutex::is_always_lock_free && sizeof(Mutex) == sizeof(std::uint32_t));

struct Options {
    std::string_view workload = "mutex_lock";
    std::uint32_t duration = 3;
    std::uint32_t waiters = 5;
    std::string directory = ".";
    bool waitSignal = false;
};

Options parse(int argc, char** argv)
{
    Options result;
    for (int i = 1; i < argc; ++i) {
        const std::string_view key = argv[i];
        if (key == "--wait-signal") {
            result.waitSignal = true;
            continue;
        }
        if (++i == argc)
            throw std::invalid_argument("missing value for " + std::string(key));
        const std::string_view value = argv[i];
        if (key == "--workload")
            result.workload = value;
        else if (key == "--duration")
            result.duration = kernscope::parseM4Number(value, 120);
        else if (key == "--waiters")
            result.waiters = kernscope::parseM4Number(value, 32);
        else if (key == "--work-dir" && !value.empty())
            result.directory = value;
        else
            throw std::invalid_argument("invalid argument: " + std::string(key));
    }
    if (!result.duration || !result.waiters ||
        (result.workload != "mutex_lock" && result.workload != "io_sync" && result.workload != "mixed_offcpu"))
        throw std::invalid_argument("invalid workload, duration or waiter count");
    return result;
}

__attribute__((always_inline)) inline long rawCall(long call, long first = 0, long secondArg = 0,
                                                  long third = 0, long fourth = 0)
{
#if defined(__x86_64__)
    register long r10 __asm__("r10") = fourth;
    long result;
    __asm__ volatile("syscall" : "=a"(result) :
                     "0"(call), "D"(first), "S"(secondArg), "d"(third), "r"(r10) :
                     "rcx", "r11", "cc", "memory");
    return result;
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = call;
    register long x0 __asm__("x0") = first;
    register long x1 __asm__("x1") = secondArg;
    register long x2 __asm__("x2") = third;
    register long x3 __asm__("x3") = fourth;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
#else
#error "M4 benchmark supports x86_64 and aarch64"
#endif
}

std::uint64_t now()
{
    timespec time {};
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0)
        throw std::system_error(errno, std::generic_category(), "clock_gettime");
    return static_cast<std::uint64_t>(time.tv_sec) * second + time.tv_nsec;
}

void unlock(Mutex& gate)
{
    gate.store(0, std::memory_order_release);
    rawCall(SYS_futex, reinterpret_cast<long>(&gate), FUTEX_WAKE_PRIVATE, 1);
}

void setName(const char* name)
{
    if (prctl(PR_SET_NAME, name, 0, 0, 0) != 0)
        throw std::system_error(errno, std::generic_category(), "PR_SET_NAME");
}

void waitSignal(int signal)
{
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, signal);
    int received = 0;
    const auto error = sigwait(&mask, &received);
    if (error)
        throw std::system_error(error, std::generic_category(), "sigwait");
}

class ScratchFile {
public:
    explicit ScratchFile(const std::string& directory)
    {
        std::string path = directory + "/.m4-io.XXXXXX";
        fd_ = mkstemp(path.data());
        if (fd_ < 0)
            throw std::system_error(errno, std::generic_category(), "create IO workload file");
        if (unlink(path.c_str()) != 0) {
            const int error = errno;
            close(fd_);
            throw std::system_error(error, std::generic_category(), "unlink IO workload file");
        }
    }

    ~ScratchFile() { close(fd_); }
    ScratchFile(const ScratchFile&) = delete;
    ScratchFile& operator=(const ScratchFile&) = delete;
    int fd() const { return fd_; }

private:
    int fd_;
};

class Workers {
public:
    Workers() = default;
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;
    ~Workers() { stop = true; join(); }

    template <typename Action>
    void launch(Action action)
    {
        threads_.emplace_back([this, action] {
            try {
                action();
            } catch (...) {
                const std::lock_guard<std::mutex> lock(mutex_);
                if (!error_)
                    error_ = std::current_exception();
                stop = true;
            }
        });
    }

    void finish()
    {
        join();
        if (error_)
            std::rethrow_exception(error_);
    }

    std::atomic<bool> stop {false};

private:
    void join()
    {
        for (auto& thread : threads_) {
            if (thread.joinable())
                thread.join();
        }
    }

    std::vector<std::thread> threads_;
    std::mutex mutex_;
    std::exception_ptr error_;
};

} // namespace

// A direct syscall leaves the sampled userspace IP in the business frame,
// independent of the host libc's frame-pointer policy.
extern "C" __attribute__((noinline)) void lock_shared_queue(Mutex& gate)
{
    while (gate.exchange(1, std::memory_order_acquire)) {
        const auto result = rawCall(SYS_futex, reinterpret_cast<long>(&gate), FUTEX_WAIT_PRIVATE, 1);
        if (result < 0 && result != -EAGAIN && result != -EINTR)
            throw std::system_error(-result, std::generic_category(), "FUTEX_WAIT");
    }
}

extern "C" __attribute__((noinline)) void wait_frame_interval(std::uint64_t deadline)
{
    const timespec target {static_cast<time_t>(deadline / second), static_cast<long>(deadline % second)};
    long result;
    do {
        result = rawCall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME,
                         reinterpret_cast<long>(&target));
    } while (result == -EINTR);
    if (result < 0)
        throw std::system_error(-result, std::generic_category(), "clock_nanosleep");
}

extern "C" __attribute__((noinline)) void flush_telemetry_log(
    int fd, const void* data, std::size_t size, std::uint64_t offset)
{
    const auto written = pwrite(fd, data, size, static_cast<off_t>(offset));
    if (written != static_cast<ssize_t>(size))
        throw std::system_error(written < 0 ? errno : EIO, std::generic_category(), "pwrite telemetry");
    long result;
    do {
        result = rawCall(SYS_fsync, fd);
    } while (result == -EINTR);
    if (result < 0)
        throw std::system_error(-result, std::generic_category(), "fsync telemetry");
}

namespace {

struct Counters {
    std::atomic<std::uint64_t> lock {0};
    std::atomic<std::uint64_t> fsync {0};
    std::uint64_t timer = 0;
};

void ioLoop(const Options& options, Counters& counts, std::uint64_t end, const std::atomic<bool>& stop)
{
    setName("m4_io_sync");
    const ScratchFile file(options.directory);
    std::array<std::uint8_t, 65536> buffer {};
    std::uint64_t written = 0;
    while (!stop && now() < end) {
        buffer[0] = static_cast<std::uint8_t>(written);
        flush_telemetry_log(file.fd(), buffer.data(), buffer.size(), (written % 16) * buffer.size());
        ++written;
    }
    counts.fsync += written;
}

void lockLoop(Mutex& gate, Counters& counts, std::uint64_t end, const std::atomic<bool>& stop)
{
    setName("m4_queue_wait");
    std::uint64_t passes = 0;
    while (!stop && now() < end) {
        lock_shared_queue(gate);
        unlock(gate);
        ++passes;
        const auto next = now() + 150000;
        while (now() < next)
            std::atomic_signal_fence(std::memory_order_seq_cst);
    }
    counts.lock += passes;
}

void run(const Options& options, Counters& counts)
{
    const auto end = now() + static_cast<std::uint64_t>(options.duration) * second;
    if (options.workload == "io_sync") {
        const std::atomic<bool> stop {false};
        ioLoop(options, counts, end, stop);
        return;
    }

    Mutex gate {0};
    Workers workers;
    workers.launch([&] {
        setName("m4_queue_owner");
        while (!workers.stop && now() < end) {
            lock_shared_queue(gate);
            try {
                wait_frame_interval(now() + 2800000);
            } catch (...) {
                unlock(gate);
                throw;
            }
            unlock(gate);
            wait_frame_interval(now() + 220000);
        }
    });
    const bool mixed = options.workload == "mixed_offcpu";
    for (std::uint32_t i = mixed ? 0 : 1; i < options.waiters; ++i)
        workers.launch([&] { lockLoop(gate, counts, end, workers.stop); });
    if (mixed) {
        workers.launch([&] { ioLoop(options, counts, end, workers.stop); });
        setName("m4_video");
        for (auto frame = now() + 16000000; frame < end && !workers.stop; frame += 16000000) {
            wait_frame_interval(frame);
            ++counts.timer;
        }
    } else {
        lockLoop(gate, counts, end, workers.stop);
    }
    workers.finish();
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << "Usage: kernscope_m4_bench --workload mutex_lock|io_sync|mixed_offcpu\n"
                         "  [--duration SEC] [--waiters N] [--work-dir PATH] [--wait-signal]\n";
            return 0;
        }
        const auto options = parse(argc, argv);
        if (options.waitSignal) {
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGUSR1);
            sigaddset(&signals, SIGUSR2);
            if (sigprocmask(SIG_BLOCK, &signals, nullptr) != 0)
                throw std::system_error(errno, std::generic_category(), "block handshake signals");
            std::cerr << "m4_offcpu_bench: ready\n";
            waitSignal(SIGUSR1);
        }
        Counters counts;
        run(options, counts);
        std::cout << "{\"workload\":\"" << options.workload << "\",\"lock_passes\":" << counts.lock
                  << ",\"fsync_calls\":" << counts.fsync << ",\"timer_wakes\":" << counts.timer << "}"
                  << std::endl;
        if (options.waitSignal) {
            std::cerr << "m4_offcpu_bench: done\n";
            waitSignal(SIGUSR2);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "m4_offcpu_bench: " << error.what() << '\n';
        return 1;
    }
}
