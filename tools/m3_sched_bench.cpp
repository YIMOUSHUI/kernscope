#include "m3_options.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>
#include <arpa/inet.h>
#include <pthread.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr std::uint64_t nsPerSecond = 1000000000;

struct Options {
    std::string_view workload = "periodic_clean";
    int cpu = 1;
    std::uint32_t duration = 4;
    std::uint64_t periodNs = 2000000;
    unsigned threads = 0;
    bool waitSignal = false;
};

[[noreturn]] void fail(const char* operation)
{
    throw std::system_error(errno, std::generic_category(), operation);
}

Options parse(int argc, char** argv)
{
    Options result;
    for (int i = 1; i < argc; ++i) {
        const std::string_view flag = argv[i];
        if (flag == "--wait-signal") {
            result.waitSignal = true;
            continue;
        }
        if (++i == argc)
            throw std::invalid_argument("missing value for " + std::string(flag));
        const std::string_view value = argv[i];
        if (flag == "--workload")
            result.workload = value;
        else if (flag == "--cpu")
            result.cpu = kernscope::parseM3Number(value, CPU_SETSIZE - 1);
        else if (flag == "--duration")
            result.duration = kernscope::parseM3Number(value, 120);
        else if (flag == "--period-us")
            result.periodNs = kernscope::parseM3Number(value, 1000000) * 1000;
        else if (flag == "--threads")
            result.threads = kernscope::parseM3Number(value, 128);
        else
            throw std::invalid_argument("unknown option " + std::string(flag));
    }
    if (result.workload != "periodic_clean" && result.workload != "cpu_contention" &&
        result.workload != "softirq_storm" && result.workload != "migrating")
        throw std::invalid_argument("unknown workload " + std::string(result.workload));
    if (!result.duration || result.periodNs < 1000000)
        throw std::invalid_argument("duration must be positive and period must be at least 1000 us");
    return result;
}

std::uint64_t now()
{
    timespec value {};
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0)
        fail("clock_gettime");
    return static_cast<std::uint64_t>(value.tv_sec) * nsPerSecond + value.tv_nsec;
}

void sleepUntil(std::uint64_t ns)
{
    const timespec deadline {static_cast<time_t>(ns / nsPerSecond), static_cast<long>(ns % nsPerSecond)};
    int result;
    do {
        result = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, nullptr);
    } while (result == EINTR);
    if (result)
        throw std::system_error(result, std::generic_category(), "clock_nanosleep");
}

void pin(int cpu)
{
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask) != 0)
        fail("sched_setaffinity");
}

void setName(const char* name)
{
    if (prctl(PR_SET_NAME, name, 0, 0, 0) != 0)
        fail("PR_SET_NAME");
}

void waitForObserver(bool enabled)
{
    if (!enabled)
        return;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) != 0)
        fail("block SIGUSR1");
    std::cerr << "m3_sched_bench: ready\n";
    int signal = 0;
    const int result = sigwait(&mask, &signal);
    if (result != 0)
        throw std::system_error(result, std::generic_category(), "sigwait");
}

class Workers {
public:
    Workers() = default;
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;

    ~Workers()
    {
        stop.store(true);
        join();
    }

    template<typename Work>
    void launch(Work work)
    {
        threads_.emplace_back([this, work] {
            try {
                work();
            } catch (...) {
                const std::lock_guard<std::mutex> lock(mutex_);
                if (!error_)
                    error_ = std::current_exception();
                stop.store(true);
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

class Fd {
public:
    explicit Fd(int value) : value_(value)
    {
        if (value_ < 0)
            fail("open workload descriptor");
    }
    ~Fd() { close(value_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const { return value_; }

private:
    int value_;
};

class Loopback {
public:
    Loopback()
    {
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t size = sizeof(address);
        if (bind(receive_.get(), reinterpret_cast<const sockaddr*>(&address), size) != 0 ||
            getsockname(receive_.get(), reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
            connect(send_.get(), reinterpret_cast<const sockaddr*>(&address), size) != 0)
            fail("configure loopback UDP");
    }

    void send()
    {
        const std::array<unsigned char, 128> payload {};
        if (::send(send_.get(), payload.data(), payload.size(), MSG_DONTWAIT) > 0)
            ++datagrams;
    }

    void drain()
    {
        std::array<unsigned char, 256> payload {};
        // Bound each drain batch, including when the producer is still active.
        for (int i = 0; i < 256; ++i) {
            if (recv(receive_.get(), payload.data(), payload.size(), MSG_DONTWAIT) <= 0)
                break;
        }
    }

    std::uint64_t datagrams = 0;

private:
    Fd receive_ {socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    Fd send_ {socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
};

void measurePeriodic(std::vector<std::uint64_t>& samples, std::uint64_t first,
                     std::uint64_t end, std::uint64_t period,
                     const std::atomic<bool>& stop, std::uint64_t extraCpuNs = 0)
{
    samples.reserve(static_cast<std::size_t>((end - first) / period + 1));
    for (std::uint64_t expected = first; expected < end && !stop.load(); expected += period) {
        sleepUntil(expected);
        const auto actual = now();
        samples.push_back(actual >= expected ? actual - expected : 0);
        const auto done = actual + extraCpuNs;
        while (extraCpuNs && now() < done)
            std::atomic_signal_fence(std::memory_order_seq_cst);
        // Skip elapsed periods after an unusually late wake. Do not count them as extra wakeups.
        const auto next = now();
        if (next > expected + period)
            expected += ((next - expected) / period) * period;
    }
}

bool enablePressureFifo()
{
    struct sched_param policy {};
    policy.sched_priority = 1;
    return pthread_setschedparam(pthread_self(), SCHED_FIFO, &policy) == 0;
}

struct Result {
    std::vector<std::uint64_t> late;
    std::uint64_t datagrams = 0;
    bool pressureFifo = false;
};

Result run(const Options& options)
{
    Result result;
    const bool migrating = options.workload == "migrating";
    const bool contention = options.workload == "cpu_contention";
    const bool softirq = options.workload == "softirq_storm";
    if (!migrating)
        pin(options.cpu);
    else
        setName("m3_migrating");
    waitForObserver(options.waitSignal);
    const auto first = now() + 20000000;
    const auto end = first + static_cast<std::uint64_t>(options.duration) * nsPerSecond;
    const auto period = options.periodNs;

    if (migrating) {
        cpu_set_t allowed;
        if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
            fail("get allowed CPUs");
        const auto count = options.threads ? options.threads :
            static_cast<unsigned>(std::clamp(CPU_COUNT(&allowed) * 3, 4, 48));
        std::vector<std::vector<std::uint64_t>> samples(count);
        Workers workers;
        for (unsigned i = 0; i < count; ++i) {
            workers.launch([&, i] {
                setName("m3_mig_worker");
                measurePeriodic(samples[i], first + (i % 11) * 13000, end,
                    period + (i % 7) * 130000, workers.stop, 300000 + (i % 5) * 90000);
            });
        }
        workers.finish();
        for (const auto& sample : samples)
            result.late.insert(result.late.end(), sample.begin(), sample.end());
        return result;
    }

    if (!contention && !softirq) {
        const std::atomic<bool> stop {false};
        measurePeriodic(result.late, first, end, period, stop);
        return result;
    }

    std::unique_ptr<Loopback> network;
    if (softirq)
        network = std::make_unique<Loopback>();
    Workers workers;
    if (softirq) {
        workers.launch([&] {
            setName("m3_udp_rx");
            const Fd timer(timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK));
            const itimerspec interval {{0, 100000}, {0, 100000}};
            if (timerfd_settime(timer.get(), 0, &interval, nullptr) != 0)
                fail("timerfd_settime");
            while (!workers.stop.load() && now() < end) {
                std::uint64_t ticks;
                const auto bytes = read(timer.get(), &ticks, sizeof(ticks));
                if (bytes < 0 && errno != EAGAIN && errno != EINTR)
                    fail("read timerfd");
                network->drain();
                sleepUntil(now() + 100000);
            }
        });
    }
    workers.launch([&] {
        setName(contention ? "m3_cpu_hog" : "m3_udp_tx");
        result.pressureFifo = enablePressureFifo();
        const auto lead = std::min<std::uint64_t>(period / 6, 350000);
        const auto overlap = std::min<std::uint64_t>(period * 3 / 5, 1300000);
        for (auto expected = first; expected < end && !workers.stop.load(); expected += period) {
            sleepUntil(expected - lead);
            while (now() < expected + overlap && !workers.stop.load()) {
                if (softirq)
                    network->send();
                else
                    std::atomic_signal_fence(std::memory_order_seq_cst);
            }
        }
    });
    measurePeriodic(result.late, first, end, period, workers.stop);
    workers.finish();
    if (network)
        result.datagrams = network->datagrams;
    return result;
}

std::uint64_t percentile(const std::vector<std::uint64_t>& samples, std::size_t percent)
{
    if (samples.empty())
        return 0;
    const auto rank = (samples.size() * percent + 99) / 100;
    return samples[rank - 1];
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << "Usage: kernscope_m3_bench --workload periodic_clean|cpu_contention|softirq_storm|migrating\n"
                         "  [--cpu N] [--period-us N] [--duration SEC] [--threads N] [--wait-signal]\n";
            return 0;
        }
        const auto options = parse(argc, argv);
        auto result = run(options);
        std::sort(result.late.begin(), result.late.end());
        std::cout << "{\"workload\":\"" << options.workload << "\",\"sample_count\":" << result.late.size()
                  << ",\"p50_ns\":" << percentile(result.late, 50)
                  << ",\"p95_ns\":" << percentile(result.late, 95)
                  << ",\"p99_ns\":" << percentile(result.late, 99)
                  << ",\"max_ns\":" << (result.late.empty() ? 0 : result.late.back())
                  << ",\"udp_datagrams\":" << result.datagrams
                  << ",\"pressure_fifo\":" << (result.pressureFifo ? "true" : "false") << "}\n";
        return result.late.empty() ? 1 : 0;
    } catch (const std::exception& error) {
        std::cerr << "m3_sched_bench: " << error.what() << '\n';
        return 1;
    }
}
