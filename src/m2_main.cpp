#include "m2_options.hpp"
#include "m2_runner.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

int main(int argc, char** argv)
{
    try {
        const long page = sysconf(_SC_PAGESIZE);
        if (page <= 0)
            throw std::runtime_error("cannot determine system page size");
        const auto options = kernscope::parseM2Options(argc, argv, static_cast<std::size_t>(page));
        if (options.help) {
            std::cout << "Usage: kernscope_m2 [--mode stream|kernel_agg] [--pid TGID] [--tid TID]\n"
                         "  [--duration SEC] [--leak-age-ms N] [--large-alloc-bytes N]\n"
                         "  [--reclaim-thresh-us N] [--top-n N] [--ringbuf-kb N]\n"
                         "  [--btf PATH] [--no-stack] [--json]\n"
                         "Defaults: kernel_agg, global, until signal, 1000ms leak age, top 10, 1024KiB ring.\n"
                         "Zero alert thresholds disable alerts. PID and TID filters combine with AND.\n";
            return 0;
        }
        return kernscope::runM2(options);
    } catch (const std::exception& error) {
        std::cerr << "kernscope_m2: " << error.what() << '\n';
        return 1;
    }
}
