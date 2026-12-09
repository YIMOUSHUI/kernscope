#include "m3_options.hpp"
#include "m3_runner.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

int main(int argc, char** argv)
{
    try {
        const long page = sysconf(_SC_PAGESIZE);
        if (page <= 0)
            throw std::runtime_error("cannot determine page size");
        const auto options = kernscope::parseM3Options(argc, argv, static_cast<std::size_t>(page));
        if (options.help) {
            std::cout << "Usage: kernscope_m3 [--duration SECONDS] [--pid TGID] [--tid TID]\n"
                         "  [--thresh-us US] [--ringbuf-kb KIB] [--btf PATH]\n"
                         "  [--max-spikes N] [--json-out PATH]\n"
                         "Defaults: until signal, system-wide, 200us threshold, 4096KiB, top 20.\n"
                         "A threshold of zero streams every matched wakeup.\n";
            return 0;
        }
        return kernscope::runM3(options);
    } catch (const std::exception& error) {
        std::cerr << "kernscope_m3: " << error.what() << '\n';
        return 1;
    }
}
