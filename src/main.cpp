#include "cli_options.hpp"
#include "m1_runner.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

int main(int argc, char* argv[])
{
    try {
        const long pageSize = sysconf(_SC_PAGESIZE);
        if (pageSize <= 0) {
            throw std::runtime_error("cannot determine system page size");
        }
        const auto options = kernscope::parseOptions(argc, argv, static_cast<std::size_t>(pageSize));
        if (options.help) {
            kernscope::printUsage(std::cout);
            return 0;
        }
        return kernscope::runM1(options);
    } catch (const std::exception& error) {
        std::cerr << "kernscope_m1: " << error.what() << '\n';
        return 1;
    }
}
