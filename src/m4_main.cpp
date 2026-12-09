#include "m4_options.hpp"
#include "m4_runner.hpp"

#include <exception>
#include <iostream>

int main(int argc, char** argv)
{
    try {
        const auto options = kernscope::parseM4Options(argc, argv);
        if (options.help) {
            std::cout << "Usage: kernscope_m4 [--duration SEC] [--pid TGID] [--tid TID] [--state all|s|d]\n"
                         "  [--min-block-us US] [--alert-ms MS] [--no-user-stack] [--btf PATH]\n"
                         "  [--folded-out PATH] [--svg-out PATH] [--json-out PATH] [--top N]\n"
                         "Defaults: until signal, S+D, 1us minimum, no alert streaming, top 20.\n";
            return 0;
        }
        return kernscope::runM4(options);
    } catch (const std::exception& error) {
        std::cerr << "kernscope_m4: " << error.what() << '\n';
        return 1;
    }
}
