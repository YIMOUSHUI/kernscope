cmake_minimum_required(VERSION 3.18)
project(kernscope LANGUAGES CXX)

enable_testing()
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=0.5)
string(REGEX MATCH "^([0-9]+)\\.([0-9]+)" libbpf_version "${LIBBPF_VERSION}")
if(NOT libbpf_version)
    message(FATAL_ERROR "Cannot parse libbpf version: ${LIBBPF_VERSION}")
endif()
set(libbpf_major "${CMAKE_MATCH_1}")
set(libbpf_minor "${CMAKE_MATCH_2}")
message(STATUS "KernScope libbpf: ${LIBBPF_VERSION}")

find_program(KERNSCOPE_CLANG NAMES clang-14 clang REQUIRED)
find_program(KERNSCOPE_LLVM_STRIP NAMES llvm-strip-14 llvm-strip REQUIRED)
find_program(KERNSCOPE_BPFTOOL NAMES bpftool REQUIRED)
set(KERNSCOPE_VMLINUX_BTF "/sys/kernel/btf/vmlinux" CACHE FILEPATH "Target kernel BTF file")
get_filename_component(vmlinux_btf "${KERNSCOPE_VMLINUX_BTF}" ABSOLUTE)
if(NOT EXISTS "${vmlinux_btf}")
    message(FATAL_ERROR "Kernel BTF not found: ${vmlinux_btf}")
endif()

string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" target_processor)
if(target_processor MATCHES "^(x86_64|amd64)$")
    set(bpf_arch x86)
elseif(target_processor MATCHES "^(aarch64|arm64)$")
    set(bpf_arch arm64)
else()
    message(FATAL_ERROR "Unsupported target architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${generated}")
set(generate "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_header.cmake")
set(vmlinux_header "${generated}/vmlinux.h")
set(bpf_source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/m1_smoke.bpf.c")
set(common_types "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/common_types.h")
set(bpf_object "${generated}/m1_smoke.bpf.o")
set(skeleton "${generated}/m1_smoke.skel.h")
set(bpf_includes "-I${generated}" "-I${CMAKE_CURRENT_SOURCE_DIR}/include")
foreach(dir IN LISTS LIBBPF_INCLUDE_DIRS)
    list(APPEND bpf_includes "-I${dir}")
endforeach()
# Include the configured BTF path in the build graph even when switching to
# an older input file. configure_file only touches this file when it changes.
file(CONFIGURE OUTPUT "${generated}/btf-input.txt" CONTENT "@vmlinux_btf@\n" @ONLY)

add_custom_command(
    OUTPUT "${vmlinux_header}"
    COMMAND "${CMAKE_COMMAND}" "-DTOOL=${KERNSCOPE_BPFTOOL}" -DKIND=btf
            "-DINPUT=${vmlinux_btf}" "-DOUTPUT=${vmlinux_header}" -P "${generate}"
    DEPENDS "${vmlinux_btf}" "${generated}/btf-input.txt" "${generate}"
    VERBATIM)
add_custom_command(
    OUTPUT "${bpf_object}"
    COMMAND "${KERNSCOPE_CLANG}" -O2 -g -target bpf "-D__TARGET_ARCH_${bpf_arch}"
            -DKERNSCOPE_BPF -Wall -Wextra ${bpf_includes}
            -c "${bpf_source}" -o "${bpf_object}.tmp"
    COMMAND "${KERNSCOPE_LLVM_STRIP}" -g "${bpf_object}.tmp"
    COMMAND "${CMAKE_COMMAND}" -E rename "${bpf_object}.tmp" "${bpf_object}"
    DEPENDS "${bpf_source}" "${common_types}" "${vmlinux_header}"
    VERBATIM)
add_custom_command(
    OUTPUT "${skeleton}"
    COMMAND "${CMAKE_COMMAND}" "-DTOOL=${KERNSCOPE_BPFTOOL}" -DKIND=skeleton
            "-DINPUT=${bpf_object}" "-DOUTPUT=${skeleton}" -P "${generate}"
    DEPENDS "${bpf_object}" "${generate}"
    VERBATIM)

function(kernscope_cpp target)
    set_target_properties("${target}" PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
    target_compile_options("${target}" PRIVATE -Wall -Wextra -Wpedantic)
    target_include_directories("${target}" PRIVATE include src)
endfunction()

add_executable(kernscope_m1 src/main.cpp src/cli_options.cpp
    src/m1_runner.cpp src/btf_target.cpp "${skeleton}")
kernscope_cpp(kernscope_m1)
target_include_directories(kernscope_m1 SYSTEM PRIVATE "${generated}")
target_compile_definitions(kernscope_m1 PRIVATE
    KERNSCOPE_LIBBPF_MAJOR=${libbpf_major}
    KERNSCOPE_LIBBPF_MINOR=${libbpf_minor})
target_link_libraries(kernscope_m1 PRIVATE PkgConfig::LIBBPF)

add_executable(kernscope_m1_test tests/m1_abi_test.cpp src/cli_options.cpp)
kernscope_cpp(kernscope_m1_test)
add_test(NAME kernscope_m1_test COMMAND kernscope_m1_test)
