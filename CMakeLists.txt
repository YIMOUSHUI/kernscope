cmake_minimum_required(VERSION 3.18)
project(kernscope LANGUAGES CXX)

enable_testing()
find_package(PkgConfig REQUIRED)
set(KERNSCOPE_LIBBPF_PREFIX "" CACHE PATH "Optional prefix of a separately installed libbpf")
option(KERNSCOPE_STATIC_LIBBPF "Link libbpf, libelf and zlib archives from the supplied prefix" OFF)
if(KERNSCOPE_STATIC_LIBBPF AND NOT KERNSCOPE_LIBBPF_PREFIX)
    message(FATAL_ERROR "KERNSCOPE_STATIC_LIBBPF requires a dependency prefix")
endif()
if(KERNSCOPE_LIBBPF_PREFIX)
    unset(libbpf_pc CACHE)
    find_file(libbpf_pc libbpf.pc
        HINTS "${KERNSCOPE_LIBBPF_PREFIX}"
        PATH_SUFFIXES "lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig"
                      lib64/pkgconfig lib/pkgconfig share/pkgconfig
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    get_filename_component(libbpf_pc_dir "${libbpf_pc}" DIRECTORY)
    set(previous_pkg_config_path "$ENV{PKG_CONFIG_PATH}")
    set(ENV{PKG_CONFIG_PATH} "${libbpf_pc_dir}:$ENV{PKG_CONFIG_PATH}")
endif()
if(NOT "${KERNSCOPE_OLD_LIBBPF_PREFIX}" STREQUAL "${KERNSCOPE_LIBBPF_PREFIX}")
    unset(__pkg_config_checked_LIBBPF CACHE)
    unset(pkgcfg_lib_LIBBPF_bpf CACHE)
endif()
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=0.5)
if(KERNSCOPE_LIBBPF_PREFIX)
    pkg_get_variable(selected_pc_dir libbpf pcfiledir)
    set(ENV{PKG_CONFIG_PATH} "${previous_pkg_config_path}")
    if(NOT selected_pc_dir STREQUAL libbpf_pc_dir)
        message(FATAL_ERROR "pkg-config selected libbpf from ${selected_pc_dir}, expected ${libbpf_pc_dir}")
    endif()
endif()
set(KERNSCOPE_OLD_LIBBPF_PREFIX "${KERNSCOPE_LIBBPF_PREFIX}" CACHE INTERNAL "Configured libbpf prefix")
string(REGEX MATCH "^([0-9]+)\\.([0-9]+)" libbpf_version "${LIBBPF_VERSION}")
if(NOT libbpf_version)
    message(FATAL_ERROR "Cannot parse libbpf version: ${LIBBPF_VERSION}")
endif()
set(libbpf_major "${CMAKE_MATCH_1}")
set(libbpf_minor "${CMAKE_MATCH_2}")
message(STATUS "KernScope libbpf: ${LIBBPF_VERSION}")
set(kernscope_libbpf PkgConfig::LIBBPF)
if(KERNSCOPE_STATIC_LIBBPF)
    add_library(kernscope_libbpf_static INTERFACE)
    target_include_directories(kernscope_libbpf_static SYSTEM INTERFACE ${LIBBPF_INCLUDE_DIRS})
    foreach(archive libbpf.a libelf.a libz.a)
        set(archive_path "${LIBBPF_LIBDIR}/${archive}")
        if(NOT EXISTS "${archive_path}")
            message(FATAL_ERROR "Missing target archive: ${archive_path}")
        endif()
        target_link_libraries(kernscope_libbpf_static INTERFACE "${archive_path}")
    endforeach()
    target_link_libraries(kernscope_libbpf_static INTERFACE ${CMAKE_DL_LIBS})
    set(kernscope_libbpf kernscope_libbpf_static)
    message(STATUS "Linking target libbpf, libelf and zlib archives from ${LIBBPF_LIBDIR}")
endif()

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
add_custom_target(kernscope_vmlinux DEPENDS "${vmlinux_header}")

function(kernscope_bpf name source abi)
    set(bpf_source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/${source}")
    set(common_types "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/common_types.h"
                     "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/${abi}")
    set(bpf_object "${generated}/${name}.bpf.o")
    set(skeleton "${generated}/${name}.skel.h")
    set(bpf_flags)
    if(name STREQUAL "m4_offcpu")
        # BPF v3 exposes 64-bit atomic compare-and-exchange for shared maxima.
        list(APPEND bpf_flags -mcpu=v3)
    endif()
    add_custom_command(
        OUTPUT "${bpf_object}"
        COMMAND "${KERNSCOPE_CLANG}" -O2 -g -target bpf "-D__TARGET_ARCH_${bpf_arch}"
                -DKERNSCOPE_BPF -Wall -Wextra ${bpf_flags} ${bpf_includes}
                -c "${bpf_source}" -o "${bpf_object}.tmp"
        COMMAND "${KERNSCOPE_LLVM_STRIP}" -g "${bpf_object}.tmp"
        COMMAND "${CMAKE_COMMAND}" -E rename "${bpf_object}.tmp" "${bpf_object}"
        DEPENDS "${bpf_source}" "${common_types}" "${vmlinux_header}" ${ARGN}
        VERBATIM)
    add_custom_command(
        OUTPUT "${skeleton}"
        COMMAND "${CMAKE_COMMAND}" "-DTOOL=${KERNSCOPE_BPFTOOL}" -DKIND=skeleton
                "-DINPUT=${bpf_object}" "-DOUTPUT=${skeleton}" "-DSKELETON_NAME=${name}" -P "${generate}"
        DEPENDS "${bpf_object}" "${generate}"
        VERBATIM)
    set(${name}_skeleton "${skeleton}" PARENT_SCOPE)
endfunction()

kernscope_bpf(m1_smoke m1_smoke.bpf.c common_types.h)
kernscope_bpf(m2_mem m2_mem.bpf.c m2_types.h)
kernscope_bpf(m3_sched m3_sched.bpf.c m3_types.h
    "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/m3_math.h")

function(kernscope_cpp target)
    set_target_properties("${target}" PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
    target_compile_options("${target}" PRIVATE -Wall -Wextra -Wpedantic)
    target_include_directories("${target}" PRIVATE include src)
endfunction()

function(kernscope_loader target)
    kernscope_cpp("${target}")
    add_dependencies("${target}" kernscope_vmlinux)
    target_include_directories("${target}" SYSTEM PRIVATE "${generated}")
    target_compile_definitions("${target}" PRIVATE
        KERNSCOPE_LIBBPF_MAJOR=${libbpf_major}
        KERNSCOPE_LIBBPF_MINOR=${libbpf_minor})
    target_link_libraries("${target}" PRIVATE "${kernscope_libbpf}")
endfunction()

add_executable(kernscope_m1 src/main.cpp src/cli_options.cpp
    src/m1_runner.cpp src/btf_target.cpp "${m1_smoke_skeleton}")
kernscope_loader(kernscope_m1)

add_executable(kernscope_m2 src/m2_main.cpp src/m2_runner.cpp src/m2_options.cpp
    src/m2_analysis.cpp src/kallsyms.cpp src/btf_target.cpp "${m2_mem_skeleton}")
kernscope_loader(kernscope_m2)

find_package(Threads REQUIRED)
add_executable(kernscope_m2_bench tools/m2_mem_bench.cpp src/m2_options.cpp)
kernscope_cpp(kernscope_m2_bench)
target_link_libraries(kernscope_m2_bench PRIVATE Threads::Threads)

add_executable(kernscope_m1_test tests/m1_abi_test.cpp src/cli_options.cpp)
kernscope_cpp(kernscope_m1_test)
add_test(NAME kernscope_m1_test COMMAND kernscope_m1_test)

add_executable(kernscope_m2_test tests/m2_unit_test.cpp
    src/m2_options.cpp src/kallsyms.cpp src/m2_analysis.cpp)
kernscope_cpp(kernscope_m2_test)
add_test(NAME kernscope_m2_test COMMAND kernscope_m2_test)

add_executable(kernscope_m3 src/m3_main.cpp src/m3_runner.cpp src/m3_options.cpp
    src/m3_analysis.cpp src/irq_names.cpp src/btf_target.cpp "${m3_sched_skeleton}")
kernscope_loader(kernscope_m3)

add_executable(kernscope_m3_bench tools/m3_sched_bench.cpp src/m3_options.cpp)
kernscope_cpp(kernscope_m3_bench)
target_link_libraries(kernscope_m3_bench PRIVATE Threads::Threads)

add_executable(kernscope_m3_test tests/m3_unit_test.cpp src/m3_options.cpp
    src/m3_analysis.cpp src/irq_names.cpp)
kernscope_cpp(kernscope_m3_test)
add_test(NAME kernscope_m3_test COMMAND kernscope_m3_test)

kernscope_bpf(m4_offcpu m4_offcpu.bpf.c m4_types.h
    "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/m3_math.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/kernscope/m3_types.h")

set(m4_common src/m4_options.cpp src/m4_analysis.cpp src/flamegraph_svg.cpp
    src/user_syms.cpp src/kallsyms.cpp)
add_executable(kernscope_m4 src/m4_main.cpp src/m4_runner.cpp src/btf_target.cpp
    ${m4_common} "${m4_offcpu_skeleton}")
kernscope_loader(kernscope_m4)

add_executable(kernscope_m4_bench tools/m4_offcpu_bench.cpp src/m4_options.cpp)
kernscope_cpp(kernscope_m4_bench)
target_compile_options(kernscope_m4_bench PRIVATE -fno-omit-frame-pointer
    -mno-omit-leaf-frame-pointer -fno-optimize-sibling-calls)
target_link_options(kernscope_m4_bench PRIVATE -rdynamic)
target_link_libraries(kernscope_m4_bench PRIVATE Threads::Threads)

add_executable(kernscope_m4_test tests/m4_unit_test.cpp ${m4_common})
kernscope_cpp(kernscope_m4_test)
add_test(NAME kernscope_m4_test COMMAND kernscope_m4_test)

if(CMAKE_CROSSCOMPILING AND bpf_arch STREQUAL "arm64")
    set(rk3576_targets kernscope_m1 kernscope_m2 kernscope_m3 kernscope_m4
        kernscope_m2_bench kernscope_m3_bench kernscope_m4_bench)
    foreach(target IN LISTS rk3576_targets)
        list(APPEND rk3576_binaries "$<TARGET_FILE:${target}>")
    endforeach()
    set(rk3576_deploy "${CMAKE_BINARY_DIR}/deploy-rk3576")
    add_custom_target(deploy-rk3576
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${rk3576_deploy}"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                ${rk3576_binaries}
                "${CMAKE_CURRENT_SOURCE_DIR}/scripts/m5_board_verify.sh"
                "${rk3576_deploy}"
        DEPENDS ${rk3576_targets} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/m5_board_verify.sh"
        VERBATIM)
endif()
