#!/usr/bin/env bash
set -euo pipefail

prefix=${1:-"$HOME/kernscope-deps-arm64"}
triple=${KERNSCOPE_AARCH64_TRIPLE:-aarch64-linux-gnu}
jobs=${KERNSCOPE_JOBS:-4}
mkdir -p "$prefix"
prefix=$(cd -- "$prefix" && pwd -P)
downloads="$prefix/downloads"
mkdir -p "$downloads" "$prefix/include" "$prefix/lib/pkgconfig"

download() {
    local archive=$1 url=$2 digest=$3 destination="$downloads/$1"
    if ! printf '%s  %s\n' "$digest" "$destination" | sha256sum -c --status; then
        curl --fail --location --silent --show-error --retry 2 --max-time 120 "$url" -o "$destination.part"
        printf '%s  %s\n' "$digest" "$destination.part" | sha256sum -c --status
        mv -- "$destination.part" "$destination"
    fi
}

download zlib-1.3.1.tar.gz https://zlib.net/fossils/zlib-1.3.1.tar.gz \
    9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
download elfutils-0.191.tar.bz2 https://sourceware.org/elfutils/ftp/0.191/elfutils-0.191.tar.bz2 \
    df76db71366d1d708365fc7a6c60ca48398f14367eb2b8954efc8897147ad871
download libbpf-1.4.0.tar.gz https://codeload.github.com/libbpf/libbpf/tar.gz/refs/tags/v1.4.0 \
    4271dfd51f59d23c03d9ae62d8a92622af0f5216a620a7a666c4975c3c7cda6e

work=$(mktemp -d "$prefix/build.XXXXXX")
printf 'Building ARM64 static dependencies in %s\n' "$work"
for source in zlib-1.3.1.tar.gz elfutils-0.191.tar.bz2 libbpf-1.4.0.tar.gz; do
    tar -xf "$downloads/$source" -C "$work"
done
export CC="$triple-gcc" CXX="$triple-g++" AR="$triple-ar" RANLIB="$triple-ranlib"
export READELF="$triple-readelf"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" PKG_CONFIG_PATH=""
unset PKG_CONFIG_SYSROOT_DIR

(
    cd "$work/zlib-1.3.1"
    CHOST="$triple" ./configure --static --prefix="$prefix"
    make -j "$jobs" libz.a
    install -m 644 libz.a "$prefix/lib/"
    install -m 644 zlib.h zconf.h "$prefix/include/"
    install -m 644 zlib.pc "$prefix/lib/pkgconfig/"
)
(
    cd "$work/elfutils-0.191"
    CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib" \
        ./configure --build="$(./config.guess)" --host="$triple" --prefix="$prefix" \
        --with-zlib --without-bzlib --without-lzma --without-zstd --disable-nls \
        --disable-debuginfod --disable-libdebuginfod --disable-demangler
    make -C libelf -j "$jobs" libelf.a
    install -m 644 libelf/libelf.a "$prefix/lib/"
    install -m 644 libelf/libelf.h libelf/gelf.h libelf/nlist.h "$prefix/include/"
    install -m 644 config/libelf.pc "$prefix/lib/pkgconfig/"
)
make -C "$work/libbpf-1.4.0/src" -j "$jobs" BUILD_STATIC_ONLY=1 \
    CROSS_COMPILE="$triple-" PREFIX="$prefix" LIBDIR="$prefix/lib" install
pkg-config --modversion libbpf libelf zlib
for archive in libbpf.a libelf.a libz.a; do
    machine=$("$READELF" -h "$prefix/lib/$archive" | awk '/Machine:/ { print $NF }' | sort -u)
    if [[ "$machine" != AArch64 ]]; then
        printf 'Unexpected archive architecture: %s (%s)\n' "$archive" "$machine" >&2
        exit 1
    fi
done
printf 'ARM64 static dependency prefix: %s\n' "$prefix"
