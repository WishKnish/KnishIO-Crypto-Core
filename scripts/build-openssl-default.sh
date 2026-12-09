#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# build-openssl-default.sh <target> <prefix>
# build-openssl-default.sh --cache-key <target>
#
# Builds the static libcrypto that the default kcore build (KCORE_AES_BACKEND=openssl) links in for
# AES-256-GCM, from the tarball pinned in fips/openssl.pin (OPENSSL_LIBCRYPTO_URL / _SHA256), checked
# against its sha256. kcore calls it on a private library context with the default provider:
# "AES-256-GCM" (always with an IV from kcore_random) and, since 0.6.0, SHA2-256/384, HMAC, HKDF and
# P-384 (src/backend_native_evp.c), so every algorithm and subsystem kcore never calls is
# configured out (OPTIONS below). The symbols are compiled hidden; CMake links
# the archive into libkcore privately (cmake/KcoreOpenSSL.cmake).
#
# Writes <prefix>/include/openssl/*.h, <prefix>/lib/libcrypto.a, <prefix>/LICENSE-openssl.txt
# (Apache-2.0; every default-build package ships it), <prefix>/PROVENANCE.txt and <prefix>/CACHE-KEY.
# Pass -DKCORE_OPENSSL_ROOT=<prefix> to CMake. The tarball is cached in .toolchains/.
# CACHE-KEY records the target, the sha256 of fips/openssl.pin and of this script (and, for host,
# $CC). A prefix whose CACHE-KEY matches is kept as it is (the run only prints its PROVENANCE); one
# whose key differs is deleted and rebuilt; an existing non-empty prefix without CACHE-KEY is
# refused, never deleted. --cache-key prints the key for <target>. CI restores <prefix> from a
# cache keyed on the same two files.
#
# Targets (the compiler and CPU baseline of each match the kcore build of the same target):
#   darwin-universal, darwin-arm64, darwin-x86_64   Xcode clang, macOS 11 minimum (macOS host)
#   linux-x64-gnu, linux-arm64-gnu                  zig 0.16.0, glibc 2.17 floor (any host)
#   linux-x64-musl, linux-arm64-musl                zig 0.16.0 (any host)
#   windows-x64                                     zig 0.16.0 x86_64-windows-gnu (mingw64), plus
#                                                   no-winstore: no sockets (no-sock, below) and no
#                                                   Windows certificate store, so the DLL imports
#                                                   neither WS2_32 nor CRYPT32
#   android-arm64-v8a                               NDK r27d at $ANDROID_NDK_ROOT, API 31 (Linux or
#                                                   macOS host), -march=armv8-a+crc+crypto
#   host                                            the build machine itself with $CC (default cc):
#                                                   CI's native test jobs; on macOS darwin-<arch>
set -euo pipefail

fail() { echo "FAIL $*" >&2; exit 1; }
usage() { echo "usage: build-openssl-default.sh <target> <prefix> | --cache-key <target>" >&2; exit 2; }

cd "$(dirname "${BASH_SOURCE[0]}")/.."
sha256() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{ print $1 }'; }
cache_key() {
    local cc=""
    [ "$1" = host ] && cc=" cc=${CC:-cc}"
    echo "target=$1 pin=$(sha256 fips/openssl.pin) script=$(sha256 scripts/build-openssl-default.sh)$cc"
}

if [ "${1:-}" = --cache-key ]; then
    [ "$#" -eq 2 ] || usage
    cache_key "$2"
    exit 0
fi
[ "$#" -eq 2 ] || usage
target=$1
requested=$1
case "$2" in /*) ;; *) fail "prefix must be an absolute path: $2" ;; esac
prefix=$2

if [ -f "$prefix/lib/libcrypto.a" ] && [ "$(cat "$prefix/CACHE-KEY" 2> /dev/null)" = "$(cache_key "$requested")" ]; then
    echo "libcrypto for $requested: $prefix is up to date (CACHE-KEY matches)"
    cat "$prefix/PROVENANCE.txt"
    exit 0
fi
if [ -d "$prefix" ] && [ ! -f "$prefix/CACHE-KEY" ] && [ -n "$(ls -A "$prefix")" ]; then
    fail "$prefix is not empty and has no CACHE-KEY (not made by this script); not deleting it"
fi
# shellcheck source=../fips/openssl.pin
. fips/openssl.pin

# Configure options. The first line is how the library is built; the rest removes what kcore never
# calls. OpenSSL 3.5.9 rejects unknown no-* options ("Unsupported options"), so a 3.5.x bump that
# drops one fails here, loudly. Not removable: the default provider's RAND (the provider needs it
# to start; since 0.6.0 kcore_p384_generate draws its key from it), EVP, the core and the provider
# framework. EC stays in since 0.6.0 (P-384 ECDH); X25519/X448 and SM2 stay out.
OPTIONS=(
    no-shared no-module no-apps no-tests no-docs no-engine no-legacy no-dso no-autoload-config no-pinshared
    no-sock no-http no-ocsp no-ct no-cms no-ts no-srp no-cmp no-comp no-srtp no-ssl3 no-tls no-dtls no-quic
    no-ecx no-sm2 no-dh no-dsa no-ml-dsa no-ml-kem no-slh-dsa
    no-des no-rc2 no-rc4 no-idea no-seed no-camellia no-aria no-bf no-cast no-chacha no-poly1305 no-sm4 no-ocb
    no-siphash no-whirlpool no-blake2 no-scrypt no-cmac no-gost no-mdc2 no-rmd160 no-md4 no-sm3
    no-ui-console no-async no-rfc3779 no-psk no-ssl-trace
)
# -fno-common: a tentative definition (bio_type_count) would otherwise stay a global common symbol
# that scripts/prelink-static.sh cannot make local.
CFLAGS_EXTRA=(-fvisibility=hidden -fno-common -ffunction-sections -fdata-sections)

tarball=".toolchains/$(basename "$OPENSSL_LIBCRYPTO_URL")"
if [ ! -f "$tarball" ]; then
    mkdir -p .toolchains
    curl -fsSL --retry 3 -o "$tarball.part" "$OPENSSL_LIBCRYPTO_URL"
    mv "$tarball.part" "$tarball"
fi
[ "$(sha256 "$tarball")" = "$OPENSSL_LIBCRYPTO_SHA256" ] || fail "sha256 of $tarball"
tarball="$PWD/$tarball"

if [ "$target" = host ] && [ "$(uname -s)" = Darwin ]; then
    target=darwin-$(uname -m)
fi

# Per slice: "<name> <Configure target> <compiler command...>"; the compiler command becomes the
# slice's CC through a wrapper script, since Configure keeps CC as one word in places. AR and
# RANLIB per slice follow. Darwin builds one slice per architecture and lipos them together.
zig_cmd() { # <zig target> <-mcpu>
    local zig
    zig=$(command -v zig) || fail "zig 0.16.0 required on PATH"
    [ "$("$zig" version)" = 0.16.0 ] || fail "zig 0.16.0 required (found $("$zig" version))"
    echo "$zig cc -target $1 -mcpu=$2"
}
slices=()
extra=()
ar_cmd="ar"
ranlib_cmd=ranlib
case "$target" in
darwin-universal) slices=("arm64 darwin64-arm64" "x86_64 darwin64-x86_64") ;;
darwin-arm64) slices=("arm64 darwin64-arm64") ;;
darwin-x86_64) slices=("x86_64 darwin64-x86_64") ;;
linux-x64-gnu) slices=("x64 linux-x86_64 $(zig_cmd x86_64-linux-gnu.2.17 x86_64)") ;;
linux-arm64-gnu) slices=("arm64 linux-aarch64 $(zig_cmd aarch64-linux-gnu.2.17 cortex_a72)") ;;
linux-x64-musl) slices=("x64 linux-x86_64 $(zig_cmd x86_64-linux-musl x86_64)") ;;
linux-arm64-musl) slices=("arm64 linux-aarch64 $(zig_cmd aarch64-linux-musl cortex_a72)") ;;
windows-x64)
    slices=("x64 mingw64 $(zig_cmd x86_64-windows-gnu x86_64)")
    extra=(no-winstore)
    ;;
android-arm64-v8a)
    [ -n "${ANDROID_NDK_ROOT:-}" ] || fail "android-arm64-v8a needs ANDROID_NDK_ROOT (NDK r27d)"
    ndk_bin=$(echo "$ANDROID_NDK_ROOT"/toolchains/llvm/prebuilt/*/bin)
    [ -x "$ndk_bin/clang" ] || fail "no NDK clang under $ANDROID_NDK_ROOT"
    # Configure android-arm64 picks clang, its --target and llvm-ar from ANDROID_NDK_ROOT and PATH.
    export PATH="$ndk_bin:$PATH"
    slices=("arm64 android-arm64")
    extra=(-D__ANDROID_API__=31 -march=armv8-a+crc+crypto)
    ar_cmd=llvm-ar
    ranlib_cmd=llvm-ranlib
    ;;
host)
    [ "$(uname -s)" = Linux ] || fail "host builds on Linux or macOS"
    case "$(uname -m)" in
    x86_64) slices=("host linux-x86_64 ${CC:-cc}") ;;
    aarch64) slices=("host linux-aarch64 ${CC:-cc}") ;;
    *) fail "host: no Configure target for $(uname -m)" ;;
    esac
    ;;
*) fail "no recipe for target '$target' (darwin-universal darwin-arm64 darwin-x86_64 linux-x64-gnu linux-arm64-gnu linux-x64-musl linux-arm64-musl windows-x64 android-arm64-v8a host)" ;;
esac
case "$target" in
darwin-*)
    [ "$(uname -s)" = Darwin ] || fail "$target builds on macOS"
    for i in "${!slices[@]}"; do
        a=${slices[$i]%% *}
        slices[i]="${slices[$i]} xcrun clang -arch $a -mmacosx-version-min=11.0"
    done
    ar_cmd="xcrun ar"
    ranlib_cmd="xcrun ranlib"
    ;;
linux-* | windows-*)
    ar_cmd="$(command -v zig) ar"
    ranlib_cmd="$(command -v zig) ranlib"
    ;;
esac

work="$prefix/work"
rm -rf "$prefix"
mkdir -p "$work" "$prefix/lib" "$prefix/include"
jobs=$(getconf _NPROCESSORS_ONLN)
perl=perl
[ -x /usr/bin/perl ] && perl=/usr/bin/perl

wrap() { # <file> <command...>
    printf '#!/bin/sh\nexec %s "$@"\n' "${*:2}" > "$1"
    chmod +x "$1"
}

# One libcrypto per slice (OpenSSL's Configure targets are single-architecture), run in parallel,
# each with its own log.
build_slice() { # <name> <Configure target> [<compiler command...>]
    local name=$1 conf=$2 src="$work/$1" tools="$work/tools-$1"
    shift 2
    mkdir -p "$src" "$tools"
    tar -xzf "$tarball" -C "$src" --strip-components=1 || return 1
    local env=(AR="$tools/ar" RANLIB="$tools/ranlib")
    wrap "$tools/ar" "$ar_cmd"
    wrap "$tools/ranlib" "$ranlib_cmd"
    if [ "$#" -gt 0 ]; then
        wrap "$tools/cc" "$@"
        env+=(CC="$tools/cc")
    fi
    (
        cd "$src" &&
            env "${env[@]}" "$perl" ./Configure "$conf" "${OPTIONS[@]}" ${extra[@]+"${extra[@]}"} "${CFLAGS_EXTRA[@]}" \
                --prefix="$prefix" --libdir=lib > "$work/configure-$name.log" 2>&1 &&
            make -j"$jobs" build_generated > "$work/make-$name.log" 2>&1 &&
            make -j"$jobs" libcrypto.a >> "$work/make-$name.log" 2>&1
    )
}

names=()
pids=()
for s in "${slices[@]}"; do
    # shellcheck disable=SC2086  # a slice is "<name> <conf> <command words...>"
    build_slice $s &
    pids+=($!)
    names+=("${s%% *}")
done
rc=0
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        echo "libcrypto ${names[$i]} failed; logs: $work/configure-${names[$i]}.log $work/make-${names[$i]}.log" >&2
        rc=1
    fi
done
[ "$rc" = 0 ] || fail "libcrypto build"

# The installed headers come from the first slice; the generated configuration must be the same
# for every slice, or one set of headers would misdescribe the other.
first="$work/${names[0]}"
for n in "${names[@]}"; do
    for h in include/openssl/configuration.h include/openssl/opensslv.h; do
        cmp -s "$first/$h" "$work/$n/$h" || fail "$h differs between ${names[0]} and $n"
    done
done
mkdir -p "$prefix/include/openssl"
cp "$first"/include/openssl/*.h "$prefix/include/openssl/"
if [ "${#names[@]}" -gt 1 ]; then
    libs=()
    for n in "${names[@]}"; do libs+=("$work/$n/libcrypto.a"); done
    xcrun lipo -create "${libs[@]}" -output "$prefix/lib/libcrypto.a"
else
    cp "$first/libcrypto.a" "$prefix/lib/libcrypto.a"
fi
cp "$first/LICENSE.txt" "$prefix/LICENSE-openssl.txt"

{
    echo "# scripts/build-openssl-default.sh $target, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "tarball: $OPENSSL_LIBCRYPTO_URL sha256 $OPENSSL_LIBCRYPTO_SHA256"
    if [ "$(uname -s)" = Darwin ]; then
        echo "os: $(sw_vers -productName) $(sw_vers -productVersion) $(uname -m)"
    else
        echo "os: $(uname -sr) $(uname -m) $(. /etc/os-release 2> /dev/null && echo "$PRETTY_NAME")"
    fi
    for s in "${slices[@]}"; do
        n=${s%% *}
        if [ -x "$work/tools-$n/cc" ]; then
            echo "cc $n: $(sed -n 2p "$work/tools-$n/cc" | sed 's/^exec //; s/ "\$@"$//') ($("$work/tools-$n/cc" --version 2>&1 | sed -n 1p))"
        else
            echo "cc $n: $(command -v clang) ($(clang --version 2>&1 | sed -n 1p)), chosen by Configure"
        fi
    done
    # ${extra[*]:-}: extra is empty on hosts, and macOS's /bin/bash 3.2 treats an empty array as
    # unbound under set -u.
    echo "configure: ${OPTIONS[*]} ${extra[*]:-} ${CFLAGS_EXTRA[*]}"
    for n in "${names[@]}"; do
        echo "libcrypto.a $n bytes: $(wc -c < "$work/$n/libcrypto.a" | tr -d ' ')"
    done
    echo "libcrypto.a sha256: $(sha256 "$prefix/lib/libcrypto.a")"
} > "$prefix/PROVENANCE.txt"
cache_key "$requested" > "$prefix/CACHE-KEY"
rm -rf "$work"
cat "$prefix/PROVENANCE.txt"
