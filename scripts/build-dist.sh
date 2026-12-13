#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# build-dist.sh <target> <version> <outdir>
#
# Builds one kcore distribution package:
#   <outdir>/knishio-crypto-core-<version>-<target>.tar.gz   the release package (+ SHAKE256SUMS)
#   <outdir>/kcore-tests-<version>-<target>.tar.gz           the test bundle (not android/wasm32)
#
# Targets: linux-x64-gnu linux-arm64-gnu linux-x64-musl linux-arm64-musl windows-x64 (zig 0.16.0),
#          darwin-universal (Xcode clang), android-arm64-v8a (NDK r27d), wasm32 (wasi-sdk-34).
# The NDK comes from $ANDROID_NDK_ROOT and wasi-sdk from $WASI_SDK_PATH; when unset they are
# downloaded into .toolchains/ and checked against the sha256 values pinned below.
set -euo pipefail

# Pin provenance (checked 2026-09-29, not trust-on-first-download): the NDK zips match Google's
# SDK repository manifest (dl.google.com/android/repository/repository2-3.xml) on size and SHA-1,
# linux 663956036 / 22105e41..1121 (also the android/ndk wiki), darwin 839006233 / 2970926d..8c56;
# the wasi-sdk tarballs match the sha256 asset digests of GitHub release wasi-sdk-34.
NDK_VERSION=r27d
NDK_SHA256_linux=601246087a682d1944e1e16dd85bc6e49560fe8b6d61255be2829178c8ed15d9
NDK_SHA256_darwin=e69092f9d2bfa5d1199039980a14eb91c03cc971ab5c6968fc08a8e6b84e7bb7
WASI_VERSION=34
WASI_SHA256_x86_64_linux=b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4
WASI_SHA256_arm64_macos=9c59398106b417f8f14913380fdf0097a8cc0ff4af9eb3ce0065a859e88d49e9
ZIG_VERSION=0.16.0
EXPORTS=(kcore_abi_version kcore_aes256gcm_open kcore_aes256gcm_seal kcore_chains_hex kcore_fips_mode
         kcore_hkdf_sha384 kcore_hmac_sha384 kcore_last_indicator kcore_lms_verify kcore_mldsa87_generate
         kcore_mldsa87_keypair kcore_mldsa87_sign kcore_mldsa87_sign_hedged kcore_mldsa87_verify
         kcore_mlkem1024_check_pk kcore_mlkem1024_check_sk kcore_mlkem1024_decaps kcore_mlkem1024_encaps
         kcore_mlkem1024_generate kcore_mlkem1024_keypair kcore_mlkem1024_open kcore_mlkem1024_seal
         kcore_mlkem768_check_pk kcore_mlkem768_check_sk kcore_mlkem768_decaps kcore_mlkem768_encaps
         kcore_mlkem768_generate kcore_mlkem768_keypair kcore_mlkem768_open kcore_mlkem768_seal
         kcore_module_info kcore_p384_check_pk kcore_p384_ecdh kcore_p384_generate kcore_pbkdf2_hmac_sha256 kcore_random
         kcore_sha256 kcore_sha384 kcore_shake256 kcore_wots_address kcore_wots_address_v2)

fail() { echo "FAIL $*" >&2; exit 1; }

[ "$#" -eq 3 ] || { echo "usage: build-dist.sh <target> <version> <outdir>" >&2; exit 2; }
target=$1
version=$2
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p "$3"
outdir=$(cd "$3" && pwd)
case "$target" in
linux-x64-gnu | linux-arm64-gnu | linux-x64-musl | linux-arm64-musl | windows-x64 | darwin-universal | \
    android-arm64-v8a | wasm32) ;;
*) fail "unknown target '$target'" ;;
esac

P="$outdir/knishio-crypto-core-$version-$target"
T="$outdir/kcore-tests-$version-$target"
B="build/dist-$target"
rm -rf "$P" "$T" "$P.tar.gz" "$T.tar.gz" "$B"

sha256() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{ print $1 }'; }

pack() { # <dir> -> <dir>.tar.gz, from <outdir>
    if [ "$(uname -s)" = Darwin ]; then
        # bsdtar would store xattrs (com.apple.provenance, quarantine) as LIBARCHIVE.xattr.* pax
        # headers and AppleDouble ._ files, which GNU tar warns about on extraction.
        COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs -czf "$1.tar.gz" -C "$outdir" "$(basename "$1")"
    else
        tar czf "$1.tar.gz" -C "$outdir" "$(basename "$1")"
    fi
}

fetch() { # <url> <file> <sha256>
    [ -f "$2" ] || { mkdir -p "$(dirname "$2")"; curl -fsSL --retry 3 -o "$2.part" "$1" && mv "$2.part" "$2"; }
    [ "$(sha256 "$2")" = "$3" ]
}

ndk_root() {
    if [ -n "${ANDROID_NDK_ROOT:-}" ]; then
        echo "$ANDROID_NDK_ROOT"
        return
    fi
    local os sum zip dir=.toolchains/android-ndk-$NDK_VERSION
    case "$(uname -s)" in
    Linux) os=linux sum=$NDK_SHA256_linux ;;
    Darwin) os=darwin sum=$NDK_SHA256_darwin ;;
    *) fail "no pinned NDK for $(uname -s); set ANDROID_NDK_ROOT" ;;
    esac
    if [ ! -f "$dir/build/cmake/android.toolchain.cmake" ]; then
        zip=.toolchains/android-ndk-$NDK_VERSION-$os.zip
        fetch "https://dl.google.com/android/repository/android-ndk-$NDK_VERSION-$os.zip" "$zip" "$sum" ||
            fail "NDK sha256"
        rm -rf "$dir"
        unzip -q "$zip" -d .toolchains
    fi
    echo "$PWD/$dir"
}

wasi_root() {
    if [ -n "${WASI_SDK_PATH:-}" ]; then
        echo "$WASI_SDK_PATH"
        return
    fi
    local host sum name
    case "$(uname -m)-$(uname -s)" in
    x86_64-Linux) host=x86_64-linux sum=$WASI_SHA256_x86_64_linux ;;
    arm64-Darwin) host=arm64-macos sum=$WASI_SHA256_arm64_macos ;;
    *) fail "no pinned wasi-sdk for $(uname -m)-$(uname -s); set WASI_SDK_PATH" ;;
    esac
    name=wasi-sdk-$WASI_VERSION.0-$host
    if [ ! -x ".toolchains/$name/bin/clang" ]; then
        fetch "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-$WASI_VERSION/$name.tar.gz" \
            ".toolchains/$name.tar.gz" "$sum" || fail "wasi-sdk sha256"
        rm -rf ".toolchains/$name"
        tar -xzf ".toolchains/$name.tar.gz" -C .toolchains
    fi
    echo "$PWD/.toolchains/$name"
}

tests_bundle=0
# Native targets link a trimmed static OpenSSL libcrypto for AES-256-GCM (cmake/KcoreOpenSSL.cmake),
# built by scripts/build-openssl-default.sh into $KCORE_OPENSSL_ROOT (default
# .toolchains/openssl-default/<target>), which rebuilds it only when its CACHE-KEY is stale (another
# fips/openssl.pin or another version of that script). wasm32 uses the vendored BearSSL subset
# (the KCORE_AES_BACKEND=bearssl sources, compiled directly below).
openssl_root() {
    local root=${KCORE_OPENSSL_ROOT:-$PWD/.toolchains/openssl-default/$target}
    bash scripts/build-openssl-default.sh "$target" "$root" >&2 || fail "libcrypto for $target"
    echo "$root"
}
# llvm-objcopy and llvm-nm read every object format the cross builds produce (prelink-static.sh).
llvm_tool() { # <name> -> path of llvm-<name>: $LLVM_BIN, PATH, then Homebrew's llvm
    local t
    for t in ${LLVM_BIN:+"$LLVM_BIN/llvm-$1"} "llvm-$1" /opt/homebrew/opt/llvm/bin/llvm-$1 /usr/local/opt/llvm/bin/llvm-$1; do
        if command -v "$t" > /dev/null; then
            command -v "$t"
            return
        fi
    done
    fail "llvm-$1 not found: install LLVM or set LLVM_BIN"
}
case "$target" in
linux-* | windows-x64)
    [ "$(zig version 2> /dev/null)" = "$ZIG_VERSION" ] || fail "zig $ZIG_VERSION required"
    ossl=$(openssl_root)
    objcopy=$(llvm_tool objcopy)
    nm=$(llvm_tool nm)
    cmake -S . -B "$B" -DCMAKE_TOOLCHAIN_FILE="cmake/toolchains/zig-$target.cmake" \
        -DCMAKE_BUILD_TYPE=Release -DKCORE_BUILD_TESTS=ON -DKCORE_OPENSSL_ROOT="$ossl" \
        -DCMAKE_OBJCOPY="$objcopy" -DCMAKE_NM="$nm"
    cmake --build "$B" -j
    cmake --install "$B" --prefix "$P"
    cp "$ossl/LICENSE-openssl.txt" "$P/"
    tests_bundle=1
    ;;
darwin-universal)
    ossl=$(openssl_root)
    cmake -S . -B "$B" -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64" -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0 \
        -DCMAKE_C_FLAGS="-Xarch_arm64 -mcpu=apple-m1" -DCMAKE_BUILD_TYPE=Release -DKCORE_BUILD_TESTS=ON \
        -DKCORE_OPENSSL_ROOT="$ossl"
    cmake --build "$B" -j
    cmake --install "$B" --prefix "$P"
    cp "$ossl/LICENSE-openssl.txt" "$P/"
    tests_bundle=1
    ;;
android-arm64-v8a)
    ndk=$(ndk_root)
    export ANDROID_NDK_ROOT=$ndk
    ossl=$(openssl_root)
    ndk_bin=$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)
    cmake -S . -B "$B" -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-31 -DCMAKE_C_FLAGS="-march=armv8-a+crc+crypto" \
        -DCMAKE_BUILD_TYPE=Release -DKCORE_BUILD_TESTS=OFF -DKCORE_OPENSSL_ROOT="$ossl" \
        -DCMAKE_OBJCOPY="$ndk_bin/llvm-objcopy" -DCMAKE_NM="$ndk_bin/llvm-nm"
    cmake --build "$B" -j
    cmake --install "$B" --prefix "$P" --strip
    cp "$ossl/LICENSE-openssl.txt" "$P/"
    ;;
wasm32)
    wasi=$(wasi_root)
    exports=()
    for e in "${EXPORTS[@]}" malloc free; do exports+=("-Wl,--export=$e"); done
    mkdir -p "$P/include"
    "$wasi/bin/clang" --target=wasm32-wasip1 -O3 -mexec-model=reactor \
        -Iinclude -Isrc -Iexternal/mlkem-native/mlkem/src -Iexternal/mlkem-native/mlkem \
        -Iexternal/mldsa-native/mldsa/src -Iexternal/mldsa-native/mldsa \
        -Iexternal/bearssl/inc -Iexternal/bearssl/src \
        -DMLK_CONFIG_MULTILEVEL_BUILD=1 -DMLK_CONFIG_NO_SUPERCOP=1 -DMLK_CONFIG_NO_RANDOMIZED_API=1 \
        '-DMLK_CONFIG_FILE="kcore_mlkem_config.h"' \
        -DMLD_CONFIG_NO_RANDOMIZED_API=1 '-DMLD_CONFIG_FILE="kcore_mldsa_config.h"' \
        '-DKCORE_AES_INFO="BearSSL 7bea48e5 (aes_ct, ghash_ctmul32)"' \
        -Wl,-z,stack-size=1048576 \
        src/kcore.c src/backend_native.c src/mlkem_multilevel.c src/mldsa_native_unit.c \
        src/kcore_random.c src/lms_verify.c src/aes_gcm_bearssl.c src/backend_native_bearssl_extra.c \
        external/bearssl/src/symcipher/aes_ct.c \
        external/bearssl/src/symcipher/aes_ct_enc.c external/bearssl/src/symcipher/aes_ct_ctr.c \
        external/bearssl/src/hash/ghash_ctmul32.c external/bearssl/src/hash/sha2small.c \
        external/bearssl/src/hash/sha2big.c external/bearssl/src/mac/hmac.c \
        external/bearssl/src/codec/dec32be.c external/bearssl/src/codec/enc32be.c \
        external/bearssl/src/codec/dec64be.c external/bearssl/src/codec/enc64be.c -o "$P/kcore.wasm" \
        "${exports[@]}"
    cp include/kcore.h include/kcore.hpp "$P/include/"
    cp external/bearssl/LICENSE.txt "$P/LICENSE-bearssl"
    ;;
esac

cp LICENSE NOTICE README.md "$P/"
cp external/mlkem-native/LICENSE "$P/LICENSE-mlkem-native"
cp external/mldsa-native/LICENSE "$P/LICENSE-mldsa-native"
python3 .github/scripts/shake256sums.py "$P"
pack "$P"

tests_out=none
if [ "$tests_bundle" = 1 ]; then
    mkdir -p "$T"
    # kcore_selftest_hooks (the test-hooks build) stays out: release artifacts never carry it.
    for f in kcore_selftest kcore_selftest_noavx2 kcore_loadtest; do
        for x in "" .exe; do
            [ -f "$B/$f$x" ] && cp "$B/$f$x" "$T/"
        done
    done
    cp "$B/vectors/differential.json" tests/kcore_loadtest.c "$T/"
    pack "$T"
    tests_out="$T.tar.gz"
fi
echo "DIST $target package=$P.tar.gz tests=$tests_out"
