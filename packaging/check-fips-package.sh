#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# Consumer build gate for an installed libkcore-fips package (cmake --install of a
# KCORE_BACKEND=openssl-fips build). Linux only.
#
# usage: packaging/check-fips-package.sh <stage-dir> <version>
#
# On a copy of the package moved to a new directory: the package holds the FIPS library, kcore.h,
# kcore.hpp, the CMake package config and the pkg-config file, and neither the module (fips.so,
# fipsmodule.cnf) nor any libcrypto; those files name no build-host path; and packaging/consumer/main.c
# builds with pkg-config and with find_package(KnishIOCryptoCoreFips), and each binary prints
# SHAKE256("knishio-consumer-smoke") as computed independently in Python. The binaries run through
# the FIPS provider the library was built to load (KCORE_FIPS_CONF / KCORE_FIPS_MODULE_DIR or the
# compiled-in defaults), so the host must have it installed. Prints `PASS <check>` or
# `FAIL <check>: <detail>` per check and exits 1 if any failed.
set -uo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <stage-dir> <version>" >&2
    exit 2
fi
VERSION=$2
if ! STAGE=$(cd "$1" 2> /dev/null && pwd -P); then
    echo "FAIL stage: $1 is not a directory"
    exit 1
fi
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
CC=${CC:-cc}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
E=$(python3 -c "import hashlib;print(hashlib.shake_256(b'knishio-consumer-smoke').hexdigest(32))")

FAILED=0
pass() { echo "PASS $*"; }
fail() {
    echo "FAIL $1: $2"
    FAILED=1
}
excerpt() { sed -n '1,25p' "$1" | sed 's/^/    /'; }

# 1. contents
missing=""
for f in include/kcore.h include/kcore.hpp lib/libkcore-fips.so.1 lib/pkgconfig/knishio-crypto-core-fips.pc \
    lib/cmake/KnishIOCryptoCoreFips/KnishIOCryptoCoreFipsConfig.cmake; do
    [ -e "$STAGE/$f" ] || missing="$missing $f"
done
forbidden=$(cd "$STAGE" && find . \( -name 'fips.so' -o -name 'fipsmodule.cnf' -o -name 'libcrypto*' -o -name 'libkcore.*' \) | sort | tr '\n' ' ')
if [ -n "$missing" ]; then
    fail contents "missing:$missing"
elif [ -n "$forbidden" ]; then
    fail contents "must not ship: $forbidden"
else
    pass "contents ($(cd "$STAGE" && find . -type f -o -type l | wc -l | tr -d ' ') files)"
fi

# 2. no-host-paths in the CMake package config and the pkg-config file
hits=$(grep -rnE '(^|[[:space:]";=])/(usr|opt|Users|home|private|var|tmp|Volumes)/' "$STAGE/lib/cmake" "$STAGE/lib/pkgconfig" 2> /dev/null || true)
if [ -n "$hits" ]; then
    fail no-host-paths "$(printf '%s\n' "$hits" | sed -n 1p)"
else
    pass no-host-paths
fi

# 3. relocate: every later check runs against a copy at a different path
mkdir -p "$W/relocated"
cp -R "$STAGE" "$W/relocated/pkg" || { fail relocate "cp -R $STAGE failed"; exit 1; }
R=$(cd "$W/relocated/pkg" && pwd -P)
pass "relocate ($R)"

run_expect() {
    local check=$1 bin=$2 out
    if ! out=$("$bin" 2> "$W/run.err"); then
        fail "$check" "$(basename "$bin") exited non-zero (is the FIPS provider installed?)"
        excerpt "$W/run.err"
        return 1
    fi
    [ "$out" = "$E" ] || { fail "$check" "printed '$out', expected '$E'"; return 1; }
    return 0
}

# 4. headers (C17 kcore.h and C++17 kcore.hpp) and pkg-config
PCP="$R/lib/pkgconfig"
CXX=${CXX:-c++}
if PC_CFLAGS=$(PKG_CONFIG_PATH="$PCP" pkg-config --cflags knishio-crypto-core-fips 2> "$W/pc-cflags.err"); then
    printf '#include <kcore.h>\n' > "$W/header.c"
    printf '#include <kcore.hpp>\n' > "$W/header.cpp"
    # shellcheck disable=SC2086  # pkg-config output is a flag list
    if ! "$CC" -std=c17 $PC_CFLAGS -fsyntax-only "$W/header.c" > "$W/header.log" 2>&1; then
        fail headers "kcore.h does not compile alone"
        excerpt "$W/header.log"
    elif ! "$CXX" -std=c++17 $PC_CFLAGS -fsyntax-only "$W/header.cpp" > "$W/header.log" 2>&1; then
        fail headers "kcore.hpp does not compile alone as C++17"
        excerpt "$W/header.log"
    else
        pass "headers (2 headers)"
    fi
else
    fail headers "pkg-config --cflags knishio-crypto-core-fips failed"
    excerpt "$W/pc-cflags.err"
fi

if PC_FLAGS=$(PKG_CONFIG_PATH="$PCP" pkg-config --cflags --libs knishio-crypto-core-fips 2> "$W/pc.err"); then
    PC_LIBDIR=$(PKG_CONFIG_PATH="$PCP" pkg-config --variable=libdir knishio-crypto-core-fips)
    # shellcheck disable=SC2086  # pkg-config output is a flag list
    if "$CC" "$HERE/consumer/main.c" -o "$W/consumer-pkgconfig" $PC_FLAGS -Wl,-rpath,"$PC_LIBDIR" > "$W/pc.log" 2>&1; then
        run_expect pkg-config "$W/consumer-pkgconfig" && pass pkg-config
    else
        fail pkg-config "compile/link with pkg-config --cflags --libs knishio-crypto-core-fips failed"
        excerpt "$W/pc.log"
    fi
else
    fail pkg-config "pkg-config knishio-crypto-core-fips failed"
    excerpt "$W/pc.err"
fi

# 5. find_package
if cmake -S "$HERE/consumer-fips" -B "$W/cmake" -DCMAKE_PREFIX_PATH="$R" -DEXPECTED_VERSION="$VERSION" \
    -DCMAKE_BUILD_TYPE=Release > "$W/cmake.log" 2>&1 && cmake --build "$W/cmake" >> "$W/cmake.log" 2>&1; then
    PKG_DIR=$(sed -n 's/^KnishIOCryptoCoreFips_DIR:PATH=//p' "$W/cmake/CMakeCache.txt")
    case "$(cd "$PKG_DIR" 2> /dev/null && pwd -P)/" in
        "$R"/*) run_expect find_package "$W/cmake/consumer" && pass find_package ;;
        *) fail find_package "KnishIOCryptoCoreFips_DIR '$PKG_DIR' is not inside the relocated package $R" ;;
    esac
else
    fail find_package "configure or build of packaging/consumer-fips failed"
    grep -E 'CMake Error|Could NOT|error' "$W/cmake.log" | sed -n '1,20p' | sed 's/^/    /'
fi

exit "$FAILED"
