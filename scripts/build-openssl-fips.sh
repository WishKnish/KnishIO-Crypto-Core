#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# build-openssl-fips.sh <prefix> [all|module|libcrypto]
#
# Builds the OpenSSL pieces the kcore FIPS build (KCORE_BACKEND=openssl-fips) needs, from the
# tarballs pinned in fips/openssl.pin, each checked against its sha256:
#
#   <prefix>/module      The OpenSSL FIPS Provider (CMVP certificate #5586), built and installed with
#                        the commands of its security policy, section 11.1: ./Configure enable-fips,
#                        make, make install (here install_sw + install_fips into <prefix>/module, an
#                        installation directory only), openssl version -v, then
#                        `openssl fipsinstall -pedantic`, which writes the approved-mode settings
#                        (security-checks, conditional-errors, drbg-no-trunc-md, tls1-prf-ems-check
#                        = 1, policy section 2.4) into ssl/fipsmodule.cnf. Also writes
#                        ssl/kcore-fips.cnf, the configuration libkcore-fips loads (KCORE_FIPS_CONF).
#                        The policy requires this step on each host that uses the module.
#   <prefix>/libcrypto   A static, position-independent libcrypto and its headers
#                        (KCORE_OPENSSL_ROOT for CMake), linked into libkcore-fips.so with its symbols
#                        hidden. It loads and calls the module and is outside the module's boundary.
#
# Writes <prefix>/PROVENANCE.txt (tarball and fips.so digests, compiler, OS, CPU). Tarballs are
# cached in .toolchains/. Linux only. Re-running a step rebuilds it from a clean source tree.
set -euo pipefail

fail() { echo "FAIL $*" >&2; exit 1; }

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo "usage: build-openssl-fips.sh <prefix> [all|module|libcrypto]" >&2; exit 2; }
case "$1" in /*) ;; *) fail "prefix must be an absolute path: $1" ;; esac
prefix=$1
what=${2:-all}
case "$what" in all | module | libcrypto) ;; *) fail "unknown step '$what'" ;; esac
[ "$(uname -s)" = Linux ] || fail "Linux only (the FIPS build targets Ubuntu 24.04 x86-64)"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=../fips/openssl.pin
. fips/openssl.pin
jobs=$(nproc)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # <url> <sha256> -> path of the verified tarball
    local file
    file=".toolchains/$(basename "$1")"
    if [ ! -f "$file" ]; then
        mkdir -p .toolchains
        curl -fsSL --retry 3 -o "$file.part" "$1"
        mv "$file.part" "$file"
    fi
    [ "$(sha256sum "$file" | awk '{ print $1 }')" = "$2" ] || fail "sha256 of $file"
    echo "$PWD/$file"
}

unpack() { # <tarball> <dir>
    rm -rf "$2"
    mkdir -p "$2"
    tar -xzf "$1" -C "$2" --strip-components=1
}

# Every command whose failure must stop the build is checked explicitly: bash ignores `set -e`
# inside anything on the left of || or && (subshells and functions included).
build_module() {
    local tarball src="$work/module" dst="$prefix/module"
    tarball=$(fetch "$OPENSSL_MODULE_URL" "$OPENSSL_MODULE_SHA256") || fail "module tarball"
    unpack "$tarball" "$src" || fail "unpack $tarball"
    rm -rf "$dst"
    (
        cd "$src" &&
            ./Configure enable-fips --prefix="$dst" --libdir=lib > "$work/module-configure.log" &&
            make -j"$jobs" > "$work/module-make.log" &&
            make install_sw install_fips > "$work/module-install.log"
    ) || { tail -n 40 "$work"/module-*.log >&2; fail "module build"; }
    local ossl="$dst/bin/openssl" module="$dst/lib/ossl-modules/fips.so" cnf="$dst/ssl/fipsmodule.cnf"
    LD_LIBRARY_PATH="$dst/lib" "$ossl" version -v || fail "openssl version"
    LD_LIBRARY_PATH="$dst/lib" "$ossl" fipsinstall -pedantic -module "$module" -out "$cnf.new" > "$work/fipsinstall.log" 2>&1 ||
        { cat "$work/fipsinstall.log" >&2; fail "fipsinstall"; }
    mv "$cnf.new" "$cnf"
    grep -q 'INSTALL PASSED' "$work/fipsinstall.log" || fail "fipsinstall did not report INSTALL PASSED"
    for setting in security-checks conditional-errors drbg-no-trunc-md tls1-prf-ems-check; do
        grep -Eq "^$setting = 1$" "$cnf" || fail "$cnf: $setting is not 1"
    done
    # Only the fips provider: no default or base provider exists in kcore's library context.
    cat > "$dst/ssl/kcore-fips.cnf" << EOF
# libkcore-fips configuration (scripts/build-openssl-fips.sh). Loads the FIPS provider installed
# in this prefix and nothing else; every fetch also asks for fips=yes.
config_diagnostics = 1
openssl_conf = openssl_init
.include $cnf
[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
[provider_sect]
fips = fips_sect
[algorithm_sect]
default_properties = fips=yes
EOF
    echo "module: $module"
    echo "module config: $dst/ssl/kcore-fips.cnf"
}

build_libcrypto() {
    local tarball src="$work/libcrypto" dst="$prefix/libcrypto"
    tarball=$(fetch "$OPENSSL_LIBCRYPTO_URL" "$OPENSSL_LIBCRYPTO_SHA256") || fail "libcrypto tarball"
    unpack "$tarball" "$src" || fail "unpack $tarball"
    rm -rf "$dst"
    # no-autoload-config: this copy of libcrypto never reads the host's openssl.cnf (OPENSSL_CONF).
    (
        cd "$src" &&
            ./Configure no-shared no-tests no-docs no-autoload-config -fPIC --prefix="$dst" --libdir=lib \
                > "$work/libcrypto-configure.log" &&
            make -j"$jobs" build_libs > "$work/libcrypto-make.log" &&
            make install_dev > "$work/libcrypto-install.log"
    ) || { tail -n 40 "$work"/libcrypto-*.log >&2; fail "libcrypto build"; }
    # libkcore-fips embeds this libcrypto, so its packages carry OpenSSL's licence (Apache-2.0).
    cp "$src/LICENSE.txt" "$dst/LICENSE-openssl.txt" || fail "OpenSSL LICENSE.txt"
    [ -f "$dst/lib/libcrypto.a" ] || fail "no $dst/lib/libcrypto.a"
    echo "libcrypto: $dst/lib/libcrypto.a"
}

mkdir -p "$prefix"
case "$what" in
all)
    build_module
    build_libcrypto
    ;;
module) build_module ;;
libcrypto) build_libcrypto ;;
esac

{
    echo "# scripts/build-openssl-fips.sh $what, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "os: $(. /etc/os-release && echo "$PRETTY_NAME") $(uname -r) $(uname -m)"
    echo "cpu: $(lscpu 2> /dev/null | awk -F': *' '/^Model name/ { print $2; exit }')"
    echo "cc: $(cc --version | sed -n 1p)"
    echo "module tarball: $OPENSSL_MODULE_URL sha256 $OPENSSL_MODULE_SHA256"
    echo "libcrypto tarball: $OPENSSL_LIBCRYPTO_URL sha256 $OPENSSL_LIBCRYPTO_SHA256"
    if [ -f "$prefix/module/lib/ossl-modules/fips.so" ]; then
        echo "fips.so sha256: $(sha256sum "$prefix/module/lib/ossl-modules/fips.so" | awk '{ print $1 }')"
    fi
    if [ -f "$prefix/libcrypto/lib/libcrypto.a" ]; then
        echo "libcrypto.a sha256: $(sha256sum "$prefix/libcrypto/lib/libcrypto.a" | awk '{ print $1 }')"
    fi
} > "$prefix/PROVENANCE.txt"
cat "$prefix/PROVENANCE.txt"
