#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# check-fips-build.sh <libkcore-fips.so> <kcore_fips_check> <module-prefix>
#
# Checks of a built libkcore-fips (KCORE_BACKEND=openssl-fips) against the module installed in
# <module-prefix> by scripts/build-openssl-fips.sh (<prefix>/module):
#   symbols      no mlkem-native / mldsa-native code (kcmlk*, kcmld*) is in the library, and every
#                dynamic symbol it defines is a kcore_* function
#   needed       it needs nothing but the C library at run time (libcrypto is inside, hidden)
#   settings     the installed fipsmodule.cnf has the approved-mode settings of the #5586 security
#                policy section 2.4: security-checks, conditional-errors, drbg-no-trunc-md and
#                tls1-prf-ems-check = 1
#   closed-*     the library fails closed (kcore_fips_mode() -1, every operation -1, outputs
#                untouched) with a missing configuration, with a fips.so whose bytes were changed
#                (the module's integrity test), and with a configuration whose approved-mode
#                settings are not all 1
# Prints "PASS <check>" or "FAIL <check>: <detail>" per check and exits 1 if any failed.
set -uo pipefail

[ "$#" -eq 3 ] || { echo "usage: check-fips-build.sh <libkcore-fips.so> <kcore_fips_check> <module-prefix>" >&2; exit 2; }
lib=$1
check=$2
mod=$3
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
failed=0
pass() { echo "PASS $*"; }
fail() {
    echo "FAIL $1: $2"
    failed=1
}

# symbols: nm -a lists local symbols too (the library is not stripped).
if nm -a "$lib" > "$w/nm" 2>&1; then
    n=$(grep -cE ' (kcmlk|kcmld)' "$w/nm" || true)
    if [ "$n" -ne 0 ]; then
        fail symbols "$n kcmlk/kcmld symbols (native backend code) in $lib"
    else
        defined=$(nm -D --defined-only "$lib" | awk '$2 ~ /^[TtWw]$/ { print $3 }' | sed 's/@.*//' | sort -u)
        other=$(printf '%s\n' "$defined" | grep -v '^kcore_' || true)
        if [ -n "$other" ]; then
            fail symbols "exports non-kcore symbols: $(printf '%s\n' "$other" | tr '\n' ' ')"
        else
            pass "symbols (no kcmlk/kcmld; $(printf '%s\n' "$defined" | wc -l | tr -d ' ') kcore_* exports)"
        fi
    fi
else
    fail symbols "nm failed: $(sed -n 1p "$w/nm")"
fi

if out=$(sh "$here/check-needed.sh" "$lib" '^(libc\.so\.6|ld-linux-(x86-64|aarch64)\.so\.[12]|libpthread\.so\.0|libdl\.so\.2)$'); then
    pass "needed ($out)"
else
    fail needed "$out"
fi

cnf="$mod/ssl/fipsmodule.cnf"
missing=""
for s in security-checks conditional-errors drbg-no-trunc-md tls1-prf-ems-check; do
    grep -Eq "^$s = 1$" "$cnf" 2> /dev/null || missing="$missing $s"
done
if [ -z "$missing" ]; then pass "settings ($cnf)"; else fail settings "not 1 in $cnf:$missing"; fi

closed() { # <check> <expected text in the module description>, environment set by the caller
    local out
    out=$("$check" closed 2>&1)
    if [ "${out#FIPSCHECK closed ok}" = "$out" ]; then
        fail "$1" "$out"
    elif [ "${out#*"$2"}" = "$out" ]; then
        fail "$1" "closed, but not for the expected reason '$2': $out"
    else
        pass "$1 (${out#FIPSCHECK closed ok: })"
    fi
}

open_ok() { # <check>: the library opens in mode 1 with the environment set by the caller
    local out
    out=$("$check" info 2>&1)
    case "$out" in
    "FIPSCHECK info ok mode 1 "*) pass "$1" ;;
    *) fail "$1" "$out" ;;
    esac
}

KCORE_FIPS_CONF="$w/missing.cnf" closed closed-missing-config "configuration"

# A copy of the module directory: it opens untouched (positive control), then with one byte of
# fips.so changed it must not; same configuration.
cp -R "$mod/lib/ossl-modules" "$w/modules"
KCORE_FIPS_MODULE_DIR="$w/modules" open_ok control-copied-module
size=$(wc -c < "$w/modules/fips.so")
python3 - "$w/modules/fips.so" "$((size / 2))" << 'EOF'
import sys
path, offset = sys.argv[1], int(sys.argv[2])
with open(path, 'r+b') as f:
    f.seek(offset)
    b = f.read(1)
    f.seek(offset)
    f.write(bytes([b[0] ^ 1]))
EOF
KCORE_FIPS_MODULE_DIR="$w/modules" closed closed-tampered-module "fips provider"

# A copy of the configuration opens as is (positive control); with drbg-no-trunc-md = 0 (what
# fipsinstall writes without -pedantic) it must not.
cp "$cnf" "$w/fipsmodule.cnf"
sed "s#^\.include .*#.include $w/fipsmodule.cnf#" "$mod/ssl/kcore-fips.cnf" > "$w/kcore-fips.cnf"
KCORE_FIPS_CONF="$w/kcore-fips.cnf" open_ok control-copied-config
sed -i.bak 's/^drbg-no-trunc-md = 1$/drbg-no-trunc-md = 0/' "$w/fipsmodule.cnf"
KCORE_FIPS_CONF="$w/kcore-fips.cnf" closed closed-not-pedantic "approved-mode settings"

exit "$failed"
