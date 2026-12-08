#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# prelink-static.sh <macho|elf|coff> <archive> <libcrypto.a> <exports.txt> <cc> <objcopy> <nm> <ar>
#
# Rewrites the static kcore archive in place so that it already contains the libcrypto code kcore
# calls and exposes no symbol a program could collide with: a program linking libkcore.a needs no
# OpenSSL and cannot clash with its own OpenSSL, or with its own copy of mlkem-native. The kcore
# ABI (exports.txt) stays global everywhere.
#   macho: per architecture, <cc> -r with -exported_symbols_list (others become non-external), then
#          lipo; MACOSX_DEPLOYMENT_TARGET (set by CMake) gives the object's minimum OS.
#   elf:   <cc> -r over the whole kcore archive and libcrypto (zig cc, NDK clang), then <objcopy>
#          --keep-global-symbols: one object in which every other symbol is local.
#   coff:  PE/COFF has no relocatable link (lld-link has no -r; zig refuses "linking multiple objects
#          into one") and a local COFF symbol cannot be referenced from another object. So every
#          global that kcore's and libcrypto's objects define, except the ABI, is renamed with
#          <objcopy> --redefine-syms to __kcore_i_<name>, an identifier reserved to the
#          implementation (C17 7.1.3), and the objects are archived together.
# Commons (OpenSSL's x86_64 assembly declares OPENSSL_ia32cap_P with .comm) get a hidden
# definition of their size and alignment first, so they can be localised. Ends by checking the
# result: every defined global must be an export (macho, elf) or an export or __kcore_i_* (coff).
set -euo pipefail

[ "$#" -eq 8 ] || {
    echo "usage: prelink-static.sh <macho|elf|coff> <archive> <libcrypto.a> <exports.txt> <cc> <objcopy> <nm> <ar>" >&2
    exit 2
}
format=$1
archive=$2
crypto=$3
exports=$4
cc=$5
objcopy=$6
nm=$7
ar=$8
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "prelink-static.sh: $*" >&2; exit 1; }

# commons_c <nm -S output file> <out.c>: nm -S prints a common as "<value> <size> C <name>". llvm-nm
# puts the size in the value column too, so the alignment is not shown; the definition is 64-byte
# aligned, which covers any alignment a common asks for on x86-64 and AArch64 (OpenSSL's: 4).
commons_c() {
    awk 'function hex(s,  i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", tolower(substr(s, i, 1))) - 1; return v }
        NF == 4 && $3 == "C" { printf "__attribute__((visibility(\"hidden\"), aligned(64))) unsigned char %s[%d];\n", $4, hex($2) }' \
        "$1" > "$2"
}

case "$format" in
macho)
    sed 's/^/_/' "$exports" > "$work/exp"
    archs=$(xcrun lipo -archs "$archive")
    slices=()
    for a in $archs; do
        mkdir -p "$work/$a"
        if [ "$(xcrun lipo -archs "$archive")" = "$a" ]; then cp "$archive" "$work/$a/k.a"; else xcrun lipo -thin "$a" "$archive" -output "$work/$a/k.a"; fi
        if [ "$(xcrun lipo -archs "$crypto")" = "$a" ]; then cp "$crypto" "$work/$a/c.a"; else xcrun lipo -thin "$a" "$crypto" -output "$work/$a/c.a"; fi
        "$cc" -r -nostdlib -arch "$a" -Wl,-exported_symbols_list,"$work/exp" -Wl,-force_load,"$work/$a/k.a" \
            "$work/$a/c.a" -o "$work/$a/kcore.o"
        # ld -r keeps tentative (common) symbols, such as the .comm OPENSSL_ia32cap_P of OpenSSL's x86_64
        # assembly, global, and Apple's ld no longer has -d to define them. Give each a hidden
        # definition of its size and alignment and link again: the common then resolves to it and the
        # export list makes it local.
        xcrun nm -m "$work/$a/kcore.o" |
            awk 'function hex(s,  i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", tolower(substr(s, i, 1))) - 1; return v }
                $2 == "(common)" { n = $NF; sub(/^_/, "", n); a = $4; sub(/^2\^/, "", a); sub(/\)$/, "", a);
                printf "__attribute__((visibility(\"hidden\"), aligned(%d))) unsigned char %s[%d];\n", 2 ^ a, n, hex($1) }' \
            > "$work/$a/commons.c"
        if [ -s "$work/$a/commons.c" ]; then
            "$cc" -arch "$a" -fno-common -c "$work/$a/commons.c" -o "$work/$a/commons.o"
            "$cc" -r -nostdlib -arch "$a" -Wl,-exported_symbols_list,"$work/exp" -Wl,-force_load,"$work/$a/k.a" \
                "$work/$a/commons.o" "$work/$a/c.a" -o "$work/$a/kcore.o"
        fi
        if xcrun nm -m "$work/$a/kcore.o" | awk '$2 == "(common)" { found = 1 } END { exit !found }'; then
            fail "common symbols left in the $a object"
        fi
        xcrun libtool -static -no_warning_for_no_symbols -o "$work/$a/out.a" "$work/$a/kcore.o"
        slices+=("$work/$a/out.a")
    done
    if [ "${#slices[@]}" -gt 1 ]; then
        xcrun lipo -create "${slices[@]}" -output "$work/out.a"
    else
        cp "${slices[0]}" "$work/out.a"
    fi
    for a in $archs; do
        xcrun nm -gU -arch "$a" "$work/out.a" 2> /dev/null | awk 'NF >= 3 { n = $3; sub(/^_/, "", n); print n }'
    done > "$work/globals"
    ;;
elf)
    # shellcheck disable=SC2086  # cc may be a launcher plus arguments ("zig cc -target ...")
    relink() { $cc -r -nostdlib -o "$work/kcore.o" -Wl,--whole-archive "$archive" -Wl,--no-whole-archive "$@" "$crypto"; }
    relink
    "$nm" -S "$work/kcore.o" > "$work/nm"
    commons_c "$work/nm" "$work/commons.c"
    if [ -s "$work/commons.c" ]; then
        # shellcheck disable=SC2086
        $cc -fno-common -fPIC -c "$work/commons.c" -o "$work/commons.o"
        relink "$work/commons.o"
        "$nm" -S "$work/kcore.o" > "$work/nm"
        awk 'NF == 4 && $3 == "C" { found = 1 } END { exit !found }' "$work/nm" && fail "common symbols left in the object"
    fi
    "$objcopy" --keep-global-symbols="$exports" "$work/kcore.o"
    "$ar" rcs "$work/out.a" "$work/kcore.o"
    "$nm" -g --defined-only "$work/out.a" | awk 'NF >= 3 { print $NF }' > "$work/globals"
    ;;
coff)
    # Extract both archives; the member names are made unique, since `ar x` would let a later member
    # overwrite an earlier one of the same name.
    n=0
    for src in "$archive" "$crypto"; do
        n=$((n + 1))
        mkdir -p "$work/x$n" "$work/o"
        (cd "$work/x$n" && "$ar" x "$src")
        members=$("$ar" t "$src" | wc -l | tr -d ' ')
        got=$(find "$work/x$n" -type f | wc -l | tr -d ' ')
        [ "$members" = "$got" ] || fail "$src: $members members but $got distinct names"
        i=0
        for f in "$work/x$n"/*; do
            i=$((i + 1))
            mv "$f" "$work/o/$n-$i.o"
        done
    done
    # Defined globals (any type but U, w and v: undefined and weak undefined) that are not exports.
    "$nm" -g -P "$work"/o/*.o 2> /dev/null | awk 'NF >= 2 && $2 !~ /^[Uwv]$/ { print $1 }' | sort -u > "$work/defined"
    sort -u "$exports" > "$work/exp"
    comm -23 "$work/defined" "$work/exp" | awk '{ print $1, "__kcore_i_" $1 }' > "$work/map"
    for f in "$work"/o/*.o; do "$objcopy" --redefine-syms="$work/map" "$f"; done
    "$ar" rcs "$work/out.a" "$work"/o/*.o
    "$nm" -g -P "$work/out.a" 2> /dev/null | awk 'NF >= 2 && $2 !~ /^[Uwv]$/ && $1 !~ /^__kcore_i_/ { print $1 }' > "$work/globals"
    ;;
*)
    fail "unknown format '$format' (macho|elf|coff)"
    ;;
esac

sort -u "$work/globals" > "$work/g"
extra=$(sort -u "$exports" | comm -13 - "$work/g" | tr '\n' ' ')
[ -z "$extra" ] || fail "globals left besides the kcore ABI: $extra"
mv "$work/out.a" "$archive"
