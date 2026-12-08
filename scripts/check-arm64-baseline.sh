#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# check-arm64-baseline.sh <libkcore.a> [<libcrypto.a>]
#
# The Linux arm64 and Android packages must run on Cortex-A72-class cores (ARMv8.0-A with CRC and
# the crypto extension; no LSE atomics, SHA3, SHA512, SM3/SM4, SVE). The CI arm runners have those
# extensions in hardware, so running the selftest there cannot catch a build that let them in. This
# checks the archive instead, in two parts:
#
# 1. mlkem-native's backend choice: the scalar Keccak backend must be compiled in (> 0 defined
#    x1_scalar symbols) and the SHA3 backends must be absent (0 v84a symbols).
# 2. Every instruction: the archive is disassembled twice with LLVM's objdump, once as a Cortex-A72
#    (--mcpu=cortex-a72) and once with every feature (objdump's AArch64 default). An instruction the
#    first pass prints as <unknown> and the second decodes is beyond the baseline. It is attributed
#    to the symbol whose code it is in (the archive keeps local symbol names). Data in text carries
#    $d mapping symbols and prints as .word in both passes, so it is not counted.
#
# Exception (reviewed 2026-12-07 against OpenSSL 3.5.9, docs/API-SPEC.md, the default build only):
# the libcrypto that scripts/prelink-static.sh folds into libkcore.a carries assembly for newer
# cores that OpenSSL selects at run time from the CPU's capabilities (getauxval AT_HWCAP/AT_HWCAP2
# into OPENSSL_armcap_P, crypto/armcap.c) and never runs on a core without them; the _armv8_*_probe
# functions run only under OpenSSL's SIGILL handler. An instruction beyond the baseline is excused
# only when its symbol is (a) named in REVIEWED below and (b) defined in the <libcrypto.a> given as
# the second argument (the archive the package was linked from, read with $NM). Anything else,
# including every symbol of kcore's own code, fails. Without <libcrypto.a> nothing is excused.
#   sha512_block_armv8                               SHA-512 instructions   ARMV8_SHA512
#   KeccakF1600_ce                                   SHA3 (EOR3, RAX1 ...)   ARMV8_SHA3
#   unroll8_eor3_aes_gcm_{enc,dec}_{128,192,256}_kernel, aes_v8_ctr32_encrypt_blocks_unroll12_eor3
#                                                    EOR3                   ARMV8_UNROLL8_EOR3
#   _armv8_{eor3,sha512,sm3,sm4,sve,sve2}_probe      one probe instruction  SIGILL-guarded probe
# A libcrypto update that adds a function with such code fails here until it is reviewed and added.
#
# Tools: $NM (default nm), $OBJDUMP (default llvm-objdump; must be LLVM's, for --mcpu).
# Prints "ARM64_BASELINE ok ..." or "ARM64_BASELINE FAIL ..." and exits 1.
set -eu

REVIEWED='sha512_block_armv8 KeccakF1600_ce
unroll8_eor3_aes_gcm_enc_128_kernel unroll8_eor3_aes_gcm_enc_192_kernel unroll8_eor3_aes_gcm_enc_256_kernel
unroll8_eor3_aes_gcm_dec_128_kernel unroll8_eor3_aes_gcm_dec_192_kernel unroll8_eor3_aes_gcm_dec_256_kernel
aes_v8_ctr32_encrypt_blocks_unroll12_eor3
_armv8_eor3_probe _armv8_sha512_probe _armv8_sm3_probe _armv8_sm4_probe _armv8_sve_probe _armv8_sve2_probe'

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: check-arm64-baseline.sh <libkcore.a> [<libcrypto.a>]" >&2
    exit 2
fi
lib=$1
nm=${NM:-nm}
objdump=${OBJDUMP:-llvm-objdump}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# Part 1.
syms=$("$nm" "$lib" 2> /dev/null | awk 'NF >= 3 && $2 ~ /^[TtDdRr]$/ { print $3 }')
scalar=$(printf '%s\n' "$syms" | grep -c x1_scalar || true)
sha3=$(printf '%s\n' "$syms" | grep -c v84a || true)
if [ "$scalar" -eq 0 ] || [ "$sha3" -ne 0 ]; then
    echo "ARM64_BASELINE FAIL $lib: x1_scalar=$scalar (need > 0) v84a=$sha3 (need 0)"
    exit 1
fi

# Part 2.
"$objdump" -d --no-show-raw-insn --mcpu=cortex-a72 "$lib" > "$tmp/a72"
"$objdump" -d --no-show-raw-insn "$lib" > "$tmp/all"
n72=$(wc -l < "$tmp/a72")
nall=$(wc -l < "$tmp/all")
if [ "$n72" -ne "$nall" ] || [ "$n72" -lt 1000 ]; then
    echo "ARM64_BASELINE FAIL $lib: disassembly unusable ($n72 and $nall lines; is $objdump LLVM's?)"
    exit 1
fi
# <symbol> per instruction beyond the baseline, then a count per symbol.
awk 'NR == FNR { all[FNR] = $0; next }
     /^[0-9a-f]+ <.*>:/ { sym = $0; sub(/^[0-9a-f]+ </, "", sym); sub(/>:.*$/, "", sym); next }
     /<unknown>/ && all[FNR] !~ /<unknown>/ { print sym }' "$tmp/all" "$tmp/a72" | sort | uniq -c > "$tmp/beyond"

if [ "$#" -eq 2 ]; then
    "$nm" --defined-only "$2" 2> /dev/null | awk 'NF >= 3 { print $3 }' | sort -u > "$tmp/crypto"
else
    : > "$tmp/crypto"
fi
printf '%s\n' "$REVIEWED" | tr ' ' '\n' | awk 'NF' | sort -u > "$tmp/reviewed"
bad=""
excused=0
nexcused=0
while read -r count sym; do
    if grep -qxF -- "$sym" "$tmp/reviewed" && grep -qxF -- "$sym" "$tmp/crypto"; then
        excused=$((excused + count))
        nexcused=$((nexcused + 1))
    else
        bad="$bad $sym($count)"
    fi
done < "$tmp/beyond"
if [ -n "$bad" ]; then
    echo "ARM64_BASELINE FAIL $lib: instructions beyond Cortex-A72 in:$bad"
    exit 1
fi
echo "ARM64_BASELINE ok x1_scalar=$scalar v84a=0 beyond-a72: 0 outside the reviewed libcrypto exception, $excused in $nexcused reviewed libcrypto functions"
