#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# check-pe-imports.sh <file.dll|file.exe>
#
# Every DLL a Windows kcore binary imports must be on the allow-list, and there must be at least
# one (case-insensitive):
#   KERNEL32.dll        the Windows API
#   api-ms-win-crt-*    the Universal C Runtime API sets (zig's mingw target links the UCRT)
#   ADVAPI32.dll        OpenSSL libcrypto: event-log reporting and its DRBG's legacy seed source
#                       (CryptGenRandom); every IV and ML-KEM/ML-DSA key comes from kcore_random
#                       (since 0.5.0), and only kcore_p384_generate draws from that DRBG (since 0.6.0)
#   USER32.dll          OpenSSL libcrypto: its fatal-error message box (since 0.5.0)
# Not allowed, among others: WS2_32 and CRYPT32 (libcrypto is built no-sock no-winstore) and
# bcryptprimitives.dll: kcore_random reaches ProcessPrng through LoadLibraryExW at run time
# (src/kcore_random.c), so the DLL must not import it and still loads where it is missing.
# Uses $OBJDUMP (default objdump; GNU x86_64-w64-mingw32-objdump or llvm-objdump).
# Prints "PE_IMPORTS ok <file>: <dlls>" or "PE_IMPORTS FAIL <file>: ..." and exits 1.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: check-pe-imports.sh <file.dll|file.exe>" >&2
    exit 2
fi
allow='^(kernel32\.dll|api-ms-win-crt-[a-z0-9-]+\.dll|advapi32\.dll|user32\.dll)$'
dlls=$("${OBJDUMP:-objdump}" -p "$1" | awk '/DLL Name:/ { print $NF }' | sort -u)
if [ -z "$dlls" ]; then
    echo "PE_IMPORTS FAIL $1: no imported DLLs found"
    exit 1
fi
bad=$(printf '%s\n' "$dlls" | tr '[:upper:]' '[:lower:]' | grep -Ev -- "$allow" || true)
list=$(printf '%s\n' "$dlls" | tr '\n' ' ' | sed 's/ $//')
if [ -n "$bad" ]; then
    echo "PE_IMPORTS FAIL $1: $(printf '%s\n' "$bad" | tr '\n' ' ' | sed 's/ $//') not allowed (all: $list)"
    exit 1
fi
echo "PE_IMPORTS ok $1: $list"
