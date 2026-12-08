#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# check-needed.sh <shared-lib> <target>
#
# Every DT_NEEDED entry of the ELF shared library must be on the allow-list of <target>, and there
# must be at least one. Proves what a package links against. Uses $READELF (default readelf).
# Prints "NEEDED ok <file>: <libs>" or "NEEDED FAIL <file>: ..." and exits 1.
#
# Allow-lists:
#   linux-x64-gnu      libc.so.6, libpthread.so.0
#   linux-arm64-gnu    libc.so.6, libpthread.so.0, ld-linux-aarch64.so.1
#   linux-*-musl       libc.so
#   android-arm64-v8a  libc.so, libdl.so, libm.so
#   linux-fips         libkcore-fips (scripts/check-fips-build.sh): libc.so.6, ld-linux-x86-64.so.2
#                      or ld-linux-aarch64.so.1, libpthread.so.0, libdl.so.2
# libpthread.so.0 (gnu targets only, since 0.5.0): the OpenSSL libcrypto linked in for AES-256-GCM
# uses POSIX threads (locks and once-initialisation, crypto/threads_pthread.c), and against the
# glibc 2.17 floor those symbols live in libpthread.so.0 (glibc merged them into libc.so.6 only in
# 2.34). Every glibc system has libpthread.so.0. musl and bionic keep pthreads in libc.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: check-needed.sh <shared-lib> <target>" >&2
    exit 2
fi
case "$2" in
linux-x64-gnu) allow='^(libc\.so\.6|libpthread\.so\.0)$' ;;
linux-arm64-gnu) allow='^(libc\.so\.6|libpthread\.so\.0|ld-linux-aarch64\.so\.1)$' ;;
linux-x64-musl | linux-arm64-musl) allow='^libc\.so$' ;;
android-arm64-v8a) allow='^(libc\.so|libdl\.so|libm\.so)$' ;;
linux-fips) allow='^(libc\.so\.6|ld-linux-(x86-64|aarch64)\.so\.[12]|libpthread\.so\.0|libdl\.so\.2)$' ;;
*)
    echo "check-needed.sh: no allow-list for target '$2'" >&2
    exit 2
    ;;
esac
libs=$("${READELF:-readelf}" -d "$1" | awk '/\(NEEDED\)/ { n = $NF; gsub(/[][]/, "", n); print n }')
if [ -z "$libs" ]; then
    echo "NEEDED FAIL $1: no DT_NEEDED entries"
    exit 1
fi
bad=$(printf '%s\n' "$libs" | grep -Ev -- "$allow" || true)
list=$(printf '%s\n' "$libs" | tr '\n' ' ' | sed 's/ $//')
if [ -n "$bad" ]; then
    echo "NEEDED FAIL $1: $(printf '%s\n' "$bad" | tr '\n' ' ' | sed 's/ $//') not on the $2 allow-list $allow (all: $list)"
    exit 1
fi
echo "NEEDED ok $1: $list"
