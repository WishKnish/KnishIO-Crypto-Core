#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${KCORE_BENCH_BUILD_DIR:-$ROOT/build}"
EXTRA_ARGS=()
if [ -n "${KCORE_OPENSSL_ROOT:-}" ]; then
  EXTRA_ARGS+=("-DKCORE_OPENSSL_ROOT=${KCORE_OPENSSL_ROOT}")
elif [ -d "$ROOT/.toolchains/openssl-default/host/lib" ]; then
  EXTRA_ARGS+=("-DKCORE_OPENSSL_ROOT=$ROOT/.toolchains/openssl-default/host")
fi
cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release -DKCORE_BUILD_TESTS=ON -DKCORE_BUILD_BENCH=ON "${EXTRA_ARGS[@]}" >/dev/null
cmake --build "$BUILD_DIR" --target kcore_bench -j >/dev/null
exec "$BUILD_DIR/kcore_bench" "$@"
