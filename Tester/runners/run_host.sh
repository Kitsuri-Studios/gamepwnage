#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
build="${GPWN_BUILD_DIR:-$root/build/host}"

cmake -S "$root" -B "$build" -DGAMEPWNAGE_TESTING=ON "$@"
cmake --build "$build" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
ctest --test-dir "$build" --output-on-failure
