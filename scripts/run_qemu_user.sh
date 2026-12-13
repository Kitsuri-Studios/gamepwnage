#!/usr/bin/env bash
exec "$(cd "$(dirname "$0")/.." && pwd)/Tester/runners/run_matrix.sh" "$@"
