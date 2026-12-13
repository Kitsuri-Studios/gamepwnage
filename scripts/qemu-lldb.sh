#!/usr/bin/env bash
exec "$(cd "$(dirname "$0")/.." && pwd)/Tester/runners/qemu-lldb.sh" "$@"
