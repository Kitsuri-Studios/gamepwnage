#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ARM_CC=${ARM_CC:-$HOME/stuff/tmp/arm-musl/bin/arm-linux-musleabihf-gcc}
ARM_AR=${ARM_AR:-$HOME/stuff/tmp/arm-musl/bin/arm-linux-musleabihf-ar}
ARM_RANLIB=${ARM_RANLIB:-$HOME/stuff/tmp/arm-musl/bin/arm-linux-musleabihf-ranlib}
QEMU_ARM=${QEMU_ARM:-qemu-arm}
BUILD=${ARM_BUILD_DIR:-$ROOT/build-arm}
WORK=${ARM_WORK_DIR:-$ROOT/build-arm-tests}
CFLAGS="-static -O2 -std=gnu11 -DGPWN_USING_BUILD_CONFIG -I$ROOT/include/gamepwnage -I$ROOT/include -I$ROOT/Tester/include -I$ROOT/tests/victims -march=armv7-a -mfpu=neon -mfloat-abi=hard -mthumb"

command -v "$ARM_CC" >/dev/null || { echo "missing ARM_CC=$ARM_CC" >&2; exit 2; }
command -v "$QEMU_ARM" >/dev/null || { echo "missing QEMU_ARM=$QEMU_ARM" >&2; exit 2; }

mkdir -p "$WORK"
make -C "$ROOT" BUILD_DIR="$BUILD" ARCH=arm CC="$ARM_CC" AR="$ARM_AR" RANLIB="$ARM_RANLIB" static -j"$(nproc)"
LIB="$BUILD/libgamepwnage.a"

fail=0
run_one() {
	local name=$1
	shift
	local bin="$WORK/$name"
	if ! "$ARM_CC" $CFLAGS "$@" "$LIB" -lpthread -o "$bin" >"$WORK/$name.build" 2>&1; then
		echo "BUILD FAIL $name"
		tail -5 "$WORK/$name.build"
		fail=1
		return
	fi
	if "$QEMU_ARM" "$bin" >"$WORK/$name.out" 2>"$WORK/$name.err"; then
		echo "PASS $name"
	else
		echo "FAIL $name"
		tail -5 "$WORK/$name.out"
		fail=1
	fi
}

run_one bugs "$ROOT/tests/bugs/test_bugs.c"
run_one reloc_arm_extra "$ROOT/tests/reloc/test_reloc_arm_extra.c"
run_one multihook "$ROOT/tests/victims/victim.c" "$ROOT/tests/multihook/test_multihook.c"
run_one inlinehook "$ROOT/tests/victims/victim.c" "$ROOT/tests/inlinehook/test_inlinehook.c"
run_one decode "$ROOT/tests/decode/test_decode.c"
run_one fnwalk "$ROOT/tests/fnwalk/test_fnwalk.c"
run_one derive "$ROOT/tests/derive/test_derive.c"
run_one xref "$ROOT/tests/xref/test_xref.c"
run_one memscan "$ROOT/tests/memscan/test_memscan.c"
run_one mem "$ROOT/tests/mem/test_mem.c"
run_one proc "$ROOT/tests/proc/test_proc.c"
run_one signal "$ROOT/tests/signal/test_signal.c"
run_one signal_extra "$ROOT/tests/signal/test_signal_extra.c"
run_one crash_extra "$ROOT/tests/crash/test_crash_extra.c"

if [ "$fail" -ne 0 ]; then
	echo "arm matrix: FAIL"
	exit 1
fi
echo "arm matrix: PASS"
