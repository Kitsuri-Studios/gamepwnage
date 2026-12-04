#!/usr/bin/env bash
# qemu-user crossarches when toolchain/qemu exist
# usage: run_matrix.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
code=0
jobs="$(nproc 2>/dev/null || echo 4)"

need() {
	command -v "$1" >/dev/null 2>&1
}

run_suite() {
	local name="$1"
	local dir="$2"
	shift 2
	echo "== configure $name =="
	if ! cmake -S "$root" -B "$dir" -DGAMEPWNAGE_TESTING=ON "$@"; then
		echo "SKIP $name (configure failed)"
		return 0
	fi
	echo "== build $name =="
	if ! cmake --build "$dir" -j"$jobs"; then
		echo "SUITE $name BUILD FAILED"
		code=1
		return 0
	fi
	echo "== ctest $name =="
	if ! ctest --test-dir "$dir" --output-on-failure; then
		echo "SUITE $name FAILED"
		code=1
	else
		echo "SUITE $name PASSED"
	fi
}

run_suite host "$root/build/host"

if need aarch64-linux-gnu-gcc && { need qemu-aarch64-static || need qemu-aarch64; }; then
	run_suite aarch64 "$root/build/aarch64" \
		-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/aarch64-linux-gnu.cmake"
else
	echo "SKIP aarch64 (no toolchain/qemu)"
fi

if { need arm-linux-gnueabihf-gcc || need arm-none-linux-gnueabihf-gcc; } \
	&& { need qemu-arm-static || need qemu-arm; }; then
	run_suite arm "$root/build/arm" \
		-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/arm-linux-gnueabihf.cmake"
else
	echo "SKIP arm (no toolchain/qemu)"
fi

if need x86_64-linux-gnu-gcc && { need qemu-x86_64-static || need qemu-x86_64; }; then
	host_arch="$(uname -m 2>/dev/null || echo unknown)"
	if [[ "$host_arch" != "x86_64" && "$host_arch" != "amd64" ]]; then
		run_suite x86_64 "$root/build/x86_64" \
			-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/x86_64-linux-gnu.cmake"
	else
		echo "SKIP x86_64 cross (already host)"
	fi
else
	echo "SKIP x86_64 (no toolchain/qemu)"
fi

i686_ok=0
if need qemu-i386-static || need qemu-i386; then
	if need i686-linux-gnu-gcc || need i686-pc-linux-gnu-gcc; then
		i686_ok=1
	elif need gcc && echo 'int main(void){return 0;}' | gcc -m32 -x c - -o /tmp/gpwn_i686_probe.$$ >/dev/null 2>&1; then
		rm -f /tmp/gpwn_i686_probe.$$
		i686_ok=1
	fi
	rm -f /tmp/gpwn_i686_probe.$$
fi
if [[ "$i686_ok" -eq 1 ]]; then
	run_suite i686 "$root/build/i686" \
		-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/i686-linux-gnu.cmake"
else
	echo "SKIP i686 (need i686-*-gcc or gcc -m32 + lib32, plus qemu-i386)"
fi

exit "$code"
