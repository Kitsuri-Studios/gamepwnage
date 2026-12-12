#!/usr/bin/env bash
# qemu-user crossarches when toolchain/qemu exist
# usage: run_matrix.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
code=0
jobs="$(nproc 2>/dev/null || echo 4)"
mkdir -p "$root/build"
list="$root/build/gpwn-matrix.list"
: > "$list"

need() {
	command -v "$1" >/dev/null 2>&1
}

note_suite() {
	printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$list"
}

run_suite() {
	local name="$1"
	local dir="$2"
	shift 2
	local junit="$dir/gpwn-junit.xml"
	local stats="$dir/gpwn_derive_stats.txt"
	echo "== configure $name =="
	if ! cmake -S "$root" -B "$dir" -DGAMEPWNAGE_TESTING=ON "$@"; then
		echo "SKIP $name (configure failed)"
		note_suite "$name" "SKIP" "" ""
		return 0
	fi
	echo "== build $name =="
	if ! cmake --build "$dir" -j"$jobs"; then
		echo "SUITE $name BUILD FAILED"
		note_suite "$name" "BUILD" "" ""
		code=1
		return 0
	fi
	echo "== ctest $name =="
	: > "$stats"
	export GPWN_STAT_FILE="$stats"
	if ! ctest --test-dir "$dir" --output-on-failure --output-junit "$junit"; then
		echo "SUITE $name FAILED"
		note_suite "$name" "FAIL" "$junit" "$stats"
		code=1
	else
		echo "SUITE $name PASSED"
		note_suite "$name" "PASS" "$junit" "$stats"
	fi
}

run_suite host "$root/build/host"

if need aarch64-linux-gnu-gcc && { need qemu-aarch64-static || need qemu-aarch64; }; then
	run_suite aarch64 "$root/build/aarch64" \
		-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/aarch64-linux-gnu.cmake"
else
	echo "SKIP aarch64 (no toolchain/qemu)"
	note_suite aarch64 "SKIP" "" ""
fi

if { need arm-linux-gnueabihf-gcc || need arm-none-linux-gnueabihf-gcc; } \
	&& { need qemu-arm-static || need qemu-arm; }; then
	run_suite arm "$root/build/arm" \
		-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/arm-linux-gnueabihf.cmake"
else
	echo "SKIP arm (no toolchain/qemu)"
	note_suite arm "SKIP" "" ""
fi

if need x86_64-linux-gnu-gcc && { need qemu-x86_64-static || need qemu-x86_64; }; then
	host_arch="$(uname -m 2>/dev/null || echo unknown)"
	if [[ "$host_arch" != "x86_64" && "$host_arch" != "amd64" ]]; then
		run_suite x86_64 "$root/build/x86_64" \
			-DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/x86_64-linux-gnu.cmake"
	else
		echo "SKIP x86_64 cross (already host)"
		note_suite x86_64 "SKIP" "" ""
	fi
else
	echo "SKIP x86_64 (no toolchain/qemu)"
	note_suite x86_64 "SKIP" "" ""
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
	note_suite i686 "SKIP" "" ""
fi

if ! command -v python3 >/dev/null 2>&1; then
	echo "WARN: python3 missing; skip final stats table"
	exit "$code"
fi

python3 - "$list" "$code" << 'PY'
import sys, os, xml.etree.ElementTree as ET

list_path, code_s = sys.argv[1], sys.argv[2]
rows = []
if os.path.isfile(list_path):
    for line in open(list_path):
        parts = line.rstrip("\n").split("\t")
        while len(parts) < 4:
            parts.append("")
        rows.append(parts)

suites = []
by_test = {}
order = []
derive_stats = {}

for name, status, junit, stats in rows:
    passed = failed = 0
    if junit and os.path.isfile(junit):
        root = ET.parse(junit).getroot()
        for c in root.findall(".//testcase"):
            tname = c.get("name") or "?"
            if tname not in by_test:
                by_test[tname] = {}
                order.append(tname)
            bad = c.find("failure") is not None or c.find("error") is not None
            if c.get("status") == "notrun":
                mark = "SKIP"
            else:
                mark = "FAIL" if bad else "PASS"
                if bad:
                    failed += 1
                else:
                    passed += 1
            by_test[tname][name] = (c.get("time") or "0", mark)
    suites.append((name, status, passed, failed))
    hunts = []
    unit = None
    if stats and os.path.isfile(stats):
        for line in open(stats):
            p = line.split()
            if len(p) >= 2 and p[0] == "unit":
                unit = p[1]
            elif len(p) >= 7 and p[0] == "hunt":
                hunts.append(p[1:])
    derive_stats[name] = (unit, hunts)

archs = [s[0] for s in suites]
w = 24

def fmt_us(us):
    """raw microseconds -> human unit."""
    if us is None or us == "" or us == "-":
        return "-"
    try:
        v = float(us)
    except ValueError:
        return str(us)
    if v < 0:
        return "-"
    if v < 1000.0:
        return f"{v:.0f} µs" if v == int(v) else f"{v:.1f} µs"
    if v < 1_000_000.0:
        return f"{v / 1000.0:.2f} ms"
    return f"{v / 1_000_000.0:.3f} s"

def fmt_sec(sec):
    """ctest seconds -> human unit."""
    if sec is None or sec == "" or sec == "-":
        return "-"
    try:
        v = float(sec)
    except ValueError:
        return str(sec)
    if v < 0:
        return "-"
    return fmt_us(v * 1_000_000.0)

def cell(pair):
    if not pair:
        return f"{'-':>14}"
    sec, mark = pair
    tag = "P" if mark == "PASS" else ("F" if mark == "FAIL" else "S")
    return f"{fmt_sec(sec):>10} {tag}"

print()
print(" gamepwnage -- Cross Platform Game Hacking API(s)")
print(" Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.")
print()
print(' "gamepwnage" is released under the New BSD license (see LICENSE.txt).')
print(" Go to the project home page for more info:")
print(" https://github.com/Kitsuri-Studios/gamepwnage")
print()
print("all tests")
hdr = f"{'test':<{w}}" + "".join(f"{a:>14}" for a in archs)
print(hdr)
print("-" * len(hdr))
for tname in order:
    line = f"{tname:<{w}}"
    for a in archs:
        line += f"{cell(by_test[tname].get(a)):>14}"
    print(line)

print()
print("derive")
dh = f"{'arch':<10}{'unit':>12}{'derive':>12}{'hunt':>12}"
print(dh)
print("-" * len(dh))
for name, status, passed, failed in suites:
    unit, hunts = derive_stats.get(name, (None, []))
    dsec = hsec = "-"
    if name in by_test.get("gpwn_test_derive", {}):
        dsec = by_test["gpwn_test_derive"][name][0]
    if name in by_test.get("gpwn_test_derive_hunt", {}):
        hsec = by_test["gpwn_test_derive_hunt"][name][0]
    print(f"{name:<10}{fmt_us(unit):>12}{fmt_sec(dsec):>12}{fmt_sec(hsec):>12}")

print()
print("derive hunt")
hh = f"{'arch':<10}{'tag':<12}{'maze':>12}{'search':>12}{'nodes':>8}{'soft':>8}{'wall':>12}"
print(hh)
print("-" * len(hh))
any_hunt = False
for name, status, passed, failed in suites:
    unit, hunts = derive_stats.get(name, (None, []))
    for h in hunts:
        any_hunt = True
        tag, maze, search, nodes, soft, wall = h[:6]
        print(f"{name:<10}{tag:<12}{fmt_us(maze):>12}{fmt_us(search):>12}"
              f"{nodes if nodes != '-1' else '-':>8}{soft:>8}{fmt_us(wall):>12}")
if not any_hunt:
    print("(no hunt rows)")

print()
print("result")
total_p = total_f = 0
rh = f"{'arch':<10}{'status':<10}{'passed':>8}{'failed':>8}"
print(rh)
print("-" * len(rh))
for name, status, passed, failed in suites:
    total_p += passed
    total_f += failed
    print(f"{name:<10}{status:<10}{passed:>8}{failed:>8}")
overall = "PASSED" if code_s == "0" and total_f == 0 else "FAILED"
print("-" * len(rh))
print(f"{'ALL':<10}{overall:<10}{total_p:>8}{total_f:>8}")
sys.exit(0)
PY

exit "$code"
