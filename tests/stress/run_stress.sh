#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
STAMP=$(date +%Y%m%d-%H%M%S)
OUT="$ROOT/bench/results/$STAMP"
WORK="$ROOT/build/stress"
CC=${CC:-cc}
AR=${AR:-ar}
QUICK=0
SAVE_BASELINE=0
LIB_OVERRIDE=${GPWN_STRESS_LIB:-}
VICTIM_COUNT=${GPWN_STRESS_GEN_COUNT:-2000}

usage() {
	cat <<EOF
usage: $0 [--quick] [--save-baseline] [--lib <libgamepwnage.a>] [--count N]

  --quick          small scale run for smoke validation
  --save-baseline  copy the metrics to bench/baseline.txt
  --lib PATH       use an existing static library instead of rebuilding
  --count N        number of victim functions (default 2000)

environment:
  GPWN_STRESS_SCANS, GPWN_STRESS_DERIVES, GPWN_STRESS_MEMOPS,
  GPWN_STRESS_CALLS, GPWN_STRESS_THREADS, GPWN_STRESS_CORPUS_MB,
  GPWN_STRESS_NFUNCS, GPWN_STRESS_PHASE_TIMEOUT, GPWN_STRESS_TIMEOUT,
  GPWN_STRESS_SOAK, CC, AR
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--quick) QUICK=1; shift ;;
	--save-baseline) SAVE_BASELINE=1; shift ;;
	--lib)
		[ $# -ge 2 ] || { echo "--lib needs a path" >&2; exit 2; }
		LIB_OVERRIDE=$2
		shift 2
		;;
	--count)
		[ $# -ge 2 ] || { echo "--count needs a number" >&2; exit 2; }
		VICTIM_COUNT=$2
		shift 2
		;;
	-h|--help) usage; exit 0 ;;
	*) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
	esac
done

if [ "$QUICK" = 1 ]; then
	: "${GPWN_STRESS_SCANS:=2000}"
	: "${GPWN_STRESS_DERIVES:=500}"
	: "${GPWN_STRESS_MEMOPS:=200000}"
	: "${GPWN_STRESS_CALLS:=10}"
	: "${GPWN_STRESS_CORPUS_MB:=16}"
	export GPWN_STRESS_SCANS GPWN_STRESS_DERIVES GPWN_STRESS_MEMOPS
	export GPWN_STRESS_CALLS GPWN_STRESS_CORPUS_MB
fi

mkdir -p "$OUT" "$WORK/lib" "$WORK/obj"
LOG="$OUT/build.log"
: > "$LOG"

log() {
	printf '%s\n' "$*" | tee -a "$LOG"
}

lib_sources() {
	local srcs="
		src/bknd/backtrace.c
		src/bknd/crash.c
		src/bknd/derive.c
		src/bknd/dynlib.c
		src/bknd/extras.c
		src/bknd/fnwalk.c
		src/bknd/inlinehook.c
		src/bknd/logger.c
		src/bknd/mem.c
		src/bknd/memscan.c
		src/bknd/multihook.c
		src/bknd/nop.c
		src/bknd/plthook.c
		src/bknd/proc.c
		src/bknd/signal_hook.c
		src/bknd/vftable.c
		src/bknd/xref.c
		src/arch/decode_host.c
		src/arch/aarch64/decode_aarch64.c
		src/arch/aarch64/prologue_aarch64.c
		src/arch/arm/decode_arm.c
		src/arch/arm/prologue_arm.c
	"
	case "$(uname -m)" in
	x86_64|amd64|i386|i686)
		srcs="$srcs src/arch/x86/decode_x86.c src/arch/x86/prologue_x86.c src/arch/x86/hook86.c src/arch/x86/reloc_x86.c"
		;;
	aarch64|arm64)
		srcs="$srcs src/arch/aarch64/armhook.c src/arch/aarch64/reloc_aarch64.c src/arch/aarch64/pac.c src/arch/aarch64/pac_xpaci.S"
		;;
	arm*|armv7*)
		srcs="$srcs src/arch/arm/armhook.c src/arch/arm/reloc_arm.c"
		;;
	*)
		echo "unsupported architecture $(uname -m)" >&2
		exit 2
		;;
	esac
	printf '%s\n' $srcs
}

build_library() {
	local lib="$1"
	local objdir="$WORK/obj"
	local srcs
	local f
	local obj
	local objs=()

	srcs=$(lib_sources)
	rm -rf "$objdir"
	mkdir -p "$objdir"
	for f in $srcs; do
		[ -f "$ROOT/$f" ] || { log "missing source $f"; return 1; }
		obj="$objdir/$(printf '%s' "$f" | tr '/' '_' | sed 's/\.S$/.o/;s/\.c$/.o/')"
		log "$CC -O2 -fPIC -pthread -Iinclude/gamepwnage -Iinclude -c $f"
		( cd "$ROOT" && $CC -O2 -fPIC -pthread \
			-Iinclude/gamepwnage -Iinclude -c "$f" -o "$obj" ) >>"$LOG" 2>&1
		objs+=("$obj")
	done
	rm -f "$lib"
	$AR rcs "$lib" "${objs[@]}" >>"$LOG" 2>&1
	[ -f "$lib" ]
}

if [ -n "$LIB_OVERRIDE" ]; then
	LIB=$(cd "$(dirname "$LIB_OVERRIDE")" && pwd)/$(basename "$LIB_OVERRIDE")
	[ -f "$LIB" ] || { echo "library $LIB not found" >&2; exit 2; }
	log "using prebuilt library $LIB"
else
	LIB="$WORK/lib/libgamepwnage.a"
	log "building gamepwnage from current sources"
	build_library "$LIB"
fi

VICTIM_C="$WORK/stress_victim.c"
VICTIM_SO="$WORK/stress_victim.so"
BIN="$WORK/stress_main"

log "generating victim count=$VICTIM_COUNT"
python3 "$ROOT/tests/stress/gen_victim.py" "$VICTIM_C" \
	--count "$VICTIM_COUNT" | tee -a "$LOG"

log "building victim shared object"
$CC -O2 -fPIC -shared -o "$VICTIM_SO" "$VICTIM_C" >>"$LOG" 2>&1

log "building stress_main"
$CC -O2 -std=c11 -Wall -Wextra -I"$ROOT/include/gamepwnage" \
	-I"$ROOT/include" -o "$BIN" "$ROOT/tests/stress/stress_main.c" \
	"$LIB" -pthread -ldl >>"$LOG" 2>&1

{
	echo "date=$(date -Is)"
	echo "root=$ROOT"
	echo "git_head=$(cd "$ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)"
	echo "git_branch=$(cd "$ROOT" && git branch --show-current 2>/dev/null || echo unknown)"
	echo "uname=$(uname -a)"
	echo "cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //')"
	echo "nproc=$(nproc 2>/dev/null || echo unknown)"
	echo "cc=$($CC --version 2>/dev/null | head -1)"
	echo "library=$LIB"
	echo "library_sha256=$(sha256sum "$LIB" | cut -d' ' -f1)"
	echo "victim=$VICTIM_SO"
	echo "victim_sha256=$(sha256sum "$VICTIM_SO" | cut -d' ' -f1)"
	echo "victim_count=$VICTIM_COUNT"
	echo "quick=$QUICK"
	echo "scans=${GPWN_STRESS_SCANS:-10000}"
	echo "derives=${GPWN_STRESS_DERIVES:-10000}"
	echo "memops=${GPWN_STRESS_MEMOPS:-1000000}"
	echo "calls=${GPWN_STRESS_CALLS:-100}"
	echo "threads=${GPWN_STRESS_THREADS:-8}"
	echo "corpus_mb=${GPWN_STRESS_CORPUS_MB:-64}"
	echo "phase_timeout=${GPWN_STRESS_PHASE_TIMEOUT:-300}"
} > "$OUT/env.txt"

TIMEOUT=${GPWN_STRESS_TIMEOUT:-0}
log "running stress harness"
set +e
if [ "$TIMEOUT" -gt 0 ] 2>/dev/null; then
	timeout "$TIMEOUT" "$BIN" "$LIB" "$VICTIM_SO" --nfuncs "$VICTIM_COUNT" \
		>"$OUT/metrics.txt" 2>"$OUT/stderr.txt"
else
	"$BIN" "$LIB" "$VICTIM_SO" --nfuncs "$VICTIM_COUNT" \
		>"$OUT/metrics.txt" 2>"$OUT/stderr.txt"
fi
RC=$?
set -e
echo "$RC" > "$OUT/exit_code"
cat "$OUT/metrics.txt"
if [ -s "$OUT/stderr.txt" ]; then
	cat "$OUT/stderr.txt" >&2
fi

if [ "$SAVE_BASELINE" = 1 ]; then
	cp "$OUT/metrics.txt" "$ROOT/bench/baseline.txt"
	log "saved baseline to bench/baseline.txt"
fi

if grep -q '^METRIC ' "$ROOT/bench/baseline.txt" 2>/dev/null; then
	python3 "$ROOT/scripts/stress/compare.py" "$ROOT/bench/baseline.txt" \
		"$OUT/metrics.txt" | tee "$OUT/compare.txt"
else
	log "no METRIC baseline yet; run with --save-baseline to create one"
fi

log "results: $OUT"
log "exit code: $RC"
exit "$RC"
