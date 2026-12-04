#!/usr/bin/env bash

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

ARCH="${1:-aarch64}"
MODE="${2:-interactive}"   # interactive | batch
WHICH="${3:-hook}"         # hook | hard | both
PORT="${LLDB_PORT:-1234}"

case "$ARCH" in
  aarch64)
    BUILD="$ROOT/build-qemu-aarch64"
    QEMU=(qemu-aarch64-static)
    [[ -d /usr/aarch64-linux-gnu ]] && QEMU+=(-L /usr/aarch64-linux-gnu)
    LLDB_ARCH=aarch64
    ;;
  arm)
    BUILD="$ROOT/build-qemu-arm"
    QEMU=(qemu-arm-static)
    if [[ -d /usr/arm-none-linux-gnueabihf/libc ]]; then
      QEMU+=(-L /usr/arm-none-linux-gnueabihf/libc)
    elif [[ -d /usr/arm-linux-gnueabihf ]]; then
      QEMU+=(-L /usr/arm-linux-gnueabihf)
    fi
    LLDB_ARCH=arm
    ;;
  *)
    echo "usage: $0 [aarch64|arm] [interactive|batch] [hook|hard|both]"; exit 1
    ;;
esac

bins=()
case "$WHICH" in
  hook) bins+=("$BUILD/tests/gpwn_test_hook") ;;
  hard) bins+=("$BUILD/tests/gpwn_test_hard") ;;
  both)
    bins+=("$BUILD/tests/gpwn_test_hook")
    bins+=("$BUILD/tests/gpwn_test_hard")
    ;;
  *) echo "bad which: $WHICH"; exit 1 ;;
esac

for b in "${bins[@]}"; do
  if [[ ! -x "$b" ]]; then
    echo "missing $b; run ./scripts/qemu-test.sh $ARCH first"
    exit 1
  fi
done

pick_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$p\$"; do
    p=$((p + 1))
  done
  echo "$p"
}

run_batch_one() {
  local BIN="$1"
  local P
  P="$(pick_port "$PORT")"
  echo "== lldb batch $ARCH :$P =="
  echo "  binary: $BIN"

  "${QEMU[@]}" -g "$P" "$BIN" >/tmp/gpwn-qemu-lldb-out.$$ 2>/tmp/gpwn-qemu-lldb-err.$$ &
  local QPID=$!
  cleanup() {
    kill "$QPID" 2>/dev/null || true
    wait "$QPID" 2>/dev/null || true
    rm -f /tmp/gpwn-qemu-lldb-out.$$ /tmp/gpwn-qemu-lldb-err.$$ /tmp/gpwn-lldb-cmd.$$
  }
  trap cleanup EXIT

  # wait stub
  for _ in $(seq 1 50); do
    if ss -ltn 2>/dev/null | grep -q ":$P "; then
      break
    fi
    sleep 0.05
  done

  cat > /tmp/gpwn-lldb-cmd.$$ <<LLDB
settings set auto-confirm true
settings set plugin.process.gdb-remote.packet-timeout 10
settings set target.default-arch $LLDB_ARCH
target create "$BIN"
gdb-remote 127.0.0.1:$P
breakpoint set --name main
continue
# stepped into main so resume to exit
continue
process status
quit
LLDB

  set +e
  lldb -b -s /tmp/gpwn-lldb-cmd.$$ >/tmp/gpwn-lldb-log.$$ 2>&1
  local LRC=$?
  set -e


  wait "$QPID" 2>/dev/null
  local QRC=$?
  trap - EXIT

  echo "---- program stdout ----"
  cat /tmp/gpwn-qemu-lldb-out.$$ 2>/dev/null || true
  echo "---- lldb tail ----"
  tail -n 40 /tmp/gpwn-lldb-log.$$ || true

  if ! grep -q "ALL OK\|ALL HARD OK" /tmp/gpwn-qemu-lldb-out.$$; then
    echo "FAIL: no ALL OK in program output (qemu rc=$QRC lldb rc=$LRC)"
    echo "---- qemu stderr ----"
    cat /tmp/gpwn-qemu-lldb-err.$$ 2>/dev/null || true
    rm -f /tmp/gpwn-qemu-lldb-out.$$ /tmp/gpwn-qemu-lldb-err.$$ /tmp/gpwn-lldb-cmd.$$ /tmp/gpwn-lldb-log.$$
    return 1
  fi
  echo "OK  lldb-batch $(basename "$BIN")"
  rm -f /tmp/gpwn-qemu-lldb-out.$$ /tmp/gpwn-qemu-lldb-err.$$ /tmp/gpwn-lldb-cmd.$$ /tmp/gpwn-lldb-log.$$
  return 0
}

if [[ "$MODE" == "batch" ]]; then
  rc=0
  for b in "${bins[@]}"; do
    run_batch_one "$b" || rc=1
  done
  exit "$rc"
fi

# interactive: first bin only
BIN="${bins[0]}"
P="$(pick_port "$PORT")"
echo "== qemu gdbstub $ARCH :$P =="
echo "  binary: $BIN"
echo "  in lldb:"
echo "    (lldb) settings set target.default-arch $LLDB_ARCH"
echo "    (lldb) target create $BIN"
echo "    (lldb) gdb-remote 127.0.0.1:$P"
echo "    (lldb) b main"
echo "    (lldb) c"
echo ""
exec "${QEMU[@]}" -g "$P" "$BIN"
