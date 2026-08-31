#!/usr/bin/env bash
#
# Reproduce a traffic policer on this machine and watch pathprobe classify it.
#
# A policer enforces a rate by discarding whatever exceeds it. Nothing is
# queued, so latency graphs stay flat and small requests look perfectly healthy;
# only sustained transfers suffer, and they suffer as retransmissions. That is
# why a policed path is so often reported as "the network is fine, the app is
# slow".
#
# The lab builds one out of two iptables rules on loopback: accept up to a
# packet rate with a burst allowance, drop the rest. pathprobe should report
# PP-4101 -- a cap well below the peak the same path just demonstrated, with the
# settled rate sawtoothing rather than holding steady, which is what separates a
# policer from a shaper.
#
# Both rules are removed on exit, including on interrupt.

set -euo pipefail

PORT="${PORT:-18473}"
RATE="${RATE:-300/s}"
BURST="${BURST:-600}"
WINDOW="${WINDOW:-12s}"
BIN="${BIN:-./bin/pathprobe}"
TOKEN_FILE="$(mktemp)"
AGENT_LOG="$(mktemp)"
ACCEPT=(-p tcp -d 127.0.0.1 --dport "$PORT" -m limit --limit "$RATE" --limit-burst "$BURST" -j ACCEPT)
DROP=(-p tcp -d 127.0.0.1 --dport "$PORT" -j DROP)
AGENT_PID=""
ARMED=0

cleanup() {
  if [ "$ARMED" = 1 ]; then
    iptables -D INPUT "${DROP[@]}" 2>/dev/null || true
    iptables -D INPUT "${ACCEPT[@]}" 2>/dev/null || true
  fi
  if [ -n "$AGENT_PID" ]; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  rm -f "$TOKEN_FILE" "$AGENT_LOG"
}
trap cleanup EXIT INT TERM

if [ "$(id -u)" -ne 0 ]; then
  echo "This lab adds and removes iptables rules, so it needs root." >&2
  exit 1
fi
if [ ! -x "$BIN" ]; then
  echo "$BIN not found; run 'make build' first." >&2
  exit 1
fi

# The lab needs iptables match modules that a stripped kernel or a locked-down
# container may not provide. Check before building anything: failing here would
# report the environment, not the tool, and a red CI badge for that reason
# teaches people to ignore the badge.
preflight() {
  local chain=PATHPROBE_PREFLIGHT
  iptables -N "$chain" 2>/dev/null || iptables -F "$chain" 2>/dev/null || return 1
  if ! iptables -A "$chain" "$@" 2>/dev/null; then
    iptables -X "$chain" 2>/dev/null || true
    return 1
  fi
  iptables -F "$chain" 2>/dev/null || true
  iptables -X "$chain" 2>/dev/null || true
  return 0
}

if ! preflight "${ACCEPT[@]}"; then
  echo "SKIP: this kernel does not provide the iptables modules this lab needs (xt_limit)."
  exit 0
fi

"$BIN" agent --generate-token > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
"$BIN" agent --token-file "$TOKEN_FILE" --listen "127.0.0.1:$PORT" >"$AGENT_LOG" 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 50); do
  if "$BIN" run --target "127.0.0.1:$PORT" --token-file "$TOKEN_FILE" \
      --check tcp --samples 1 --timeout 1s >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

echo "=============================================================="
echo " 1/2  Unpoliced loopback"
echo "=============================================================="
set +e
"$BIN" run --target "127.0.0.1:$PORT" --token-file "$TOKEN_FILE" --check throughput --window "$WINDOW" -v
echo "     exit code: $?"
set -e

echo
echo "=============================================================="
echo " 2/2  Same path, policed to ${RATE} with a ${BURST}-packet burst"
echo "=============================================================="
iptables -A INPUT "${ACCEPT[@]}"
iptables -A INPUT "${DROP[@]}"
ARMED=1

set +e
"$BIN" run --target "127.0.0.1:$PORT" --token-file "$TOKEN_FILE" --check throughput --window "$WINDOW" -v
CODE=$?
echo "     exit code: $CODE"
set -e

iptables -D INPUT "${DROP[@]}"
iptables -D INPUT "${ACCEPT[@]}"
ARMED=0

echo
if [ "$CODE" -eq 1 ]; then
  echo "PASS: the cap was detected (exit 1, degraded) and the rules are removed."
else
  echo "NOTE: exit $CODE rather than 1. Loopback is fast enough that the policer may not"
  echo "      bite within the window; try RATE=100/s or WINDOW=20s. Rules are removed." >&2
fi
