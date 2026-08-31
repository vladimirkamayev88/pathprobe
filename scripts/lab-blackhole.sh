#!/usr/bin/env bash
#
# Reproduce a path-MTU blackhole on this machine and watch pathprobe find it.
#
# A blackhole is a path that silently discards packets above some size and sends
# no ICMP back, so the kernel never learns and keeps sending packets into a hole.
# Small flows work, handshakes work, and anything that fills a segment stalls
# forever. It is the failure people describe as "it connects and then hangs".
#
# The lab builds one out of a single iptables rule on loopback: datagrams at or
# above a chosen size are dropped on input, and nothing reports the loss. Then
# it runs the check twice -- once with the rule, once without -- so the two
# outputs can be read side by side.
#
# Everything is confined to loopback and one rule, removed on exit including on
# interrupt.

set -euo pipefail

PORT="${PORT:-18471}"
LIMIT="${LIMIT:-1200}"     # IP packets of this size and above are discarded
BIN="${BIN:-./bin/pathprobe}"
TOKEN_FILE="$(mktemp)"
AGENT_LOG="$(mktemp)"
RULE=(-p udp -d 127.0.0.1 --dport "$PORT" -m length --length "${LIMIT}:65535" -j DROP)
AGENT_PID=""
RULE_ADDED=0

cleanup() {
  if [ "$RULE_ADDED" = 1 ]; then
    iptables -D INPUT "${RULE[@]}" 2>/dev/null || true
  fi
  if [ -n "$AGENT_PID" ]; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  rm -f "$TOKEN_FILE" "$AGENT_LOG"
}
trap cleanup EXIT INT TERM

if [ "$(id -u)" -ne 0 ]; then
  echo "This lab adds and removes one iptables rule, so it needs root." >&2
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

if ! preflight "${RULE[@]}"; then
  echo "SKIP: this kernel does not provide the iptables modules this lab needs (xt_length)."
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
echo " 1/2  Healthy loopback: nothing is dropping anything"
echo "=============================================================="
set +e
"$BIN" run --target "127.0.0.1:$PORT" --token-file "$TOKEN_FILE" --check mtu -v
echo "     exit code: $?"
set -e

echo
echo "=============================================================="
echo " 2/2  Same path, one rule: IP packets >= ${LIMIT}B dropped in silence"
echo "=============================================================="
iptables -A INPUT "${RULE[@]}"
RULE_ADDED=1

set +e
"$BIN" run --target "127.0.0.1:$PORT" --token-file "$TOKEN_FILE" --check mtu -v
CODE=$?
echo "     exit code: $CODE"
set -e

iptables -D INPUT "${RULE[@]}"
RULE_ADDED=0

echo
if [ "$CODE" -eq 2 ]; then
  echo "PASS: the blackhole was detected (exit 2, impaired) and the rule is removed."
else
  echo "UNEXPECTED: exit $CODE, wanted 2. The rule has been removed; check the output above." >&2
  exit 1
fi
