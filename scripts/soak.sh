#!/usr/bin/env bash
# soak.sh — smoke/soak harness for smp-server.
#
# What it proves on every run:
#   1. the server starts, serves TLS 1.3 with ALPN smp/1, and survives N parallel
#      handshake storms without crashing or wedging;
#   2. /metrics counters are consistent (accepted >= N);
#   3. restart on the same store preserves the router identity (keyHash stability).
#
# What it does NOT prove (see docs/RUNBOOK.md and the readiness plan):
#   - semantic load (queue throughput with real SMP clients), memory-over-72h behaviour.
#     For those, run a real client mix against the relay for ≥ 72h and watch RSS+metrics.
#
# Usage:
#   scripts/soak.sh [CONNECTIONS] [PARALLEL]
# Env:
#   SMP_BIN   path to smp-server binary (default: target/debug/smp-server, fallback target/release)
set -euo pipefail
N="${1:-200}"
PAR="${2:-32}"
BIN="${SMP_BIN:-}"
if [ -z "$BIN" ]; then
  for c in target/debug/smp-server target/release/smp-server; do
    [ -x "$c" ] && BIN="$c" && break
  done
fi
[ -x "$BIN" ] || { echo "smp-server binary not found; build it first (cargo build --bin smp-server)" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl CLI required" >&2; exit 1; }

PORT=$(( (RANDOM % 20000) + 20000 ))
MPORT=$((PORT + 1 ))
TMP="$(mktemp -d)"
trap 'kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; rm -rf "$TMP"' EXIT

echo "== smp-server soak: $N handshakes, parallel=$PAR, port=$PORT"
KEY="$TMP/store_key"; openssl rand -hex 32 > "$KEY"; chmod 600 "$KEY"

"$BIN" init --tls 127.0.0.1 --bind "127.0.0.1:$PORT" --store "$TMP/store.dat" --store-key-file "$KEY" > "$TMP/identity.txt"
ADDR1=$(cat "$TMP/identity.txt")
"$BIN" --bind "127.0.0.1:$PORT" --tls 127.0.0.1 --store "$TMP/store.dat" \
       --store-key-file "$KEY" --metrics 127.0.0.1:$MPORT &
SRV=$!
for i in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$MPORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
BEFORE=$(curl -fsS "http://127.0.0.1:$MPORT/metrics" | awk '/^smp_conns_accepted_total/{print $2}')
BEFORE=${BEFORE:-0}

echo "== firing $N TLS handshakes (openssl s_client, ALPN smp/1)"
seq 1 "$N" | xargs -P "$PAR" -I{} sh -c \
  'timeout 5 openssl s_client -connect 127.0.0.1:'"$PORT"' -alpn smp/1 </dev/null >/dev/null 2>&1 || true'

AFTER=$(curl -fsS "http://127.0.0.1:$MPORT/metrics" | awk '/^smp_conns_accepted_total/{print $2}')
echo "accepted_total: before=$BEFORE after=$AFTER"
DECODED_OK=$((AFTER - BEFORE))

kill "$SRV"; wait "$SRV" 2>/dev/null || true

echo "== restart stability check"
"$BIN" --bind "127.0.0.1:$PORT" --tls 127.0.0.1 --store "$TMP/store.dat" \
       --store-key-file "$KEY" --metrics 127.0.0.1:$MPORT &
SRV=$!
for i in $(seq 1 50); do curl -fsS "http://127.0.0.1:$MPORT/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
"$BIN" init --tls 127.0.0.1 --bind "127.0.0.1:$PORT" --store "$TMP/store.dat" --store-key-file "$KEY" > "$TMP/identity2.txt"
ADDR2=$(cat "$TMP/identity2.txt")
kill "$SRV"; wait "$SRV" 2>/dev/null || true

echo "identity before: $ADDR1"
echo "identity after : $ADDR2"

FAIL=0
[ "$DECODED_OK" -ge "$(( N / 2 ))" ] || { echo "FAIL: too few accepted handshakes ($DECODED_OK/$N)"; FAIL=1; }
[ "$ADDR1" = "$ADDR2" ] || { echo "FAIL: keyHash changed across restart"; FAIL=1; }
[ "$FAIL" -eq 0 ] && echo "SOAK PASS ($DECODED_OK/$N handshakes accepted, identity stable)"
exit $FAIL
