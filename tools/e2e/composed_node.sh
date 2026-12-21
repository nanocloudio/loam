#!/usr/bin/env bash
# Composed-node gate: a public surface sitting on the replicated plane.
#
# Load enters as bind requests at the namespace surface, which proposes
# each one through the metadata plane rather than applying it; the
# commit comes back and only then does the surface answer its caller.
# Both halves are covered on their own — the surface by host tests, the
# plane by the load gate — and neither covers the join.
#
# A probe also writes through the `storage.namespace` contract, the way
# a module beside the router does, and has to read its writes back.
#
# The graph then runs again over what the first run left. The router
# keeps no log of its own, so what it knows the second time came from the
# group's: the last image its first run wrote, and the commits after it.
#
# Two properties are gated, and they are different claims:
#
#   plane:   proposed == committed + aborted
#   surface: emitted  == acknowledged + refused
#
# The first is the same conservation the load gate makes: a record the
# plane accepts is resolved or refused, never dropped. The second is
# the one only a composition can make — every request that entered the
# surface received exactly one answer. A surface that proposes and then
# loses track of what it proposed satisfies the first and fails the
# second, and its caller waits forever on a reply that will not come.
#
# Offered load beyond the surface's binding capacity (256 slots in a
# module build, the probe's few among them) is expected to come back as refusals: the plane commits
# the proposal, the arena has no room for it, and the surface says so.
# That is the behaviour to want under overload, and conservation is
# what makes it trustworthy — refusing is only correct if the caller is
# told. Run it above capacity deliberately to exercise that path; the
# default stays under it so the gate also proves binds land.
#
# This gate also stands in for something no host test can reach: a
# module can pass every host test and fault on its first record once
# loaded as a module, when position-dependent code leaves an address
# the linker resolved for a different mapping. Only a real graph runs
# a module the way a module is run.
#
# Usage: tools/e2e/composed_node.sh [total] [inject_period_ms] [batch]
set -euo pipefail
cd "$(dirname "$0")/../.."
. tools/e2e/graph_run.sh

TOTAL="${1:-200}"
INJECT_PERIOD="${2:-8}"
BATCH="${3:-1}"
RUN_SECONDS="${RUN_SECONDS:-120}"

GRAPH="examples/linux/composed_node.yaml"
RENDERED="target/loam_composed_node.yaml"
PROPOSER_WAL="target/loam-composed-node-proposer.wal"
LOG="target/loam_composed_node.log"

mkdir -p target

# A run must start from an empty substrate. Replayed entries would
# re-apply every binding, and the fresh requests would then come back
# as duplicates — a graph in perfect health reporting total refusal.
rm -rf wal raft "$PROPOSER_WAL" "$LOG"

PORT=$(free_port)
sed -e "s|      total: .*|      total: $TOTAL|" \
    -e "s|      inject_period_ms: .*|      inject_period_ms: $INJECT_PERIOD|" \
    -e "s|      batch_per_step: .*|      batch_per_step: $BATCH|" \
    -e "s|wal_path: .*|wal_path: \"$PROPOSER_WAL\"|" \
    -e "s|listen_port: .*|listen_port: $PORT|" \
    "$GRAPH" > "$RENDERED"

echo "[composed] offering $TOTAL bind requests at the namespace surface"
echo "[composed] (batch $BATCH every $INJECT_PERIOD ms)"

hex() { printf '%d' "0x${1:-0}"; }
# No match is a normal state, not an error: the poll loop runs before
# the graph has logged anything. Under `set -e` + `pipefail` an
# unguarded grep here aborts the script at the first poll, killing the
# gate before it can reach the branch that reports why — which is how a
# config error reads as a gate that printed one line and stopped.
last_lg() { grep -o '\[loam-lg\][^"]*' "$LOG" 2>/dev/null | tail -1 || true; }
last_tp() { grep -o '\[loam-tp\][^"]*' "$LOG" 2>/dev/null | tail -1 || true; }
last_ns() { grep -o '\[ns\] p=[^"]*' "$1" 2>/dev/null | tail -1 || true; }
last_mp() { grep -o '\[loam-mp\][^"]*' "$LOG" 2>/dev/null | tail -1 || true; }

timeout "$RUN_SECONDS" fluxor run "$RENDERED" > "$LOG" 2>&1 &
runner=$!
# `fluxor run` spawns `fluxor-linux` as a child whose argv is the
# compiled config, not the YAML. Killing only the wrapper leaves that
# child stepping a graph and competing with whatever runs next.
reap() { reap_graph "loam_composed_node" "$runner"; }
trap reap EXIT

stalled=0
settled=""
deadline=$((SECONDS + RUN_SECONDS))
while [ "$SECONDS" -lt "$deadline" ]; do
  sleep 2
  lg=$(last_lg); tp=$(last_tp)
  [ -n "$lg" ] && [ -n "$tp" ] || continue
  e=$(hex "$(sed -n 's/.*E=\([0-9a-f]*\).*/\1/p' <<<"$lg")")
  c=$(hex "$(sed -n 's/.*C=\([0-9a-f]*\).*/\1/p' <<<"$tp")")
  a=$(hex "$(sed -n 's/.*A=\([0-9a-f]*\).*/\1/p' <<<"$tp")")
  if [ "$e" -ge "$TOTAL" ] && [ $((c + a)) -ge "$e" ] \
    && grep -q '\[ns_e2e\] \(PASS\|FAIL\)' "$LOG"; then
    # Settled. The plane reports on a beat of its own, so its last line
    # is of this state only once another has followed.
    beats=$(grep -c '\[loam-mp\]' "$LOG" || true)
    [ -n "$settled" ] || settled=$beats
    [ "$beats" -gt "$settled" ] && break
  fi
  kill -0 "$runner" 2>/dev/null || break
  if graph_stalled "$LOG"; then
    stalled=1
    break
  fi
done
reap
trap - EXIT

reason=$(graph_fault_reason "$LOG")
if [ -n "$reason" ]; then
  echo "[composed] FAILED: $reason — see $LOG" >&2
  exit 1
fi

lg=$(last_lg); tp=$(last_tp); mp=$(last_mp)
if [ -z "$lg" ] || [ -z "$tp" ] || [ -z "$mp" ]; then
  echo "[composed] FAILED: the graph produced no reports — see $LOG" >&2
  tail -20 "$LOG" >&2
  exit 1
fi

emitted=$(hex "$(sed -n 's/.*E=\([0-9a-f]*\).*/\1/p' <<<"$lg")")
acked=$(hex "$(sed -n 's/.*C=\([0-9a-f]*\).*/\1/p' <<<"$tp")")
refused=$(hex "$(sed -n 's/.*A=\([0-9a-f]*\).*/\1/p' <<<"$tp")")
proposed=$(hex "$(sed -n 's/.* p=\([0-9a-f]*\).*/\1/p' <<<"$mp")")
committed=$(hex "$(sed -n 's/.* c=\([0-9a-f]*\).*/\1/p' <<<"$mp")")
aborted=$(hex "$(sed -n 's/.* a=\([0-9a-f]*\).*/\1/p' <<<"$mp")")

echo "[composed] surface: emitted=$emitted acknowledged=$acked refused=$refused"
echo "[composed] plane:   proposed=$proposed committed=$committed aborted=$aborted"

fail=0
# Said first, because it changes what every number below means: they are
# a snapshot of the moment the graph stopped, not of a settled run.
if [ "$stalled" -ne 0 ]; then
  echo "[composed] FAILED: the graph stopped producing output; the counts" >&2
  echo "[composed]   below are from before it stopped, not from a settled run" >&2
  fail=1
fi
if [ "$emitted" -eq 0 ]; then
  echo "[composed] FAILED: nothing was emitted in ${RUN_SECONDS}s" >&2
  fail=1
fi
if [ "$proposed" -eq 0 ]; then
  echo "[composed] FAILED: the surface acknowledged without proposing — it" >&2
  echo "[composed]   applied locally, which is the bug this graph exists to catch" >&2
  fail=1
fi
if [ "$committed" -eq 0 ]; then
  echo "[composed] FAILED: nothing committed; the plane refused everything" >&2
  fail=1
fi
if [ "$acked" -eq 0 ]; then
  # Conservation alone would be satisfied by a surface that refuses
  # every request, so it cannot be the only claim: a graph that binds
  # nothing at all is not a working graph.
  echo "[composed] FAILED: the surface bound nothing — every request refused" >&2
  fail=1
fi
if [ $((acked + refused)) -ne "$emitted" ]; then
  echo "[composed] FAILED: $((emitted - acked - refused)) request(s) entered the" >&2
  echo "[composed]   surface and were never answered" >&2
  fail=1
fi
if [ $((committed + aborted)) -ne "$proposed" ]; then
  echo "[composed] FAILED: $((proposed - committed - aborted)) proposal(s) lost" >&2
  echo "[composed]   in the plane" >&2
  fail=1
fi

if ! grep -q '\[ns_e2e\] PASS' "$LOG"; then
  echo "[composed] FAILED: a BIND, RENAME or DELETE through the contract: \
$(grep -o '\[ns_e2e\].*' "$LOG" | tail -1)" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "[composed] see $LOG" >&2
  exit 1
fi

# ── The same node again, over the log and the images it left ───────
if ! ls wal/p0000_*.snap >/dev/null 2>&1; then
  echo "[composed] FAILED: the group's log was never imaged" >&2
  exit 1
fi
if [ -e wal/p0000_00000001.seg ]; then
  echo "[composed] FAILED: the log still holds its first segment; an image" >&2
  echo "[composed]   was written and nothing was trimmed behind it" >&2
  exit 1
fi
AGAIN="target/loam_composed_node_again.log"
rm -f "$AGAIN"
# Nothing is offered this time: what the router holds is what it was given.
sed -i -e "s|      warmup_ms: .*|      warmup_ms: 100000000|" "$RENDERED"
timeout "$RUN_SECONDS" fluxor run "$RENDERED" > "$AGAIN" 2>&1 &
runner=$!
trap reap EXIT
deadline=$((SECONDS + RUN_SECONDS))
images=0
while [ "$SECONDS" -lt "$deadline" ]; do
  sleep 2
  images=$(hex "$(sed -n 's/.* m=\([0-9a-f]*\).*/\1/p' <<<"$(last_ns "$AGAIN")")")
  if [ "$images" -gt 0 ] && grep -q '\[ns_e2e\] PASS' "$AGAIN"; then
    break
  fi
  kill -0 "$runner" 2>/dev/null || break
done
reap
trap - EXIT
reason=$(graph_fault_reason "$AGAIN")
if [ -n "$reason" ] || [ "$images" -eq 0 ] || ! grep -q '\[ns_e2e\] PASS' "$AGAIN"; then
  echo "[composed] FAILED: after a restart: ${reason:-images=$images, \
$(grep -o '\[ns_e2e\].*' "$AGAIN" | tail -1)} — see $AGAIN" >&2
  exit 1
fi
echo "[composed] restart: $(last_ns "$AGAIN")"

echo "[composed] OK — every request answered, every proposal resolved, state back from the image"
