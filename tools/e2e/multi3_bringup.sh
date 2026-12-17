#!/usr/bin/env bash
# 3-node replicated namespace gate.
#
# Runs examples/linux/clustor_multi3.yaml once per node, its params naming
# the node, as three `fluxor run` processes. Each is a whole loam and
# replica graph, and each takes writes: a probe through the
# `storage.namespace` contract, and offered load through the router's
# request channel. Four claims, in order:
#
#   1. Every probe passes. A node's writes are proposed there, forwarded
#      to the leader if it is another node, and answered; and each node
#      reads what the other two wrote, so it applies commits it did not
#      propose.
#   2. Every request is answered, on every node.
#   3. The replicas agree: each partition of each router stands at the
#      same position of the group's log, and both partitions moved.
#   4. Each partition's log was imaged and trimmed. A node that then loses
#      its whole disk catches up although the entries it needs are gone:
#      it is sent the image, its probe reads the other nodes' keys, whose
#      commits are behind it, and its positions agree again.
#
# Usage: tools/e2e/multi3_bringup.sh [--keep]
#   --keep   leave the run dir and the nodes' logs in place
set -u

LOAM_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FLUXOR_CHECKOUT="${FLUXOR_CHECKOUT:-$LOAM_ROOT/../fluxor}"
RUN_DIR="$(mktemp -d /tmp/loam-multi3.XXXXXX)"
BASE_PORT=9290
HTTP_BASE=19290
WAIT_SECS="${WAIT_SECS:-90}"
LOAD="${LOAD:-400}"

echo "[bringup] run dir: $RUN_DIR"

# ── 0. Pre-flight: no stale nodes from a previous run ─────────────
pkill -9 -f "loam-multi3-n[0-9]-proposer.wal" 2>/dev/null && sleep 1
if ss -tln 2>/dev/null | grep -qE ":(929[0-2]|1929[0-2]) "; then
  echo "[bringup] FATAL: ports 9290-9292/19290-19292 still bound (stale processes?)"
  ss -tlnp 2>/dev/null | grep -E ":(929[0-2]|1929[0-2]) "
  exit 1
fi

# ── 1. Check the modules are staged ───────────────────────────────
# `fluxor sync` stages every dependency's published modules alongside
# this project's own build output, so there is nothing to copy out of a
# sibling checkout. A missing module here means the tree is unsynced or
# unbuilt, which is worth saying plainly rather than discovering as a
# resolution failure three steps later.
STAGED="$LOAM_ROOT/target/fluxor/aarch64/modules"
for m in consensus durability gateway peer_router \
         raft_metadata_client clustor_bridge namespace_router \
         namespace_e2e_probe; do
  if [ ! -f "$STAGED/$m.fmod" ]; then
    echo "[bringup] FATAL: $m.fmod not staged in $STAGED"
    echo "[bringup]   run: fluxor sync && fluxor modules build --target bcm2712"
    exit 1
  fi
done

# ── 2. Runtime prerequisites ──────────────────────────────────────
# clustor writes wal/ and raft/ relative to the fluxor cwd, so
# every node needs its OWN working directory — three replicas
# sharing one segment file is silent data corruption. Each node dir
# symlinks the project structure fluxor needs and owns both stores.
make_node() { # <node>
  local nd="$RUN_DIR/node$1" d
  mkdir -p "$nd"
  for d in fluxor.toml fluxor.lock modules target examples; do
    ln -sfn "$LOAM_ROOT/$d" "$nd/$d"
  done
}

# ── 3. The nodes ──────────────────────────────────────────────────
start_node() { # <node> <run> <load>
  local i="$1" run="$2" load="$3"
  ( cd "$RUN_DIR/node$i" && \
    FLUXOR_INSTALL_ROOT="$FLUXOR_CHECKOUT" \
    setsid fluxor run examples/linux/clustor_multi3.yaml \
      --param self_id="$i" \
      --param listen_port=$((BASE_PORT + i)) \
      --param peer0_port=$BASE_PORT \
      --param peer1_port=$((BASE_PORT + 1)) \
      --param peer2_port=$((BASE_PORT + 2)) \
      --param http_port=$((HTTP_BASE + i)) \
      --param load_total="$load" \
      --param proposer_wal="$RUN_DIR/node$i/loam-multi3-n$i-proposer.wal" \
      --param namespace_wal="$RUN_DIR/node$i/loam-multi3-n$i-namespace.wal" \
      > "$RUN_DIR/n$i.$run.log" 2>&1 ) &
  echo "[bringup] node $i started (log: $RUN_DIR/n$i.$run.log)"
}

# A setsid'd `fluxor run` has its own session, so it is found by its argv,
# which names the node's proposer WAL; it takes its runtime down when it
# ends. A leaked node squats on a peer port and wrecks the next run.
stop_nodes() { # <node or node pattern>
  local pattern="$RUN_DIR/node$1/loam-multi3-n$1-proposer.wal" n=0
  pkill -TERM -f "$pattern" 2>/dev/null
  while pgrep -f "$pattern" >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -gt 100 ] && pkill -9 -f "$pattern" 2>/dev/null
    [ "$n" -gt 150 ] && return 0
    sleep 0.1
  done
  return 0
}
trap 'stop_nodes "[0-9]"' EXIT

fail() {
  echo "[bringup] FAILED: $*"
  for i in 0 1 2; do
    for f in "$RUN_DIR/n$i".*.log; do
      echo "[bringup]   $(basename "$f"): $(grep -oh '\[ns_e2e\][^"]*' "$f" | tail -1)" \
        "$(ns_line "$f" 0) $(ns_line "$f" 1)"
    done
  done
  echo "[bringup] logs kept at $RUN_DIR"
  exit 1
}

# The router's last report on partition <p>, and a field of it.
ns_line() { # <log> <partition>
  grep -oh "\[ns\] p=0000000$2 [^\"]*" "$1" 2>/dev/null | tail -1
}
ns_field() { # <log> <partition> <field>
  local v
  v=$(ns_line "$1" "$2" | grep -o " $3=[0-9a-f]*" | cut -d= -f2)
  printf '%d' "0x${v:-0}"
}
last_field() { # <log> <tag> <field>
  local v
  v=$(grep -oh "\[$2\][^\"]*" "$1" 2>/dev/null | tail -1 | grep -o " $3=[0-9a-f]*" | cut -d= -f2)
  printf '%d' "0x${v:-0}"
}

# until_true <seconds> <function>
until_true() {
  local end=$((SECONDS + $1))
  shift
  while [ "$SECONDS" -lt "$end" ]; do
    "$@" && return 0
    sleep 1
  done
  return 1
}

declare -a LOG
passed() {
  local i
  for i in 0 1 2; do
    grep -q 'ns_e2e\] PASS' "${LOG[$i]}" || return 1
  done
}
answered() {
  local i e
  for i in 0 1 2; do
    e=$(last_field "${LOG[$i]}" loam-lg E)
    [ "$e" -eq "$LOAD" ] || return 1
    [ $(($(last_field "${LOG[$i]}" loam-tp C) + $(last_field "${LOG[$i]}" loam-tp A))) -eq "$e" ] \
      || return 1
  done
}
agreed() {
  local i p at
  for p in 0 1; do
    at=$(ns_field "${LOG[0]}" "$p" i)
    [ "$at" -gt 0 ] || return 1
    for i in 0 1 2; do
      [ "$(ns_field "${LOG[$i]}" "$p" i)" -eq "$at" ] || return 1
      [ "$(ns_field "${LOG[$i]}" "$p" r)" -eq 1 ] || return 1
    done
  done
}
trimmed() {
  local i p
  for p in 0 1; do
    for i in 0 1 2; do
      [ -e "$RUN_DIR/node$i/wal/p000${p}_00000001.seg" ] && return 1
      ls "$RUN_DIR/node$i/wal/p000${p}"_*.snap >/dev/null 2>&1 || return 1
    done
  done
}

for i in 0 1 2; do
  make_node "$i"
  LOG[i]="$RUN_DIR/n$i.first.log"
  start_node "$i" first "$LOAD"
done

# ── 4. The claims ─────────────────────────────────────────────────
until_true "$WAIT_SECS" passed || fail "a probe did not pass"
echo "[bringup] all 3 probes pass: each node reads what the others wrote"
until_true "$WAIT_SECS" answered || fail "a request went unanswered"
for i in 0 1 2; do
  echo "[bringup] node $i: offered=$LOAD acknowledged=$(last_field "${LOG[$i]}" loam-tp C)" \
    "refused=$(last_field "${LOG[$i]}" loam-tp A)"
done
until_true "$WAIT_SECS" agreed || fail "the replicas stand at different positions"
echo "[bringup] replicas agree: p0 at $(ns_field "${LOG[0]}" 0 i), p1 at $(ns_field "${LOG[0]}" 1 i)"
for i in 0 1 2; do
  q=$(last_field "${LOG[$i]}" bridge q)
  [ "$q" -eq 2 ] || fail "node $i proves its commits under a quorum of $q, not 2 of 3 voters"
done
echo "[bringup] every node's commits are proved under 2 of 3 voters"
until_true 10 trimmed || fail "a partition's log was not imaged and trimmed"
echo "[bringup] both partitions imaged and trimmed on every node"

LOST=2
stop_nodes "$LOST" 2>/dev/null
rm -rf "${RUN_DIR:?}/node$LOST"
make_node "$LOST"
LOG[LOST]="$RUN_DIR/n$LOST.wiped.log"
echo "[bringup] node $LOST lost its disk"
start_node "$LOST" wiped 1 # one binding: 0 would be load without end
until_true "$WAIT_SECS" passed || fail "the wiped node's probe did not pass"
until_true "$WAIT_SECS" agreed || fail "the wiped node did not catch up"
images=$(ns_field "${LOG[$LOST]}" 0 m)
[ "$images" -ge 2 ] || fail "the wiped node was sent $images image(s), not one a partition"
echo "[bringup] node $LOST caught up from $images images: $(ns_line "${LOG[$LOST]}" 0)"

for i in 0 1 2; do
  for f in "$RUN_DIR/n$i".*.log; do
    if grep -qE 'SIGSEGV|panicked|bind\(\) failed' "$f"; then
      fail "a fault in $f"
    fi
  done
done

echo "[bringup] SUCCESS: every node takes writes and reads the others', and one without a disk comes back from the image"
stop_nodes "[0-9]"
trap - EXIT
if [ "${1:-}" = "--keep" ]; then
  echo "[bringup] --keep: logs at $RUN_DIR"
else
  rm -rf "$RUN_DIR"
fi
