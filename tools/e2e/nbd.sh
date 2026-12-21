#!/usr/bin/env bash
# A loam volume as an NBD block device:
#
#   a loam-admin node (packaging/service/loam-admin) holding the volume,
#   made with the `loam` applet;
#
#   the loam-nbd service (packaging/service/loam-nbd): nbd_serve over
#   loam_volume, which reaches the node over mutual TLS and holds the
#   volume's writer lease.
#
# Gates:
#   - the export reports the volume's size;
#   - a write across an extent boundary reads back identically, and the
#     applet reads the same bytes from the node once it is flushed;
#   - a flushed write survives the device being killed (-9) and run again;
#     a write never flushed is not visible after it;
#   - a FUA write is durable without a flush;
#   - a second device on the same volume is refused while the first holds
#     the lease;
#   - a device whose capability does not reach the volume never serves;
#   - the volume claims `fs` only to read a `capability` file: on a node
#     with no `fs` provider, a graph without that parameter composes (a
#     node agent hands a workload its chains in `capability_chains`), and
#     one naming a file is refused.
#
#   tools/e2e/nbd.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/service_lib.sh"

echo "nbd: a loam volume as an NBD device"

# One CA, a server identity (the device's, to its node and to NBD clients)
# and a client identity (the NBD client's). The export is behind mutual
# TLS, so the client speaks TLS under the client identity.
make_pki "$W/pki"
NBD="python3 $ROOT/tools/e2e/nbd_client.py --tls $W/pki/ca.pem $W/pki/client.pem $W/pki/client.key"

# A pi5 node serving no `fs`: the volume over an NBD export on the
# node's own net stack, with or without a capability file. The export is
# reached through a tls server requiring a client certificate, as every
# nbd_serve is; its identity is embedded at build.
volume_graph() { # <capability line or empty>
  cat <<EOF
target: pi5
scheduler:
  accept_cycles: true
modules:
  - name: rp1_gem
  - name: ip
    use_dhcp: 1
  - name: loam_volume
    variant: node
    root: tenant
    path: /vols/v0
$1
  - name: nbd_tls
    type: tls
    mode: 1
    verify_peer: 1
    trust: "\${file:$W/pki/ca.pem}"
    cert_file: "\${file:$W/pki/server.der}"
    key_file: "\${file:$W/pki/server.key.der}"
  - name: nbd_serve
    port: 10809
  - name: key_vault
    seal: none
wiring:
  - from: rp1_gem.frames_rx
    to: ip.frames_rx
  - from: ip.frames_tx
    to: rp1_gem.frames_tx
  - from: loam_volume.blocks
    to: nbd_serve.blocks
  - from: ip.net_out
    to: nbd_tls.cipher_in
  - from: nbd_tls.cipher_out
    to: ip.net_in
  - from: nbd_tls.clear_out
    to: nbd_serve.net_in
  - from: nbd_serve.net_out
    to: nbd_tls.clear_in
EOF
}
volume_graph "" >"$W/no_fs_chains.yaml"
volume_graph "    capability: /etc/loam/volume.cap" >"$W/no_fs_file.yaml"
(cd "$ROOT" && fluxor build --check "$W/no_fs_chains.yaml") >"$W/no_fs_chains.log" 2>&1 || {
  cat "$W/no_fs_chains.log" >&2
  fail "a volume reading no capability file needs an fs provider"
}
pass "a volume reading no capability file composes without an fs provider"
if (cd "$ROOT" && fluxor build --check "$W/no_fs_file.yaml") >"$W/no_fs_file.log" 2>&1; then
  fail "a volume naming a capability file composed without an fs provider"
fi
grep -q '`loam_volume` requires `fs`' "$W/no_fs_file.log" || {
  cat "$W/no_fs_file.log" >&2
  fail "a volume naming a capability file was refused for another reason"
}
pass "a volume naming a capability file is refused without an fs provider"

MESH=$(mesh_root "$W")
BODY_PLANE=$(body_plane_object)
{
  mint "$W" --scope tenant/ read_state,send_command
  mint "$W" --object "$BODY_PLANE" read_state,send_command
} >"$W/ops.cap"
{
  mint "$W" --scope other/ read_state,send_command
  mint "$W" --object "$BODY_PLANE" read_state,send_command
} >"$W/other.cap"

ADMIN=$(free_port)
mkdir -p "$W/node/bodies"
graph_start "$W/node.log" loam-admin --param port="$ADMIN" --param mesh_roots="$MESH" \
  --param ns_wal="$W/node/ns.wal" --param obj_wal="$W/node/obj.wal" \
  --param body_dir="$W/node/bodies" --param gc_interval_ms=0 \
  --param ca="$W/pki/ca.pem" --param cert="$W/pki/server.der" --param key="$W/pki/server.key.der"
wait_log "$W/node.log" "listening on port $ADMIN"

applet_env() {
  export FLUXOR_STORE="${FLUXOR_STORE:-${XDG_DATA_HOME:-$HOME/.local/share}/fluxor/store}"
  export FLUXOR_INSTALL_ROOT="${FLUXOR_INSTALL_ROOT:-$ROOT/../fluxor}"
  export HOME="$W/home" XDG_DATA_HOME="$W/home/data" XDG_STATE_HOME="$W/home/state"
  export FLUXOR_APPLETS="$W/home/applets.toml"
}
mkdir -p "$W/home/.config/loam"
cp "$W/pki/client.der" "$W/pki/client.key.der" "$W/home/.config/loam/"
(applet_env && cd "$ROOT" && fluxor install packaging/applet/loam/workload.toml) >"$W/install.log" 2>&1 ||
  fail "installing the applet"
loam() {
  (applet_env && timeout 120 fluxor exec --ca "$W/pki/ca.pem" loam -- --admin "localhost:$ADMIN" --capability "$W/ops.cap" "$@") \
    >"$W/out" 2>&1 || {
    cat "$W/out" >&2
    fail "loam $*"
  }
}
SIZE=1048576
# Short, so the gate waits out a killed writer's lease quickly.
LEASE_MS=5000
loam volume create tenant /vols/v0 "$SIZE" 32768
pass "the volume is created"

device() { # <name> <port> <capability> — run a device; its pid in GRAPH_PID
  graph_start "$W/$1.log" loam-nbd --ca "$W/pki/ca.pem" --param port="$2" \
    --param admin="localhost:$ADMIN" --param capability="$3" --param root=tenant \
    --param path=/vols/v0 --param ca="$W/pki/ca.pem" \
    --param cert="$W/pki/server.der" --param key="$W/pki/server.key.der" \
    --param block_size=4096 --param lease_ttl_ms=$LEASE_MS
}

PORT=$(free_port)
device dev1 "$PORT" "$W/ops.cap"
DEV=$GRAPH_PID
wait_log "$W/dev1.log" "loam_volume\] ready"
expect "$SIZE" "$($NBD "127.0.0.1:$PORT" size)" "the export's size"

# 64 KiB at 28 KiB: across the 32 KiB extent boundary, block aligned.
head -c 65536 /dev/urandom >"$W/blk"
printf 'write 28672 %s\nflush\nread 28672 65536 %s\n' "$W/blk" "$W/blk.back" >"$W/s1"
$NBD "127.0.0.1:$PORT" script "$W/s1"
cmp -s "$W/blk" "$W/blk.back" || fail "a write across an extent boundary read back different"
pass "a write across an extent boundary reads back"
loam volume read tenant /vols/v0 28672 65536 "$W/blk.cli"
cmp -s "$W/blk" "$W/blk.cli" || fail "the node holds different bytes than were flushed"
pass "the applet reads the flushed bytes from the node"

# A second device on the same volume, while the first holds the lease.
PORT2=$(free_port)
device dev2 "$PORT2" "$W/ops.cap"
DEV2=$GRAPH_PID
wait_log "$W/dev2.log" "the volume has another writer"
pass "a second writer is refused while the lease is held"
graph_stop "$DEV2"

# Flushed, then killed; written without a flush, then killed.
head -c 4096 /dev/urandom >"$W/unflushed"
printf 'write 0 %s\n' "$W/unflushed" >"$W/s2"
$NBD "127.0.0.1:$PORT" script "$W/s2"
graph_stop "$DEV" KILL
pass "the device is killed (-9)"

# A writer is refused while a lease is held, and a killed device's lease
# is held until it runs out.
sleep $((LEASE_MS / 1000 + 2))
device dev3 "$PORT" "$W/ops.cap"
DEV=$GRAPH_PID
wait_log "$W/dev3.log" "loam_volume\] ready" 1 90
printf 'read 28672 65536 %s\nread 0 4096 %s\n' "$W/blk.again" "$W/head.again" >"$W/s3"
$NBD "127.0.0.1:$PORT" script "$W/s3"
cmp -s "$W/blk" "$W/blk.again" || fail "a flushed write did not survive the kill"
pass "a flushed write survives the kill"
cmp -s "$W/unflushed" "$W/head.again" && fail "a write never flushed became visible"
pass "a write never flushed is not visible after it"

head -c 8192 /dev/urandom >"$W/fua"
printf 'write 131072 %s fua\n' "$W/fua" >"$W/s4"
$NBD "127.0.0.1:$PORT" script "$W/s4"
loam volume read tenant /vols/v0 131072 8192 "$W/fua.cli"
cmp -s "$W/fua" "$W/fua.cli" || fail "a FUA write is not on the node"
pass "a FUA write is durable without a flush"
graph_stop "$DEV"

PORT3=$(free_port)
device dev4 "$PORT3" "$W/other.cap"
wait_log "$W/dev4.log" "no grant for the volume"
grep -q "loam_volume\] ready" "$W/dev4.log" && fail "a device without a grant became ready"
pass "a device whose capability does not reach the volume never serves"

echo "nbd: ok"
