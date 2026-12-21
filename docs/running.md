# Running Loam

This guide brings loam up on one Linux machine, from a single smoke
graph to a body plane spread across nodes, and finishes with the
replicated metadata shape. Everything runs under the fluxor runtime:
graphs with `fluxor run`, the operator applet with `fluxor exec`. The
service gates under `tools/e2e/` run each shape below as written.

## Prerequisites

Loam runs on the [fluxor](../../fluxor/) runtime. One-time setup on
a development machine:

```sh
git clone git@github.com:nanocloudio/fluxor.git ../fluxor
make -C ../fluxor install    # put the fluxor CLI launcher on PATH
make -C ../fluxor publish    # publish SDK, runtime, and foundation modules

# in this repository
make build                   # the PIC module artefacts
```

`make build` packs each PIC module into a `.fmod` artefact under
`target/fluxor/`. Dependencies materialise from the local OCI store
per `fluxor.lock`; if the store has moved on since the lockfile was
written, `fluxor sync` re-resolves and restages.

## Body-plane smoke graph

The smallest live graph: a probe writes a blob into a
content-addressed store and reads it back. `root_dir` must exist
before the graph starts — `body_store` does not create it.

```sh
mkdir -p data/bodies-0
fluxor run - <<'EOF'
target: linux
tick_us: 1000
scheduler:
  accept_cycles: true
modules:
  - name: body_a
    type: body_store
    params:
      root_dir: "data/bodies-0"
  - name: probe
    type: body_e2e_probe
wiring:
  - from: probe.req_out
    to: body_a.body_requests
  - from: body_a.body_responses
    to: probe.resp_in
EOF
```

Smoke checks:

- the log prints `[body_e2e] PASS`;
- `ls data/bodies-0` shows one file named by the hex content digest.

`scheduler: accept_cycles: true` is required because the probe and
the store form a request/response cycle. Stop the graph with Ctrl-C.

## Identities and capabilities

Two things stand between a client and loam's state. mTLS
authenticates the connection: the services that take connections
from other machines verify the peer's certificate against a CA they
are given. A capability authorises what is done on it: a chain
minted from the mesh root, presented before the first request, whose
scope and permissions admit each request.

```sh
mkdir -p /etc/loam
head -c 32 /dev/urandom > /etc/loam/root.seed
fluxor modules keygen --key /etc/loam/root.seed | tail -1 > /etc/loam/mesh_root

now=$(date +%s)
mint() { fluxor modules cap mint --key /etc/loam/root.seed "$@" \
           --not-before $((now - 60)) --not-after $((now + 86400 * 30)) | tail -1; }
{
  mint --scope tenant/ --perms read_state,send_command
  # the body plane's object: SHA-256("loam.body-plane\0"), first 16 bytes
  mint --object "$(printf 'loam.body-plane\0' | sha256sum | cut -c1-32)" \
       --perms read_state,send_command
} > /etc/loam/ops.cap
```

A grant's scope is a `/`-terminated prefix of `root/path`: the chain
above reaches every key under root `tenant`, and `--scope tenant/docs/`
would reach only those under `/docs/`. The same rule decides an S3
key under bucket `tenant`. Reads need `read_state`; writes and leases
`send_command`; the keyed body plane (`PUT_BODY_KEYED`, `DELETE_BODY`)
`admin`. A request no presented chain admits is answered `FORBIDDEN`
in its own ack shape, and the session stays open: the remedy is a
capability, not a retry. A byte that names no request is answered
`FORBIDDEN` too, and closes the session: nothing after it can be framed.

A lease or volume request's holder is replaced, on the way in, with
one bound to the session's identity, so no client can name another's
writer, while one identity's writers still tell each other apart by
the holders they choose.

## An S3 endpoint

The loam-s3 service is wave's `http` and `s3_serve` in front of
loam's `storage.object` provider, the admin plane and one body store:

```sh
mkdir -p /var/lib/loam/bodies /var/lib/loam/spool
echo "AKTENANT000000000001 tenant-secret tenant/ $(mint --scope tenant/ --perms read_state,send_command)" \
  > /etc/loam/s3.credentials
fluxor run loam-s3 \
  --param port=9000 --param credentials=/etc/loam/s3.credentials \
  --param mesh_roots=$(cat /etc/loam/mesh_root) \
  --param ns_wal=/var/lib/loam/ns.wal --param obj_wal=/var/lib/loam/obj.wal \
  --param body_dir=/var/lib/loam/bodies --param spool_dir=/var/lib/loam/spool
```

Each credentials line is an access key, its secret, the bucket scope
it may sign for, and the capability it acts under. The package's graph
is wave's `http` and `s3_serve` over an include of the `loam-node`
stack (below), whose exchange front it leaves unwired and without a
capability: `s3_serve` is its only door. Every request is
SigV4-signed; an unsigned one is refused. Smoke checks:

```sh
S="--aws-sigv4 aws:amz:us-east-1:s3 --user AKTENANT000000000001:tenant-secret"
echo "report body" > report.txt
curl $S -T report.txt http://127.0.0.1:9000/tenant/docs/report.txt
curl $S http://127.0.0.1:9000/tenant/docs/report.txt
curl $S "http://127.0.0.1:9000/tenant?list-type=2&prefix=docs/"
```

Buckets are namespace roots and ETags are content digests. A body
larger than one record streams: `object_provider` spools it under
`spool_dir` and writes it as one `PUT_FILE` stream, and reads come
back in ranges pinned to the object they started on. State is in the
WALs and the body directory, so a restart replays to the same
contents. `gc_interval_ms` (milliseconds between sweep pages; 1000 here, 0 is
off) sets the node's orphan sweep, which collects bodies no binding
names and unbound object descriptors, so a `DELETE` frees its bytes and
a body left by an interrupted write goes too — see
[durability.md](durability.md). A graph that includes the `loam-node`
stack has it off unless it passes the param.

## A storage node in your own graph

`packaging/stack/loam-node.yaml` is the `loam-node` published stack
([fluxor's stacks](../../fluxor/docs/architecture/stacks.md)): one
storage node, which an application includes and reaches through
exchange edges. It holds `object_provider` (loam's `storage.object`),
`admin_gate` and `admin_router` (the capability-gated admin plane),
`namespace_router`, `object_index`, `body_store`, and fluxor's
`object_exchange` as the node's exchange front. A graph that includes
it by name and lists `loam` under `[dependencies]` has it pinned by
`fluxor update`; the values its caller has are the graph's own params,
forwarded.

```yaml
include:
  - stack: loam-node               # by name, or a path to its file
    as: store
    params:
      ns_wal: /var/lib/loam/ns.wal
      obj_wal: /var/lib/loam/obj.wal
      body_dir: /var/lib/loam/bodies
      spool_dir: /var/lib/loam/spool
      mesh_roots: "${param:mesh_roots}"
      front_scope: tenant/
      front_capability: "${param:capability}"
wiring:
  - { from: app.request_out, to: store.request_in }
  - { from: store.response_out, to: app.response_in }
```

**Params**

| Param | Type | Default | Meaning |
|---|---|---|---|
| `ns_wal` | string | required | The namespace's write-ahead log; its snapshots live beside it |
| `obj_wal` | string | required | The object index's write-ahead log |
| `body_dir` | string | required | The bodies, one file per content digest |
| `spool_dir` | string | required | Where streamed writes spool until they commit; at most 192 bytes |
| `mesh_roots` | string | required | One or two 64-hex Ed25519 mesh roots every capability verifies against |
| `gc_interval_ms` | integer | 0 | Milliseconds between orphan-sweep pages; 0 is off |
| `front_scope` | string | `""` | The key prefix the front's capability grants and the root every request names objects under, ending `/`; at most 255 bytes |
| `front_capability` | string | `""` | The chain the front presents, in text form (`fxcap1.…`), naming `front_scope`; at most 1375 bytes, 1 to 8 links |

**Exports**

| Export | Port | Content type |
|---|---|---|
| `request_in` | `front.request_in` | `ExchangeRequest` |
| `response_out` | `front.response_out` | `ExchangeResponse` |

The front is the exchange contract's provider, and its scope is its root:
a request's target `/<rest>` names the object `<scope><rest>`, so under the
scope `tenant/`, `PUT /docs/a` writes path `docs/a` under root `tenant`. No
target names anything outside the scope, and a listing names what is below
it.
`GET` (200, or 206 for one range), `HEAD` (length, `etag`), `PUT` (200;
streamed when its body runs past the first record) and `DELETE` (204)
act on it, and `GET /?list&prefix=…&after=…&max=…` lists a page of
names. Each success carries a `fence` header. An absent name is 404, a
failed `if-match`/`if-none-match` 412, a request the capability does not
admit 403. fluxor's `object_exchange` README is the full surface.

The modules take the instance's name as a prefix (`store_provider`,
`store_gate`, …).

**Authorisation.** `object_provider` admits nothing on its say-so. A
caller of `storage.object` presents a capability for a scope and works
under the grant the gate gives it: `s3_serve` presents one per access
key, and each S3 request runs under its key's grant. The front is such
a caller. Given `front_scope` and `front_capability`, it presents them
to the node's provider once, and every call it makes for every request
names the grant it was given. The gate decides each of those requests
against that grant: its keys lie inside the scope, writes and
deletes need `send_command`, reads and listings `read_state`, and the
chain's window must be open by the node's trusted clock; whatever the
grant does not admit is 403. Until the gate has answered the
presentation, requests wait; a presentation it refuses is logged by
the front, and every request is then 403. With no capability given,
the front presents none and every request through it is 403.

**Retention.** A `PUT` with `key-ref`, `retain-until` (milliseconds since
the Unix epoch) or `legal-hold: on` keeps them with the object, and
`GET` and `HEAD` return them. While the time has not passed or the hold
stands, a `DELETE` and a `PUT` over the object are 423 and `GET` still
reads. `PATCH` with `retain-until` extends, and with `legal-hold: on` or
`off` sets or clears the hold; shortening is 423. Time is the node's:
with no wall clock, a retention never passes. What this keeps and what
it refuses are in [Retention and legal hold](durability.md#retention-and-legal-hold).

The front authenticates nobody: whatever is wired to `request_in` acts
with the front's capability. Inside a graph the wiring is the trust
boundary — the includer decides what reaches the front, and gives it
the narrowest capability that requester needs. A requester that needs
per-caller authority (foreign S3 clients) goes through `s3_serve`,
which presents per access key; the two can share one node, each under
its own grant.

```sh
mkdir -p /tmp/front/bodies /tmp/front/spool
fluxor run examples/linux/storage_front.yaml --param dir=/tmp/front \
  --param mesh_roots=$(cat /etc/loam/mesh_root) --param scope=tenant/ \
  --param capability=$(mint --scope tenant/ --perms read_state,send_command)
curl -T report.txt http://127.0.0.1:9100/docs/report.txt
curl http://127.0.0.1:9100/docs/report.txt
```

`examples/linux/storage_front.yaml` includes the stack by path and
puts wave's `http` in front of its exports, so a plain HTTP request is
an exchange the front answers. `tools/e2e/storage_front.sh` gates it.

## The admin plane and the applet

The loam-admin service is a node's admin plane over mutual TLS. Its
CA, certificate and key are `file` params: the run checks they are there
and renders them as absolute paths, and `tls` reads them at runtime,
re-reading them when they change (a rotated certificate takes effect
without a restart):

```sh
fluxor run loam-admin \
  --param port=7443 --param mesh_roots=$(cat /etc/loam/mesh_root) --param gc_interval_ms=0 \
  --param ns_wal=/var/lib/loam/ns.wal --param obj_wal=/var/lib/loam/obj.wal \
  --param body_dir=/var/lib/loam/bodies \
  --param ca=/etc/loam/ca.pem --param cert=/etc/loam/server.der --param key=/etc/loam/server.key.der
```

A client certificate must chain to `ca`. The operator applet is the
client: installed once (the package carries no credential), and run with
the operator's certificate and key under `~/.config/loam/` (`client.der`,
`client.key.der`, DER) — `fluxor exec` gives them to the applet on each
run, or `--identity CERT,KEY` names others — the node's address and a
capability file:

```sh
fluxor install loam
L="fluxor exec loam -- --admin storage-node:7443 --capability /etc/loam/ops.cap"
$L put tenant /docs/report.txt report.txt --type text/plain
$L ls tenant /docs/
$L get tenant /docs/report.txt back.txt
$L put tenant /docs/report.txt report.txt --if-absent     # refused: bound
$L rm tenant /docs/report.txt
```

A file `get`, `volume read` or `snapshot create` writes is all or
nothing: it is staged as `<file>.part` and renamed into place once it is
whole, checked and fenced, so a command that fails leaves what was there.
A word starting with `--` that is no option is refused rather than passed
over; `--` alone ends the options, for a path that starts with one.

The node's certificate is checked against the host's trusted CAs, or
those `--ca <pem>` adds for a run (`fluxor exec` and `fluxor run`), and
must name the host dialled.

The applet states them on a write and changes them afterwards, and
`lookup` prints them:

```sh
loam --capability cap put acme /report report.pdf --key-ref k1 --retain-until 1893456000000
loam --capability cap retain acme /report --retain-until 1924992000000
loam --capability cap retain acme /report --hold
loam --capability cap retain acme /report --no-hold
```

An operator's capability changes none of what retention decides: `rm`
and `put` over a retained object are refused, and so are the raw body
plane's delete and keyed write of its digest.

## Block volumes over NBD

A volume is a copy-on-write map of fixed-size extents, each an
ordinary body replicated like any other, committed by binding the
volume's path to the map's root. Its extents are a power of two of
at most 32 KiB.

```sh
$L volume create tenant /vols/db0 1073741824 32768
fluxor run loam-nbd \
  --param port=10809 --param admin=storage-node:7443 --param capability=/etc/loam/ops.cap \
  --param root=tenant --param path=/vols/db0 --param block_size=4096 --param lease_ttl_ms=30000 \
  --param ca=/etc/loam/ca.pem --param cert=/etc/loam/client.der --param key=/etc/loam/client.key.der
```

<p align="center">
  <img src="diagrams/nbd-export.svg"
       alt="The NBD client reaches the mounting node over mutual TLS. There, nbd_serve exports loam_volume, which holds the volume's writer lease and reaches the storage node over mutual TLS. In loam-crypt-nbd, crypt_block sits between the two, so the storage node holds only ciphertext."
       width="920">
</p>

NBD authenticates nothing, so the export is behind mutual TLS: a `tls`
server in the graph presents `cert` and admits only a client whose
certificate chains to `ca`; `nbd_serve` sees the authenticated stream
and nothing else. The TLS session is the transport from the first byte
(NBD's own `STARTTLS` is not spoken), so a plain NBD client attaches
through a local TLS tunnel holding its client certificate, as root:

```sh
socat TCP-LISTEN:10810,bind=127.0.0.1,reuseaddr,fork \
  OPENSSL:127.0.0.1:10809,cert=/etc/loam/nbd-client.pem,cafile=/etc/loam/ca.pem &
nbd-client 127.0.0.1 10810 /dev/nbd0
```

`loam_volume` takes the volume's writer lease when it starts and
renews it from a third of its TTL on, whatever else it is waiting for;
a second device on the same volume is refused (`the volume has another
writer`) while the lease is held.
Writes are staged: `FLUSH`, and a write carrying `FUA`, is answered
only once the commit has landed, and until then a crash loses the
staged writes without tearing anything committed. Drained, the
device commits what is staged and releases the lease; a device
stopped without draining, or killed, holds the volume until its
lease lapses. `$L volume read tenant /vols/db0 <offset> <length> <file>`
reads what is committed, from any client.

The loam-crypt-nbd service
([`packaging/service/loam-crypt-nbd/`](../packaging/service/loam-crypt-nbd/))
puts fluxor's `crypt_block` between the device and the volume, so the
node holding the volume stores only ciphertext; it takes loam-nbd's
params (its export behind the same mutual TLS), `crypt_key`, the vault label of the volume's master key, and
`vault` (default `vault.img`), the host file the graph's key vault
keeps that master in, sealed under a key derived from the host's
`FLUXOR_SEAL_KEY`. The master is made at the first mount; the same
`FLUXOR_SEAL_KEY` and image open the volume again after a restart.

## Snapshots, clones and export

A snapshot is a manifest — a `(key, digest, kind, size, content type,
key reference, retention, hold)` listing — and nothing more. It pins its bodies by BINDING them
under a root the caller names, so they are protected by the same
reachability answer the orphan GC already computes for ordinary
bindings: no per-body refcount appears, and the collector needs no
snapshot-shaped query. The manifest itself is written to a file, to
store wherever it belongs.

```sh
$L snapshot create tenant snap-1 snap-1.manifest
$L snapshot restore snap-1.manifest tenant-clone     # bodies shared, not copied
$L snapshot delete snap-1                            # the GC reclaims the rest
$L export snap-1.manifest tenant --to node2:7443 --to-capability /etc/loam/node2.cap
```

The bytes of a manifest's entries are kept by the snapshot that made it,
so its header names the snapshot's root and not the source's. A restore or
an export reads the entries there, under a capability that reaches that
root, and refuses a manifest whose snapshot has been deleted. A manifest
that names its source's root has to be taken again.

While `snapshot create`, `snapshot restore` and `export` run, they hold
off the orphan sweep at the node they write to, so a body found already
there is still there when its name is bound. The hold is renewed as the
command goes on and released when it ends. A command that stops half way
leaves it to lapse, three minutes at most, and the sweep goes on from
there. If the hold is lost under a command, because the node was out of
reach for that long, the command fails and says that a body may be
missing: run it again.

A clone or an export keeps the key reference: it describes the bytes,
and those bytes are the same bytes. Retention and hold describe the
source's name, so a new name is free of them unless `snapshot restore`
or `export` is given `--keep-retention`. That is asked of the new name
after its bind, so running the command again finishes one a crash
interrupted, and gives retention to a clone made without it. A
snapshot's own names never take retention: the source is protected
already, and `snapshot delete` has to work.

Each manifest entry carries its binding's kind, so a volume restores
as a volume — the GC walks the maps of volume bindings only.

Export is two sessions rather than a protocol: the applet asks the
destination which digests it lacks — every entry's, and for a volume
every page and extent its root reaches — sends only those, then
binds the manifest's entries, so deduplication is free and a second
export of the same manifest sends nothing. A body moves whole when it
fits one admin answer; a larger file is read by range from the
source and written to the destination as a streamed file. A manifest's digests are over the bytes
loam stores, which are ciphertext when the writer sealed them, so an
export moves sealed bytes without any key. The key reference names the
key they need; the destination has to be able to resolve that name.

## Body plane across nodes

A body node is a `body_store` behind one mutually authenticated
`remote_channel` session — the loam-body service:

```sh
fluxor run loam-body --param port=7101 --param body_dir=/var/lib/loam/bodies-b \
  --param ca=/etc/loam/ca.pem --param cert=/etc/loam/server.der --param key=/etc/loam/server.key.der
```

The node at the front runs `body_fanout_router`, each member port
wired to a `remote_channel` that dials one body node through a
client-mode `tls`. [`tools/e2e/graphs/fleet_s3.yaml`](../tools/e2e/graphs/fleet_s3.yaml)
is that graph: the loam-s3 shape with two remote members and
`replicas: 2`. Every record on a body channel is
`[len:u32][cid:u32][record]`, so a member is wired the same way
whether its store is in the graph or on another node; `remote_channel`
carries the frames record for record, and refuses a session whose
peer states a different channel table.

With `replicas: 2` every PUT lands on both nodes before it is
acknowledged — desired replicas and required synchronous replicas are
one number, for the reasons in [durability.md](durability.md). Lose
one body node and reads are answered by the survivor; a member that
misses an answer's deadline (`MEMBER_DEADLINE_MS`) is asked last
until it answers again, so a read waits out at most one deadline. A
read is "not found" only when every replica says so; while one cannot
answer it fails instead. A mounted volume waits longer than a router
can take to fall back through every replica, and renews its lease
meanwhile, so losing a replica does not close it.
Writes are refused while a replica is missing, and land on both once
its member has redialled. `scrub_interval_ms` heals under-replication in
the background once the fleet is whole.

## Replicated metadata

The metadata plane replicates through clustor. In that shape,
`raft_metadata_client` runs in replicated mode and proposes each
metadata decision through `clustor_bridge` into a replica group; the
decision commits through a durability quorum before its caller is
answered, and every node applies every decision. A node answers reads
once it has applied what the group had committed when it started. Bodies
stay outside the Raft log throughout — only the fixed-size decision
records of
[`loam_decision_wire.rs`](../modules/common/mechanics/loam_decision_wire.rs)
are replicated.

Composing that graph needs clustor's published module palette in the
store alongside loam's (declared in `fluxor.toml`, staged by
`fluxor sync`). [`examples/linux/clustor_multi3.yaml`](../examples/linux/clustor_multi3.yaml)
is the three-node shape, with two partitions, and
`tools/e2e/multi3_bringup.sh` brings it up, writes at every node, and
takes one node's disk away; the composed deployment profiles are not yet
published as self-contained service packages.

What such a graph has to say for itself:

- `partitions` is the same number on `consensus`, `durability`,
  `raft_metadata_client` and `namespace_router`. More than one needs the
  router to have a `wal_path`. It cannot be changed over existing data: the
  router refuses to start on a log written under another count.
- `forward_proposals: 1` on `consensus` in a group of more than one node.
  Without it a follower's writes reach the log only once it leads.
- `self_id` is distinct per node on `raft_metadata_client`, as on
  clustor's modules.
- `consensus.leader_state → clustor_bridge.leader_state` tells the bridge
  who votes, which is where each commit's quorum comes from. Without it no
  commit passes.
- The snapshot edges go together: `durability.app_snapshot_ctl`,
  `app_snapshot_body` and `app_install_ack` with the bridge's ports,
  `namespace_router.snapshot_parts` with the bridge's, and
  `durability.installed_local → consensus.snapshot_installed`. Without any
  of them the group's log grows without end. With the last alone it is
  trimmed of commits nothing else holds.
- `segment_bytes` on `durability` sets how often an image is taken: one per
  segment and partition.

The router reports each partition on its own line, a partition a beat:
`[ns] p=` the partition, `i=` its position in the group's log, `r=` whether
it answers reads, then for the whole router `a=` records applied, `e=`
refused, `s=` images written, `m=` images taken in. Replicas with the same
`i` for a partition have applied the same log.
