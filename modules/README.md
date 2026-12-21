# Loam Fluxor Modules

This directory holds Loam's Fluxor PIC module roles. All modules are
Transformer modules and target the pi5 board (bare-metal bcm2712) first.

Layout follows the fluxor CLI convention: module shims live at
`modules/app/<name>/mod.rs` (+ `manifest.toml`), shared step bodies
and wire formats under `modules/common/mechanics/` and
`modules/common/replicated/`, split by fence class and enforced by
`tools/ci/tier_guard.sh`. The split is directional: `replicated/` may
consume `mechanics/`, never the reverse, so the mechanics tier stays
extractable on its own. Shared vocabulary therefore lives in
`mechanics/` even when the replicated tier is its busiest consumer —
`loam_decision_wire.rs`, the Propose/Committed/Aborted protocol, sits
there because `namespace_router` speaks it too and a mechanics module
reaching upward for it would weld the tiers together.
`fluxor modules build`
discovers `modules/app/*/mod.rs`,
handles staleness, and emits to `target/fluxor/<silicon>/modules/`.

## Roles

### Public storage surfaces (advertise on the mesh)

Slot counts below are the bare-metal profile; see
[Arena sizing](#arena-sizing) for the host figures.

| Module | Surface | What it does |
|---|---|---|
| `namespace_router` | `storage.namespace` | Arena (256 binding slots) over a compacted snapshot file + WAL-backed durability via the fluxor `fs` contract. The namespace provider: exports `module_provides_contract` + `module_provider_dispatch`, answering `LOOKUP`, `STAT`, `CLOSE`, `BIND`, `RENAME`, `DELETE`, `CAPS` and the change pair `SUBSCRIBE` / `CHANGES` that level-triggered consumers reconcile against. `LIST` alone is channel-only — a listing is cursor-paged and a `provider_call` returns one buffer |
| `object_provider` | `storage.object` | [`common/mechanics/object_provider_body.rs`](common/mechanics/object_provider_body.rs); objects named `bucket/key` as files under namespace root `bucket`. Exports `module_provider_dispatch`: `PRESENT` relays a caller's capability to `admin_gate` on a session of its own, so one caller's scopes never reach another's; reads answer `RETRY` and writes `IN_PROGRESS` until the admin plane decides; a streamed upload spools under `spool_dir` and goes in as one `PUT_FILE` stream. wave's `s3_serve` speaks S3 in front of it |
| `loam_volume` | `storage.block` | [`common/replicated/loam_volume_body.rs`](common/replicated/loam_volume_body.rs); one Loam volume as a block device, reached over the admin wire (`admin_in` / `admin_out`): an in-graph link to `admin_gate`, or a client-mode `tls` to a node, after presenting the capabilities in its `capability` file. Holds the volume's writer lease and renews it from a third of its TTL on, beside whatever it is waiting for, reads through the committed extent map, stages writes, and completes `FLUSH` / `FUA` / `PREFLUSH` after the fenced commit, with `RevisionMonotone` at the new revision. `EXEC` completes in-call when nothing must be fetched or committed and answers `RETRY` otherwise; `SUBMIT` / `REAP` carry the rest. A refused commit, a lost lease or a silent node closes the device |

`object_index` (whole-set arena, 256 object slots) is WAL-backed and
reachable by its ports, but declares NO canonical surface:
`storage.object` is whole-blob byte access, and descriptors are not
object bytes. Its `manifest.toml` records that in place, next to the
claim it declines to make.

### Internal (no public surface)

| Module | What it does |
|---|---|
| `raft_metadata_client` | [`common/replicated/raft_proposer_body.rs`](common/replicated/raft_proposer_body.rs); proposes through a replica group, carries a WAL, passes the group's whole committed stream on with this node's own commits marked and addressed by the producer's correlation id |
| `clustor_bridge` | [`common/replicated/clustor_bridge_body.rs`](common/replicated/clustor_bridge_body.rs); carries loam's decision records across the replica group's channel envelope, and images of the namespace to and from its log, via the consumer facade |
| `admin_gate` | The admin plane's session layer, in front of `admin_router`: sessions from a server `tls`'s clear side (each bound to its peer certificate) and from in-graph links. A session presents capabilities with `MSG_CAP_PRESENT`, verified against the `mesh_roots` it is configured with; every request is then admitted by what it touches — a `/`-terminated prefix of `root/path`, or the body plane — and the permission it needs, or answered `FORBIDDEN`. A stream belongs to the session that opened it, and a lease's holder is bound to the session's identity |
| `admin_router` | The admin op surface: bind, file and body ops, plus orphan-body GC |
| `body_store` | Content-addressed blob store with streamed writes and keyed EC shards |
| `ec_body_router` | Erasure-coded fan-out, reconstructing reads, scrub with re-placement |
| `placement_router` | Owns fleet membership + broadcasts a FleetEpoch snapshot on every change; consumers cache and compute placement locally via [`common/replicated/loam_placement.rs`](common/replicated/loam_placement.rs) |
| `body_fanout_router` | Sits between `admin_router` and the `body_store` fleet; all-must-succeed PUT, ranked GET/HEAD fallback with read repair, full-set DELETE, background scrub. A member is a local `body_store` or one on another node, reached through `remote_channel` over mutual TLS; a member that misses an answer's deadline is read last until it answers again |
| `loam_cli` | The operator applet, run by `fluxor exec loam -- …`: files, volumes, snapshots and export over the admin wire, through a client-mode `tls` to a node |

### Replication topology

Placement follows the "channels as state-surfaces" discipline:
`placement_router` owns the authoritative fleet table and
broadcasts `[op:u8=0x60][epoch:u64][count:u8][members:count u8]`
on its `fleet_epoch` output whenever membership changes.
Consumers subscribe, cache the latest snapshot,
and compute per-object targets locally via
`loam_placement::pick_targets` — rendezvous hashing over the
object key. No per-PUT RPC into the router; placement is a pure
function of the cached snapshot + content digest.

<p align="center">
  <img src="../docs/diagrams/body-routers.svg"
       alt="placement_router broadcasts the fleet to both body routers. body_fanout_router writes the whole body to each of the top-ranked members. ec_body_router writes one shard to each ranked member, k data and m parity, and any k of them rebuild the body."
       width="920">
</p>

`body_fanout_router` semantics: all-must-succeed PUT (any
replica NAK fails the upstream PUT). GET/HEAD try the rendezvous
primary first and fall back serially through the ranked replica
set; only when every ranked replica has failed is a NAK forwarded
upstream. A fallback GET success triggers READ REPAIR: the
returned body is re-PUT (best-effort, one-shot, never surfaced
upstream) to every earlier-ranked replica that NAKed NOT_FOUND.
DELETE fans out to the full ranked replica set — existed is the
OR of the replica flags, and only all-replicas-failed NAKs
upstream.

Background scrub (active when the router's `scrub_interval_ms` is
nonzero): each interval the router SCANs one page of one
target's digest inventory (`OP_SCAN`, cursor-paged over
body_store's slot table), HEAD-probes each digest's ranked
replica set, and for a digest present on some ranked replicas
but NOT_FOUND on others GETs the body from a holder and re-PUTs
it to the missers. Targets are walked round-robin over all wired
channel slots, so bodies stranded on a member that left the
fleet are probed and healed onto the current fleet. Scrub
traffic is internal — nothing is ever written upstream.

Bodies past the 60 KiB single-shot cap STREAM: the writer
declares the content digest up front (`OP_WOPEN(digest, total)`),
appends bounded chunks (`OP_WAPPEND`), and `OP_WCOMMIT` publishes
only if every declared byte arrived AND incrementally hashes to
the declared digest — body_store streams to a temp file and
copies to the content path at commit. Digest-first is what keeps rendezvous
placement working for streams: the fanout router ranks the
replica set at WOPEN and fans every chunk all-must-succeed, with
per-member session-id tracking and cross-member abort on any
failure. Reads of large bodies use stateless `OP_RANGE`
(offset/length, ≤ 60 KiB per response), which walks the ranked
replica set with the same fallback as GET. Sessions abandoned
mid-stream are reaped and their temp files unlinked.

`OP_SCAN` pages through body_store's root directory
(FS_OPENDIR + FS_READDIR): every body in it is listed, whatever its
size, however many there are, and whether or not this boot has
touched it. A body the slot table lacks is probed for its size
(FS_OPEN + FS_STAT — no body reads) and takes a free slot if there
is one.

The scrub in `body_fanout_router` walks those pages member by member
and re-replicates what a ranked member lacks: a body of one record by
GET and PUT, a larger one by range from a holder into a streamed write
at the member that lacks it.

A DELETE says who asks (`DELETE_*`). One from an orphan sweep, once a
fan-out or erasure-coding router has passed it on, is refused
`ERR_UNSETTLED` for `BODY_SETTLE_MS` after the body was last written,
because other nodes write to the same stores.

`ec_body_router` is the erasure-coding sibling: a body with
digest D is split into k data + m parity shards (systematic
Cauchy Reed-Solomon over GF(256), `common/mechanics/loam_ec.rs` — the MDS
property is brute-force-verified in tests over every loss
pattern). Shard i lives on ranked target i under the derived key
`sha256("loam-ec-shard" || D || i)` via body_store's `PUT_KEYED`
— placement and addressing are pure functions of (D, fleet), so
the router keeps no durable state. The shard blob
(`common/mechanics/loam_ec_wire.rs`) is self-describing and carries its
shard's own digest, which is how body_store verifies a keyed blob on
disk-fallback reads and how a GET passes over a corrupt shard for
another and reassembles: any k of the k+m shards reconstruct the body,
and a reconstructed body must sha256 back to D before it is
served. One reassembly is in flight at a time (the shard buffer
is the arena's big allocation) — a client GET and a scrub fetch
share it, whichever comes second retries.

EC scrub (active when the router's `scrub_interval_ms` is nonzero)
heals shard-level damage without client traffic: SCAN one page
of one member's key inventory per interval (round-robin), GET
each discovered blob from that member (its header identifies
body digest, geometry, and shard index), HEAD-probe every
shard's ranked home, then heal. Three outcomes: only the
discovered shard's own home is missing → direct-copy the blob
there (the re-placement case — rendezvous ranking moved after a
fleet change); other shards missing and ≥ k sources reachable →
fetch, reconstruct, verify against the body digest, re-encode
and PUT_KEYED each missing shard to its home; every home
verified present → delete the stray from the scanned member. A
stray is only deleted in a round where nothing needed repair, so
cleanup can never race the copy it depends on; unrecoverable
bodies (< k sources) are counted and retried on later rounds.

### Diagnostic

| Module | Purpose |
|---|---|
| `loam_load_gen` | Offers Propose records at a controlled rate (`inject_period_ms`, `batch_per_step`, `total`, `warmup_ms`, `report_ms`) and reports offered against emitted, so a shortfall downstream is attributable |
| `loam_throughput_counter` | Counts resolved operations per window and since boot, split committed from refused. Reads either the plane's decision records or a surface's one-byte acks (`stream`) |
| `metadata_e2e_probe` / `namespace_e2e_probe` / `body_e2e_probe` | Single-shot runtime probes; success is their PASS log |

The invariant a load run holds the plane to is conservation: every
record the plane accepts is committed or refused, never dropped.

## WAL plumbing (public surfaces)

Each public-surface PIC accepts a WAL file path via its `params`
byte slice on `module_new`. When set:

1. `module_new_with_wal_impl` opens the path via the fluxor `fs`
   contract — `wal_open_or_create`, i.e.
   `provider_call(-1, FS_OPEN_CREATE, ...)`, so first boot needs no
   pre-touch — and replays every record into the arena.
2. `module_step_impl` does **log-then-arena** on each successful
   apply: pre-validate opcode → `wal_append` (write + fsync via
   the `fs` contract) → mutate the arena → ack.
3. Empty `params` keeps the channel-only mode (no durability).

<p align="center">
  <img src="../docs/diagrams/wal-record.svg"
       alt="A log is a run of records with no header or index. A record is len, a u32 at byte 0, crc32, a u32 at byte 4, and a payload of 1 to 4096 bytes at byte 8. Up to 32 records share one write and one fence. A torn tail is cut at boot."
       width="920">
</p>

Integers are little-endian. The payload is the binary wire format the
PIC already speaks on its `requests` channel. CRC + length-prefix make
replay torn-tail tolerant: a partial trailing record is dropped on open.

Shared primitives live in
[`common/mechanics/wal_io.rs`](common/mechanics/wal_io.rs); each
public PIC has a `common/mechanics/<surface>_pic_body.rs` step body
that wires the WAL into the arena.

### Durability on the embedded profile

The `fat32` provider dispatches the whole write path —
`OPEN_CREATE`, `WRITE`, `FSYNC`, `UNLINK`, `PREALLOCATE` — and
advertises it through `fs::CAPS`. It also offers the write and fsync
submit/poll pair, which is the shape a bounded step needs: a module
submits and polls across steps instead of blocking inside one.

So the WAL path has a durable backing on both profiles.

`FS_OPEN` does not create a file; `FS_OPEN_CREATE` does, on both
profiles, so a PIC lands its WAL on first boot without the graph
profile pre-touching anything.

## Arena sizing

An arena is the per-instance live-record budget: a flat, fixed-size
array of slots, allocated with the PIC's `ModuleState` by the fluxor
kernel via `heap_alloc`. Raising a cap raises that module's memory
budget linearly.

What an arena MEANS differs by surface, and the difference decides
whether its cap is a ceiling:

- **Namespace** — a HOT CACHE over the durable snapshot, where the
  snapshot tier is compiled in. The snapshot file and the WAL hold
  the whole set, so a bind into a full arena retries once behind an
  eviction of a snapshot-covered slot (never a locked one, whose
  lock the snapshot record does not carry; a key reference, retention
  and hold are in the record, so a slot carrying them evicts freely);
  `ns_scales_past_arena_capacity_via_snapshot` drives 512 bindings
  past capacity with live compaction and a restart. With no active
  snapshot
  to evict against — and on `minimal`, where the tier is compiled
  out — the arena IS the set and a bind past it is refused, which is
  the behaviour the composed-node e2e exercises under overload.
- **Object descriptors** — a WHOLE-SET arena. Every
  live record is resident, so the cap is a true ceiling and a record
  past it is refused.
- **Body slots** — an index over the on-disk inventory, which an
  `OP_SCAN` lists from the root directory itself. It bounds
  working-set lookup, not bodies held.

Caps are per capacity profile. Each module builds one `[[variant]]`
per profile, and a graph picks one with `variant: <profile>`; the
harness builds the same sources under the profile's cargo feature:

| Arena | `minimal` | `embedded` | `node` | `server` |
|---|---|---|---|---|
| namespace bindings | 64 | 256 | 8192 | 8192 |
| object descriptors | 64 | 256 | 8192 | 8192 |
| block volumes | 8 | 64 | 1024 | 1024 |
| body slots | 16 | 64 | 8192 | 8192 |

Every profiled constant lives in
[`common/mechanics/loam_limits.rs`](common/mechanics/loam_limits.rs)
and nowhere else — a PIC body takes its `ARENA_CAPACITY` from that
file rather than declaring a number. `tools/ci/limit_guard.sh` fails
the build on a `cfg(target_os)` or `cfg(fluxor_silicon)` anywhere
outside it, and on a ceiling with no row in
[`docs/limit_register.md`](../docs/limit_register.md), which carries
the reasoning behind each figure.

### Namespace scale: arena as hot cache

The namespace arena is a hot cache, not the whole set. A sorted,
binary-searchable snapshot file (`common/mechanics/loam_snapshot.rs`,
`<wal>.snapA`/`.snapB` alternating generations — an unfinished
generation carries an invalid header and can never outrank the
durable one) holds every binding; the incremental compactor
(bounded records per step) merges old-snapshot × arena into the
next generation, rotates the WAL afterward (boot replays only
the short tail), and re-triggers on dirty-entry hysteresis — a
naive occupancy trigger livelocks: compaction runs continuously
and starves eviction. Lookup misses binary-search the snapshot;
full arenas evict snapshot-covered slots (safe mid-merge: a
pre-cursor evictee's record flows in from the old snapshot, and
emit-tags are per-slot generation bytes so reused slots can't be
mismarked); deletes TOMBSTONE at the binding's revision, masking
the on-disk record, and compaction writes the tombstone into the
next generation in the record's place — so a deleted key keeps the
revision a re-bind must exceed across compactions and restarts, on
every replica alike, and readers treat a snapshot tombstone as
absent; listings walk arena then snapshot without duplicates.
`a_deletion_survives_compaction_and_restart_at_its_revision` proves
the revision outlives the arena, the log and a restart. Proven by `ns_scales_past_arena_capacity_via_snapshot`,
which pushes 512 bindings past the arena capacity with live
compaction interleaved, then restarts onto snapshot + tail. It is a
no-op on `minimal`, where the tier is compiled out and a full arena
is an honest refusal.

<p align="center">
  <img src="../docs/diagrams/namespace-compaction.svg"
       alt="The merge reads the arena and snapshot generation g in key order and writes generation g + 1 to the other file. Once that is durable the log is rotated: the new log opens with the leases and whatever the new generation does not cover."
       width="920">
</p>

OP_REFERENCED — the orphan GC's question — is CURSOR-PAGED so it
stays bounded per step at snapshot scale: page 0 checks the
arena, every page scans a bounded window (128 records) of the
snapshot. flag=1 → referenced (definitive); flag=0 +
next_cursor=0 → definitively unreferenced; otherwise the caller
(admin_router's GC loop) re-asks from next_cursor before
deciding delete. Conservative direction survives at every edge:
hash-only records, read failures, and snapshot records masked by
an arena tombstone all answer "referenced" (the tombstoned blob
is collected once compaction has replaced the record with the
tombstone, which names no object). While any volume
flush is open every page answers "referenced": the flush is writing
bodies no binding names yet.

OP_VOLUME_ROOTS pages the map-root digests of every `VOLUME`
binding, arena then snapshot, 128 entries examined and at most 6
digests returned per page, with the snapshot generation as a `view`
the GC checks is unchanged across the walk.

## Block volumes: committed roots over content-addressed extents

A block volume is a copy-on-write map of content-addressed extent
bodies (`common/mechanics/loam_volume_map_wire.rs`):

<p align="center">
  <img src="../docs/diagrams/volume-map.svg"
       alt="The volume's path is bound to a root page's digest. The root page lists leaf pages and each leaf lists up to 1024 extents; at depth 1 the root lists the extents itself. A flush writes the changed extent, its leaf and a new root, then moves the binding. Below the tree, the byte layouts of the two pages."
       width="920">
</p>

All integers are little-endian. `P = 1024` digests per page. Depth 1
when the volume has at most `P` extents (the root lists extents),
depth 2 up to `P²` (the root lists leaves); larger is refused at
creation — 32 GiB at 32 KiB extents, 60 GiB at the 60 KiB extent
ceiling. The zero digest is "never written" and reads as zeros, so
neither an all-zero extent nor an all-zero leaf is stored. Decoding is
strict (the count must be exactly what the geometry needs, the depth
the smallest that covers it) and uses no runtime division, because
`admin_router` decodes pages inside the GC.

The volume's path is bound to the root digest as a `KIND_VOLUME`
binding. `loam_volume`, the volume's one writer, holds its lease,
stages whole extents in memory, and flushes as one namespace
`VOLUME` commit: `BEGIN`, then the extent bodies, changed leaves and
new root, then `COMMIT` at the next revision — refused `CONFLICT`
when another commit landed first and `LEASE_LOST` when its fence is
no longer the live lease's. `DELETE` unbinds under the same lease
and revision check, and a plain `BIND` / `RENAME` / `UNBIND` that
would create, replace, move or remove a volume binding is refused
`NAK_FENCED`. Nothing is mutable, so the bind is the
atomic point and a stale body replica cannot claim to be current:
readers resolve the path through the namespace and read bodies by
digest.

Keyed blobs remain only for EC shards, whose content is a function of
their key: `PUT_KEYED` overwrites — atomically by rename where the
storage provider offers it, and otherwise by unlinking the old entry
first, so a shorter payload never inherits a stale tail (see
[`docs/durability.md`](../docs/durability.md)) — and the
fanout router fans it all-must-succeed to the key's ranked replica
set. body_store slots and SCAN entries carry a KEYED flag (restored
after restart by a magic sniff in the disk sweep), and the orphan GC
skips keyed entries; their lifecycle belongs to the EC scrub. Admin
surface: `PUT_BODY_KEYED` / `DELETE_BODY`.

The replication scrub heals keyed entries too, re-putting each under
its key: the keyed flag travels from the scan to the repair, because
a re-put by content would store the blob under a name nothing looks
it up by. HEAD takes the same disk fallback GET does (slot miss →
FS_STAT + magic sniff), so STAT and GET answer correctly right after
a whole-fleet restart.
