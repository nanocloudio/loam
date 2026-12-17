# Limit register

The complete list of loam's deliberate hard ceilings. This is the peer
of [fluxor's register](../../fluxor/docs/architecture/limit_register.md)
and inherits its rules:

- **The register and the source move together.** Editing a ceiling
  means editing its row here in the same change.
- **No identifier space may become the binding limit before a memory
  pool does** on any targeted deployment class. A ceiling found in
  source but absent here is a bug.
- **A ceiling that is per-profile is stated per profile.** Loam has
  four capacity profiles. Every module that sizes itself from the
  register builds one `[[variant]]` per profile, and a graph picks
  one with `variant: <profile>`; the harness builds the same sources
  under the profile's cargo feature. Every profiled constant lives in
  [`modules/common/mechanics/loam_limits.rs`](../modules/common/mechanics/loam_limits.rs)
  and nowhere else — a profile `cfg` on a capacity constant anywhere
  else in the tree is drift, not a feature, and
  `tools/ci/limit_guard.sh` fails the build on one.

## Profiles

| Profile | Target machine | Selected by |
|---|---|---|
| `minimal` | MCU-class, ≤256 KiB arena | `variant: minimal` |
| `embedded` | pi5 / CM5 bare metal | `variant: embedded`; a module's default |
| `node` | a single host | `variant: node`; the applet's default |
| `server` | a fleet member, server class | `variant: server` |

A bare-metal build for a die the selector does not map is a compile
error naming the file to edit, not a guessed profile.

Capacity is not the only axis. Two FEATURE TIERS are compiled out
on `minimal`, so the code shrinks rather than merely staying
bounded:

| Tier | Symbol | Off on | What it carries |
|---|---|---|---|
| Namespace snapshot | `SNAPSHOT_TIER` | `minimal` | Compacted on-disk generations, the incremental compactor, arena eviction — what makes the arena a hot cache rather than the whole set. Off, the arena IS the set and the WAL is its durable record, which is correct at MCU scale: a compactor that cannot keep pace with a 64-slot arena turns a full arena into refused binds |
| — | — | — | There is deliberately no replication flag. Erasure coding, scrub and fan-out are separate MODULES (`ec_body_router`, `body_fanout_router`, `placement_router`), so a graph that does not want them does not wire them and nothing of them is compiled or scheduled. Fluxor's module granularity already does this job; a flag would duplicate it and could disagree with the graph. The rule: gate what lives inside a module every profile runs, and let the graph exclude whole modules |

`tools/ci/profile_matrix.sh` runs the whole suite against all four,
so a profile is proven rather than declared.

## Key ceilings

The three that decide what loam will accept as a name. They are load
bearing in a way the other rows are not, so they get their own
section and their own invariant:

> **Accepted implies storable implies listable.** The wire refuses
> exactly what the arena slot and the snapshot record cannot hold
> whole. There is no state in which a key was bound but cannot be
> compared byte-for-byte or returned by a listing.

The invariant exists because the alternative is a class of silent
data loss. Let the wire accept a key wider than the arena slot can
inline and the overflow has to go somewhere: stored as
`path_len = 0`, it is "bindable but unlistable" — a legal S3 key
accepted by `PUT`, returned by `GET`, and absent from every
`ListObjectsV2`. Nothing errors, and the gap is visible only to a
client that lists what it wrote. So the ceilings are one set of
names, checked identically at every door.

Identity follows the same rule. A key is compared by its bytes, and
where a digest stands in for those bytes it is SHA-256
(`mechanics/loam_hash.rs`) — not a hash pair narrow enough for a
tenant who names their own keys to collide by construction.

| Cap | Symbol | Source | embedded | host | Reason |
|---|---|---|---|---|---|
| Namespace root | `MAX_ROOT` | `mechanics/loam_limits.rs` | 64 | 64 | S3 bucket names cap at 63 bytes, and a bucket is the gateway's tenancy boundary, so 64 covers the surface exactly on both profiles. Not profiled because nothing has asked for more |
| Object id | `MAX_OBJECT_ID` | `mechanics/loam_limits.rs` | 96 | 96 | The content-derived form `sha256:<64 lowercase hex>` is 71 bytes; 96 leaves headroom for other identity schemes without a profile split. Also the volume-id ceiling on the block surface |
| Path within a root | `MAX_PATH` | `mechanics/loam_limits.rs` | 160 (`minimal`, `embedded`) | 1024 (`node`, `server`) | The one profiled key ceiling. Host is 1024 because that is the longest legal S3 object key and a key a client may legally send must be one loam can store, look up and list. Embedded is 160 because the path dominates `BindingSlot` and a bare-metal namespace instance is budgeted against a 256 KiB arena; a longer key there is REFUSED at the wire, never accepted and hidden |
| Widest key-shaped wire field | `MAX_KEY_STRING` | `mechanics/loam_limits.rs` | 160 | 1024 | Derived, not chosen: the widest of the three above. For buffer sizing only. It is NOT a per-field ceiling: using it as one would let an object id run to `MAX_PATH`, so the wires call `check_key`, which picks the right ceiling per field |

Enforcement sites, all deriving from the four names above — a
hand-written number at any of these is the drift this register exists
to catch:

| Site | Symbol | What it is |
|---|---|---|
| Namespace wire | `loam_wire::check_key` | Refuses on BOTH encode (a local producer fails loudly) and decode (a remote frame cannot smuggle an oversize key past the ceiling) |
| Admin wire | `loam_admin_wire::check_key` | The admin plane's front door, and so `storage.object`'s |
| Object wire | `loam_object_wire::MAX_STRING` | `= MAX_OBJECT_ID`. Object ids are the only key-shaped field on this wire |
| Key reference | `KEY_REF_MAX` | `mechanics/loam_limits.rs`, asserted equal to `storage.object`'s `KEY_REF_MAX` in the provider: 64 bytes, opaque, refused past it |
| Arena slot | `BindingSlot::{root_bytes,path_bytes,object_id_bytes}` | Sized to the ceilings; `path_len` is `u16` because `MAX_PATH` exceeds `u8` on host |
| Snapshot record | `loam_snapshot::REC_SIZE` | Derived: 423 B embedded, 1287 B host |
| Composed write | `admin_router_body::{NS_PATH_BUF,NS_ROOT_BUF}` | Sized from `MAX_PATH`/`MAX_ROOT`. An independent buffer here would be a second, smaller, undeclared ceiling refusing a key the namespace accepts |
| State machine | `state::key_fits`, `ApplyError::KeyTooLong` | Defence in depth: keeps "accepted but not storable" unrepresentable even if a caller bypasses the wire |

## Arena capacity

The per-instance live-record budget. `ModuleState` is heap-allocated
by the fluxor kernel, so raising one of these raises that module's
memory budget linearly.

| Cap | Symbol | embedded | host | Binds instead / notes |
|---|---|---|---|---|
| Namespace bindings | `NAMESPACE_SLOTS` | 64 `minimal` / 256 `embedded` | 8192 | NOT a capacity ceiling while the snapshot tier is on: the arena is a hot cache over the durable snapshot, so a bind into a full arena retries behind an eviction of one snapshot-covered slot, and more bindings than slots is a working-set question — `ns_scales_past_arena_capacity_via_snapshot` drives `NAMESPACE_SLOTS + 512` through the real step loop. With no active snapshot to evict against — and on `minimal`, where the tier is compiled out — the arena IS the set and a bind past it is refused. Slot is 592 B embedded, 1456 B host — the host arena is therefore 11,927,552 B (11.375 MiB) per instance, the direct cost of storing a full-length S3 key, its content type and its key reference inline. Pinned by `binding_slot_matches_the_size_the_limit_register_quotes` |
| Object descriptors | `OBJECT_SLOTS` | 64 `minimal` / 256 `embedded` | 8192 | A true ceiling — whole-set arena, so object count is hard-capped per node. The snapshot treatment that makes `NAMESPACE_SLOTS` a cache has no counterpart here yet |
| Body slots | `BODY_SLOTS` | 16 `minimal` / 64 `embedded` | 8192 | NOT a ceiling on bodies held: the slot table is an index over the on-disk inventory, and an `OP_SCAN` lists the root directory itself, so a body past a full table is swept, scrubbed and collected like any other. A PUT past a full table is stored and acknowledged unindexed, and a GET reads it from disk and verifies it. It bounds working-set lookup |
| Block-source resident extents | `VOLUME_EXTENT_SLOTS` | 8 `minimal` / 32 `embedded` | 32 | Policy: extents a `loam_volume` holds at once, each an `EXTENT_CAP` buffer (1 MiB at 32). A commit carries up to this many less two, and uploads its map pages whole however few it carries, so a larger batch spends less of the volume's traffic on map pages and fewer round trips per extent. Bounds hit rate and batch size, not capacity |

## Deliberate caps

Policy ceilings and sanity bounds. Values are the same on both
profiles unless a row says otherwise — which is itself worth
recording: several of these are correct for a Pi and wrong for a
server, and are listed under Known gaps below.

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Single-shot body | `MAX_BODY` | `mechanics/loam_body_wire.rs` | 61440 | Policy: the largest body one PUT/GET carries, and the chunk size of the streaming family. **Serves two masters** — a throughput knob on a server, the routers' largest arena allocation on a Pi (`READ_BUF` and `SCRATCH` are `MAX_BODY + 64` in the body and fan-out routers, `+ 128` in `admin_router`). Un-profiled |
| Largest object, ever | `MAX_STREAM_TOTAL` | `mechanics/loam_body_wire.rs` | 1 GiB | Policy: the declared total a streamed write may reach. This is a **product ceiling** — no object of any kind exceeds it — and is un-profiled |
| Fleet members | `MAX_FLEET` | `replicated/loam_placement_wire.rs` | 16 | Policy: the fleet-epoch snapshot is a fixed-size broadcast record. This caps a cluster at sixteen members on every profile, which is the real ceiling behind any "scales to cloud volumes" claim |
| EC shards | `MAX_SHARDS` | `mechanics/loam_ec.rs` | 16 | Policy: k+m for one body. Bounds the Cauchy matrix and the shard tables; 16 shards over a 16-member fleet is the widest geometry the placement can distribute |
| Concurrent streamed writes | `WRITE_SESSIONS` | `mechanics/loam_limits.rs` | 2 `minimal` / 5 `embedded` / 17 `node` / 65 `server` | Policy: each session holds a temp-file handle and an incremental hash. Above `minimal`, `ADMIN_STREAMED_PUTFILE` and one for the scrub's copy of a large body. Asserted at least `OBJECT_STREAMS`, so every upload a provider holds open can commit at once |
| Open inventory enumerations | `SCAN_WALKS` | `mechanics/loam_limits.rs` | 1 `minimal`, `embedded` / 2 `node`, `server` | Policy: directories a `body_store` keeps open between `OP_SCAN` pages, one for the orphan sweep and one for the scrub, each an open file at the `fs` provider. Another enumeration takes the stalest one's place, and that one re-reads the directory up to its cursor when it goes on |
| Body settling time | `BODY_SETTLE_MS` | `mechanics/loam_limits.rs` | 120000 | Policy: how long after a write a `body_store` behind a fan-out or erasure-coding router refuses to delete the body for an orphan sweep, since the write may be another node's and its bind still on the way. A bind held up for longer than this can lose its body to a sweep. It also delays what a sweep frees, by as much |
| Settling places | `SETTLE_SLOTS` | `mechanics/loam_limits.rs` | `BODY_SLOTS` | Derived: write times a `body_store` remembers, 4 B each, shared by the digests that fall in one place. A collision keeps a body for longer, never for less. A power of two |
| Scrub copies queued | `COPIES` | `replicated/body_fanout_router_body.rs` | `MAX_SCAN_DIGESTS` | Derived: bodies larger than one record waiting for the scrub to copy them. One page finds no more, and the next page waits for them |
| Proposals in flight | `PROPOSER_PENDING` | `mechanics/loam_limits.rs` | 256, or 1024 on `server` | Policy: a proposal past the table is REFUSED to the producer, never dropped. Bounds how deep a leader-loss window gets before back-pressure reaches the writer |
| Router joins in flight | `ROUTER_PENDING` / `ROUTER_JOINS` | `mechanics/loam_limits.rs` | 64·32, or 256·128 on `server` | Policy: outstanding upstream requests per fleet member (the table is `MAX_FLEET × ROUTER_PENDING`) and the per-request fan-out join records |
| Admin ops in flight | `ADMIN_PENDING` | `mechanics/loam_limits.rs` | 64, or 256 on `server` | Policy: bounds the correlation table on the front door |
| Composed writes in flight | `ADMIN_PUTFILE` | `mechanics/loam_limits.rs` | 16, or 64 on `server` | Policy: concurrent three-stage `PUT_FILE` state machines |
| Streamed composed writes | `ADMIN_STREAMED_PUTFILE` | `mechanics/loam_limits.rs` | 4 `minimal`, `embedded` / 16 `node` / 64 `server` | Policy: concurrent streaming `PUT_FILE` sessions; pairs with `WRITE_SESSIONS`. Asserted at least `OBJECT_STREAMS`: an upload the provider accepted is never refused at its commit |
| Router streams | `ROUTER_STREAMS` | `replicated/body_fanout_router_body.rs` | `ADMIN_STREAMED_PUTFILE` | Derived: one fanned-out streamed write per streamed composed write the admin plane can hold |
| Ops per step | `OPS_PER_STEP` | `mechanics/loam_limits.rs` | 4 everywhere except 8 on `server` | Policy: the cooperative step budget. A FAIRNESS knob as much as a throughput one — every module shares the lane. Deliberately NOT lowered on `minimal`: it would save ~512 bytes against a 256 KiB arena while halving the throughput of the slowest device, and what makes a constrained profile is arena capacity and feature tiers, not pacing. `loam_load_gen` is paced separately, by the row below |
| Load-generator ops per step | `LOAD_GEN_OPS_PER_STEP` | `app/loam_load_gen/mod.rs` | 8 everywhere | Policy: records the generator offers per step. Deliberately independent of `OPS_PER_STEP` and un-profiled — the generator's job is to outrun the plane it measures, so pacing it with the plane would make the generator the thing under test, and a load figure that moved with the profile would not be comparable across profiles |
| Decision-record payload | `MAX_INNER` | `mechanics/loam_decision_wire.rs` | 2038 | Contract: a `Propose` is one clustor command, and clustor's `replica_facade::MAX_COMMAND_BYTES` is 2048, 10 of which are the Propose header. The bridge asserts the two agree. A larger record is refused before it is logged. Every metadata record fits except, on `node` and `server`, a Rename whose two paths together pass about 1.9 KiB, which a replicated namespace refuses. A `Committed` record adds `COMMITTED_HDR` (80 B of commit proof and framing) on top, which is what the reassembly buffers on that path are sized against |
| Records per log fence | `GROUP_RECORDS` | `mechanics/wal_io.rs` | 32 | Policy: records one `FSYNC` covers at most. They share the one `MAX_WAL_REC` frame buffer, so long ones make a smaller group, and the rest go with the next |
| WAL record | `MAX_WAL_REC` | `mechanics/wal_io.rs` | 4096 | Policy: at least `PROPOSE_HDR + MAX_INNER`, since the proposer logs the Propose verbatim, and room for the longest record a standalone namespace logs itself (a Rename between two maximal paths) |
| Extent size | `MAX_EXTENT_SIZE` | `mechanics/loam_volume_map_wire.rs` | 61440 (`MAX_BODY`) | An extent version is one content-addressed body, so it cannot exceed what one PUT carries. Written as a literal because that wire is `#[path]`-included by consumers that name the body wire differently; `an_extent_fits_one_body` pins it to `MAX_BODY` |
| Map page entries | `PAGE_ENTRIES` (`P`) | `mechanics/loam_volume_map_wire.rs` | 1024 | Protocol: digests per root or leaf page, fixed by the map format and not profiled — every reader of a map must agree on it. A power of two, so an index splits into (leaf, slot) with a shift. Also sizes `admin_router`'s `gc_leaves` (32 KiB), the one depth-2 root's leaf list the GC walk holds |
| Map depth | `MAX_DEPTH` | `mechanics/loam_volume_map_wire.rs` | 2 | Protocol: the depth is fixed at creation as the smallest that covers the volume, and a volume needing a third level is refused rather than created. Binds the volume size at `P² × extent_size`: 32 GiB at 32 KiB extents, 60 GiB at `MAX_EXTENT_SIZE` |
| Map page | `MAX_PAGE_LEN` | `mechanics/loam_volume_map_wire.rs` | derived, 32804 | Derived: `ROOT_HDR + P × 32`. Asserted at compile time to fit one body |
| Volume roots page | `MAX_VOLUME_ROOTS` | `mechanics/loam_wire.rs` | 6 | Policy: map-root digests per `OP_VOLUME_ROOTS` response, so a page fits the namespace's 256-byte reply. Each page examines at most 128 arena slots or snapshot records (`ROOTS_SCAN_PER_CALL`), so the walk's per-step cost is bounded at snapshot scale |
| Block-source extent | `EXTENT_CAP` | `replicated/loam_volume_body.rs` | 32768 | Policy: the largest extent `loam_volume` holds, the largest power of two under `MAX_EXTENT_SIZE`. The module moves through a volume by shifts, so an extent size that is not a power of two, or is larger, is refused at attach (`INVALID`) rather than divided by |
| Block-source resident extents | `EXTENT_SLOTS` | `replicated/loam_volume_body.rs` | `VOLUME_EXTENT_SLOTS` | Profiled (above): extents `loam_volume` holds at once, staged or clean. A clean extent is evicted oldest first; a read past it is fetched again |
| Block-source staged extents | `STAGED_MAX` | `replicated/loam_volume_body.rs` | derived, `EXTENT_SLOTS - 2` | Policy: extents written and not yet committed. A write that would stage one more starts a commit and waits for it, so a consumer that never flushes still commits in bounded steps. Held below `EXTENT_SLOTS` so a read can always fetch |
| Block-source leaf pages | `LEAF_SLOTS` | `replicated/loam_volume_body.rs` | 2 | Policy: depth-2 map leaves resident at once (64 KiB). A leaf covers 32 MiB at 32 KiB extents; a cold leaf costs one map read before its extent |
| Block-source fetch requests | `WANT_SLOTS` | `replicated/loam_volume_body.rs` | 4 | Policy: extents stalled requests may ask to have fetched at once. One request touches at most two extents, so a full table is re-asked on the next pass, never lost |
| Block-source queue | `QUEUE_DEPTH` | `replicated/loam_volume_body.rs` | 8 | Policy: requests queued or completed and not yet reaped, reported as `CAPS.queue_depth`. `SUBMIT` past it answers `RETRY` |
| Block-source admin frame | `IO_CAP` | `replicated/loam_volume_body.rs` | derived, 32868 | Derived: `MAX_PAGE_LEN + 64`, the largest frame the volume path sends or receives (a map page's PUT or GET). Every exchange but a commit's extent PUTs is one at a time, so one buffer serves both directions; an ack longer than it fails the device closed |
| List page | `MAX_LIST_PAGE` | `mechanics/loam_wire.rs` | 16 | Policy: paths per LIST response, so one response stays under the 4 KiB record bound at any key length |
| Object scan page | `MAX_OBJ_SCAN` | `mechanics/loam_object_wire.rs` | 16 | Policy: descriptors per scan page, for the orphan GC's bounded sweep |
| Body scan page | `MAX_SCAN_DIGESTS` | `mechanics/loam_body_wire.rs` | 4 | Policy: digests per `OP_SCAN` page — the unit of both GC and scrub progress |
| Compaction records per step | `CMP_RECORDS_PER_STEP` | `mechanics/namespace_pic_body.rs` | 32 | Policy: snapshot records one step merges before yielding. An unbounded merge would stall every module sharing the lane |
| WAL replay records per step | `REPLAY_PER_STEP` | `mechanics/namespace_pic_body.rs` | 512 | Policy: WAL records `replay_slice` hands to the arena in one boot step. The fs contract no longer waits inside a call, so a boot is a step machine, and this bounds one step of it: a log longer than this boots across more steps rather than holding one step past its deadline. Larger than the other WAL replays because a namespace log is the longest-lived and its records are cheap arena applies. At the bound the step yields with the replay cursor, and any record whose apply is undecided (`replay_hold`), kept for the next step; requests stay unread until the boot finishes. Enforced by the `while handed < REPLAY_PER_STEP` loop |
| Raft/object WAL replay per step | `WAL_REPLAY_PER_STEP` | `replicated/raft_proposer_body.rs`, `mechanics/object_pic_body.rs` | 64 | Policy: replayed records handed to the pending table (raft proposer) or the arena (object index, block allocator) per boot step, passed as the `max` of `WalReplay::poll`. Same reason as `REPLAY_PER_STEP`: a long log spans more steps rather than one long one. 64 because each record here is applied with more per-record work than a namespace bind, and these modules share the lane with the namespace during a cold boot. At the bound `poll` answers with the cursor in `WalReplay` and the boot resumes from there on the next step; nothing is dropped. Restated per module, like `DIGEST_LEN`, so each stays independently includable |
| Body-store sweep entries per step | `SWEEP_ENTRIES_PER_STEP` | `mechanics/body_store_body.rs` | 256 | Policy: directory entries an `OP_SCAN` examines in one step (listing bodies, filling free slots, removing dead `.wip_`/`.pub_` temporaries). Each call is bounded, but a root with many bodies is not, and a step must be. 256 is about one `DIR_BUF` READDIR batch at typical name lengths. At the bound the SCAN parks with its READDIR batch and place held in its `Walk`, and the next step carries on from the same entry; the SCAN is answered once its page is full or the directory ends, and requests behind it wait. Enforced by the `budget` count in `handle_scan` |
| Body-store commit copy rounds per step | `COPY_ROUNDS_PER_STEP` | `mechanics/body_store_body.rs` | 8 | Policy: read-then-write rounds a streamed commit's copy makes in one step on the name-fence tier, where the temporary is copied to the content path instead of renamed. Each round moves at most `MAX_BODY`, so a step moves at most about 480 KiB, while a streamed body can be up to `MAX_STREAM_TOTAL`. At the bound the commit yields in `WC_COPY` with its read and write offsets in `job` and resumes from there. The commit is not acknowledged and later requests are not read until it finishes. Enforced by the `rounds` count in `handle_wcommit` |
| Rename argument | `RENAME_PATHS_MAX` | `mechanics/fs_names.rs` | derived, 516 | Derived from the longest pair any caller renames: a WAL rotation's staging log onto its WAL, `(WAL_PATH_BUF + WAL_STAGE_SUFFIX_LEN) + WAL_PATH_BUF`, with `WAL_PATH_BUF` (256) the one WAL-path value in `mechanics/loam_limits.rs` that every WAL module's `wal_path` buffer takes and `WAL_STAGE_SUFFIX_LEN` (4, `.rot`) the type of `wal_io`'s suffix array. The argument `fs_names::rename` frames on its stack is `RENAME_ARG_LEN = RENAME_FRAMING (two u16 lengths) + RENAME_PATHS_MAX`. It is a stack buffer because the frame must be rebuilt byte-identically on every re-ask of an `IN_PROGRESS` rename. Each renamer asserts at compile time that its own pair fits: `wal_io` (`ROTATE_PATH_BUF + WAL_PATH_BUF`) and `body_store_body` (`2 × PATH_BUF`, which covers both the `.pub_` staging rename and the `.wip_` commit rename). So no path a module accepts reaches the bound; a pair past it from some other caller is refused `INVALID` before any provider call. `a_wal_at_the_longest_path_rotates` pins it: a WAL path at `WAL_PATH_BUF` used to exceed a hand-written 512 and was never rotated |
| Snapshot generation path | `SNAP_PATH_MAX` | `mechanics/loam_snapshot.rs` | derived, 262 | Derived: the longest WAL path (`WAL_PATH_BUF`, 256) plus the 6-byte `.snapA`/`.snapB` suffix (`SNAP_SUFFIX_LEN`, the type of the suffix array `snap_path` writes). It sizes `SnapWriter::path` and the stack buffers `snap_path` fills when opening, compacting and reopening a generation. Because it is derived from the WAL path buffer, every WAL path a module holds has both generation names. A longer path from elsewhere is refused rather than clipped: `snap_path` answers 0, so that generation is treated as absent and no compaction is started, and `SnapWriter::start` also refuses it |
| Provider spill | `SPILL_MAX` | `mechanics/object_provider_body.rs` | `MAX_BODY` (61440) | Derived: bytes a streamed upload handed over that its spool file has not taken yet, either written while the file was still being created or the tail of a short `WRITE`. Under the non-blocking contract a stream write can no longer wait for the file, so the bytes wait here. One chunk (`MAX_BODY`) is the most one call hands over, and the spill is held by one spool at a time. When the spill is another spool's or has no room, a write with nothing yet in the file answers `RETRY` and the caller retries. A write that has partly reached the file but cannot hold the rest fails the spool (`IO_FAILED`), and the stream is not committed. Enforced in `spill_take` |
| Counter drain per step | `MAX_DRAIN_PER_STEP` | `app/loam_throughput_counter/mod.rs` | 32 | Policy: records the counter consumes per step, so a fast producer cannot monopolise it |
| Surface writes held | `NS_WRITE_SLOTS` | `mechanics/namespace_pic_body.rs` | 8 | Policy: `storage.namespace` writes taken and not yet collected, over every caller. Each holds its request whole, which is how a repeated ask is told from a second write. Past it `RETRY`, with nothing taken |
| Namespace partitions | `NAMESPACE_PARTITIONS`, locally `NS_PARTITIONS` | `mechanics/loam_limits.rs`, `mechanics/namespace_pic_body.rs` | 1 `minimal` / 4 `embedded` / 16 otherwise | Policy: partitions of the metadata plane one `namespace_router` keeps, each with its own position in the group's log, leases and reservations. They share the arena. A `partitions` param past it is refused at construction. A power of two, which the heartbeat's cursor relies on |
| Requests awaiting commit | `NAMESPACE_INFLIGHT`, locally `INFLIGHT` | `mechanics/loam_limits.rs`, `mechanics/namespace_pic_body.rs` | 64 `minimal` and `embedded` / 256 `node` / 1024 `server` | Policy: channel requests a replicated router holds an answer for. Answers keep the order of the requests, so a read behind an unanswered write waits with it. Past the table, requests stay in their channel |
| Commits per step | `COMMITS_PER_STEP` | `mechanics/namespace_pic_body.rs` | 64 | Policy: committed and snapshot records the router takes off its stream per step where none has to be logged. Commits that do are taken a group at a time, `GROUP_RECORDS` at most, under one fence |
| Changes a doorbell can place | `RECENT_CHANGES` | `mechanics/namespace_pic_state.rs` | 64 | Policy: the last changes the arena can name the slot of, which is how a step rings only the subscriptions its own changes touch. Past it every slot is looked at, and no change goes unrung. A power of two |
| Logged commit | `COMMIT_AT_MAX` | `mechanics/namespace_image.rs` | derived, 2064 | Derived: a commit's plane, partition and place in the group's log, and `MAX_INNER`. Fits `MAX_WAL_REC` |
| Partition state record | `PART_STATE_MAX` | `mechanics/namespace_image.rs` | derived, 498 | Derived: a partition's position, the last id taken from each of `GC_NODES` nodes, and its `GC_RESERVE_MAX` reservations. In an image, and in a rotated log |
| Nodes a sweep is remembered for | `GC_NODES` | `mechanics/namespace_image.rs` | 8 | Policy: nodes whose last reservation id a partition keeps, which is how a record that arrives twice is told from a new one. Nodes whose ids agree modulo 8 share an entry, so a larger group may forget one |
| Image record | `IMAGE_REC_MAX` | `mechanics/namespace_image.rs` | derived | Derived: the larger of `PART_STATE_MAX` and `REQUEST_RECORD_MAX`, the two records an image is made of |
| Image records per step | `IMAGE_PER_STEP` | `mechanics/namespace_image.rs` | 32 | Policy: bindings written to an image, or cleared for one, per step. Matches `CMP_RECORDS_PER_STEP`: each may cost a snapshot read |
| Image piece | `SNAP_PIECE_MAX` | `mechanics/loam_decision_wire.rs` | 2000 | Contract: image bytes one record carries between the router and the bridge, below clustor's chunk body (`XFER_CHUNK_BODY`), which the bridge asserts. An image has no length limit of its own here |
| Plane partitions | `MAX_PARTITIONS` | `replicated/raft_proposer_body.rs`, `replicated/clustor_bridge_body.rs` | 64 | Contract: what one clustor `consensus` and `durability` pair hosts. The namespace's own ceiling binds first; a group may carry partitions no router keeps |
| Bridge records and frames | `clustor_bridge_body::{RECORD_MAX,FRAME_MAX,OUT_MAX}` | `replicated/clustor_bridge_body.rs` | derived | Derived: the longest loam record on a bridge stream, clustor's longest application snapshot frame, and the longest frame the bridge writes back |
| Proposer result | `RESULT_MAX` | `replicated/raft_proposer_body.rs` | derived, 2118 | Derived: the larger of a `Committed` record and an image piece, held whole when the results channel is full |
| Open namespace handles | `NS_OPEN_MAX` | `mechanics/namespace_pic_body.rs` | 16 | Policy: an open past the table is refused; each handle costs cursor state |
| Change window | `change_horizon` | `mechanics/namespace_pic_state.rs` | dynamic | Not a constant but a ceiling all the same, and it belongs here for the same reason the others do: it bounds what `namespace::CHANGES` can answer. The arena is a hot cache, so a delta window is serviceable only while the evidence is resident; below the horizon — a slot, live or tombstone, evicted from the arena — the answer is LOST, never a silently short window. A `CHANGES` page is bounded by the caller's buffer, never by a count: it is cut at the highest revision whose window fits, and the rest pages |
| Snapshot manifest entries | `MAX_ENTRIES` | `mechanics/loam_manifest_wire.rs` | `u32::MAX` | The format's own ceiling — the count field is a `u32` — and deliberately NOT the binding one: a manifest is an ordinary body, so `MAX_STREAM_TOTAL` binds first, at roughly 31 million entries on every profile. Registered because `encode` refuses past it rather than truncating; a manifest that silently stopped at some count would lie about what the snapshot contains |
| Quota-bearing roots | `MAX_QUOTA_ROOTS` | `mechanics/object_pic_state.rs` | 32 | Policy: roots that can carry usage or a ceiling at once. Bounds TENANTS, not keys — a root appears only once it holds an object or has a quota set. A `set_quota` past the table is REFUSED rather than silently not applied: a quota an operator believes is in force but is not is worse than no quota |
| Subscription index | `SUB_INDEX_MAX` / `SUB_PAGES_MAX` | `mechanics/namespace_pic_body.rs` | 16384 handles / 1024 page pointers | Format bound, not a capacity: subscription handles occupy the band `SUB_HANDLE_BASE .. + SUB_INDEX_MAX`, and the state's page-pointer table (`SUB_INDEX_MAX / SUB_PAGE_RECORDS` entries) is that band's width. The records themselves are not preallocated: they come from the module's heap a page (`SUB_PAGE_RECORDS` = 16) at a time as subscriptions arrive, are kept on a free list when they end and reused before another page is asked for, and are never returned. The heap is sized at pack time by the manifest's `heap_per_demand` (`bytes_each` = `SUB_RECORD_HEAP_BYTES`, `base` = `SUB_ARENA_BASE`) from the graph's planned `store_subs`, and binds long before the band: a spent heap is SUBSCRIBE's `NO_MEMORY`, counted in `subs_refused` and `subs_heap_denied`, after dead subscriptions (module occupancy gone, event moved) are swept |
| Subscription prefix | `SUB_PREFIX_MAX` | `mechanics/namespace_pic_body.rs` | 255 | Format bound: the longest key a `CHANGES` record names (`STORAGE_KEY_MAX`); a longer prefix could match nothing it could report, so SUBSCRIBE refuses it `INVALID`. The same on every profile, which keeps one record's heap cost a single `bytes_each` figure |
| Subscriptions per owner | `NAMESPACE_SUB_QUOTA` | `mechanics/loam_limits.rs` | 256, or the instance's `sub_quota` param | Policy: one workload owner's share of the subscriptions, so one owner cannot spend the heap they share; the system owner is bounded by the heap alone. Past it `NO_MEMORY`, after the owner's dead subscriptions are swept |
| Relist cursor | `CURSOR_MAX` | `mechanics/namespace_pic_body.rs` | derived, `min(MAX_PATH, STORAGE_KEY_MAX)` | Derived: the longest key a `CHANGES` relist continuation token (`[T_RELIST][pinned u64][cursor]`) names, inside the contract's `TOKEN_MAX`. Every relist page keeps its trailer for a token of that length; a key in range longer than it is refused `OVERFLOW`, as `LIST` refuses one, rather than relisted short |
| GC reservations | `GC_RESERVE_MAX` | `mechanics/namespace_pic_body.rs` | 4 | Policy: concurrent orphan-GC reservations per partition. Logged and replayed with the records they order, and carried into a rotated log, so a bind one refused is refused again; those still standing when the replay ends are dropped, as the restart ended their sweep. While any is held the namespace refuses to open a volume flush |
| Reservation lifetime | `GC_RESERVE_TTL_MS` | `mechanics/loam_limits.rs` | 600000 | Policy, and like the lease TTL a commitment every replica judges the same: a reservation stands until a record stamped later than this past its own, so a node that stops mid-sweep does not hold the volumes' flushes for good. A sweep stops deleting at half of it, and releases. The other half is the allowance for two nodes' clocks |
| Volume writer leases | `LEASE_SLOTS` | `mechanics/loam_limits.rs` | 16 | Policy: volumes one namespace instance tracks a writer lease for. An entry outlives its lease, since its fence is what the next holder's counts from; an ended or expired entry is recycled only by folding its fence into the table's floor, so no fence is ever reissued. An acquire for a new volume past a table of live leases is refused busy |
| Lease TTL | `LEASE_TTL_MAX_MS` | `mechanics/loam_limits.rs` | 300000 | Policy, and a protocol commitment rather than an arena size — every replica judges the same record, so it is not profiled. Bounds how long a crashed writer keeps a volume from its successor; an acquire or renew asking for more, or for 0, is refused as malformed |

## Sessions, frames and the applet

The admin plane's sessions, the body plane's frames, the storage
provider and the operator applet. Each is refused past, never
clamped: a request past `REQUEST_MAX` closes its session, a session
past a gate's table is closed at accept, a provider table past its
ceiling answers `BUSY` or `NO_MEMORY`.

| Cap | Symbol | Source | Value | Reason |
|---|---|---|---|---|
| Admin request | `REQUEST_MAX` | `mechanics/loam_admin_wire.rs` | derived, 61979 (160-byte paths) / 62843 (1024) | Derived: a single-frame `PUT_FILE` of a whole body under the longest root, path, expected object id, content type and key reference. What a receiver framing requests from a stream holds; a request past it is refused |
| Admin lease request | `LEASE_REQ_MAX` | `mechanics/loam_admin_wire.rs` | derived | Derived: a lease request under the longest root and path. Sizes the volume's renewal buffer, which is its own so a renewal goes out beside the exchange in flight |
| Admin answer | `RESPONSE_MAX` | `mechanics/loam_admin_wire.rs` | derived, 61450 | Derived: a whole body read back. A listing page is asserted below it |
| Admin listing page | `LIST_PAGE_MAX` | `mechanics/loam_admin_wire.rs` | 16 | Policy: the namespace's own page, so a `LIST_FILES` page is one namespace page joined with its objects |
| Namespace request record | `REQUEST_RECORD_MAX` | `mechanics/loam_wire.rs` | derived | Derived: a bind of the longest key, object id and content type |
| Namespace listing page | `LIST_RESP_MAX` | `mechanics/loam_wire.rs` | derived | Derived: `MAX_LIST_PAGE` entries of the longest path, object id and content type |
| Object descriptor record | `PUT_RECORD_MAX` | `mechanics/loam_object_wire.rs` | derived | Derived: the longest descriptor, with its root and path. `object_index` reads into a buffer this size |
| Body record | `loam_body_wire::RECORD_MAX` | `mechanics/loam_body_wire.rs` | derived, 61477 | Derived: opcode, digest, length and `MAX_BODY` |
| Body frame | `FRAME_MAX` (`body_frame::RECORD_MAX`) | `mechanics/body_frame.rs` | derived, 61485 | Derived: `[len][cid]` and the largest body record. A body channel's `remote_channel` entry names it as its `max_record`, so both ends of a remote member refuse the same frames |
| Write-ack fence | `loam_wire::ACK_FENCE_MAX`, `loam_admin_wire::ACK_FENCE_MAX` | `mechanics/loam_wire.rs`, `mechanics/loam_admin_wire.rs` | 62 | Derived: fluxor's fence wire maximum (`fence::WIRE_MAX_LEN`, asserted equal in the namespace). The fence a write achieved rides its ack; a longer one is refused, never cut |
| Namespace write ack | `WRITE_ACK_MAX` | `mechanics/loam_wire.rs` | derived, 64 | Derived: opcode, fence length and the largest fence |
| Content type | `CONTENT_TYPE_MAX` | `mechanics/loam_limits.rs` | 128 | Policy: what an S3 server stores for `Content-Type`. Stored inline in the binding slot, WAL and snapshot record; refused at the wire past it |
| Manifest record | `loam_manifest_wire::RECORD_MAX` | `mechanics/loam_manifest_wire.rs` | derived | Derived: the record header, the longest key, content type and key reference |
| Manifest header | `HEADER_MAX` | `mechanics/loam_manifest_wire.rs` | derived | Derived: the header and the longest root |
| Router request queues | `NS_QUEUE`, `OBJ_QUEUE` | `mechanics/admin_router_body.rs` | derived, `ADMIN_PUTFILE` × the largest request record | Policy: requests the router holds for the namespace and the object index while their channels drain — one of the largest per composed write — so a momentarily full channel delays a request instead of refusing it. A request finding its queue full is refused `BUSY` |
| Router body queue | `BODY_QUEUE` | `mechanics/admin_router_body.rs` | derived, 2 × `FRAME_MAX` | Policy: body frames held for the body plane while its channel drains; work that could forward another frame is admitted only while a whole one fits |
| Composed write retries | `ADMIN_WRITE_RETRIES` | `mechanics/loam_limits.rs` | 8 | Protocol: a conditional bind that loses to another writer this many times in a row is refused `BUSY` |
| Network admin sessions | `ADMIN_SESSIONS` (`admin_gate_body::NET_SESSIONS`) | `mechanics/loam_limits.rs` | 1 `minimal` / 4 `embedded` / 16 `node` / 64 `server` | Policy: mutual-TLS sessions one gate serves, each holding its grants and a whole request's reassembly. A connection past it is closed at accept |
| Link admin sessions | `ADMIN_LINK_SESSIONS` (`admin_gate_body::LINK_SESSIONS`) | `mechanics/loam_limits.rs` | 4 `minimal` / 32 otherwise | Policy: in-graph sessions — a storage provider opens one per grant, a volume one. A session past it is refused at its first record |
| Scope depth | `ADMIN_SCOPE_DEPTH` | `mechanics/loam_limits.rs` | 32 | Policy: `/` separators of `root/path` a grant's scope may sit below. Each prefix tried costs a SHA-256; a grant scoped deeper admits nothing, never a shallower scope |
| Gate request record | `admin_gate_body::RECORD_MAX` | `mechanics/admin_gate_body.rs` | derived, `4 + REQUEST_MAX` | Derived: a link record's session header and the largest request |
| Gate answer | `ANSWER_MAX` | `mechanics/admin_gate_body.rs` | derived, `4 + RESPONSE_MAX` | Derived: the same for answers |
| Gate reassembly | `admin_gate_body::RX_MAX` | `mechanics/admin_gate_body.rs` | derived | Derived: one whole request and the network fragment behind it |
| Gate presentation frame | `CAP_FRAME_MAX` | `mechanics/admin_gate_body.rs` | derived | Derived: the capability contract's largest presentation |
| Peer identity | `ID_MAX` | `mechanics/admin_gate_body.rs` | 32 | Derived: `peer_identity`'s fingerprint, which a session's lease holders are bound to |
| Network frame | `NET_FRAME_MAX` | `mechanics/admin_gate_body.rs`, `mechanics/admin_client.rs` | derived, 1483 | Derived: one `net_proto` frame as the transport writes it — the `net_in` port's `accepts_record` (`NET_IN_ACCEPTS_RECORD`), which is `tls.clear_out`'s `max_record`; the composer refuses an edge whose producer writes more |
| Network data | `NET_DATA_MAX` | `mechanics/admin_client.rs` | derived, 1478 | Derived: the data one such frame carries (`net_proto::data_capacity(NET_IN_ACCEPTS_RECORD)`), the fragment a client's reassembly keeps room for |
| Network send | `SEND_MAX` | `mechanics/admin_gate_body.rs`, `mechanics/admin_client.rs` | derived, 8192 | Derived: the bytes one `CMD_SEND` carries (`net_proto::data_capacity(NET_OUT_MAX_RECORD)`), the `net_out` port's `max_record` (8197) that `tls.clear_in` accepts; a longer answer or request goes as several |
| Gate command frame | `CMD_FRAME_MAX` | `mechanics/admin_gate_body.rs` | derived, 6 | Derived: the longer of the two commands the gate's listener sends, `CMD_BIND` and `CMD_CLOSE`, with its header |
| Client chains | `MAX_CHAINS` | `mechanics/admin_client.rs` | 8 | Derived: what one session may hold (`MAX_SESSION_GRANTS`); a capability file with more is refused |
| Capability file | `CAP_FILE_MAX` | `mechanics/admin_client.rs` | derived, 11008 | Derived: `MAX_CHAINS` lines of the longest chain text |
| Client authority | `AUTHORITY_MAX` | `mechanics/admin_client.rs` | 128 | Policy: the longest `host[:port]` a client dials |
| Client reassembly | `admin_client::RX_MAX` | `mechanics/admin_client.rs` | derived | Derived: one whole answer and the fragment behind it |
| Client presentation answer | `CAP_ANSWER_FRAME_MAX` | `mechanics/admin_client.rs` | derived | Derived: the capability contract's granted answer |
| Volume capability path | `CAP_PATH_MAX` | `replicated/loam_volume_body.rs` | 255 | Policy: the `capability` parameter's longest path |
| Body members | `ROUTER_MEMBERS` | `mechanics/loam_limits.rs` | 2 `minimal` / 4 `embedded` / 8 `node`, `server` | Policy: members one body router wires, each with a frame's send buffer. A graph wiring one past it is refused at construction |
| Member deadline | `MEMBER_DEADLINE_MS` | `mechanics/loam_limits.rs` | 10000 | Protocol: how long a member has to take a frame and to answer it. Past it the answer is the member's failure, the member is read last until it answers again, and a frame it has not taken marks it stalled |
| Body members, any profile | `ROUTER_MEMBERS_MAX` | `mechanics/loam_limits.rs` | 8 | Protocol: members a router of any profile wires. What a client allows a store whose profile it does not know |
| Body answer | `BODY_ANSWER_MS` | `mechanics/loam_limits.rs` | derived, 90000 | Derived: the longest a body router takes to answer, one member deadline for each member a read falls back through and one for a member holding the router up |
| Volume ack | `ACK_TIMEOUT_MS` | `replicated/loam_volume_body.rs` | derived, 100000 | Derived: `BODY_ANSWER_MS` and one member deadline for the admin plane in front. Past it the device closes. Longer than any fallback, so a dead replica never closes a volume; a dead node is noticed sooner, at three quarters of the lease TTL |
| Provider grants | `OBJECT_GRANTS` | `mechanics/loam_limits.rs` | 4 `minimal` / 16 otherwise | Policy: capabilities one `object_provider` holds, each on a gate session of its own. Asserted within `ADMIN_LINK_SESSIONS`. Past it `PRESENT` answers `NO_MEMORY` |
| Provider requests | `OBJECT_PENDING` | `mechanics/loam_limits.rs` | 8 `minimal` / 16 `embedded` / 64 `node` / 256 `server` | Policy: requests in flight and answers not yet collected. Past it `BUSY` |
| Provider reads | `OBJECT_READS` | `mechanics/loam_limits.rs` | 1 `minimal` / 2 `embedded` / 16 `node` / 64 `server` | Policy: open `GET` handles, each a `MAX_BODY` read-ahead window. Past it `BUSY` |
| Provider streams | `OBJECT_STREAMS` | `mechanics/loam_limits.rs` | 1 `minimal` / 2 `embedded` / 16 `node` / 64 `server` | Policy: open streamed writes, each spooled to a file. Past it `NO_MEMORY` |
| Provider listings | `OBJECT_LISTS` | `mechanics/loam_limits.rs` | 1 `minimal` / 2 `embedded` / 8 otherwise | Policy: listing pages held for their askers, about 5 KiB each |
| Provider hold | `OBJECT_HOLD_MS` | `mechanics/loam_limits.rs` | 60000 | Protocol: how long a decided answer, or a grant, waits to be collected, and a request for the gate's answer, before it is dropped or answered `IO_FAILED`. The namespace surface holds its writes and their answers as long. A `PUT` whose caller stops asking before its bytes are all taken is dropped after as long, and a streamed commit the plane answers `BUSY` is retried from its spool for as long |
| Provider key | `KEY_MAX` | `mechanics/object_provider_body.rs` | 255 | Derived: the storage contract's `STORAGE_KEY_MAX` |
| Provider scope | `SCOPE_MAX` | `mechanics/object_provider_body.rs` | 255 | Derived: the storage contract's grant scope |
| Provider content type | `CTYPE_MAX` | `mechanics/object_provider_body.rs` | `CONTENT_TYPE_MAX` | Derived |
| Spool directory | `SPOOL_DIR_MAX` | `mechanics/object_provider_body.rs` | 192 | Policy: the `spool_dir` parameter's longest path; the shim's parameter takes the body's value |
| Provider volume | `VOLUME_MAX` | `app/object_provider/mod.rs` | 32 | Policy: the `volume` parameter's longest name, hashed to the provider's selector; longer is refused, never clipped |
| Spool file name | `SPOOL_NAME_MAX` | `mechanics/object_provider_body.rs` | derived, 216 | Derived: the directory and the 24 bytes a spool file's name adds |
| Provider request / answer | `object_provider_body::OUT_MAX`, `object_provider_body::RX_MAX` | `mechanics/object_provider_body.rs` | derived | Derived: a link record of the largest request, and of the largest answer |
| Applet arguments | `ARGV_MAX` | `mechanics/loam_cli_body.rs` | 8192 | Policy: the argv record; its port is sized to it, so a longer one never arrives and the applet answers with help |
| Applet argument count | `MAX_ARGS` | `mechanics/loam_cli_body.rs` | 24 | Policy: more is refused |
| Applet output | `loam_cli_body::OUT_MAX` | `mechanics/loam_cli_body.rs` | 65536 | Policy: stdout held before it is written; output goes out in whole lines past `OUT_FLUSH`, and output past it fails the command rather than being cut |
| Applet file path | `loam_cli_body::PATH_MAX` | `mechanics/loam_cli_body.rs` | 1024 | Policy: the longest local file path a command takes; one it writes is 5 bytes shorter, for the `.part` it is staged under |

### Local names for registered ceilings

A body that uses a ceiling many times names it locally. Each local name
takes the register's constant rather than restating a number, so it is
the same ceiling and not a second one; it is recorded so that a literal
put in its place fails the gate.

| Symbol | Source | Takes |
|---|---|---|
| `ARENA_CAPACITY` | `mechanics/namespace_pic_body.rs`, `mechanics/object_pic_body.rs` | `NAMESPACE_SLOTS`, `OBJECT_SLOTS` |
| `admin_gate_body::PENDING` | `mechanics/admin_gate_body.rs` | `ADMIN_PENDING`: the gate never forwards more than the router can hold |
| `object_provider_body::{GRANTS,PENDING,READS,STREAMS,LISTS}` | `mechanics/object_provider_body.rs` | `OBJECT_GRANTS`, `OBJECT_PENDING`, `OBJECT_READS`, `OBJECT_STREAMS`, `OBJECT_LISTS` |
| `object_provider_body::{MAX_BODY,KEY_REF_MAX}` | `mechanics/object_provider_body.rs` | `MAX_BODY`, and `storage.object`'s `KEY_REF_MAX` (asserted equal to loam's) |
| `loam_cli_body::MAX_BODY` | `mechanics/loam_cli_body.rs` | `MAX_BODY` |
| `loam_wire::MAX_STRING`, `loam_admin_wire::MAX_STRING` | `mechanics/loam_wire.rs`, `mechanics/loam_admin_wire.rs` | `MAX_KEY_STRING`, for buffer sizing only; each field is checked against its own ceiling by `check_key` |
| `SPOOL_DIR_MAX` (shim) | `app/object_provider/mod.rs` | the body's `SPOOL_DIR_MAX`, so the parameter and the spool paths cannot disagree |
| `GC_QUEUE` | `mechanics/admin_router_body.rs` | derived, the larger of `MAX_OBJ_SCAN` and `MAX_SCAN_DIGESTS`: one GC page of either inventory |
| `SUB_PAGE_RECORDS` | `mechanics/namespace_pic_body.rs` | 16: subscription records per heap page (see the subscription index row) |

## Identifier widths

Loam mints no identifier space of its own: object ids are opaque
byte strings bounded by `MAX_OBJECT_ID`, bodies are addressed by
their 32-byte SHA-256 digest, and correlation ids come from
fluxor's channel vocabulary. The one width worth recording is the
digest, because several wires assume it:

| Id | Width | Symbol | Source | Notes |
|---|---|---|---|---|
| Content digest | 32 bytes | `DIGEST_LEN` | eight sites: `mechanics/loam_{body,object,ec,volume_map,admin,manifest}_wire.rs`, `mechanics/object_pic_state.rs`, `replicated/loam_placement.rs` | SHA-256. Restated per wire rather than shared, so each stays independently includable; const-equal, and a mismatch would be caught at the first cross-wire round trip |
| Lease holder | 16 bytes | `LEASE_HOLDER_LEN` | three sites: `mechanics/loam_{wire,admin_wire}.rs`, `mechanics/namespace_pic_state.rs` | Opaque, chosen by the writer; for a TLS caller the server replaces it with a truncated SHA-256 of the caller's identity and its choice, so a holder names one identity. Restated per file for the same reason as the digest; the equalities are pinned by `the_admin_and_namespace_wires_agree_on_lease_codes` and `the_state_machine_speaks_the_wires_mode_codes` |

## Machine-checked rows

The tables above, in the form `fluxor ci`'s `limit-register` phase
reads: `NAME | source | right-hand side`, the right-hand side as the
source writes it. A profiled constant is one expression over the
profile predicates in `loam_limits.rs` rather than one `cfg` per
profile, so it has one row, and retuning any profile's value changes
that row. The phase fails when a row and its source disagree, and when
a row names a constant the tables above do not.

```limit-register
SNAPSHOT_TIER | modules/common/mechanics/loam_limits.rs | !MINIMAL
MAX_ROOT | modules/common/mechanics/loam_limits.rs | 64
MAX_OBJECT_ID | modules/common/mechanics/loam_limits.rs | 96
MAX_PATH | modules/common/mechanics/loam_limits.rs | if CONSTRAINED { 160 } else { 1024 }
MAX_KEY_STRING | modules/common/mechanics/loam_limits.rs | if MAX_PATH > MAX_OBJECT_ID { if MAX_PATH > MAX_ROOT { MAX_PATH } else { MAX_ROOT } } else if MAX_OBJECT_ID > MAX_ROOT { MAX_OBJECT_ID } else { MAX_ROOT }
MAX_STRING | modules/common/mechanics/loam_object_wire.rs | super::limits::MAX_OBJECT_ID
KEY_REF_MAX | modules/common/mechanics/loam_limits.rs | 64
REC_SIZE | modules/common/mechanics/loam_snapshot.rs | 1 + MAX_ROOT + 2 + MAX_PATH + 8 + 1 + 1 + MAX_OID + 8 + 8 + 1 + CONTENT_TYPE_MAX + 1 + KEY_REF_MAX + 8 + 1
NS_PATH_BUF | modules/common/mechanics/admin_router_body.rs | super::limits::MAX_PATH
NS_ROOT_BUF | modules/common/mechanics/admin_router_body.rs | super::limits::MAX_ROOT
NAMESPACE_SLOTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 64 } else if CONSTRAINED { 256 } else { 8192 }
OBJECT_SLOTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 64 } else if CONSTRAINED { 256 } else { 8192 }
BODY_SLOTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 16 } else if CONSTRAINED { 64 } else { 8192 }
VOLUME_EXTENT_SLOTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 8 } else { 32 }
MAX_BODY | modules/common/mechanics/loam_body_wire.rs | 61440
MAX_STREAM_TOTAL | modules/common/mechanics/loam_body_wire.rs | 1 << 30
MAX_FLEET | modules/common/replicated/loam_placement_wire.rs | 16
MAX_SHARDS | modules/common/mechanics/loam_ec.rs | 16
WRITE_SESSIONS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 2 } else { ADMIN_STREAMED_PUTFILE + 1 }
SCAN_WALKS | modules/common/mechanics/loam_limits.rs | if CONSTRAINED { 1 } else { 2 }
BODY_SETTLE_MS | modules/common/mechanics/loam_limits.rs | 120_000
SETTLE_SLOTS | modules/common/mechanics/loam_limits.rs | BODY_SLOTS
COPIES | modules/common/replicated/body_fanout_router_body.rs | super::body_wire::MAX_SCAN_DIGESTS
PROPOSER_PENDING | modules/common/mechanics/loam_limits.rs | if SERVER { 1024 } else { 256 }
ROUTER_PENDING | modules/common/mechanics/loam_limits.rs | ROUTER_JOINS * ROUTER_MEMBERS
ROUTER_JOINS | modules/common/mechanics/loam_limits.rs | if SERVER { 128 } else { 32 }
ADMIN_PENDING | modules/common/mechanics/loam_limits.rs | if SERVER { 256 } else { 64 }
ADMIN_PUTFILE | modules/common/mechanics/loam_limits.rs | if SERVER { 64 } else { 16 }
ADMIN_STREAMED_PUTFILE | modules/common/mechanics/loam_limits.rs | if SERVER { 64 } else if CONSTRAINED { 4 } else { 16 }
ROUTER_STREAMS | modules/common/replicated/body_fanout_router_body.rs | super::limits::ADMIN_STREAMED_PUTFILE
OPS_PER_STEP | modules/common/mechanics/loam_limits.rs | if SERVER { 8 } else { 4 }
LOAD_GEN_OPS_PER_STEP | modules/app/loam_load_gen/mod.rs | 8
MAX_INNER | modules/common/mechanics/loam_decision_wire.rs | 2048 - PROPOSE_HDR
GROUP_RECORDS | modules/common/mechanics/wal_io.rs | 32
MAX_WAL_REC | modules/common/mechanics/wal_io.rs | 4096
MAX_EXTENT_SIZE | modules/common/mechanics/loam_volume_map_wire.rs | 61440
PAGE_ENTRIES | modules/common/mechanics/loam_volume_map_wire.rs | 1024
MAX_DEPTH | modules/common/mechanics/loam_volume_map_wire.rs | 2
MAX_PAGE_LEN | modules/common/mechanics/loam_volume_map_wire.rs | ROOT_HDR + PAGE_ENTRIES * DIGEST_LEN
MAX_VOLUME_ROOTS | modules/common/mechanics/loam_wire.rs | 6
EXTENT_CAP | modules/common/replicated/loam_volume_body.rs | 32768
EXTENT_SLOTS | modules/common/replicated/loam_volume_body.rs | super::limits::VOLUME_EXTENT_SLOTS
STAGED_MAX | modules/common/replicated/loam_volume_body.rs | EXTENT_SLOTS - 2
LEAF_SLOTS | modules/common/replicated/loam_volume_body.rs | 2
WANT_SLOTS | modules/common/replicated/loam_volume_body.rs | 4
QUEUE_DEPTH | modules/common/replicated/loam_volume_body.rs | 8
IO_CAP | modules/common/replicated/loam_volume_body.rs | map::MAX_PAGE_LEN + 64
MAX_LIST_PAGE | modules/common/mechanics/loam_wire.rs | 16
MAX_OBJ_SCAN | modules/common/mechanics/loam_object_wire.rs | 16
MAX_SCAN_DIGESTS | modules/common/mechanics/loam_body_wire.rs | 4
CMP_RECORDS_PER_STEP | modules/common/mechanics/namespace_pic_body.rs | 32
REPLAY_PER_STEP | modules/common/mechanics/namespace_pic_body.rs | 512
WAL_REPLAY_PER_STEP | modules/common/replicated/raft_proposer_body.rs | 64
WAL_REPLAY_PER_STEP | modules/common/mechanics/object_pic_body.rs | 64
SWEEP_ENTRIES_PER_STEP | modules/common/mechanics/body_store_body.rs | 256
COPY_ROUNDS_PER_STEP | modules/common/mechanics/body_store_body.rs | 8
RENAME_PATHS_MAX | modules/common/mechanics/fs_names.rs | 2 * super::limits::WAL_PATH_BUF + WAL_STAGE_SUFFIX_LEN
SNAP_PATH_MAX | modules/common/mechanics/loam_snapshot.rs | super::limits::WAL_PATH_BUF + SNAP_SUFFIX_LEN
SPILL_MAX | modules/common/mechanics/object_provider_body.rs | MAX_BODY
MAX_DRAIN_PER_STEP | modules/app/loam_throughput_counter/mod.rs | 32
NS_WRITE_SLOTS | modules/common/mechanics/namespace_pic_body.rs | 8
NS_OPEN_MAX | modules/common/mechanics/namespace_pic_body.rs | 16
MAX_ENTRIES | modules/common/mechanics/loam_manifest_wire.rs | u32::MAX
MAX_QUOTA_ROOTS | modules/common/mechanics/object_pic_state.rs | 32
SUB_INDEX_MAX | modules/common/mechanics/namespace_pic_body.rs | 0x4000
SUB_PAGES_MAX | modules/common/mechanics/namespace_pic_body.rs | SUB_INDEX_MAX / SUB_PAGE_RECORDS
SUB_PREFIX_MAX | modules/common/mechanics/namespace_pic_body.rs | 255
NAMESPACE_SUB_QUOTA | modules/common/mechanics/loam_limits.rs | 256
CURSOR_MAX | modules/common/mechanics/namespace_pic_body.rs | if super::limits::MAX_PATH < STORAGE_KEY_MAX { super::limits::MAX_PATH } else { STORAGE_KEY_MAX }
GC_RESERVE_MAX | modules/common/mechanics/namespace_pic_body.rs | 4
LEASE_SLOTS | modules/common/mechanics/loam_limits.rs | 16
LEASE_TTL_MAX_MS | modules/common/mechanics/loam_limits.rs | 300_000
GC_RESERVE_TTL_MS | modules/common/mechanics/loam_limits.rs | 600_000
NAMESPACE_PARTITIONS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 1 } else if CONSTRAINED { 4 } else { 16 }
NS_PARTITIONS | modules/common/mechanics/namespace_pic_body.rs | super::limits::NAMESPACE_PARTITIONS
NAMESPACE_INFLIGHT | modules/common/mechanics/loam_limits.rs | if SERVER { 1024 } else if CONSTRAINED { 64 } else { 256 }
INFLIGHT | modules/common/mechanics/namespace_pic_body.rs | super::limits::NAMESPACE_INFLIGHT
ANSWER_MAX | modules/common/mechanics/namespace_pic_body.rs | super::wire::WRITE_ACK_MAX
RECENT_CHANGES | modules/common/mechanics/namespace_pic_state.rs | 64
COMMITS_PER_STEP | modules/common/mechanics/namespace_pic_body.rs | 64
GC_NODES | modules/common/mechanics/namespace_image.rs | 8
PART_STATE_MAX | modules/common/mechanics/namespace_image.rs | PART_STATE_HDR + GC_NODES * 5 + 1 + GC_RESERVE_MAX * (4 + 8 + 1 + limits::MAX_OBJECT_ID)
COMMIT_AT_MAX | modules/common/mechanics/namespace_image.rs | COMMIT_AT_HDR + decision::MAX_INNER
IMAGE_REC_MAX | modules/common/mechanics/namespace_image.rs | if PART_STATE_MAX > wire::REQUEST_RECORD_MAX { PART_STATE_MAX } else { wire::REQUEST_RECORD_MAX }
IMAGE_PER_STEP | modules/common/mechanics/namespace_image.rs | 32
SNAP_PIECE_MAX | modules/common/mechanics/loam_decision_wire.rs | 2000
MAX_PARTITIONS | modules/common/replicated/raft_proposer_body.rs | 64
MAX_PARTITIONS | modules/common/replicated/clustor_bridge_body.rs | 64
RESULT_MAX | modules/common/replicated/raft_proposer_body.rs | if super::wire::COMMITTED_HDR + super::wire::MAX_INNER > super::wire::SNAP_PIECE_HDR + super::wire::SNAP_PIECE_MAX { super::wire::COMMITTED_HDR + super::wire::MAX_INNER } else { super::wire::SNAP_PIECE_HDR + super::wire::SNAP_PIECE_MAX }
RECORD_MAX | modules/common/replicated/clustor_bridge_body.rs | if decision::COMMITTED_HDR + decision::MAX_INNER > decision::SNAP_PIECE_HDR + decision::SNAP_PIECE_MAX { decision::COMMITTED_HDR + decision::MAX_INNER } else { decision::SNAP_PIECE_HDR + decision::SNAP_PIECE_MAX }
FRAME_MAX | modules/common/replicated/clustor_bridge_body.rs | clustor_wire::APP_SNAPSHOT_FRAME_MAX
OUT_MAX | modules/common/replicated/clustor_bridge_body.rs | clustor_wire::PARTITIONED_HDR + clustor_wire::APP_SNAPSHOT_HDR + if decision::SNAP_PIECE_MAX > super::replica_facade::MAX_COMMAND_BYTES { decision::SNAP_PIECE_MAX } else { super::replica_facade::MAX_COMMAND_BYTES }
REQUEST_MAX | modules/common/mechanics/loam_admin_wire.rs | PUT_FILE_HDR + KEY_REF_MAX + MAX_ROOT + MAX_PATH + MAX_OBJECT_ID + super::limits::CONTENT_TYPE_MAX + super::body_wire::MAX_BODY
LEASE_REQ_MAX | modules/common/mechanics/loam_admin_wire.rs | LEASE_REQ_HDR + super::limits::MAX_ROOT + super::limits::MAX_PATH
RESPONSE_MAX | modules/common/mechanics/loam_admin_wire.rs | 10 + super::body_wire::MAX_BODY
LIST_PAGE_MAX | modules/common/mechanics/loam_admin_wire.rs | 16
REQUEST_RECORD_MAX | modules/common/mechanics/loam_wire.rs | BIND_HDR + super::limits::MAX_ROOT + super::limits::MAX_PATH + super::limits::MAX_OBJECT_ID + CONTENT_TYPE_MAX + KEY_REF_MAX
LIST_RESP_MAX | modules/common/mechanics/loam_wire.rs | 3 + MAX_LIST_PAGE * (2 + super::limits::MAX_PATH + 1 + super::limits::MAX_OBJECT_ID + 8 + 1 + 8 + 8 + 1 + CONTENT_TYPE_MAX + 1 + KEY_REF_MAX + 8 + 1)
PUT_RECORD_MAX | modules/common/mechanics/loam_object_wire.rs | PUT_HEADER + 2 * MAX_STRING + super::limits::MAX_ROOT + super::limits::MAX_PATH
RECORD_MAX | modules/common/mechanics/loam_body_wire.rs | 1 + DIGEST_LEN + 4 + MAX_BODY
FRAME_MAX | modules/common/mechanics/body_frame.rs | HDR + RECORD_MAX
RECORD_MAX | modules/common/mechanics/body_frame.rs | super::body_wire::RECORD_MAX
ACK_FENCE_MAX | modules/common/mechanics/loam_wire.rs | 62
ACK_FENCE_MAX | modules/common/mechanics/loam_admin_wire.rs | 62
WRITE_ACK_MAX | modules/common/mechanics/loam_wire.rs | 2 + ACK_FENCE_MAX
CONTENT_TYPE_MAX | modules/common/mechanics/loam_limits.rs | 128
RECORD_MAX | modules/common/mechanics/loam_manifest_wire.rs | REC_HEADER + super::limits::MAX_PATH + super::limits::CONTENT_TYPE_MAX + super::limits::KEY_REF_MAX
HEADER_MAX | modules/common/mechanics/loam_manifest_wire.rs | HEADER + super::limits::MAX_ROOT
NS_QUEUE | modules/common/mechanics/admin_router_body.rs | super::limits::ADMIN_PUTFILE * super::ns_wire::REQUEST_RECORD_MAX
OBJ_QUEUE | modules/common/mechanics/admin_router_body.rs | super::limits::ADMIN_PUTFILE * super::obj_wire::PUT_RECORD_MAX
BODY_QUEUE | modules/common/mechanics/admin_router_body.rs | 2 * super::body_frame::FRAME_MAX
ADMIN_WRITE_RETRIES | modules/common/mechanics/loam_limits.rs | 8
ADMIN_SESSIONS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 1 } else if CONSTRAINED { 4 } else if SERVER { 64 } else { 16 }
NET_SESSIONS | modules/common/mechanics/admin_gate_body.rs | super::limits::ADMIN_SESSIONS
ADMIN_LINK_SESSIONS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 4 } else { 32 }
LINK_SESSIONS | modules/common/mechanics/admin_gate_body.rs | super::limits::ADMIN_LINK_SESSIONS
ADMIN_SCOPE_DEPTH | modules/common/mechanics/loam_limits.rs | 32
RECORD_MAX | modules/common/mechanics/admin_gate_body.rs | 4 + aw::REQUEST_MAX
ANSWER_MAX | modules/common/mechanics/admin_gate_body.rs | 4 + aw::RESPONSE_MAX
RX_MAX | modules/common/mechanics/admin_gate_body.rs | aw::REQUEST_MAX + net_proto::data_capacity(crate::NET_IN_ACCEPTS_RECORD)
CAP_FRAME_MAX | modules/common/mechanics/admin_gate_body.rs | cap::FRAME_HDR + cap::PRESENT_MAX
ID_MAX | modules/common/mechanics/admin_gate_body.rs | peer_identity::MAX_FINGERPRINT
NET_FRAME_MAX | modules/common/mechanics/admin_gate_body.rs | crate::NET_IN_ACCEPTS_RECORD
NET_FRAME_MAX | modules/common/mechanics/admin_client.rs | crate::NET_IN_ACCEPTS_RECORD
NET_DATA_MAX | modules/common/mechanics/admin_client.rs | net_proto::data_capacity(crate::NET_IN_ACCEPTS_RECORD)
SEND_MAX | modules/common/mechanics/admin_gate_body.rs | net_proto::data_capacity(crate::NET_OUT_MAX_RECORD)
SEND_MAX | modules/common/mechanics/admin_client.rs | net_proto::data_capacity(crate::NET_OUT_MAX_RECORD)
CMD_FRAME_MAX | modules/common/mechanics/admin_gate_body.rs | net_proto::FRAME_HDR + if net_proto::BIND_LEN > net_proto::CLOSE_LEN { net_proto::BIND_LEN } else { net_proto::CLOSE_LEN }
MAX_CHAINS | modules/common/mechanics/admin_client.rs | cap::MAX_SESSION_GRANTS
CAP_FILE_MAX | modules/common/mechanics/admin_client.rs | MAX_CHAINS * (cap::MAX_TEXT_LEN + 1)
AUTHORITY_MAX | modules/common/mechanics/admin_client.rs | 128
RX_MAX | modules/common/mechanics/admin_client.rs | 4 + aw::RESPONSE_MAX + NET_DATA_MAX
CAP_ANSWER_FRAME_MAX | modules/common/mechanics/admin_client.rs | cap::FRAME_HDR + cap::ANSWER_GRANTED
CAP_PATH_MAX | modules/common/replicated/loam_volume_body.rs | 255
ROUTER_MEMBERS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 2 } else if CONSTRAINED { 4 } else { ROUTER_MEMBERS_MAX }
ROUTER_MEMBERS_MAX | modules/common/mechanics/loam_limits.rs | 8
MEMBER_DEADLINE_MS | modules/common/mechanics/loam_limits.rs | 10_000
BODY_ANSWER_MS | modules/common/mechanics/loam_limits.rs | MEMBER_DEADLINE_MS * (ROUTER_MEMBERS_MAX as u64 + 1)
ACK_TIMEOUT_MS | modules/common/replicated/loam_volume_body.rs | super::limits::BODY_ANSWER_MS + super::limits::MEMBER_DEADLINE_MS
OBJECT_GRANTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 4 } else { 16 }
OBJECT_PENDING | modules/common/mechanics/loam_limits.rs | if MINIMAL { 8 } else if CONSTRAINED { 16 } else if SERVER { 256 } else { 64 }
OBJECT_READS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 1 } else if CONSTRAINED { 2 } else if SERVER { 64 } else { 16 }
OBJECT_STREAMS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 1 } else if CONSTRAINED { 2 } else if SERVER { 64 } else { 16 }
OBJECT_LISTS | modules/common/mechanics/loam_limits.rs | if MINIMAL { 1 } else if CONSTRAINED { 2 } else { 8 }
OBJECT_HOLD_MS | modules/common/mechanics/loam_limits.rs | 60_000
KEY_MAX | modules/common/mechanics/object_provider_body.rs | super::abi::contracts::storage::handle::STORAGE_KEY_MAX
SCOPE_MAX | modules/common/mechanics/object_provider_body.rs | obj::grant::SCOPE_MAX
CTYPE_MAX | modules/common/mechanics/object_provider_body.rs | super::limits::CONTENT_TYPE_MAX
SPOOL_DIR_MAX | modules/common/mechanics/object_provider_body.rs | 192
VOLUME_MAX | modules/app/object_provider/mod.rs | 32
SPOOL_NAME_MAX | modules/common/mechanics/object_provider_body.rs | SPOOL_DIR_MAX + 24
OUT_MAX | modules/common/mechanics/object_provider_body.rs | 4 + aw::REQUEST_MAX
RX_MAX | modules/common/mechanics/object_provider_body.rs | 4 + aw::RESPONSE_MAX
ARGV_MAX | modules/common/mechanics/loam_cli_body.rs | 8192
MAX_ARGS | modules/common/mechanics/loam_cli_body.rs | 24
OUT_MAX | modules/common/mechanics/loam_cli_body.rs | 65536
PATH_MAX | modules/common/mechanics/loam_cli_body.rs | 1024
DIGEST_LEN | modules/common/mechanics/loam_body_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/loam_object_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/loam_ec_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/loam_volume_map_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/loam_admin_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/loam_manifest_wire.rs | 32
DIGEST_LEN | modules/common/mechanics/object_pic_state.rs | 32
DIGEST_LEN | modules/common/replicated/loam_placement.rs | 32
LEASE_HOLDER_LEN | modules/common/mechanics/loam_wire.rs | 16
LEASE_HOLDER_LEN | modules/common/mechanics/loam_admin_wire.rs | 16
LEASE_HOLDER_LEN | modules/common/mechanics/namespace_pic_state.rs | 16
SPOOL_DIR_MAX | modules/app/object_provider/mod.rs | body::SPOOL_DIR_MAX
PENDING | modules/common/mechanics/admin_gate_body.rs | super::limits::ADMIN_PENDING
GC_QUEUE | modules/common/mechanics/admin_router_body.rs | if super::obj_wire::MAX_OBJ_SCAN > super::body_wire::MAX_SCAN_DIGESTS { super::obj_wire::MAX_OBJ_SCAN } else { super::body_wire::MAX_SCAN_DIGESTS }
MAX_STRING | modules/common/mechanics/loam_admin_wire.rs | super::limits::MAX_KEY_STRING
MAX_BODY | modules/common/mechanics/loam_cli_body.rs | super::body_wire::MAX_BODY
MAX_STRING | modules/common/mechanics/loam_wire.rs | super::limits::MAX_KEY_STRING
ARENA_CAPACITY | modules/common/mechanics/namespace_pic_body.rs | super::limits::NAMESPACE_SLOTS
SUB_PAGE_RECORDS | modules/common/mechanics/namespace_pic_body.rs | 16
ARENA_CAPACITY | modules/common/mechanics/object_pic_body.rs | super::limits::OBJECT_SLOTS
GRANTS | modules/common/mechanics/object_provider_body.rs | super::limits::OBJECT_GRANTS
KEY_REF_MAX | modules/common/mechanics/object_provider_body.rs | obj::KEY_REF_MAX
LISTS | modules/common/mechanics/object_provider_body.rs | super::limits::OBJECT_LISTS
MAX_BODY | modules/common/mechanics/object_provider_body.rs | super::body_wire::MAX_BODY
PENDING | modules/common/mechanics/object_provider_body.rs | super::limits::OBJECT_PENDING
READS | modules/common/mechanics/object_provider_body.rs | super::limits::OBJECT_READS
STREAMS | modules/common/mechanics/object_provider_body.rs | super::limits::OBJECT_STREAMS
```

## Known gaps

Ceilings this register records honestly as unresolved, rather than
implying they are settled:

- **`MAX_BODY`, `MAX_STREAM_TOTAL` and `MAX_FLEET` are not
  profiled.** The in-flight tables and the arenas take the profile
  axis; these three do not, so they are single numbers serving both
  a microcontroller and a server. Each is a value decision rather
  than a mechanism one — the axis is there to take — but no such
  decision has been made, and a number nobody has chosen per profile
  is recorded here rather than presented as a considered one.
- **A snapshot keeps every deleted key.** A tombstone carries the
  revision a re-bind must exceed, and compaction writes it into each
  generation, so deleted keys accumulate in the snapshot. Pruning one
  is safe only below a horizon every replica agrees on — a record
  decided in log order — and no such record exists yet. The snapshot
  is bounded by keys ever bound, not keys live.
- **`DIGEST_LEN` is declared in eight places.** Const-equal, and a
  mismatch would surface at the first cross-wire round trip, but the
  width has no single home.
- **A snapshot is profile-specific.** `REC_SIZE` derives from
  `MAX_PATH`, so a file written by one profile fails the
  `size == SNAP_HDR + count * REC_SIZE` validity check on the other
  and is treated as the invalid generation — the same path a torn
  write takes. Deliberate: silently reinterpreting another profile's
  records would mispair keys with revisions.
