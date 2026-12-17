// The limit register in code. Every deliberate ceiling loam holds
// itself to is declared here once, per capacity profile, and every
// other module derives its buffers and its refusals from these
// names rather than restating a number.
//
// The rule, inherited from fluxor's limit register: no identifier
// space may become the binding limit before a memory pool does on
// any targeted deployment class. A ceiling that appears in source
// but not here is a bug, and `docs/limit_register.md` carries the
// prose row for each name below — the register and the source move
// in the same change.
//
// PROFILE SELECTION. A deployment's capacity is a property of the
// DEPLOYMENT, not of where the code happens to compile, so the profile
// is chosen by the graph that runs the module: every module that sizes
// itself from this file builds one `[[variant]]` per profile, the
// variant's feature names the profile, and a graph picks one with
// `variant: <profile>`. The test harness builds the same file under the
// same feature, so a suite runs exactly the arenas that ship.
//
// Four profiles, in increasing order of what the machine affords:
//
//   minimal   MCU-class, <=256 KiB arena. Namespace + WAL only.
//   embedded  pi5 / CM5 bare metal. Today's bare-metal budget.
//   node      a single host daemon. Full features, modest concurrency.
//   server    a fleet member, server class. Wide concurrency.
//
// The selector is deliberately the only `cfg` in this file — a
// profiled constant anywhere else in the tree is a drift bug, and
// `tools/ci/limit_guard.sh` fails the build on one.
//
// Same include discipline as the other mechanics sources: no_std,
// no dependencies, `#[path]`-included by every consumer.

// ── The selector ──────────────────────────────────────────────────
//
// Exactly one profile feature. None, or more than one, is refused by
// name: a capacity guessed for a build nobody sized is the drift this
// file exists to prevent.

#[cfg(feature = "minimal")]
mod selector {
    /// Human-readable profile name. Diagnostics and the health surface
    /// read it; nothing parses it.
    pub const PROFILE: &str = "minimal";
}
#[cfg(feature = "embedded")]
mod selector {
    pub const PROFILE: &str = "embedded";
}
#[cfg(feature = "node")]
mod selector {
    pub const PROFILE: &str = "node";
}
#[cfg(feature = "server")]
mod selector {
    pub const PROFILE: &str = "server";
}

#[cfg(not(any(
    feature = "minimal",
    feature = "embedded",
    feature = "node",
    feature = "server"
)))]
mod selector {
    compile_error!(
        "no loam capacity profile: build one of the module's variants \
         (minimal, embedded, node, server)"
    );
    pub const PROFILE: &str = "unselected";
}

const _: () = assert!(
    (cfg!(feature = "minimal") as u8)
        + (cfg!(feature = "embedded") as u8)
        + (cfg!(feature = "node") as u8)
        + (cfg!(feature = "server") as u8)
        <= 1,
    "more than one loam capacity profile is selected"
);

pub use selector::PROFILE;

/// True on the two constrained profiles. Every profiled constant
/// below branches on these three predicates rather than on the raw
/// cfgs, so adding a profile is one edit here, not thirty through
/// the file.
pub const CONSTRAINED: bool = matches!(PROFILE.as_bytes(), b"minimal" | b"embedded");

/// True on the smallest profile, where optional machinery — erasure
/// coding, background scrub, streaming sessions, the snapshot
/// compactor — is compiled out rather than merely bounded.
pub const MINIMAL: bool = matches!(PROFILE.as_bytes(), b"minimal");

/// True on the widest profile, which affords server-class
/// concurrency.
pub const SERVER: bool = matches!(PROFILE.as_bytes(), b"server");

// ── Feature tiers ─────────────────────────────────────────────────
//
// Capacity is not the only axis a constrained device cares about.
// The `minimal` profile is defined by what it does NOT carry: the
// optional machinery below compiles down to nothing there, because a
// `const false` guard at each entry point is what lets the optimiser
// drop the body rather than merely never take the branch.

/// Whether this build carries the namespace SNAPSHOT tier — the
/// compacted on-disk generations, the incremental compactor and
/// arena eviction that let the arena be a hot cache instead of the
/// whole set.
///
/// Off on `minimal`, where it would not pay for itself: an MCU-class
/// namespace holds a small fixed key set, the arena IS the whole
/// set, and a compactor that cannot keep pace with a 64-slot arena
/// turns a full arena into refused binds. Off means the arena is
/// authoritative and the WAL is the durable record, which is exactly
/// the pre-snapshot design and is correct at that scale.
pub const SNAPSHOT_TIER: bool = !MINIMAL;

// There is deliberately no `REPLICATION_TIER` flag.
//
// Erasure coding, the background scrub and the fan-out path do not
// live inside a module the constrained profiles run — they ARE
// modules: `ec_body_router`, `body_fanout_router`,
// `placement_router`. A graph that does not want them does not wire
// them, and nothing of them is compiled, loaded or scheduled. That
// is fluxor's module granularity doing the job a feature flag would
// have duplicated, less well: a flag would have to be kept in step
// with the graph, and the two could disagree.
//
// The rule this leaves, which is the one worth stating: **gate what
// lives INSIDE a module every profile runs; let the graph exclude
// whole modules.** `SNAPSHOT_TIER` above passes that test — the
// compactor is inside `namespace_router`, which every profile runs.
// A replication flag would not.

// ── Key material ──────────────────────────────────────────────────
//
// These three are the KEY CEILINGS: the longest root, path and
// object id loam will accept. They are enforced by refusal at the
// wire, and every store that holds key bytes — arena slot, snapshot
// record — is sized to exactly them. That equality is the whole
// point: a key that is accepted is a key that can be stored whole,
// so it can be compared byte-for-byte on lookup and enumerated by
// LIST. A ceiling that accepted more than it could store would put
// a binding in the arena that no listing could ever return.

/// Longest accepted namespace root. S3 bucket names cap at 63
/// bytes, so 64 covers the gateway's tenancy boundary exactly on
/// both profiles; nothing has asked for more.
pub const MAX_ROOT: usize = 64;

/// Longest accepted object id. The content-derived form
/// `sha256:<64 lowercase hex>` is 71 bytes; 96 leaves headroom for
/// other identity schemes without a profile split.
pub const MAX_OBJECT_ID: usize = 96;

/// Longest accepted path within a root — the one profiled key
/// ceiling.
///
/// The host figure is 1024 because that is the longest legal S3
/// object key, and the S3 gateway is a first-class surface: a key
/// a client may legally send must be a key loam can store, look up
/// and list. The embedded figure is 160 because the path dominates
/// the arena slot (see `BindingSlot`) and a bare-metal namespace
/// instance is budgeted against a 256 KiB arena. A longer key on
/// the embedded profile is REFUSED at the wire, not silently
/// accepted and hidden from listings.
pub const MAX_PATH: usize = if CONSTRAINED { 160 } else { 1024 };

/// Longest accepted key-shaped string on any wire, for buffer
/// sizing at decode. Derived, not chosen: the widest of the three
/// ceilings above.
pub const MAX_KEY_STRING: usize = if MAX_PATH > MAX_OBJECT_ID {
    if MAX_PATH > MAX_ROOT {
        MAX_PATH
    } else {
        MAX_ROOT
    }
} else if MAX_OBJECT_ID > MAX_ROOT {
    MAX_OBJECT_ID
} else {
    MAX_ROOT
};

// There are deliberately no reserved namespace roots. A snapshot
// protects its bodies by BINDING them under whatever root the
// caller names, and the orphan GC's reachability answer already
// covers ordinary bindings — so no root needs store-level meaning,
// and the collector needs no snapshot-shaped query to go with one.

/// Why a key was refused. Each wire wraps this in its own error
/// type; the CHECK lives here because the ceilings do, and two
/// copies of it drifting would mean two wires disagreeing about
/// what the store can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyTooLong {
    pub len: usize,
    pub max: usize,
}

/// Refuse a key whose components exceed their ceilings.
///
/// Called on BOTH sides of every wire that carries a key: encode so
/// a local producer fails loudly, decode so a remote frame cannot
/// smuggle an oversize key past the ceiling. Pass `&[]` for a
/// component an operation does not carry.
///
/// This is the check that makes "accepted implies storable implies
/// listable" true. It has one home so it cannot become two
/// answers.
pub fn check_key(namespace_root: &[u8], path: &[u8], object_id: &[u8]) -> Result<(), KeyTooLong> {
    if namespace_root.len() > MAX_ROOT {
        return Err(KeyTooLong {
            len: namespace_root.len(),
            max: MAX_ROOT,
        });
    }
    if path.len() > MAX_PATH {
        return Err(KeyTooLong {
            len: path.len(),
            max: MAX_PATH,
        });
    }
    if object_id.len() > MAX_OBJECT_ID {
        return Err(KeyTooLong {
            len: object_id.len(),
            max: MAX_OBJECT_ID,
        });
    }
    Ok(())
}

// ── Arena capacity ────────────────────────────────────────────────
//
// The per-instance live-record budget. The namespace arena is a hot
// cache over the durable snapshot, so its figure is a cache-sizing
// knob; the object and block arenas are whole-set, so theirs are
// true capacity ceilings: raising one raises that module's memory
// budget linearly, and no amount of disk makes room for another
// object descriptor.

/// Namespace binding slots per `namespace_router` instance.
pub const NAMESPACE_SLOTS: usize = if MINIMAL {
    64
} else if CONSTRAINED {
    256
} else {
    8192
};

/// Subscriptions one workload owner may hold on a `namespace_router`
/// instance unless its `sub_quota` param says otherwise, so one owner
/// cannot take the heap the subscriptions share. The system owner — the
/// node's own controllers — is bounded by the heap alone. Not profiled:
/// subscription records come from the module's heap, sized at pack time
/// from the graph's declared demand, not from a table this file sizes.
pub const NAMESPACE_SUB_QUOTA: usize = 256;

/// Partitions of the metadata plane one `namespace_router` instance holds:
/// each is a log of its own, with its own leases and reservations. A count
/// past it is refused at construction, so a graph that asks for more names
/// a wider profile or runs a second instance.
pub const NAMESPACE_PARTITIONS: usize = if MINIMAL {
    1
} else if CONSTRAINED {
    4
} else {
    16
};

/// Requests one `namespace_router` instance has proposed and not yet
/// answered. Answers go out in the order the requests came, so this is also
/// how many wait behind the slowest. Past it a request stays in its channel.
pub const NAMESPACE_INFLIGHT: usize = if SERVER {
    1024
} else if CONSTRAINED {
    64
} else {
    256
};

/// How long a deletion reservation outlives the stamp it was taken at. A
/// sweep holds one for seconds; a node that stops while holding one would
/// otherwise refuse every volume flush until it came back. Judged against
/// the stamps records carry, so it allows for the clocks of two nodes
/// disagreeing, and a sweep gives up on its own at half of it.
pub const GC_RESERVE_TTL_MS: u64 = 600_000;

/// Object descriptor slots per `object_index` instance.
pub const OBJECT_SLOTS: usize = if MINIMAL {
    64
} else if CONSTRAINED {
    256
} else {
    8192
};

/// Extents a `loam_volume` holds at once, staged or clean. Its commits
/// carry up to this many less two: a commit's map pages (a leaf and the
/// root) are uploaded whole however few extents it carries, so a larger
/// batch is less of the volume's traffic spent on them, and fewer round
/// trips. Each slot is an `EXTENT_CAP` buffer in the module's state.
pub const VOLUME_EXTENT_SLOTS: usize = if MINIMAL { 8 } else { 32 };

/// Body slots per `body_store` instance. The slot table is an index
/// over the on-disk inventory, not the inventory itself — a SCAN pages
/// through the root directory — so this bounds working-set lookup, not
/// how many bodies a node may hold or a sweep can see.
pub const BODY_SLOTS: usize = if MINIMAL {
    16
} else if CONSTRAINED {
    64
} else {
    8192
};

/// How long a body stays out of reach of other nodes' sweeps after a store
/// acknowledged a write of it. The node that wrote it binds it in that time,
/// in milliseconds where the metadata plane answers; past it, the sweep is
/// free to find it unreferenced.
pub const BODY_SETTLE_MS: u32 = 120_000;

/// Times of a write a `body_store` remembers for `BODY_SETTLE_MS`, each for
/// the digests that share its place; a power of two. Two bodies in one place
/// are both kept until the later has settled, so too few only delays a sweep.
pub const SETTLE_SLOTS: usize = BODY_SLOTS;
const _: () = assert!(SETTLE_SLOTS.is_power_of_two() && SETTLE_SLOTS <= 1 << 16);

/// Enumerations of the body root a `body_store` keeps open between SCAN
/// pages: one for the orphan sweep and one for the scrub. Each holds a
/// directory open at the `fs` provider, which the constrained profiles have
/// few of. A third enumeration costs re-reading the directory to its place.
pub const SCAN_WALKS: usize = if CONSTRAINED { 1 } else { 2 };

// ── Concurrency and step budget ───────────────────────────────────
//
// WHY THESE AND NOT THE OTHERS. Every ceiling here is LOCAL: it sizes
// an arena or a step budget inside one module instance, and no other
// node can observe it. That is precisely what makes it safe to
// profile.
//
// `MAX_BODY`, `MAX_FLEET` and `MAX_STREAM_TOTAL` are deliberately NOT
// here, and never will be. They are WIRE commitments — a frame size,
// a fixed-width broadcast record, a declared stream total — and a
// mixed fleet is the product: a pi5 and a server in one deployment
// have to agree about them byte for byte. A per-profile wire ceiling
// would mean two nodes that cannot talk, which is a worse failure
// than a number being too small on one of them. If they need to move
// they move for everyone, in one change, and the register records
// the new value once.
//
// The rule, stated so it survives the next person who wants to
// profile something: **an arena ceiling may vary by profile; a wire
// ceiling may not.**

/// Concurrent streamed writes per `body_store` instance. Each holds
/// a temp-file handle and an incremental hash, so this is memory and
/// descriptors, not protocol — and the only in-flight table where
/// the per-slot cost is large enough for `minimal` to be worth
/// distinguishing. Above `minimal` it is one more than the streamed
/// composed writes the admin plane can hold, so a scrub copying a large
/// body never costs a client its stream.
pub const WRITE_SESSIONS: usize = if MINIMAL {
    2
} else {
    ADMIN_STREAMED_PUTFILE + 1
};

/// Longest WAL path a module takes, and the inline buffer each WAL
/// module holds it in (`wal_path`). Not profiled: a path is a
/// deployment's choice, not an arena budget. It is the one home of the
/// value because the names built FROM a WAL path — the rotation's
/// staging log, the snapshot generations — and the `RENAME` argument
/// that carries a pair of them all derive from it, so a WAL path the
/// module accepts is one it can always rotate and snapshot.
pub const WAL_PATH_BUF: usize = 256;

/// Proposals in flight in `raft_metadata_client`. One past the table
/// is REFUSED to the producer, never dropped, so this bounds how
/// deep a leader-loss window can get before back-pressure reaches
/// the writer.
///
/// Server-vs-rest only. The rule from `OPS_PER_STEP` applies to
/// every in-flight table and I did not apply it consistently the
/// first time: these tables hold tens of bytes per slot, so
/// shrinking them on `minimal` saves single-digit kilobytes against
/// a 256 KiB arena and caps real concurrency on a surface that has
/// to keep working. What makes a constrained profile is arena
/// capacity, key width, and which feature tiers it carries.
pub const PROPOSER_PENDING: usize = if SERVER { 1024 } else { 256 };

/// Per-request fan-out join records held by a body router.
/// Server-vs-rest, for the reason above.
pub const ROUTER_JOINS: usize = if SERVER { 128 } else { 32 };

/// Body stores one router fronts: the member port pairs it wires.
///
/// Each wired member costs the router a staged outbound frame
/// (`body_frame::FRAME_MAX`, about 60 KiB), because a frame a member's
/// channel has taken only in part must be finished before anything
/// else is sent to it. So this is profiled where the saving is real:
/// two members on `minimal`, four on `embedded`, eight on a host. A
/// graph wiring a member past it is refused at construction.
pub const ROUTER_MEMBERS: usize = if MINIMAL {
    2
} else if CONSTRAINED {
    4
} else {
    ROUTER_MEMBERS_MAX
};

/// Members a router of any profile wires. What a client on one node
/// allows a store on another, whose profile it does not know.
pub const ROUTER_MEMBERS_MAX: usize = 8;

/// Answers a body router awaits from its members at once. Derived,
/// not chosen: every join fans to at most every member, so the table
/// can never bind before the join table does.
pub const ROUTER_PENDING: usize = ROUTER_JOINS * ROUTER_MEMBERS;

/// How long a body member has to take a frame and to answer it, in
/// milliseconds.
///
/// A member across a network can lose the requests in flight when its
/// session ends, and nothing tells the router; an answer that has not
/// come by this deadline is taken as the member's failure, and a frame
/// its channel has not taken by then marks the member stalled, so
/// requests stop waiting on it until it drains. Ten seconds is past
/// any healthy round trip and inside what a client waits. A protocol
/// commitment rather than an arena size, so not profiled.
pub const MEMBER_DEADLINE_MS: u64 = 10_000;

/// How long a body router may take to answer a request, in
/// milliseconds: one deadline for a member to stop holding up the
/// router, and one for each member a read falls back through.
///
/// Derived, so that what waits on a router always waits longer than
/// the router waits on its members. A client giving up first would
/// take one dead replica for a dead store.
pub const BODY_ANSWER_MS: u64 = MEMBER_DEADLINE_MS * (ROUTER_MEMBERS_MAX as u64 + 1);

/// Admin ops in flight, composed writes in flight, and streamed
/// composed writes in flight — the three `admin_router` tables.
///
/// Deliberately NOT reduced on `minimal`, for the same reason
/// `OPS_PER_STEP` is not: at the constrained key ceiling the whole
/// composed-write table is about 4 KiB against a 256 KiB arena, so
/// cutting it to two slots saves under 2% while capping the S3
/// gateway at two concurrent uploads. A device small enough for the
/// `minimal` arena is not the device fronting an HTTP gateway, and
/// sizing these for one that is costs almost nothing.
///
/// The lesson generalises and is worth keeping: profile a ceiling
/// where the saving is decisive, not everywhere it is possible.
pub const ADMIN_PENDING: usize = if SERVER { 256 } else { 64 };
pub const ADMIN_PUTFILE: usize = if SERVER { 64 } else { 16 };
pub const ADMIN_STREAMED_PUTFILE: usize = if SERVER {
    64
} else if CONSTRAINED {
    4
} else {
    16
};

/// Times a composed write or delete re-reads a key whose binding moved
/// between its read and its conditional bind.
///
/// The router binds at the revision after the one it read, on condition
/// that the key still holds it; a writer that lands in between fails the
/// condition, and the router reads again. Each retry means another
/// writer committed to the same key inside one round trip, so eight in a
/// row is contention no client is served by waiting out: the write is
/// refused `STATUS_BUSY` and the caller backs off. A protocol bound, not
/// an arena size, so not profiled.
pub const ADMIN_WRITE_RETRIES: u8 = 8;

// ── Binding metadata ──────────────────────────────────────────────

/// Longest content type a binding records. A storage writer's media
/// type travels with the key it is bound at, so it is stored inline in
/// the arena slot, the WAL record and the snapshot record. 128 bytes is
/// what an S3 server stores for `Content-Type`; a longer one is refused
/// at the wire, never cut short. Not profiled: a few hundred bytes per
/// slot is not where a constrained profile is won or lost.
pub const CONTENT_TYPE_MAX: usize = 128;

/// Longest key reference a binding keeps: `storage.object`'s `KEY_REF_MAX`,
/// which the object provider asserts equal. An opaque name, never interpreted.
pub const KEY_REF_MAX: usize = 64;

// ── The admin gate ────────────────────────────────────────────────

/// Network admin sessions one `admin_gate` serves at once: mutual-TLS
/// connections, each holding its own grants and a whole request's worth
/// of reassembly (about 62 KiB on a host). A connection past it is
/// closed at accept, never queued.
pub const ADMIN_SESSIONS: usize = if MINIMAL {
    1
} else if CONSTRAINED {
    4
} else if SERVER {
    64
} else {
    16
};

/// Sessions one `admin_gate` serves over its in-graph links at once:
/// a storage provider opens one per grant it presents (an S3 server's
/// credentials, at most sixteen), a volume one. Small records, so not
/// profiled past `minimal`. A session past it is refused at its first
/// record.
pub const ADMIN_LINK_SESSIONS: usize = if MINIMAL { 4 } else { 32 };

/// Deepest scope a grant can name on the admin plane, counted in `/`
/// separators of `root/path`. An operation is admitted by a grant whose
/// scope is a `/`-terminated prefix of its key, and each prefix tried
/// costs one SHA-256; past this depth no deeper prefix is tried, so a
/// grant scoped below it admits nothing — refused, never widened to a
/// shallower one.
pub const ADMIN_SCOPE_DEPTH: usize = 32;

// ── The object provider ───────────────────────────────────────────

/// Grants one `object_provider` holds: each is a capability a consumer
/// presented for a scope, and a session of its own on the gate's link,
/// so scopes never share authority. An S3 server presents one per
/// credential, at most sixteen. Past it `PRESENT` answers `NO_MEMORY`.
pub const OBJECT_GRANTS: usize = if MINIMAL { 4 } else { 16 };
const _: () = assert!(OBJECT_GRANTS <= ADMIN_LINK_SESSIONS);
// Every streamed upload the provider holds open can commit at once: each
// commit is one streamed composed write at the router, and one write
// session at a body store. A provider that accepted more than the plane
// behind it can carry would refuse an upload it had already taken.
const _: () = assert!(OBJECT_STREAMS <= ADMIN_STREAMED_PUTFILE);
const _: () = assert!(OBJECT_STREAMS <= WRITE_SESSIONS);

/// Requests the provider holds at once: writes and reads in flight to
/// the gate, and answers decided but not yet collected by the module
/// that asked. Past it a new request answers `BUSY`, which a consumer
/// backs off from.
pub const OBJECT_PENDING: usize = if MINIMAL {
    8
} else if CONSTRAINED {
    16
} else if SERVER {
    256
} else {
    64
};

/// Open read handles (`GET`), each holding one read-ahead window of up
/// to `MAX_BODY` bytes — the largest allocation per handle, so profiled.
/// Past it `GET` answers `BUSY`.
pub const OBJECT_READS: usize = if MINIMAL {
    1
} else if CONSTRAINED {
    2
} else if SERVER {
    64
} else {
    16
};

/// Open streamed writes (`PUT_STREAMED_OPEN`), each spooled to a file
/// until it commits. Past it `PUT_STREAMED_OPEN` answers `NO_MEMORY`.
pub const OBJECT_STREAMS: usize = if MINIMAL {
    1
} else if CONSTRAINED {
    2
} else if SERVER {
    64
} else {
    16
};

/// Listing pages held for their askers: a page is up to sixteen entries
/// of the longest listable key, about 5 KiB.
pub const OBJECT_LISTS: usize = if MINIMAL {
    1
} else if CONSTRAINED {
    2
} else {
    8
};

/// How long a decided answer, or a grant, waits for the module that
/// asked to collect it, in milliseconds. A module that stops asking does
/// not undo what was decided; only the answer is dropped, so the table
/// is not held by callers that went away. Also how long a request may
/// wait for the gate's answer before it is answered `IO_FAILED`, a `PUT`
/// for its caller to ask again with the bytes still owed, and a streamed
/// commit for a plane that answers `BUSY`. The namespace surface holds a
/// write, and its answer, as long. A protocol bound, not an arena size.
pub const OBJECT_HOLD_MS: u64 = 60_000;

/// Cooperative step budget: operations one `module_step` handles
/// before yielding.
///
/// Raised only on `server`, and only to 8. This is a FAIRNESS knob
/// as much as a throughput one — every module in the graph shares
/// the lane, and one that takes sixteen expensive ops per step
/// starves the others just as surely as an unbounded loop would.
///
/// Deliberately NOT lowered on `minimal`. The reassembly buffers
/// are sized from it
/// (`READ_BUF × (budget + 1)`), so dropping 4 to 2 saves about 512
/// bytes on the namespace PIC — nothing against a 256 KiB arena —
/// while halving the throughput of a device that is already the
/// slowest. What makes a microcontroller profile is arena capacity
/// and which feature tiers it carries, not how many records it
/// drains per step. Profiling a knob that buys nothing costs
/// something: every test that reasons about pacing has to reason
/// about four values instead of two.
pub const OPS_PER_STEP: u32 = if SERVER { 8 } else { 4 };

// ── Volume writer leases ──────────────────────────────────────────

/// Volumes one `namespace_router` instance tracks a writer lease for.
///
/// A lease is per attached volume, and a node attaches a handful, so
/// the table is small and not profiled. An entry outlives its lease —
/// the fence it last issued is what keeps the next one from repeating
/// — and an ended or expired entry is recycled only by carrying that
/// fence into the table's floor. An acquire for a new volume past a
/// table of live leases is REFUSED busy, never granted without a fence.
pub const LEASE_SLOTS: usize = 16;

/// Longest lease an acquire or renew may ask for, in milliseconds.
///
/// A protocol commitment rather than an arena size, so it is the same
/// on every profile: every replica applies the same record and must
/// reach the same verdict on it. Five minutes bounds how long a
/// crashed writer can keep a volume from its successor; a live writer
/// renews well inside it.
pub const LEASE_TTL_MAX_MS: u32 = 300_000;

// ── Const assertions ──────────────────────────────────────────────
//
// The invariants that make the key ceilings safe to store inline.
// A length is carried in a u8 alongside its bytes in both the arena
// slot and the snapshot record, so every ceiling must fit one.

const _: () = assert!(MAX_ROOT <= u8::MAX as usize);
const _: () = assert!(MAX_OBJECT_ID <= u8::MAX as usize);
const _: () = assert!(MAX_PATH <= u16::MAX as usize);
const _: () = assert!(MAX_KEY_STRING >= MAX_PATH);
const _: () = assert!(MAX_KEY_STRING >= MAX_ROOT);
const _: () = assert!(MAX_KEY_STRING >= MAX_OBJECT_ID);
const _: () = assert!(LEASE_SLOTS > 0);
