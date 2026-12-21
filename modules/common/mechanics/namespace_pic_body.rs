// Shared step-body implementation for namespace_router. Path-included
// by both the embedded PIC module (modules/namespace_router/mod.rs)
// and the host test harness (tests/pic_entry_points.rs).
//
// Splits the no_std-mandatory `#[no_mangle] extern "C"` glue (which
// lives in the PIC mod.rs) from the actual logic (which lives here
// and is callable from std tests). The PIC mod.rs is a 20-line shim
// over these implementations.
//
// Two init entry points:
//
//   `module_new_impl`          — channel-only; the arena is the sole
//                                state. Lost across module re-creation.
//   `module_new_with_wal_impl` — arms a boot that opens (creating if
//                                missing) a WAL file via the fluxor
//                                `fs` contract, replays its records
//                                into the arena, and configures the
//                                step body to durable-log each future
//                                op before applying it.
//
// No `fs` call waits on the device, so `module_new` asks nothing of the
// provider. The WAL open, its name fence, the snapshot open and the
// replay run as a BOOT PHASE driven from `module_step`, resumable across
// as many steps as the device needs; the step consumes no input and
// answers no request until it is done. A boot that is refused (the WAL
// cannot be opened, or its name cannot be fenced) fails every step.
//
// Order on the apply path is log-then-arena. The records a step takes
// share one fence, and are applied and answered in order once it is down.
// A WAL append that fsyncs
// before the in-memory state mutates means a successful arena state
// always has a durable backing, and a producer retry after a WAL
// failure is safe (no in-memory state was committed).

// Arena holds every committed binding for this PIC instance — the
// WAL is replayed straight into it on init, so the cap is the total
// live binding budget per PIC instance, not just a hot cache size.
// Bump per-instance for larger working sets; multi-PIC deployments
// shard further by partition (`loam_placement.rs`).
// ModuleState is dominated by the arena: `BindingSlot` is 592 B on
// the embedded profile, so 256 slots is ~150 KiB of the whole struct
// there, the rest being the reassembly buffers and the append scratch. The kernel heap-allocates it, so the cap
// and the module's memory budget move together — see
// `docs/limit_register.md`, which carries the figures and the test
// that pins them.
//
// Which cap applies is the capacity profile, chosen once in
// `loam_limits.rs`: a bcm2712 module image is `embedded`, a cargo
// build takes `--cfg loam_profile` or defaults to `node`.
use fluxor_rt::{dev_notify_waiters, dev_wake_self, StepReturn};

use fluxor_abi::answer;

#[path = "../../common/mechanics/namespace_image.rs"]
pub mod image;
use image::PartState;

const ARENA_CAPACITY: usize = super::limits::NAMESPACE_SLOTS;
/// Concurrent `LOOKUP` handles. Bounded like every other arena here:
/// a provider that can be asked for unlimited handles is a provider
/// with an unbounded step.
pub const NS_OPEN_MAX: usize = 16;

/// One resolved-entry handle: the key, wherever its binding lives, and
/// `revision`, which pins the view the lookup observed.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct NsOpenSlot {
    pub in_use: u8,
    pub path_len: u16,
    pub path: [u8; super::limits::MAX_PATH],
    pub revision: u64,
    /// The opener's owner record: the handle answers it alone.
    pub owner: [u8; 8],
}

/// `storage.namespace` writes taken and not yet collected, over every
/// caller. Past it a write is answered `RETRY`: nothing was taken.
pub const NS_WRITE_SLOTS: usize = 8;

/// The longest write request this surface holds, its fence trailer
/// included: a rename of two names, or a bind of one and its target, at
/// whichever ceiling is lower, the contract's or the arena's. A longer one
/// names a key no record can carry. Holds the record built from it too,
/// whose fixed fields are shorter than the trailer.
const WRITE_ARG_BUF: usize = {
    use super::abi::contracts::storage::namespace as ns;
    let path = if super::limits::MAX_PATH < ns::PATH_MAX {
        super::limits::MAX_PATH
    } else {
        ns::PATH_MAX
    };
    let rename = ns::rename::arg_len(path, path);
    let bind = ns::bind::arg_len(path, super::limits::MAX_OBJECT_ID);
    if rename > bind {
        rename
    } else {
        bind
    }
};

/// How long a decided answer waits to be collected, and an undecided
/// write for its decision: the object surface's figure.
const WRITE_HOLD_MS: u64 = super::limits::OBJECT_HOLD_MS;

/// Set in the correlation id of every proposal this surface makes, and
/// never in one made for a channel request, so a commit says whose it is.
const WRITE_CORR: u32 = 0x8000_0000;

const W_FREE: u8 = 0;
/// Taken, and not yet logged or proposed.
const W_QUEUED: u8 = 1;
/// Its record is in the log's hands (`stage_writers` names it).
const W_STAGED: u8 = 2;
/// Proposed; its commit decides it.
const W_PROPOSED: u8 = 3;
/// Decided; `rc` and `fence` wait for the caller to ask again.
const W_DECIDED: u8 = 4;

/// One `BIND`, `DELETE` or `RENAME` taken off the provider surface. It is
/// logged and applied on the step, or proposed and applied at its commit,
/// as a channel request is; its caller is answered `IN_PROGRESS` until
/// then and asks again with the same bytes, which is how this entry is
/// found: by the calling module and the request whole.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct NsWrite {
    pub state: u8,
    /// Its owner was released: its answer is dropped when it is decided.
    pub orphan: u8,
    pub fence_len: u8,
    pub op: u32,
    pub rc: i32,
    /// The proposal's correlation id, and the hash of the record in it.
    pub corr: u32,
    pub rec_hash: u64,
    /// Position in the order writes were taken.
    pub taken: u64,
    /// When it was taken, then when it was decided.
    pub since_ms: u64,
    pub owner: [u8; 8],
    pub module: [u8; 8],
    /// Request length, its trailer included. The trailer's bytes are zero
    /// here: they are no part of the request.
    pub arg_len: u16,
    pub arg: [u8; WRITE_ARG_BUF],
    pub fence: [u8; super::abi::fence::WIRE_MAX_LEN],
}

const READ_BUF: usize = 256;
/// Reassembly capacity for `requests`. Sized to hold a full step's
/// budget plus one more read, so refilling never starves the step: a
/// buffer that only fits two reads caps intake at two records per step
/// regardless of what the budget allows.
const REQ_ASM: usize =
    super::wire::REQUEST_RECORD_MAX + READ_BUF * (super::limits::OPS_PER_STEP as usize + 1);

/// Inline WAL-path buffer in `ModuleState`. The TLV parameter
/// handler populates this; the PIC mod.rs arms the boot from it with
/// `open_wal_from_state` after init. The register's `WAL_PATH_BUF`, so
/// the snapshot and rotation names derived from it always fit.
pub const WAL_PATH_BUF: usize = super::limits::WAL_PATH_BUF;

/// Partitions this module can hold, and the count that names one's table
/// entry.
pub const NS_PARTITIONS: usize = super::limits::NAMESPACE_PARTITIONS;
const _: () = assert!(NS_PARTITIONS.is_power_of_two());

/// Requests proposed and not yet answered.
pub const INFLIGHT: usize = super::limits::NAMESPACE_INFLIGHT;

/// The longest answer to a mutating request.
const ANSWER_MAX: usize = super::wire::WRITE_ACK_MAX;
const _: () = assert!(
    ANSWER_MAX >= super::wire::LEASE_RESP_LEN && ANSWER_MAX >= super::wire::VOLUME_RESP_LEN
);

/// A channel request proposed to the metadata plane, or one already
/// answered that must wait its turn. Requesters match answers to requests
/// by order alone, so none leaves before those ahead of it.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Asked {
    pub corr: u32,
    /// Hash of the record proposed. A correlation id can come round again
    /// across a restart; the record behind it does not change.
    pub hash: u64,
    /// The next partition to propose it to, and the one past the last.
    pub next: u16,
    pub end: u16,
    /// Partitions that have not decided it.
    pub owed: u16,
    /// A reservation some partition did not grant, or could not decide.
    pub refused: u8,
    pub len: u8,
    pub answer: [u8; ANSWER_MAX],
}

/// The namespace PIC answers with a 1-byte ack or an encoded lookup /
/// list / referenced response, all bounded by a read buffer.
pub type Reply = super::reply_out::ReplyOut<{ super::wire::LIST_RESP_MAX }>;

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    /// Slot-0 input channel from the PIC ABI. Manifest declares this as
    /// `requests`: encoded NamespaceEvent payloads from the producer.
    pub in_chan: i32,
    /// Slot-0 output channel from the PIC ABI. Manifest declares this as
    /// `responses`: one byte per request, opcode on OK or 0xFF on NAK.
    /// The other manifest outputs (`metadata_ops`, `metrics`) are not
    /// yet wired in the PIC step body — they require explicit lookup
    /// via `dev_channel_port` and are tracked in
    /// `loam/docs/native_fluxor.md` alongside the Raft integration.
    pub out_chan: i32,
    /// Replication channels (looked up via `dev_channel_port` by the
    /// PIC mod.rs). When both are set, mutating ops are NOT applied
    /// locally on receipt: they are proposed to the metadata plane
    /// (loam_decision_wire Propose, plane=namespace) and applied +
    /// acked only when the Committed comes back on `committed_chan`.
    /// LOOKUP stays a local read either way.
    pub metadata_ops_chan: i32,
    pub committed_chan: i32,
    pub replicated: u8,
    /// How many of `asked` are taken, and the oldest of them. A commit
    /// answers one only under the correlation id it was proposed with:
    /// every other node's commits, and this one's from before it started,
    /// apply here and answer nobody.
    pub outstanding: u32,
    pub asked_head: u32,
    pub asked: [Asked; INFLIGHT],
    /// The last correlation id given to a request.
    pub asked_corr: u32,
    /// Every partition's state holds what the group had committed when
    /// this node started. Until then (replicated mode only) LOOKUPs answer
    /// with a NOT_READY nak so readers retry instead of consuming a
    /// mid-replay (stale) pointer. Direct-apply mode is born ready.
    pub read_ready: u8,
    /// `partitions` param: how many partitions the group hosts.
    pub partitions: u16,
    pub parts: [PartState; NS_PARTITIONS],
    /// The partition `apply_record` is applying to, and the id of the
    /// record it came in: 0 for one no node proposed.
    pub ap_part: u16,
    pub ap_id: u32,
    /// Output for a capture's pieces and an image's outcome, or -1.
    pub snapshot_chan: i32,
    pub snap_out: image::SnapOut,
    /// The capture or image under way.
    pub snap: image::Snap,
    pub captures: u32,
    pub images: u32,
    /// Records appended to the log since it was last replaced.
    pub log_records: u32,
    /// Reassembly for the `committed` byte stream: records coalesce
    /// across channel reads (atomic writes, streaming reads), so the
    /// drain walks complete records and carries partial tails.
    pub cmt_asm: [u8; 8192],
    pub cmt_asm_len: usize,
    /// Reassembly for the `requests` byte stream. A batching producer
    /// puts several records into one read and a read can end
    /// mid-record; both are the stream behaving normally.
    pub req_asm: [u8; REQ_ASM],
    pub req_asm_len: usize,
    /// Set while walking past bytes that do not start a record. One
    /// NAK is emitted on entering that state, not one per byte: a
    /// producer that sent one bad record should hear about it once.
    pub req_resyncing: u8,
    /// Open handles minted by `namespace::LOOKUP` and consumed by
    /// `STAT` / `CLOSE`. Resolution is snapshot-relative: a handle
    /// records the revision it observed so a later `STAT` answers
    /// against the same view, which is what the surface promises.
    pub ns_open: [NsOpenSlot; NS_OPEN_MAX],
    /// Writes taken off the provider surface (see `NsWrite`).
    pub writes: [NsWrite; NS_WRITE_SLOTS],
    /// Writes taken so far, which orders `writes`.
    pub writes_taken: u64,
    /// The last correlation id given to a proposal of one.
    pub write_corr: u32,
    /// A surface write had the last append, so requests go first on the
    /// next step: neither stream can keep the log from the other.
    pub writes_yield: u8,
    /// The answer this module owes. A channel that refuses the write
    /// leaves it owed rather than lost; no new work is taken until it
    /// lands.
    pub reply: Reply,
    pub bindings: super::state::PicNamespaceState<ARENA_CAPACITY>,
    /// Steps taken: a count, not a clock.
    pub ticks: u32,
    /// A call freed or decided something a caller told `RETRY` may be
    /// waiting on: the next step tells the waiters.
    pub notify_owed: u8,
    /// When the next heartbeat line is due (`wake::now_ms`), and how many
    /// have gone: each reports the next partition in turn.
    pub beat_at_ms: u32,
    pub beat: u32,
    pub ops_applied: u32,
    pub apply_errors: u32,
    /// `fs`-contract file for the WAL, or -1 in channel-only mode. When
    /// set, each successful apply path writes a record + fsyncs before
    /// the arena mutates.
    pub wal_file: i32,
    /// Boot phase: `BOOT_READY` once the module may serve, otherwise
    /// the stage of the WAL open, snapshot open or replay the step is
    /// driving (see `boot_step`).
    pub boot: u8,
    /// The answer a failed boot stands for, answered to every call after it.
    pub boot_answer: i32,
    /// Resumable WAL open (create + name fence) for the boot.
    pub wal_opener: super::wal::WalOpener,
    /// Resumable open of the best snapshot generation for the boot.
    pub snap_opener: super::snapshot::SnapBestOpener,
    /// Resumable WAL replay for the boot. Its buffer is the appender's
    /// frame, idle until the boot is done.
    pub replay: super::wal::WalReplay,
    /// The repair of a tail the last run left torn, between the replay
    /// and the first request.
    pub tail: super::wal::WalTail,
    /// Length of a replayed record the arena could not decide yet (a
    /// snapshot read it needs is being fetched), or 0. It stays in the
    /// replay buffer and is applied before any later record.
    pub replay_hold: u32,
    /// Per-record scratch for the replicated-mode Propose encode.
    /// Sized to hold the 8-byte header plus the largest legal payload
    /// — avoids any runtime allocation under no_std.
    pub append_scratch: [u8; super::wal::APPEND_SCRATCH],
    /// Resumable WAL append. Owns the staged frame, so a device that
    /// answers `answer::RETRY` costs a later step rather than an operation
    /// refusal.
    pub appender: super::wal::WalAppender,
    /// Which stream the records in the log's hands left: `WAL_STAGE_NONE`,
    /// `WAL_STAGE_REQUEST` (the surface writes' too), or
    /// `WAL_STAGE_COMMITTED`. While it is not `NONE` the step consumes no
    /// new work: none of them is applied, acked or discarded until their
    /// fence decides, and none behind them overtakes.
    pub wal_stage: u8,
    /// Where those records stand (`wal::STAGE_*`). Durable ones are
    /// applied in order, and one whose apply cannot be decided yet — a
    /// snapshot read it needs is being fetched — holds the rest and the
    /// step until it is.
    pub stage_fence: u8,
    /// The `writes` entry each record staged with requests belongs to, as
    /// its index + 1; 0 for one off `requests`. Its answer goes there,
    /// never to `responses`.
    pub stage_writers: [u8; super::wal::GROUP_RECORDS],
    /// Which of them is next to resolve.
    pub stage_next: u8,
    /// Records off `requests` staged and not yet sent: what else that
    /// stream holds is answered after them.
    pub stage_requests: u8,
    /// The verdict `apply_op` reached on the lease record it just
    /// applied, encoded for `respond_applied`. A verdict cannot be
    /// re-derived from the table afterwards the way a reservation can:
    /// a refused acquire and a granted one can leave it identical.
    pub lease_resp: [u8; super::wire::LEASE_RESP_LEN],
    /// The verdict on the volume record `apply_op` just applied, for the
    /// same reason as `lease_resp`.
    pub volume_resp: [u8; super::wire::VOLUME_RESP_LEN],
    /// Inline WAL path, populated by the TLV `wal_path` param
    /// handler in the PIC mod.rs. `wal_path_len == 0` means
    /// channel-only mode (no WAL).
    pub wal_path: [u8; WAL_PATH_BUF],
    pub wal_path_len: u16,
    /// On-disk namespace snapshot (see common/mechanics/loam_snapshot.rs):
    /// the durable full record that lets this arena be a HOT CACHE
    /// — lookup misses binary-search it, full arenas evict
    /// snapshot-covered slots, deletes tombstone until compaction.
    pub snap_active: u8,
    pub snap_slot: u8,
    pub snap_file: i32,
    pub snap_count: u32,
    pub snap_gen: u64,
    /// Incremental compactor: merges (old snapshot × arena) into
    /// the other generation slot, bounded records per step.
    /// `cmp_running` is set from the trigger until the WAL rotation
    /// that ends a compaction resolves; `cmp_phase` is where it is.
    pub cmp_running: u8,
    pub cmp_phase: u8,
    /// The compaction is putting an image in place (`image`).
    pub cmp_image: u8,
    pub cmp_target_slot: u8,
    /// The generation being written. Owns the record bytes the
    /// provider has not taken yet.
    pub cmp_writer: super::snapshot::SnapWriter,
    /// Re-open of the generation just written, before it is switched to.
    pub cmp_reopen: super::snapshot::SnapOpener,
    /// The WAL rotation that ends a compaction. While it is busy no
    /// record is appended to the live log — the rename discards it —
    /// so intake of mutating records and the committed drain wait.
    pub rotator: super::wal::WalRotator,
    pub cmp_snap_idx: u32,
    pub cmp_last_key_valid: u8,
    /// The key the merge last emitted from the arena: root, then path.
    pub cmp_last_root_len: u8,
    pub cmp_last_root: [u8; super::limits::MAX_ROOT],
    pub cmp_last_path_len: u16,
    pub cmp_last_path: [u8; super::limits::MAX_PATH],
    /// One listing page being built.
    pub list_scratch: [u8; super::wire::LIST_RESP_MAX],
    pub snapshots_written: u32,
    pub evictions: u32,
    pub snap_misses: u32,
    /// Live `namespace::SUBSCRIBE` registrations: each watches a prefix
    /// and rings the doorbell the kernel handed for it (see `ring_sub`).
    /// Records live on the module's heap, a page of `SUB_PAGE_RECORDS`
    /// at a time, taken as subscriptions arrive and never returned; this
    /// table indexes the pages, and its length is the handle band's
    /// (`SUB_INDEX_MAX`), a format bound rather than a capacity. All
    /// zero is the empty table.
    pub sub_pages: [*mut SubPage; SUB_PAGES_MAX],
    /// Pages taken so far: the records `0..sub_page_count × page` exist.
    pub sub_page_count: u32,
    /// The first free record, as its index + 1; 0 when none is free.
    /// Freed records are threaded through `SubSlot::next_free` and
    /// reused before another page is asked for.
    pub sub_free: u32,
    /// Subscriptions one workload owner may hold (`sub_quota` param);
    /// 0 takes `NAMESPACE_SUB_QUOTA`.
    pub sub_quota: u32,
    /// The change-stream position the subscriptions have been rung up
    /// to: `ring_changes` rings for every slot stamped past it.
    pub rung_seq: u64,
    /// Subscriptions dropped because their module occupancy ended or
    /// their event slot passed to another module (or was freed).
    pub subs_reaped: u32,
    /// SUBSCRIBEs refused: past an owner's quota, or the heap spent.
    pub subs_refused: u32,
    /// Of those, the ones refused because the heap had no page to give.
    pub subs_heap_denied: u32,
}

/// One `namespace::SUBSCRIBE` registration: a doorbell, not a stream.
/// Nothing is ever written to a subscriber's channel; a change under
/// the prefix rings the subscription's doorbell, its handle polls ready,
/// and the subscriber reads what changed with `CHANGES`.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct SubSlot {
    pub in_use: u8,
    /// A ring came before the doorbell did (or `FLAG_RING_NOW` asked for
    /// one): rung when the doorbell arrives.
    pub owed: u8,
    /// A `CHANGES` naming this subscription was answered `RETRY`; the
    /// next step rings it again, so a consumer woken only by its
    /// doorbell never stalls on the wait.
    pub deferred: u8,
    /// The subscriber's owner record: the handle answers it alone.
    pub owner: [u8; 8],
    /// The subscriber's module occupancy (`CALLER_MODULE`): checked
    /// with `MODULE_LIVE` before every ring.
    pub module: [u8; 8],
    /// The doorbell the kernel handed for it (`BIND_DOORBELL`), or -1.
    pub doorbell: i32,
    /// While free: the next free record, as its index + 1 (0 = none).
    pub next_free: u32,
    pub prefix_len: u16,
    pub prefix: [u8; SUB_PREFIX_MAX],
}

impl SubSlot {
    pub fn prefix(&self) -> &[u8] {
        &self.prefix[..(self.prefix_len as usize).min(SUB_PREFIX_MAX)]
    }
}

/// The longest prefix a subscription holds: the longest key a `CHANGES`
/// record can name (`STORAGE_KEY_MAX`), so a longer prefix could match
/// nothing it could report. A format bound, the same on every profile —
/// which keeps a record's size, and so the heap each one costs, one
/// figure for the manifest's `heap_per_demand`.
pub const SUB_PREFIX_MAX: usize = 255;
const _: () = assert!(SUB_PREFIX_MAX == super::abi::contracts::storage::handle::STORAGE_KEY_MAX);
/// Records per heap allocation.
pub const SUB_PAGE_RECORDS: usize = 16;
/// Subscription handles occupy `SUB_HANDLE_BASE .. SUB_HANDLE_BASE +
/// SUB_INDEX_MAX`: the band's width is the most records the index can
/// name — a format bound of the handle field, not a capacity; the heap
/// binds long before it.
pub const SUB_INDEX_MAX: usize = 0x4000;
/// Page pointers the index holds.
pub const SUB_PAGES_MAX: usize = SUB_INDEX_MAX / SUB_PAGE_RECORDS;
const _: () = assert!(SUB_INDEX_MAX.is_multiple_of(SUB_PAGE_RECORDS));

/// One heap allocation of subscription records.
#[repr(C)]
pub struct SubPage {
    pub recs: [SubSlot; SUB_PAGE_RECORDS],
}

/// Heap bytes one page costs: its size on the allocator's 16-byte grain,
/// plus the block header and a grain of slack.
pub const SUB_PAGE_HEAP_BYTES: usize = core::mem::size_of::<SubPage>().next_multiple_of(16) + 16;
/// Heap bytes per subscription — the manifest's `heap_per_demand`
/// `bytes_each`, which a test holds to this figure.
pub const SUB_RECORD_HEAP_BYTES: usize = SUB_PAGE_HEAP_BYTES.div_ceil(SUB_PAGE_RECORDS);
const _: () = assert!(SUB_RECORD_HEAP_BYTES * SUB_PAGE_RECORDS >= SUB_PAGE_HEAP_BYTES);
/// The module's declared heap with no subscription demand planned: two
/// pages — the partly used last page a demand-sized heap leaves no room
/// for, and a spare. The manifest's `heap_per_demand` `base`, which
/// `pack` holds to this.
pub const SUB_ARENA_BASE: usize = 2 * SUB_PAGE_HEAP_BYTES;

/// Concurrent deletion reservations. The sweep holds one at a time;
/// the spare slots absorb a second sweep instance without making the
/// table a queue.
pub const GC_RESERVE_MAX: usize = 4;

/// Nak byte for a BIND refused because its object id is reserved for
/// deletion. Distinct from the generic 0xFF so a client can tell
/// "retry this" from "this was wrong".
pub const NAK_RESERVED: u8 = 0xFD;

/// Boot phases. `BOOT_READY` is also a channel-only module's state.
pub const BOOT_READY: u8 = 0;
pub const BOOT_WAL: u8 = 1;
pub const BOOT_SNAP: u8 = 2;
pub const BOOT_REPLAY: u8 = 3;
pub const BOOT_FAILED: u8 = 4;
/// Replayed; a torn tail is being cut off before anything is appended.
pub const BOOT_TAIL: u8 = 5;
/// The record that ends the last run's reservations is being appended.
pub const BOOT_MARK: u8 = 6;

/// Replayed records handed to the arena per boot step. Bounded so a long
/// log boots across steps rather than holding one past its deadline.
const REPLAY_PER_STEP: u32 = 512;

/// Compaction phases.
const CMP_IDLE: u8 = 0;
const CMP_OPEN: u8 = 1;
const CMP_MERGE: u8 = 2;
const CMP_FINISH: u8 = 3;
const CMP_REOPEN: u8 = 4;
const CMP_ROTATE: u8 = 5;

pub const WAL_STAGE_NONE: u8 = 0;
pub const WAL_STAGE_REQUEST: u8 = 1;
pub const WAL_STAGE_COMMITTED: u8 = 2;

/// Compactor work bound per step.
const CMP_RECORDS_PER_STEP: usize = 32;
/// Committed records taken per step: what the metadata plane can commit in
/// one, several times over, so a backlog drains.
const COMMITS_PER_STEP: usize = 64;

/// A log this many times the arena in records is replaced by one holding
/// only what stands. Compaction replaces it too, but is paced by how many
/// keys there are, and one key written for ever never fills an arena.
const LOG_ROTATE_ARENAS: u32 = 8;

/// Compaction triggers at 3/4 arena occupancy.
const CMP_TRIGGER_NUM: usize = 3;
const CMP_TRIGGER_DEN: usize = 4;

/// # Safety
/// Caller must ensure `state_ptr` is non-null, points to at
/// least `core::mem::size_of::<ModuleState>()` bytes of writable
/// memory, and the memory will outlive any subsequent
/// `module_step_impl` call. `syscalls` must point to a valid
/// `super::SyscallTable` for the lifetime of the module instance.
pub unsafe fn module_new_impl(
    in_chan: i32,
    out_chan: i32,
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    init_state(in_chan, out_chan, state_ptr, state_size, syscalls)
}

/// Initialize the module and arm a boot that opens (creating if
/// missing) the WAL at `wal_path` and replays it, so future apply calls
/// durable-log before mutating the arena.
///
/// Nothing is asked of the provider here: the open, its name fence, the
/// snapshot open and the replay run from `module_step_impl` (see
/// `boot_step`), which answers the refused open's answer on every step
/// once the WAL refuses to open (`READ_ONLY` when its name cannot be
/// fenced).
///
/// Returns:
///   `0` with the boot armed.
///   `-1` for null state/syscalls.
///   `-2` for an undersized state buffer.
///   `INVALID` if `wal_path` is empty or does not fit `WAL_PATH_BUF`.
///
/// # Safety
/// Same constraints as `module_new_impl`, plus `wal_path`
/// must be a valid byte slice for the duration of this call.
pub unsafe fn module_new_with_wal_impl(
    in_chan: i32,
    out_chan: i32,
    wal_path: &[u8],
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    let rc = init_state(in_chan, out_chan, state_ptr, state_size, syscalls);
    if rc != 0 {
        return rc;
    }
    arm_wal_boot(state_ptr, wal_path)
}

/// Arm the WAL boot against an already-initialized `ModuleState`.
/// Used by the TLV path (init_state → parse_tlv populates state's
/// inline path → arm) AND by the raw-bytes path
/// (`module_new_with_wal_impl`). The path is kept in state: the boot
/// re-asks the provider with it on every step, and the snapshot
/// compactor derives its generation filenames from it.
///
/// # Safety
/// `state_ptr` must reference a `ModuleState` already
/// initialized via `init_state` or equivalent.
pub unsafe fn arm_wal_boot(state_ptr: *mut u8, wal_path: &[u8]) -> i32 {
    if state_ptr.is_null() {
        return -1;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    if s.syscalls.is_null() {
        return -1;
    }
    if wal_path.is_empty() || wal_path.len() > WAL_PATH_BUF {
        return answer::INVALID;
    }
    // The TLV boot path passes `&s.wal_path` itself — skip the
    // (overlapping) self-copy.
    if wal_path.as_ptr() != s.wal_path.as_ptr() {
        for (d, b) in s.wal_path.iter_mut().zip(wal_path.iter()) {
            *d = *b;
        }
    }
    s.wal_path_len = wal_path.len() as u16;
    s.wal_file = -1;
    s.snap_file = -1;
    s.snap_active = 0;
    s.wal_opener = super::wal::WalOpener::new();
    s.snap_opener = super::snapshot::SnapBestOpener::new();
    s.replay.reset();
    s.tail = super::wal::WalTail::new();
    s.replay_hold = 0;
    s.boot = BOOT_WAL;
    0
}

/// True once the boot is done and the module serves. A channel-only
/// module is born booted.
///
/// # Safety
/// `state_ptr` must reference an initialized `ModuleState`.
pub unsafe fn booted(state_ptr: *const u8) -> bool {
    if state_ptr.is_null() {
        return false;
    }
    (*(state_ptr as *const ModuleState)).boot == BOOT_READY
}

/// Drive the boot one step further: `Ok(true)` once the module may
/// serve, `Ok(false)` while the provider has not decided something the
/// boot needs (the step does nothing else meanwhile), `Err` when the
/// boot is refused — on this step and every later one.
///
/// The order is the one the one-shot open had: WAL open-or-create with
/// its name fence, then the best snapshot generation, then the replay
/// over it. The snapshot is opened BEFORE the replay because the WAL
/// tail is revision-gated against it, so replaying over any snapshot
/// generation converges.
unsafe fn boot_step(s: &mut ModuleState, syscalls: &super::SyscallTable) -> Result<bool, i32> {
    loop {
        let len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
        let path: &[u8] = &*(s.wal_path.get(..len).unwrap_or(&[]) as *const [u8]);
        match s.boot {
            BOOT_READY => return Ok(true),
            BOOT_WAL => {
                // Create-on-missing so first boot doesn't require an
                // external pre-touch step. The name fence that follows
                // creation is part of the open: a WAL whose name a power
                // cut could erase carries no durability claim, so a
                // provider that cannot fence it refuses the boot.
                match s.wal_opener.poll(syscalls, path, true) {
                    super::wal::OpenPoll::Pending => return Ok(false),
                    super::wal::OpenPoll::Ready(file) => {
                        s.wal_file = file;
                        // The appender's tail knowledge belongs to the
                        // previous file.
                        s.appender.reset();
                        s.wal_stage = WAL_STAGE_NONE;
                        s.stage_fence = super::wal::STAGE_NONE;
                        s.stage_requests = 0;
                        s.replay.reset();
                        s.replay_hold = 0;
                        // `minimal` carries no snapshot tier: the arena
                        // is the whole set there and the WAL is its
                        // durable record. Guarding at the one activation
                        // point keeps every downstream `snap_active != 0`
                        // check correct without a second condition, and
                        // lets the optimiser drop the compactor with it.
                        s.boot = if super::limits::SNAPSHOT_TIER {
                            BOOT_SNAP
                        } else {
                            BOOT_REPLAY
                        };
                    }
                    super::wal::OpenPoll::Failed(e) => {
                        s.boot = BOOT_FAILED;
                        s.boot_answer = e.answer();
                        return Err(s.boot_answer);
                    }
                }
            }
            BOOT_SNAP => match s.snap_opener.poll(syscalls, path) {
                super::snapshot::BestPoll::Pending => return Ok(false),
                super::snapshot::BestPoll::Done(best) => {
                    if let Some((snap, slot)) = best {
                        s.snap_active = 1;
                        s.snap_slot = slot;
                        s.snap_file = snap.file;
                        s.snap_count = snap.count;
                        s.snap_gen = snap.generation;
                    }
                    s.boot = BOOT_REPLAY;
                }
            },
            BOOT_REPLAY => match replay_slice(s, syscalls) {
                Ok(false) => return Ok(false),
                Ok(true) => s.boot = BOOT_TAIL,
                // A log that could not be read back holds records the
                // arena lacks; serving on top of it would acknowledge
                // against a state the next boot does not reproduce.
                Err(rc) => {
                    let _ = super::wal::wal_close(syscalls, s.wal_file);
                    s.wal_file = -1;
                    s.boot = BOOT_FAILED;
                    s.boot_answer = rc;
                    return Err(rc);
                }
            },
            BOOT_TAIL => match s.tail.poll(syscalls, s.wal_file, path, s.replay.end()) {
                super::wal::TailPoll::Pending => return Ok(false),
                super::wal::TailPoll::Ready(file) => {
                    s.wal_file = file;
                    s.boot = BOOT_READY;
                    // A reservation belongs to a sweep in one process, and
                    // the restart ended it. The log has to say so, not
                    // only this arena: the next replay would refuse the
                    // binds taken from here on. In replicated mode the
                    // log that says so is the group's (`PLANE_BOOT`).
                    if s.replicated == 0 && s.parts[0].gc.iter().any(|r| r.taken != 0) {
                        s.boot = BOOT_MARK;
                    }
                }
                super::wal::TailPoll::Failed(rc) => {
                    s.wal_file = -1;
                    s.boot = BOOT_FAILED;
                    s.boot_answer = rc;
                    return Err(rc);
                }
            },
            BOOT_MARK => {
                let mark = image::CommitAt {
                    plane: super::decision::PLANE_BOOT,
                    partition: 0,
                    partitions: s.partitions,
                    term: 0,
                    index: 0,
                    id: 0,
                    inner: &[],
                };
                let mut rec = [0u8; image::COMMIT_AT_HDR];
                let n = image::encode_commit_at(&mark, &mut rec).unwrap_or(0);
                let state = if s.appender.busy() {
                    s.appender.poll(syscalls, s.wal_file)
                } else {
                    s.appender.begin(syscalls, s.wal_file, &rec[..n])
                };
                match state {
                    super::wal::AppendState::Pending => return Ok(false),
                    super::wal::AppendState::Durable => {
                        s.parts[0].node_started(0);
                        s.boot = BOOT_READY;
                    }
                    _ => {
                        s.boot = BOOT_FAILED;
                        s.boot_answer = answer::IO_FAILED;
                        return Err(s.boot_answer);
                    }
                }
            }
            // `BOOT_FAILED`: refused on this step and every later one,
            // with the answer the refused open stood for.
            _ => return Err(s.boot_answer),
        }
    }
}

/// Replay up to `REPLAY_PER_STEP` WAL records into the arena. `Ok(true)`
/// once the log is replayed, `Err` with the provider's answer when it
/// could not be read.
///
/// Records are taken one per `WalReplay::poll` so that a record whose
/// apply cannot be decided yet — a snapshot read it needs is being
/// fetched — stops the replay with that record still in the buffer
/// (`replay_hold`), and is applied before anything after it. A poll that
/// hands over no record and is not done is the provider fetching: the
/// replay resumes on a later step where it stopped.
unsafe fn replay_slice(s: &mut ModuleState, syscalls: &super::SyscallTable) -> Result<bool, i32> {
    let sptr = s as *mut ModuleState;
    // The appender is idle for the whole boot, so its frame outlives
    // every step of the replay, as `WalReplay` needs.
    let scratch: &mut [u8] = &mut *((*sptr).appender.idle_buffer() as *mut [u8]);
    if scratch.is_empty() {
        // Not reachable: nothing stages an append during the boot.
        return Ok(false);
    }
    let file = s.wal_file;
    let mut handed = 0u32;
    while handed < REPLAY_PER_STEP {
        if s.replay_hold != 0 {
            let n = s.replay_hold as usize;
            let Some(payload) = scratch.get(..n) else {
                s.replay_hold = 0;
                continue;
            };
            if !replay_apply(&mut *sptr, syscalls, payload)? {
                return Ok(false);
            }
            s.replay_hold = 0;
            handed = handed.wrapping_add(1);
            continue;
        }
        let mut took = false;
        let mut held = 0usize;
        let mut refused = None;
        let rc = (*sptr)
            .replay
            .poll(syscalls, file, &mut *scratch, 1, |payload| {
                took = true;
                match replay_apply(&mut *sptr, syscalls, payload) {
                    Ok(true) => {}
                    Ok(false) => held = payload.len(),
                    Err(rc) => refused = Some(rc),
                }
                true
            });
        if let Some(rc) = refused {
            return Err(rc);
        }
        if held != 0 {
            s.replay_hold = held as u32;
        }
        match rc {
            super::wal::ReplayPoll::Pending => {
                if !took {
                    return Ok(false);
                }
            }
            super::wal::ReplayPoll::Done(applied) => {
                s.ops_applied = applied;
                s.log_records = applied;
                // A record held on the last poll still has to land.
                if s.replay_hold != 0 {
                    continue;
                }
                return Ok(true);
            }
            super::wal::ReplayPoll::Failed(e) => return Err(e.answer()),
        }
        handed = handed.wrapping_add(1);
    }
    Ok(false)
}

/// Apply one replayed record. `Ok(false)` when its apply cannot be decided
/// yet (a snapshot read is being fetched): nothing changed, and the
/// caller offers the same record again later. `Err` refuses the boot: the
/// record was acknowledged, and a state without it is not this log's.
unsafe fn replay_apply(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    payload: &[u8],
) -> Result<bool, i32> {
    // Deletion reservations replay like any record: a write one of them
    // refused was logged before it was refused, and must be refused again
    // here.
    match apply_op(s, syscalls, payload) {
        Err(ApplyFault::Pending) => Ok(false),
        Err(ApplyFault::Unreadable) => Err(answer::IO_FAILED),
        Err(ApplyFault::Misfit) => {
            const LINE: &[u8] = b"[ns] log is of another partition count";
            fluxor_rt::dev_log(syscalls, 3, LINE.as_ptr(), LINE.len());
            Err(answer::INVALID)
        }
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            Ok(true)
        }
        Ok(_) => Ok(true),
    }
}

/// Arm the WAL boot using the path the TLV param handler stored in
/// `state.wal_path[..wal_path_len]`. Returns 0 when `wal_path_len
/// == 0` (channel-only mode), otherwise delegates to `arm_wal_boot`;
/// the open itself happens on the steps that follow.
///
/// # Safety
/// `state_ptr` must reference an initialized `ModuleState`.
pub unsafe fn open_wal_from_state(state_ptr: *mut u8) -> i32 {
    if state_ptr.is_null() {
        return -1;
    }
    let s = &*(state_ptr as *const ModuleState);
    let len = s.wal_path_len as usize;
    if len == 0 || len > WAL_PATH_BUF {
        return 0;
    }
    let path_ptr = s.wal_path.as_ptr();
    let path = core::slice::from_raw_parts(path_ptr, len);
    arm_wal_boot(state_ptr, path)
}

unsafe fn init_state(
    in_chan: i32,
    out_chan: i32,
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    if state_ptr.is_null() || syscalls.is_null() {
        return -1;
    }
    if state_size < core::mem::size_of::<ModuleState>() {
        return -2;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.in_chan = in_chan;
    s.out_chan = out_chan;
    s.metadata_ops_chan = -1;
    s.committed_chan = -1;
    s.replicated = 0;
    s.outstanding = 0;
    s.cmt_asm_len = 0;
    s.asked_head = 0;
    s.asked_corr = 0;
    s.partitions = 1;
    s.ap_part = 0;
    s.ap_id = 0;
    s.snapshot_chan = -1;
    s.snap_out.reset();
    s.captures = 0;
    s.images = 0;
    s.log_records = 0;
    // All zero is a partition nothing has happened to, and no snapshot
    // under way; in place for the same reason as the binding arena.
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.parts) as *mut u8,
        0,
        core::mem::size_of::<[PartState; NS_PARTITIONS]>(),
    );
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.snap) as *mut u8,
        0,
        core::mem::size_of::<image::Snap>(),
    );
    s.req_asm_len = 0;
    s.req_resyncing = 0;
    for slot in s.ns_open.iter_mut() {
        slot.in_use = 0;
    }
    for w in s.writes.iter_mut() {
        w.state = W_FREE;
    }
    s.writes_taken = 0;
    s.write_corr = 0;
    s.writes_yield = 0;
    s.read_ready = 1; // replicated init clears it (see set_replication_channels)
                      // In-place zeroing, NOT `= State::new()`: at service-class
                      // capacity the by-value construction is a multi-MB stack
                      // temporary. empty() slots are all-zero, so this is identical.
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.bindings) as *mut u8,
        0,
        core::mem::size_of::<super::state::PicNamespaceState<ARENA_CAPACITY>>(),
    );
    s.ticks = 0;
    s.ops_applied = 0;
    s.apply_errors = 0;
    s.wal_file = -1;
    s.wal_stage = WAL_STAGE_NONE;
    s.stage_fence = super::wal::STAGE_NONE;
    s.stage_writers = [0; super::wal::GROUP_RECORDS];
    s.stage_next = 0;
    s.stage_requests = 0;
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.appender) as *mut u8,
        0,
        core::mem::size_of::<super::wal::WalAppender>(),
    );
    // A channel-only module is born booted; `arm_wal_boot` re-arms it.
    // The step machines below are all valid zeroed, and zeroed in place
    // for the same reason as the arena: some of them carry buffers.
    s.boot = BOOT_READY;
    s.replay_hold = 0;
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.wal_opener) as *mut u8,
        0,
        core::mem::size_of::<super::wal::WalOpener>(),
    );
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.snap_opener) as *mut u8,
        0,
        core::mem::size_of::<super::snapshot::SnapBestOpener>(),
    );
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.replay) as *mut u8,
        0,
        core::mem::size_of::<super::wal::WalReplay>(),
    );
    s.tail = super::wal::WalTail::new();
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.cmp_writer) as *mut u8,
        0,
        core::mem::size_of::<super::snapshot::SnapWriter>(),
    );
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.cmp_reopen) as *mut u8,
        0,
        core::mem::size_of::<super::snapshot::SnapOpener>(),
    );
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.rotator) as *mut u8,
        0,
        core::mem::size_of::<super::wal::WalRotator>(),
    );
    s.cmp_running = 0;
    s.cmp_phase = CMP_IDLE;
    s.cmp_image = 0;
    s.lease_resp = [0u8; super::wire::LEASE_RESP_LEN];
    s.volume_resp = [0u8; super::wire::VOLUME_RESP_LEN];
    s.snap_file = -1;
    s.wal_path_len = 0;
    // The state is handed over zeroed, and all zero is the empty
    // subscription index: no page taken, nothing free. Said again here so
    // a re-init forgets any pages too (their heap goes with the module).
    s.sub_pages = [core::ptr::null_mut(); SUB_PAGES_MAX];
    s.sub_page_count = 0;
    s.sub_free = 0;
    s.sub_quota = 0;
    s.rung_seq = 0;
    s.subs_reaped = 0;
    s.subs_refused = 0;
    s.subs_heap_denied = 0;
    // `append_scratch` and `wal_path` are caller-zeroed; bytes are
    // overwritten as records and the TLV param flow.
    0
}

/// # Safety
/// Caller must have previously initialized `state_ptr` via
/// `module_new_impl`; the underlying `super::SyscallTable` must still be
/// valid.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    if state_ptr.is_null() {
        return StepReturn::error(-1);
    }
    let mark = progress_mark(&*(state_ptr as *const ModuleState));
    let rc = step_body(state_ptr);
    // Whatever the step applied — a request, a committed record, a
    // replayed one — rings the subscriptions watching it; and a read
    // refused for now on the last step is asked for again.
    let s = &mut *(state_ptr as *mut ModuleState);
    if !s.syscalls.is_null() && s.boot == BOOT_READY {
        ring_changes(s);
        ring_deferred(s);
    }
    if rc == StepReturn::Continue {
        arm_wake(s, mark);
    }
    rc
}

/// What the step moves on, folded into one word: two equal marks around
/// a step mean it found nothing it could do. Counters of steps or of
/// rings are left out, since they move on a step that did nothing.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut m = super::wake::Mark::new();
    m.all(&[
        u64::from(s.ops_applied),
        u64::from(s.apply_errors),
        s.req_asm_len as u64,
        s.cmt_asm_len as u64,
        u64::from(s.wal_stage),
        u64::from(s.stage_fence),
        u64::from(s.stage_next),
        u64::from(s.stage_requests),
        u64::from(s.boot),
        u64::from(s.read_ready),
        u64::from(s.cmp_running),
        u64::from(s.cmp_phase),
        u64::from(s.outstanding),
        u64::from(s.asked_head),
        u64::from(s.cmp_snap_idx),
        u64::from(s.snapshots_written),
        u64::from(s.captures),
        u64::from(s.images),
        u64::from(s.log_records),
        u64::from(s.replay.end()),
        s.writes_taken,
        u64::from(s.reply.owed()),
    ]);
    m.all(&image::progress(s));
    let mut i = 0;
    while i < NS_WRITE_SLOTS {
        m.add(u64::from(s.writes[i].state));
        i += 1;
    }
    m.get()
}

/// Tell the callers this provider answered `RETRY` or `IN_PROGRESS` when
/// the step moved anything on, carry on next pass while it does, and arm
/// the earliest deadline it left: a surface write's hold, the heartbeat.
/// Everything else waits on a channel, a drain or the `fs` provider.
unsafe fn arm_wake(s: &mut ModuleState, mark: u64) {
    let sys = &*s.syscalls;
    let moved = progress_mark(s) != mark;
    if moved || s.notify_owed != 0 {
        s.notify_owed = 0;
        dev_notify_waiters(sys);
    }
    if moved {
        dev_wake_self(sys);
        return;
    }
    let mut w = super::wake::Wake::new(super::wake::now_ms(sys));
    if s.replicated != 0 {
        w.at(s.beat_at_ms);
    }
    let now = clock_ms(s, TIMER_MILLIS);
    let mut i = 0;
    while i < NS_WRITE_SLOTS {
        let wr = &s.writes[i];
        if wr.state != W_FREE {
            let left = wr
                .since_ms
                .saturating_add(WRITE_HOLD_MS + 1)
                .saturating_sub(now);
            w.within(left.min(u64::from(u32::MAX)) as u32);
        }
        i += 1;
    }
    w.arm(sys);
}

unsafe fn step_body(state_ptr: *mut u8) -> StepReturn {
    let s = &mut *(state_ptr as *mut ModuleState);
    s.ticks = s.ticks.wrapping_add(1);

    let syscalls = match s.syscalls.as_ref() {
        Some(t) => t,
        None => return StepReturn::error(-1),
    };

    // Nothing is taken off any stream until the boot is done: the arena
    // is not yet the log's state, so an answer now would be a guess.
    if s.boot != BOOT_READY {
        match boot_step(s, syscalls) {
            Ok(true) => {}
            Ok(false) => return StepReturn::Continue,
            Err(rc) => return StepReturn::error(rc),
        }
    }

    // An owed answer owns the step until the channel takes it. The
    // record it answers has already left its stream and changed the
    // arena, so letting new work overtake it would leave a requester
    // with a mutation and no reply.
    if !s.reply.flush(syscalls.channel_write, s.out_chan) {
        return StepReturn::Continue;
    }

    // Records in the log's hands own the step until they resolve: they
    // have left their stream and no other work may overtake them, reuse
    // the frame buffer, or acknowledge ahead of them. That includes a
    // durable record whose apply is waiting on a snapshot read, and one
    // whose answer the channel will not take yet.
    if s.wal_stage != WAL_STAGE_NONE {
        if s.stage_fence == super::wal::STAGE_SENT {
            s.stage_fence = s.appender.poll(syscalls, s.wal_file).stage();
            if s.stage_fence == super::wal::STAGE_SENT {
                return StepReturn::Continue;
            }
        }
        if !resolve_staged(s, syscalls) {
            return StepReturn::Continue;
        }
    }

    // Incremental snapshot compaction: bounded records/step.
    compaction_step(s, syscalls);
    // A partition being written out, or an image's outcome.
    image::step(s, syscalls);
    answer_asked(s, syscalls);
    // A WAL rotation in flight owns the log: nothing may be appended to
    // the live file, which the rename is about to discard, and the lease
    // table the new log is being seeded from must hold still. Every
    // mutating record is logged before it applies, so holding back the
    // ones not yet logged is what keeps both true.
    let rotating = s.rotator.busy();

    // Surface writes are staged ahead of the channel's, except on the
    // step after one of them was.
    expire_writes(s);
    let yielded = s.writes_yield != 0;
    s.writes_yield = 0;
    if !rotating && !yielded {
        start_writes(s, syscalls);
    }

    // `requests` is a byte stream. Refill a reassembly buffer, then
    // take whole records off the front of it — up to the step budget,
    // leaving the rest for the next step rather than discarding it.
    if s.in_chan >= 0 {
        loop {
            // Saturating, and the accumulated length is clamped below:
            // a read that reports more than the window it was given
            // would otherwise underflow this subtraction, and the next
            // pass would read at a wild offset. Trusting a length from
            // outside the module is how a bounded buffer stops being
            // bounded.
            let space = REQ_ASM.saturating_sub(s.req_asm_len);
            if space < READ_BUF {
                break;
            }
            let n = (syscalls.channel_read)(
                s.in_chan,
                s.req_asm.as_mut_ptr().add(s.req_asm_len),
                READ_BUF,
            );
            if n <= 0 {
                break;
            }
            let got = (n as usize).min(space);
            s.req_asm_len = (s.req_asm_len + got).min(REQ_ASM);
        }
    }

    let mut handled: u32 = 0;
    let mut req_off: usize = 0;
    while handled < super::limits::OPS_PER_STEP {
        // An answer still owed means the channel is not draining;
        // another record could not be answered either.
        if s.reply.owed() {
            break;
        }
        let rec_len = match super::wire::request_record_len(&s.req_asm[req_off..s.req_asm_len]) {
            Ok(Some(len)) => len,
            // Nothing, or an incomplete tail: keep it and wait.
            Ok(None) => break,
            // Not a request record. NAK it and skip one byte to
            // resync — a byte stream offers no frame to skip to, and
            // silence would leave the producer waiting on a request
            // this PIC will never act on.
            Err(_) => {
                if s.stage_requests != 0 {
                    break;
                }
                s.apply_errors = s.apply_errors.wrapping_add(1);
                if s.req_resyncing == 0 {
                    if !respond_in_turn(s, syscalls, 0xFF) {
                        break;
                    }
                    s.req_resyncing = 1;
                }
                req_off += 1;
                handled = handled.wrapping_add(1);
                continue;
            }
        };
        s.req_resyncing = 0;
        let bytes = &s.req_asm[req_off..req_off + rec_len] as *const [u8];
        let bytes = &*bytes;
        req_off += rec_len;

        // Pre-validate opcode. Cheap, doesn't mutate. Catches
        // garbage before we touch durable storage.
        let op = match super::wire::peek_opcode(bytes) {
            Some(
                op @ (super::wire::OP_BIND
                | super::wire::OP_RENAME
                | super::wire::OP_UNBIND
                | super::wire::OP_LOOKUP
                | super::wire::OP_LIST
                | super::wire::OP_REFERENCED
                | super::wire::OP_RETAINED
                | super::wire::OP_RETAIN
                | super::wire::OP_GC_RESERVE
                | super::wire::OP_GC_RELEASE
                | super::wire::OP_LEASE
                | super::wire::OP_VOLUME
                | super::wire::OP_VOLUME_ROOTS),
            ) => op,
            _ => {
                if s.stage_requests != 0 || !respond_in_turn(s, syscalls, 0xFF) {
                    req_off -= rec_len;
                    break;
                }
                s.apply_errors = s.apply_errors.wrapping_add(1);
                handled = handled.wrapping_add(1);
                continue;
            }
        };

        // Reservations take the same path as every other mutating
        // record — logged, and proposed in replicated mode — so they
        // land in the same order as the binds they must exclude.
        // `apply_op` is where both are resolved.

        // Read ops (LOOKUP) don't touch the WAL or the arena —
        // they answer from current arena state and return a
        // length-prefixed response payload, not the standard
        // 1-byte ack.
        if op == super::wire::OP_LOOKUP
            || op == super::wire::OP_LIST
            || op == super::wire::OP_REFERENCED
            || op == super::wire::OP_RETAINED
            || op == super::wire::OP_VOLUME_ROOTS
        {
            if s.outstanding != 0 || s.stage_requests != 0 {
                // Its answer may be a page, which waits here rather than
                // in the table of the ones ahead of it. A read behind a
                // write also sees it.
                req_off -= rec_len;
                break;
            }
            if s.replicated != 0 && s.read_ready == 0 {
                // Replay hasn't converged: answering now could serve a
                // stale pointer. Distinct NOT_READY nak → reader retries.
                respond(s, syscalls, super::wire::NAK_NOT_READY);
                handled = handled.wrapping_add(1);
                continue;
            }
            let answered = match op {
                super::wire::OP_LOOKUP => handle_lookup(s, syscalls, bytes),
                super::wire::OP_LIST => handle_list(s, syscalls, bytes),
                super::wire::OP_VOLUME_ROOTS => handle_volume_roots(s, syscalls, bytes),
                super::wire::OP_RETAINED => handle_retained(s, syscalls, bytes),
                _ => handle_referenced(s, syscalls, bytes),
            };
            if !answered {
                // A snapshot read it needs is being fetched. The request
                // stays at the head of the stream, unanswered, and is
                // asked again next step; nothing behind it overtakes it.
                req_off -= rec_len;
                break;
            }
            handled = handled.wrapping_add(1);
            continue;
        }

        // Replicated mode: mutating ops are proposed to the metadata
        // plane instead of being applied here. The apply + ack happen
        // in drain_committed() when the commit round-trips.
        if s.replicated != 0 {
            if !ask(s, syscalls, op, bytes) {
                req_off -= rec_len;
                break;
            }
            handled = handled.wrapping_add(1);
            continue;
        }

        // Not logged yet, so it waits for the rotation, at the head of
        // the stream.
        if rotating {
            req_off -= rec_len;
            break;
        }

        // A WAL that was configured and is now gone is not the same
        // as never having had one: the arena would mutate with no
        // durable backing while the ack claimed otherwise. Refuse
        // until an open succeeds again.
        if s.wal_file < 0 && s.wal_path_len > 0 {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            handled = handled.wrapping_add(1);
            continue;
        }

        // Durability first: a successful arena mutation must have a
        // durable backing by the time we ack. The record joins the group
        // this step sends, and the arena and the ack wait for the fence.
        // An arena rejection (e.g. AlreadyBound) replays the same way, so
        // net state stays consistent whichever side of a restart it lands
        // on.
        if s.wal_file >= 0 {
            match stage_record(s, bytes, None) {
                Ok(()) => continue,
                Err(_) if s.appender.staged() != 0 => {
                    req_off -= rec_len;
                    break;
                }
                Err(_) => {
                    s.apply_errors = s.apply_errors.wrapping_add(1);
                    respond(s, syscalls, 0xFF);
                    handled = handled.wrapping_add(1);
                    continue;
                }
            }
        }

        let result = apply_op(s, syscalls, bytes);
        if result == Err(ApplyFault::Pending) {
            // Nothing was logged: the request goes back to the head of
            // the stream and is asked again.
            req_off -= rec_len;
            break;
        }
        if result.is_ok() {
            s.ops_applied = s.ops_applied.wrapping_add(1);
        } else {
            s.apply_errors = s.apply_errors.wrapping_add(1);
        }
        respond_applied(s, syscalls, bytes, result);
        handled = handled.wrapping_add(1);
    }
    // Keep whatever the step budget did not reach. Records left here
    // are pending work, not discarded work.
    if req_off > 0 {
        let remaining = s.req_asm_len - req_off;
        let mut i = 0usize;
        while i < remaining {
            s.req_asm[i] = s.req_asm[req_off + i];
            i += 1;
        }
        s.req_asm_len = remaining;
    }

    if yielded && !rotating {
        start_writes(s, syscalls);
    }
    if s.appender.staged() != 0 {
        send_staged(s, syscalls, WAL_STAGE_REQUEST);
    }

    if s.replicated != 0 && !rotating && s.wal_stage == WAL_STAGE_NONE {
        drain_committed(s, syscalls);
    }
    StepReturn::Continue
}

/// Replicated-mode setter, called by the PIC mod.rs after
/// `dev_channel_port` lookups. Both channels present ⇒ replicated.
///
/// # Safety
/// `state_ptr` must point at an initialized `ModuleState`.
pub unsafe fn set_replication_channels(
    state_ptr: *mut u8,
    metadata_ops_chan: i32,
    committed_chan: i32,
) {
    if state_ptr.is_null() {
        return;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    s.metadata_ops_chan = metadata_ops_chan;
    s.committed_chan = committed_chan;
    s.replicated = u8::from(metadata_ops_chan >= 0 && committed_chan >= 0);
    // Replicated, not readable until this start's boot record commits.
    refresh_ready(s);
}

/// How many partitions the group hosts, and where a partition's image goes.
/// Refused: a count this build has no table for, one without a metadata
/// plane to number the partitions, and more than one without a log. The
/// partitions share the arena, so only the log and its snapshot keep a full
/// one from being decided by what another partition holds.
///
/// # Safety
/// `state_ptr` must point at an initialized `ModuleState`, with its
/// `wal_path` and its replication channels set.
pub unsafe fn set_partitions(state_ptr: *mut u8, partitions: u16, snapshot_chan: i32) -> i32 {
    if state_ptr.is_null() {
        return -1;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    if partitions == 0
        || partitions as usize > NS_PARTITIONS
        || (partitions > 1 && (s.replicated == 0 || s.wal_path_len == 0))
    {
        return answer::INVALID;
    }
    s.partitions = partitions;
    s.snapshot_chan = snapshot_chan;
    0
}

/// Work out whether reads may be answered.
pub(crate) fn refresh_ready(s: &mut ModuleState) {
    let n = (s.partitions as usize).min(NS_PARTITIONS);
    s.read_ready = u8::from(s.replicated == 0 || s.parts.iter().take(n).all(|p| p.serving()));
}

/// The partition the provider surface's one flat keyspace is in.
fn surface_part(s: &ModuleState) -> usize {
    super::decision::partition_of(&[], s.partitions) as usize
}

/// Stage `record` behind those this step logs, for the surface write
/// `writer` or for the head of `requests`.
fn stage_record(
    s: &mut ModuleState,
    record: &[u8],
    writer: Option<usize>,
) -> Result<(), super::wal::WalAppendError> {
    let at = s.appender.staged();
    s.appender.stage(record)?;
    s.log_records = s.log_records.saturating_add(1);
    if let Some(w) = s.stage_writers.get_mut(at) {
        *w = writer.map_or(0, |i| i as u8 + 1);
    }
    if writer.is_none() {
        s.stage_requests += 1;
    }
    Ok(())
}

/// Send the records staged, which are `stage`'s, and resolve them if the
/// device decides at once.
unsafe fn send_staged(s: &mut ModuleState, syscalls: &super::SyscallTable, stage: u8) {
    s.wal_stage = stage;
    s.stage_next = 0;
    s.stage_requests = 0;
    s.stage_fence = s.appender.start(syscalls, s.wal_file).stage();
    if s.stage_fence != super::wal::STAGE_SENT {
        resolve_staged(s, syscalls);
    }
}

// ── Requests on their way through the metadata plane ───────────────

/// The root a mutating record is of; `None` for one that does not decode.
fn record_root(op: u8, bytes: &[u8]) -> Option<&[u8]> {
    use super::wire;
    Some(match op {
        wire::OP_BIND => wire::decode_bind(bytes).ok()?.namespace_root,
        wire::OP_RENAME => wire::decode_rename(bytes).ok()?.namespace_root,
        wire::OP_UNBIND => wire::decode_unbind(bytes).ok()?.namespace_root,
        wire::OP_RETAIN => wire::decode_retain(bytes).ok()?.namespace_root,
        wire::OP_LEASE => wire::decode_lease_req(bytes).ok()?.namespace_root,
        wire::OP_VOLUME => wire::decode_volume_req(bytes).ok()?.namespace_root,
        _ => return None,
    })
}

/// Take the entry behind the newest one; `None` when none is free.
fn take_asked(s: &mut ModuleState) -> Option<&mut Asked> {
    if s.outstanding as usize >= INFLIGHT {
        return None;
    }
    let at = (s.asked_head as usize + s.outstanding as usize) % INFLIGHT;
    s.outstanding += 1;
    let e = &mut s.asked[at];
    e.next = 0;
    e.end = 0;
    e.owed = 0;
    e.refused = 0;
    e.len = 0;
    Some(e)
}

/// Answer the request at the head of the stream with `byte`, behind the
/// answers owed to the ones before it. False when there is no room to.
unsafe fn respond_in_turn(s: &mut ModuleState, syscalls: &super::SyscallTable, byte: u8) -> bool {
    if s.outstanding == 0 {
        respond(s, syscalls, byte);
        return true;
    }
    match take_asked(s) {
        Some(e) => {
            e.answer[0] = byte;
            e.len = 1;
            true
        }
        None => false,
    }
}

/// Propose the mutating request at the head of the stream to the
/// partition its root is in, or to every one for a deletion reservation: an
/// object may be bound under any root. False while it must stay at the head:
/// the plane has not taken all of it, or too many are unanswered.
unsafe fn ask(s: &mut ModuleState, syscalls: &super::SyscallTable, op: u8, bytes: &[u8]) -> bool {
    let newest = (s.asked_head as usize + s.outstanding.saturating_sub(1) as usize) % INFLIGHT;
    let sending = s.outstanding != 0 && s.asked[newest].next < s.asked[newest].end;
    if !sending {
        let gc = op == super::wire::OP_GC_RESERVE || op == super::wire::OP_GC_RELEASE;
        if op == super::wire::OP_GC_RESERVE && s.read_ready == 0 {
            // This start's boot record would end it as soon as granted.
            return respond_in_turn(s, syscalls, super::wire::NAK_NOT_READY);
        }
        let to = if gc {
            super::wire::decode_gc_reserve_req(bytes)
                .ok()
                .map(|_| (0, s.partitions))
        } else {
            record_root(op, bytes).map(|root| {
                let p = super::decision::partition_of(root, s.partitions);
                (p, p + 1)
            })
        };
        let Some((next, end)) = to.filter(|_| bytes.len() <= super::decision::MAX_INNER) else {
            if !respond_in_turn(s, syscalls, 0xFF) {
                return false;
            }
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return true;
        };
        let corr = s.asked_corr.wrapping_add(1) & !WRITE_CORR;
        let hash = super::hash::fnv1a64(bytes);
        let Some(e) = take_asked(s) else {
            return false;
        };
        e.corr = corr;
        e.hash = hash;
        e.next = next;
        e.end = end;
        e.owed = end - next;
        s.asked_corr = corr;
    }
    let at = (s.asked_head as usize + s.outstanding as usize - 1) % INFLIGHT;
    while s.asked[at].next < s.asked[at].end {
        let (corr, partition) = (s.asked[at].corr, s.asked[at].next);
        if !propose(s, syscalls, partition, corr, bytes) {
            return false;
        }
        s.asked[at].next += 1;
    }
    true
}

/// Hand the metadata plane one record. False when its channel is full:
/// nothing was taken. Built off the state's scratch, which a rotation in
/// flight may be seeding a log from.
unsafe fn propose(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    partition: u16,
    corr: u32,
    record: &[u8],
) -> bool {
    let mut out = [0u8; super::decision::PROPOSE_HDR + super::decision::MAX_INNER];
    let Ok(n) = super::decision::encode_propose(
        &mut out,
        super::decision::PLANE_NAMESPACE,
        partition,
        corr,
        record,
    ) else {
        // Not reachable: the callers bound what they propose.
        return false;
    };
    (syscalls.channel_write)(s.metadata_ops_chan, out.as_ptr(), n) == n as i32
}

/// A partition's decision on the request proposed as `corr`: `ans`. One
/// that went to several is answered once all have decided, by the first
/// refusal there was.
fn decide_asked(s: &mut ModuleState, corr: u32, hash: Option<u64>, ans: &[u8]) {
    for i in 0..s.outstanding as usize {
        let at = (s.asked_head as usize + i) % INFLIGHT;
        let e = &mut s.asked[at];
        if e.owed == 0 || e.corr != corr || hash.is_some_and(|h| h != e.hash) {
            continue;
        }
        e.owed -= 1;
        if e.refused == 0 {
            copy_field(&mut e.answer, ans);
            e.len = ans.len().min(ANSWER_MAX) as u8;
            e.refused = u8::from(ans.len() == 1 || ans == [super::wire::OP_GC_RESERVE, 0]);
        }
        return;
    }
}

/// Send the answers that are due, oldest request first.
unsafe fn answer_asked(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    while s.outstanding != 0 && !s.reply.owed() {
        let e = s.asked[s.asked_head as usize % INFLIGHT];
        if e.owed != 0 || e.next < e.end {
            return;
        }
        s.asked_head = ((s.asked_head as usize + 1) % INFLIGHT) as u32;
        s.outstanding -= 1;
        if s.out_chan >= 0 {
            let ans = &e.answer[..(e.len as usize).min(ANSWER_MAX)];
            let _ = s.reply.send(syscalls.channel_write, s.out_chan, ans);
        }
    }
}

// ── The committed stream ───────────────────────────────────────────

/// Take what the metadata plane has committed, in order.
///
/// This stream is what makes this module's state the group's, so nothing in
/// it is ever passed over for want of something here: a commit that cannot
/// be logged, or judged against a snapshot that cannot be read, stays at the
/// head of `cmt_asm` and is asked again, and everything behind it waits. The
/// record leaves the buffer only once its effect is in place.
///
/// Commits that follow one another are logged together, up to a group a
/// step.
unsafe fn drain_committed(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    fill_committed(s, syscalls);
    for _ in 0..COMMITS_PER_STEP {
        if s.snap.holds_stream() || s.wal_stage != WAL_STAGE_NONE || s.rotator.busy() {
            break;
        }
        // Record boundaries and field offsets come from the decision wire
        // rather than from constants restated here: this drain is where
        // the commit proof enters the PIC, and an offset copied into this
        // file is how a field on that record stops being read.
        let len = match super::decision::record_len(&s.cmt_asm[..s.cmt_asm_len]) {
            Ok(Some(n)) => n,
            Ok(None) => {
                if !fill_committed(s, syscalls) {
                    break;
                }
                continue;
            }
            Err(_) => {
                // Unknown opcode: skip one byte to resync.
                s.apply_errors = s.apply_errors.wrapping_add(1);
                consume_committed(s, 1);
                continue;
            }
        };
        // The buffer is not written while a record in it is being taken.
        let rec = &*(&s.cmt_asm[..len] as *const [u8]);
        if !take_record(s, syscalls, rec) {
            break;
        }
        consume_committed(s, len);
    }
    answer_asked(s, syscalls);
}

/// Read on behind what is buffered. False when nothing came.
unsafe fn fill_committed(s: &mut ModuleState, syscalls: &super::SyscallTable) -> bool {
    let space = s.cmt_asm.len() - s.cmt_asm_len;
    if space == 0 {
        return false;
    }
    let n = (syscalls.channel_read)(
        s.committed_chan,
        s.cmt_asm.as_mut_ptr().add(s.cmt_asm_len),
        space,
    );
    if n <= 0 {
        return false;
    }
    s.cmt_asm_len += (n as usize).min(space);
    true
}

fn consume_committed(s: &mut ModuleState, n: usize) {
    let n = n.min(s.cmt_asm_len);
    s.cmt_asm.copy_within(n..s.cmt_asm_len, 0);
    s.cmt_asm_len -= n;
}

/// Take one record off the stream. False while it must stay at its head.
unsafe fn take_record(s: &mut ModuleState, syscalls: &super::SyscallTable, rec: &[u8]) -> bool {
    use super::decision;
    match rec.first() {
        Some(&decision::OP_COMMITTED) => match decision::decode_committed(rec) {
            Ok(c) => return take_commit(s, syscalls, &c),
            Err(_) => s.apply_errors = s.apply_errors.wrapping_add(1),
        },
        Some(&decision::OP_ABORTED) => {
            // The plane declined it, so nothing was written.
            let corr = decision::decode_aborted(rec).map_or(0, |a| a.correlation_id);
            match proposed_write(s, corr, None) {
                Some(i) => finish_write(s, i, answer::RETRY),
                None if corr & WRITE_CORR == 0 => decide_asked(s, corr, None, &[0xFF]),
                None => {}
            }
            s.apply_errors = s.apply_errors.wrapping_add(1);
        }
        Some(&decision::OP_SNAP_CAPTURE) => {
            if let Ok(h) = decision::decode_snap_capture(rec) {
                return image::capture(s, &h);
            }
        }
        Some(&decision::OP_SNAP_IMAGE) => {
            if let Ok((h, bytes)) = decision::decode_snap_piece(rec) {
                return image::image_piece(s, syscalls, &h, bytes);
            }
        }
        _ => s.apply_errors = s.apply_errors.wrapping_add(1),
    }
    true
}

/// Tell whoever here proposed `c` that its record did not go through. What
/// is held at the head of the stream may yet apply, so this answers once and
/// the answer is that it is not known to have.
unsafe fn refuse_commit(s: &mut ModuleState, c: &super::decision::DecodedCommitted<'_>) {
    if !c.head.own() || c.head.plane != super::decision::PLANE_NAMESPACE {
        return;
    }
    let corr = c.head.correlation_id;
    let hash = Some(super::hash::fnv1a64(c.inner));
    if let Some(i) = proposed_write(s, corr, hash) {
        finish_write(s, i, answer::IO_FAILED);
    } else if corr & WRITE_CORR == 0 {
        decide_asked(s, corr, hash, &[0xFF]);
    }
}

/// Whether a commit's record is one a request of some node's can have made,
/// for a key of the partition it committed in. A restore record is this
/// module's own log entry: one arriving as a commit could set a fence or a
/// binding directly.
fn proposable(s: &ModuleState, partition: u16, inner: &[u8]) -> bool {
    let Some(op) = super::wire::peek_opcode(inner) else {
        return false;
    };
    if op == super::wire::OP_GC_RESERVE || op == super::wire::OP_GC_RELEASE {
        return super::wire::decode_gc_reserve_req(inner).is_ok();
    }
    record_root(op, inner)
        .is_some_and(|root| super::decision::partition_of(root, s.partitions) == partition)
}

/// Apply one commit, this node's own or another's. False while it must
/// stay at the head of the stream.
unsafe fn take_commit(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    c: &super::decision::DecodedCommitted<'_>,
) -> bool {
    use super::decision;
    let h = &c.head;
    let (term, index) = (c.proof.term, c.proof.index);
    let boot = h.plane == decision::PLANE_BOOT;
    if h.partition >= s.partitions {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        refuse_commit(s, c);
        return true;
    }
    let at = h.partition as usize;
    if h.logged() {
        let p = &mut s.parts[at];
        if p.foreign == 0 && p.index != 0 {
            // One log's terms never go back, hold one entry at each
            // index, and put what this node proposed after starting past
            // everything it had applied before.
            let other_log = if index > p.index {
                term < p.term
            } else {
                (index == p.index && term != p.term) || (boot && h.own())
            };
            if other_log {
                p.foreign = 1;
                const LINE: &[u8] = b"[ns] state is not of this log: waiting for an image";
                fluxor_rt::dev_log(syscalls, 3, LINE.as_ptr(), LINE.len());
                refresh_ready(s);
            } else if index <= p.index {
                // Applied already.
                refuse_commit(s, c);
                return true;
            }
        }
        let p = &mut s.parts[at];
        if p.partial != 0 && p.behind == 0 {
            // Its image was given up half way. Say so, or the log goes on
            // past a state that is not there.
            p.behind = 1;
            image::refuse(s, h.partition);
            return false;
        }
        if p.foreign != 0 || p.behind != 0 {
            if boot && h.own() {
                p.booted = 1;
            }
            refuse_commit(s, c);
            return true;
        }
    }
    if !boot && (h.plane != decision::PLANE_NAMESPACE || !proposable(s, h.partition, c.inner)) {
        // Another plane's, whose place in the log is all there is to note,
        // or one no node makes.
        if h.plane == decision::PLANE_NAMESPACE {
            s.apply_errors = s.apply_errors.wrapping_add(1);
        }
        if h.logged() {
            s.parts[at].term = term;
            s.parts[at].index = index;
        }
        refuse_commit(s, c);
        return true;
    }
    // A full arena refuses a record, and whether this one is full is this
    // replica's own business. With a snapshot to evict against it is never
    // full for long, so wait for the compaction rather than answer
    // differently from the others. A record takes two slots at most.
    if super::limits::SNAPSHOT_TIER && s.wal_path_len > 0 && !s.bindings.room_for(2) {
        return false;
    }
    let mut buf = [0u8; image::COMMIT_AT_MAX];
    let Some(n) = log_entry(s, c, &mut buf) else {
        // Not reachable: the wire bounds `inner` at what this holds.
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return true;
    };
    let record = &buf[..n];
    // The local WAL is this PIC's recovery authority (see
    // `docs/architecture.md`), so a commit is in it before it applies.
    // `wal_path_len` is what separates a lost log from channel-only mode,
    // where there was never one to lose.
    if s.wal_path_len > 0 {
        if s.wal_file < 0 || stage_record(s, record, None).is_err() {
            commit_unlogged(s, c);
            return false;
        }
        stage_following(s, c);
        // They leave the stream as they are applied.
        send_staged(s, syscalls, WAL_STAGE_COMMITTED);
        return false;
    }
    finish_commit(s, syscalls, c, record)
}

/// Commit `c` as this module's log holds it.
fn log_entry(
    s: &ModuleState,
    c: &super::decision::DecodedCommitted<'_>,
    out: &mut [u8; image::COMMIT_AT_MAX],
) -> Option<usize> {
    let h = &c.head;
    image::encode_commit_at(
        &image::CommitAt {
            plane: h.plane,
            partition: h.partition,
            partitions: s.partitions,
            term: c.proof.term,
            index: if h.logged() { c.proof.index } else { 0 },
            id: h.id,
            inner: c.inner,
        },
        out,
    )
}

/// Stage the commits buffered behind `head`, the one at the head of the
/// stream, for as long as each is a plain next entry of its partition's
/// log with nothing to decide before it applies. The first that is not
/// waits to be the head.
unsafe fn stage_following(s: &mut ModuleState, head: &super::decision::DecodedCommitted<'_>) {
    use super::decision;
    let mut at = [(0u64, 0u64); NS_PARTITIONS];
    for (a, p) in at.iter_mut().zip(s.parts.iter()) {
        *a = (p.term, p.index);
    }
    if head.head.logged() {
        at[head.head.partition as usize] = (head.proof.term, head.proof.index);
    }
    let Ok(Some(mut off)) = decision::record_len(&s.cmt_asm[..s.cmt_asm_len]) else {
        return;
    };
    while let Ok(Some(len)) = decision::record_len(&s.cmt_asm[off..s.cmt_asm_len]) {
        // The buffer is not written while its records are staged.
        let rec = &*(&s.cmt_asm[off..off + len] as *const [u8]);
        if rec.first() != Some(&decision::OP_COMMITTED) {
            return;
        }
        let Ok(c) = decision::decode_committed(rec) else {
            return;
        };
        let h = &c.head;
        if h.partition >= s.partitions
            || h.plane != decision::PLANE_NAMESPACE
            || !proposable(s, h.partition, c.inner)
        {
            return;
        }
        let part = h.partition as usize;
        let p = &s.parts[part];
        if p.foreign != 0 || p.partial != 0 || p.behind != 0 {
            return;
        }
        if h.logged() {
            let (term, index) = at[part];
            if c.proof.index <= index || c.proof.term < term {
                return;
            }
            at[part] = (c.proof.term, c.proof.index);
        }
        if super::limits::SNAPSHOT_TIER && !s.bindings.room_for(2 * (s.appender.staged() + 1)) {
            return;
        }
        let mut buf = [0u8; image::COMMIT_AT_MAX];
        let Some(n) = log_entry(s, &c, &mut buf) else {
            return;
        };
        if stage_record(s, &buf[..n], None).is_err() {
            return;
        }
        off += len;
    }
}

/// The commit at the head of the stream could not be logged. A log that
/// refused one append refuses every later one, so ask for a fresh one, which
/// the state here is whole enough to seed.
unsafe fn commit_unlogged(s: &mut ModuleState, c: &super::decision::DecodedCommitted<'_>) {
    s.apply_errors = s.apply_errors.wrapping_add(1);
    s.log_records = u32::MAX;
    refuse_commit(s, c);
}

/// Apply the commit at the head of the stream, which the log holds if there
/// is one. False while that cannot be decided.
unsafe fn finish_commit(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    c: &super::decision::DecodedCommitted<'_>,
    record: &[u8],
) -> bool {
    let result = apply_op(s, syscalls, record);
    if matches!(result, Err(ApplyFault::Pending | ApplyFault::Unreadable)) {
        if result == Err(ApplyFault::Unreadable) {
            refuse_commit(s, c);
        }
        return false;
    }
    let at = c.head.partition as usize;
    if result.is_ok() {
        s.ops_applied = s.ops_applied.wrapping_add(1);
        // The fence reported is as strong as the last commit applied in
        // the partition, whichever step that apply landed on.
        s.parts[at].last_proof = c.proof;
        s.parts[at].has_proof = 1;
    } else {
        s.apply_errors = s.apply_errors.wrapping_add(1);
    }
    if !c.head.own() {
        return true;
    }
    if c.head.plane == super::decision::PLANE_BOOT {
        s.parts[at].ready = 1;
        refresh_ready(s);
        return true;
    }
    let corr = c.head.correlation_id;
    let hash = Some(super::hash::fnv1a64(c.inner));
    if let Some(i) = proposed_write(s, corr, hash) {
        settle_write(s, syscalls, i, result);
    } else if corr & WRITE_CORR == 0 {
        let mut ans = [0u8; ANSWER_MAX];
        let n = encode_answer(s, c.inner, result, &mut ans);
        decide_asked(s, corr, hash, &ans[..n]);
    }
    true
}

/// Resolve the records a fence has decided, in order. Durability licenses
/// the arena mutation and the success ack; without it a request is
/// refused, because a refusal the requester can see is the only honest
/// answer to a durability failure, and a commit stays at the head of its
/// stream.
///
/// Returns false, to go on from the same record on a later step, when its
/// apply cannot be decided yet (a snapshot read it needs is being fetched,
/// and nothing has changed) or the one before it is still owed its answer.
unsafe fn resolve_staged(s: &mut ModuleState, syscalls: &super::SyscallTable) -> bool {
    let durable = s.stage_fence == super::wal::STAGE_DURABLE;
    while let Some(record) = s.appender.next_record() {
        // The frame buffer is not written until every record in it is
        // resolved.
        let record = &*(record as *const [u8]);
        if s.wal_stage == WAL_STAGE_COMMITTED {
            let len = match super::decision::record_len(&s.cmt_asm[..s.cmt_asm_len]) {
                Ok(Some(len)) => len,
                _ => break,
            };
            let rec = &*(&s.cmt_asm[..len] as *const [u8]);
            let Ok(c) = super::decision::decode_committed(rec) else {
                break;
            };
            if !durable {
                commit_unlogged(s, &c);
                break;
            }
            if !finish_commit(s, syscalls, &c, record) {
                return false;
            }
            consume_committed(s, len);
        } else {
            let writer = s
                .stage_writers
                .get(s.stage_next as usize)
                .and_then(|&w| (w as usize).checked_sub(1));
            if writer.is_none() && s.reply.owed() {
                return false;
            }
            if durable {
                let result = apply_op(s, syscalls, record);
                if result == Err(ApplyFault::Pending) {
                    return false;
                }
                if result.is_ok() {
                    s.ops_applied = s.ops_applied.wrapping_add(1);
                } else {
                    s.apply_errors = s.apply_errors.wrapping_add(1);
                }
                match writer {
                    Some(i) => settle_write(s, syscalls, i, result),
                    None => respond_applied(s, syscalls, record, result),
                }
            } else {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                match writer {
                    Some(i) => finish_write(s, i, answer::IO_FAILED),
                    None => respond(s, syscalls, 0xFF),
                }
            }
            s.stage_next = s.stage_next.wrapping_add(1);
        }
        s.appender.advance();
    }
    s.wal_stage = WAL_STAGE_NONE;
    s.stage_fence = super::wal::STAGE_NONE;
    true
}

/// Serve a LOOKUP request: look up the binding in the arena,
/// build a Found/NotFound response, write it to out_chan. No
/// arena mutation, no WAL write — reads are idempotent and
/// channel-only.
///
/// Every `handle_*` read answers whether it answered: `false` means a
/// snapshot read it needs is being fetched, nothing was sent, and the
/// caller keeps the request to ask again on a later step. A pending
/// read is never answered as not-found.
unsafe fn handle_lookup(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) -> bool {
    let req = match super::wire::decode_lookup_req(bytes) {
        Ok(r) => r,
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
    };
    let n = match current(s, syscalls, req.namespace_root, req.path) {
        Some(Current::Arena(slot)) if slot.kind != super::state::KIND_TOMBSTONE => {
            let b = super::wire::Binding {
                object_id: slot.object_id(),
                revision: slot.revision,
                kind: slot.kind,
                meta: wire_meta(&slot.meta()),
            };
            super::wire::encode_lookup_found(&mut s.list_scratch, &b)
        }
        Some(Current::Snapshot(rec)) if rec.kind == super::state::KIND_TOMBSTONE => {
            s.snap_misses = s.snap_misses.wrapping_add(1);
            super::wire::encode_lookup_not_found(&mut s.list_scratch, rec.revision)
        }
        Some(Current::Snapshot(rec)) => {
            s.snap_misses = s.snap_misses.wrapping_add(1);
            let b = super::wire::Binding {
                object_id: rec.oid(),
                revision: rec.revision,
                kind: rec.kind,
                meta: snap_meta(&rec),
            };
            super::wire::encode_lookup_found(&mut s.list_scratch, &b)
        }
        // A tombstone masks any on-disk record, and its revision is
        // what a write must exceed.
        Some(Current::Arena(slot)) => {
            super::wire::encode_lookup_not_found(&mut s.list_scratch, slot.revision)
        }
        None => super::wire::encode_lookup_not_found(&mut s.list_scratch, 0),
        Some(Current::Unreadable) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
        Some(Current::Pending) => return false,
    };
    send_list_scratch(s, syscalls, n);
    true
}

/// Answer with the record built in `list_scratch`, or a refusal when it
/// could not be built.
unsafe fn send_list_scratch(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    n: Result<usize, super::wire::WireError>,
) {
    match n {
        Ok(n) => {
            if s.out_chan >= 0 {
                let _ = s
                    .reply
                    .send(syscalls.channel_write, s.out_chan, &s.list_scratch[..n]);
            }
        }
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
        }
    }
}

fn wire_meta<'a>(m: &super::state::Meta<'a>) -> super::wire::BindMeta<'a> {
    super::wire::BindMeta {
        stamp_ms: m.stamp_ms,
        size: m.size,
        content_type: m.content_type,
        key_ref: m.key_ref,
        retain_until_ms: m.retain_until_ms,
        hold: m.hold,
    }
}

/// A snapshot record's metadata, as the wire carries it.
fn snap_meta(rec: &super::snapshot::SnapRecord) -> super::wire::BindMeta<'_> {
    super::wire::BindMeta {
        stamp_ms: rec.stamp_ms,
        size: rec.size,
        content_type: rec.content_type(),
        key_ref: rec.key_ref(),
        retain_until_ms: rec.retain_until_ms,
        hold: rec.hold != 0,
    }
}

/// Where a key's current state lives.
#[derive(Clone, Copy)]
enum Current {
    /// The arena holds it — a live binding or a tombstone. The arena is
    /// authoritative for any key it holds.
    Arena(super::state::BindingSlot),
    /// Only the on-disk snapshot holds it.
    Snapshot(super::snapshot::SnapRecord),
    /// The snapshot could not be read, so nothing can be said.
    Unreadable,
    /// The snapshot read is being fetched: ask again on a later step.
    /// Not an absence.
    Pending,
}

/// The current state of `(root, path)`: the arena's entry, else the
/// snapshot's record, else `None` (never bound). Either may be a
/// tombstone (`KIND_TOMBSTONE`): the key was deleted at its revision.
unsafe fn current(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    root: &[u8],
    path: &[u8],
) -> Option<Current> {
    if let Some(slot) = s.bindings.lookup(root, path) {
        return Some(Current::Arena(*slot));
    }
    if s.snap_active == 0 {
        return None;
    }
    let snap = super::snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    match super::snapshot::snap_search(syscalls, &snap, root, path) {
        super::snapshot::SnapRead::Ready(found) => found.map(Current::Snapshot),
        super::snapshot::SnapRead::Pending => Some(Current::Pending),
        super::snapshot::SnapRead::Failed => Some(Current::Unreadable),
    }
}

/// One entry of a name-ordered walk: its path and binding, and the
/// change-stream position it was last written at — the arena slot's
/// own, or for a snapshot-only record the change horizon, which no
/// evicted slot's position exceeds.
struct Listed<'a> {
    path: &'a [u8],
    binding: super::wire::Binding<'a>,
    change_rev: u64,
}

/// Walk the live bindings under `root` whose path starts with `prefix`
/// and sorts after `after`, in name order, merging the arena (which
/// wins for any key it holds, a tombstone hiding it) with the snapshot.
/// `take` answers whether it took an entry; a `false` stops the walk
/// without consuming it. Returns whether entries remain; `Failed` when
/// the snapshot could not be read — a listing that skipped part of it
/// would be wrong rather than short — and `Pending` when a read it needs
/// is being fetched, in which case whatever `take` was handed is to be
/// discarded and the walk asked again later.
unsafe fn walk_ordered(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    root: &[u8],
    prefix: &[u8],
    after: &[u8],
    mut take: impl FnMut(&Listed<'_>) -> bool,
) -> super::snapshot::SnapRead<bool> {
    use super::snapshot::SnapRead;
    let snap = super::snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    let snap_on = s.snap_active != 0 && s.snap_count > 0;
    let mut cur_path = [0u8; super::limits::MAX_PATH];
    let mut cur_len = after.len();
    cur_path[..cur_len].copy_from_slice(after);
    let mut idx = if snap_on {
        match super::snapshot::snap_seek_after(syscalls, &snap, root, after) {
            SnapRead::Ready(i) => i,
            SnapRead::Pending => return SnapRead::Pending,
            SnapRead::Failed => return SnapRead::Failed,
        }
    } else {
        0
    };
    loop {
        let after_now = &cur_path[..cur_len];
        let a = s.bindings.next_listed(root, prefix, after_now);
        // The snapshot's next record in range, if any.
        let mut b: Option<super::snapshot::SnapRecord> = None;
        while snap_on && idx < snap.count {
            let rec = match super::snapshot::snap_read_at(syscalls, &snap, idx) {
                SnapRead::Ready(r) => r,
                SnapRead::Pending => return SnapRead::Pending,
                SnapRead::Failed => return SnapRead::Failed,
            };
            if super::hash::bytes_cmp(rec.root(), root) != core::cmp::Ordering::Equal {
                break;
            }
            let p = rec.path();
            if super::hash::bytes_cmp(p, after_now) != core::cmp::Ordering::Greater
                || super::hash::bytes_cmp(p, prefix) == core::cmp::Ordering::Less
            {
                idx += 1;
                continue;
            }
            if p.starts_with(prefix) {
                b = Some(rec);
            }
            break;
        }
        let (from_arena, path_len) = match (a, &b) {
            (None, None) => return SnapRead::Ready(false),
            (Some(i), None) => match s.bindings.slot_ref(i) {
                Some(slot) => (Some(i), slot.path_len as usize),
                None => return SnapRead::Failed,
            },
            (None, Some(rec)) => (None, rec.path_len as usize),
            (Some(i), Some(rec)) => {
                let Some(slot) = s.bindings.slot_ref(i) else {
                    return SnapRead::Failed;
                };
                match super::hash::bytes_cmp(slot.path(), rec.path()) {
                    core::cmp::Ordering::Greater => (None, rec.path_len as usize),
                    order => {
                        if order == core::cmp::Ordering::Equal {
                            // The arena's entry supersedes the record.
                            idx += 1;
                        }
                        (Some(i), slot.path_len as usize)
                    }
                }
            }
        };
        let took = match from_arena {
            Some(i) => {
                let Some(slot) = s.bindings.slot_ref(i) else {
                    return SnapRead::Failed;
                };
                copy_field(&mut cur_path, slot.path());
                if slot.kind == super::state::KIND_TOMBSTONE {
                    true
                } else {
                    take(&Listed {
                        path: slot.path(),
                        binding: super::wire::Binding {
                            object_id: slot.object_id(),
                            revision: slot.revision,
                            kind: slot.kind,
                            meta: wire_meta(&slot.meta()),
                        },
                        change_rev: slot.change_rev,
                    })
                }
            }
            None => {
                let Some(rec) = b else {
                    return SnapRead::Failed;
                };
                idx += 1;
                copy_field(&mut cur_path, rec.path());
                if rec.kind == super::state::KIND_TOMBSTONE {
                    true
                } else {
                    take(&Listed {
                        path: rec.path(),
                        binding: super::wire::Binding {
                            object_id: rec.oid(),
                            revision: rec.revision,
                            kind: rec.kind,
                            meta: snap_meta(&rec),
                        },
                        change_rev: s.bindings.change_horizon(),
                    })
                }
            }
        };
        if !took {
            return SnapRead::Ready(true);
        }
        cur_len = path_len;
    }
}

/// Serve a LIST request: one page of a root's live bindings under a
/// prefix, in name order after a cursor. Read-only, channel-only.
unsafe fn handle_list(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) -> bool {
    let req = match super::wire::decode_list_req(bytes) {
        Ok(r) => r,
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
    };
    let max = (req.max as usize).clamp(1, super::wire::MAX_LIST_PAGE);
    let scratch: &mut [u8] = &mut *(&mut s.list_scratch[..] as *mut [u8]);
    let Some(mut w) = super::wire::ListWriter::new(scratch) else {
        respond(s, syscalls, 0xFF);
        return true;
    };
    let more = walk_ordered(
        s,
        syscalls,
        req.namespace_root,
        req.prefix,
        req.after,
        |e| w.count() < max && w.push(e.path, &e.binding),
    );
    match more {
        super::snapshot::SnapRead::Ready(more) => {
            let n = w.finish(more);
            send_list_scratch(s, syscalls, Ok(n));
        }
        // The half-built page is dropped; the request is asked again.
        super::snapshot::SnapRead::Pending => return false,
        super::snapshot::SnapRead::Failed => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
        }
    }
    true
}

/// Serve a REFERENCED request: does any binding hold this object
/// id? Read-only, channel-only.
unsafe fn handle_referenced(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    bytes: &[u8],
) -> bool {
    let (cursor, oid) = match super::wire::decode_referenced_req(bytes) {
        Ok(v) => v,
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
    };
    // Page 0 checks the arena (fast, complete for the hot set);
    // every page scans a bounded window of the snapshot. The
    // conservative direction survives: hash-only records (no
    // inline oid bytes) count as referenced.
    const REF_SCAN_PER_CALL: u32 = 128;
    // An open volume flush is writing bodies that no binding names yet
    // and that its commit is about to make reachable. Nothing can be
    // proven unreferenced until it ends, on any page of the proof.
    let mut referenced = s.parts.iter().any(|p| p.leases.any_flushing())
        || (cursor == 0 && s.bindings.object_id_referenced(oid));
    let mut next_cursor = 0u32;
    if !referenced && s.snap_active != 0 {
        let snap = super::snapshot::OpenSnapshot {
            file: s.snap_file,
            count: s.snap_count,
            generation: s.snap_gen,
        };
        let end = cursor.saturating_add(REF_SCAN_PER_CALL).min(s.snap_count);
        let mut idx = cursor;
        while idx < end {
            match super::snapshot::snap_read_at(syscalls, &snap, idx) {
                super::snapshot::SnapRead::Ready(rec)
                    if rec.kind == super::state::KIND_TOMBSTONE => {}
                super::snapshot::SnapRead::Ready(rec) => {
                    let matches = if rec.oid_len == 0 {
                        true // hash-only: conservative
                    } else {
                        &rec.oid[..(rec.oid_len as usize).min(rec.oid.len())] == oid
                    };
                    if matches {
                        referenced = true;
                        break;
                    }
                }
                // Being fetched: not an answer either way. The page is
                // asked again, from its cursor, on a later step.
                super::snapshot::SnapRead::Pending => return false,
                super::snapshot::SnapRead::Failed => {
                    // Read failure: conservative.
                    referenced = true;
                    break;
                }
            }
            idx += 1;
        }
        if !referenced && end < s.snap_count {
            next_cursor = end;
        }
    }
    let mut out = [0u8; 6];
    if s.out_chan >= 0
        && super::wire::encode_referenced_resp(&mut out, referenced, next_cursor).is_ok()
    {
        let _ = s.reply.send(syscalls.channel_write, s.out_chan, &out);
    }
    true
}

/// Serve a RETAINED request: does a binding retained at the request's
/// stamp name this object id? Read-only, channel-only. Unlike REFERENCED it
/// must not over-answer from a snapshot record the arena has superseded, so
/// a key the arena holds is the arena's to answer for. What is unreadable
/// answers retained: nothing is destroyed on doubt.
unsafe fn handle_retained(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    bytes: &[u8],
) -> bool {
    const SCAN_PER_CALL: u32 = 128;
    let (cursor, oid, now) = match super::wire::decode_retained_req(bytes) {
        Ok(v) => v,
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
    };
    let mut retained = false;
    if cursor == 0 {
        let mut i = 0;
        while i < s.bindings.capacity() {
            if let Some(slot) = s.bindings.slot_ref(i) {
                if slot.object_id() == oid && slot.retained_at(now) {
                    retained = true;
                    break;
                }
            }
            i += 1;
        }
    }
    let mut next_cursor = 0u32;
    if !retained && s.snap_active != 0 {
        let snap = super::snapshot::OpenSnapshot {
            file: s.snap_file,
            count: s.snap_count,
            generation: s.snap_gen,
        };
        let end = cursor.saturating_add(SCAN_PER_CALL).min(s.snap_count);
        let mut idx = cursor;
        while idx < end {
            match super::snapshot::snap_read_at(syscalls, &snap, idx) {
                super::snapshot::SnapRead::Ready(rec) => {
                    if rec.kind != super::state::KIND_TOMBSTONE
                        && rec.oid() == oid
                        && super::state::retained_at(rec.retain_until_ms, rec.hold != 0, now)
                        && s.bindings.lookup(rec.root(), rec.path()).is_none()
                    {
                        retained = true;
                        break;
                    }
                }
                super::snapshot::SnapRead::Pending => return false,
                super::snapshot::SnapRead::Failed => {
                    retained = true;
                    break;
                }
            }
            idx += 1;
        }
        if !retained && end < s.snap_count {
            next_cursor = end;
        }
    }
    let mut out = [0u8; 6];
    if s.out_chan >= 0 && super::wire::encode_retained_resp(&mut out, retained, next_cursor).is_ok()
    {
        let _ = s.reply.send(syscalls.channel_write, s.out_chan, &out);
    }
    true
}

/// Answer one applied record (`encode_answer`).
unsafe fn respond_applied(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    payload: &[u8],
    result: Result<u8, ApplyFault>,
) {
    if s.out_chan < 0 {
        return;
    }
    let mut ans = [0u8; ANSWER_MAX];
    let n = encode_answer(s, payload, result, &mut ans);
    let _ = s.reply.send(syscalls.channel_write, s.out_chan, &ans[..n]);
}

/// The answer to the record just applied. A reserve carries whether the id
/// is now held — the sweep needs the grant, not just an ack — and a bind
/// refused by a standing reservation gets its own nak so the client
/// can tell "retry this" from "this was wrong".
unsafe fn encode_answer(
    s: &ModuleState,
    payload: &[u8],
    result: Result<u8, ApplyFault>,
    out: &mut [u8; ANSWER_MAX],
) -> usize {
    const _: () = assert!(super::wire::ACK_FENCE_MAX == super::abi::fence::WIRE_MAX_LEN);
    let part = s.ap_part as usize;
    let nak = match result {
        Ok(op) if op == super::wire::OP_GC_RESERVE => {
            let held = super::wire::decode_gc_reserve_req(payload)
                .is_ok_and(|(id, _)| s.parts[part].holds(s.ap_id, id));
            match super::wire::encode_gc_reserve_resp(out, held) {
                Ok(n) => return n,
                Err(_) => 0xFF,
            }
        }
        Ok(op) if op == super::wire::OP_LEASE => {
            copy_field(out, &s.lease_resp);
            return s.lease_resp.len();
        }
        Ok(op) if op == super::wire::OP_VOLUME => {
            copy_field(out, &s.volume_resp);
            return s.volume_resp.len();
        }
        Ok(op)
            if op == super::wire::OP_BIND
                || op == super::wire::OP_RENAME
                || op == super::wire::OP_UNBIND
                || op == super::wire::OP_RETAIN =>
        {
            let mut fence = [0u8; super::wire::ACK_FENCE_MAX];
            let fl = achieved_fence(s, part).encode(&mut fence).unwrap_or(0);
            match super::wire::encode_write_ack(out, op, &fence[..fl]) {
                Ok(n) => return n,
                Err(_) => 0xFF,
            }
        }
        Ok(op) => op,
        Err(ApplyFault::Reserved) => NAK_RESERVED,
        Err(ApplyFault::Fenced) => super::wire::NAK_FENCED,
        Err(ApplyFault::Condition) => super::wire::NAK_CONDITION,
        Err(ApplyFault::Stale) => super::wire::NAK_STALE,
        Err(ApplyFault::Retained) => super::wire::NAK_RETAINED,
        // `Pending` is intercepted by every caller before an answer is
        // owed; were one to reach here it is not a success either.
        Err(
            ApplyFault::Rejected
            | ApplyFault::Pending
            | ApplyFault::Unreadable
            | ApplyFault::Misfit,
        ) => 0xFF,
    };
    out[0] = nak;
    1
}

/// Why an apply produced no state change. `Reserved` is a deliberate,
/// deterministic refusal — the id is held for deletion — and every
/// replica reaches it at the same point in the log. `Rejected` is
/// everything else.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyFault {
    Reserved,
    /// A plain record that would change a volume binding: deterministic,
    /// like `Reserved`, and answered distinctly so a caller can tell a
    /// fenced refusal from an absent key.
    Fenced,
    /// A record's condition did not hold — decided in log order, like
    /// `Reserved`.
    Condition,
    /// A record's revision is not above the key's current one: a write
    /// that lost a race, or one already applied and since superseded.
    Stale,
    /// The binding is retained or held at the record's stamp, or a Retain
    /// would shorten its retention: deterministic, like `Reserved`.
    Retained,
    Rejected,
    /// Not decided: a snapshot read the decision needs is being
    /// fetched. Nothing changed. Never an answer — every caller of
    /// `apply_op` holds the record and applies it again on a later step.
    Pending,
    /// Not decided, and not going to be until the snapshot can be read.
    /// Nothing changed. A commit is held like a `Pending` one: the other
    /// replicas decided it.
    Unreadable,
    /// The log is of another number of partitions, so its records are not
    /// about what this module's partitions are.
    Misfit,
}

/// Apply one record of this module's log: a client's, a commit with its
/// place in the group's log, or one a rotated log opens with.
unsafe fn apply_op(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    payload: &[u8],
) -> Result<u8, ApplyFault> {
    let op = super::wire::peek_opcode(payload).ok_or(ApplyFault::Rejected)?;
    s.ap_id = 0;
    s.ap_part = 0;
    match op {
        super::wire::OP_COMMIT_AT => return apply_commit_at(s, syscalls, payload),
        super::wire::OP_PART_STATE => {
            let (partition, partitions) =
                image::part_state_of(payload).ok_or(ApplyFault::Rejected)?;
            if partitions != s.partitions || partition >= partitions {
                return Err(ApplyFault::Misfit);
            }
            let part = &mut s.parts[partition as usize];
            return if image::decode_part_state(payload, part) {
                Ok(op)
            } else {
                Err(ApplyFault::Rejected)
            };
        }
        super::wire::OP_LEASE_RESTORE => {
            let r = super::wire::decode_lease_restore(payload).map_err(|_| ApplyFault::Rejected)?;
            s.ap_part = super::decision::partition_of(r.namespace_root, s.partitions);
        }
        super::wire::OP_BINDING_RESTORE => {}
        // A client's own record is a log with nobody else in it.
        _ if s.partitions != 1 => return Err(ApplyFault::Misfit),
        _ => {}
    }
    apply_record(s, syscalls, payload)
}

/// Apply a commit the log holds with its position, unless the state is
/// already past it. The position moves with the state, whatever the record
/// came to: a refusal is a decision too.
unsafe fn apply_commit_at(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    payload: &[u8],
) -> Result<u8, ApplyFault> {
    let c = image::decode_commit_at(payload).ok_or(ApplyFault::Rejected)?;
    if c.partitions != s.partitions || c.partition >= c.partitions {
        return Err(ApplyFault::Misfit);
    }
    let at = c.partition as usize;
    s.ap_part = c.partition;
    s.ap_id = c.id;
    if c.index != 0 && c.index <= s.parts[at].index {
        return Ok(super::wire::OP_COMMIT_AT);
    }
    let result = if c.plane == super::decision::PLANE_BOOT {
        s.parts[at].node_started((c.id >> 24) as u8);
        Ok(super::wire::OP_COMMIT_AT)
    } else {
        apply_record(s, syscalls, c.inner)
    };
    if c.index != 0 && !matches!(result, Err(ApplyFault::Pending | ApplyFault::Unreadable)) {
        s.parts[at].term = c.term;
        s.parts[at].index = c.index;
    }
    result
}

/// Apply one op, in partition `ap_part`, with snapshot semantics wrapped
/// around the pure arena apply:
///
/// - UNBIND TOMBSTONES the key at the record's revision, which masks
///   any on-disk record and is what a later bind must exceed.
/// - a full arena evicts one snapshot-covered slot and retries
///   (never while the compactor is mid-merge — eviction before
///   the new generation is durable would serve stale reads).
unsafe fn apply_record(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    payload: &[u8],
) -> Result<u8, ApplyFault> {
    let op = super::wire::peek_opcode(payload).ok_or(ApplyFault::Rejected)?;
    let part = s.ap_part as usize;
    // Deletion reservations are applied HERE, in log order, rather
    // than when the request arrives. That is what makes them safe
    // against a replicated bind: every replica applies the same
    // reserve, release and bind records in the same order, so every
    // replica reaches the same admission decision for a bind naming a
    // reserved id. Checking at arrival instead would be a local
    // decision about a globally ordered stream — the leader could
    // admit a bind that a follower refuses.
    if op == super::wire::OP_GC_RESERVE || op == super::wire::OP_GC_RELEASE {
        let (object_id, now) =
            super::wire::decode_gc_reserve_req(payload).map_err(|_| ApplyFault::Rejected)?;
        let id = s.ap_id;
        let p = &mut s.parts[part];
        if op == super::wire::OP_GC_RESERVE {
            let _ = p.leases.end_expired_flushes(now);
            p.reserve(id, object_id, now);
        } else {
            p.release(id, object_id);
        }
        return Ok(op);
    }
    // Leases are decided here for the same reason reservations are:
    // this is where records are ordered. A refusal is a verdict, not a
    // fault — it answers with a status and replays to the same one.
    if op == super::wire::OP_LEASE {
        let req = super::wire::decode_lease_req(payload).map_err(|_| ApplyFault::Rejected)?;
        let out = s.parts[part].leases.apply(
            req.mode,
            req.namespace_root,
            req.path,
            &req.holder,
            req.now_ms,
            req.ttl_ms,
        );
        let status = match out.status {
            super::state::LeaseStatus::Granted => super::wire::LEASE_GRANTED,
            super::state::LeaseStatus::Held => super::wire::LEASE_HELD,
            super::state::LeaseStatus::Lost => super::wire::LEASE_LOST,
            super::state::LeaseStatus::Busy => super::wire::LEASE_BUSY,
            super::state::LeaseStatus::BadRequest => super::wire::LEASE_BAD_REQ,
            super::state::LeaseStatus::Stale => super::wire::LEASE_STALE,
        };
        super::wire::encode_lease_resp(&mut s.lease_resp, status, out.fence, out.expires_at)
            .map_err(|_| ApplyFault::Rejected)?;
        return Ok(op);
    }
    if op == super::wire::OP_LEASE_RESTORE {
        let r = super::wire::decode_lease_restore(payload).map_err(|_| ApplyFault::Rejected)?;
        if !image::restore_lease(&mut s.parts[part].leases, &r, payload) {
            return Err(ApplyFault::Rejected);
        }
        return Ok(op);
    }
    if op == super::wire::OP_BINDING_RESTORE {
        let r = super::wire::decode_binding_restore(payload).map_err(|_| ApplyFault::Rejected)?;
        return restore_binding(s, syscalls, &r).map(|_| op);
    }
    if op == super::wire::OP_RETAIN {
        let r = super::wire::decode_retain(payload).map_err(|_| ApplyFault::Rejected)?;
        return apply_retain(s, syscalls, &r).map(|_| op);
    }
    if op == super::wire::OP_VOLUME {
        let req = super::wire::decode_volume_req(payload).map_err(|_| ApplyFault::Rejected)?;
        let (status, revision) = judge_volume(s, syscalls, &req)?;
        super::wire::encode_volume_resp(&mut s.volume_resp, status, revision)
            .map_err(|_| ApplyFault::Rejected)?;
        return Ok(op);
    }
    if op == super::wire::OP_BIND {
        let dec = super::wire::decode_bind(payload).map_err(|_| ApplyFault::Rejected)?;
        if s.parts[part].reserved(dec.object_id, dec.meta.stamp_ms) {
            return Err(ApplyFault::Reserved);
        }
        // A volume binding is made and moved only by a VOLUME record,
        // under the volume's lease and a revision compare-and-set. A
        // plain bind creating one, or replacing one, would be a commit
        // nobody fenced.
        if dec.kind == super::wire::KIND_VOLUME
            || volume_gate(s, syscalls, dec.namespace_root, dec.path)?
        {
            return Err(ApplyFault::Fenced);
        }
        // Decided against the key's current state, wherever it lives,
        // so a key the arena evicted to the snapshot is gated exactly
        // as one it holds.
        let (cur_rev, live, same, retained) =
            match current(s, syscalls, dec.namespace_root, dec.path) {
                Some(Current::Arena(slot)) => (
                    slot.revision,
                    slot.kind != super::state::KIND_TOMBSTONE,
                    slot.kind == dec.kind && slot.object_id() == dec.object_id,
                    slot.retained_at(dec.meta.stamp_ms),
                ),
                Some(Current::Snapshot(rec)) => (
                    rec.revision,
                    rec.kind != super::state::KIND_TOMBSTONE,
                    rec.kind == dec.kind && rec.oid() == dec.object_id,
                    snap_retained_at(&rec, dec.meta.stamp_ms),
                ),
                Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
                Some(Current::Pending) => return Err(ApplyFault::Pending),
                None => (0, false, false, false),
            };
        if dec.revision <= cur_rev {
            // The same write applied again is done, not a conflict.
            if live && dec.revision == cur_rev && same {
                return Ok(super::wire::OP_BIND);
            }
            return Err(ApplyFault::Stale);
        }
        match dec.cond {
            super::wire::COND_ABSENT if live => return Err(ApplyFault::Condition),
            super::wire::COND_REVISION if cur_rev != dec.expect => {
                return Err(ApplyFault::Condition)
            }
            _ => {}
        }
        // Decided after the record's revision and its condition: a write
        // that lost, or whose precondition failed, answers that.
        if retained {
            return Err(ApplyFault::Retained);
        }
        let meta = state_meta(&dec.meta);
        let mut res = s.bindings.bind(
            dec.namespace_root,
            dec.path,
            dec.object_id,
            dec.kind,
            dec.revision,
            &meta,
        );
        if res == Err(super::state::ApplyError::OutOfCapacity)
            && s.snap_active != 0
            && s.bindings.evict_one_snapshotted()
        {
            s.evictions = s.evictions.wrapping_add(1);
            res = s.bindings.bind(
                dec.namespace_root,
                dec.path,
                dec.object_id,
                dec.kind,
                dec.revision,
                &meta,
            );
        }
        return res
            .map(|_| super::wire::OP_BIND)
            .map_err(|_| ApplyFault::Rejected);
    }
    if op == super::wire::OP_RENAME {
        let dec = super::wire::decode_rename(payload).map_err(|_| ApplyFault::Rejected)?;
        if volume_gate(s, syscalls, dec.namespace_root, dec.from)?
            || volume_gate(s, syscalls, dec.namespace_root, dec.to)?
        {
            return Err(ApplyFault::Fenced);
        }
        // Its revision decides first, as for every record: one at or below
        // the old name's was decided before that name's present binding.
        match current(s, syscalls, dec.namespace_root, dec.from) {
            Some(Current::Arena(slot)) if slot.kind != super::state::KIND_TOMBSTONE => {
                if dec.new_revision <= slot.revision {
                    return Err(ApplyFault::Stale);
                }
            }
            Some(Current::Snapshot(rec)) if rec.kind != super::state::KIND_TOMBSTONE => {
                if dec.new_revision <= rec.revision {
                    return Err(ApplyFault::Stale);
                }
            }
            Some(Current::Pending) => return Err(ApplyFault::Pending),
            Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
            _ => return Err(ApplyFault::Rejected),
        }
        // A move is a delete of the old name and, over a tombstone, a
        // create of the new one, so a binding retained at either end
        // refuses it, wherever that binding lives. A snapshot's live record
        // at the new name occupies it as an arena entry would.
        let (from_kept, _) = key_retained(s, syscalls, dec.namespace_root, dec.from, dec.stamp_ms)?;
        let (to_kept, to_live) =
            key_retained(s, syscalls, dec.namespace_root, dec.to, dec.stamp_ms)?;
        if from_kept || to_kept {
            return Err(ApplyFault::Retained);
        }
        if to_live {
            return Err(ApplyFault::Rejected);
        }
        // The arena moves only what it holds, so an end that only the
        // snapshot holds is brought in first: whether a key was evicted
        // is this replica's own history, and must not decide the record.
        // The new name first, since making room may evict the old one,
        // and an entry just brought in is never evicted.
        make_resident(s, syscalls, dec.namespace_root, dec.to)?;
        make_resident(s, syscalls, dec.namespace_root, dec.from)?;
    }
    if op == super::wire::OP_UNBIND {
        let dec = super::wire::decode_unbind(payload).map_err(|_| ApplyFault::Rejected)?;
        if volume_gate(s, syscalls, dec.namespace_root, dec.path)? {
            return Err(ApplyFault::Fenced);
        }
        let (cur_rev, live, retained) = match current(s, syscalls, dec.namespace_root, dec.path) {
            Some(Current::Arena(slot)) => (
                slot.revision,
                slot.kind != super::state::KIND_TOMBSTONE,
                slot.retained_at(dec.stamp_ms),
            ),
            Some(Current::Snapshot(rec)) => (
                rec.revision,
                rec.kind != super::state::KIND_TOMBSTONE,
                snap_retained_at(&rec, dec.stamp_ms),
            ),
            Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
            Some(Current::Pending) => return Err(ApplyFault::Pending),
            None => (0, false, false),
        };
        if !live {
            // Already gone at this revision: the same delete again.
            if cur_rev == dec.revision && dec.revision != 0 {
                return Ok(super::wire::OP_UNBIND);
            }
            return Err(ApplyFault::Rejected);
        }
        if dec.revision <= cur_rev {
            return Err(ApplyFault::Stale);
        }
        if dec.cond == super::wire::COND_REVISION && cur_rev != dec.expect {
            return Err(ApplyFault::Condition);
        }
        if retained {
            return Err(ApplyFault::Retained);
        }
        return remove_binding(s, dec.namespace_root, dec.path, dec.revision)
            .map(|_| super::wire::OP_UNBIND);
    }
    match apply_to_arena(&mut s.bindings, payload) {
        Ok(op) => Ok(op),
        Err(_) => {
            // Retry once behind an eviction if the arena is FULL —
            // other rejections (AlreadyBound, NotBound) replay the
            // same way and stay rejected. A rename needs a slot for its
            // new name, and the eviction spares the binding it moves.
            let spare = super::wire::decode_rename(payload)
                .ok()
                .map(|d| (d.namespace_root, d.from));
            if s.snap_active != 0
                && s.bindings.len() == s.bindings.capacity()
                && s.bindings.evict_one_snapshotted_sparing(spare)
            {
                s.evictions = s.evictions.wrapping_add(1);
                return apply_to_arena(&mut s.bindings, payload).map_err(|_| ApplyFault::Rejected);
            }
            Err(ApplyFault::Rejected)
        }
    }
}

/// A wire binding's metadata, as the arena stores it.
fn state_meta<'a>(m: &super::wire::BindMeta<'a>) -> super::state::Meta<'a> {
    super::state::Meta {
        stamp_ms: m.stamp_ms,
        size: m.size,
        content_type: m.content_type,
        key_ref: m.key_ref,
        retain_until_ms: m.retain_until_ms,
        hold: m.hold,
    }
}

/// A live snapshot record that refuses change at `now`.
fn snap_retained_at(rec: &super::snapshot::SnapRecord, now: u64) -> bool {
    rec.kind != super::state::KIND_TOMBSTONE
        && super::state::retained_at(rec.retain_until_ms, rec.hold != 0, now)
}

/// `(retained at now, live)` for a key, wherever it lives.
unsafe fn key_retained(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    root: &[u8],
    path: &[u8],
    now: u64,
) -> Result<(bool, bool), ApplyFault> {
    match current(s, syscalls, root, path) {
        Some(Current::Arena(slot)) => Ok((
            slot.retained_at(now),
            slot.kind != super::state::KIND_TOMBSTONE,
        )),
        Some(Current::Snapshot(rec)) => Ok((
            snap_retained_at(&rec, now),
            rec.kind != super::state::KIND_TOMBSTONE,
        )),
        Some(Current::Unreadable) => Err(ApplyFault::Unreadable),
        Some(Current::Pending) => Err(ApplyFault::Pending),
        None => Ok((false, false)),
    }
}

/// Bring a key only the snapshot holds into the arena as it stands there,
/// a tombstone included. Its state is the same before and after.
unsafe fn make_resident(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    root: &[u8],
    path: &[u8],
) -> Result<(), ApplyFault> {
    let rec = match current(s, syscalls, root, path) {
        Some(Current::Snapshot(rec)) => rec,
        Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
        Some(Current::Pending) => return Err(ApplyFault::Pending),
        Some(Current::Arena(_)) | None => return Ok(()),
    };
    if rec.kind == super::state::KIND_TOMBSTONE {
        return remove_binding(s, root, path, rec.revision);
    }
    let meta = state_meta(&snap_meta(&rec));
    commit_binding(s, root, path, rec.oid(), rec.kind, rec.revision, &meta)
}

/// `commit_bind`, behind one eviction when the arena is full.
unsafe fn commit_binding(
    s: &mut ModuleState,
    root: &[u8],
    path: &[u8],
    object_id: &[u8],
    kind: u8,
    revision: u64,
    meta: &super::state::Meta<'_>,
) -> Result<(), ApplyFault> {
    let mut res = s
        .bindings
        .commit_bind(root, path, object_id, kind, revision, meta);
    if res == Err(super::state::ApplyError::OutOfCapacity)
        && s.snap_active != 0
        && s.bindings.evict_one_snapshotted()
    {
        s.evictions = s.evictions.wrapping_add(1);
        res = s
            .bindings
            .commit_bind(root, path, object_id, kind, revision, meta);
    }
    res.map(|_| ()).map_err(|_| ApplyFault::Rejected)
}

/// Copy `src` to the front of `dst` by index: a slice copy of a runtime
/// length pulls panic paths the PIC link does not carry.
fn copy_field(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < src.len() && i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

/// Decide one Retain, in log order. Its revision decides first, as for
/// every record: a record at or below the key's revision finds its own
/// effect or a later one in place. A value earlier than the one held is
/// refused whole, the hold included; one that changes nothing succeeds and
/// leaves the binding, its revision included, as it was. Bytes, etag, mtime
/// and key reference are never touched. A volume is fenced by its lease and
/// has no retention.
unsafe fn apply_retain(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    r: &super::wire::DecodedRetain<'_>,
) -> Result<(), ApplyFault> {
    let cur = match current(s, syscalls, r.namespace_root, r.path) {
        Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
        Some(Current::Pending) => return Err(ApplyFault::Pending),
        Some(c) => c,
        // Never bound: what the record read has gone.
        None => return Err(ApplyFault::Condition),
    };
    let mut oid = [0u8; super::limits::MAX_OBJECT_ID];
    let mut ctype = [0u8; super::limits::CONTENT_TYPE_MAX];
    let mut key_ref = [0u8; super::limits::KEY_REF_MAX];
    let (rev, kind, oid_len, ctype_len, ref_len, stamp_ms, size, until, hold) = match &cur {
        Current::Arena(slot) => {
            let (o, c, k) = (slot.object_id(), slot.content_type(), slot.key_ref());
            copy_field(&mut oid, o);
            copy_field(&mut ctype, c);
            copy_field(&mut key_ref, k);
            (
                slot.revision,
                slot.kind,
                o.len(),
                c.len(),
                k.len(),
                slot.stamp_ms,
                slot.size,
                slot.retain_until_ms,
                slot.hold != 0,
            )
        }
        Current::Snapshot(rec) => {
            let (o, c, k) = (rec.oid(), rec.content_type(), rec.key_ref());
            copy_field(&mut oid, o);
            copy_field(&mut ctype, c);
            copy_field(&mut key_ref, k);
            (
                rec.revision,
                rec.kind,
                o.len(),
                c.len(),
                k.len(),
                rec.stamp_ms,
                rec.size,
                rec.retain_until_ms,
                rec.hold != 0,
            )
        }
        _ => return Err(ApplyFault::Rejected),
    };
    if r.revision <= rev {
        return Err(ApplyFault::Stale);
    }
    if rev != r.expect || kind == super::state::KIND_TOMBSTONE {
        return Err(ApplyFault::Condition);
    }
    if kind == super::wire::KIND_VOLUME {
        return Err(ApplyFault::Fenced);
    }
    if r.retain_until_ms != 0 && r.retain_until_ms < until {
        return Err(ApplyFault::Retained);
    }
    let new_until = if r.retain_until_ms != 0 {
        r.retain_until_ms
    } else {
        until
    };
    let new_hold = match r.hold {
        super::wire::RETAIN_HOLD_SET => true,
        super::wire::RETAIN_HOLD_CLEAR => false,
        _ => hold,
    };
    if new_until == until && new_hold == hold {
        return Ok(());
    }
    // A reservation stands while something proves the object free to
    // destroy: the sweep that nothing binds it, the raw body plane that
    // nothing retained does. Retention granted now would fall behind the
    // raw plane's proof, so it waits as a bind does.
    if s.parts[s.ap_part as usize].reserved(&oid[..oid_len], r.stamp_ms) {
        return Err(ApplyFault::Reserved);
    }
    let meta = super::state::Meta {
        stamp_ms,
        size,
        content_type: &ctype[..ctype_len],
        key_ref: &key_ref[..ref_len],
        retain_until_ms: new_until,
        hold: new_hold,
    };
    commit_binding(
        s,
        r.namespace_root,
        r.path,
        &oid[..oid_len],
        kind,
        r.revision,
        &meta,
    )
}

/// Reinstate an arena entry the rotated log carries. Its revision orders it
/// like any record's, so a log replayed over a later snapshot changes
/// nothing.
unsafe fn restore_binding(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    r: &super::wire::DecodedBind<'_>,
) -> Result<(), ApplyFault> {
    let cur_rev = match current(s, syscalls, r.namespace_root, r.path) {
        Some(Current::Arena(slot)) => slot.revision,
        Some(Current::Snapshot(rec)) => rec.revision,
        Some(Current::Unreadable) => return Err(ApplyFault::Unreadable),
        Some(Current::Pending) => return Err(ApplyFault::Pending),
        None => 0,
    };
    if r.revision <= cur_rev {
        return Ok(());
    }
    if r.kind == super::state::KIND_TOMBSTONE {
        return remove_binding(s, r.namespace_root, r.path, r.revision);
    }
    let meta = state_meta(&r.meta);
    commit_binding(
        s,
        r.namespace_root,
        r.path,
        r.object_id,
        r.kind,
        r.revision,
        &meta,
    )
}

/// Encode arena slot `i` as the record that reinstates it in a rotated log:
/// `Some(0)` for a slot the snapshot generation just made covers, `None`
/// when it cannot be encoded, which abandons the rotation rather than write
/// a log missing an acknowledged write.
fn seed_binding(
    bindings: &super::state::PicNamespaceState<ARENA_CAPACITY>,
    i: usize,
    buf: &mut [u8],
) -> Option<usize> {
    let slot = bindings.slot_ref(i)?;
    if !slot.occupied || slot.snapshotted != 0 {
        return Some(0);
    }
    super::wire::encode_binding_restore(
        buf,
        slot.root(),
        slot.path(),
        slot.object_id(),
        slot.kind,
        slot.revision,
        &wire_meta(&slot.meta()),
    )
    .ok()
}

/// Encode lease entry `i` as the record that reinstates it: `Some(0)`
/// for an unused slot, `None` when it cannot be encoded — which
/// abandons the rotation rather than write a log missing a fence.
fn seed_lease(
    leases: &super::state::LeaseTable<{ super::limits::LEASE_SLOTS }>,
    i: usize,
    buf: &mut [u8],
) -> Option<usize> {
    let e = leases.entry(i)?;
    if e.used == 0 {
        return Some(0);
    }
    let rec = super::wire::DecodedLeaseRestore {
        namespace_root: e.root(),
        path: e.path(),
        holder: e.holder,
        fence: e.fence,
        expires_at_ms: e.expires_at,
        stamp_ms: e.stamp,
        live: e.live != 0,
        fence_floor: leases.fence_floor(),
        stamp_floor: leases.stamp_floor(),
    };
    let n = super::wire::encode_lease_restore(buf, &rec).ok()?;
    if e.flushing != 0 && !super::wire::mark_lease_restore_flushing(&mut buf[..n]) {
        return None;
    }
    Some(n)
}

/// Is `(namespace_root, path)` bound, live, as a volume? The arena is
/// authoritative for a key it holds, tombstone included; otherwise the
/// on-disk snapshot answers — or has not answered yet.
unsafe fn is_volume_binding(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    namespace_root: &[u8],
    path: &[u8],
) -> super::snapshot::SnapRead<bool> {
    match volume_binding(s, syscalls, namespace_root, path, &[]) {
        super::snapshot::SnapRead::Ready(v) => {
            super::snapshot::SnapRead::Ready(matches!(v, Some((_, true, _))))
        }
        super::snapshot::SnapRead::Pending => super::snapshot::SnapRead::Pending,
        super::snapshot::SnapRead::Failed => super::snapshot::SnapRead::Failed,
    }
}

/// `is_volume_binding` for the apply path: a snapshot that cannot be
/// read refuses the record, and one being fetched defers it.
unsafe fn volume_gate(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    namespace_root: &[u8],
    path: &[u8],
) -> Result<bool, ApplyFault> {
    match is_volume_binding(s, syscalls, namespace_root, path) {
        super::snapshot::SnapRead::Ready(v) => Ok(v),
        super::snapshot::SnapRead::Pending => Err(ApplyFault::Pending),
        super::snapshot::SnapRead::Failed => Err(ApplyFault::Unreadable),
    }
}

/// Remove a binding: the key is tombstoned at `revision`. The tombstone
/// masks any on-disk record for the key, and its revision is what a
/// later bind must exceed, so a bind redelivered from before the delete
/// is refused rather than reviving the key. Compaction carries it into
/// the snapshot, so the revision outlives the arena slot.
unsafe fn remove_binding(
    s: &mut ModuleState,
    namespace_root: &[u8],
    path: &[u8],
    revision: u64,
) -> Result<(), ApplyFault> {
    let mut res = s.bindings.tombstone(namespace_root, path, revision);
    if res == Err(super::state::ApplyError::OutOfCapacity) && s.bindings.evict_one_snapshotted() {
        s.evictions = s.evictions.wrapping_add(1);
        res = s.bindings.tombstone(namespace_root, path, revision);
    }
    res.map(|_| ()).map_err(|_| ApplyFault::Rejected)
}

/// Is `(namespace_root, path)` bound, live, and if so at what revision,
/// as a volume, and to `object_id`? The arena is authoritative for a
/// key it holds, tombstone included; otherwise the on-disk snapshot
/// answers. `Ready(None)` is a decided "not bound"; a snapshot read
/// being fetched is `Pending`, never an absence.
unsafe fn volume_binding(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    namespace_root: &[u8],
    path: &[u8],
    object_id: &[u8],
) -> super::snapshot::SnapRead<Option<(u64, bool, bool)>> {
    use super::snapshot::SnapRead;
    if let Some(slot) = s.bindings.lookup(namespace_root, path) {
        if slot.kind == super::state::KIND_TOMBSTONE {
            return SnapRead::Ready(None);
        }
        let volume = slot.kind == super::wire::KIND_VOLUME;
        return SnapRead::Ready(Some((
            slot.revision,
            volume,
            volume && slot.object_id() == object_id,
        )));
    }
    if s.snap_active == 0 {
        return SnapRead::Ready(None);
    }
    let snap = super::snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    let rec = match super::snapshot::snap_search(syscalls, &snap, namespace_root, path) {
        SnapRead::Ready(Some(rec)) => rec,
        SnapRead::Ready(None) => return SnapRead::Ready(None),
        SnapRead::Pending => return SnapRead::Pending,
        SnapRead::Failed => return SnapRead::Failed,
    };
    if rec.kind == super::state::KIND_TOMBSTONE {
        return SnapRead::Ready(None);
    }
    let volume = rec.kind == super::wire::KIND_VOLUME;
    SnapRead::Ready(Some((
        rec.revision,
        volume,
        volume && rec.oid() == object_id,
    )))
}

/// Decide one volume record. Everything it reads is in the record, the
/// lease table, the GC reservations and the bindings, all of which
/// every replica holds identically at this point in the log.
///
/// A record stamped no later than the last one judged for the volume is
/// a redelivered duplicate and changes nothing (answered as a lost
/// lease: a live request always carries a fresh stamp, so only a
/// duplicate lands here).
///
/// The binding is read first, before anything is judged or touched, so
/// a snapshot read still being fetched (`Pending`) leaves the record
/// undecided with nothing changed; an unreadable snapshot refuses it
/// rather than judging the volume unbound.
unsafe fn judge_volume(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    req: &super::wire::DecodedVolumeReq<'_>,
) -> Result<(u8, u64), ApplyFault> {
    let root = req.namespace_root;
    let path = req.path;
    let current = match volume_binding(s, syscalls, root, path, req.object_id) {
        super::snapshot::SnapRead::Ready(c) => c,
        super::snapshot::SnapRead::Pending => return Err(ApplyFault::Pending),
        super::snapshot::SnapRead::Failed => return Err(ApplyFault::Unreadable),
    };
    let (retained, _) = key_retained(s, syscalls, root, path, req.now_ms)?;
    Ok(judge_volume_at(s, req, current, retained))
}

/// `judge_volume` against the binding already read.
unsafe fn judge_volume_at(
    s: &mut ModuleState,
    req: &super::wire::DecodedVolumeReq<'_>,
    current: Option<(u64, bool, bool)>,
    retained: bool,
) -> (u8, u64) {
    let root = req.namespace_root;
    let path = req.path;
    let cur_rev = current.map_or(0, |c| c.0);
    if req.now_ms == 0 || path.is_empty() {
        return (super::wire::VOLUME_BAD_REQ, cur_rev);
    }
    match s.parts[s.ap_part as usize]
        .leases
        .touch(root, path, req.now_ms)
    {
        Some(true) => {}
        Some(false) | None => return (super::wire::VOLUME_LEASE_LOST, cur_rev),
    }
    // Same lease generation: a holder id alone could be a writer that
    // has since re-acquired under a new fence and opened another flush.
    let same_generation = match s.parts[s.ap_part as usize].leases.lease(root, path) {
        Some(e) => e.holder == req.holder && e.fence == req.fence,
        None => false,
    };
    let holds =
        s.parts[s.ap_part as usize]
            .leases
            .holds(root, path, &req.holder, req.fence, req.now_ms);
    match req.mode {
        super::wire::VOLUME_BEGIN => {
            if !holds {
                return (super::wire::VOLUME_LEASE_LOST, cur_rev);
            }
            // A sweep holding a reservation has proven, or is proving,
            // some body unreferenced, and may delete it next. A flush
            // that began now could re-put those bytes (content
            // addressing deduplicates the put into a no-op) and then
            // commit a root that names them.
            if s.parts[s.ap_part as usize].any_reserved(req.now_ms) {
                return (super::wire::VOLUME_RESERVED, cur_rev);
            }
            let _ = s.parts[s.ap_part as usize]
                .leases
                .set_flushing(root, path, &req.holder, true);
            (super::wire::VOLUME_OK, cur_rev)
        }
        super::wire::VOLUME_ABORT => {
            if !same_generation {
                return (super::wire::VOLUME_LEASE_LOST, cur_rev);
            }
            let _ = s.parts[s.ap_part as usize]
                .leases
                .set_flushing(root, path, &req.holder, false);
            (super::wire::VOLUME_OK, cur_rev)
        }
        super::wire::VOLUME_COMMIT => {
            if req.object_id.is_empty() {
                return (super::wire::VOLUME_BAD_REQ, cur_rev);
            }
            let next = match req.expected.checked_add(1) {
                Some(n) => n,
                None => return (super::wire::VOLUME_BAD_REQ, cur_rev),
            };
            // The same commit asked again after it landed — a reply
            // lost on the way back — is done, not a conflict.
            if let Some((rev, _, true)) = current {
                if rev == next {
                    return (super::wire::VOLUME_OK, rev);
                }
            }
            if !holds {
                if same_generation {
                    let _ = s.parts[s.ap_part as usize].leases.set_flushing(
                        root,
                        path,
                        &req.holder,
                        false,
                    );
                }
                return (super::wire::VOLUME_LEASE_LOST, cur_rev);
            }
            // The revision decides before the flush does, so a writer
            // that lost the race hears that it lost.
            if cur_rev != req.expected {
                let _ =
                    s.parts[s.ap_part as usize]
                        .leases
                        .set_flushing(root, path, &req.holder, false);
                return (super::wire::VOLUME_CONFLICT, cur_rev);
            }
            // Only a flush that has been open since before its bodies
            // were written may commit: the open flush is what kept the
            // orphan GC from collecting them.
            if !s.parts[s.ap_part as usize]
                .leases
                .is_flushing(root, path, &req.holder)
            {
                return (super::wire::VOLUME_BAD_REQ, cur_rev);
            }
            let _ = s.parts[s.ap_part as usize]
                .leases
                .set_flushing(root, path, &req.holder, false);
            // A commit replaces whatever the key holds, and a volume root
            // laid over a retained object is an overwrite of it.
            if retained {
                return (super::wire::VOLUME_RETAINED, cur_rev);
            }
            let meta = super::state::Meta {
                stamp_ms: req.now_ms,
                size: 0,
                content_type: &[],
                key_ref: &[],
                retain_until_ms: 0,
                hold: false,
            };
            let mut res = s.bindings.commit_bind(
                root,
                path,
                req.object_id,
                super::wire::KIND_VOLUME,
                next,
                &meta,
            );
            if res == Err(super::state::ApplyError::OutOfCapacity)
                && s.snap_active != 0
                && s.bindings.evict_one_snapshotted()
            {
                s.evictions = s.evictions.wrapping_add(1);
                res = s.bindings.commit_bind(
                    root,
                    path,
                    req.object_id,
                    super::wire::KIND_VOLUME,
                    next,
                    &meta,
                );
            }
            match res {
                Ok(_) => (super::wire::VOLUME_OK, next),
                Err(_) => (super::wire::VOLUME_BAD_REQ, cur_rev),
            }
        }
        super::wire::VOLUME_DELETE => {
            if !holds {
                return (super::wire::VOLUME_LEASE_LOST, cur_rev);
            }
            let _ = s.parts[s.ap_part as usize]
                .leases
                .set_flushing(root, path, &req.holder, false);
            match current {
                Some((rev, true, _)) if rev == req.expected => {}
                Some((_, false, _)) => return (super::wire::VOLUME_BAD_REQ, cur_rev),
                _ => return (super::wire::VOLUME_CONFLICT, cur_rev),
            }
            match remove_binding(s, root, path, req.expected + 1) {
                Ok(()) => (super::wire::VOLUME_OK, req.expected),
                Err(_) => (super::wire::VOLUME_BAD_REQ, cur_rev),
            }
        }
        _ => (super::wire::VOLUME_BAD_REQ, cur_rev),
    }
}

/// `sha256:<64 lowercase hex>` back to its digest; `None` for any other
/// object id, which names no map root.
fn digest_of_object_id(object_id: &[u8]) -> Option<[u8; 32]> {
    if object_id.len() != 7 + 64 || &object_id[..7] != b"sha256:" {
        return None;
    }
    let mut digest = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        let hi = hex_nibble(object_id[7 + 2 * i])?;
        let lo = hex_nibble(object_id[7 + 2 * i + 1])?;
        digest[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(digest)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Serve a VOLUME_ROOTS request: one page of the map roots volume
/// bindings name, for the orphan GC's walk. Read-only, like LOOKUP.
///
/// The cursor walks the arena, then the on-disk snapshot, examining at
/// most `ROOTS_SCAN_PER_CALL` entries per call so a service-class
/// arena cannot hold the lane. A snapshot record for a key the arena
/// has since superseded is still offered: walking a root no longer
/// current keeps more than it must, never less.
unsafe fn handle_volume_roots(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    bytes: &[u8],
) -> bool {
    const ROOTS_SCAN_PER_CALL: u32 = 128;
    let cursor = match super::wire::decode_volume_roots_req(bytes) {
        Ok(c) => c,
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
            return true;
        }
    };
    let arena_cap = s.bindings.capacity() as u32;
    let snap_count = if s.snap_active != 0 { s.snap_count } else { 0 };
    let end_all = arena_cap.saturating_add(snap_count);
    let end = cursor.saturating_add(ROOTS_SCAN_PER_CALL).min(end_all);
    let mut found = [[0u8; 32]; super::wire::MAX_VOLUME_ROOTS];
    let mut count = 0usize;
    let mut idx = cursor;
    let snap = super::snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    while idx < end && count < super::wire::MAX_VOLUME_ROOTS {
        if idx < arena_cap {
            if let Some(slot) = s.bindings.slot_ref(idx as usize) {
                if slot.occupied && slot.kind == super::wire::KIND_VOLUME {
                    if let Some(d) = digest_of_object_id(slot.object_id()) {
                        found[count] = d;
                        count += 1;
                    }
                }
            }
        } else {
            match super::snapshot::snap_read_at(syscalls, &snap, idx - arena_cap) {
                super::snapshot::SnapRead::Ready(rec) if rec.kind == super::wire::KIND_VOLUME => {
                    let oid = &rec.oid[..(rec.oid_len as usize).min(rec.oid.len())];
                    if let Some(d) = digest_of_object_id(oid) {
                        found[count] = d;
                        count += 1;
                    }
                }
                super::snapshot::SnapRead::Ready(_) => {}
                // Being fetched: the page is asked again on a later step.
                super::snapshot::SnapRead::Pending => return false,
                super::snapshot::SnapRead::Failed => {
                    // An unreadable snapshot cannot be walked, and a walk
                    // that skipped part of it would prove too much.
                    respond(s, syscalls, 0xFF);
                    return true;
                }
            }
        }
        idx += 1;
    }
    let next = if idx >= end_all { 0 } else { idx };
    let mut out = [0u8; super::wire::VOLUME_ROOTS_HDR + super::wire::MAX_VOLUME_ROOTS * 32];
    match super::wire::encode_volume_roots_resp(&mut out, next, s.snap_gen, &found[..count]) {
        Ok(n) => {
            if s.out_chan >= 0 {
                let _ = s.reply.send(syscalls.channel_write, s.out_chan, &out[..n]);
            }
        }
        Err(_) => {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            respond(s, syscalls, 0xFF);
        }
    }
    true
}

/// Build a snapshot record from an arena slot (field widths align
/// by construction: the slot's and the record's ceilings are the same
/// `loam_limits.rs` names).
fn snap_record_from_slot(slot: &super::state::BindingSlot) -> super::snapshot::SnapRecord {
    let mut r = super::snapshot::SnapRecord::empty();
    r.root_len = slot.root_len;
    r.root = slot.root_bytes;
    r.path_len = slot.path_len;
    r.path = slot.path_bytes;
    r.revision = slot.revision;
    r.kind = slot.kind;
    r.oid_len = slot.object_id_len;
    r.oid = slot.object_id_bytes;
    r.stamp_ms = slot.stamp_ms;
    r.size = slot.size;
    r.ctype_len = slot.ctype_len;
    r.ctype = slot.ctype_bytes;
    r.key_ref_len = slot.key_ref_len;
    r.key_ref = slot.key_ref_bytes;
    r.retain_until_ms = slot.retain_until_ms;
    r.hold = slot.hold;
    r
}

/// The merge has written every key up to `(root, path)`. The arena is
/// read from above it from now on: a key bound between steps that sorts
/// below it — whichever side wrote the last record — waits for the next
/// generation, so the one being written stays in order and holds each
/// key once.
fn set_merge_cursor(s: &mut ModuleState, root: &[u8], path: &[u8]) {
    s.cmp_last_root[..root.len()].copy_from_slice(root);
    s.cmp_last_root_len = root.len() as u8;
    s.cmp_last_path[..path.len()].copy_from_slice(path);
    s.cmp_last_path_len = path.len() as u16;
    s.cmp_last_key_valid = 1;
}

/// Give up the compaction in flight. The half-written generation keeps
/// its invalid placeholder header, so nothing durable is claimed for it
/// and its file needs no fence before the close.
unsafe fn compaction_abort(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    s.cmp_writer.abandon(syscalls);
    s.cmp_reopen.abandon(syscalls);
    s.cmp_phase = CMP_IDLE;
    s.cmp_running = 0;
    if s.cmp_image != 0 {
        s.cmp_image = 0;
        image::fail(s);
    }
}

/// One bounded slice of the merge compaction. Trigger, merge, and
/// finalize all live here; called once per step.
///
/// Every stage is resumable, because none of the `fs` calls it makes
/// decides on the device inside the call: a stage the provider has not
/// decided returns and is asked again on the next step, from where it
/// stopped, and only a decided failure abandons the generation.
///
///   OPEN    unlink + create the target slot, placeholder header
///   MERGE   bounded records per step, each staged in the writer until
///           the provider takes it whole
///   FINISH  fsync, real header, fsync, name fence, close
///   REOPEN  open and validate the generation just written, switch to it
///   ROTATE  rotate the WAL, seeded with the lease table; intake of
///           mutating records waits while it runs
unsafe fn compaction_step(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    loop {
        match s.cmp_phase {
            CMP_IDLE => {
                if !compaction_start(s) {
                    return;
                }
            }
            CMP_OPEN => match s.cmp_writer.poll_open(syscalls) {
                super::snapshot::WritePoll::Pending => return,
                super::snapshot::WritePoll::Failed => {
                    compaction_abort(s, syscalls);
                    return;
                }
                super::snapshot::WritePoll::Ready => s.cmp_phase = CMP_MERGE,
            },
            CMP_MERGE => {
                if !merge_slice(s, syscalls) {
                    return;
                }
            }
            CMP_FINISH => match s.cmp_writer.poll_finish(syscalls) {
                super::snapshot::WritePoll::Pending => return,
                super::snapshot::WritePoll::Failed => {
                    compaction_abort(s, syscalls);
                    return;
                }
                // Durable under its name, and closed.
                super::snapshot::WritePoll::Ready => s.cmp_phase = CMP_REOPEN,
            },
            CMP_REOPEN => {
                let mut path = [0u8; super::snapshot::SNAP_PATH_MAX];
                let wal_len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
                let n = super::snapshot::snap_path(
                    s.wal_path.get(..wal_len).unwrap_or(&[]),
                    s.cmp_target_slot,
                    &mut path,
                );
                let new_snap = match s.cmp_reopen.poll(syscalls, path.get(..n).unwrap_or(&[])) {
                    super::snapshot::SnapOpenPoll::Pending => return,
                    super::snapshot::SnapOpenPoll::Invalid => {
                        compaction_abort(s, syscalls);
                        return;
                    }
                    super::snapshot::SnapOpenPoll::Opened(v) => v,
                };
                // The old generation's descriptor is read-only: it owes
                // no fence.
                if s.snap_file >= 0 {
                    let _ = (syscalls.provider_call)(
                        s.snap_file,
                        super::abi::registry::fs::CLOSE,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                }
                s.snap_active = 1;
                s.snap_slot = s.cmp_target_slot;
                s.snap_file = new_snap.file;
                s.snap_count = new_snap.count;
                s.snap_gen = new_snap.generation;
                // The generation is durable, so what it holds is covered
                // from here: the emitted slots may be evicted.
                let tag = (s.cmp_writer.generation % 251 + 1) as u8;
                s.bindings.finalize_emitted(tag);
                s.snapshots_written = s.snapshots_written.wrapping_add(1);
                if s.cmp_image != 0 {
                    // The generation holds the image in place of the
                    // partition's old records, so what the arena has of
                    // them is superseded.
                    let (partition, partitions) = (s.snap.partition(), s.partitions);
                    s.bindings.drop_roots(|r| {
                        super::decision::partition_of_hash(r, partitions) == partition
                    });
                    image::install_part(s);
                }
                if s.wal_file < 0 {
                    s.cmp_phase = CMP_IDLE;
                    s.cmp_running = 0;
                    return;
                }
                s.cmp_phase = CMP_ROTATE;
            }
            CMP_ROTATE => {
                // The snapshot holds bindings only. Where each partition
                // stands, its reservations and its leases live in the log,
                // so the new log opens with them. So do the arena entries
                // this generation does not cover: a key written since the
                // merge passed it has its record in the log being
                // replaced, and an acknowledged write outlives the
                // rotation. The seed is read record by record across the
                // rotation's steps; all of it holds still meanwhile
                // because nothing is applied while `rotator.busy()` holds
                // back intake.
                let wal_len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
                let wal_path = s.wal_path.get(..wal_len).unwrap_or(&[]);
                let bindings = &s.bindings;
                let parts = &s.parts;
                let partitions = s.partitions;
                // A record for each partition, then one for each lease.
                let each = 1 + super::limits::LEASE_SLOTS;
                let part_seeds = partitions as usize * each;
                let outcome = s.rotator.rotate_seeded(
                    syscalls,
                    s.wal_file,
                    wal_path,
                    part_seeds + bindings.capacity(),
                    &mut s.append_scratch,
                    |i, buf| {
                        if i >= part_seeds {
                            return seed_binding(bindings, i - part_seeds, buf);
                        }
                        let (at, k) = (i / each, i % each);
                        let p = parts.get(at)?;
                        match k.checked_sub(1) {
                            None => image::encode_part_state(p, at as u16, partitions, buf),
                            Some(l) => seed_lease(&p.leases, l, buf),
                        }
                    },
                );
                match outcome {
                    super::wal::RotateOutcome::Pending => return,
                    super::wal::RotateOutcome::Rotated(new_file) => {
                        s.wal_file = new_file;
                        s.appender.reset();
                        s.log_records = 0;
                        for p in s.parts.iter_mut() {
                            p.unlogged = 0;
                        }
                        refresh_ready(s);
                        let _ = image::rotated(s, true, false);
                    }
                    // The log was left intact: boot replays the
                    // snapshot plus a longer tail, which costs time
                    // and nothing else.
                    super::wal::RotateOutcome::Skipped => {
                        if s.cmp_image != 0 && image::rotated(s, false, true) {
                            return;
                        }
                        // A state the log does not hold is worth asking
                        // for again at once; a long one can wait.
                        s.log_records = if s.parts.iter().any(|p| p.unlogged != 0) {
                            u32::MAX
                        } else {
                            0
                        };
                    }
                    // Replaced but not reopenable. `wal_path_len`
                    // still says a log was configured, which is
                    // what lets the write path refuse rather than
                    // silently drop to no durability.
                    super::wal::RotateOutcome::Lost => {
                        s.wal_file = -1;
                        s.appender.reset();
                        if s.cmp_image != 0 {
                            let _ = image::rotated(s, false, false);
                        }
                    }
                }
                s.cmp_phase = CMP_IDLE;
                s.cmp_running = 0;
                return;
            }
            _ => {
                compaction_abort(s, syscalls);
                return;
            }
        }
    }
}

/// Decide whether a compaction should start, and arm its writer. True
/// when one was armed.
fn compaction_start(s: &mut ModuleState) -> bool {
    // A capture reads the generation and the arena as they are, and an
    // image is put in place by a compaction of its own.
    if s.wal_path_len == 0
        || s.snap.mode == image::SNAP_CAPTURE
        || s.snap.mode == image::SNAP_RECEIVE
        || s.parts.iter().any(|p| p.partial != 0)
    {
        return false;
    }
    let occupied = s.bindings.len();
    let cap = s.bindings.capacity();
    if s.log_records >= (cap as u32).saturating_mul(LOG_ROTATE_ARENAS) {
        // What the log opens with covers everything no snapshot does, so
        // it can be replaced without writing one.
        return rotation_arm(s);
    }
    if !super::limits::SNAPSHOT_TIER || occupied * CMP_TRIGGER_DEN < cap * CMP_TRIGGER_NUM {
        return false;
    }
    // HYSTERESIS: under pressure, only re-compact when enough
    // NEW data has accumulated (or the arena is wedged full of
    // dirt). Without this, occupancy stays above the trigger
    // after a snapshot, compaction re-runs continuously, and
    // eviction — gated off mid-merge — never gets to relieve
    // the pressure: a livelock into OutOfCapacity.
    let dirty = s.bindings.dirty_count();
    let meaningful_dirt = dirty * 8 >= cap;
    let wedged = occupied == cap && dirty > 0;
    if s.snap_active != 0 && !meaningful_dirt && !wedged {
        return false;
    }
    compaction_arm(s)
}

/// Arm a rotation of the log with no new snapshot generation before it.
pub(crate) fn rotation_arm(s: &mut ModuleState) -> bool {
    s.cmp_running = 1;
    s.cmp_phase = CMP_ROTATE;
    true
}

/// Arm the writer of the next snapshot generation.
pub(crate) fn compaction_arm(s: &mut ModuleState) -> bool {
    let target = if s.snap_active != 0 {
        s.snap_slot ^ 1
    } else {
        0
    };
    let gen = if s.snap_active != 0 {
        s.snap_gen + 1
    } else {
        1
    };
    let mut path = [0u8; super::snapshot::SNAP_PATH_MAX];
    let wal_len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
    let n = super::snapshot::snap_path(s.wal_path.get(..wal_len).unwrap_or(&[]), target, &mut path);
    if n == 0 || !s.cmp_writer.start(path.get(..n).unwrap_or(&[]), gen) {
        return false;
    }
    s.cmp_running = 1;
    s.cmp_phase = CMP_OPEN;
    s.cmp_image = 0;
    s.cmp_target_slot = target;
    s.cmp_snap_idx = 0;
    s.cmp_last_key_valid = 0;
    true
}

/// Up to `CMP_RECORDS_PER_STEP` records of the merge. True when the
/// merge is complete and the generation is ready to finish; false when
/// this step's share is done, or the provider has not taken a record or
/// fetched one yet — the merge resumes where it stopped.
///
/// A record is decided when it is staged: the cursor moves and the slot
/// is tagged then, so a key rebound while its bytes are still owed to the
/// file is dirty again, not taken for written.
unsafe fn merge_slice(s: &mut ModuleState, syscalls: &super::SyscallTable) -> bool {
    let old_snap = super::snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    let tag = (s.cmp_writer.generation % 251 + 1) as u8;
    // The partition an image is replacing: its records here are passed over
    // and the image's merged in.
    let putting = (s.cmp_image != 0).then(|| s.snap.partition());
    for _ in 0..CMP_RECORDS_PER_STEP {
        // The record staged last is owed before another is decided.
        match s.cmp_writer.flush(syscalls) {
            super::snapshot::WritePoll::Ready => {}
            super::snapshot::WritePoll::Pending => return false,
            super::snapshot::WritePoll::Failed => {
                compaction_abort(s, syscalls);
                return false;
            }
        }
        let arena_next = {
            let last = if s.cmp_last_key_valid != 0 {
                Some((
                    &s.cmp_last_root[..s.cmp_last_root_len as usize],
                    &s.cmp_last_path[..s.cmp_last_path_len as usize],
                ))
            } else {
                None
            };
            s.bindings.min_key_above(last, |h| {
                putting.is_none_or(|p| super::decision::partition_of_hash(h, s.partitions) != p)
            })
        };
        let old_next = if let Some(p) = putting {
            match image::partition_next(s, syscalls, p, s.cmp_snap_idx, false) {
                super::snapshot::SnapRead::Ready((idx, rec)) => {
                    s.cmp_snap_idx = idx;
                    rec
                }
                super::snapshot::SnapRead::Pending => return false,
                super::snapshot::SnapRead::Failed => {
                    compaction_abort(s, syscalls);
                    return false;
                }
            }
        } else if s.snap_active != 0 && s.cmp_snap_idx < s.snap_count {
            match super::snapshot::snap_read_at(syscalls, &old_snap, s.cmp_snap_idx) {
                super::snapshot::SnapRead::Ready(r) => Some(r),
                // Being fetched: nothing decided, nothing staged.
                super::snapshot::SnapRead::Pending => return false,
                super::snapshot::SnapRead::Failed => {
                    compaction_abort(s, syscalls);
                    return false;
                }
            }
        } else {
            None
        };
        if putting.is_some() {
            match image::image_next(s) {
                Ok(rec) => {
                    let before_arena =
                        arena_next
                            .and_then(|i| s.bindings.slot_ref(i))
                            .is_none_or(|slot| {
                                rec.cmp_key(slot.root(), slot.path()) == core::cmp::Ordering::Less
                            });
                    let before_old = old_next.as_ref().is_none_or(|old| {
                        rec.cmp_key(old.root(), old.path()) == core::cmp::Ordering::Less
                    });
                    if before_arena && before_old {
                        if !s.cmp_writer.stage_record(&rec) {
                            compaction_abort(s, syscalls);
                            return false;
                        }
                        image::image_took(s, &rec);
                        continue;
                    }
                }
                Err(image::ImageStop::End) => {}
                // Its next key decides what comes next.
                Err(image::ImageStop::More) => return false,
                Err(image::ImageStop::Bad) => {
                    compaction_abort(s, syscalls);
                    return false;
                }
            }
        }
        match (arena_next, old_next) {
            (None, None) => {
                // Merge complete: make the new generation durable,
                // switch to it, rotate the WAL.
                s.cmp_phase = CMP_FINISH;
                return true;
            }
            (Some(idx), old) => {
                let slot = match s.bindings.slot_ref(idx) {
                    Some(sl) => *sl,
                    None => {
                        compaction_abort(s, syscalls);
                        return false;
                    }
                };
                let order = match &old {
                    Some(rec) => rec.cmp_key(slot.root(), slot.path()),
                    None => core::cmp::Ordering::Greater,
                };
                if order != core::cmp::Ordering::Less {
                    // The arena's key comes first, or is the same key:
                    // the arena's entry is the newer.
                    // Tombstones are written too: a deletion's revision
                    // must outlive the compaction, or a re-created key
                    // would start its revisions again.
                    let rec = snap_record_from_slot(&slot);
                    if !s.cmp_writer.stage_record(&rec) {
                        compaction_abort(s, syscalls);
                        return false;
                    }
                    // Tag the emit; promoted to snapshot-covered
                    // only when this generation is durable.
                    s.bindings.mark_emitted(idx, tag);
                    if order == core::cmp::Ordering::Equal {
                        s.cmp_snap_idx += 1; // superseded
                    }
                    set_merge_cursor(s, slot.root(), slot.path());
                } else if let Some(rec) = old {
                    if !s.cmp_writer.stage_record(&rec) {
                        compaction_abort(s, syscalls);
                        return false;
                    }
                    s.cmp_snap_idx += 1;
                    set_merge_cursor(s, rec.root(), rec.path());
                }
            }
            (None, Some(rec)) => {
                if !s.cmp_writer.stage_record(&rec) {
                    compaction_abort(s, syscalls);
                    return false;
                }
                s.cmp_snap_idx += 1;
                set_merge_cursor(s, rec.root(), rec.path());
            }
        }
    }
    // Offer this step's last record now rather than a step later; what
    // the provider does not take stays staged.
    if s.cmp_writer.flush(syscalls) == super::snapshot::WritePoll::Failed {
        compaction_abort(s, syscalls);
    }
    false
}

/// Decode a RENAME record and apply it to the arena: the new name bound
/// and a tombstone at the old one (`PicNamespaceState::rename`), so the
/// change stream reports both halves on every replica and every replay.
/// Binds and unbinds are decided in `apply_op`, against the snapshot as
/// well as the arena.
pub(super) fn apply_to_arena(
    bindings: &mut super::state::PicNamespaceState<ARENA_CAPACITY>,
    payload: &[u8],
) -> Result<u8, ()> {
    let op = super::wire::peek_opcode(payload).ok_or(())?;
    match op {
        super::wire::OP_RENAME => {
            let dec = super::wire::decode_rename(payload).map_err(|_| ())?;
            bindings
                .rename(dec.namespace_root, dec.from, dec.to, dec.new_revision)
                .map_err(|_| ())?;
            Ok(super::wire::OP_RENAME)
        }
        _ => Err(()),
    }
}

// ── storage.namespace provider surface ─────────────────────────────
//
// The canonical surface, answered by `provider_call` rather than over
// a channel. A manifest that declares `provides = ["storage.namespace"]`
// is only true if these exports exist: the loader registers a provider
// by resolving `module_provides_contract` + `module_provider_dispatch`,
// so a declaration without them advertises a surface nothing can reach.
//
// COST NOTE. Nothing here is unbounded per call. A delta `CHANGES`
// page scans the arena once per bisection step (O(arena · log window))
// and its output is cut to the caller's buffer at a revision; a relist
// page walks names exactly as `LIST` does. The subscription ring runs
// once per call or step that moved the change stream: one arena scan,
// then the subscription table per changed key — the same order every
// other op here already pays (`current` scans linearly for LOOKUP,
// STAT and DELETE).
//
// What is implemented is exactly what `CAPS` reports, and that is now
// the whole surface: the mandatory read ops, BIND, RENAME, DELETE,
// and the change ops (SUBSCRIBE, CHANGES). They are what make loam
// usable as a control-plane store — level-triggered reconciliation is
// how nanocloud's forty store-consuming modules are built, and a
// store that must be polled cannot be that store.

/// `storage.namespace` contract id.
pub const CONTRACT_STORAGE_NAMESPACE: u32 = super::abi::registry::storage_namespace::ID as u32;

pub const NS_OP_LOOKUP: u32 = super::abi::registry::storage_namespace::LOOKUP;
pub const NS_OP_STAT: u32 = super::abi::registry::storage_namespace::STAT;
pub const NS_OP_LIST: u32 = super::abi::registry::storage_namespace::LIST;
pub const NS_OP_RENAME: u32 = super::abi::registry::storage_namespace::RENAME;
pub const NS_OP_DELETE: u32 = super::abi::registry::storage_namespace::DELETE;
pub const NS_OP_SUBSCRIBE: u32 = super::abi::registry::storage_namespace::SUBSCRIBE;
pub const NS_OP_CHANGES: u32 = super::abi::registry::storage_namespace::CHANGES;
pub const NS_OP_CLOSE: u32 = super::abi::registry::storage_namespace::CLOSE;
pub const NS_OP_BIND: u32 = super::abi::registry::storage_namespace::BIND;
pub const NS_OP_CAPS: u32 = super::abi::registry::storage_namespace::CAPS;

/// `internal::reconfigure::OWNER_RELEASED`: the kernel tells a provider
/// that observes owner release that an owner is going away. The argument
/// is `[slot u16][0 u16][gen u32][owner_uid 16]`; its first 8 bytes are
/// the record `CALLER_OWNER` answers, which is what this provider stamps.
pub const OWNER_RELEASED: u32 = super::abi::registry::reconfigure::OWNER_RELEASED;
pub const OWNER_RELEASED_ARG_LEN: usize = super::abi::internal::reconfigure::OWNER_RELEASED_ARG_LEN;

/// Capability bits this provider sets: BIND(0), RENAME(1), DELETE(2),
/// SUBSCRIBE(3), CHANGES(4). Every optional op on the surface. The
/// mandatory read ops carry no bit.
pub const NS_CAPS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4);

/// Subscription indices are answered above the LOOKUP index space so
/// `CLOSE` can tell the two apart from the index alone — the contract
/// gives CLOSE one opcode for both.
const SUB_HANDLE_BASE: i32 = 0x4000;

/// `TIMER::UNIX_MILLIS`: wall-clock milliseconds, 0 when the platform has
/// none.
const TIMER_UNIX_MILLIS: u32 = super::abi::registry::timer::UNIX_MILLIS;
/// `TIMER::MILLIS`: monotonic milliseconds.
const TIMER_MILLIS: u32 = super::abi::registry::timer::MILLIS;

/// The strongest fence this provider can honestly claim right now for what
/// partition `part` holds.
///
/// Claimed from the PROOF in hand, never from the mode configured.
/// Being wired for replication says where records come from; it says
/// nothing about whether any of them reached a quorum, so it cannot
/// be what licenses a `ReplicatedDurable` claim. What licenses it is
/// a commit record whose proof carries a real quorum and a real
/// witness — `CommitProof::is_replicated`, which is the one place
/// that rule lives.
///
/// The ladder, strongest first:
///
/// - An applied commit whose proof is replicated: `ReplicatedDurable`
///   carrying that proof verbatim, so a consumer can order it against
///   another fence from the same log and detect a fork against a
///   divergent one.
/// - Otherwise a WAL: `LocalDurable`. This covers single-replica
///   mode, where every commit is durably logged by one voter — real
///   durability, no replication — and a replicated deployment before
///   its first commit round-trips.
/// - Otherwise `Volatile`. No WAL is no durability, and the whole
///   point of the fence axis is that a consumer can tell these apart.
unsafe fn achieved_fence(s: &ModuleState, part: usize) -> super::abi::fence::Fence {
    let held = &s.parts[part];
    if held.has_proof != 0 && held.last_proof.is_replicated() {
        let p = &held.last_proof;
        return super::abi::fence::Fence::ReplicatedDurable {
            source: p.source,
            commit_index: p.index,
            // The Raft term is the epoch the fence lattice orders on.
            // It is `u64` upstream and `u32` here; a term that
            // outruns `u32` would alias an older one, so it is
            // saturated rather than wrapped — an epoch that stops
            // advancing refuses to order, while a wrapped one would
            // silently order a new fence under an old one.
            epoch: if p.term > u32::MAX as u64 {
                u32::MAX
            } else {
                p.term as u32
            },
            quorum: p.quorum,
            witness: p.witness,
        };
    }
    if s.wal_file >= 0 {
        super::abi::fence::Fence::LocalDurable { device_id: 0 }
    } else {
        super::abi::fence::Fence::Volatile
    }
}

/// A stable 16-byte source id for a namespace root.
///
/// `ViewConsistent` and `RevisionMonotone` carry an explicit source
/// so two unrelated namespaces at the same revision do not compare as
/// dominating each other. Loam mints no ObjectIds, so the root's own
/// bytes are the identity: FNV over the root, twice with different
/// seeds, gives 16 stable bytes that differ when the roots differ.
/// Not a secret and not a cryptographic id — it exists to keep the
/// fence lattice honest, nothing more.
fn view_source(root: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let a = super::state::fnv1a64(root);
    // Second half over the root with a byte appended, so a root and
    // its prefix cannot collide into the same source.
    let mut b = super::state::fnv1a64(root);
    b ^= 0x9E37_79B9_7F4A_7C15;
    out[0..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    out
}

/// Write a VIEW fence — what revision this read observed — into the
/// fence trailer of `arg`.
///
/// Distinct from `achieved_fence`, which reports DURABILITY. A read
/// has not committed anything, so a durability fence answers a
/// question nobody asked; what a `CHANGES` caller needs is the
/// revision its window covered, because that is its next `since`.
/// The contract says so explicitly, and a snapshot depends on it: a
/// manifest is only a point-in-time record if something states which
/// point in time.
fn write_view_fence_out(root: &[u8], revision: u64, arg: &mut [u8]) {
    let f = super::abi::fence::Fence::ViewConsistent {
        source: view_source(root),
        revision,
    };
    let _ = super::abi::fence::trailer::put(arg, &f);
}

/// Write a response, if anyone is listening.
///
/// `responses` is optional wiring: a graph that only drives the
/// surface and observes it elsewhere leaves it unconnected. Writing to
/// an unwired port is not a no-op at the syscall boundary, so every
/// response goes through here rather than assuming a reader exists.
/// Take ownership of the one-byte answer this record owes. A channel
/// that refuses it leaves it owed and the step re-offers it, rather
/// than dropping an answer for a record already applied.
unsafe fn respond(s: &mut ModuleState, syscalls: &super::SyscallTable, byte: u8) {
    if s.out_chan < 0 {
        return;
    }
    let _ = s.reply.send(syscalls.channel_write, s.out_chan, &[byte]);
}

// ── Subscriptions: doorbells on the subscriber's own event ─────────

/// `query_key::CALLER_MODULE` and `MODULE_LIVE`.
const CALLER_MODULE: u32 = super::abi::registry::kernel::QUERY_CALLER_MODULE;
const MODULE_LIVE: u32 = super::abi::registry::kernel::QUERY_MODULE_LIVE;

/// The record `CALLER_MODULE` writes: the occupancy `MODULE_LIVE` takes,
/// then the module's type hash.
const CALLER_MODULE_LEN: usize = 12;

/// The module occupancy calling in: `(module idx, slot generation)`, or
/// `None` when the kernel names none. All zero is a record too: module 0
/// at generation 0.
unsafe fn caller_module(s: &ModuleState) -> Option<[u8; 8]> {
    if s.syscalls.is_null() {
        return None;
    }
    let mut b = [0u8; CALLER_MODULE_LEN];
    let rc = ((*s.syscalls).provider_query)(-1, CALLER_MODULE, b.as_mut_ptr(), b.len());
    let mut module = [0u8; 8];
    for (d, b) in module.iter_mut().zip(b.iter()) {
        *d = *b;
    }
    (rc >= CALLER_MODULE_LEN as i32).then_some(module)
}

/// Whether a module occupancy still stands: its slot holds that
/// generation and its module has not finished.
unsafe fn module_live(s: &ModuleState, module: [u8; 8]) -> bool {
    if s.syscalls.is_null() {
        return false;
    }
    let mut rec = module;
    ((*s.syscalls).provider_query)(-1, MODULE_LIVE, rec.as_mut_ptr(), rec.len()) == 1
}

/// Ring doorbell `d`; negative when the kernel refused it.
unsafe fn ring_doorbell(s: &ModuleState, d: i32) -> i32 {
    use super::abi::kernel_abi::doorbell;
    if s.syscalls.is_null() {
        return answer::INVALID;
    }
    let mut arg = doorbell::ring_arg(d as u32);
    ((*s.syscalls).provider_call)(
        -1,
        doorbell::DOORBELL_RING,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

/// The subscription records that exist: every taken page's.
fn sub_cap(s: &ModuleState) -> usize {
    (s.sub_page_count as usize).min(SUB_PAGES_MAX) * SUB_PAGE_RECORDS
}

/// Subscription record `i`, if its page has been taken.
fn sub(s: &ModuleState, i: usize) -> Option<&SubSlot> {
    let page = *s.sub_pages.get(i / SUB_PAGE_RECORDS)?;
    if page.is_null() {
        return None;
    }
    // SAFETY: a non-null page pointer is a page this module took from its
    // heap and never returns; nothing else holds a reference into it.
    unsafe { (*page).recs.get(i % SUB_PAGE_RECORDS) }
}

fn sub_mut(s: &mut ModuleState, i: usize) -> Option<&mut SubSlot> {
    let page = *s.sub_pages.get(i / SUB_PAGE_RECORDS)?;
    if page.is_null() {
        return None;
    }
    // SAFETY: as for `sub`, through the state's unique borrow.
    unsafe { (*page).recs.get_mut(i % SUB_PAGE_RECORDS) }
}

/// Whether record `i` holds a live subscription.
fn sub_live(s: &ModuleState, i: usize) -> bool {
    sub(s, i).is_some_and(|r| r.in_use != 0)
}

/// End subscription `i` and put its record on the free list, to be
/// reused before another page is asked for.
fn release_sub(s: &mut ModuleState, i: usize) {
    let head = s.sub_free;
    let Some(r) = sub_mut(s, i) else {
        return;
    };
    if r.in_use == 0 {
        return;
    }
    r.in_use = 0;
    r.owed = 0;
    r.deferred = 0;
    r.doorbell = -1;
    r.next_free = head;
    s.sub_free = i as u32 + 1;
}

/// Drop subscription `i` as dead: released and counted.
fn reap_sub(s: &mut ModuleState, i: usize) {
    if sub_live(s, i) {
        release_sub(s, i);
        s.subs_reaped = s.subs_reaped.wrapping_add(1);
    }
}

/// Ring subscription `i`'s doorbell, or owe the ring until the doorbell
/// arrives. Before every ring the subscriber's module occupancy must
/// still stand — a subscription whose module is gone is dropped and
/// never rung, so a stale handle costs nobody a wake. `false` when it
/// was dropped.
unsafe fn ring_sub(s: &mut ModuleState, i: usize) -> bool {
    let Some(r) = sub(s, i).filter(|r| r.in_use != 0) else {
        return false;
    };
    let (module, doorbell) = (r.module, r.doorbell);
    if !module_live(s, module) {
        reap_sub(s, i);
        return false;
    }
    if doorbell < 0 {
        if let Some(r) = sub_mut(s, i) {
            r.owed = 1;
        }
        return true;
    }
    if let Some(r) = sub_mut(s, i) {
        r.owed = 0;
    }
    if ring_doorbell(s, doorbell) < 0 {
        reap_sub(s, i);
        return false;
    }
    true
}

/// Ring every subscription watching a key the arena has stamped since
/// the last call. The arena's change stream is the one place every
/// mutation lands — the provider surface, the request and committed
/// streams, the replay — so nothing that changes a key can skip this.
/// When the change horizon has passed what was rung (a change left the
/// arena before it was seen), every subscription is rung: its next
/// read answers LOST and it relists.
///
/// The provider surface is the empty root's flat keyspace, so only its
/// keys ring. O(changed keys × subscriptions), or a pass over the arena
/// per subscription once more has changed than the arena remembers the
/// slots of; paid only when the stream has moved.
unsafe fn ring_changes(s: &mut ModuleState) {
    let head = s.bindings.change_seq();
    let from = s.rung_seq;
    if head == from && s.bindings.change_horizon() <= from {
        return;
    }
    s.rung_seq = head;
    if s.bindings.change_horizon() > from {
        for i in 0..sub_cap(s) {
            ring_sub(s, i);
        }
        return;
    }
    let few = head - from < super::state::RECENT_CHANGES as u64;
    let passes = if few {
        (head - from) as usize
    } else {
        s.bindings.capacity()
    };
    // Each subscription rings once for the pass, however many of the
    // keys it watches moved.
    for i in 0..sub_cap(s) {
        let Some(r) = sub(s, i).filter(|r| r.in_use != 0) else {
            continue;
        };
        let mut watching = false;
        for k in 0..passes {
            let slot = if few {
                s.bindings.changed_at(from + 1 + k as u64)
            } else {
                s.bindings.slot_ref(k)
            };
            let Some(slot) = slot else {
                continue;
            };
            if slot.occupied
                && slot.root_len == 0
                && slot.change_rev > from
                && slot.change_rev <= head
                && super::change_wire::under_prefix(slot.path(), r.prefix())
            {
                watching = true;
                break;
            }
        }
        if watching {
            ring_sub(s, i);
        }
    }
}

/// Ring again every subscription a `CHANGES` refused for now. Run on
/// the step, which is what drives the snapshot fetch the read waited
/// on.
unsafe fn ring_deferred(s: &mut ModuleState) {
    for i in 0..sub_cap(s) {
        let deferred = match sub_mut(s, i) {
            Some(r) if r.in_use != 0 && r.deferred != 0 => {
                r.deferred = 0;
                true
            }
            _ => false,
        };
        if deferred {
            ring_sub(s, i);
        }
    }
}

/// Drop every subscription and LOOKUP handle `owner` holds: the early
/// reclaim `OWNER_RELEASED` offers. Correctness never rests on it — a
/// subscription it misses fails `MODULE_LIVE` before its next signal.
fn owner_released(s: &mut ModuleState, owner: [u8; 8]) {
    for i in 0..sub_cap(s) {
        if sub(s, i).is_some_and(|r| r.in_use != 0 && r.owner == owner) {
            reap_sub(s, i);
        }
    }
    for h in s.ns_open.iter_mut() {
        if h.in_use != 0 && h.owner == owner {
            h.in_use = 0;
        }
    }
    // A write already taken is still decided; nobody collects its answer.
    for w in s.writes.iter_mut() {
        if w.state != W_FREE && w.owner == owner {
            if w.state == W_DECIDED {
                w.state = W_FREE;
            } else {
                w.orphan = 1;
            }
        }
    }
}

/// The live subscriptions `owner` holds, after dropping those whose
/// module occupancy has ended.
unsafe fn owned_subs(s: &mut ModuleState, owner: [u8; 8]) -> usize {
    let mut n = 0usize;
    for i in 0..sub_cap(s) {
        let Some(module) = sub(s, i)
            .filter(|r| r.in_use != 0 && r.owner == owner)
            .map(|r| r.module)
        else {
            continue;
        };
        if module_live(s, module) {
            n += 1;
        } else {
            reap_sub(s, i);
        }
    }
    n
}

/// Take a record off the free list.
fn pop_free(s: &mut ModuleState) -> Option<usize> {
    let i = (s.sub_free as usize).checked_sub(1)?;
    let next = sub(s, i)?.next_free;
    s.sub_free = next;
    Some(i)
}

/// A free subscription record: off the free list; else, after sweeping
/// the dead onto it, off it again; else from a new page of the module's
/// heap. `None` when the heap has no page to give (or the index is
/// full) — the caller's counted `NO_MEMORY`.
unsafe fn free_sub(s: &mut ModuleState) -> Option<usize> {
    if let Some(i) = pop_free(s) {
        return Some(i);
    }
    for i in 0..sub_cap(s) {
        let module = match sub(s, i) {
            Some(r) if r.in_use != 0 => r.module,
            _ => continue,
        };
        if !module_live(s, module) {
            reap_sub(s, i);
        }
    }
    if let Some(i) = pop_free(s) {
        return Some(i);
    }
    let p = s.sub_page_count as usize;
    if p >= SUB_PAGES_MAX || s.syscalls.is_null() {
        return None;
    }
    let page = ((*s.syscalls).heap_alloc)(core::mem::size_of::<SubPage>() as u32) as *mut SubPage;
    if page.is_null() {
        s.subs_heap_denied = s.subs_heap_denied.wrapping_add(1);
        return None;
    }
    // A fresh page is all free records: zeroed, and threaded onto the
    // free list in index order.
    core::ptr::write_bytes(page as *mut u8, 0, core::mem::size_of::<SubPage>());
    s.sub_pages[p] = page;
    s.sub_page_count = p as u32 + 1;
    let base = p * SUB_PAGE_RECORDS;
    for k in (0..SUB_PAGE_RECORDS).rev() {
        let head = s.sub_free;
        if let Some(r) = sub_mut(s, base + k) {
            r.next_free = head;
        }
        s.sub_free = (base + k) as u32 + 1;
    }
    pop_free(s)
}

/// The live binding for `path` and its revision, wherever it lives, or the
/// answer when there is none to give: `NOT_FOUND`, or why the snapshot
/// cannot say.
///
/// A deleted binding stays as a tombstone so the deletion itself
/// replicates and survives replay. Every provider op has to look past
/// one: a tombstone is the record of an absence, not a binding, and
/// answering with it would resurrect a deleted name.
unsafe fn live_at(s: &ModuleState, path: &[u8]) -> Result<(u64, super::snapshot::SnapRecord), i32> {
    let Some(syscalls) = s.syscalls.as_ref() else {
        return Err(answer::INVALID);
    };
    let rec = match current(s, syscalls, &[], path) {
        Some(Current::Arena(slot)) => snap_record_from_slot(&slot),
        Some(Current::Snapshot(rec)) => rec,
        Some(Current::Pending) => return Err(answer::RETRY),
        Some(Current::Unreadable) => return Err(answer::IO_FAILED),
        None => return Err(answer::NOT_FOUND),
    };
    if rec.kind == super::state::KIND_TOMBSTONE {
        return Err(answer::NOT_FOUND);
    }
    Ok((rec.revision, rec))
}

unsafe fn alloc_handle(s: &mut ModuleState, path: &[u8], revision: u64) -> i32 {
    let Some(owner) = caller_owner(s) else {
        return answer::INVALID;
    };
    for (i, h) in s.ns_open.iter_mut().enumerate() {
        if h.in_use == 0 {
            h.in_use = 1;
            copy_field(&mut h.path, path);
            h.path_len = path.len() as u16;
            h.revision = revision;
            h.owner = owner;
            return i as i32;
        }
    }
    answer::TOO_MANY_OPEN
}

const CALLER_OWNER: u32 = super::abi::kernel_abi::query_key::CALLER_OWNER;

/// The owner record of the module calling in; `None` when the kernel cannot
/// name one, and then nothing is opened for it.
unsafe fn caller_owner(s: &ModuleState) -> Option<[u8; 8]> {
    if s.syscalls.is_null() {
        return None;
    }
    let mut b = [0u8; 8];
    let rc = ((*s.syscalls).provider_query)(-1, CALLER_OWNER, b.as_mut_ptr(), b.len());
    // All zero is the system owner (slot 0, generation 0), not "no owner".
    (rc >= 8).then_some(b)
}

/// Whether open handle `idx` was opened by the caller: a handle answers its
/// opener alone, and to anyone else is as if it were not open.
unsafe fn ns_open_by_caller(s: &ModuleState, idx: usize) -> bool {
    idx < NS_OPEN_MAX
        && s.ns_open[idx].in_use != 0
        && caller_owner(s).is_some_and(|o| o == s.ns_open[idx].owner)
}

unsafe fn sub_by_caller(s: &ModuleState, idx: usize) -> bool {
    let Some(owner) = sub(s, idx).filter(|r| r.in_use != 0).map(|r| r.owner) else {
        return false;
    };
    caller_owner(s).is_some_and(|o| o == owner)
}

// ── Writes off the provider surface ────────────────────────────────
//
// `BIND`, `DELETE` and `RENAME` carry no revision, so one is given where
// the record is built (`build_write`) and judged where it applies, in log
// order. Another write may land between the two in replicated mode; the
// write it overtook is then built again over what it left
// (`settle_write`), since its caller asked for an effect and not for a
// revision.

/// One monotonic clock reading (`TIMER_MILLIS`) or wall-clock one
/// (`TIMER_UNIX_MILLIS`), in milliseconds; 0 when the platform has none.
unsafe fn clock_ms(s: &ModuleState, timer: u32) -> u64 {
    let Some(sys) = s.syscalls.as_ref() else {
        return 0;
    };
    let mut b = [0u8; 8];
    let rc = (sys.provider_call)(-1, timer, b.as_mut_ptr(), 8, core::ptr::null_mut(), 0);
    if rc < 0 {
        0
    } else {
        u64::from_le_bytes(b)
    }
}

/// What a surface write is judged against: a key's present state.
struct KeyNow {
    /// Its revision, live or tombstoned; 0 when it was never bound.
    rev: u64,
    live: bool,
    volume: bool,
    retained: bool,
    locked: bool,
}

/// `path`'s state in the surface's root at `now`. `Err` is the answer
/// when the snapshot cannot say yet (`RETRY`) or at all (`IO_FAILED`).
unsafe fn key_now(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    path: &[u8],
    now: u64,
) -> Result<KeyNow, i32> {
    Ok(match current(s, syscalls, &[], path) {
        Some(Current::Arena(slot)) => KeyNow {
            rev: slot.revision,
            live: slot.kind != super::state::KIND_TOMBSTONE,
            volume: slot.kind == super::wire::KIND_VOLUME,
            retained: slot.retained_at(now),
            locked: slot.locked != 0,
        },
        Some(Current::Snapshot(rec)) => KeyNow {
            rev: rec.revision,
            live: rec.kind != super::state::KIND_TOMBSTONE,
            volume: rec.kind == super::wire::KIND_VOLUME,
            retained: snap_retained_at(&rec, now),
            // A locked binding is never evicted.
            locked: false,
        },
        Some(Current::Pending) => return Err(answer::RETRY),
        Some(Current::Unreadable) => return Err(answer::IO_FAILED),
        None => KeyNow {
            rev: 0,
            live: false,
            volume: false,
            retained: false,
            locked: false,
        },
    })
}

/// Build the record a surface write stands for, over the keys as they are
/// now, or the answer that refuses it. `RETRY` is a refusal for the
/// moment: a snapshot read being fetched, or a target a sweep has
/// reserved.
unsafe fn build_write(
    s: &ModuleState,
    syscalls: &super::SyscallTable,
    op: u32,
    arg: &[u8],
    rec: &mut [u8],
) -> Result<usize, i32> {
    use super::abi::contracts::storage::namespace as ns;
    // The stamp retention is judged at, on every replica and replay.
    let now = clock_ms(s, TIMER_UNIX_MILLIS);
    let built = match op {
        NS_OP_BIND => {
            let req = ns::bind::parse_request(arg).ok_or(answer::INVALID)?;
            if req.kind == super::state::KIND_TOMBSTONE {
                return Err(answer::INVALID);
            }
            // A volume is bound and replaced only by a VOLUME record,
            // under its lease; this surface has neither.
            if req.kind == super::wire::KIND_VOLUME {
                return Err(answer::DENIED);
            }
            let key = key_now(s, syscalls, req.path, now)?;
            if key.volume {
                return Err(answer::DENIED);
            }
            if key.retained {
                return Err(answer::RETAINED);
            }
            let replace = req.flags & ns::bind::FLAG_REPLACE != 0;
            if key.locked || (key.live && !replace) {
                return Err(answer::EXISTS);
            }
            if s.parts[surface_part(s)].reserved(req.target, now) {
                return Err(answer::RETRY);
            }
            let meta = super::wire::BindMeta {
                stamp_ms: now,
                ..super::wire::BindMeta::NONE
            };
            let cond = if replace {
                super::wire::COND_ANY
            } else {
                super::wire::COND_ABSENT
            };
            let rev = key.rev.wrapping_add(1);
            super::wire::encode_bind(
                rec,
                &[],
                req.path,
                req.target,
                req.kind,
                rev,
                &meta,
                cond,
                0,
            )
        }
        NS_OP_DELETE => {
            let req = ns::delete::parse_request(arg).ok_or(answer::INVALID)?;
            let key = key_now(s, syscalls, req.path, now)?;
            if key.volume {
                return Err(answer::DENIED);
            }
            if key.retained {
                return Err(answer::RETAINED);
            }
            if !key.live || key.locked {
                return Err(answer::NOT_FOUND);
            }
            let rev = key.rev.wrapping_add(1);
            super::wire::encode_unbind(rec, &[], req.path, rev, now, super::wire::COND_ANY, 0)
        }
        _ => {
            let req = ns::rename::parse_request(arg).ok_or(answer::INVALID)?;
            let from = key_now(s, syscalls, req.src, now)?;
            if !from.live {
                return Err(answer::NOT_FOUND);
            }
            if from.volume {
                return Err(answer::DENIED);
            }
            let to = key_now(s, syscalls, req.dst, now)?;
            if from.retained || to.retained {
                return Err(answer::RETAINED);
            }
            if to.live {
                return Err(answer::EXISTS);
            }
            if from.locked {
                // A move is a delete as far as the old name is
                // concerned, so a lock stops it.
                return Err(answer::NOT_FOUND);
            }
            // Past the binding at the old name and any tombstone at the
            // new one.
            let rev = from.rev.max(to.rev).wrapping_add(1);
            super::wire::encode_rename(rec, &[], req.src, req.dst, rev, now)
        }
    };
    // Every field but the keys is this function's own, so what does not
    // encode is a key past its ceiling.
    built.map_err(|_| answer::INVALID)
}

/// Answer `BIND`, `DELETE` or `RENAME`: collect the decision on a write
/// taken earlier, or take this one. With neither a log nor a metadata
/// plane there is nothing to wait for, and it is decided here.
unsafe fn surface_write(s: &mut ModuleState, op: u32, a: &mut [u8]) -> i32 {
    use super::abi::fence::trailer;
    let Some(syscalls) = s.syscalls.as_ref() else {
        return answer::INVALID;
    };
    let (Some(module), Some(owner)) = (caller_module(s), caller_owner(s)) else {
        return answer::INVALID;
    };
    let Some(record) = trailer::record(a) else {
        return answer::INVALID;
    };
    for i in 0..NS_WRITE_SLOTS {
        let w = &s.writes[i];
        if w.state != W_FREE
            && w.orphan == 0
            && w.op == op
            && w.module == module
            && w.arg_len as usize == a.len()
            && w.arg.get(..record.len()) == Some(record)
        {
            return collect_write(s, i, a);
        }
    }
    // Refused before it is taken where it can be.
    let mut rec = [0u8; WRITE_ARG_BUF];
    if let Err(rc) = build_write(s, syscalls, op, a, &mut rec) {
        return rc;
    }
    if a.len() > WRITE_ARG_BUF {
        return answer::INVALID;
    }
    let Some(i) = (0..NS_WRITE_SLOTS).find(|&i| s.writes[i].state == W_FREE) else {
        return answer::RETRY;
    };
    s.writes_taken = s.writes_taken.wrapping_add(1);
    let (taken, since_ms) = (s.writes_taken, clock_ms(s, TIMER_MILLIS));
    let w = &mut s.writes[i];
    w.state = W_QUEUED;
    w.orphan = 0;
    w.fence_len = 0;
    w.op = op;
    w.rc = 0;
    w.taken = taken;
    w.since_ms = since_ms;
    w.owner = owner;
    w.module = module;
    w.arg_len = a.len() as u16;
    w.arg = [0u8; WRITE_ARG_BUF];
    copy_field(&mut w.arg, record);
    if s.replicated == 0 && s.wal_path_len == 0 && s.wal_file < 0 {
        let _ = start_write(s, syscalls, i);
    }
    collect_write(s, i, a)
}

/// The answer write `i` has for its caller, and its fence. A decision is
/// handed over once.
fn collect_write(s: &mut ModuleState, i: usize, a: &mut [u8]) -> i32 {
    let w = &mut s.writes[i];
    if w.state != W_DECIDED {
        return answer::IN_PROGRESS;
    }
    w.state = W_FREE;
    if w.rc == 0 {
        if let Some((f, _)) = w
            .fence
            .get(..w.fence_len as usize)
            .and_then(super::abi::fence::Fence::decode)
        {
            let _ = super::abi::fence::trailer::put(a, &f);
        }
    }
    w.rc
}

/// Decide write `i`: `rc`, under the fence achieved so far when it is 0.
unsafe fn finish_write(s: &mut ModuleState, i: usize, rc: i32) {
    let mut fence = [0u8; super::abi::fence::WIRE_MAX_LEN];
    let n = achieved_fence(s, surface_part(s))
        .encode(&mut fence)
        .unwrap_or(0);
    let now = clock_ms(s, TIMER_MILLIS);
    let Some(w) = s.writes.get_mut(i) else {
        return;
    };
    if w.orphan != 0 {
        w.state = W_FREE;
        return;
    }
    w.state = W_DECIDED;
    w.rc = rc;
    w.fence = fence;
    w.fence_len = n as u8;
    w.since_ms = now;
}

/// Decide write `i` by what its record's apply came to, or put it back
/// to be built again when another write overtook it.
unsafe fn settle_write(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    i: usize,
    result: Result<u8, ApplyFault>,
) {
    let fault = match result {
        Ok(_) => return finish_write(s, i, 0),
        Err(f) => f,
    };
    let rc = match fault {
        ApplyFault::Fenced => answer::DENIED,
        ApplyFault::Retained => answer::RETAINED,
        ApplyFault::Reserved => answer::RETRY,
        // What stands now says why, or that nothing does.
        _ => {
            let Some(w) = s.writes.get(i) else {
                return;
            };
            let arg = w.arg.get(..w.arg_len as usize).unwrap_or(&[]);
            let mut rec = [0u8; WRITE_ARG_BUF];
            match build_write(s, syscalls, w.op, arg, &mut rec) {
                Err(rc) if rc != answer::RETRY => rc,
                // Nothing refuses it but the arena, which is full with
                // nothing it may evict.
                Ok(_) if fault == ApplyFault::Rejected => answer::NO_MEMORY,
                _ => {
                    s.writes[i].state = W_QUEUED;
                    return;
                }
            }
        }
    };
    finish_write(s, i, rc);
}

/// Log, or propose, up to a step's share of the writes taken, oldest
/// first. Stops at one that must wait: those behind it wait too.
unsafe fn start_writes(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    for _ in 0..super::limits::OPS_PER_STEP {
        let mut next: Option<usize> = None;
        for i in 0..NS_WRITE_SLOTS {
            if s.writes[i].state == W_QUEUED
                && next.is_none_or(|n| s.writes[i].taken < s.writes[n].taken)
            {
                next = Some(i);
            }
        }
        match next {
            Some(i) if start_write(s, syscalls, i) => {}
            _ => return,
        }
    }
}

/// Take queued write `i` to the log or the metadata plane, and apply it
/// where the log took it at once. True when the next one may follow.
unsafe fn start_write(s: &mut ModuleState, syscalls: &super::SyscallTable, i: usize) -> bool {
    let mut rec = [0u8; WRITE_ARG_BUF];
    let w = &s.writes[i];
    let arg = w.arg.get(..w.arg_len as usize).unwrap_or(&[]);
    let n = match build_write(s, syscalls, w.op, arg, &mut rec) {
        Ok(n) => n,
        Err(rc) if rc == answer::RETRY => return false,
        Err(rc) => {
            finish_write(s, i, rc);
            return true;
        }
    };
    let record = rec.get(..n).unwrap_or(&[]);

    if s.replicated != 0 {
        s.write_corr = s.write_corr.wrapping_add(1) & !WRITE_CORR;
        let corr = s.write_corr | WRITE_CORR;
        if n > super::decision::MAX_INNER {
            finish_write(s, i, answer::INVALID);
            return true;
        }
        if !propose(s, syscalls, surface_part(s) as u16, corr, record) {
            return false;
        }
        let w = &mut s.writes[i];
        w.state = W_PROPOSED;
        w.corr = corr;
        w.rec_hash = super::hash::fnv1a64(record);
        return true;
    }

    // A log that was configured and is gone cannot back the write.
    if s.wal_file < 0 && s.wal_path_len > 0 {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        finish_write(s, i, answer::IO_FAILED);
        return true;
    }
    if s.wal_file >= 0 {
        return match stage_record(s, record, Some(i)) {
            Ok(()) => {
                s.writes[i].state = W_STAGED;
                s.writes_yield = 1;
                true
            }
            Err(_) if s.appender.staged() != 0 => false,
            Err(_) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                finish_write(s, i, answer::IO_FAILED);
                true
            }
        };
    }
    let result = apply_op(s, syscalls, record);
    if result == Err(ApplyFault::Pending) {
        // Nothing decided: it stays queued and is built again.
        return false;
    }
    if result.is_ok() {
        s.ops_applied = s.ops_applied.wrapping_add(1);
    } else {
        s.apply_errors = s.apply_errors.wrapping_add(1);
    }
    settle_write(s, syscalls, i, result);
    true
}

/// The write whose proposal carries `corr`, and the record hashing to
/// `rec` where the plane handed one back.
fn proposed_write(s: &ModuleState, corr: u32, rec: Option<u64>) -> Option<usize> {
    if corr & WRITE_CORR == 0 {
        return None;
    }
    (0..NS_WRITE_SLOTS).find(|&i| {
        let w = &s.writes[i];
        w.state == W_PROPOSED && w.corr == corr && rec.is_none_or(|h| h == w.rec_hash)
    })
}

/// Drop the answers nobody collected, and answer the writes nothing
/// decided: `RETRY` for one never logged or proposed, and `IO_FAILED` for
/// a proposal whose fate this router was not told. One in the log is the
/// device's to decide.
unsafe fn expire_writes(s: &mut ModuleState) {
    if s.writes.iter().all(|w| w.state == W_FREE) {
        return;
    }
    let now = clock_ms(s, TIMER_MILLIS);
    for i in 0..NS_WRITE_SLOTS {
        let w = &mut s.writes[i];
        if now.saturating_sub(w.since_ms) <= WRITE_HOLD_MS {
            continue;
        }
        match w.state {
            W_DECIDED => w.state = W_FREE,
            W_QUEUED => finish_write(s, i, answer::RETRY),
            W_PROPOSED => finish_write(s, i, answer::IO_FAILED),
            _ => {}
        }
    }
}

/// Answer one `storage.namespace` call.
///
/// # Safety
/// `state_ptr` must point at an initialized `ModuleState`; `arg` must
/// be valid for `arg_len` bytes and `data` for `data_len`, disjoint.
pub unsafe fn provider_dispatch_impl(
    state_ptr: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state_ptr.is_null() {
        return answer::INVALID;
    }
    let s = &mut *(state_ptr as *mut ModuleState);

    // An owner going away: its subscriptions and handles go now. Before
    // the boot gate — a release never waits for the store.
    if opcode == OWNER_RELEASED {
        if !arg.is_null() && arg_len >= OWNER_RELEASED_ARG_LEN {
            let mut owner = [0u8; 8];
            core::ptr::copy_nonoverlapping(arg as *const u8, owner.as_mut_ptr(), 8);
            owner_released(s, owner);
        }
        return 0;
    }

    // Before the boot is done the arena is not the log's state yet, so
    // every answer but the capability bitmap would be a guess. A refused
    // boot is a failure, not a wait, and not the refused open's own
    // answer either: a WAL open refused `NOT_FOUND` would read here as an
    // absent key.
    if s.boot != BOOT_READY && opcode != NS_OP_CAPS {
        return if s.boot == BOOT_FAILED {
            answer::IO_FAILED
        } else {
            answer::RETRY
        };
    }

    let a: &mut [u8] = if arg.is_null() || arg_len == 0 {
        &mut []
    } else {
        core::slice::from_raw_parts_mut(arg, arg_len)
    };
    let d: &mut [u8] = if data.is_null() || data_len == 0 {
        &mut []
    } else {
        core::slice::from_raw_parts_mut(data, data_len)
    };
    let free_before = free_writes(s);
    let rc = dispatch_op(s, handle, opcode, a, d);
    // A write through this surface rings its subscribers before the
    // call returns, so the wake is as prompt as the change.
    ring_changes(s);
    if let Some(sys) = s.syscalls.as_ref() {
        // A write taken here is logged or proposed by the step; a slot
        // freed here may be what a caller told `RETRY` waits for.
        let freed = free_writes(s) > free_before;
        if freed {
            s.notify_owed = 1;
        }
        if freed || s.writes.iter().any(|w| w.state == W_QUEUED) {
            dev_wake_self(sys);
        }
    }
    rc
}

/// Write slots free to take a write.
fn free_writes(s: &ModuleState) -> usize {
    s.writes.iter().filter(|w| w.state == W_FREE).count()
}

unsafe fn dispatch_op(
    s: &mut ModuleState,
    handle: i32,
    opcode: u32,
    a: &mut [u8],
    d: &mut [u8],
) -> i32 {
    if opcode == super::abi::fence::QUERY_OP {
        if a.len() < super::abi::fence::WIRE_MAX_LEN {
            return answer::INVALID;
        }
        return match achieved_fence(s, surface_part(s)).encode(a) {
            Some(n) => n as i32,
            None => answer::INVALID,
        };
    }

    // Until the state has caught up with the group's, what it holds may
    // have been replaced long since.
    if s.read_ready == 0
        && matches!(
            opcode,
            NS_OP_LOOKUP
                | NS_OP_STAT
                | NS_OP_LIST
                | NS_OP_CHANGES
                | NS_OP_BIND
                | NS_OP_DELETE
                | NS_OP_RENAME
        )
    {
        return answer::RETRY;
    }

    match opcode {
        NS_OP_CAPS => super::abi::kernel_abi::caps_word::answer(a, NS_CAPS),

        // `arg` is the path; answers an index onto the resolved entry.
        NS_OP_LOOKUP => {
            if a.is_empty() {
                return answer::INVALID;
            }
            match live_at(s, a) {
                Ok((rev, _)) => alloc_handle(s, a, rev),
                Err(rc) => rc,
            }
        }

        // `handle` is a LOOKUP handle; writes [kind][revision][target].
        NS_OP_STAT => {
            let idx = handle as usize;
            if handle < 0 || !ns_open_by_caller(s, idx) {
                return answer::INVALID;
            }
            let open = s.ns_open[idx];
            let path = &open.path[..(open.path_len as usize).min(open.path.len())];
            let rec = match live_at(s, path) {
                Ok((rev, rec)) if rev == open.revision => rec,
                // The view the handle pinned is gone. Re-LOOKUP is the
                // documented recovery; answering against a newer entry
                // would silently break the snapshot promise.
                Ok(_) => return answer::NOT_FOUND,
                Err(rc) => return rc,
            };
            // The size is the one the binding was written with: a BIND here
            // carries none, and reports 0. The tag is the binding's
            // revision and stamp, which no other binding of the name has.
            let mut etag = [0u8; 16];
            etag[..8].copy_from_slice(&rec.revision.to_le_bytes());
            etag[8..].copy_from_slice(&rec.stamp_ms.to_le_bytes());
            let mtime = rec.stamp_ms / 1000;
            match super::abi::contracts::storage::namespace::stat::encode(
                a, rec.size, mtime, rec.kind, &etag,
            ) {
                Some(n) => n as i32,
                None => answer::INVALID,
            }
        }

        // One opcode closes both handle kinds; the base tells them
        // apart, so a caller never has to say which it holds.
        NS_OP_CLOSE => {
            // The kernel closes a subscription handle for its minter
            // alone, so the record is freed whoever is on the provider
            // stack: a teardown closes it from another frame.
            if handle >= SUB_HANDLE_BASE {
                release_sub(s, (handle - SUB_HANDLE_BASE) as usize);
                return 0;
            }
            let idx = handle as usize;
            if handle < 0 || !ns_open_by_caller(s, idx) {
                return answer::INVALID;
            }
            s.ns_open[idx].in_use = 0;
            0
        }

        // `namespace::{bind, delete, rename}`: the record, then the fence
        // trailer. Logged or proposed like a channel write, so answered
        // `IN_PROGRESS` until that is done.
        NS_OP_BIND | NS_OP_DELETE | NS_OP_RENAME => surface_write(s, opcode, a),

        // `namespace::subscribe`. Answers the subscription's index; the
        // kernel then hands its doorbell (`BIND_DOORBELL`).
        NS_OP_SUBSCRIBE => ns_subscribe(s, a),

        super::abi::kernel_abi::doorbell::BIND_DOORBELL => sub_bind_doorbell(s, handle, a),

        // `namespace::changes`: one bounded page of what changed, into
        // `data`, its view fence into the trailer.
        NS_OP_CHANGES => ns_changes(s, handle, a, d),

        // List the keys under a prefix, one page per call.
        //
        // The contract's surface is ONE FLAT KEYSPACE: `LOOKUP` above
        // resolves through `live_at`, which looks in the empty
        // root, so that is the root listed here too. Naming a root is
        // the channel wire's job, and a caller that wants one uses
        // it. The prefix filters the PATH, which is the only thing
        // this state can filter on.
        //
        // `namespace::list`: the page into `data`, its view fence into
        // the trailer.
        NS_OP_LIST => {
            use super::abi::contracts::storage::handle::STORAGE_KEY_MAX;
            use super::abi::contracts::storage::namespace::list as nl;
            if s.syscalls.is_null() {
                return answer::INVALID;
            }
            let Some(req) = nl::parse_request(a) else {
                return answer::INVALID;
            };
            // Key-shaped: a cursor is a whole key under the prefix this
            // provider issued, and names are UTF-8.
            if !req.cursor.is_empty()
                && (!req.cursor.starts_with(req.prefix) || !super::hash::utf8_valid(req.cursor))
            {
                return answer::INVALID;
            }
            let mut w = nl::PageWriter::new(d);
            let mut last = [0u8; STORAGE_KEY_MAX];
            let mut last_len = 0usize;
            let mut overflow = false;
            let sys = &*s.syscalls;
            // The surface has no roots: its keys are the paths of the
            // empty root.
            let more = walk_ordered(s, sys, &[], req.prefix, req.cursor, |e| {
                if e.path.len() > STORAGE_KEY_MAX {
                    // Unlistable here: refusing beats a short page the
                    // caller believes complete.
                    overflow = true;
                    return false;
                }
                if !w.push(e.path, e.binding.kind) {
                    return false;
                }
                last[..e.path.len()].copy_from_slice(e.path);
                last_len = e.path.len();
                true
            });
            if overflow {
                return answer::OVERFLOW;
            }
            let more = match more {
                super::snapshot::SnapRead::Ready(more) => more,
                // Being fetched: the page is not answered, and asking
                // again with the same cursor yields it.
                super::snapshot::SnapRead::Pending => return answer::RETRY,
                super::snapshot::SnapRead::Failed => return answer::IO_FAILED,
            };
            if more && w.count() == 0 {
                // Not even one entry fits with its trailer.
                return answer::NO_MEMORY;
            }
            let cursor: &[u8] = if more { &last[..last_len] } else { &[] };
            let Some(n) = w.finish(cursor) else {
                return answer::NO_MEMORY;
            };
            write_view_fence_out(&[], s.bindings.change_seq(), a);
            n as i32
        }

        _ => answer::UNKNOWN_OP,
    }
}

/// `SUBSCRIBE`: a subscription whose doorbell rings whenever something
/// under the prefix changes. It is stamped with the caller's owner record
/// and module occupancy; the kernel wraps the index answered here in a
/// handle of the caller's alone and hands the doorbell next
/// (`sub_bind_doorbell`). A workload owner past its quota, or a full
/// table — each after its dead subscriptions are swept — is `NO_MEMORY`.
unsafe fn ns_subscribe(s: &mut ModuleState, a: &[u8]) -> i32 {
    use super::abi::contracts::storage::namespace::subscribe;
    let Some(req) = subscribe::parse(a) else {
        return answer::INVALID;
    };
    if req.prefix.len() > SUB_PREFIX_MAX.min(super::limits::MAX_PATH) {
        return answer::INVALID;
    }
    let (Some(owner), Some(module)) = (caller_owner(s), caller_module(s)) else {
        return answer::INVALID;
    };
    // A workload owner's quota; the system owner (slot 0) holds the
    // node's own controllers and is bounded by the table alone.
    let quota = if s.sub_quota == 0 {
        super::limits::NAMESPACE_SUB_QUOTA
    } else {
        s.sub_quota as usize
    };
    if (owner[0] != 0 || owner[1] != 0) && owned_subs(s, owner) >= quota {
        s.subs_refused = s.subs_refused.wrapping_add(1);
        return answer::NO_MEMORY;
    }
    let Some(i) = free_sub(s) else {
        s.subs_refused = s.subs_refused.wrapping_add(1);
        return answer::NO_MEMORY;
    };
    let n = req.prefix.len();
    let Some(r) = sub_mut(s, i) else {
        return answer::NO_MEMORY;
    };
    r.prefix[..n].copy_from_slice(req.prefix);
    r.prefix_len = n as u16;
    r.owner = owner;
    r.module = module;
    r.doorbell = -1;
    r.owed = u8::from(req.flags & subscribe::FLAG_RING_NOW != 0);
    r.deferred = 0;
    r.next_free = 0;
    r.in_use = 1;
    SUB_HANDLE_BASE + i as i32
}

/// `kernel::BIND_DOORBELL` for subscription `handle`: keep the doorbell,
/// and ring it at once when a ring is owed. Refused for anything but a
/// subscription of the caller's owner not yet bound.
unsafe fn sub_bind_doorbell(s: &mut ModuleState, handle: i32, a: &[u8]) -> i32 {
    use super::abi::kernel_abi::{answer::BAD_HANDLE, doorbell};
    let Some((d, _)) = doorbell::parse_bind(a) else {
        return answer::INVALID;
    };
    if handle < SUB_HANDLE_BASE {
        return BAD_HANDLE;
    }
    let i = (handle - SUB_HANDLE_BASE) as usize;
    if !sub_by_caller(s, i) {
        return BAD_HANDLE;
    }
    let owed = match sub_mut(s, i) {
        Some(r) if r.doorbell < 0 => {
            r.doorbell = d as i32;
            r.owed != 0
        }
        _ => return BAD_HANDLE,
    };
    if owed {
        ring_sub(s, i);
    }
    0
}

/// Provider-issued relist continuation: `[T_RELIST][pinned u64][cursor]`.
const T_RELIST: u8 = 1;

/// `CHANGES`: one bounded page of what changed under a prefix.
///
/// The token says where from: empty, a relist (every entry now, by
/// key, with its value); eight bytes, a bare revision `since`; else the
/// relist continuation this provider issued. The arena stamps every
/// mutation with its own change-stream position and holds one slot per
/// key, so a key's slot IS its newest change: a delta window is the
/// slots stamped inside it, read at the present, and versions collapse
/// by construction. A window the arena can no longer vouch for (below
/// the change horizon: a slot evicted, a tombstone compacted away) or
/// one past the head is LOST, never a short answer.
unsafe fn ns_changes(s: &mut ModuleState, handle: i32, a: &mut [u8], out: &mut [u8]) -> i32 {
    use super::abi::contracts::storage::namespace::changes;
    // The subscription this read serves: one of the caller's, or none
    // (`-1`). A read refused for now rings it again once the cause
    // clears.
    let sub = if handle < 0 {
        None
    } else if handle >= SUB_HANDLE_BASE && sub_by_caller(s, (handle - SUB_HANDLE_BASE) as usize) {
        Some((handle - SUB_HANDLE_BASE) as usize)
    } else {
        return super::abi::kernel_abi::answer::BAD_HANDLE;
    };
    let Some(req) = changes::parse_request(a) else {
        return answer::INVALID;
    };
    let mut prefix = [0u8; super::abi::contracts::storage::namespace::PATH_MAX];
    let plen = req.prefix.len();
    prefix[..plen].copy_from_slice(req.prefix);
    let head = s.bindings.change_seq();
    let rc = match req.token.len() {
        0 => relist_page(s, req.prefix, head, &[], out),
        changes::REVISION_TOKEN_LEN => {
            let since = changes::token_revision(req.token).unwrap_or(0);
            delta_page(s, req.prefix, since, out)
        }
        n if n >= 9 && req.token[0] == T_RELIST => {
            let mut p = [0u8; 8];
            p.copy_from_slice(&req.token[1..9]);
            relist_page(s, req.prefix, u64::from_le_bytes(p), &req.token[9..], out)
        }
        _ => answer::INVALID,
    };
    if rc == answer::RETRY {
        if let Some(r) = sub.and_then(|i| sub_mut(s, i)) {
            r.deferred = 1;
        }
        return answer::RETRY;
    }
    if rc >= 0 {
        write_view_fence_out(&prefix[..plen], head, a);
    }
    rc
}

/// Whether arena slot `slot` is a change in `(since, cut]` under the
/// prefix, in the surface's root.
fn in_window(slot: &super::state::BindingSlot, prefix: &[u8], since: u64, cut: u64) -> bool {
    slot.occupied
        && slot.path_len != 0
        && slot.root_len == 0
        && slot.change_rev > since
        && slot.change_rev <= cut
        && super::change_wire::under_prefix(slot.path(), prefix)
}

/// A slot's value on the change page: the bound target, or nothing for
/// a tombstone.
fn change_value(slot: &super::state::BindingSlot) -> &[u8] {
    if slot.kind == super::state::KIND_TOMBSTONE {
        &[]
    } else {
        slot.object_id()
    }
}

/// The record bytes of the changes in `(since, cut]` under the prefix;
/// `OVERFLOW` when one of their keys is longer than a record can name.
fn window_bytes(s: &ModuleState, prefix: &[u8], since: u64, cut: u64) -> Result<usize, i32> {
    use super::abi::contracts::storage::handle::STORAGE_KEY_MAX;
    use super::abi::contracts::storage::namespace::changes;
    let mut n = 0usize;
    for k in 0..s.bindings.capacity() {
        let Some(slot) = s.bindings.slot_ref(k) else {
            continue;
        };
        if !in_window(slot, prefix, since, cut) {
            continue;
        }
        if slot.path_len as usize > STORAGE_KEY_MAX {
            return Err(answer::OVERFLOW);
        }
        n += changes::RECORD_FIXED_LEN + slot.path_len as usize + change_value(slot).len();
    }
    Ok(n)
}

/// One page of the changes after `since`. The page is cut at a revision:
/// the highest `cut` whose window `(since, cut]` fits the caller's
/// buffer, found by bisection over the window's byte count (monotone in
/// `cut`). Every key changed inside it is reported at the present —
/// present, Modified with its value; tombstoned, Deleted — and none is
/// omitted. A key changed again past the cut carries that later
/// position and is left to the page that holds it, so no record's
/// `mod_rev` is ahead of the page's `safe_rev`. A non-final page's
/// token is the bare revision of its cut; the final one's, the head.
unsafe fn delta_page(s: &ModuleState, prefix: &[u8], since: u64, out: &mut [u8]) -> i32 {
    use super::abi::contracts::storage::namespace::changes;
    let head = s.bindings.change_seq();
    if since < s.bindings.change_horizon() || since > head {
        return changes::write_lost(out).map_or(answer::NO_MEMORY, |n| n as i32);
    }
    let budget = out.len().saturating_sub(
        changes::HEAD_LEN + changes::TRAILER_FIXED_LEN + changes::REVISION_TOKEN_LEN,
    );
    let Some(mut w) = changes::PageWriter::new(out, changes::REVISION_TOKEN_LEN) else {
        return answer::NO_MEMORY;
    };
    let total = match window_bytes(s, prefix, since, head) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let cut = if total <= budget {
        head
    } else {
        let (mut lo, mut hi) = (since, head);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            match window_bytes(s, prefix, since, mid) {
                Ok(n) if n <= budget => lo = mid,
                Ok(_) => hi = mid,
                Err(e) => return e,
            }
        }
        lo
    };
    if cut == since && total > 0 {
        // Not even the first change fits beside the trailer.
        return answer::NO_MEMORY;
    }
    for k in 0..s.bindings.capacity() {
        let Some(slot) = s.bindings.slot_ref(k) else {
            continue;
        };
        if !in_window(slot, prefix, since, cut) {
            continue;
        }
        let kind = if slot.kind == super::state::KIND_TOMBSTONE {
            changes::KIND_DELETED
        } else {
            changes::KIND_MODIFIED
        };
        if !w.push(slot.change_rev, kind, slot.path(), change_value(slot)) {
            return answer::NO_MEMORY;
        }
    }
    let more = cut < head;
    let rest = if more { cut } else { head };
    w.finish(more, rest, &changes::revision_token(rest))
        .map_or(answer::NO_MEMORY, |n| n as i32)
}

/// One page of a relist: every live entry under the prefix now — the
/// arena and the snapshot merged, exactly as `LIST` walks them — in key
/// order from just past `cursor`, Added with its value. `pinned` is the
/// head when the relist began: the revision the final page hands back,
/// so what changes while it pages is read again by the `CHANGES` that
/// follows it. A snapshot read being fetched is `RETRY`.
unsafe fn relist_page(
    s: &ModuleState,
    prefix: &[u8],
    pinned: u64,
    cursor: &[u8],
    out: &mut [u8],
) -> i32 {
    use super::abi::contracts::storage::handle::STORAGE_KEY_MAX;
    use super::abi::contracts::storage::namespace::changes;
    /// The longest cursor a relist token names.
    const CURSOR_MAX: usize = if super::limits::MAX_PATH < STORAGE_KEY_MAX {
        super::limits::MAX_PATH
    } else {
        STORAGE_KEY_MAX
    };
    if !cursor.is_empty() && (cursor.len() > CURSOR_MAX || !cursor.starts_with(prefix)) {
        return answer::INVALID;
    }
    if s.syscalls.is_null() {
        return answer::INVALID;
    }
    // The trailer is kept for the longest token a page can end on: a
    // continuation naming its last key.
    let Some(mut w) = changes::PageWriter::new(out, 9 + CURSOR_MAX) else {
        return answer::NO_MEMORY;
    };
    let mut last = [0u8; CURSOR_MAX];
    let mut last_len = 0usize;
    let mut overflow = false;
    let sys = &*s.syscalls;
    let walked = walk_ordered(s, sys, &[], prefix, cursor, |e| {
        if e.path.len() > CURSOR_MAX {
            // Unlistable here: refusing beats a short relist the caller
            // believes complete.
            overflow = true;
            return false;
        }
        if !w.push(
            e.change_rev,
            changes::KIND_ADDED,
            e.path,
            e.binding.object_id,
        ) {
            return false;
        }
        last[..e.path.len()].copy_from_slice(e.path);
        last_len = e.path.len();
        true
    });
    if overflow {
        return answer::OVERFLOW;
    }
    let more = match walked {
        super::snapshot::SnapRead::Ready(more) => more,
        super::snapshot::SnapRead::Pending => return answer::RETRY,
        super::snapshot::SnapRead::Failed => return answer::IO_FAILED,
    };
    if more && w.count() == 0 {
        return answer::NO_MEMORY;
    }
    let done = if more {
        let mut t = [0u8; 9 + CURSOR_MAX];
        t[0] = T_RELIST;
        t[1..9].copy_from_slice(&pinned.to_le_bytes());
        t[9..9 + last_len].copy_from_slice(&last[..last_len]);
        // Nothing is delivered whole until the relist ends.
        w.finish(true, 0, &t[..9 + last_len])
    } else {
        w.finish(false, pinned, &changes::revision_token(pinned))
    };
    done.map_or(answer::NO_MEMORY, |n| n as i32)
}
