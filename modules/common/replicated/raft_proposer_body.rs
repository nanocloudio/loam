// Shared step-body implementation for `raft_metadata_client`.
//
// Acts as the proposer-side adapter between the public-surface
// PICs (`namespace_router`, `object_index`) and a Clustor replica group. Two modes:
//
//   MODE_SINGLE_REPLICA (default; a single device with no Clustor
//      peer): every Propose is durably logged, then echoed back as a
//      Committed event whose proof claims one voter. Producers see the
//      same byte shape a replica group gives them.
//
//   MODE_REPLICATED: each Propose is durably logged, then forwarded to
//      `clustor_requests`. What arrives on `clustor_commits` is the
//      GROUP's stream: every node's commits and the snapshot records
//      between them. All of it goes on to `metadata_results`, in order
//      and unchanged, because the consumer's state is the group's only
//      if it applies everything the group committed. The one thing
//      added is the mark on a commit that answers this node's own
//      proposal.
//
// Nothing here is ever dropped for want of room: a record owed to
// `metadata_results` holds the stream behind it.
//
// Durability: every Propose lands in the proposer's own WAL
// before it leaves the PIC. After a restart, replay re-emits
// each logged Propose to the downstream commit path so the
// producer doesn't have to retry.

use fluxor_rt::StepReturn;

use fluxor_abi::answer;

use super::wake::{self, Wake};

/// The largest `Propose`.
const READ_BUF: usize = super::wire::PROPOSE_HDR + super::wire::MAX_INNER;
/// Reassembly capacity for `metadata_ops`. Holds one maximal record
/// plus a read's worth of the next, so a record that straddles reads
/// always has somewhere to land.
const OPS_ASM: usize = READ_BUF * 2;

pub const MODE_SINGLE_REPLICA: u8 = 0;
pub const MODE_REPLICATED: u8 = 1;
/// Re-forward a pending proposal if its commit hasn't round-tripped
/// within this many milliseconds: past an election and a group commit.
pub const FORWARD_RETRY_MS: u32 = 1_000;

/// How soon a refused draw of the boot nonce is asked again: the
/// platform's entropy is not ready yet.
const NONCE_RETRY_MS: u32 = 10;

/// The most partitions one proposer writes to: as many as a replica
/// group's one `consensus` hosts.
pub const MAX_PARTITIONS: usize = 64;

/// The bytes a boot record carries, drawn afresh at every start, so a
/// node never takes an earlier start's commit for its own.
pub const BOOT_NONCE: usize = 16;

/// The longest record owed to `metadata_results`.
const RESULT_MAX: usize = if super::wire::COMMITTED_HDR + super::wire::MAX_INNER
    > super::wire::SNAP_PIECE_HDR + super::wire::SNAP_PIECE_MAX
{
    super::wire::COMMITTED_HDR + super::wire::MAX_INNER
} else {
    super::wire::SNAP_PIECE_HDR + super::wire::SNAP_PIECE_MAX
};

/// A partition's boot record, from this start of this node.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct BootEntry {
    /// `BOOT_REC_*`.
    pub state: u8,
    /// When it was forwarded (`wake::now_ms`).
    pub sent_ms: u32,
    pub correlation_id: u32,
}

/// Not yet proposed.
pub const BOOT_REC_OWED: u8 = 0;
/// Forwarded, its commit not seen.
pub const BOOT_REC_SENT: u8 = 1;
/// Committed and passed on.
pub const BOOT_REC_DONE: u8 = 2;

/// Inline WAL-path buffer size: the register's `WAL_PATH_BUF`.
pub const WAL_PATH_BUF: usize = super::limits::WAL_PATH_BUF;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct PendingEntry {
    pub in_use: u8,
    pub plane: u8,
    /// The partition its producer chose.
    pub partition: u16,
    /// It came from the WAL at boot, not from a producer since.
    pub replayed: u8,
    /// The order proposals were taken in, which is the order they leave
    /// in. The table's slots are reused, so their order says nothing.
    pub seq: u32,
    /// Replicated mode: set once the proposal has been forwarded to
    /// the Clustor channel; cleared again by the catch-up if no commit
    /// arrives within FORWARD_RETRY_MS (proposals sent before the
    /// group elects a leader are consumed and lost — at-least-once
    /// delivery is required, and consumers make duplicates idempotent
    /// via revision-gated upserts). Replayed WAL entries start at 0.
    pub forwarded: u8,
    /// When it was forwarded (`wake::now_ms`; see `forwarded`).
    pub forwarded_ms: u32,
    pub correlation_id: u32,
    /// The correlation id the producer chose, carried alongside the
    /// node-scoped `correlation_id` this proposer assigns. The
    /// node-scoped id addresses the Clustor round trip; this one
    /// addresses the producer, and every record emitted on
    /// `metadata_results` carries it. Without it a producer holding
    /// more than one operation in flight cannot tell which result
    /// belongs to which request.
    pub origin_correlation_id: u32,
    pub inner_len: u16,
    // Inner payload, sized to the wire-format cap. The pending
    // table is large; `ModuleState` is zero-initialized via
    // `core::ptr::write_bytes` in `init_state` so we don't need
    // Default-derives that std refuses for arrays > 32.
    pub inner: [u8; super::wire::MAX_INNER],
}

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    pub ops_in_chan: i32,      // metadata_ops (from public PICs)
    pub clustor_out_chan: i32, // clustor_requests (to Clustor PIC; -1 in single-replica)
    pub results_out_chan: i32, // metadata_results (downstream consumers)
    pub clustor_in_chan: i32,  // commits from Clustor PIC (-1 in single-replica)
    pub wal_file: i32,
    pub append_scratch: [u8; super::wal::APPEND_SCRATCH],
    pub wal_path: [u8; WAL_PATH_BUF],
    pub wal_path_len: u16,
    pub mode: u8,
    /// How many partitions the group hosts.
    pub partitions: u16,
    /// Number of WAL-replayed proposals whose commit hasn't
    /// round-tripped yet. When this reaches 0 (immediately on a fresh
    /// boot), one boot record is proposed per partition. Its commit is
    /// what tells read surfaces that their state has caught up.
    pub replay_outstanding: u32,
    /// `nonce` holds this start's bytes.
    pub nonce_drawn: u8,
    /// The last answer drawing them gave.
    pub nonce_rc: i32,
    pub nonce: [u8; BOOT_NONCE],
    pub boot_records: [BootEntry; MAX_PARTITIONS],
    /// One-shot: the WAL has been rotated this boot (see the rotation
    /// block in module_step). The proposer WAL is a delivery buffer —
    /// every replayed record has committed downstream by rotation time,
    /// so the history is dead weight that would replay through Raft
    /// again next boot (observed: 4-minute boots at ~260 records).
    pub wal_rotated: u8,
    /// A `wal_path` was configured but could not be opened. The
    /// proposer still instantiates — a module that refuses to start is
    /// simply absent, and absence is the least diagnosable failure
    /// there is — but it refuses every proposal instead of accepting
    /// them without a durable backing, which would be worse than not
    /// starting at all.
    pub wal_unavailable: u8,
    /// The provider's return code from the last WAL open attempt. The
    /// code is what distinguishes "no such path" from "the provider
    /// refused the name" from "the device errored", and none of those
    /// are guessable from the outside. `RETRY` (-11) while the open is
    /// still undecided, so the heartbeat tells a slow device from a
    /// refusal.
    pub wal_open_rc: i32,
    /// Where the WAL's boot stands (`BOOT_*`). No `fs` call waits on the
    /// device, so opening the WAL (create + name fence) and replaying it
    /// may each take the provider several steps; the module's steps
    /// drive them, and no proposal is read until they are done.
    pub boot: u8,
    /// The WAL's open, resumed across steps.
    pub opener: super::wal::WalOpener,
    /// The WAL's replay into the pending table, resumed across steps.
    /// Its partial record lives in the appender's idle frame buffer,
    /// which no append needs until boot is done.
    pub replay: super::wal::WalReplay,
    /// The repair of a tail the last run left torn, between the replay
    /// and the first proposal.
    pub tail: super::wal::WalTail,
    /// Replayed records that did not decode or found no pending slot.
    pub replay_errors: u32,
    /// The WAL's rotation (see `wal_rotated`), resumed across steps.
    /// While it is busy nothing is appended: the rename discards the
    /// old file, and a proposal logged to it meanwhile would be lost
    /// with it.
    pub rotator: super::wal::WalRotator,
    /// Resumable WAL append. Owns the staged frame, so a device that
    /// answers `answer::RETRY` costs a later step rather than a refused
    /// proposal.
    pub appender: super::wal::WalAppender,
    /// The Propose still owed to the Clustor channel. A channel may
    /// accept only part of a write; abandoning the remainder and
    /// re-encoding the whole record on a later retry leaves a
    /// truncated prefix on the wire, and the bridge's frame splitter
    /// then parses across the seam — corrupting the NEXT record rather
    /// than the one that was cut. The remainder is resumed instead.
    pub forward_out: super::reply_out::ReplyOut<{ super::wal::APPEND_SCRATCH }>,
    /// The record owed to `metadata_results`. While one is, nothing
    /// that would produce another is taken.
    pub results_out: super::reply_out::ReplyOut<RESULT_MAX>,
    /// A Propose has left `metadata_ops` and is staged for durability.
    /// It is not reserved, forwarded, or aborted until the append
    /// resolves, and no other proposal is consumed meanwhile.
    pub wal_staged: u8,
    /// Reassembly for the `clustor_commits` byte stream (records
    /// coalesce across reads; same discipline as every other stream).
    pub cin_asm: [u8; 8192],
    pub cin_asm_len: usize,
    /// Reassembly for the `metadata_ops` byte stream. Producers batch,
    /// so one read routinely returns several Propose records and may
    /// end mid-record; both are the stream behaving normally.
    pub ops_asm: [u8; OPS_ASM],
    pub ops_asm_len: usize,
    pub next_correlation_id: u32,
    pub next_seq: u32,
    /// Node id stamped into the high byte of every assigned
    /// correlation id. Proposals from different nodes in a
    /// replica group land in disjoint correlation spaces, so a
    /// committed entry is attributable to exactly one proposer —
    /// without this, every node's proposer can match a foreign
    /// commit whose (local-counter) id collides with its own.
    pub self_id: u8,
    pub next_epoch: u64,
    /// When the next heartbeat line is due (`wake::now_ms`).
    pub beat_at_ms: u32,
    pub proposed: u32,
    pub committed: u32,
    pub aborted: u32,
    pub apply_errors: u32,
    pub pending: [PendingEntry; super::limits::PROPOSER_PENDING],
}

/// No WAL boot in progress: one is done (or failed, which
/// `wal_unavailable` then records), or none is configured.
pub const BOOT_READY: u8 = 0;
/// The WAL is being opened (created on first boot, its name fenced).
pub const BOOT_OPEN: u8 = 1;
/// The WAL is open and being replayed into the pending table.
pub const BOOT_REPLAY: u8 = 2;
/// Replayed; a torn tail is being cut off before anything is appended.
pub const BOOT_TAIL: u8 = 3;

/// Replayed records handed to the pending table per step. Bounds a boot
/// step's work; a long log spans more steps rather than one long one.
const WAL_REPLAY_PER_STEP: u32 = 64;

/// Channel-only init (no WAL, no Clustor commits channel). The
/// PIC mod.rs is responsible for wiring `mode`, `wal_path`, and
/// `clustor_in_chan` after this returns; if they're left at
/// defaults the proposer runs in single-replica mode against a
/// volatile WAL (Committed events still emit; durability is lost
/// across restart).
///
/// # Safety
/// `state_ptr` is null or points to `state_size` writable bytes that outlive the module, and
/// `syscalls` is null or points to the runtime's syscall table, live for the module's whole life.
pub unsafe fn module_new_impl(
    ops_in_chan: i32,
    results_out_chan: i32,
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    init_state(
        ops_in_chan,
        -1,
        results_out_chan,
        -1,
        state_ptr,
        state_size,
        syscalls,
    )
}

/// Full init with explicit Clustor channels (call from mod.rs
/// after looking up the upstream/downstream channel handles).
///
/// # Safety
/// `state_ptr` is null or points to `state_size` writable bytes that outlive the module, and
/// `syscalls` is null or points to the runtime's syscall table, live for the module's whole life.
pub unsafe fn module_new_full_impl(
    ops_in_chan: i32,
    clustor_out_chan: i32,
    results_out_chan: i32,
    clustor_in_chan: i32,
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    init_state(
        ops_in_chan,
        clustor_out_chan,
        results_out_chan,
        clustor_in_chan,
        state_ptr,
        state_size,
        syscalls,
    )
}

unsafe fn init_state(
    ops_in_chan: i32,
    clustor_out_chan: i32,
    results_out_chan: i32,
    clustor_in_chan: i32,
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
    // Zero the whole state — `pending` is large and we need every
    // slot's `in_use` byte to start at 0.
    core::ptr::write_bytes(state_ptr, 0u8, state_size);
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.ops_in_chan = ops_in_chan;
    s.clustor_out_chan = clustor_out_chan;
    s.results_out_chan = results_out_chan;
    s.clustor_in_chan = clustor_in_chan;
    s.wal_file = -1;
    s.wal_staged = 0;
    core::ptr::write_bytes(
        core::ptr::addr_of_mut!(s.appender) as *mut u8,
        0,
        core::mem::size_of::<super::wal::WalAppender>(),
    );
    s.mode = MODE_SINGLE_REPLICA;
    s.next_correlation_id = 1;
    s.next_epoch = 1;
    // Channel-only boots (no WAL) have nothing to replay: the boot
    // records go out on the first step.
    s.partitions = 1;
    s.replay_outstanding = 0;
    s.wal_rotated = 0;
    // Zeroed (above) is a valid idle opener, unstarted replay and idle
    // rotator; a channel-only boot has nothing to open.
    s.boot = BOOT_READY;
    s.cin_asm_len = 0;
    s.ops_asm_len = 0;
    0
}

/// Arm the boot of the WAL named in `wal_path` (decoded from params);
/// a proposer with no `wal_path` runs against no log and boots at once.
/// Nothing is opened here: the open and the replay run from
/// `module_step_impl`, which reads no proposal until both are done.
///
/// # Safety
/// `state_ptr` is null or points to the `ModuleState` a `module_new_*` call initialised, whose
/// syscall table is still live.
pub unsafe fn begin_wal_boot_from_state(state_ptr: *mut u8) -> i32 {
    if state_ptr.is_null() {
        return -1;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    let len = s.wal_path_len as usize;
    if len == 0 || len > WAL_PATH_BUF {
        return 0;
    }
    if let Some(sys) = s.syscalls.as_ref() {
        // A boot re-armed mid-open must not leak the descriptor the
        // abandoned open holds.
        s.opener.abandon(sys);
        s.tail.abandon(sys);
    }
    s.wal_file = -1;
    s.wal_unavailable = 0;
    s.wal_open_rc = answer::RETRY;
    // The appender's tail knowledge belongs to the previous file.
    s.appender.reset();
    s.wal_staged = 0;
    s.replay.reset();
    s.replay_errors = 0;
    s.boot = BOOT_OPEN;
    0
}

/// Record `wal_path` as this proposer's WAL and arm its boot; see
/// `begin_wal_boot_from_state`. A path that does not fit is refused now,
/// since no later step could open it.
///
/// # Safety
/// `state_ptr` is null or points to the `ModuleState` a `module_new_*` call initialised.
pub unsafe fn begin_wal_boot(state_ptr: *mut u8, wal_path: &[u8]) -> i32 {
    if state_ptr.is_null() {
        return -1;
    }
    if wal_path.is_empty() || wal_path.len() > WAL_PATH_BUF {
        return answer::INVALID;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    for (d, b) in s.wal_path.iter_mut().zip(wal_path.iter()) {
        *d = *b;
    }
    s.wal_path_len = wal_path.len() as u16;
    begin_wal_boot_from_state(state_ptr)
}

/// A WAL that would not open, or could not be read back, leaves this
/// proposer without a durable backing. It still steps — a module that
/// refuses to start is simply absent, which is the least diagnosable
/// failure there is — but `wal_unavailable` refuses every proposal, and
/// `wal_open_rc` carries the provider's code to the heartbeat.
fn wal_failed(s: &mut ModuleState, rc: i32) {
    s.wal_file = -1;
    s.wal_unavailable = 1;
    s.wal_open_rc = rc;
    s.boot = BOOT_READY;
}

/// Drive the WAL's open and replay one step further. True once the
/// proposer may take proposals: the WAL is open and replayed, none is
/// configured, or the boot failed (proposals are then refused, not
/// held).
unsafe fn boot(state_ptr: *mut u8, sys: &super::SyscallTable) -> bool {
    let s = &mut *(state_ptr as *mut ModuleState);
    if s.boot == BOOT_OPEN {
        let len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
        // The same bytes on every poll: an undecided open is collected
        // only by re-asking the byte-identical request.
        let path = core::slice::from_raw_parts(s.wal_path.as_ptr(), len);
        match s.opener.poll(sys, path, true) {
            // The provider has not finished — on a profile where the
            // filesystem sits over a real device, creating a file and
            // fencing its name need I/O that does not fit in one step.
            super::wal::OpenPoll::Pending => return false,
            super::wal::OpenPoll::Ready(file) => {
                s.wal_file = file;
                s.wal_open_rc = 0;
                s.replay.reset();
                s.replay_errors = 0;
                s.boot = BOOT_REPLAY;
            }
            super::wal::OpenPoll::Failed(e) => {
                let rc = match e {
                    super::wal::WalOpenError::NotFound => answer::NO_DEVICE,
                    super::wal::WalOpenError::OpenFailed(rc) => rc,
                    // No durable name for the log: READ_ONLY, because the
                    // artefact cannot be published on this provider and
                    // retrying will not change that.
                    super::wal::WalOpenError::NameUnfenceable => answer::READ_ONLY,
                };
                wal_failed(s, rc);
                return true;
            }
        }
    }
    if s.boot == BOOT_REPLAY {
        // Replay every Propose record back into the pending table so a
        // restart-after-crash retries downstream emission for any
        // proposal that didn't make it to its consumer.
        let file = s.wal_file;
        // The idle frame outlives the step, as a replay's buffer must;
        // the callback reaches the rest of the state through the
        // pointer, never the appender.
        let scratch: &mut [u8] = &mut *(s.appender.idle_buffer() as *mut [u8]);
        let replay: &mut super::wal::WalReplay = &mut *(&mut s.replay as *mut _);
        let polled = replay.poll(sys, file, scratch, WAL_REPLAY_PER_STEP, |payload| {
            let s_cb = &mut *(state_ptr as *mut ModuleState);
            if let Ok(p) = super::wire::decode_propose(payload) {
                // The WAL holds the Propose verbatim, so a replayed entry
                // still carries the correlation id its producer chose and
                // its eventual result stays addressable.
                if reserve_pending(s_cb, &p, true).is_err() {
                    s_cb.replay_errors = s_cb.replay_errors.wrapping_add(1);
                }
            } else {
                s_cb.replay_errors = s_cb.replay_errors.wrapping_add(1);
            }
            true
        });
        let s = &mut *(state_ptr as *mut ModuleState);
        match polled {
            super::wal::ReplayPoll::Pending => return false,
            super::wal::ReplayPoll::Done(_) => {
                // Pending entries now hold the replayed proposals; the
                // first few steps will drain them downstream.
                s.apply_errors = s.replay_errors;
                s.boot = BOOT_TAIL;
            }
            // A log that could not be read back may hold proposals the
            // table lacks, so it is no log to propose against. What did
            // replay is still real and still drains downstream.
            super::wal::ReplayPoll::Failed(e) => {
                let rc = match e {
                    super::wal::WalReplayError::SeekFailed(rc)
                    | super::wal::WalReplayError::ReadFailed(rc)
                    | super::wal::WalReplayError::StatFailed(rc) => rc,
                };
                let _ = super::wal::wal_close(sys, file);
                s.apply_errors = s.replay_errors;
                wal_failed(s, rc);
            }
        }
        // Everything in the pending table right now came from replay.
        let mut n: u32 = 0;
        for slot in s.pending.iter() {
            if slot.in_use != 0 {
                n += 1;
            }
        }
        s.replay_outstanding = n;
    }
    if s.boot == BOOT_TAIL {
        let len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
        let path = core::slice::from_raw_parts(s.wal_path.as_ptr(), len);
        match s.tail.poll(sys, s.wal_file, path, s.replay.end()) {
            super::wal::TailPoll::Pending => return false,
            super::wal::TailPoll::Ready(file) => {
                s.wal_file = file;
                s.boot = BOOT_READY;
            }
            // What replayed is real and still drains downstream.
            super::wal::TailPoll::Failed(rc) => wal_failed(s, rc),
        }
    }
    true
}

/// Drive the WAL's rotation one step further, starting one when idle.
unsafe fn poll_rotation(s: &mut ModuleState, sys: &super::SyscallTable) {
    let len = (s.wal_path_len as usize).min(WAL_PATH_BUF);
    // The same path on every poll of one rotation.
    let path = core::slice::from_raw_parts(s.wal_path.as_ptr(), len);
    match s.rotator.rotate(sys, s.wal_file, path) {
        // Undecided: intake stays gated on `rotator.busy()`.
        super::wal::RotateOutcome::Pending => {}
        super::wal::RotateOutcome::Rotated(file) => {
            s.wal_file = file;
            // Fresh, empty file: the appender's tail knowledge belongs
            // to the rotated-away file.
            s.appender.reset();
            s.wal_rotated = 1;
        }
        // Left intact, and still the right log to propose against — the
        // next boot just replays more of it.
        super::wal::RotateOutcome::Skipped => {
            s.wal_rotated = 1;
        }
        super::wal::RotateOutcome::Lost => {
            // Replaced but not reopenable, so there is no log to propose
            // against. Refusing is the honest answer: `wal_unavailable`
            // gates intake until a later open succeeds. Marked rotated so
            // the attempt does not thrash.
            s.appender.reset();
            s.wal_rotated = 1;
            wal_failed(s, answer::IO_FAILED);
        }
    }
}

/// The next node-scoped correlation id: `self_id` in the high byte, a
/// 24-bit local counter below it (wraps past zero).
fn take_id(s: &mut ModuleState) -> u32 {
    let id = ((s.self_id as u32) << 24) | (s.next_correlation_id & 0x00FF_FFFF);
    s.next_correlation_id = s.next_correlation_id.wrapping_add(1) & 0x00FF_FFFF;
    if s.next_correlation_id == 0 {
        s.next_correlation_id = 1;
    }
    id
}

/// Reserve a pending slot, copy the inner bytes, and assign a
/// fresh correlation id.
unsafe fn reserve_pending(
    s: &mut ModuleState,
    p: &super::wire::DecodedPropose<'_>,
    replayed: bool,
) -> Result<(), ()> {
    if p.inner.len() > super::wire::MAX_INNER {
        return Err(());
    }
    for i in 0..super::limits::PROPOSER_PENDING {
        if s.pending[i].in_use != 0 {
            continue;
        }
        let id = take_id(s);
        let seq = s.next_seq;
        s.next_seq = seq.wrapping_add(1);
        let slot = &mut s.pending[i];
        slot.in_use = 1;
        slot.plane = p.plane;
        slot.partition = p.partition;
        slot.replayed = replayed as u8;
        slot.seq = seq;
        slot.forwarded = 0;
        slot.forwarded_ms = 0;
        slot.origin_correlation_id = p.correlation_id;
        slot.correlation_id = id;
        slot.inner_len = p.inner.len() as u16;
        core::ptr::copy_nonoverlapping(p.inner.as_ptr(), slot.inner.as_mut_ptr(), p.inner.len());
        return Ok(());
    }
    Err(())
}

/// Free the pending entry at `at`: its proposal is decided.
fn free_pending(s: &mut ModuleState, at: usize) {
    let slot = &mut s.pending[at];
    slot.in_use = 0;
    slot.inner_len = 0;
    if slot.replayed != 0 {
        s.replay_outstanding = s.replay_outstanding.saturating_sub(1);
    }
}

/// Offer what is owed to `metadata_results`. False while any is: the
/// caller then takes nothing that would produce another record.
unsafe fn flush_results(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    s.results_out.flush(sys.channel_write, s.results_out_chan)
}

/// Tell the producer its proposal did not enter the plane, addressed by
/// the correlation id the producer chose.
///
/// A refusal that is only counted is indistinguishable from one still in
/// flight: the producer waits out its own timeout and, under sustained
/// offered load, keeps offering into a plane that is already refusing.
/// Every path that declines a proposal emits this, with nothing else
/// owed (`flush_results`).
fn emit_aborted_for(s: &mut ModuleState, origin_correlation_id: u32) {
    let mut rec = [0u8; 8];
    if let Ok(n) = super::wire::encode_aborted(&mut rec, origin_correlation_id) {
        if !s.results_out.stage(&rec[..n]) {
            s.apply_errors = s.apply_errors.wrapping_add(1);
        }
    }
    s.aborted = s.aborted.wrapping_add(1);
}

/// How many proposals the plane is currently carrying unresolved.
/// The shim reports this: in-flight that stays bounded under load is
/// backpressure working, and in-flight that climbs is a leak.
///
/// # Safety
/// `state_ptr` is null or points to the `ModuleState` a `module_new_*` call initialised.
pub unsafe fn in_flight(state_ptr: *const u8) -> u32 {
    if state_ptr.is_null() {
        return 0;
    }
    let s = &*(state_ptr as *const ModuleState);
    let mut n = 0u32;
    for slot in s.pending.iter() {
        if slot.in_use != 0 {
            n += 1;
        }
    }
    n
}

/// How many partitions are still waiting for this start's boot record to
/// commit.
pub fn boots_outstanding(s: &ModuleState) -> u32 {
    let partitions = (s.partitions as usize).min(MAX_PARTITIONS);
    let mut n = 0u32;
    for b in s.boot_records.iter().take(partitions) {
        if b.state != BOOT_REC_DONE {
            n += 1;
        }
    }
    n
}

/// The pending entry the group knows by `correlation_id`.
fn find_pending(s: &ModuleState, correlation_id: u32) -> Option<usize> {
    let mut i = 0usize;
    while i < super::limits::PROPOSER_PENDING {
        if s.pending[i].in_use != 0 && s.pending[i].correlation_id == correlation_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The proof a single-replica commit can honestly carry.
///
/// There is no group here, so there is nothing to prove: quorum is
/// one voter, and the witness stays zero because a commitment to an
/// agreement that never happened would be a fiction a consumer would
/// read as replication. `CommitProof::is_replicated` is false for
/// this shape, so downstream reports `LocalDurable` — which is what
/// a durably-logged write on one device actually achieved.
///
/// `source` still names this node's log, so two nodes' fences never
/// compare as ordered, and `index` still advances, so a consumer can
/// tell a later commit from an earlier one on the same log.
fn local_proof(s: &ModuleState, index: u64) -> super::wire::CommitProof {
    super::wire::CommitProof {
        source: local_source(s),
        term: 0,
        index,
        quorum: 1,
        witness: [0u8; 32],
    }
}

/// This node's log identity.
///
/// Built from the WAL path and `self_id` — the two things that
/// already distinguish one proposer from another — so two nodes'
/// commits never compare as ordered. Recomputed rather than cached
/// because both inputs are set during init and a cached copy would
/// depend on the order they arrive in.
fn local_source(s: &ModuleState) -> [u8; 16] {
    let len = s.wal_path_len as usize;
    let path = &s.wal_path[..len.min(WAL_PATH_BUF)];
    let a = super::hash::fnv1a64(path);
    let mut seed = [0u8; 1];
    seed[0] = s.self_id;
    let b = super::hash::fnv1a64(&seed) ^ a.rotate_left(17);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    out
}

/// Single-replica: commit the pending entry at `at` here and now, as the
/// next entry of this node's own log. Call with nothing owed to
/// `metadata_results`.
unsafe fn commit_locally(s: &mut ModuleState, sys: &super::SyscallTable, at: usize) {
    let index = s.next_epoch;
    s.next_epoch = index.wrapping_add(1);
    let proof = local_proof(s, index);
    let mut rec = [0u8; RESULT_MAX];
    let slot = &s.pending[at];
    let head = super::wire::CommitHead {
        plane: slot.plane,
        partition: slot.partition,
        flags: super::wire::COMMIT_OWN,
        id: slot.correlation_id,
        correlation_id: slot.origin_correlation_id,
    };
    let len = (slot.inner_len as usize).min(super::wire::MAX_INNER);
    match super::wire::encode_committed(&mut rec, &head, &proof, &slot.inner[..len]) {
        Ok(n) if s.results_out.stage(&rec[..n]) => {
            s.committed = s.committed.wrapping_add(1);
        }
        _ => s.apply_errors = s.apply_errors.wrapping_add(1),
    }
    free_pending(s, at);
    let _ = flush_results(s, sys);
}

/// Send one proposal of this node's to the group. False while the
/// channel has not taken it.
unsafe fn forward(
    s: &mut ModuleState,
    sys: &super::SyscallTable,
    plane: u8,
    partition: u16,
    id: u32,
    inner: *const [u8],
) -> bool {
    if s.clustor_out_chan < 0 {
        return false;
    }
    // `inner` lies in the state this module steps alone, and
    // `append_scratch` beside it, never over it.
    let scratch: &mut [u8] = &mut *(&mut s.append_scratch as *mut [u8]);
    let Ok(n) = super::wire::encode_propose(scratch, plane, partition, id, &*inner) else {
        return false;
    };
    if !s.forward_out.stage(&scratch[..n]) {
        return false;
    }
    // Staged is sent: what the channel has not taken is resumed, and
    // nothing overtakes it.
    let _ = s.forward_out.flush(sys.channel_write, s.clustor_out_chan);
    true
}

/// Move the pending table on, oldest proposal first: to the group, or,
/// with no group, straight to its commit. Bounded by the step budget: a
/// full budget with more to send, and each resend deadline, go into `w`.
unsafe fn drive(s: &mut ModuleState, sys: &super::SyscallTable, w: &mut Wake) {
    let now = w.now();
    const N: usize = super::limits::OPS_PER_STEP as usize;
    // The N oldest entries still to leave, in order.
    let mut next: [(u32, usize); N] = [(0, 0); N];
    let mut count = 0usize;
    for i in 0..super::limits::PROPOSER_PENDING {
        let slot = &mut s.pending[i];
        if slot.in_use == 0 {
            continue;
        }
        if slot.forwarded != 0 {
            let resend = slot.forwarded_ms.wrapping_add(FORWARD_RETRY_MS);
            if !wake::due(now, resend) {
                w.at(resend);
                continue;
            }
            // No commit came: it was proposed to a group with no leader,
            // most likely. Send it again.
            slot.forwarded = 0;
        }
        let seq = slot.seq;
        let mut at = count;
        while at > 0 && (seq.wrapping_sub(next[at - 1].0) as i32) < 0 {
            if at < N {
                next[at] = next[at - 1];
            }
            at -= 1;
        }
        if at < N {
            next[at] = (seq, i);
        }
        if count == N {
            // More is owed than one step sends.
            w.again();
        } else {
            count += 1;
        }
    }
    for &(_, at) in next.iter().take(count) {
        if s.mode == MODE_REPLICATED {
            if !s.forward_out.flush(sys.channel_write, s.clustor_out_chan) {
                return;
            }
            let slot = &s.pending[at];
            let (plane, partition, id) = (slot.plane, slot.partition, slot.correlation_id);
            let len = (slot.inner_len as usize).min(super::wire::MAX_INNER);
            let inner = &slot.inner[..len] as *const [u8];
            if !forward(s, sys, plane, partition, id, inner) {
                return;
            }
            s.pending[at].forwarded = 1;
            s.pending[at].forwarded_ms = now;
        } else {
            if !flush_results(s, sys) {
                return;
            }
            commit_locally(s, sys, at);
        }
    }
}

/// Once every replayed proposal has committed, propose this start's boot
/// record in each partition. Its commit is past everything the group had
/// committed when it was proposed, which is what lets a consumer answer
/// reads from its own state.
unsafe fn boot_records(s: &mut ModuleState, sys: &super::SyscallTable, w: &mut Wake) {
    if s.replay_outstanding != 0 || s.nonce_drawn == 0 {
        return;
    }
    let now = w.now();
    let partitions = (s.partitions as usize).min(MAX_PARTITIONS);
    let mut sent = 0u32;
    for i in 0..partitions {
        let b = &mut s.boot_records[i];
        match b.state {
            BOOT_REC_DONE => continue,
            BOOT_REC_SENT => {
                let resend = b.sent_ms.wrapping_add(FORWARD_RETRY_MS);
                if !wake::due(now, resend) {
                    w.at(resend);
                    continue;
                }
                b.state = BOOT_REC_OWED;
            }
            _ => {}
        }
        if sent >= super::limits::OPS_PER_STEP {
            w.again();
            continue;
        }
        if s.boot_records[i].correlation_id == 0 {
            s.boot_records[i].correlation_id = take_id(s);
        }
        let id = s.boot_records[i].correlation_id;
        if s.mode == MODE_REPLICATED {
            if !s.forward_out.flush(sys.channel_write, s.clustor_out_chan) {
                return;
            }
            let inner = &s.nonce as *const [u8];
            if !forward(s, sys, super::wire::PLANE_BOOT, i as u16, id, inner) {
                return;
            }
            s.boot_records[i].state = BOOT_REC_SENT;
            s.boot_records[i].sent_ms = now;
        } else {
            if !flush_results(s, sys) {
                return;
            }
            let index = s.next_epoch;
            s.next_epoch = index.wrapping_add(1);
            let proof = local_proof(s, index);
            let head = super::wire::CommitHead {
                plane: super::wire::PLANE_BOOT,
                partition: i as u16,
                flags: super::wire::COMMIT_OWN,
                id,
                correlation_id: 0,
            };
            let mut rec = [0u8; super::wire::COMMITTED_HDR + BOOT_NONCE];
            if let Ok(n) = super::wire::encode_committed(&mut rec, &head, &proof, &s.nonce) {
                let _ = s.results_out.stage(&rec[..n]);
            }
            s.boot_records[i].state = BOOT_REC_DONE;
            let _ = flush_results(s, sys);
        }
        sent += 1;
    }
}

/// Draw this start's nonce, and start the correlation ids somewhere this
/// node's earlier starts did not. The group's log still holds their
/// proposals and hands them back. False until it is drawn: no proposal
/// may leave before its id is known to be its own.
unsafe fn draw_nonce(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    if s.nonce_drawn != 0 {
        return true;
    }
    if s.mode == MODE_REPLICATED {
        let mut r = [0u8; BOOT_NONCE];
        let rc = fluxor_rt::dev_csprng_fill(sys, r.as_mut_ptr(), r.len());
        s.nonce_rc = rc;
        if rc != 0 {
            return false;
        }
        s.nonce = r;
        s.next_correlation_id = u32::from_le_bytes([r[0], r[1], r[2], 0]).max(1);
    }
    s.nonce_drawn = 1;
    true
}

/// Take a durably-logged proposal into the pending table.
///
/// A full table means the plane is already carrying `super::limits::PROPOSER_PENDING`
/// proposals it has not resolved — upstream is offering faster than
/// downstream is committing, which is exactly the state a producer has
/// to see to back off.
unsafe fn admit_proposal(s: &mut ModuleState, p: &super::wire::DecodedPropose<'_>) {
    if reserve_pending(s, p, false).is_err() {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        emit_aborted_for(s, p.correlation_id);
        return;
    }
    s.proposed = s.proposed.wrapping_add(1);
}

/// Resolve the proposals a fence has decided, in order. Durability
/// licenses admission; without it a proposal is aborted, because a refusal
/// the producer can see is the only honest answer to a durability failure.
/// A refusal needs `metadata_results` to carry it, so this stops, to go on
/// later, while that channel owes anything.
unsafe fn resolve_staged(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    loop {
        let Some(record) = s.appender.next_record() else {
            s.wal_staged = super::wal::STAGE_NONE;
            return;
        };
        // The frame buffer is not written until every record in it is
        // resolved.
        let record = &*(record as *const [u8]);
        if !flush_results(s, syscalls) {
            return;
        }
        match super::wire::decode_propose(record) {
            Ok(p) if s.wal_staged == super::wal::STAGE_DURABLE => admit_proposal(s, &p),
            Ok(p) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                emit_aborted_for(s, p.correlation_id);
            }
            Err(_) => s.apply_errors = s.apply_errors.wrapping_add(1),
        }
        s.appender.advance();
    }
}

/// Pass the group's stream on: every record, in order, as it came, but
/// for the mark on a commit that answers this node's own proposal.
unsafe fn pass_commits(s: &mut ModuleState, sys: &super::SyscallTable) {
    if s.clustor_in_chan < 0 {
        return;
    }
    let mut off = 0usize;
    loop {
        if !flush_results(s, sys) {
            break;
        }
        // Record boundaries and field offsets both come from the wire
        // module: it owns the layout, so a change there reaches this
        // drain without anyone remembering to update an offset here.
        let rec_len = match super::wire::record_len(&s.cin_asm[off..s.cin_asm_len]) {
            Ok(Some(n)) => n,
            Ok(None) => {
                if off > 0 {
                    s.cin_asm.copy_within(off..s.cin_asm_len, 0);
                    s.cin_asm_len -= off;
                    off = 0;
                }
                let space = s.cin_asm.len() - s.cin_asm_len;
                if space == 0 {
                    break;
                }
                let n = (sys.channel_read)(
                    s.clustor_in_chan,
                    s.cin_asm.as_mut_ptr().add(s.cin_asm_len),
                    space,
                );
                if n <= 0 {
                    break;
                }
                s.cin_asm_len += (n as usize).min(space);
                continue;
            }
            // Unknown opcode. Skip one byte to resync rather than
            // stall forever on a stream we cannot parse.
            Err(_) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                off += 1;
                continue;
            }
        };
        let rec = &s.cin_asm[off..off + rec_len] as *const [u8];
        // The state is this module's alone, and nothing below touches
        // the reassembly buffer.
        let rec = &*rec;
        off += rec_len;
        match rec[0] {
            super::wire::OP_COMMITTED => pass_commit(s, rec),
            super::wire::OP_SNAP_CAPTURE | super::wire::OP_SNAP_IMAGE => {
                if !s.results_out.stage(rec) {
                    s.apply_errors = s.apply_errors.wrapping_add(1);
                }
            }
            super::wire::OP_ABORTED => {
                // The group refused this proposal. Free the slot and
                // pass the refusal on, re-addressed from the
                // node-scoped id the group answered to the id the
                // producer is waiting on.
                let found = super::wire::decode_aborted(rec)
                    .ok()
                    .and_then(|a| find_pending(s, a.correlation_id));
                if let Some(at) = found {
                    let origin = s.pending[at].origin_correlation_id;
                    free_pending(s, at);
                    emit_aborted_for(s, origin);
                } else {
                    s.aborted = s.aborted.wrapping_add(1);
                }
            }
            _ => s.apply_errors = s.apply_errors.wrapping_add(1),
        }
    }
    if off > 0 {
        s.cin_asm.copy_within(off..s.cin_asm_len, 0);
        s.cin_asm_len -= off;
    }
}

/// Pass one commit on, marked if it is this node's own.
///
/// Its id alone does not say so: the log keeps what this node proposed
/// before it last started, under ids that can come round again. The
/// entry is this proposal's only if it says the same thing.
unsafe fn pass_commit(s: &mut ModuleState, rec: &[u8]) {
    let Ok(c) = super::wire::decode_committed(rec) else {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    };
    let mut origin = None;
    if c.head.plane == super::wire::PLANE_BOOT {
        let at = c.head.partition as usize;
        if at < MAX_PARTITIONS
            && s.boot_records[at].state != BOOT_REC_DONE
            && s.boot_records[at].correlation_id == c.head.id
            && s.nonce_drawn != 0
            && c.inner == &s.nonce[..]
        {
            s.boot_records[at].state = BOOT_REC_DONE;
            origin = Some(0);
        }
    } else if let Some(at) = find_pending(s, c.head.id) {
        let p = &s.pending[at];
        let len = (p.inner_len as usize).min(super::wire::MAX_INNER);
        if p.partition == c.head.partition && p.plane == c.head.plane && &p.inner[..len] == c.inner
        {
            origin = Some(p.origin_correlation_id);
            free_pending(s, at);
            s.committed = s.committed.wrapping_add(1);
        }
    }
    let staged = match origin {
        None => s.results_out.stage(rec),
        Some(origin) => {
            let mut own = [0u8; RESULT_MAX];
            let n = rec.len().min(RESULT_MAX);
            own[..n].copy_from_slice(&rec[..n]);
            super::wire::mark_committed_own(&mut own[..n], origin);
            s.results_out.stage(&own[..n])
        }
    };
    if !staged {
        s.apply_errors = s.apply_errors.wrapping_add(1);
    }
}

/// # Safety
/// `state_ptr` is null or points to the `ModuleState` a `module_new_*` call initialised, whose
/// syscall table is still live.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    if state_ptr.is_null() {
        return StepReturn::error(-1);
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    let syscalls = match s.syscalls.as_ref() {
        Some(t) => t,
        None => return StepReturn::error(-1),
    };
    let mut w = Wake::new(wake::now_ms(syscalls));

    // The WAL's boot owns the step until it is done. A proposal taken
    // before the open decides would have no log to land in, and one
    // taken before the replay finishes would race the replayed ones for
    // pending slots and correlation ids. Nothing is read meanwhile: the
    // provider's answer, or the replay's next pass, steps it again.
    if !boot(state_ptr, syscalls) {
        return arm(&*(state_ptr as *const ModuleState), syscalls, w);
    }
    let s = &mut *(state_ptr as *mut ModuleState);

    // A rotation in flight is resumed before any intake, and gates it:
    // nothing may be appended to a log the rename is about to discard.
    if s.rotator.busy() {
        poll_rotation(s, syscalls);
    }

    // The group's stream first, and whatever else is stuck: a consumer
    // may be unable to take the commits that would let it propose more,
    // but never the other way round.
    pass_commits(s, syscalls);

    // Proposals in the log's hands hold intake until they resolve: they
    // have left `metadata_ops` and no other may overtake them, reuse the
    // frame buffer, or be admitted ahead of them.
    if s.wal_staged == super::wal::STAGE_SENT {
        s.wal_staged = s.appender.poll(syscalls, s.wal_file).stage();
    }
    if s.wal_staged > super::wal::STAGE_SENT {
        resolve_staged(s, syscalls);
    }
    let intake = s.wal_staged == 0 && !s.rotator.busy() && draw_nonce(s, syscalls);

    // ── 1. Drain inbound Propose requests from public PICs. ────
    //
    // `metadata_ops` is a byte stream. A producer that batches puts
    // several records into one read, and a read can end mid-record;
    // both are normal. Refill a reassembly buffer, then take whole
    // records off the front of it — up to the step budget, leaving the
    // rest for the next step rather than dropping it.
    if s.ops_in_chan >= 0 && intake {
        loop {
            let space = OPS_ASM - s.ops_asm_len;
            if space < READ_BUF {
                // The channel may hold more than the buffer took, and
                // bytes left unread do not wake this module again.
                w.again();
                break;
            }
            let n = (syscalls.channel_read)(
                s.ops_in_chan,
                s.ops_asm.as_mut_ptr().add(s.ops_asm_len),
                READ_BUF,
            );
            if n <= 0 {
                break;
            }
            s.ops_asm_len += n as usize;
        }
    }

    let mut handled: u32 = 0;
    let mut ops_off: usize = 0;
    while intake && handled < super::limits::OPS_PER_STEP && flush_results(s, syscalls) {
        let rec_len = match super::wire::record_len(&s.ops_asm[ops_off..s.ops_asm_len]) {
            // A whole record is present.
            Ok(Some(len)) => len,
            // Nothing, or an incomplete tail: keep it and wait.
            Ok(None) => break,
            // Not a decision record at all. Skip one byte to resync
            // rather than stall forever on a stream we cannot parse.
            Err(_) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                ops_off += 1;
                handled = handled.wrapping_add(1);
                continue;
            }
        };
        let bytes = &s.ops_asm[ops_off..ops_off + rec_len] as *const [u8];
        let bytes = &*bytes;
        ops_off += rec_len;

        let decoded = match super::wire::decode_propose(bytes) {
            Ok(d) => d,
            Err(_) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                handled = handled.wrapping_add(1);
                continue;
            }
        };

        let origin = decoded.correlation_id;

        // A refusal is told after the proposals ahead of it resolve.
        let refused = decoded.partition >= s.partitions || s.wal_unavailable != 0;
        if refused && s.appender.staged() != 0 {
            ops_off -= rec_len;
            break;
        }

        // No log of the group's takes it.
        if decoded.partition >= s.partitions {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            emit_aborted_for(s, origin);
            handled = handled.wrapping_add(1);
            continue;
        }

        // A configured WAL that would not open means this proposer has
        // no durable backing. Accepting proposals anyway would ack
        // writes that cannot survive a restart, so every one is
        // refused, visibly, until the WAL is available.
        if s.wal_unavailable != 0 {
            s.apply_errors = s.apply_errors.wrapping_add(1);
            emit_aborted_for(s, origin);
            handled = handled.wrapping_add(1);
            continue;
        }

        // Durability first: the proposal joins the group this step logs,
        // and is admitted once their fence is down. One the log does not
        // take has not been accepted, and the producer is told so.
        if s.wal_file >= 0 {
            match s.appender.stage(bytes) {
                Ok(()) => continue,
                Err(_) if s.appender.staged() != 0 => {
                    ops_off -= rec_len;
                    break;
                }
                Err(_) => {
                    s.apply_errors = s.apply_errors.wrapping_add(1);
                    emit_aborted_for(s, origin);
                    handled = handled.wrapping_add(1);
                    continue;
                }
            }
        }

        admit_proposal(s, &decoded);
        handled = handled.wrapping_add(1);
    }
    if handled >= super::limits::OPS_PER_STEP {
        w.again();
    }
    // Keep whatever the step budget did not reach. Records left here
    // are pending work, not discarded work.
    if ops_off > 0 {
        let remaining = s.ops_asm_len - ops_off;
        let mut i = 0usize;
        while i < remaining {
            s.ops_asm[i] = s.ops_asm[ops_off + i];
            i += 1;
        }
        s.ops_asm_len = remaining;
    }
    if s.appender.staged() != 0 {
        s.wal_staged = s.appender.start(syscalls, s.wal_file).stage();
        if s.wal_staged != super::wal::STAGE_SENT {
            resolve_staged(s, syscalls);
        }
    }

    // ── 2. Send what is pending on its way, then this start's boot
    // records, which go after everything replayed.
    if draw_nonce(s, syscalls) {
        drive(s, syscalls, &mut w);
        boot_records(s, syscalls, &mut w);
    } else {
        w.within(NONCE_RETRY_MS);
    }

    // WAL rotation: once replay has drained AND no pending proposal
    // is in flight, every logged record is committed downstream —
    // rotate so the next boot replays only its own tail.
    if s.wal_rotated == 0
        && s.replay_outstanding == 0
        && s.wal_file >= 0
        && s.wal_staged == 0
        && !s.rotator.busy()
    {
        let mut any_pending = false;
        for slot in s.pending.iter() {
            if slot.in_use != 0 {
                any_pending = true;
                break;
            }
        }
        if !any_pending && s.wal_path_len > 0 {
            // Started here, resumed at the top of later steps until it
            // decides; intake waits for it.
            poll_rotation(s, syscalls);
        }
    }

    arm(s, syscalls, w)
}

/// Arm the earliest of what this step left pending, and the heartbeat.
/// Everything else waits on a channel or on the provider's answer.
unsafe fn arm(s: &ModuleState, sys: &super::SyscallTable, mut w: Wake) -> StepReturn {
    w.at(s.beat_at_ms);
    w.arm(sys);
    StepReturn::Continue
}
