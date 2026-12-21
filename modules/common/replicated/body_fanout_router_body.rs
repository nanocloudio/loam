// Shared step-body for `body_fanout_router`. Sits between
// `admin_router` (or any single-channel body consumer) and a fleet
// of `body_store` instances. Subscribes to `placement_router`'s
// FleetEpoch broadcast, caches the current fleet snapshot, and on
// each upstream PUT computes per-body target indices via
// `loam_placement::pick_targets`, fans the PUT to each chosen
// member, and only acks upstream once every chosen replica has
// reported success.
//
// Why a router PIC rather than a body_store-internal multi-root?
// Channels-as-state-surfaces: the placement decision is published
// state on a channel (FleetEpoch), and per-replica health is a
// per-target channel concern. Keeping the body_store PIC single-
// rooted preserves the simple disk-backed invariant; the
// replication concern lives here.
//
// Semantics:
//   - PUT: fans out to `min(replica_count, fleet.count)` targets,
//          ranked by rendezvous order over the body's digest, the
//          name every later request asks for it by. All-must-succeed
//          semantics: any target NAK, or an ack naming another
//          digest, causes an upstream NAK.
//   - GET/HEAD: serial fallback through the ranked replica set.
//          The primary is tried first; a NAK (or a dead channel)
//          advances to the next-ranked replica. Only when every
//          ranked replica has failed is a NAK forwarded upstream, and
//          it is NOT_FOUND only when each of them said so.
//   - READ REPAIR: when a GET succeeds on a fallback replica and
//          one or more earlier-ranked replicas NAKed NOT_FOUND,
//          the returned body is re-PUT to those replicas
//          (best-effort, one-shot, never surfaced upstream).
//   - DELETE: fans out to the full ranked replica set (a primary-
//          only delete would strand the blob on secondaries).
//          Upstream response is DeleteResp(existed = OR of replica
//          flags) if any replica responded OK; NAK only when every
//          replica failed.
//   - SCRUB: when `scrub_interval_ms` is nonzero, the router
//          periodically SCANs each target's digest inventory,
//          HEAD-probes every digest's ranked replica set, and
//          re-replicates bodies missing from ranked replicas —
//          under-replication is found and healed without waiting
//          for a client read. A body larger than one record is
//          copied by range from a holder into a streamed write at
//          the member that lacks it, one body and one request at a
//          time.
//
// Channels: every request and answer, upstream and to members, is a
// body frame (`body_frame.rs`) carrying a correlation id. Upstream
// answers carry the id of the request they answer, in whatever order
// joins complete; member answers are matched by member and id
// (`member_io.rs`), and one that does not come by the member deadline
// is that member's failure.
//
// Bounded step contract: at most OPS_PER_STEP upstream requests and
// OPS_PER_STEP member answers per wired member are handled per
// `module_step` call, and new work is admitted only while every
// member has taken what it was sent and the upstream queue has room
// for an answer. Per-request join state lives in a fixed-size
// super::limits::ROUTER_JOINS table; join slots carry a generation
// stamp so a late answer for a freed-and-reused slot is dropped
// instead of misattributed.

// Buffers derive from the wire cap so a max-size body can't be
// truncated on the way through the router.
const SCRATCH: usize = super::body_wire::RECORD_MAX;
/// Upstream answers queued while the channel drains: two whole frames.
const UP_QUEUE: usize = 2 * super::body_frame::FRAME_MAX;
const DEFAULT_REPLICA_COUNT: u8 = 1;

const KIND_CLIENT: u8 = 0;
const KIND_REPAIR: u8 = 1;
const KIND_SCRUB_SCAN: u8 = 2;
const KIND_SCRUB_PROBE: u8 = 3;
const KIND_SCRUB_FETCH: u8 = 4;
const KIND_STREAM_OPEN: u8 = 5;
const KIND_STREAM_APPEND: u8 = 6;
const KIND_STREAM_COMMIT: u8 = 7;
const KIND_STREAM_ABORT: u8 = 8;
/// An upstream inventory SCAN, answered from one member.
const KIND_ADMIN_SCAN: u8 = 9;
/// The scrub's copy of a body larger than one record.
const KIND_SCRUB_COPY: u8 = 10;

/// `JoinSlot::stream_idx` of a `KIND_STREAM_ABORT` nobody upstream asked for.
const NO_STREAM: u8 = 0xFF;

/// Oversize bodies the scrub may have queued to copy: every digest of the
/// one page it probes at a time.
const COPIES: usize = super::body_wire::MAX_SCAN_DIGESTS;

/// Streamed writes the router fans out at once: one per streamed composed
/// write the admin plane can hold.
const ROUTER_STREAMS: usize = super::limits::ADMIN_STREAMED_PUTFILE;

use super::member_io::{now_ms, read_failure, Inflight, MemberPull, Members};
use super::placement::Fleet;
use super::placement_wire::MAX_FLEET;
use fluxor_rt::{dev_wake_self, StepReturn};

/// Member port pairs this router wires.
pub const MEMBERS: usize = super::limits::ROUTER_MEMBERS;

/// Per-target FIFO entry: which join slot (and which incarnation of
/// it) this downstream response is expected to satisfy. Channels
/// are FIFO so the per-target dequeue head matches response order.
/// Aggregated per-upstream-request state.
///
/// PUT: `need` replicas fanned, `ack`/`fail` counted; `digest` is the
/// body's, which every replica's ack must name.
/// GET/HEAD: `targets[..target_count]` is the ranked replica set,
/// `attempt` the cursor of the in-flight try, `not_found_mask` the
/// ranked indices that NAKed NOT_FOUND (repair candidates).
/// DELETE: `need` replicas fanned, `existed` ORs the per-replica
/// existed flags.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct JoinSlot {
    pub in_use: u8,
    pub kind: u8, // KIND_CLIENT | KIND_REPAIR
    pub op: u8,
    pub need: u8, // replicas to wait for (PUT / DELETE)
    pub ack: u8,
    pub fail: u8,
    pub existed: u8, // DELETE: OR of replica existed flags
    pub digest_set: u8,
    pub attempt: u8, // GET/HEAD: ranked-target cursor
    pub target_count: u8,
    pub last_errno: u8, // GET/HEAD: `read_failure` over the replicas asked
    pub gen: u16,       // incarnation stamp (stale-response guard)
    pub not_found_mask: u16,
    pub present_mask: u16, // SCRUB_PROBE: ranked indices that HeadResp'd
    pub repair_count: u8,  // SCRUB_FETCH: members to re-PUT on success
    pub stream_idx: u8,    // KIND_STREAM_*: which RouterStream
    /// KIND_STREAM_*: that stream's incarnation, so a stage settling after
    /// its stream failed never touches the one that took its place.
    pub stream_gen: u16,
    /// SCRUB_PROBE: the body's size, as a holder gave it.
    pub size: u64,
    /// The correlation id of the upstream request this join answers.
    pub up_cid: u32,
    pub range_off: u64, // OP_RANGE walk: request offset
    pub range_len: u32, // OP_RANGE walk: request length
    pub repair_targets: [u8; MAX_FLEET],
    pub targets: [u8; MAX_FLEET],
    /// PUT: the body's digest, or the request's key. GET/HEAD: the
    /// requested digest (needed to re-encode fallback requests).
    /// STREAM_COMMIT: the digest the first replica answered.
    pub digest: [u8; super::body_wire::DIGEST_LEN],
    /// The blob this join is about is KEYED — an EC shard — so
    /// `digest` above is its KEY, not a content hash, and a repair must
    /// re-PUT it under that key.
    ///
    /// Carried through probe → fetch → repair because the repair is
    /// where it matters and the scan is where it is known.
    pub keyed: u8,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RouterStream {
    pub in_use: u8,
    pub targets: [u8; MAX_FLEET],
    pub count: u8,
    pub gen: u16,
    pub member_wid: [u8; MAX_FLEET],
    /// 1: the member holds a session under `member_wid`. An id it does not
    /// hold may be another stream's, so only these are ever aborted.
    pub member_open: [u8; MAX_FLEET],
}

/// A body larger than one record that some ranked members hold and others
/// lack.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct BodyCopy {
    pub in_use: u8,
    pub holder_count: u8,
    /// The holder being read; one that fails gives way to the next.
    pub holder_at: u8,
    pub missing_count: u8,
    /// The member being written.
    pub missing_at: u8,
    /// Its session.
    pub wid: u8,
    pub size: u64,
    /// Bytes that member has been sent.
    pub off: u64,
    pub digest: [u8; super::body_wire::DIGEST_LEN],
    pub holders: [u8; MAX_FLEET],
    pub missing: [u8; MAX_FLEET],
}

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    /// Upstream requests (admin_router speaks body frames here).
    pub up_in_chan: i32,
    /// Upstream answers.
    pub up_out_chan: i32,
    /// FleetEpoch subscription. -1 disables placement updates;
    /// the cached fleet stays whatever it was last set to.
    pub fleet_in_chan: i32,
    /// The upstream request being assembled.
    pub up_rx: super::body_frame::Inbox<{ super::body_frame::RECORD_MAX }>,
    /// The correlation id of the upstream request being handled.
    pub up_cid: u32,
    /// Upstream answers owed.
    pub up_tx: super::body_frame::Ring<UP_QUEUE>,
    /// The members: slot i is fleet member index i (not member ID).
    pub members: Members<MEMBERS>,
    /// Every answer awaited from a member.
    pub inflight: Inflight<{ super::limits::ROUTER_PENDING }>,
    /// The clock at the start of this step.
    pub now_ms: u64,
    /// Replica count config. PUT/DELETE fan out to (and GET/HEAD
    /// fall back through) min(this, fleet.count) targets.
    pub replica_count: u8,
    /// Cached fleet snapshot, populated from FleetEpoch reads.
    pub fleet_epoch: u64,
    pub fleet_members: [u8; MAX_FLEET],
    pub fleet_count: u8,
    pub joins: [JoinSlot; super::limits::ROUTER_JOINS],
    pub join_gen: u16,
    /// Upstream chunked streams fanned to the replica set:
    /// stream sid ↔ per-member store wids. All-must-succeed at
    /// every stage (open/append/commit), like single-shot PUT.
    pub streams: [RouterStream; ROUTER_STREAMS],
    pub scratch: [u8; SCRATCH],
    /// When the next background scrub page is due (`now_ms`).
    pub scrub_at_ms: u64,
    pub fanned_out: u32,
    pub upstream_acked: u32,
    pub upstream_naked: u32,
    pub read_fallbacks: u32,
    pub repairs_started: u32,
    pub repairs_ok: u32,
    pub repairs_failed: u32,
    /// Answers that matched no awaited request — late past their
    /// deadline, or for a freed join.
    pub stale_answers: u32,
    /// Awaited answers that did not come by the member deadline.
    pub member_timeouts: u32,
    /// Background scrub: every `scrub_interval_ms` (0 = scrub
    /// off) the router SCANs one page of one target's digest
    /// inventory, HEAD-probes each digest's ranked replica set,
    /// and re-replicates bodies that are present somewhere but
    /// missing from a ranked replica. Targets are walked
    /// round-robin over ALL wired members — so bodies stranded
    /// on a member that left the fleet still get probed (and
    /// repaired onto the current fleet).
    pub scrub_interval_ms: u32,
    pub scrub_target: u8,
    pub scrub_cursor: u32,
    pub scrub_scan_inflight: u8,
    pub scrub_scans: u32,
    pub scrub_probes: u32,
    pub scrub_fetches: u32,
    pub scrub_fetch_failed: u32,
    /// Bodies waiting to be copied. No further page is scanned until
    /// they are done.
    pub copies: [BodyCopy; COPIES],
    /// 1: a copy is under way, under its own join.
    pub copying: u8,
    pub apply_errors: u32,
}

/// Construct the router: the upstream pair, the FleetEpoch input (-1
/// for none), and one request/answer channel pair per member.
/// `req_chans` and `resp_chans` are the same length, at most
/// `MEMBERS`. The fleet starts as every wired member at epoch 1, the
/// static fleet a graph without a `placement_router` runs; a FleetEpoch
/// replaces it.
#[allow(
    clippy::too_many_arguments,
    reason = "the fan-out router's constructor takes its upstream, FleetEpoch and per-member channels, the replica count and scrub interval, and the ABI's state and table; one call site, in the module shim"
)]
/// # Safety
/// `state_ptr` is null or points to `state_size` writable bytes that outlive the module, and
/// `syscalls` is null or points to the runtime's syscall table, live for the module's whole life.
pub unsafe fn module_new_impl(
    up_in_chan: i32,
    up_out_chan: i32,
    fleet_in_chan: i32,
    req_chans: &[i32],
    resp_chans: &[i32],
    replica_count: u8,
    scrub_interval_ms: u32,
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
    if req_chans.len() != resp_chans.len() || req_chans.len() > MEMBERS {
        return -3;
    }
    core::ptr::write_bytes(state_ptr, 0u8, state_size);
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.up_in_chan = up_in_chan;
    s.up_out_chan = up_out_chan;
    s.fleet_in_chan = fleet_in_chan;
    if !s.members.wire(req_chans, resp_chans) {
        return -3;
    }
    s.replica_count = if replica_count == 0 {
        DEFAULT_REPLICA_COUNT
    } else {
        replica_count
    };
    s.scrub_interval_ms = scrub_interval_ms;
    let n = req_chans.len();
    for i in 0..n {
        s.fleet_members[i] = i as u8;
    }
    s.fleet_count = n as u8;
    s.fleet_epoch = 1;
    0
}

/// Replace the cached fleet snapshot. Members are member slot indices.
///
/// # Safety
/// `state_ptr` points to the `ModuleState` a `module_new_*` call initialised.
pub unsafe fn set_fleet(state_ptr: *mut u8, epoch: u64, members: &[u8]) {
    let s = &mut *(state_ptr as *mut ModuleState);
    let take = members.len().min(MAX_FLEET);
    s.fleet_members[..take].copy_from_slice(&members[..take]);
    s.fleet_count = take as u8;
    s.fleet_epoch = epoch;
}

unsafe fn alloc_join(s: &mut ModuleState) -> Option<u16> {
    for i in 0..s.joins.len() {
        if s.joins[i].in_use == 0 {
            s.join_gen = s.join_gen.wrapping_add(1);
            let gen = s.join_gen;
            let up_cid = s.up_cid;
            let slot = &mut s.joins[i];
            *slot = JoinSlot {
                in_use: 1,
                kind: KIND_CLIENT,
                op: 0,
                need: 0,
                ack: 0,
                fail: 0,
                existed: 0,
                digest_set: 0,
                attempt: 0,
                target_count: 0,
                last_errno: 0,
                gen,
                not_found_mask: 0,
                present_mask: 0,
                repair_count: 0,
                stream_idx: 0,
                stream_gen: 0,
                size: 0,
                up_cid,
                range_off: 0,
                range_len: 0,
                repair_targets: [0u8; MAX_FLEET],
                targets: [0u8; MAX_FLEET],
                digest: [0u8; super::body_wire::DIGEST_LEN],
                keyed: 0,
            };
            return Some(i as u16);
        }
    }
    None
}

unsafe fn free_join(s: &mut ModuleState, idx: u16) {
    if (idx as usize) < s.joins.len() {
        s.joins[idx as usize].in_use = 0;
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
    s.now_ms = now_ms(syscalls);
    let mark = progress_mark(s);

    // ── 0. Offer what is owed, upstream and to members. ─────────
    s.up_tx.flush(syscalls, s.up_out_chan);
    s.members
        .flush(syscalls, s.now_ms, super::limits::MEMBER_DEADLINE_MS);

    // ── 1. Drain FleetEpoch updates. ────────────────────────────
    if s.fleet_in_chan >= 0 {
        let mut handled: u32 = 0;
        while handled < super::limits::OPS_PER_STEP {
            let mut buf = [0u8; 64];
            let n = (syscalls.channel_read)(s.fleet_in_chan, buf.as_mut_ptr(), buf.len());
            if n <= 0 {
                break;
            }
            match super::placement_wire::decode_fleet_epoch(&buf[..n as usize]) {
                Ok(decoded) => {
                    let take = decoded.members.len().min(MAX_FLEET);
                    s.fleet_members[..take].copy_from_slice(&decoded.members[..take]);
                    s.fleet_count = take as u8;
                    s.fleet_epoch = decoded.epoch;
                }
                Err(_) => {
                    s.apply_errors = s.apply_errors.wrapping_add(1);
                }
            }
            handled = handled.wrapping_add(1);
        }
    }

    // ── 2. Answers past the member deadline are failures. ───────
    while admits(s) {
        let Some(e) = s
            .inflight
            .take_expired(s.now_ms, super::limits::MEMBER_DEADLINE_MS)
        else {
            break;
        };
        s.member_timeouts = s.member_timeouts.wrapping_add(1);
        s.members.mark_quiet(e.target);
        let nak = [super::body_wire::OP_NAK, super::body_wire::ERR_IO];
        answer_join(s, syscalls, e.join_idx, e.join_gen, e.target, &nak);
    }

    // ── 3. Background scrub: kick one SCAN when due. ────────────
    if scrub_due(s) && admits(s) {
        s.scrub_at_ms = s.now_ms.saturating_add(u64::from(s.scrub_interval_ms));
        scrub_kick(s, syscalls);
    }
    if s.copying == 0 && admits(s) {
        scrub_copy_start(s, syscalls);
    }

    // ── 4. Drain upstream body requests, fan out / route. ───────
    let mut handled: u32 = 0;
    while handled < super::limits::OPS_PER_STEP && admits(s) {
        match s.up_rx.pull(syscalls, s.up_in_chan) {
            super::body_frame::Pull::Record => {}
            super::body_frame::Pull::Empty => break,
            super::body_frame::Pull::Oversize(cid) => {
                emit_nak(s, cid, super::body_wire::ERR_TOO_LARGE);
                handled = handled.wrapping_add(1);
                continue;
            }
            super::body_frame::Pull::Malformed => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                break;
            }
        }
        s.up_cid = s.up_rx.cid();
        // Borrowed from the inbox while the handlers work; the inbox
        // is not touched until `take` below.
        let bytes: &[u8] = &*(s.up_rx.record() as *const [u8]);
        let op = super::body_wire::peek_opcode(bytes).unwrap_or(0xFF);
        match op {
            super::body_wire::OP_PUT => handle_put(s, syscalls, bytes),
            super::body_wire::OP_PUT_KEYED => handle_put_keyed(s, syscalls, bytes),
            super::body_wire::OP_GET | super::body_wire::OP_HEAD => {
                handle_read(s, syscalls, bytes);
            }
            super::body_wire::OP_DELETE => handle_delete(s, syscalls, bytes),
            super::body_wire::OP_WOPEN => handle_stream_open(s, syscalls, bytes),
            super::body_wire::OP_WAPPEND => handle_stream_append(s, syscalls, bytes),
            super::body_wire::OP_WCOMMIT => {
                handle_stream_ctl(s, syscalls, bytes, super::body_wire::OP_WCOMMIT);
            }
            super::body_wire::OP_WABORT => {
                handle_stream_ctl(s, syscalls, bytes, super::body_wire::OP_WABORT);
            }
            super::body_wire::OP_RANGE => handle_range_read(s, syscalls, bytes),
            super::body_wire::OP_SCAN => handle_admin_scan(s, syscalls, bytes),
            _ => {
                emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            }
        }
        s.up_rx.take();
        handled = handled.wrapping_add(1);
    }

    // ── 5. Drain member answers, aggregate into joins. ──────────
    let budget = super::limits::OPS_PER_STEP * s.members.count.max(1) as u32;
    let mut drained: u32 = 0;
    while drained < budget && admits(s) {
        match s.members.pull(syscalls) {
            MemberPull::Empty => break,
            MemberPull::Record(t, cid) => {
                let resp: &[u8] = &*(s.members.record() as *const [u8]);
                match s.inflight.resolve(t, cid) {
                    Some(e) => answer_join(s, syscalls, e.join_idx, e.join_gen, t, resp),
                    None => s.stale_answers = s.stale_answers.wrapping_add(1),
                }
                s.members.take();
            }
            MemberPull::Oversize(t, cid) => match s.inflight.resolve(t, cid) {
                Some(e) => {
                    let nak = [super::body_wire::OP_NAK, super::body_wire::ERR_TOO_LARGE];
                    answer_join(s, syscalls, e.join_idx, e.join_gen, t, &nak);
                }
                None => s.stale_answers = s.stale_answers.wrapping_add(1),
            },
        }
        drained = drained.wrapping_add(1);
    }

    s.up_tx.flush(syscalls, s.up_out_chan);
    arm_wake(s, syscalls, mark);
    StepReturn::Continue
}

/// The scrub is on, idle, and its next page has come due.
fn scrub_due(s: &ModuleState) -> bool {
    s.scrub_interval_ms != 0
        && s.members.count != 0
        && s.scrub_scan_inflight == 0
        && !s.copies.iter().any(|c| c.in_use != 0)
        && s.now_ms >= s.scrub_at_ms
}

/// What a step moves on, folded into one word: two equal marks around a
/// step mean it changed nothing.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut m = super::wake::Mark::new();
    m.all(&[
        u64::from(s.fanned_out),
        u64::from(s.upstream_acked),
        u64::from(s.upstream_naked),
        u64::from(s.read_fallbacks),
        u64::from(s.repairs_started),
        u64::from(s.repairs_ok),
        u64::from(s.repairs_failed),
        u64::from(s.stale_answers),
        u64::from(s.member_timeouts),
        u64::from(s.scrub_scans),
        u64::from(s.scrub_probes),
        u64::from(s.scrub_fetches),
        u64::from(s.scrub_fetch_failed),
        u64::from(s.scrub_cursor),
        u64::from(s.apply_errors),
        u64::from(s.up_cid),
        s.fleet_epoch,
        s.inflight.awaited() as u64,
        u64::from(s.copying | s.scrub_scan_inflight << 1 | u8::from(s.up_tx.is_empty()) << 2),
    ]);
    let mut i = 0;
    while i < s.joins.len() {
        m.add(u64::from(s.joins[i].in_use));
        i += 1;
    }
    let mut i = 0;
    while i < s.streams.len() {
        m.add(u64::from(s.streams[i].in_use));
        i += 1;
    }
    let mut i = 0;
    while i < s.copies.len() {
        m.add(u64::from(s.copies[i].in_use));
        i += 1;
    }
    m.get()
}

/// Carry on next pass while the step moved anything (a per-step budget
/// may have left work); otherwise arm the earliest deadline left: an
/// awaited answer's, a member's owed frame's, the next scrub page. The
/// rest waits on a channel or a drain.
unsafe fn arm_wake(s: &ModuleState, sys: &super::SyscallTable, mark: u64) {
    if progress_mark(s) != mark {
        dev_wake_self(sys);
        return;
    }
    let deadline = super::limits::MEMBER_DEADLINE_MS;
    let mut at = u64::MAX;
    if let Some(t) = s.inflight.next_expiry(deadline) {
        at = at.min(t);
    }
    if let Some(t) = s.members.next_stall(deadline) {
        at = at.min(t);
    }
    if s.scrub_interval_ms != 0 && s.scrub_scan_inflight == 0 {
        at = at.min(s.scrub_at_ms);
    }
    // One already past was held back by `admits`: the drain that lets
    // work in again wakes the step.
    if at != u64::MAX && at > s.now_ms {
        let mut w = super::wake::Wake::new(super::wake::now_ms(sys));
        w.within((at - s.now_ms).min(u64::from(u32::MAX)) as u32);
        w.arm(sys);
    }
}

/// New work may be taken: the upstream queue has room for the one
/// answer it can produce, and no member is part-way through taking a
/// frame, so every send the work makes reaches a member that can take
/// it or is refused for a reason that will not pass on its own.
fn admits(s: &ModuleState) -> bool {
    s.up_tx.has_room_for_frame() && s.members.settled()
}

/// Queue one upstream answer under `cid`.
unsafe fn emit(s: &mut ModuleState, cid: u32, record: &[u8]) {
    if !s.up_tx.push(cid, record) {
        // `admits` reserved room for it; this is unreachable short of
        // a handler answering twice.
        s.apply_errors = s.apply_errors.wrapping_add(1);
    }
}

/// Deliver a member's answer (or a synthesised failure) to its join,
/// if the join is still the one that asked.
unsafe fn answer_join(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    join_idx: u16,
    join_gen: u16,
    target: u8,
    resp: &[u8],
) {
    let ji = join_idx as usize;
    if ji >= super::limits::ROUTER_JOINS || s.joins[ji].in_use == 0 || s.joins[ji].gen != join_gen {
        s.stale_answers = s.stale_answers.wrapping_add(1);
        return;
    }
    apply_join_response(s, syscalls, join_idx, target, resp);
}

/// Rank the replica set for `key` from the cached fleet snapshot.
/// Returns the number of targets written into `out`.
unsafe fn rank_targets(
    s: &ModuleState,
    key: &[u8; super::placement::DIGEST_LEN],
    out: &mut [u8; MAX_FLEET],
) -> usize {
    let effective = (s.replica_count as usize).min(s.fleet_count as usize);
    if effective == 0 {
        return 0;
    }
    let fleet = Fleet::from_slice(s.fleet_epoch, &s.fleet_members[..s.fleet_count as usize]);
    super::placement::pick_targets(key, effective as u8, &fleet, out)
}

#[allow(
    clippy::needless_range_loop,
    reason = "the replicated PUT indexes its ranked targets and per-member channels together; iterator adapters over them pull panic paths the PIC link lacks"
)]
unsafe fn handle_put(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let body = match super::body_wire::decode_put_req(bytes) {
        Ok(b) => b,
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    // Placed by the digest, the name a GET, HEAD, DELETE or scrub ranks.
    let mut hasher = super::sha256::Sha256::new();
    hasher.update(body);
    let key = hasher.finalize();
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &key, &mut targets_buf);
    if chosen == 0 {
        // No fleet — nothing to write to.
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    // Reserve a join slot.
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.op = super::body_wire::OP_PUT;
        j.need = chosen as u8;
        j.digest = key;
    }

    // Encode the body once into scratch and send it to each chosen
    // target. The fleet member IDs ARE the member slot indices.
    let req_n = match super::body_wire::encode_put_req(&mut s.scratch, body) {
        Ok(n) => n,
        Err(_) => {
            free_join(s, join_idx);
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    let gen = s.joins[join_idx as usize].gen;
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }

    // If every fan-out attempt failed during dispatch, resolve the
    // join immediately as an upstream NAK.
    let j = s.joins[join_idx as usize];
    if j.fail == j.need {
        free_join(s, join_idx);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
}

/// Keyed put: same strict all-must-succeed fan-out as PUT, but the
/// placement key IS the request's explicit key (so extents and EC
/// shards land on the replica set a later GET-by-key will rank),
/// and the ack echoes the key instead of a computed digest.
#[allow(
    clippy::needless_range_loop,
    reason = "the keyed PUT ranks by the request's own key and indexes targets and member channels together, by index for the same PIC-link reason as handle_put"
)]
unsafe fn handle_put_keyed(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let (key_bytes, blob) = match super::body_wire::decode_put_keyed_req(bytes) {
        Ok(v) => v,
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    let mut key = [0u8; super::body_wire::DIGEST_LEN];
    key.copy_from_slice(key_bytes);
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &key, &mut targets_buf);
    if chosen == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.op = super::body_wire::OP_PUT_KEYED;
        j.need = chosen as u8;
        j.digest = key;
    }
    let req_n = match super::body_wire::encode_put_keyed_req(&mut s.scratch, &key, blob) {
        Ok(n) => n,
        Err(_) => {
            free_join(s, join_idx);
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    let gen = s.joins[join_idx as usize].gen;
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    let j = s.joins[join_idx as usize];
    if j.fail == j.need {
        free_join(s, join_idx);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
}

/// Send `req_n` bytes of `s.scratch` to `member_id`, awaiting its
/// answer for the join. False, with nothing awaited, when the member
/// is unwired, stalled or broken, or the in-flight table is full — no
/// answer will arrive for a false return.
unsafe fn dispatch_to_target(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    member_id: u8,
    join_idx: u16,
    join_gen: u16,
    req_n: usize,
) -> bool {
    if !s.members.can_send(member_id) {
        return false;
    }
    let Some(cid) = s.inflight.issue(member_id, join_idx, join_gen, s.now_ms) else {
        return false;
    };
    let now = s.now_ms;
    if !s
        .members
        .send(syscalls, member_id, cid, &s.scratch[..req_n], now)
    {
        s.inflight.unissue(cid);
        return false;
    }
    s.fanned_out = s.fanned_out.wrapping_add(1);
    true
}

/// GET / HEAD: serial fallback through the ranked replica set.
unsafe fn handle_read(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    if bytes.len() < 1 + super::body_wire::DIGEST_LEN {
        emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    let mut key = [0u8; super::placement::DIGEST_LEN];
    key.copy_from_slice(&bytes[1..1 + super::body_wire::DIGEST_LEN]);
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &key, &mut targets_buf);
    // Ask a member that is answering before one that is quiet.
    s.members.quiet_last(&mut targets_buf[..chosen]);
    if chosen == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_NOT_FOUND);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.op = bytes[0]; // OP_GET / OP_HEAD
        j.need = 1;
        j.target_count = chosen as u8;
        j.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        j.digest.copy_from_slice(&key);
    }
    advance_read(s, syscalls, join_idx);
}

/// Dispatch a digest-walk join's current attempt ([op][digest] to
/// `targets[attempt]`), skipping past targets that can't even be
/// dispatched to. Used by client GET/HEAD fallback (exhaustion =
/// upstream NAK carrying the last downstream answer) and by scrub
/// fetches (exhaustion = counted, nothing upstream).
unsafe fn advance_read(s: &mut ModuleState, syscalls: &super::SyscallTable, join_idx: u16) {
    loop {
        let (op, kind, digest, attempt, target_count, gen, last_errno) = {
            let j = &s.joins[join_idx as usize];
            (
                j.op,
                j.kind,
                j.digest,
                j.attempt,
                j.target_count,
                j.gen,
                j.last_errno,
            )
        };
        if attempt >= target_count {
            free_join(s, join_idx);
            if kind == KIND_SCRUB_FETCH {
                s.scrub_fetch_failed = s.scrub_fetch_failed.wrapping_add(1);
            } else {
                let errno = if last_errno == 0 {
                    super::body_wire::ERR_IO
                } else {
                    last_errno
                };
                emit_nak(s, s.joins[join_idx as usize].up_cid, errno);
                s.upstream_naked = s.upstream_naked.wrapping_add(1);
            }
            return;
        }
        let member_id = s.joins[join_idx as usize].targets[attempt as usize];
        // Re-encode the request into scratch.
        let req_n = if op == super::body_wire::OP_RANGE {
            let (off, len) = {
                let j = &s.joins[join_idx as usize];
                (j.range_off, j.range_len)
            };
            match super::body_wire::encode_range_req(&mut s.scratch, &digest, off, len) {
                Ok(n) => n,
                Err(_) => {
                    free_join(s, join_idx);
                    emit_nak(
                        s,
                        s.joins[join_idx as usize].up_cid,
                        super::body_wire::ERR_BAD_REQ,
                    );
                    return;
                }
            }
        } else {
            s.scratch[0] = op;
            s.scratch[1..1 + super::body_wire::DIGEST_LEN].copy_from_slice(&digest);
            1 + super::body_wire::DIGEST_LEN
        };
        if dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            return;
        }
        // Dead target: not a repair candidate (nothing tells us the
        // blob is missing there), just skip past it.
        let j = &mut s.joins[join_idx as usize];
        j.last_errno = read_failure(j.last_errno, super::body_wire::ERR_IO);
        j.attempt = j.attempt.wrapping_add(1);
        if kind == KIND_CLIENT {
            s.read_fallbacks = s.read_fallbacks.wrapping_add(1);
        }
    }
}

/// DELETE: fan out to the full ranked replica set. A primary-only
/// delete would leave the blob live on the secondaries forever.
#[allow(
    clippy::needless_range_loop,
    reason = "DELETE fans out over the whole ranked replica set by index, so the loop needs no iterator adapter the PIC link cannot resolve"
)]
unsafe fn handle_delete(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let Ok((digest, mode)) = super::body_wire::decode_delete_req(bytes) else {
        emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    };
    let mut key = [0u8; super::placement::DIGEST_LEN];
    key.copy_from_slice(digest);
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &key, &mut targets_buf);
    if chosen == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_NOT_FOUND);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            s.apply_errors = s.apply_errors.wrapping_add(1);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.op = super::body_wire::OP_DELETE;
        j.need = chosen as u8;
    }
    // To every ranked replica, which other nodes' routers write to as well.
    let n = super::body_wire::encode_delete_req(
        &mut s.scratch,
        &key,
        super::body_wire::delete_shared(mode),
    )
    .unwrap_or(0);
    let gen = s.joins[join_idx as usize].gen;
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, n) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    let j = s.joins[join_idx as usize];
    if j.fail == j.need {
        free_join(s, join_idx);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
}

// ── Chunked streams: fan the write to the replica set ─────────────

/// RANGE reads walk the ranked replica set exactly like GET —
/// same join machinery, the request just carries (off, len).
unsafe fn handle_range_read(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let (digest_bytes, off, len) = match super::body_wire::decode_range_req(bytes) {
        Ok(v) => v,
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            return;
        }
    };
    let mut digest = [0u8; super::body_wire::DIGEST_LEN];
    digest.copy_from_slice(digest_bytes);
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &digest, &mut targets_buf);
    // Ask a member that is answering before one that is quiet.
    s.members.quiet_last(&mut targets_buf[..chosen]);
    if chosen == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_NOT_FOUND);
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.op = super::body_wire::OP_RANGE;
        j.need = 1;
        j.target_count = chosen as u8;
        j.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        j.digest = digest;
        j.range_off = off;
        j.range_len = len;
    }
    advance_read(s, syscalls, join_idx);
}

unsafe fn free_stream(s: &mut ModuleState, sid: usize) {
    if sid < ROUTER_STREAMS {
        s.streams[sid].in_use = 0;
    }
}

/// Abort a failing stream at every member that holds a session for it,
/// then free it. Best-effort: a member not told reaps the session as idle.
/// The caller owns the upstream NAK.
unsafe fn abort_stream_members(s: &mut ModuleState, syscalls: &super::SyscallTable, sid: usize) {
    let stream = s.streams[sid];
    for i in 0..stream.count as usize {
        if stream.member_open[i] != 0 {
            abort_session(s, syscalls, stream.targets[i], stream.member_wid[i]);
        }
    }
    free_stream(s, sid);
}

/// Tell `member` to drop its session `wid`; nobody waits for the answer.
unsafe fn abort_session(s: &mut ModuleState, syscalls: &super::SyscallTable, member: u8, wid: u8) {
    let Some(join_idx) = alloc_join(s) else {
        return;
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_STREAM_ABORT;
        j.op = super::body_wire::OP_WABORT;
        j.need = 1;
        j.stream_idx = NO_STREAM;
        j.gen
    };
    let sent = match super::body_wire::encode_wabort_req(&mut s.scratch, wid) {
        Ok(n) => dispatch_to_target(s, syscalls, member, join_idx, gen, n),
        Err(_) => false,
    };
    if !sent {
        free_join(s, join_idx);
    }
}

/// Note one member's answer to a stream stage.
unsafe fn stream_answer(
    s: &mut ModuleState,
    join_idx: u16,
    from_target: u8,
    succeeded: bool,
    nak_errno: u8,
    resp: &[u8],
) {
    let j = s.joins[join_idx as usize];
    // A member whose deadline passed is quiet, and may hold its session
    // yet; one that refused has dropped it.
    let quiet = s.members.is_quiet(from_target);
    if let Some(st) = s.streams.get_mut(j.stream_idx as usize) {
        if st.gen == j.stream_gen {
            for r in 0..st.count as usize {
                if st.targets[r] != from_target {
                    continue;
                }
                if succeeded && j.kind == KIND_STREAM_OPEN {
                    st.member_wid[r] = super::body_wire::decode_wopen_resp(resp).unwrap_or(0);
                    st.member_open[r] = 1;
                } else if (succeeded && j.kind == KIND_STREAM_COMMIT) || (!succeeded && !quiet) {
                    st.member_open[r] = 0;
                }
            }
        }
    }
    let j = &mut s.joins[join_idx as usize];
    if !succeeded {
        j.fail = j.fail.wrapping_add(1);
        j.last_errno = nak_errno;
        return;
    }
    j.ack = j.ack.wrapping_add(1);
    if j.kind == KIND_STREAM_COMMIT && j.digest_set == 0 {
        if let Ok(d) = super::body_wire::decode_wcommit_resp(resp) {
            j.digest.copy_from_slice(d);
            j.digest_set = 1;
        }
    }
}

/// Finish a stream stage once every member has answered it. A stage waits
/// for all of them even after one refused, so a session a member opened
/// late is known about and aborted.
///
/// A failed commit may leave some members holding the body: unreferenced,
/// since the writer hears a NAK, and reconciled by scrub and the orphan
/// sweep.
unsafe fn stream_settle(s: &mut ModuleState, syscalls: &super::SyscallTable, join_idx: u16) {
    let j = s.joins[join_idx as usize];
    if j.ack.wrapping_add(j.fail) < j.need {
        return;
    }
    free_join(s, join_idx);
    let sid = j.stream_idx as usize;
    let live = s.streams.get(sid).is_some_and(|st| st.gen == j.stream_gen);
    if j.fail > 0 || !live {
        if live {
            abort_stream_members(s, syscalls, sid);
        }
        emit_nak(
            s,
            j.up_cid,
            if j.last_errno == 0 {
                super::body_wire::ERR_IO
            } else {
                j.last_errno
            },
        );
        s.upstream_naked = s.upstream_naked.wrapping_add(1);
        return;
    }
    let mut out = [0u8; 1 + super::body_wire::DIGEST_LEN];
    let n = if j.kind == KIND_STREAM_OPEN {
        super::body_wire::encode_wopen_resp(&mut out, sid as u8)
    } else if j.kind == KIND_STREAM_APPEND {
        super::body_wire::encode_wappend_resp(&mut out, sid as u8)
    } else {
        free_stream(s, sid);
        super::body_wire::encode_wcommit_resp(&mut out, &j.digest)
    };
    if let Ok(n) = n {
        emit(s, j.up_cid, out.get(..n).unwrap_or(&[]));
    }
    s.upstream_acked = s.upstream_acked.wrapping_add(1);
}

/// WOPEN: rank the replica set for the DECLARED digest (that is
/// what makes streamed placement identical to single-shot) and
/// open a session on every member.
#[allow(
    clippy::needless_range_loop,
    reason = "WOPEN opens a session on each ranked member by index into the target and session tables, kept indexed so no core::panicking path is linked"
)]
unsafe fn handle_stream_open(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let (digest_bytes, total_len) = match super::body_wire::decode_wopen_req(bytes) {
        Ok(v) => v,
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            return;
        }
    };
    let mut digest = [0u8; super::body_wire::DIGEST_LEN];
    digest.copy_from_slice(digest_bytes);
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, &digest, &mut targets_buf);
    if chosen == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
        return;
    }
    let sid = match (0..ROUTER_STREAMS).find(|&i| s.streams[i].in_use == 0) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    {
        let st = &mut s.streams[sid];
        st.in_use = 1;
        st.count = chosen as u8;
        st.gen = st.gen.wrapping_add(1);
        st.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        st.member_wid = [0u8; MAX_FLEET];
        st.member_open = [0u8; MAX_FLEET];
    }
    let stream_gen = s.streams[sid].gen;
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            free_stream(s, sid);
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_STREAM_OPEN;
        j.op = super::body_wire::OP_WOPEN;
        j.need = chosen as u8;
        j.target_count = chosen as u8;
        j.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        j.stream_idx = sid as u8;
        j.stream_gen = stream_gen;
        j.gen
    };
    let req_n = match super::body_wire::encode_wopen_req(&mut s.scratch, &digest, total_len) {
        Ok(n) => n,
        Err(_) => {
            free_join(s, join_idx);
            free_stream(s, sid);
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            return;
        }
    };
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    stream_settle(s, syscalls, join_idx);
}

/// WAPPEND: forward the chunk to every member under its wid.
unsafe fn handle_stream_append(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    let (sid, chunk_len) = match super::body_wire::decode_wappend_req(bytes) {
        Ok((sid, chunk)) => (sid as usize, chunk.len()),
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            return;
        }
    };
    if sid >= ROUTER_STREAMS || s.streams[sid].in_use == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
        return;
    }
    let stream = s.streams[sid];
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            abort_stream_members(s, syscalls, sid);
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_STREAM_APPEND;
        j.op = super::body_wire::OP_WAPPEND;
        j.need = stream.count;
        j.stream_idx = sid as u8;
        j.stream_gen = stream.gen;
        j.gen
    };
    // Re-frame per member: same chunk, that member's wid. The
    // chunk sits at bytes[6..6+len] in the upstream frame.
    for i in 0..stream.count as usize {
        s.scratch[0] = super::body_wire::OP_WAPPEND;
        s.scratch[1] = stream.member_wid[i];
        s.scratch[2..6].copy_from_slice(&(chunk_len as u32).to_le_bytes());
        s.scratch[6..6 + chunk_len].copy_from_slice(&bytes[6..6 + chunk_len]);
        if !dispatch_to_target(s, syscalls, stream.targets[i], join_idx, gen, 6 + chunk_len) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    stream_settle(s, syscalls, join_idx);
}

/// WCOMMIT / WABORT: forward to every member.
unsafe fn handle_stream_ctl(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    bytes: &[u8],
    op: u8,
) {
    let sid = match super::body_wire::decode_wid_req(bytes, op) {
        Ok(w) => w as usize,
        Err(_) => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
            return;
        }
    };
    if sid >= ROUTER_STREAMS || s.streams[sid].in_use == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
        return;
    }
    let stream = s.streams[sid];
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            abort_stream_members(s, syscalls, sid);
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    let kind = if op == super::body_wire::OP_WCOMMIT {
        KIND_STREAM_COMMIT
    } else {
        KIND_STREAM_ABORT
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = kind;
        j.op = op;
        j.need = stream.count;
        j.stream_idx = sid as u8;
        j.stream_gen = stream.gen;
        j.gen
    };
    for i in 0..stream.count as usize {
        s.scratch[0] = op;
        s.scratch[1] = stream.member_wid[i];
        if !dispatch_to_target(s, syscalls, stream.targets[i], join_idx, gen, 2) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    if kind == KIND_STREAM_COMMIT {
        stream_settle(s, syscalls, join_idx);
        return;
    }
    let j = s.joins[join_idx as usize];
    if j.fail == j.need {
        // Abort with every dispatch failed: nothing to wait for.
        free_join(s, join_idx);
        free_stream(s, sid);
        let mut out = [0u8; 1];
        if super::body_wire::encode_wabort_resp(&mut out).is_ok() {
            emit(s, s.up_cid, &out[..1]);
        }
    }
}

unsafe fn apply_join_response(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    join_idx: u16,
    from_target: u8,
    resp: &[u8],
) {
    let (j_op, j_kind, up_cid) = {
        let j = &s.joins[join_idx as usize];
        (j.op, j.kind, j.up_cid)
    };
    let resp_op = super::body_wire::peek_opcode(resp).unwrap_or(0xFF);
    let succeeded = resp_op == j_op;
    let nak_errno = if resp_op == super::body_wire::OP_NAK && resp.len() >= 2 {
        resp[1]
    } else {
        super::body_wire::ERR_IO
    };

    // ── Repair joins: count, free, never touch upstream. ────────
    if j_kind == KIND_REPAIR {
        if succeeded {
            s.repairs_ok = s.repairs_ok.wrapping_add(1);
        } else {
            s.repairs_failed = s.repairs_failed.wrapping_add(1);
        }
        free_join(s, join_idx);
        return;
    }

    // ── Upstream inventory SCAN: the member's page, verbatim. ───
    if j_kind == KIND_ADMIN_SCAN {
        free_join(s, join_idx);
        if succeeded {
            emit(s, up_cid, resp);
        } else {
            emit_nak(s, up_cid, nak_errno);
        }
        return;
    }

    // ── Scrub joins: never touch upstream. ──────────────────────
    if j_kind == KIND_SCRUB_SCAN {
        free_join(s, join_idx);
        scrub_apply_scan(s, syscalls, succeeded, resp);
        return;
    }
    if j_kind == KIND_SCRUB_PROBE {
        let size = super::body_wire::decode_head_resp(resp).unwrap_or(0);
        if succeeded {
            s.joins[join_idx as usize].size = size;
        }
        scrub_apply_probe(s, syscalls, join_idx, from_target, succeeded, nak_errno);
        return;
    }
    if j_kind == KIND_SCRUB_FETCH {
        if succeeded {
            let j = s.joins[join_idx as usize];
            free_join(s, join_idx);
            let members = j.repair_targets;
            let key = if j.keyed != 0 { Some(&j.digest) } else { None };
            spawn_repair_puts(s, syscalls, &members[..j.repair_count as usize], resp, key);
        } else {
            s.joins[join_idx as usize].attempt = s.joins[join_idx as usize].attempt.wrapping_add(1);
            advance_read(s, syscalls, join_idx);
        }
        return;
    }

    if j_kind == KIND_SCRUB_COPY {
        scrub_copy_answer(s, syscalls, join_idx, succeeded, resp);
        return;
    }

    // ── Chunked-stream joins ────────────────────────────────────
    if j_kind == KIND_STREAM_OPEN || j_kind == KIND_STREAM_APPEND || j_kind == KIND_STREAM_COMMIT {
        stream_answer(s, join_idx, from_target, succeeded, nak_errno, resp);
        stream_settle(s, syscalls, join_idx);
        return;
    }
    if j_kind == KIND_STREAM_ABORT {
        let j = &mut s.joins[join_idx as usize];
        j.ack = j.ack.wrapping_add(1);
        let done = j.ack.wrapping_add(j.fail) >= j.need;
        let sid = j.stream_idx;
        if done {
            free_join(s, join_idx);
            if sid != NO_STREAM {
                free_stream(s, sid as usize);
                let mut out = [0u8; 1];
                if super::body_wire::encode_wabort_resp(&mut out).is_ok() {
                    emit(s, up_cid, &out[..1]);
                }
            }
        }
        return;
    }

    match j_op {
        // ── PUT / PUT_KEYED: strict all-must-succeed. ───────────
        super::body_wire::OP_PUT | super::body_wire::OP_PUT_KEYED => {
            // A replica that stored other bytes than were sent has not
            // stored the body.
            let stored = succeeded
                && (j_op == super::body_wire::OP_PUT_KEYED
                    || super::body_wire::decode_put_resp(resp)
                        .is_ok_and(|d| d == &s.joins[join_idx as usize].digest[..]));
            if stored {
                s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
            } else {
                s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
            }
            let j = s.joins[join_idx as usize];
            if j.fail > 0 {
                // Late responses from the other replicas dequeue
                // against a freed (or reused) slot; the gen check
                // in the drain loop drops them as stale.
                emit_nak(s, up_cid, nak_errno);
                free_join(s, join_idx);
                s.upstream_naked = s.upstream_naked.wrapping_add(1);
            } else if j.ack == j.need {
                let mut out = [0u8; 1 + super::body_wire::DIGEST_LEN];
                let enc = if j_op == super::body_wire::OP_PUT_KEYED {
                    super::body_wire::encode_put_keyed_resp(&mut out, &j.digest).is_ok()
                } else {
                    super::body_wire::encode_put_resp(&mut out, &j.digest).is_ok()
                };
                if enc {
                    emit(s, up_cid, &out);
                }
                s.upstream_acked = s.upstream_acked.wrapping_add(1);
                free_join(s, join_idx);
            }
        }

        // ── GET / HEAD / RANGE: forward on success, else fall
        // back through the ranked replicas. ─────────────────────
        super::body_wire::OP_GET | super::body_wire::OP_HEAD | super::body_wire::OP_RANGE => {
            if succeeded {
                emit(s, up_cid, resp);
                s.upstream_acked = s.upstream_acked.wrapping_add(1);
                let j = s.joins[join_idx as usize];
                free_join(s, join_idx);
                if j_op == super::body_wire::OP_GET && j.not_found_mask != 0 {
                    // Read repair: re-PUT to the earlier-ranked
                    // replicas that NAKed NOT_FOUND.
                    let mut members = [0u8; MAX_FLEET];
                    let mut cnt = 0usize;
                    for idx in 0..j.target_count {
                        if j.not_found_mask & (1u16 << idx) != 0 {
                            members[cnt] = j.targets[idx as usize];
                            cnt += 1;
                        }
                    }
                    // Read repair on the CLIENT path stays
                    // content-addressed, and deliberately so: a GET
                    // is `[op][32-byte name]` whether that name is a
                    // content digest or an extent key, so the router
                    // cannot tell them apart here. `j.keyed` is only
                    // ever set by the scrub, which learns it from
                    // `OP_SCAN`.
                    //
                    // The consequence is bounded and self-clearing: a
                    // read-repair of a keyed blob writes one extra
                    // copy under its content hash. That copy is NOT
                    // keyed, so the orphan sweep reclaims it, and the
                    // keyed blob itself is healed by the scrub, which
                    // does know. A leak that collects itself beats a
                    // guess about which kind of name this is.
                    let key = if j.keyed != 0 { Some(&j.digest) } else { None };
                    spawn_repair_puts(s, syscalls, &members[..cnt], resp, key);
                }
            } else {
                {
                    let j = &mut s.joins[join_idx as usize];
                    j.last_errno = read_failure(j.last_errno, nak_errno);
                    if nak_errno == super::body_wire::ERR_NOT_FOUND {
                        j.not_found_mask |= 1u16 << j.attempt;
                    }
                    j.attempt = j.attempt.wrapping_add(1);
                }
                s.read_fallbacks = s.read_fallbacks.wrapping_add(1);
                advance_read(s, syscalls, join_idx);
            }
        }

        // ── DELETE: aggregate; OK if any replica responded OK. ──
        super::body_wire::OP_DELETE => {
            if succeeded {
                s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
                if resp.len() >= 2 && resp[1] != 0 {
                    s.joins[join_idx as usize].existed = 1;
                }
            } else {
                s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
                s.joins[join_idx as usize].last_errno = nak_errno;
            }
            let j = s.joins[join_idx as usize];
            if j.ack.wrapping_add(j.fail) == j.need {
                if j.ack > 0 {
                    let mut out = [0u8; 2];
                    if super::body_wire::encode_delete_resp(&mut out, j.existed != 0).is_ok() {
                        emit(s, up_cid, &out);
                    }
                    s.upstream_acked = s.upstream_acked.wrapping_add(1);
                } else {
                    let errno = if j.last_errno == 0 {
                        super::body_wire::ERR_IO
                    } else {
                        j.last_errno
                    };
                    emit_nak(s, up_cid, errno);
                    s.upstream_naked = s.upstream_naked.wrapping_add(1);
                }
                free_join(s, join_idx);
            }
        }

        _ => {
            emit_nak(s, up_cid, super::body_wire::ERR_BAD_REQ);
            free_join(s, join_idx);
        }
    }
}

/// Repair: re-PUT the body carried by `get_resp` to each member in
/// `members`. Best-effort and one-shot: each repair is a
/// KIND_REPAIR join whose eventual response is counted but never
/// surfaced upstream; a failed repair is retried naturally by the
/// next fallback read or scrub pass over the same digest. Callers
/// are read repair (fallback GET success → NOT_FOUND replicas) and
/// scrub fetch (probe found holders + missers).
unsafe fn spawn_repair_puts(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    members: &[u8],
    get_resp: &[u8],
    keyed: Option<&[u8; super::body_wire::DIGEST_LEN]>,
) {
    let body = match super::body_wire::decode_get_resp(get_resp) {
        Ok(b) => b,
        Err(_) => return,
    };
    // A keyed blob is re-PUT under its KEY. Re-putting it by content
    // would store it under a name nothing looks it up by, which is a
    // repair that silently does not repair — so the key travels with
    // the join rather than being inferred here.
    let req_n = match keyed {
        Some(key) => match super::body_wire::encode_put_keyed_req(&mut s.scratch, key, body) {
            Ok(n) => n,
            Err(_) => return,
        },
        None => match super::body_wire::encode_put_req(&mut s.scratch, body) {
            Ok(n) => n,
            Err(_) => return,
        },
    };
    let repair_op = if keyed.is_some() {
        super::body_wire::OP_PUT_KEYED
    } else {
        super::body_wire::OP_PUT
    };
    for &member_id in members {
        let join_idx = match alloc_join(s) {
            Some(i) => i,
            None => {
                s.repairs_failed = s.repairs_failed.wrapping_add(1);
                continue;
            }
        };
        let gen = {
            let j = &mut s.joins[join_idx as usize];
            j.kind = KIND_REPAIR;
            j.op = repair_op;
            j.need = 1;
            j.gen
        };
        if dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            s.repairs_started = s.repairs_started.wrapping_add(1);
        } else {
            free_join(s, join_idx);
            s.repairs_failed = s.repairs_failed.wrapping_add(1);
        }
    }
}

// ── Background scrub ───────────────────────────────────────────────
//
// One SCAN page per interval; each returned digest becomes a HEAD
// probe of its ranked replica set; a digest present on some ranked
// replicas but NOT_FOUND on others becomes a fetch-from-holder +
// re-PUT-to-missers. All scrub joins are internal — nothing is
// ever written upstream. Targets are walked round-robin over all
// wired channel slots (not the fleet snapshot) so bodies stranded
// on a member that left the fleet still get probed and repaired
// onto the current fleet.
//
// A member's inventory is its directory, so a body is found by the
// member that has it whether or not that member was restarted since.

/// Answer an upstream inventory SCAN from one fleet member.
///
/// Under whole-body replication every selected member holds the same
/// bodies, so one member's page is the inventory. A body that reached
/// only some members is missed on this pass, which is the direction
/// that keeps rather than collects — the caller of a SCAN is a
/// lifecycle sweep, and a sweep that cannot see something leaves it
/// alone. Scrub is what converges the members themselves.
unsafe fn handle_admin_scan(s: &mut ModuleState, syscalls: &super::SyscallTable, bytes: &[u8]) {
    if s.members.count == 0 {
        emit_nak(s, s.up_cid, super::body_wire::ERR_NOT_FOUND);
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
            return;
        }
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_ADMIN_SCAN;
        j.op = super::body_wire::OP_SCAN;
        j.need = 1;
        j.gen
    };
    let req_n = bytes.len().min(s.scratch.len());
    s.scratch[..req_n].copy_from_slice(&bytes[..req_n]);
    if !dispatch_to_target(s, syscalls, 0, join_idx, gen, req_n) {
        free_join(s, join_idx);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
}

/// Send one SCAN page request to the current scrub target.
unsafe fn scrub_kick(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    let target = if s.scrub_target >= s.members.count {
        0
    } else {
        s.scrub_target
    };
    s.scrub_target = target;
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => return, // join table busy — try next interval
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_SCRUB_SCAN;
        j.op = super::body_wire::OP_SCAN;
        j.need = 1;
        j.gen
    };
    let req_n = match super::body_wire::encode_scan_req(
        &mut s.scratch,
        s.scrub_cursor,
        super::body_wire::MAX_SCAN_DIGESTS as u8,
    ) {
        Ok(n) => n,
        Err(_) => {
            free_join(s, join_idx);
            return;
        }
    };
    if dispatch_to_target(s, syscalls, target, join_idx, gen, req_n) {
        s.scrub_scan_inflight = 1;
        s.scrub_scans = s.scrub_scans.wrapping_add(1);
    } else {
        // Dead channel — skip this member so scrub doesn't wedge.
        free_join(s, join_idx);
        scrub_next_target(s);
    }
}

unsafe fn scrub_next_target(s: &mut ModuleState) {
    s.scrub_cursor = 0;
    if s.members.count != 0 {
        let next = s.scrub_target + 1;
        s.scrub_target = if next >= s.members.count { 0 } else { next };
    }
}

unsafe fn scrub_apply_scan(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    succeeded: bool,
    resp: &[u8],
) {
    s.scrub_scan_inflight = 0;
    if !succeeded {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        scrub_next_target(s);
        return;
    }
    let mut digests = [[0u8; super::body_wire::DIGEST_LEN]; super::body_wire::MAX_SCAN_DIGESTS];
    let mut keyed = [0u8; super::body_wire::MAX_SCAN_DIGESTS];
    let (next_cursor, count) =
        match super::body_wire::decode_scan_resp(resp, &mut digests, &mut keyed) {
            Ok(v) => v,
            Err(_) => {
                s.apply_errors = s.apply_errors.wrapping_add(1);
                scrub_next_target(s);
                return;
            }
        };
    s.scrub_cursor = next_cursor;
    if next_cursor == 0 {
        scrub_next_target(s);
    }
    for (i, d) in digests.iter().take(count).enumerate() {
        // Keyed blobs — EC shards — are scrubbed like any other.
        // `keyed` has to travel with the join for that to work: without
        // it the repair re-PUT would store the blob under a content hash
        // instead of its key, which is why the flag is carried rather
        // than recomputed.
        //
        // Placement needs no special case: a keyed blob ranks by its
        // KEY, and `rank_targets` hashes whatever it is given.
        scrub_spawn_probe(s, syscalls, d, keyed[i] != 0);
    }
}

/// HEAD-probe every ranked replica of `digest`.
#[allow(
    clippy::needless_range_loop,
    reason = "the scrub probe HEADs each ranked replica by index into the probe table, kept indexed so no core::panicking path is linked"
)]
unsafe fn scrub_spawn_probe(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    digest: &[u8; super::body_wire::DIGEST_LEN],
    keyed: bool,
) {
    let mut targets_buf = [0u8; MAX_FLEET];
    let chosen = rank_targets(s, digest, &mut targets_buf);
    if chosen < 2 {
        // Single-replica (or empty) placement — nothing to compare.
        return;
    }
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => return, // best-effort: next pass re-covers
    };
    let gen = {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_SCRUB_PROBE;
        j.op = super::body_wire::OP_HEAD;
        j.need = chosen as u8;
        j.target_count = chosen as u8;
        j.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        j.digest = *digest;
        j.keyed = u8::from(keyed);
        j.gen
    };
    s.scratch[0] = super::body_wire::OP_HEAD;
    s.scratch[1..1 + super::body_wire::DIGEST_LEN].copy_from_slice(digest);
    let req_n = 1 + super::body_wire::DIGEST_LEN;
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, req_n) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    let j = s.joins[join_idx as usize];
    if j.fail == j.need {
        free_join(s, join_idx);
        return;
    }
    s.scrub_probes = s.scrub_probes.wrapping_add(1);
}

unsafe fn scrub_apply_probe(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    join_idx: u16,
    from_target: u8,
    succeeded: bool,
    nak_errno: u8,
) {
    {
        let j = &mut s.joins[join_idx as usize];
        let mut rank: Option<u8> = None;
        for i in 0..j.target_count {
            if j.targets[i as usize] == from_target {
                rank = Some(i);
                break;
            }
        }
        if succeeded {
            j.ack = j.ack.wrapping_add(1);
            if let Some(r) = rank {
                j.present_mask |= 1u16 << r;
            }
        } else {
            j.fail = j.fail.wrapping_add(1);
            if nak_errno == super::body_wire::ERR_NOT_FOUND {
                if let Some(r) = rank {
                    j.not_found_mask |= 1u16 << r;
                }
            }
        }
    }
    let j = s.joins[join_idx as usize];
    if j.ack.wrapping_add(j.fail) != j.need {
        return; // more probe responses outstanding
    }
    free_join(s, join_idx);
    if j.not_found_mask == 0 || j.present_mask == 0 {
        // Fully replicated, or nobody has it (lost body — nothing
        // to copy from), or failures were transient (non-NOT_FOUND).
        return;
    }
    if j.size > super::body_wire::MAX_BODY as u64 {
        scrub_queue_copy(s, &j);
    } else {
        scrub_spawn_fetch(s, syscalls, &j);
    }
}

/// The probe's replicas in `mask`, in rank order.
fn ranked_in(probe: &JoinSlot, mask: u16, out: &mut [u8; MAX_FLEET]) -> u8 {
    let mut n = 0usize;
    for i in 0..(probe.target_count as usize).min(MAX_FLEET) {
        if mask & (1u16 << i) != 0 {
            out[n] = probe.targets[i];
            n += 1;
        }
    }
    n as u8
}

/// GET the body from a holder (walking the present replicas), then
/// re-PUT it to the NOT_FOUND replicas.
unsafe fn scrub_spawn_fetch(s: &mut ModuleState, syscalls: &super::SyscallTable, probe: &JoinSlot) {
    let join_idx = match alloc_join(s) {
        Some(i) => i,
        None => {
            s.scrub_fetch_failed = s.scrub_fetch_failed.wrapping_add(1);
            return;
        }
    };
    {
        let j = &mut s.joins[join_idx as usize];
        j.kind = KIND_SCRUB_FETCH;
        j.op = super::body_wire::OP_GET;
        j.need = 1;
        j.digest = probe.digest;
        // Carried onward: the repair at the end of this chain is
        // where it decides between PUT and PUT_KEYED.
        j.keyed = probe.keyed;
        j.target_count = ranked_in(probe, probe.present_mask, &mut j.targets);
        j.repair_count = ranked_in(probe, probe.not_found_mask, &mut j.repair_targets);
    }
    s.scrub_fetches = s.scrub_fetches.wrapping_add(1);
    advance_read(s, syscalls, join_idx);
}

// ── Copying a body larger than one record ──────────────────────────
//
// For each member that lacks it: open a streamed write there for the
// body's digest, read the body range by range from a holder, append each
// range, commit. The store verifies the digest at the commit, so a holder
// with bad bytes costs a retry from the next holder, never a bad copy.
// One request is outstanding at a time, under one join held throughout.

/// Queue the copy a probe found due. A full queue leaves it to the next
/// pass.
unsafe fn scrub_queue_copy(s: &mut ModuleState, probe: &JoinSlot) {
    for c in s.copies.iter_mut() {
        if c.in_use == 0 {
            c.in_use = 1;
            c.digest = probe.digest;
            c.size = probe.size;
            c.off = 0;
            c.holder_at = 0;
            c.missing_at = 0;
            c.holder_count = ranked_in(probe, probe.present_mask, &mut c.holders);
            c.missing_count = ranked_in(probe, probe.not_found_mask, &mut c.missing);
            return;
        }
    }
}

/// Take up the next queued copy, if any.
unsafe fn scrub_copy_start(s: &mut ModuleState, syscalls: &super::SyscallTable) {
    let Some(i) = s.copies.iter().position(|c| c.in_use != 0) else {
        return;
    };
    let Some(join_idx) = alloc_join(s) else {
        return;
    };
    let j = &mut s.joins[join_idx as usize];
    j.kind = KIND_SCRUB_COPY;
    j.need = 1;
    j.stream_idx = i as u8;
    s.copying = 1;
    s.scrub_fetches = s.scrub_fetches.wrapping_add(1);
    scrub_copy_open(s, syscalls, join_idx);
}

/// Send the copy's next request, `n` bytes of `scratch`, to `member`.
unsafe fn scrub_copy_send(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    join_idx: u16,
    member: u8,
    op: u8,
    n: Result<usize, super::body_wire::WireError>,
) -> bool {
    let j = &mut s.joins[join_idx as usize];
    j.op = op;
    let gen = j.gen;
    match n {
        Ok(n) => dispatch_to_target(s, syscalls, member, join_idx, gen, n),
        Err(_) => false,
    }
}

/// Open a write at the member due next, passing over any that cannot be
/// asked. The copy ends when none is left.
unsafe fn scrub_copy_open(s: &mut ModuleState, syscalls: &super::SyscallTable, join_idx: u16) {
    let i = s.joins[join_idx as usize].stream_idx as usize;
    loop {
        let c = s.copies[i];
        if c.missing_at >= c.missing_count {
            s.copies[i].in_use = 0;
            s.copying = 0;
            free_join(s, join_idx);
            return;
        }
        s.copies[i].off = 0;
        s.repairs_started = s.repairs_started.wrapping_add(1);
        let n = super::body_wire::encode_wopen_req(&mut s.scratch, &c.digest, c.size);
        let member = c.missing[c.missing_at as usize];
        if scrub_copy_send(s, syscalls, join_idx, member, super::body_wire::OP_WOPEN, n) {
            return;
        }
        scrub_copy_pass(s, i);
    }
}

/// Give up on the member being written; the next pass finds it again.
unsafe fn scrub_copy_pass(s: &mut ModuleState, i: usize) {
    s.copies[i].missing_at = s.copies[i].missing_at.wrapping_add(1);
    s.repairs_failed = s.repairs_failed.wrapping_add(1);
}

/// Read the next range, from the first holder that can be asked. With no
/// holder left the copy fails.
unsafe fn scrub_copy_read(s: &mut ModuleState, syscalls: &super::SyscallTable, join_idx: u16) {
    let i = s.joins[join_idx as usize].stream_idx as usize;
    loop {
        let c = s.copies[i];
        if c.holder_at >= c.holder_count {
            abort_session(s, syscalls, c.missing[c.missing_at as usize], c.wid);
            s.repairs_failed = s.repairs_failed.wrapping_add(1);
            s.scrub_fetch_failed = s.scrub_fetch_failed.wrapping_add(1);
            s.copies[i].in_use = 0;
            s.copying = 0;
            free_join(s, join_idx);
            return;
        }
        let want = (c.size - c.off).min(super::body_wire::MAX_BODY as u64) as u32;
        let n = super::body_wire::encode_range_req(&mut s.scratch, &c.digest, c.off, want);
        let member = c.holders[c.holder_at as usize];
        if scrub_copy_send(s, syscalls, join_idx, member, super::body_wire::OP_RANGE, n) {
            return;
        }
        s.copies[i].holder_at = c.holder_at.wrapping_add(1);
    }
}

/// Act on the answer to the copy's one outstanding request.
unsafe fn scrub_copy_answer(
    s: &mut ModuleState,
    syscalls: &super::SyscallTable,
    join_idx: u16,
    succeeded: bool,
    resp: &[u8],
) {
    let j = s.joins[join_idx as usize];
    let i = j.stream_idx as usize;
    let c = s.copies[i];
    let member = c.missing[c.missing_at as usize];
    match j.op {
        super::body_wire::OP_WOPEN => match super::body_wire::decode_wopen_resp(resp) {
            Ok(wid) if succeeded => {
                s.copies[i].wid = wid;
                scrub_copy_read(s, syscalls, join_idx);
            }
            _ => {
                scrub_copy_pass(s, i);
                scrub_copy_open(s, syscalls, join_idx);
            }
        },
        super::body_wire::OP_RANGE => {
            let bytes = if succeeded {
                super::body_wire::decode_range_resp(resp).unwrap_or(&[])
            } else {
                &[]
            };
            if bytes.is_empty() || bytes.len() as u64 > c.size - c.off {
                s.copies[i].holder_at = c.holder_at.wrapping_add(1);
                scrub_copy_read(s, syscalls, join_idx);
                return;
            }
            let n = super::body_wire::encode_wappend_req(&mut s.scratch, c.wid, bytes);
            s.copies[i].off = c.off + bytes.len() as u64;
            if !scrub_copy_send(
                s,
                syscalls,
                join_idx,
                member,
                super::body_wire::OP_WAPPEND,
                n,
            ) {
                scrub_copy_pass(s, i);
                scrub_copy_open(s, syscalls, join_idx);
            }
        }
        super::body_wire::OP_WAPPEND if succeeded && c.off < c.size => {
            scrub_copy_read(s, syscalls, join_idx);
        }
        super::body_wire::OP_WAPPEND if succeeded => {
            let n = super::body_wire::encode_wcommit_req(&mut s.scratch, c.wid);
            if !scrub_copy_send(
                s,
                syscalls,
                join_idx,
                member,
                super::body_wire::OP_WCOMMIT,
                n,
            ) {
                scrub_copy_pass(s, i);
                scrub_copy_open(s, syscalls, join_idx);
            }
        }
        super::body_wire::OP_WCOMMIT if succeeded => {
            s.repairs_ok = s.repairs_ok.wrapping_add(1);
            s.copies[i].missing_at = c.missing_at.wrapping_add(1);
            scrub_copy_open(s, syscalls, join_idx);
        }
        super::body_wire::OP_WCOMMIT if c.holder_at + 1 < c.holder_count => {
            // The bytes did not hash to the body's name, or the member
            // could not publish them: once more from the next holder.
            s.repairs_failed = s.repairs_failed.wrapping_add(1);
            s.copies[i].holder_at = c.holder_at.wrapping_add(1);
            scrub_copy_open(s, syscalls, join_idx);
        }
        _ => {
            // Refused, the session is gone with it; unanswered, the
            // member reaps it as idle.
            scrub_copy_pass(s, i);
            scrub_copy_open(s, syscalls, join_idx);
        }
    }
}

unsafe fn emit_nak(s: &mut ModuleState, cid: u32, errno: u8) {
    let mut buf = [0u8; 2];
    if super::body_wire::encode_nak(&mut buf, errno).is_ok() {
        emit(s, cid, &buf);
    }
}
