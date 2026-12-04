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
//          ranked by rendezvous order over the body's first 32
//          bytes (zero-padded). All-must-succeed semantics: any
//          target NAK causes an upstream NAK.
//   - GET/HEAD: serial fallback through the ranked replica set.
//          The primary is tried first; a NAK (or a dead channel)
//          advances to the next-ranked replica. Only when every
//          ranked replica has failed is a NAK forwarded upstream.
//   - READ REPAIR: when a GET succeeds on a fallback replica and
//          one or more earlier-ranked replicas NAKed NOT_FOUND,
//          the returned body is re-PUT to those replicas
//          (best-effort, one-shot, never surfaced upstream).
//   - DELETE: fans out to the full ranked replica set (a primary-
//          only delete would strand the blob on secondaries).
//          Upstream response is DeleteResp(existed = OR of replica
//          flags) if any replica responded OK; NAK only when every
//          replica failed.
//   - SCRUB: when `scrub_interval` is nonzero, the router
//          periodically SCANs each target's digest inventory,
//          HEAD-probes every digest's ranked replica set, and
//          re-replicates bodies missing from ranked replicas —
//          under-replication is found and healed without waiting
//          for a client read.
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

/// Concurrent upstream streams the router can fan out.
/// Streamed writes the router fans out at once: one per streamed composed
/// write the admin plane can hold.
const ROUTER_STREAMS: usize = super::limits::ADMIN_STREAMED_PUTFILE;

use super::member_io::{now_ms, Inflight, MemberPull, Members};
use super::placement::Fleet;
use super::placement_wire::MAX_FLEET;
use fluxor_rt::StepReturn;

/// Member port pairs this router wires.
pub const MEMBERS: usize = super::limits::ROUTER_MEMBERS;

/// Per-target FIFO entry: which join slot (and which incarnation of
/// it) this downstream response is expected to satisfy. Channels
/// are FIFO so the per-target dequeue head matches response order.
/// Aggregated per-upstream-request state.
///
/// PUT: `need` replicas fanned, `ack`/`fail` counted, first OK
/// digest captured for the upstream PutResp.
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
    pub last_errno: u8, // most recent downstream NAK answer
    pub gen: u16,       // incarnation stamp (stale-response guard)
    pub not_found_mask: u16,
    pub present_mask: u16, // SCRUB_PROBE: ranked indices that HeadResp'd
    pub repair_count: u8,  // SCRUB_FETCH: members to re-PUT on success
    pub stream_idx: u8,    // KIND_STREAM_*: which RouterStream
    /// The correlation id of the upstream request this join answers.
    pub up_cid: u32,
    pub range_off: u64, // OP_RANGE walk: request offset
    pub range_len: u32, // OP_RANGE walk: request length
    pub repair_targets: [u8; MAX_FLEET],
    pub targets: [u8; MAX_FLEET],
    /// PUT: digest from the first replica OK. GET/HEAD: the
    /// requested digest (needed to re-encode fallback requests).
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
    pub member_wid: [u8; MAX_FLEET],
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
    pub ticks: u32,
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
    /// Background scrub: every `scrub_interval` ticks (0 = scrub
    /// off) the router SCANs one page of one target's digest
    /// inventory, HEAD-probes each digest's ranked replica set,
    /// and re-replicates bodies that are present somewhere but
    /// missing from a ranked replica. Targets are walked
    /// round-robin over ALL wired members — so bodies stranded
    /// on a member that left the fleet still get probed (and
    /// repaired onto the current fleet).
    pub scrub_interval: u32,
    pub scrub_target: u8,
    pub scrub_cursor: u32,
    pub scrub_scan_inflight: u8,
    pub scrub_scans: u32,
    pub scrub_probes: u32,
    pub scrub_fetches: u32,
    pub scrub_fetch_failed: u32,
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
    scrub_interval: u32,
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
    s.scrub_interval = scrub_interval;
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

fn body_key_from_bytes(body: &[u8]) -> [u8; super::placement::DIGEST_LEN] {
    let mut k = [0u8; super::placement::DIGEST_LEN];
    let take = body.len().min(super::placement::DIGEST_LEN);
    k[..take].copy_from_slice(&body[..take]);
    k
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
    s.ticks = s.ticks.wrapping_add(1);

    let syscalls = match s.syscalls.as_ref() {
        Some(t) => t,
        None => return StepReturn::error(-1),
    };
    s.now_ms = now_ms(syscalls);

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
    if s.scrub_interval != 0
        && s.members.count != 0
        && s.scrub_scan_inflight == 0
        && s.ticks.is_multiple_of(s.scrub_interval)
        && admits(s)
    {
        scrub_kick(s, syscalls);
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
    StepReturn::Continue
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
    // Compute placement: rendezvous over the body's first 32 bytes.
    let key = body_key_from_bytes(body);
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
        j.digest_set = 1;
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
        j.last_errno = super::body_wire::ERR_IO;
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
    if bytes.len() < 1 + super::body_wire::DIGEST_LEN {
        emit_nak(s, s.up_cid, super::body_wire::ERR_BAD_REQ);
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return;
    }
    let mut key = [0u8; super::placement::DIGEST_LEN];
    key.copy_from_slice(&bytes[1..1 + super::body_wire::DIGEST_LEN]);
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
    // Forward the request bytes verbatim to every ranked replica.
    s.scratch[..bytes.len()].copy_from_slice(bytes);
    let gen = s.joins[join_idx as usize].gen;
    for i in 0..chosen {
        let member_id = targets_buf[i];
        if !dispatch_to_target(s, syscalls, member_id, join_idx, gen, bytes.len()) {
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

/// Best-effort WABORT to every member of a failing stream, then
/// free it. The caller owns the upstream NAK.
unsafe fn abort_stream_members(s: &mut ModuleState, syscalls: &super::SyscallTable, sid: usize) {
    let stream = s.streams[sid];
    for i in 0..stream.count as usize {
        let member = stream.targets[i];
        let join_idx = match alloc_join(s) {
            Some(idx) => idx,
            None => continue,
        };
        let gen = {
            let j = &mut s.joins[join_idx as usize];
            j.kind = KIND_STREAM_ABORT;
            j.op = super::body_wire::OP_WABORT;
            j.need = 1;
            j.stream_idx = 0xFF; // fire-and-forget: no upstream reply
            j.gen
        };
        let req_n = match super::body_wire::encode_wabort_req(&mut s.scratch, stream.member_wid[i])
        {
            Ok(n) => n,
            Err(_) => {
                free_join(s, join_idx);
                continue;
            }
        };
        if !dispatch_to_target(s, syscalls, member, join_idx, gen, req_n) {
            free_join(s, join_idx);
        }
    }
    free_stream(s, sid);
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
        st.targets[..chosen].copy_from_slice(&targets_buf[..chosen]);
        st.member_wid = [0u8; MAX_FLEET];
    }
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
    let j = s.joins[join_idx as usize];
    if j.fail > 0 {
        free_join(s, join_idx);
        abort_stream_members(s, syscalls, sid);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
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
    let j = s.joins[join_idx as usize];
    if j.fail > 0 {
        free_join(s, join_idx);
        abort_stream_members(s, syscalls, sid);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    }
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
        j.gen
    };
    for i in 0..stream.count as usize {
        s.scratch[0] = op;
        s.scratch[1] = stream.member_wid[i];
        if !dispatch_to_target(s, syscalls, stream.targets[i], join_idx, gen, 2) {
            s.joins[join_idx as usize].fail = s.joins[join_idx as usize].fail.wrapping_add(1);
        }
    }
    let j = s.joins[join_idx as usize];
    if j.fail > 0 && kind == KIND_STREAM_COMMIT {
        free_join(s, join_idx);
        abort_stream_members(s, syscalls, sid);
        emit_nak(s, s.up_cid, super::body_wire::ERR_IO);
    } else if j.fail == j.need {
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

    // ── Chunked-stream joins ────────────────────────────────────
    if j_kind == KIND_STREAM_OPEN {
        let sid = s.joins[join_idx as usize].stream_idx as usize;
        if succeeded {
            // Record which wid THIS member assigned.
            let wid = super::body_wire::decode_wopen_resp(resp).unwrap_or(0);
            let j = s.joins[join_idx as usize];
            for r in 0..j.target_count as usize {
                if j.targets[r] == from_target && sid < ROUTER_STREAMS {
                    s.streams[sid].member_wid[r] = wid;
                    break;
                }
            }
            s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
            let j = s.joins[join_idx as usize];
            if j.ack == j.need {
                free_join(s, join_idx);
                let mut out = [0u8; 2];
                if super::body_wire::encode_wopen_resp(&mut out, sid as u8).is_ok() {
                    emit(s, up_cid, &out[..2]);
                }
                s.upstream_acked = s.upstream_acked.wrapping_add(1);
            }
        } else {
            free_join(s, join_idx);
            abort_stream_members(s, syscalls, sid);
            emit_nak(s, up_cid, nak_errno);
            s.upstream_naked = s.upstream_naked.wrapping_add(1);
        }
        return;
    }
    if j_kind == KIND_STREAM_APPEND {
        let sid = s.joins[join_idx as usize].stream_idx as usize;
        if succeeded {
            s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
            let j = s.joins[join_idx as usize];
            if j.ack == j.need {
                free_join(s, join_idx);
                let mut out = [0u8; 2];
                if super::body_wire::encode_wappend_resp(&mut out, sid as u8).is_ok() {
                    emit(s, up_cid, &out[..2]);
                }
                s.upstream_acked = s.upstream_acked.wrapping_add(1);
            }
        } else {
            free_join(s, join_idx);
            abort_stream_members(s, syscalls, sid);
            emit_nak(s, up_cid, nak_errno);
            s.upstream_naked = s.upstream_naked.wrapping_add(1);
        }
        return;
    }
    if j_kind == KIND_STREAM_COMMIT {
        let sid = s.joins[join_idx as usize].stream_idx as usize;
        if succeeded {
            if s.joins[join_idx as usize].digest_set == 0 {
                if let Ok(d) = super::body_wire::decode_wcommit_resp(resp) {
                    s.joins[join_idx as usize].digest.copy_from_slice(d);
                    s.joins[join_idx as usize].digest_set = 1;
                }
            }
            s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
            let j = s.joins[join_idx as usize];
            if j.ack == j.need {
                free_join(s, join_idx);
                free_stream(s, sid);
                let mut out = [0u8; 1 + super::body_wire::DIGEST_LEN];
                if super::body_wire::encode_wcommit_resp(&mut out, &j.digest).is_ok() {
                    emit(s, up_cid, &out);
                }
                s.upstream_acked = s.upstream_acked.wrapping_add(1);
            }
        } else {
            // Some members may have already committed — their blobs
            // are unreferenced (writer hears a NAK) and scrub/GC
            // reconciles. Nothing partial is ever *served*: reads
            // resolve by digest, and the digest was never returned.
            free_join(s, join_idx);
            abort_stream_members(s, syscalls, sid);
            emit_nak(s, up_cid, nak_errno);
            s.upstream_naked = s.upstream_naked.wrapping_add(1);
        }
        return;
    }
    if j_kind == KIND_STREAM_ABORT {
        let j = &mut s.joins[join_idx as usize];
        j.ack = j.ack.wrapping_add(1);
        let done = j.ack.wrapping_add(j.fail) >= j.need;
        let sid = j.stream_idx;
        if done {
            free_join(s, join_idx);
            if sid != 0xFF {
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
            if succeeded {
                s.joins[join_idx as usize].ack = s.joins[join_idx as usize].ack.wrapping_add(1);
                if s.joins[join_idx as usize].digest_set == 0 {
                    if let Ok(d) = super::body_wire::decode_put_resp(resp) {
                        s.joins[join_idx as usize].digest.copy_from_slice(d);
                        s.joins[join_idx as usize].digest_set = 1;
                    }
                }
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
                if j.digest_set == 0 {
                    emit_nak(s, up_cid, super::body_wire::ERR_IO);
                    s.upstream_naked = s.upstream_naked.wrapping_add(1);
                } else {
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
                }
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
                    j.last_errno = nak_errno;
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
// Coverage note: body_store's slot table is rehydrated lazily
// after a restart, so a freshly-rebooted member reports only what
// this boot has touched. Scrub still converges because every
// member is scanned — a digest is probed as long as ANY member
// remembers it. A disk-inventory (READDIR-backed) scan is the
// remaining gap for an all-members-rebooted-at-once fleet.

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
    scrub_spawn_fetch(s, syscalls, &j);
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
        let mut cnt = 0usize;
        for i in 0..probe.target_count {
            if probe.present_mask & (1u16 << i) != 0 {
                j.targets[cnt] = probe.targets[i as usize];
                cnt += 1;
            }
        }
        j.target_count = cnt as u8;
        let mut rc = 0usize;
        for i in 0..probe.target_count {
            if probe.not_found_mask & (1u16 << i) != 0 {
                j.repair_targets[rc] = probe.targets[i as usize];
                rc += 1;
            }
        }
        j.repair_count = rc as u8;
    }
    s.scrub_fetches = s.scrub_fetches.wrapping_add(1);
    advance_read(s, syscalls, join_idx);
}

unsafe fn emit_nak(s: &mut ModuleState, cid: u32, errno: u8) {
    let mut buf = [0u8; 2];
    if super::body_wire::encode_nak(&mut buf, errno).is_ok() {
        emit(s, cid, &buf);
    }
}
