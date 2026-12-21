// Step body of `clustor_bridge`: loam_decision_wire ⇄ a Clustor replica
// group.
//
// Proposals: each `Propose` is wrapped VERBATIM as the opaque command of a
// `MSG_CLIENT_PROPOSAL`, in the envelope of the partition it names.
//
// Commits: Clustor's committed stream, judged by its `committed_core`
// (position, duplicates, gaps), leaves as one ordered stream of `Committed`
// records, each carrying its entry's full proof: the group's `source`, its
// Raft `term` and `index`, the voter `quorum`, and a `witness` over the
// committed bytes. Nothing in it is dropped: a frame is taken off Clustor's
// channel only once its record is staged for `commits`, and a full channel
// holds the stream.
//
// Snapshots: Clustor's requests and images enter that same stream, so the
// consumer's state is captured as of exactly the commits before the request
// and replaced as of exactly the image's index. The consumer's pieces and
// acknowledgements come back on `snapshot_parts`.
//
// This is where a commit's proof can be assembled and nowhere downstream
// is: only here are the group identity and the raw committed entry both in
// hand. A consumer builds its fence from what the record carries, so
// anything dropped here becomes a fence claim nobody can substantiate.
//
// The quorum in it is the group's own, from the membership Clustor states
// on `leader_state`, and follows every change of it. A partition's commits
// wait until it has been stated once.

use super::committed_core::{self, Capture, CommittedCore, Install, Next};
use super::wire_channels::{self, Read};
use super::{clustor_wire, decision, limits, proof, reply_out};
use fluxor_rt::{dev_wake_self, StepReturn};

/// The most partitions one bridge serves: as many as one `consensus` and
/// `durability` pair hosts.
pub const MAX_PARTITIONS: usize = 64;

/// The longest loam record on any stream here.
const RECORD_MAX: usize = if decision::COMMITTED_HDR + decision::MAX_INNER
    > decision::SNAP_PIECE_HDR + decision::SNAP_PIECE_MAX
{
    decision::COMMITTED_HDR + decision::MAX_INNER
} else {
    decision::SNAP_PIECE_HDR + decision::SNAP_PIECE_MAX
};
/// Reassembly of a record stream: a whole record plus a read's worth.
const ASM: usize = RECORD_MAX * 2;
/// The longest frame Clustor writes to this module.
const FRAME_MAX: usize = clustor_wire::APP_SNAPSHOT_FRAME_MAX;
/// A framed proposal or capture chunk, envelope included.
const OUT_MAX: usize = clustor_wire::PARTITIONED_HDR
    + clustor_wire::APP_SNAPSHOT_HDR
    + if decision::SNAP_PIECE_MAX > super::replica_facade::MAX_COMMAND_BYTES {
        decision::SNAP_PIECE_MAX
    } else {
        super::replica_facade::MAX_COMMAND_BYTES
    };

// A `Propose` travels as one Clustor command, so the largest one loam
// encodes is exactly the largest Clustor takes: a larger record would be
// refused at intake after the proposer had logged it.
const _: () = assert!(
    decision::PROPOSE_HDR + decision::MAX_INNER == super::replica_facade::MAX_COMMAND_BYTES
);
// Clustor keeps commands that begin as its own entries do for itself, and
// refuses them for good.
const _: () = assert!(decision::OP_PROPOSE != clustor_wire::RECORD_LEAD);
// Each buffer holds the largest frame on its stream.
const _: () = assert!(
    FRAME_MAX
        >= super::replica_facade::COMMITTED_ENTRY_HDR + super::replica_facade::MAX_COMMAND_BYTES
);
// A piece answers a peer's copy as it does this node's own.
const _: () = assert!(decision::SNAP_PIECE_MAX <= clustor_wire::XFER_CHUNK_BODY);

const CAPTURE_NONE: u8 = 0;
const CAPTURE_LOCAL: u8 = 1;
const CAPTURE_PORTABLE: u8 = 2;

/// What a partition is owed besides its commits.
#[derive(Clone, Copy)]
#[repr(C)]
struct Owed {
    partition: u16,
    /// A capture Clustor asked for and the stream has not carried yet.
    capture: u8,
    stream: u32,
}

/// How many replicas hold a partition's commits.
#[derive(Clone, Copy)]
#[repr(C)]
struct Quorum {
    partition: u16,
    /// What its configuration requires; 0 marks an empty slot.
    replicas: u8,
}

/// An image frame being passed on: up to `FRAME_MAX` bytes, in pieces.
#[derive(Clone, Copy)]
#[repr(C)]
struct Passing {
    active: u8,
    /// The frame starts the image, ends it, or ends it as given up.
    flags: u8,
    partition: u16,
    term: u64,
    index: u64,
    /// The frame's place in the image.
    offset: u64,
    /// Its bytes in `image`, and how many have been passed on.
    len: u32,
    sent: u32,
}

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    /// When the module's heartbeat line is next due (its step clock, ms).
    pub beat_at_ms: u32,
    pub proposals_in: i32,
    pub entries_in: i32,
    pub snapshot_ctl_in: i32,
    pub parts_in: i32,
    pub leader_state_in: i32,
    pub commits_out: i32,
    pub clustor_out: i32,
    pub snapshot_export_out: i32,
    pub install_ack_out: i32,
    pub group_id: [u8; 16],
    /// Where each partition's stream stands.
    core: CommittedCore<MAX_PARTITIONS>,
    owed: [Owed; MAX_PARTITIONS],
    owed_len: u8,
    quorums: [Quorum; MAX_PARTITIONS],
    /// The quorum the last commit passed on was proved under.
    pub last_quorum: u8,
    passing: Passing,
    image: [u8; FRAME_MAX],
    frame: [u8; FRAME_MAX],
    req_asm: [u8; ASM],
    req_asm_len: usize,
    parts_asm: [u8; ASM],
    parts_asm_len: usize,
    /// The record owed to `commits`. While one is, nothing else is taken
    /// for that stream.
    commit_owed: reply_out::ReplyOut<RECORD_MAX>,
    /// The frame owed to `clustor_out`, `snapshot_export`, `install_ack`.
    propose_owed: reply_out::ReplyOut<OUT_MAX>,
    export_owed: reply_out::ReplyOut<OUT_MAX>,
    ack_owed: reply_out::ReplyOut<16>,
    pub forwarded: u32,
    pub committed: u32,
    pub captures: u32,
    pub images: u32,
    /// Times a partition's stream stopped at a gap to wait for an image.
    pub gaps: u32,
    pub errors: u32,
}

/// # Safety
/// `state_ptr` points to `state_size` zeroed bytes that outlive the module,
/// and `syscalls` to the runtime's table, live as long.
pub unsafe fn init(
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const super::SyscallTable,
) -> i32 {
    if syscalls.is_null() || state_ptr.is_null() {
        return -1;
    }
    if state_size < core::mem::size_of::<ModuleState>() {
        return -2;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.proposals_in = -1;
    s.entries_in = -1;
    s.snapshot_ctl_in = -1;
    s.parts_in = -1;
    s.leader_state_in = -1;
    s.commits_out = -1;
    s.clustor_out = -1;
    s.snapshot_export_out = -1;
    s.install_ack_out = -1;
    s.core = CommittedCore::new();
    0
}

/// # Safety
/// `state_ptr` points to the `ModuleState` `init` initialised, and the
/// runtime steps it from one caller at a time.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    let s = &mut *(state_ptr as *mut ModuleState);
    let Some(sys) = s.syscalls.as_ref() else {
        return StepReturn::error(-1);
    };
    // Each stage that stops at its per-step bound with work left asks for
    // the next pass: bytes left unread do not wake this module again.
    let mut more = propose(s, sys);
    more |= answer(s, sys);
    memberships(s, sys);
    // Images first: one that closes a gap lets the commits held behind it
    // follow in this same step.
    let mut frames = 0;
    while frames < 4 && snapshot_frame(s, sys) {
        frames += 1;
    }
    more |= frames == 4;
    commits(s, sys);
    if more {
        dev_wake_self(sys);
    }
    StepReturn::Continue
}

/// The replicas that have an entry on disk once `m` lets it commit: a
/// majority of the voters and, while a change is under way, of the joint
/// set too, so at least the larger of the two. A group that commits from
/// memory proves nothing on any disk but this node's, which is a quorum
/// of one.
fn quorum_of(m: &clustor_wire::MembershipState) -> u8 {
    if m.durability_mode == super::types::DUR_RELAXED {
        return 1;
    }
    let majority = |set: u8| set.count_ones() as u8 / 2 + 1;
    let current = majority(m.membership.current);
    match m.membership.joint {
        0 => current,
        joint => current.max(majority(joint)),
    }
}

/// `MSG_MEMBERSHIP_STATE` → each partition's quorum. The newest record
/// stands; the other types on the port are not this module's.
unsafe fn memberships(s: &mut ModuleState, sys: &super::SyscallTable) {
    let mut buf = [0u8; clustor_wire::MEMBERSHIP_STATE_LEN];
    while let Some((msg_type, n)) = wire_channels::next_msg(sys, s.leader_state_in, &mut buf) {
        if msg_type != clustor_wire::MSG_MEMBERSHIP_STATE {
            continue;
        }
        let Some(m) = clustor_wire::decode_membership_state(&buf[..n as usize]) else {
            s.errors = s.errors.wrapping_add(1);
            continue;
        };
        let at = s
            .quorums
            .iter()
            .position(|q| q.replicas == 0 || q.partition == m.partition_id);
        match at {
            Some(i) => {
                s.quorums[i] = Quorum {
                    partition: m.partition_id,
                    replicas: quorum_of(&m),
                }
            }
            None => s.errors = s.errors.wrapping_add(1),
        }
    }
}

/// Read what `chan` has into a reassembly buffer. True when the buffer
/// filled, so the channel may hold more.
unsafe fn refill(sys: &super::SyscallTable, chan: i32, asm: &mut [u8], len: &mut usize) -> bool {
    while *len < asm.len() {
        let space = asm.len() - *len;
        let n = (sys.channel_read)(chan, asm.as_mut_ptr().add(*len), space);
        if n <= 0 {
            return false;
        }
        *len += (n as usize).min(space);
    }
    true
}

/// Drop the first `n` bytes of a reassembly buffer.
fn consume(asm: &mut [u8], len: &mut usize, n: usize) {
    if n > 0 && n <= *len {
        asm.copy_within(n..*len, 0);
        *len -= n;
    }
}

/// Frame `body` for `partition` into an owed record.
fn frame_partitioned<const N: usize>(
    out: &mut reply_out::ReplyOut<N>,
    partition: u16,
    msg_type: u8,
    body: &[u8],
) -> bool {
    let mut f = [0u8; N];
    let total = clustor_wire::PARTITIONED_HDR + body.len();
    if total > N || body.len() > u16::MAX as usize {
        return false;
    }
    f[..2].copy_from_slice(&partition.to_le_bytes());
    f[2] = msg_type;
    f[3..5].copy_from_slice(&(body.len() as u16).to_le_bytes());
    f[clustor_wire::PARTITIONED_HDR..total].copy_from_slice(body);
    out.stage(&f[..total])
}

/// `Propose` records → `MSG_CLIENT_PROPOSAL`s. True when work is left for
/// the next pass.
unsafe fn propose(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    if s.proposals_in < 0 || s.clustor_out < 0 {
        return false;
    }
    if !s.propose_owed.flush(sys.channel_write, s.clustor_out) {
        // The refused write wakes this module when the channel drains.
        return false;
    }
    let mut more = refill(sys, s.proposals_in, &mut s.req_asm, &mut s.req_asm_len);
    let mut off = 0usize;
    let mut taken = 0;
    while taken < limits::OPS_PER_STEP {
        taken += 1;
        let rec = match decision::record_len(&s.req_asm[off..s.req_asm_len]) {
            Ok(Some(n)) => &s.req_asm[off..off + n],
            Ok(None) => break,
            Err(_) => {
                // Not a decision record; skip a byte to resync.
                s.errors = s.errors.wrapping_add(1);
                off += 1;
                continue;
            }
        };
        off += rec.len();
        let Ok(p) = decision::decode_propose(rec) else {
            s.errors = s.errors.wrapping_add(1);
            continue;
        };
        if !frame_partitioned(
            &mut s.propose_owed,
            p.partition,
            clustor_wire::MSG_CLIENT_PROPOSAL,
            rec,
        ) {
            s.errors = s.errors.wrapping_add(1);
            continue;
        }
        s.forwarded = s.forwarded.wrapping_add(1);
        if !s.propose_owed.flush(sys.channel_write, s.clustor_out) {
            more = false;
            break;
        }
        more |= taken == limits::OPS_PER_STEP;
    }
    consume(&mut s.req_asm, &mut s.req_asm_len, off);
    more
}

/// The consumer's capture pieces and acknowledgements → Clustor's. True
/// when work is left for the next pass.
unsafe fn answer(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    if s.parts_in < 0 {
        return false;
    }
    let mut off = 0usize;
    let mut more = refill(sys, s.parts_in, &mut s.parts_asm, &mut s.parts_asm_len);
    let mut taken = 0;
    while taken < limits::OPS_PER_STEP {
        taken += 1;
        if !s
            .export_owed
            .flush(sys.channel_write, s.snapshot_export_out)
            || !s.ack_owed.flush(sys.channel_write, s.install_ack_out)
        {
            // The refused write wakes this module when the channel drains.
            more = false;
            break;
        }
        more |= taken == limits::OPS_PER_STEP;
        let rec = match decision::record_len(&s.parts_asm[off..s.parts_asm_len]) {
            Ok(Some(n)) => &s.parts_asm[off..off + n],
            Ok(None) => break,
            Err(_) => {
                s.errors = s.errors.wrapping_add(1);
                off += 1;
                continue;
            }
        };
        off += rec.len();
        if let Ok((h, bytes)) = decision::decode_snap_piece(rec) {
            let capture = if h.flags & decision::SNAP_PORTABLE != 0 {
                Capture::Portable { xfer_id: h.stream }
            } else {
                Capture::Local {
                    capture_id: h.stream,
                }
            };
            let mut out = [0u8; OUT_MAX];
            let framed = committed_core::encode_capture_chunk(
                &mut out,
                capture,
                h.term,
                h.index,
                h.offset,
                h.flags & decision::SNAP_END != 0,
                bytes,
            );
            let sent = s.snapshot_export_out >= 0
                && framed.is_some_and(|(mt, n)| {
                    frame_partitioned(&mut s.export_owed, h.partition, mt, &out[..n])
                });
            if !sent {
                s.errors = s.errors.wrapping_add(1);
            }
        } else if let Ok(d) = decision::decode_snap_done(rec) {
            if d.installed {
                if s.install_ack_out >= 0 {
                    let _ = frame_partitioned(
                        &mut s.ack_owed,
                        d.partition,
                        clustor_wire::MSG_APP_SNAPSHOT_INSTALLED,
                        &committed_core::encode_install_ack(d.index),
                    );
                }
            } else {
                // The state is neither the old one nor the image's. Hold
                // the partition's commits until another image replaces it
                // whole: any will do, so its position is forgotten.
                let _ = s.core.reseed(d.partition, 0, 0);
                s.errors = s.errors.wrapping_add(1);
            }
        } else {
            s.errors = s.errors.wrapping_add(1);
        }
    }
    let _ = s
        .export_owed
        .flush(sys.channel_write, s.snapshot_export_out);
    let _ = s.ack_owed.flush(sys.channel_write, s.install_ack_out);
    consume(&mut s.parts_asm, &mut s.parts_asm_len, off);
    more
}

/// Take one frame off `snapshot_ctl`, after passing on what the last one
/// left. False when there is nothing more to do this step.
unsafe fn snapshot_frame(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    if s.snapshot_ctl_in < 0 || s.commits_out < 0 {
        return false;
    }
    if !pass_image(s, sys) || !send_captures(s, sys) {
        return false;
    }
    let (pid, msg_type, n) =
        match wire_channels::read_partitioned(sys, s.snapshot_ctl_in, &mut s.frame) {
            Read::Frame((pid, mt), n) => (pid, mt, n as usize),
            Read::Empty => return false,
            Read::Oversize(_) => {
                s.errors = s.errors.wrapping_add(1);
                return true;
            }
        };
    if let Some(capture) = committed_core::capture_request(msg_type, &s.frame[..n]) {
        owe_capture(s, pid, capture);
        return true;
    }
    let (flags, body, at) = match s.core.install(pid, msg_type, &s.frame[..n]) {
        Ok(Some(Install::Chunk { body, begins, .. })) => (begin_flag(begins), body, None),
        Ok(Some(Install::Reset {
            base_index,
            base_term,
            body,
            begins,
            ..
        })) => {
            s.images = s.images.wrapping_add(1);
            (
                begin_flag(begins) | decision::SNAP_END,
                body,
                Some((base_term, base_index)),
            )
        }
        // Everything in it has gone down the stream already. The
        // consumer says when it has applied it.
        Ok(Some(Install::Held { base_index, .. })) => {
            (decision::SNAP_END, &[][..], Some((0, base_index)))
        }
        Ok(Some(Install::Abandoned { .. })) => (decision::SNAP_ABORT, &[][..], None),
        Ok(Some(Install::Begin { .. })) | Ok(None) => return true,
        Err(_) => {
            s.errors = s.errors.wrapping_add(1);
            return true;
        }
    };
    let (term, index, offset) = match (at, clustor_wire::decode_app_snapshot_chunk(&s.frame[..n])) {
        (_, Some((term, index, offset, _, _))) => (term, index, offset),
        (Some((term, index)), None) => (term, index, 0),
        (None, None) => (0, 0, 0),
    };
    let len = body.len();
    s.image[..len].copy_from_slice(body);
    s.passing = Passing {
        active: 1,
        flags,
        partition: pid,
        term,
        index,
        offset,
        len: len as u32,
        sent: 0,
    };
    pass_image(s, sys)
}

fn begin_flag(begins: bool) -> u8 {
    if begins {
        decision::SNAP_BEGIN
    } else {
        0
    }
}

/// Pass the image frame in hand on, in pieces. True when none is left.
unsafe fn pass_image(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    while s.passing.active != 0 {
        if !s.commit_owed.flush(sys.channel_write, s.commits_out) {
            return false;
        }
        let p = &mut s.passing;
        let (from, len) = (p.sent as usize, p.len as usize);
        let to = (from + decision::SNAP_PIECE_MAX).min(len);
        let mut flags = p.flags;
        if from > 0 {
            flags &= !decision::SNAP_BEGIN;
        }
        if to < len {
            flags &= !decision::SNAP_END;
        }
        let head = decision::SnapHead {
            partition: p.partition,
            flags,
            stream: 0,
            term: p.term,
            index: p.index,
            offset: p.offset + from as u64,
        };
        p.sent = to as u32;
        if to == len {
            p.active = 0;
        }
        let mut out = [0u8; RECORD_MAX];
        match decision::encode_snap_piece(
            &mut out,
            decision::OP_SNAP_IMAGE,
            &head,
            &s.image[from..to],
        ) {
            Ok(n) if s.commit_owed.stage(&out[..n]) => {}
            _ => s.errors = s.errors.wrapping_add(1),
        }
    }
    s.commit_owed.flush(sys.channel_write, s.commits_out)
}

/// Note a capture to ask the consumer for. A newer request for a partition
/// replaces one the stream has not carried: Clustor gave up on that one.
fn owe_capture(s: &mut ModuleState, partition: u16, capture: Capture) {
    let (kind, stream) = match capture {
        Capture::Local { capture_id } => (CAPTURE_LOCAL, capture_id),
        Capture::Portable { xfer_id } => (CAPTURE_PORTABLE, xfer_id),
    };
    let used = s.owed_len as usize;
    let mut at = used;
    for i in 0..used {
        // A node's own capture and a peer's copy can both be wanted.
        if s.owed[i].capture == CAPTURE_NONE
            || (s.owed[i].partition == partition && s.owed[i].capture == kind)
        {
            at = i;
            break;
        }
    }
    let Some(o) = s.owed.get_mut(at) else {
        s.errors = s.errors.wrapping_add(1);
        return;
    };
    *o = Owed {
        partition,
        capture: kind,
        stream,
    };
    if at == used {
        s.owed_len += 1;
    }
}

/// Put the captures owed into the stream. One of a partition whose image is
/// half-fed waits for the image: there is no state to capture. False when
/// the stream is full.
unsafe fn send_captures(s: &mut ModuleState, sys: &super::SyscallTable) -> bool {
    for i in 0..s.owed_len as usize {
        let o = s.owed[i];
        if o.capture == CAPTURE_NONE || s.core.holding(o.partition) {
            continue;
        }
        if !s.commit_owed.flush(sys.channel_write, s.commits_out) {
            return false;
        }
        let head = decision::SnapHead {
            partition: o.partition,
            flags: if o.capture == CAPTURE_PORTABLE {
                decision::SNAP_PORTABLE
            } else {
                0
            },
            stream: o.stream,
            term: s.core.last_term(o.partition),
            index: s.core.cursor(o.partition),
            offset: 0,
        };
        let mut out = [0u8; decision::SNAP_CAPTURE_LEN];
        if let Ok(n) = decision::encode_snap_capture(&mut out, &head) {
            let _ = s.commit_owed.stage(&out[..n]);
        }
        s.owed[i].capture = CAPTURE_NONE;
        s.captures = s.captures.wrapping_add(1);
    }
    s.commit_owed.flush(sys.channel_write, s.commits_out)
}

/// `MSG_COMMITTED_ENTRY` → `Committed`, in order, none lost.
unsafe fn commits(s: &mut ModuleState, sys: &super::SyscallTable) {
    if s.entries_in < 0 || s.commits_out < 0 || s.passing.active != 0 {
        return;
    }
    while s.commit_owed.flush(sys.channel_write, s.commits_out) {
        let (msg_type, n) = match wire_channels::peek_msg(sys, s.entries_in, &mut s.frame) {
            Read::Frame(mt, n) => (mt, n),
            Read::Empty => return,
            // Dropped whole by the reader; the core sees the gap.
            Read::Oversize(_) => {
                s.errors = s.errors.wrapping_add(1);
                continue;
            }
        };
        if msg_type == clustor_wire::MSG_COMMITTED_ENTRY {
            match s.core.next(&s.frame[..n as usize]) {
                Ok(Next::Apply(entry)) => {
                    let known = s
                        .quorums
                        .iter()
                        .find(|q| q.replicas != 0 && q.partition == entry.partition_id);
                    // Left where it is: its proof cannot be written yet.
                    let Some(quorum) = known.map(|q| q.replicas) else {
                        return;
                    };
                    s.last_quorum = quorum;
                    let _ = s.core.applied(&entry);
                    // Clustor's log also carries entries of its own and of
                    // any other consumer of the group. They take their
                    // place in it and mean nothing here.
                    if let Ok(p) = decision::decode_propose(entry.command) {
                        let source = proof::commit_source(&s.group_id, entry.partition_id);
                        let proof = decision::CommitProof {
                            source,
                            term: entry.term,
                            index: entry.index,
                            quorum,
                            witness: proof::commit_witness(
                                &source,
                                entry.term,
                                entry.index,
                                entry.command,
                            ),
                        };
                        let head = decision::CommitHead {
                            plane: p.plane,
                            partition: entry.partition_id,
                            flags: decision::COMMIT_LOG,
                            id: p.correlation_id,
                            correlation_id: 0,
                        };
                        let mut out = [0u8; RECORD_MAX];
                        match decision::encode_committed(&mut out, &head, &proof, p.inner) {
                            Ok(m) if s.commit_owed.stage(&out[..m]) => {
                                s.committed = s.committed.wrapping_add(1);
                            }
                            _ => s.errors = s.errors.wrapping_add(1),
                        }
                    }
                }
                Ok(Next::Duplicate { .. }) => {}
                // Left where it is: an image may be on its way to cover
                // it. Counted, so a stream that truly lost entries shows.
                Ok(Next::Gap { .. }) => {
                    s.gaps = s.gaps.wrapping_add(1);
                    return;
                }
                Ok(Next::Hold { .. }) => return,
                Err(_) => s.errors = s.errors.wrapping_add(1),
            }
        }
        wire_channels::discard_msg(sys, s.entries_in, n);
    }
}
