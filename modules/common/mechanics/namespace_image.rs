// The namespace router's share of a replicated log: what it knows of each
// partition, and the partition's whole state as an image, written out when
// the log wants to forget its past and put in place when this node's own
// state is behind what the log still holds. Mounted by
// `namespace_pic_body.rs`, whose state it works on.
//
// A PARTITION is one ordered log's keys: every key of a root is in one
// (`decision::partition_of`), and so are the leases and the deletion
// reservations judged with them. Each has a position, the last log entry its
// state includes, and an entry at or below it is never applied twice.
//
// An IMAGE is a run of frames, `[len:u16][record]`, of records this module's
// own log also takes:
//
//   PartState        the position, and the reservations
//   LeaseRestore     one per lease entry, in table order
//   BindingRestore   one per key, tombstones too, in (root, path) order
//
// Two replicas at one position write the same bytes but for the table's
// order, and the order of the bindings is what lets one be merged into a
// snapshot generation without holding it.

use super::super::{decision, limits, reply_out, snapshot, state, wire, SyscallTable};
use super::{ModuleState, GC_RESERVE_MAX};

/// Nodes whose last reservation record a partition remembers, by the low
/// bits of their id: past the voters a group may have.
pub const GC_NODES: usize = 8;

/// A deletion reservation: the id, and which node's sweep holds it.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Reservation {
    pub taken: u8,
    pub len: u8,
    /// The id of the record that took it: its node in the high byte.
    pub id: u32,
    /// The stamp of that record.
    pub at: u64,
    pub hash: u64,
    pub oid: [u8; limits::MAX_OBJECT_ID],
}

impl Reservation {
    fn is(&self, hash: u64, oid: &[u8]) -> bool {
        self.taken != 0 && self.hash == hash && self.oid.get(..self.len as usize) == Some(oid)
    }

    /// Whether it still stands at `now`, a stamp the record being judged
    /// carries. A node that stopped mid-sweep would otherwise refuse every
    /// volume flush for good. Either side without a clock proves nothing
    /// about time, so it stands.
    fn stands(&self, now: u64) -> bool {
        self.taken != 0
            && (self.at == 0
                || now == 0
                || now <= self.at.saturating_add(limits::GC_RESERVE_TTL_MS))
    }
}

/// Whether id `a` was given after `b` by the same node. The count is the
/// low 24 bits, and wraps.
fn id_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) << 8) as i32 > 0
}

/// One partition's state besides its bindings, which share the arena.
#[repr(C)]
pub struct PartState {
    /// This start's boot record has been applied: the state holds
    /// everything the group had committed when this node started.
    pub ready: u8,
    /// The log handed over is not the one this state came from.
    pub foreign: u8,
    /// This start's boot record went by while `foreign`.
    pub booted: u8,
    /// An image is being loaded straight into the arena: what is there is
    /// neither the old state nor the new.
    pub partial: u8,
    /// An image of it could not be put in place, and the log went on from
    /// there: no commit of it applies until another image does.
    pub behind: u8,
    /// The state is whole, and this module's log does not hold it.
    pub unlogged: u8,
    pub has_proof: u8,
    /// The log position the state is of.
    pub term: u64,
    pub index: u64,
    /// Proof of the last commit applied, while `has_proof`.
    pub last_proof: decision::CommitProof,
    /// Object ids a lifecycle sweep has reserved for deletion. A BIND
    /// naming one is refused with `NAK_RESERVED` so the sweep's absence
    /// proof holds up to the deletion.
    pub gc: [Reservation; GC_RESERVE_MAX],
    /// The last reservation record of each node: a proposal sent twice
    /// commits twice, and the second must not take again what has been
    /// released since.
    pub seen_node: [u8; GC_NODES],
    pub seen_id: [u32; GC_NODES],
    /// Volume writer leases. Logged and, in replicated mode, proposed
    /// like any mutating record, so every replica applies the same
    /// verdicts in the same order. Carried across a WAL rotation by
    /// seeding the new log with the table (`OP_LEASE_RESTORE`): no
    /// snapshot holds it, and a fence forgotten is a fence reissued.
    pub leases: state::LeaseTable<{ limits::LEASE_SLOTS }>,
}

impl PartState {
    /// Whether reads may be answered from it.
    pub fn serving(&self) -> bool {
        self.ready != 0 && self.whole() && self.behind == 0
    }

    /// Whether the state is this log's as of `index`, and held by this
    /// module's own log too.
    pub fn whole(&self) -> bool {
        self.foreign == 0 && self.partial == 0 && self.unlogged == 0
    }

    /// Whether `oid` is reserved at `now`, by anybody.
    pub fn reserved(&self, oid: &[u8], now: u64) -> bool {
        let hash = state::fnv1a64(oid);
        self.gc.iter().any(|r| r.is(hash, oid) && r.stands(now))
    }

    /// Whether anything is.
    pub fn any_reserved(&self, now: u64) -> bool {
        self.gc.iter().any(|r| r.stands(now))
    }

    /// Whether the node behind record `id` holds `oid`.
    pub fn holds(&self, id: u32, oid: &[u8]) -> bool {
        let hash = state::fnv1a64(oid);
        self.gc
            .iter()
            .any(|r| r.is(hash, oid) && r.id >> 24 == id >> 24)
    }

    /// Note a reservation record. False for one that came before another
    /// already applied. `id` 0 is a module with no log but its own, whose
    /// every record is new.
    fn first_seen(&mut self, id: u32) -> bool {
        if id == 0 {
            return true;
        }
        let node = (id >> 24) as u8;
        let at = node as usize & (GC_NODES - 1);
        if self.seen_id[at] != 0 && self.seen_node[at] == node && !id_after(id, self.seen_id[at]) {
            return false;
        }
        self.seen_node[at] = node;
        self.seen_id[at] = id;
        true
    }

    /// Apply a reserve record. A full table, or an id another node holds,
    /// leaves it unheld: the sweep reads that back and leaves the entry
    /// for a later pass, which is the conservative direction.
    pub fn reserve(&mut self, id: u32, oid: &[u8], now: u64) {
        if !self.first_seen(id) || oid.is_empty() || oid.len() > limits::MAX_OBJECT_ID {
            return;
        }
        let hash = state::fnv1a64(oid);
        let mut free = None;
        for (i, r) in self.gc.iter_mut().enumerate() {
            if r.stands(now) {
                if r.is(hash, oid) {
                    if r.id >> 24 == id >> 24 {
                        r.id = id;
                        r.at = now;
                    }
                    return;
                }
            } else if free.is_none() {
                free = Some(i);
            }
        }
        if let Some(r) = free.and_then(|i| self.gc.get_mut(i)) {
            r.taken = 1;
            r.id = id;
            r.at = now;
            r.hash = hash;
            r.len = oid.len() as u8;
            for (d, b) in r.oid.iter_mut().zip(oid.iter()) {
                *d = *b;
            }
        }
    }

    /// Apply a release record. It frees only what its own node took
    /// before it.
    pub fn release(&mut self, id: u32, oid: &[u8]) {
        let _ = self.first_seen(id);
        let hash = state::fnv1a64(oid);
        for r in self.gc.iter_mut() {
            if r.is(hash, oid) && r.id >> 24 == id >> 24 && (id == 0 || id_after(id, r.id)) {
                r.taken = 0;
            }
        }
    }

    /// Node `node` has started: the sweep its last run was in the middle
    /// of is over, and its ids start again.
    pub fn node_started(&mut self, node: u8) {
        for r in self.gc.iter_mut() {
            if r.taken != 0 && (r.id >> 24) as u8 == node {
                r.taken = 0;
            }
        }
        let at = node as usize & (GC_NODES - 1);
        self.seen_node[at] = node;
        self.seen_id[at] = 0;
    }
}

// ── The part-state record ──────────────────────────────────────────
//
//   [op][partition:u16][partitions:u16][term:u64][index:u64]
//   [node:u8][id:u32]                        × GC_NODES
//   [count:u8] [id:u32][at:u64][len:u8][oid] × count

const PART_STATE_HDR: usize = 1 + 2 + 2 + 8 + 8;
/// The largest part-state record.
pub const PART_STATE_MAX: usize =
    PART_STATE_HDR + GC_NODES * 5 + 1 + GC_RESERVE_MAX * (4 + 8 + 1 + limits::MAX_OBJECT_ID);

/// Append `src` to `dst` at `*at`, a byte at a time: a slice copy of a
/// runtime length pulls panic paths the PIC link does not carry.
fn put(dst: &mut [u8], at: &mut usize, src: &[u8]) -> bool {
    if *at + src.len() > dst.len() {
        return false;
    }
    for (d, b) in dst.iter_mut().skip(*at).zip(src.iter()) {
        *d = *b;
    }
    *at += src.len();
    true
}

struct Reader<'a> {
    src: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.src.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(b)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let lo = self.u32()? as u64;
        Some(lo | (self.u32()? as u64) << 32)
    }
}

/// Partition `partition`'s position and reservations as one record.
pub fn encode_part_state(
    p: &PartState,
    partition: u16,
    partitions: u16,
    out: &mut [u8],
) -> Option<usize> {
    let mut at = 0usize;
    let mut ok = put(out, &mut at, &[wire::OP_PART_STATE])
        && put(out, &mut at, &partition.to_le_bytes())
        && put(out, &mut at, &partitions.to_le_bytes())
        && put(out, &mut at, &p.term.to_le_bytes())
        && put(out, &mut at, &p.index.to_le_bytes());
    for (node, id) in p.seen_node.iter().zip(p.seen_id.iter()) {
        ok = ok && put(out, &mut at, &[*node]) && put(out, &mut at, &id.to_le_bytes());
    }
    let count = p.gc.iter().filter(|r| r.taken != 0).count() as u8;
    ok = ok && put(out, &mut at, &[count]);
    for r in p.gc.iter().filter(|r| r.taken != 0) {
        ok = ok
            && put(out, &mut at, &r.id.to_le_bytes())
            && put(out, &mut at, &r.at.to_le_bytes())
            && put(out, &mut at, &[r.len])
            && put(out, &mut at, r.oid.get(..r.len as usize)?);
    }
    ok.then_some(at)
}

/// The partition and count a part-state record is of.
pub fn part_state_of(rec: &[u8]) -> Option<(u16, u16)> {
    let mut r = Reader { src: rec, at: 1 };
    Some((r.u16()?, r.u16()?))
}

/// Put a part-state record's position and reservations in `p`.
pub fn decode_part_state(rec: &[u8], p: &mut PartState) -> bool {
    fn go(rec: &[u8], p: &mut PartState) -> Option<()> {
        let mut r = Reader { src: rec, at: 5 };
        p.term = r.u64()?;
        p.index = r.u64()?;
        for i in 0..GC_NODES {
            p.seen_node[i] = r.u8()?;
            p.seen_id[i] = r.u32()?;
        }
        for g in p.gc.iter_mut() {
            g.taken = 0;
        }
        let count = r.u8()? as usize;
        if count > GC_RESERVE_MAX {
            return None;
        }
        for g in p.gc.iter_mut().take(count) {
            g.id = r.u32()?;
            g.at = r.u64()?;
            g.len = r.u8()?;
            let oid = r.take(g.len as usize)?;
            if oid.is_empty() || oid.len() > limits::MAX_OBJECT_ID {
                return None;
            }
            for (d, b) in g.oid.iter_mut().zip(oid.iter()) {
                *d = *b;
            }
            g.hash = state::fnv1a64(oid);
            g.taken = 1;
        }
        (r.at == rec.len()).then_some(())
    }
    rec.first() == Some(&wire::OP_PART_STATE) && go(rec, p).is_some()
}

// ── The commit-at record ───────────────────────────────────────────
//
//   [op][plane][partition:u16][partitions:u16][term:u64][index:u64][id:u32][inner]
//
// A commit as this module logs it: what it says, and the one place in the
// group's log it says it from. Index 0 is a commit of a plane that has no
// log to have a place in.

pub const COMMIT_AT_HDR: usize = 1 + 1 + 2 + 2 + 8 + 8 + 4;
/// The largest commit-at record.
pub const COMMIT_AT_MAX: usize = COMMIT_AT_HDR + decision::MAX_INNER;

#[derive(Clone, Copy)]
pub struct CommitAt<'a> {
    pub plane: u8,
    pub partition: u16,
    pub partitions: u16,
    pub term: u64,
    pub index: u64,
    pub id: u32,
    pub inner: &'a [u8],
}

pub fn encode_commit_at(c: &CommitAt<'_>, out: &mut [u8]) -> Option<usize> {
    let mut at = 0usize;
    let ok = put(out, &mut at, &[wire::OP_COMMIT_AT, c.plane])
        && put(out, &mut at, &c.partition.to_le_bytes())
        && put(out, &mut at, &c.partitions.to_le_bytes())
        && put(out, &mut at, &c.term.to_le_bytes())
        && put(out, &mut at, &c.index.to_le_bytes())
        && put(out, &mut at, &c.id.to_le_bytes())
        && put(out, &mut at, c.inner);
    ok.then_some(at)
}

pub fn decode_commit_at(rec: &[u8]) -> Option<CommitAt<'_>> {
    if rec.first() != Some(&wire::OP_COMMIT_AT) {
        return None;
    }
    let mut r = Reader { src: rec, at: 1 };
    Some(CommitAt {
        plane: r.u8()?,
        partition: r.u16()?,
        partitions: r.u16()?,
        term: r.u64()?,
        index: r.u64()?,
        id: r.u32()?,
        inner: rec.get(COMMIT_AT_HDR..)?,
    })
}

// ── Images ─────────────────────────────────────────────────────────

/// The largest record in an image.
const IMAGE_REC_MAX: usize = if PART_STATE_MAX > wire::REQUEST_RECORD_MAX {
    PART_STATE_MAX
} else {
    wire::REQUEST_RECORD_MAX
};
const FRAME_HDR: usize = 2;
/// A piece, and a record that began before it ended.
const IMAGE_BUF: usize = decision::SNAP_PIECE_MAX + FRAME_HDR + IMAGE_REC_MAX;
const PIECE_OUT: usize = decision::SNAP_PIECE_HDR + decision::SNAP_PIECE_MAX;

/// Records an image gains or gives up per step.
const IMAGE_PER_STEP: usize = 32;
/// Rotations tried before an installed image is given back as failed.
const ROTATE_TRIES: u8 = 3;

/// Nothing under way.
pub const SNAP_IDLE: u8 = 0;
/// Writing a partition out. The commit stream waits, so what is written is
/// the state at one position.
pub const SNAP_CAPTURE: u8 = 1;
/// Taking an image in.
pub const SNAP_RECEIVE: u8 = 2;
/// Passing over an image of a position already reached.
pub const SNAP_SKIP: u8 = 3;
/// An image's outcome is owed to its sender.
pub const SNAP_SETTLE: u8 = 4;

const CAP_STATE: u8 = 0;
const CAP_LEASES: u8 = 1;
const CAP_BINDINGS: u8 = 2;
const CAP_END: u8 = 3;

/// The one capture or image under way. All zero is none.
#[repr(C)]
pub struct Snap {
    pub mode: u8,
    /// Receiving: the last piece is in `buf`.
    ended: u8,
    /// Receiving: it cannot be installed; its pieces are passed over.
    failed: u8,
    /// Receiving: its part-state record has been taken.
    got_state: u8,
    /// Capturing: what is being written (`CAP_*`).
    phase: u8,
    /// Settling: whether the state is the image's.
    installed: u8,
    /// Rotations tried since the image was whole.
    tries: u8,
    head: decision::SnapHead,
    lease_at: u32,
    snap_idx: u32,
    /// The last key written out, or taken in.
    last_valid: u8,
    last_root_len: u8,
    last_path_len: u16,
    last_root: [u8; limits::MAX_ROOT],
    last_path: [u8; limits::MAX_PATH],
    /// Bytes of the image not yet sent, or not yet taken.
    len: u32,
    buf: [u8; IMAGE_BUF],
    /// The partition as the image has it, until it takes the old one's
    /// place.
    part: PartState,
}

impl Snap {
    /// The commit stream may not move: a capture is being written, or an
    /// image is whole and not yet in place.
    pub fn holds_stream(&self) -> bool {
        match self.mode {
            SNAP_CAPTURE | SNAP_SETTLE => true,
            SNAP_RECEIVE => self.ended != 0 && self.failed == 0,
            _ => false,
        }
    }

    /// The partition of what is under way.
    pub fn partition(&self) -> u16 {
        self.head.partition
    }

    fn last(&self) -> Option<(&[u8], &[u8])> {
        (self.last_valid != 0).then_some((
            &self.last_root[..(self.last_root_len as usize).min(limits::MAX_ROOT)],
            &self.last_path[..(self.last_path_len as usize).min(limits::MAX_PATH)],
        ))
    }

    fn set_last(&mut self, root: &[u8], path: &[u8]) {
        super::copy_field(&mut self.last_root, root);
        super::copy_field(&mut self.last_path, path);
        self.last_root_len = root.len() as u8;
        self.last_path_len = path.len() as u16;
        self.last_valid = 1;
    }

    /// Drop the first `n` bytes of `buf`.
    fn consume(&mut self, n: usize) {
        let len = (self.len as usize).min(IMAGE_BUF);
        let n = n.min(len);
        let mut i = 0usize;
        while n + i < len {
            self.buf[i] = self.buf[n + i];
            i += 1;
        }
        self.len = (len - n) as u32;
    }
}

pub type SnapOut = reply_out::ReplyOut<PIECE_OUT>;

/// Where an owed answer stands: the image of `(partition, index)` is the
/// partition's state, or could not be made so.
fn settle(s: &mut ModuleState, partition: u16, index: u64, installed: bool) {
    if let Some(p) = s.parts.get_mut(partition as usize).filter(|_| !installed) {
        // The log goes on from the image, and this state does not.
        p.behind = 1;
        super::refresh_ready(s);
    }
    s.snap.head.partition = partition;
    s.snap.head.index = index;
    s.snap.installed = installed as u8;
    s.snap.mode = SNAP_SETTLE;
}

/// Where the capture or image under way stands, folded into three words:
/// they change whenever the step moved it on.
pub fn progress(s: &ModuleState) -> [u64; 3] {
    let n = &s.snap;
    [
        u64::from(n.mode)
            | u64::from(n.phase) << 8
            | u64::from(n.tries) << 16
            | u64::from(n.ended | n.failed << 1 | n.got_state << 2 | n.installed << 3) << 24,
        u64::from(n.snap_idx) | u64::from(n.len) << 32,
        u64::from(n.lease_at),
    ]
}

/// Drive what is under way one step further.
///
/// # Safety
/// `s.syscalls` is live and `snapshot_chan` is this module's output or -1.
pub unsafe fn step(s: &mut ModuleState, syscalls: &SyscallTable) {
    if s.snapshot_chan < 0 {
        // Nobody to answer: an image still installs.
        s.snap_out.reset();
        if s.snap.mode == SNAP_SETTLE || s.snap.mode == SNAP_CAPTURE {
            s.snap.mode = SNAP_IDLE;
        }
    }
    if !s.snap_out.flush(syscalls.channel_write, s.snapshot_chan) {
        return;
    }
    match s.snap.mode {
        SNAP_SETTLE => {
            let done = decision::encode_snap_done(&decision::SnapDone {
                partition: s.snap.head.partition,
                index: s.snap.head.index,
                installed: s.snap.installed != 0,
            });
            let _ = s
                .snap_out
                .send(syscalls.channel_write, s.snapshot_chan, &done);
            s.snap.mode = SNAP_IDLE;
        }
        SNAP_CAPTURE => capture_step(s, syscalls),
        SNAP_RECEIVE if s.cmp_image == 0 && s.snap.failed == 0 => load_step(s, syscalls),
        _ => {}
    }
}

// ── Writing a partition out ────────────────────────────────────────

/// Begin the capture a `SnapCapture` record asks for. False while it must
/// wait at the head of the stream: a compaction under way is about to
/// replace the generation it would read.
pub fn capture(s: &mut ModuleState, head: &decision::SnapHead) -> bool {
    let at = head.partition as usize;
    if at >= s.partitions as usize {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return true;
    }
    if s.cmp_running != 0 || s.snap.mode != SNAP_IDLE {
        return false;
    }
    let p = &mut s.parts[at];
    if p.foreign != 0 || p.partial != 0 {
        // There is no state here to speak for that log.
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return true;
    }
    // The log's own entries are not sent here, so the position asked
    // about can be past the last one that was.
    if head.index > p.index {
        p.index = head.index;
        p.term = head.term;
    }
    let (term, index) = (p.term, p.index);
    let sn = &mut s.snap;
    sn.head = decision::SnapHead {
        term,
        index,
        offset: 0,
        ..*head
    };
    sn.phase = CAP_STATE;
    sn.lease_at = 0;
    sn.snap_idx = 0;
    sn.last_valid = 0;
    sn.len = 0;
    sn.mode = SNAP_CAPTURE;
    true
}

/// Frame the record `n` bytes long already written past the header at the
/// end of `buf`.
fn framed(sn: &mut Snap, n: usize) {
    let at = sn.len as usize;
    if let Some(h) = sn.buf.get_mut(at..at + FRAME_HDR) {
        h[0] = n as u8;
        h[1] = (n >> 8) as u8;
    }
    sn.len = (at + FRAME_HDR + n) as u32;
}

unsafe fn capture_step(s: &mut ModuleState, syscalls: &SyscallTable) {
    let mut records = 0usize;
    loop {
        // A whole piece, or what is left at the end.
        let len = s.snap.len as usize;
        if len >= decision::SNAP_PIECE_MAX || s.snap.phase == CAP_END {
            if !s.snap_out.flush(syscalls.channel_write, s.snapshot_chan) {
                return;
            }
            let n = len.min(decision::SNAP_PIECE_MAX);
            let last = s.snap.phase == CAP_END && n == len;
            let mut h = s.snap.head;
            h.flags &= decision::SNAP_PORTABLE;
            if h.offset == 0 {
                h.flags |= decision::SNAP_BEGIN;
            }
            if last {
                h.flags |= decision::SNAP_END;
            }
            let mut out = [0u8; PIECE_OUT];
            let body = s.snap.buf.get(..n).unwrap_or(&[]);
            if let Ok(m) = decision::encode_snap_piece(&mut out, decision::OP_SNAP_PART, &h, body) {
                let _ = s.snap_out.stage(&out[..m]);
            }
            let _ = s.snap_out.flush(syscalls.channel_write, s.snapshot_chan);
            s.snap.head.offset += n as u64;
            s.snap.consume(n);
            if last {
                s.snap.mode = SNAP_IDLE;
                s.captures = s.captures.wrapping_add(1);
                return;
            }
            continue;
        }
        if records >= IMAGE_PER_STEP {
            return;
        }
        records += 1;
        match next_record(s, syscalls) {
            snapshot::SnapRead::Ready(()) => {}
            snapshot::SnapRead::Pending => return,
            snapshot::SnapRead::Failed => {
                // Unreadable here and now. The log keeps its past, and
                // asks again.
                s.apply_errors = s.apply_errors.wrapping_add(1);
                s.snap.mode = SNAP_IDLE;
                return;
            }
        }
    }
}

/// Put the image's next record in `buf`, or move to its next part.
unsafe fn next_record(s: &mut ModuleState, syscalls: &SyscallTable) -> snapshot::SnapRead<()> {
    use snapshot::SnapRead;
    let (partition, partitions) = (s.snap.head.partition, s.partitions);
    let p = &s.parts[partition as usize];
    let at = s.snap.len as usize + FRAME_HDR;
    match s.snap.phase {
        CAP_STATE => {
            let Some(out) = s.snap.buf.get_mut(at..) else {
                return SnapRead::Failed;
            };
            let Some(n) = encode_part_state(p, partition, partitions, out) else {
                return SnapRead::Failed;
            };
            framed(&mut s.snap, n);
            s.snap.phase = CAP_LEASES;
        }
        CAP_LEASES => {
            let i = s.snap.lease_at as usize;
            if i >= p.leases.capacity() {
                s.snap.phase = CAP_BINDINGS;
                return SnapRead::Ready(());
            }
            let Some(out) = s.snap.buf.get_mut(at..) else {
                return SnapRead::Failed;
            };
            match super::seed_lease(&p.leases, i, out) {
                Some(0) => {}
                Some(n) => framed(&mut s.snap, n),
                None => return SnapRead::Failed,
            }
            s.snap.lease_at += 1;
        }
        _ => {
            let arena = s
                .bindings
                .min_key_above(s.snap.last(), |h| {
                    decision::partition_of_hash(h, partitions) == partition
                })
                .and_then(|i| s.bindings.slot_ref(i));
            let old = match partition_next(s, syscalls, partition, s.snap.snap_idx, true) {
                SnapRead::Ready((idx, rec)) => {
                    s.snap.snap_idx = idx;
                    rec
                }
                SnapRead::Pending => return SnapRead::Pending,
                SnapRead::Failed => return SnapRead::Failed,
            };
            let rec = match (arena, old) {
                (None, None) => {
                    s.snap.phase = CAP_END;
                    return SnapRead::Ready(());
                }
                (Some(slot), None) => super::snap_record_from_slot(slot),
                (None, Some(rec)) => {
                    s.snap.snap_idx += 1;
                    rec
                }
                (Some(slot), Some(rec)) => match rec.cmp_key(slot.root(), slot.path()) {
                    core::cmp::Ordering::Less => {
                        s.snap.snap_idx += 1;
                        rec
                    }
                    order => {
                        if order == core::cmp::Ordering::Equal {
                            // The arena's entry supersedes the record.
                            s.snap.snap_idx += 1;
                        }
                        super::snap_record_from_slot(slot)
                    }
                },
            };
            let Some(out) = s.snap.buf.get_mut(at..) else {
                return SnapRead::Failed;
            };
            let Ok(n) = wire::encode_binding_restore(
                out,
                rec.root(),
                rec.path(),
                rec.oid(),
                rec.kind,
                rec.revision,
                &super::snap_meta(&rec),
            ) else {
                return SnapRead::Failed;
            };
            framed(&mut s.snap, n);
            s.snap.set_last(rec.root(), rec.path());
        }
    }
    SnapRead::Ready(())
}

/// The first snapshot record at or after `idx` whose key is in `partition`
/// (`inside`) or in any other, and where it is. A root is in one partition
/// whole, so the search passes a root at a time however many keys it has.
///
/// # Safety
/// `syscalls` is the runtime's table, and the snapshot reader in `s` is
/// this module's own.
pub unsafe fn partition_next(
    s: &ModuleState,
    syscalls: &SyscallTable,
    partition: u16,
    mut idx: u32,
    inside: bool,
) -> snapshot::SnapRead<(u32, Option<snapshot::SnapRecord>)> {
    use snapshot::SnapRead;
    if s.snap_active == 0 {
        return SnapRead::Ready((idx, None));
    }
    let snap = snapshot::OpenSnapshot {
        file: s.snap_file,
        count: s.snap_count,
        generation: s.snap_gen,
    };
    while idx < snap.count {
        let rec = match snapshot::snap_read_at(syscalls, &snap, idx) {
            SnapRead::Ready(r) => r,
            SnapRead::Pending => return SnapRead::Pending,
            SnapRead::Failed => return SnapRead::Failed,
        };
        if (decision::partition_of(rec.root(), s.partitions) == partition) == inside {
            return SnapRead::Ready((idx, Some(rec)));
        }
        idx = match snapshot::snap_seek_past_root(syscalls, &snap, rec.root()) {
            SnapRead::Ready(i) => i,
            SnapRead::Pending => return SnapRead::Pending,
            SnapRead::Failed => return SnapRead::Failed,
        };
    }
    SnapRead::Ready((idx, None))
}

// ── Taking an image in ─────────────────────────────────────────────
//
// With the snapshot tier, the image is merged into a new snapshot
// generation as it arrives, in place of the partition's old records, and
// nothing a reader sees changes until that generation is durable. The log
// is then rotated onto one seeded with the new state, and only when that is
// done is the image acknowledged: until then a restart finds the old state
// whole, and is sent the image again.
//
// Without it the arena is the whole set, so the partition's entries are
// dropped and the image's loaded in their place, with reads refused
// meanwhile.

/// Take one `SnapImage` record. False while it must wait at the head of the
/// stream.
///
/// # Safety
/// `s` is an initialised module state, and `syscalls` the runtime's table.
pub unsafe fn image_piece(
    s: &mut ModuleState,
    syscalls: &SyscallTable,
    h: &decision::SnapHead,
    bytes: &[u8],
) -> bool {
    let at = h.partition as usize;
    if at >= s.partitions as usize {
        s.apply_errors = s.apply_errors.wrapping_add(1);
        return true;
    }
    let begin = h.flags & decision::SNAP_BEGIN != 0;
    let end = h.flags & decision::SNAP_END != 0;
    if h.flags & decision::SNAP_ABORT != 0 || (begin && s.snap.mode != SNAP_IDLE) {
        // Its sender gave up on the one under way.
        s.snap.mode = SNAP_IDLE;
        if s.cmp_image != 0 {
            super::compaction_abort(s, syscalls);
        }
        if !begin {
            return true;
        }
    }
    match s.snap.mode {
        SNAP_IDLE if !begin => {
            // An empty last piece alone says the image's entries were all
            // sent as commits, and they came before this. Any other is
            // the rest of an image given up.
            if end && bytes.is_empty() {
                let p = &s.parts[at];
                let held = p.whole() && p.behind == 0;
                settle(s, h.partition, h.index, held);
            }
            true
        }
        SNAP_IDLE => {
            if s.cmp_running != 0 {
                return false;
            }
            let p = &mut s.parts[at];
            if p.whole() && h.index <= p.index {
                p.behind = 0;
                super::refresh_ready(s);
                s.snap.head = *h;
                s.snap.mode = SNAP_SKIP;
            } else {
                receive(s, h);
            }
            image_bytes(s, h, bytes, end)
        }
        _ => image_bytes(s, h, bytes, end),
    }
}

/// Take a piece of the image under way.
fn image_bytes(s: &mut ModuleState, h: &decision::SnapHead, bytes: &[u8], end: bool) -> bool {
    if s.snap.mode == SNAP_SKIP {
        if end {
            settle(s, h.partition, h.index, true);
        }
        return true;
    }
    if s.snap.failed != 0 {
        if end {
            settle(s, h.partition, h.index, false);
        }
        return true;
    }
    let mut at = s.snap.len as usize;
    if at + bytes.len() > IMAGE_BUF {
        return false;
    }
    let _ = put(&mut s.snap.buf, &mut at, bytes);
    s.snap.len = at as u32;
    s.snap.ended = end as u8;
    true
}

/// Make ready to take the image `h` begins.
fn receive(s: &mut ModuleState, h: &decision::SnapHead) {
    let sn = &mut s.snap;
    sn.head = *h;
    sn.ended = 0;
    sn.failed = 0;
    sn.got_state = 0;
    sn.tries = 0;
    sn.last_valid = 0;
    sn.len = 0;
    // In place: the lease table is too big for the stack. All zero is the
    // empty partition.
    // SAFETY: `PartState` is plain data for which all zero is a value.
    unsafe {
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(sn.part) as *mut u8,
            0,
            core::mem::size_of::<PartState>(),
        );
    }
    sn.mode = SNAP_RECEIVE;
    if limits::SNAPSHOT_TIER && s.wal_path_len > 0 {
        if super::compaction_arm(s) {
            s.cmp_image = 1;
        } else {
            s.snap.failed = 1;
        }
        return;
    }
    let (partition, partitions) = (h.partition, s.partitions);
    s.parts[partition as usize].partial = 1;
    s.bindings
        .drop_roots(|r| decision::partition_of_hash(r, partitions) == partition);
    super::refresh_ready(s);
}

/// Why an image being taken has no next binding.
pub enum ImageStop {
    /// More of it has to arrive.
    More,
    /// It has all been taken.
    End,
    /// It is not an image of this partition.
    Bad,
}

/// Length of the whole frame at the front of `buf`, or what its absence
/// means.
fn front(sn: &Snap) -> Result<usize, ImageStop> {
    let len = sn.len as usize;
    let short = || {
        if sn.ended == 0 {
            ImageStop::More
        } else if len == 0 && sn.got_state != 0 {
            ImageStop::End
        } else {
            ImageStop::Bad
        }
    };
    if len < FRAME_HDR {
        return Err(short());
    }
    let n = u16::from_le_bytes([sn.buf[0], sn.buf[1]]) as usize;
    if n == 0 || n > IMAGE_REC_MAX {
        return Err(ImageStop::Bad);
    }
    if len < FRAME_HDR + n {
        return Err(short());
    }
    Ok(n)
}

/// The image's next binding, after taking in whatever precedes it.
/// `image_took` moves past it.
pub fn image_next(s: &mut ModuleState) -> Result<snapshot::SnapRecord, ImageStop> {
    loop {
        let n = front(&s.snap)?;
        let (partition, partitions) = (s.snap.head.partition, s.partitions);
        let sn = &mut s.snap;
        let Some(rec) = sn.buf.get(FRAME_HDR..FRAME_HDR + n) else {
            return Err(ImageStop::Bad);
        };
        let ours = |root: &[u8]| decision::partition_of(root, partitions) == partition;
        let ok = match rec[0] {
            wire::OP_PART_STATE => {
                sn.got_state == 0
                    && part_state_of(rec) == Some((partition, partitions))
                    && decode_part_state(rec, &mut sn.part)
            }
            wire::OP_LEASE_RESTORE => {
                sn.got_state != 0
                    && wire::decode_lease_restore(rec).is_ok_and(|r| {
                        ours(r.namespace_root) && restore_lease(&mut sn.part.leases, &r, rec)
                    })
            }
            wire::OP_BINDING_RESTORE => {
                let Ok(b) = wire::decode_binding_restore(rec) else {
                    return Err(ImageStop::Bad);
                };
                let after = sn.last().is_none_or(|(r, p)| {
                    super::super::hash::key_cmp(b.namespace_root, b.path, r, p)
                        == core::cmp::Ordering::Greater
                });
                if sn.got_state == 0 || !ours(b.namespace_root) || !after {
                    return Err(ImageStop::Bad);
                }
                return snap_record(&b).ok_or(ImageStop::Bad);
            }
            _ => false,
        };
        if !ok {
            return Err(ImageStop::Bad);
        }
        sn.got_state = 1;
        sn.consume(FRAME_HDR + n);
    }
}

/// Move past the binding `image_next` answered.
pub fn image_took(s: &mut ModuleState, rec: &snapshot::SnapRecord) {
    if let Ok(n) = front(&s.snap) {
        s.snap.consume(FRAME_HDR + n);
        s.snap.set_last(rec.root(), rec.path());
    }
}

/// Reinstate one lease entry, its open flush included.
pub fn restore_lease(
    leases: &mut state::LeaseTable<{ limits::LEASE_SLOTS }>,
    r: &wire::DecodedLeaseRestore<'_>,
    rec: &[u8],
) -> bool {
    if !leases.restore(
        r.namespace_root,
        r.path,
        &r.holder,
        r.fence,
        r.expires_at_ms,
        r.stamp_ms,
        r.live,
        r.fence_floor,
        r.stamp_floor,
    ) {
        return false;
    }
    if wire::lease_restore_flushing(rec) {
        let _ = leases.set_flushing(r.namespace_root, r.path, &r.holder, true);
    }
    true
}

/// A restored binding as a snapshot record; `None` past a ceiling.
fn snap_record(b: &wire::DecodedBind<'_>) -> Option<snapshot::SnapRecord> {
    let m = &b.meta;
    if b.namespace_root.len() > limits::MAX_ROOT
        || b.path.len() > limits::MAX_PATH
        || b.object_id.len() > limits::MAX_OBJECT_ID
        || m.content_type.len() > limits::CONTENT_TYPE_MAX
        || m.key_ref.len() > limits::KEY_REF_MAX
    {
        return None;
    }
    let mut r = snapshot::SnapRecord::empty();
    super::copy_field(&mut r.root, b.namespace_root);
    r.root_len = b.namespace_root.len() as u8;
    super::copy_field(&mut r.path, b.path);
    r.path_len = b.path.len() as u16;
    super::copy_field(&mut r.oid, b.object_id);
    r.oid_len = b.object_id.len() as u8;
    super::copy_field(&mut r.ctype, m.content_type);
    r.ctype_len = m.content_type.len() as u8;
    super::copy_field(&mut r.key_ref, m.key_ref);
    r.key_ref_len = m.key_ref.len() as u8;
    r.revision = b.revision;
    r.kind = b.kind;
    r.stamp_ms = m.stamp_ms;
    r.size = m.size;
    r.retain_until_ms = m.retain_until_ms;
    r.hold = m.hold as u8;
    Some(r)
}

/// Put the image's partition in the old one's place. Its bindings are in
/// place already.
pub fn install_part(s: &mut ModuleState) {
    let head = s.snap.head;
    let logless = s.wal_path_len == 0;
    let Some(old) = s.parts.get_mut(head.partition as usize) else {
        return;
    };
    let ready = old.ready != 0 || old.booted != 0;
    // SAFETY: two distinct places in this module's state, of one plain
    // type; copied in place because the lease table is too big for the
    // stack.
    unsafe {
        core::ptr::copy_nonoverlapping(core::ptr::addr_of!(s.snap.part), old as *mut PartState, 1);
    }
    // The image was cut at the position its sender names, which its own
    // record may be behind.
    old.term = head.term;
    old.index = head.index;
    old.ready = ready as u8;
    old.foreign = 0;
    old.booted = 0;
    old.partial = 0;
    old.behind = 0;
    old.has_proof = 0;
    old.unlogged = !logless as u8;
    s.images = s.images.wrapping_add(1);
    super::refresh_ready(s);
}

/// Load what has arrived straight into the arena.
unsafe fn load_step(s: &mut ModuleState, syscalls: &SyscallTable) {
    if s.cmp_running != 0 {
        return;
    }
    loop {
        match image_next(s) {
            Ok(rec) => {
                let put = if rec.kind == state::KIND_TOMBSTONE {
                    s.bindings.tombstone(rec.root(), rec.path(), rec.revision)
                } else {
                    let meta = super::state_meta(&super::snap_meta(&rec));
                    s.bindings.commit_bind(
                        rec.root(),
                        rec.path(),
                        rec.oid(),
                        rec.kind,
                        rec.revision,
                        &meta,
                    )
                };
                if put.is_err() {
                    return fail(s);
                }
                image_took(s, &rec);
            }
            Err(ImageStop::More) => return,
            Err(ImageStop::Bad) => return fail(s),
            Err(ImageStop::End) => {
                install_part(s);
                if s.wal_path_len == 0 {
                    let h = s.snap.head;
                    settle(s, h.partition, h.index, true);
                } else {
                    s.cmp_image = 1;
                    super::rotation_arm(s);
                }
                let _ = syscalls;
                return;
            }
        }
    }
}

/// The image under way cannot be installed. What is left of it is passed
/// over, and its sender told.
pub fn fail(s: &mut ModuleState) {
    s.apply_errors = s.apply_errors.wrapping_add(1);
    if s.snap.mode != SNAP_RECEIVE {
        return;
    }
    s.snap.failed = 1;
    if s.snap.ended != 0 {
        let h = s.snap.head;
        settle(s, h.partition, h.index, false);
    }
}

/// The rotation that puts an installed image in this module's log came to
/// `rotated`. True when it is to be tried again.
pub fn rotated(s: &mut ModuleState, rotated: bool, again: bool) -> bool {
    if !rotated && again && s.snap.tries < ROTATE_TRIES {
        s.snap.tries += 1;
        return true;
    }
    s.cmp_image = 0;
    if s.snap.mode == SNAP_RECEIVE {
        let h = s.snap.head;
        settle(s, h.partition, h.index, rotated);
    }
    false
}

/// Say that partition `partition`'s state is not usable and an image must
/// replace it.
pub fn refuse(s: &mut ModuleState, partition: u16) {
    settle(s, partition, 0, false);
}
