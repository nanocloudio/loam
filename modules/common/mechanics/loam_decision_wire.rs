// Wire format for the `raft_metadata_client` proposal/commit
// protocol. no_std, layered into both the PIC mod.rs and host
// tests. Mirrors the structural decisions in
// `loam_wire.rs` / `loam_object_wire.rs` / `loam_block_wire.rs`:
// little-endian, length-prefixed, opcode-tagged, with a single
// reserved tag (0).
//
// A Propose record wraps one inner per-plane event verbatim — the
// inner bytes are exactly what the public PICs already accept on
// their `requests` channels. This lets `raft_metadata_client`
// emit the inner bytes directly downstream on `metadata_results`
// once it considers the proposal committed.
//
// Layout (multi-byte ints LE):
//
//   Propose      [op:u8=0x10][plane:u8][partition:u16][correlation_id:u32]
//                [inner_len:u16][inner:inner_len]
//   Committed    [op:u8=0x11][plane:u8][partition:u16][flags:u8][id:u32]
//                [correlation_id:u32][quorum:u8][source:16][term:u64]
//                [index:u64][witness:32][inner_len:u16][inner:inner_len]
//   Aborted      [op:u8=0x12][correlation_id:u32]
//   SnapCapture  [op:u8=0x14] + snapshot header
//   SnapImage    [op:u8=0x15] + snapshot header + [len:u16][bytes]
//   SnapPart     [op:u8=0x16] + snapshot header + [len:u16][bytes]
//   SnapDone     [op:u8=0x17][partition:u16][index:u64][installed:u8]
//
//   snapshot header: [partition:u16][flags:u8][stream:u32][term:u64]
//                    [index:u64][offset:u64]
//
// Plane bytes:
//   0x01 = namespace, 0x02 = object, 0x03 = block, 0x04 = boot.
//
// ONE ORDERED STREAM. Every node of a group is handed every commit, in
// log order, its own proposals' and the other nodes' alike: that is what
// makes each node's state the group's. A commit that answers one of this
// node's proposals carries `COMMIT_OWN` and the correlation id its
// producer chose; on any other, the correlation id means nothing. The
// snapshot records travel in the same stream, so a capture is of exactly
// the commits before it and an image replaces exactly those.
//
// A boot record is a node's own proposal, made once per partition each
// time it starts. Its commit tells that node its state now holds
// everything the group had committed when it started, and tells every
// node that whatever the last run of that node was in the middle of is
// over.
//
// A `Committed` record carries the PROOF of its own commit, not a
// summary of it: source, term, index, quorum and a witness over the
// committed entry. Those five are exactly the terms of
// `Fence::dominates`, so a consumer holding this record can build an
// honest fence without asking anything else — and cannot build one
// stronger than the proof it was handed. See `CommitProof`.
//
// What deliberately does NOT cross this wire is the acked-participant
// LIST. Naming which voters acked is a diagnostic, not a term in the
// fence lattice, and a variable-length list of node identities does
// not fit the bounded per-record budget every record here is held to.
// That list stays with the replicating provider that issued it.

use core::convert::TryInto;

pub const OP_PROPOSE: u8 = 0x10;
pub const OP_COMMITTED: u8 = 0x11;
pub const OP_ABORTED: u8 = 0x12;
/// Bridge → consumers: write out your state of the partition.
pub const OP_SNAP_CAPTURE: u8 = 0x14;
/// Bridge → consumers: a piece of an image replacing the partition's state.
pub const OP_SNAP_IMAGE: u8 = 0x15;
/// Consumer → bridge: a piece of the answer to a capture.
pub const OP_SNAP_PART: u8 = 0x16;
/// Consumer → bridge: an image is in place, or could not be put there.
pub const OP_SNAP_DONE: u8 = 0x17;

pub const PLANE_NAMESPACE: u8 = 0x01;
pub const PLANE_OBJECT: u8 = 0x02;
pub const PLANE_BLOCK: u8 = 0x03;
/// A node's boot record. The inner bytes are its nonce.
pub const PLANE_BOOT: u8 = 0x04;

/// The commit answers a proposal this node made, and its correlation id
/// is the producer's.
pub const COMMIT_OWN: u8 = 0x01;
/// The commit came from a replicated log: its index is its one place in
/// that log, and a second record at or below an index already applied is
/// the same entry again. Without it the index only orders.
pub const COMMIT_LOG: u8 = 0x02;

/// The partition a namespace root's keys live in, of `partitions`.
///
/// Every key of a root is in one partition, so a rename, a lease and a
/// listing are each one partition's business. Every node must compute the
/// same answer, and a group's count never changes while it holds state.
pub fn partition_of(namespace_root: &[u8], partitions: u16) -> u16 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for b in namespace_root {
        h = (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    partition_of_hash(h, partitions)
}

/// `partition_of`, for a root whose FNV-1a 64 hash is at hand.
pub fn partition_of_hash(root_hash: u64, partitions: u16) -> u16 {
    let mut h = root_hash;
    // FNV's high bits barely move on a short key: mix before taking them.
    h = (h ^ (h >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    ((h * partitions as u64) >> 32) as u16
}

/// Header of a `Propose`.
pub const PROPOSE_HDR: usize = 1 + 1 + 2 + 4 + 2;

/// The largest inner payload. The whole `Propose` is one command of the
/// replicated log, which carries 2048 bytes per entry; a larger one is
/// refused at its intake, so it would be logged here and never commit.
/// The bridge, where both are in scope, asserts the two agree.
pub const MAX_INNER: usize = 2048 - PROPOSE_HDR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BufferTooSmall { needed: usize, actual: usize },
    Truncated,
    BadOpcode { observed: u8 },
    BadPlane { observed: u8 },
    InnerTooLarge { len: usize, max: usize },
}

fn is_plane(plane: u8) -> bool {
    matches!(
        plane,
        PLANE_NAMESPACE | PLANE_OBJECT | PLANE_BLOCK | PLANE_BOOT
    )
}

fn bounded_inner(len: usize) -> Result<(), WireError> {
    if len > MAX_INNER {
        return Err(WireError::InnerTooLarge {
            len,
            max: MAX_INNER,
        });
    }
    Ok(())
}

// ── Propose ────────────────────────────────────────────────────────

pub fn encode_propose(
    dst: &mut [u8],
    plane: u8,
    partition: u16,
    correlation_id: u32,
    inner: &[u8],
) -> Result<usize, WireError> {
    if !is_plane(plane) {
        return Err(WireError::BadPlane { observed: plane });
    }
    bounded_inner(inner.len())?;
    let needed = PROPOSE_HDR + inner.len();
    if dst.len() < needed {
        return Err(WireError::BufferTooSmall {
            needed,
            actual: dst.len(),
        });
    }
    dst[0] = OP_PROPOSE;
    dst[1] = plane;
    dst[2..4].copy_from_slice(&partition.to_le_bytes());
    dst[4..8].copy_from_slice(&correlation_id.to_le_bytes());
    dst[8..10].copy_from_slice(&(inner.len() as u16).to_le_bytes());
    dst[PROPOSE_HDR..needed].copy_from_slice(inner);
    Ok(needed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPropose<'a> {
    pub plane: u8,
    pub partition: u16,
    pub correlation_id: u32,
    pub inner: &'a [u8],
}

pub fn decode_propose(src: &[u8]) -> Result<DecodedPropose<'_>, WireError> {
    if src.len() < PROPOSE_HDR {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_PROPOSE {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    let plane = src[1];
    if !is_plane(plane) {
        return Err(WireError::BadPlane { observed: plane });
    }
    let partition = u16::from_le_bytes([src[2], src[3]]);
    let correlation_id = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
    let inner_len = u16::from_le_bytes([src[8], src[9]]) as usize;
    bounded_inner(inner_len)?;
    if PROPOSE_HDR + inner_len > src.len() {
        return Err(WireError::Truncated);
    }
    Ok(DecodedPropose {
        plane,
        partition,
        correlation_id,
        inner: &src[PROPOSE_HDR..PROPOSE_HDR + inner_len],
    })
}

// ── Committed ──────────────────────────────────────────────────────

/// The proof a commit carries, as one value.
///
/// These five fields exist together or not at all: each is a term in
/// `Fence::dominates`, and a consumer handed a subset cannot decide
/// whether two fences are ordered or forked. Passing them as one
/// struct is what stops a caller from filling three and defaulting
/// the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitProof {
    /// Which replicated log this entry committed in. Distinct logs
    /// MUST carry distinct sources: `dominates` compares
    /// `commit_index` only after `source` and `epoch` match, so two
    /// logs sharing a source would have their unrelated indices
    /// ordered against each other.
    pub source: [u8; 16],
    /// The Raft term the entry committed in.
    pub term: u64,
    /// The log index the entry committed at.
    pub index: u64,
    /// How many voters the commit required. 0 or 1 means the write
    /// was never replicated, and a consumer must NOT report
    /// `ReplicatedDurable` for it — see `is_replicated`.
    pub quorum: u8,
    /// Commitment to the committed entry itself. Two replicas of one
    /// log at the same `(term, index)` commit identical bytes and so
    /// compute an identical witness; divergent logs do not. That is
    /// the whole fork check, and it is why the witness is a function
    /// of the entry rather than a counter.
    ///
    /// Zero on a proof that was never replicated: with a single voter
    /// there is no agreement to commit to, and inventing bytes that
    /// look like one would be the dishonesty this record exists to
    /// prevent.
    pub witness: [u8; 32],
}

impl CommitProof {
    /// Whether this proof supports a `ReplicatedDurable` claim.
    ///
    /// Two conditions, both required. A quorum of one is a single
    /// voter agreeing with itself — durability on one device, not
    /// replication. And a zero witness is no commitment at all: a
    /// fence carrying one cannot be told apart from a fence over a
    /// forked log, which is precisely what `dominates` consults the
    /// witness to decide.
    ///
    /// So a proof missing either downgrades to `LocalDurable` rather
    /// than asserting a fence nothing substantiates. This is the one
    /// place the rule lives, so no consumer re-derives it and none
    /// can quietly relax it.
    pub fn is_replicated(&self) -> bool {
        self.quorum >= 2 && self.witness != [0u8; 32]
    }
}

/// Whose commit a record is and where it belongs: what a `Committed`
/// says besides its proof and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitHead {
    pub plane: u8,
    pub partition: u16,
    /// `COMMIT_OWN`, `COMMIT_LOG`.
    pub flags: u8,
    /// The id the proposing node gave it: its node id in the high byte,
    /// that node's own count below.
    pub id: u32,
    /// The producer's id, under `COMMIT_OWN`.
    pub correlation_id: u32,
}

impl CommitHead {
    pub fn own(&self) -> bool {
        self.flags & COMMIT_OWN != 0
    }
    pub fn logged(&self) -> bool {
        self.flags & COMMIT_LOG != 0
    }
    /// The node that proposed it.
    pub fn node(&self) -> u8 {
        (self.id >> 24) as u8
    }
}

/// Fixed part of a Committed record, before the inner bytes.
pub const COMMITTED_HDR: usize = 1 + 1 + 2 + 1 + 4 + 4 + 1 + 16 + 8 + 8 + 32 + 2;
const COMMITTED_LEN_AT: usize = COMMITTED_HDR - 2;

pub fn encode_committed(
    dst: &mut [u8],
    head: &CommitHead,
    proof: &CommitProof,
    inner: &[u8],
) -> Result<usize, WireError> {
    if !is_plane(head.plane) {
        return Err(WireError::BadPlane {
            observed: head.plane,
        });
    }
    bounded_inner(inner.len())?;
    let needed = COMMITTED_HDR + inner.len();
    if dst.len() < needed {
        return Err(WireError::BufferTooSmall {
            needed,
            actual: dst.len(),
        });
    }
    dst[0] = OP_COMMITTED;
    dst[1] = head.plane;
    dst[2..4].copy_from_slice(&head.partition.to_le_bytes());
    dst[4] = head.flags;
    dst[5..9].copy_from_slice(&head.id.to_le_bytes());
    dst[9..13].copy_from_slice(&head.correlation_id.to_le_bytes());
    dst[13] = proof.quorum;
    dst[14..30].copy_from_slice(&proof.source);
    dst[30..38].copy_from_slice(&proof.term.to_le_bytes());
    dst[38..46].copy_from_slice(&proof.index.to_le_bytes());
    dst[46..78].copy_from_slice(&proof.witness);
    dst[78..80].copy_from_slice(&(inner.len() as u16).to_le_bytes());
    dst[COMMITTED_HDR..COMMITTED_HDR + inner.len()].copy_from_slice(inner);
    Ok(needed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCommitted<'a> {
    pub head: CommitHead,
    pub proof: CommitProof,
    pub inner: &'a [u8],
}

fn u16_at(src: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([src[at], src[at + 1]])
}

fn u32_at(src: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]])
}

fn u64_at(src: &[u8], at: usize) -> u64 {
    u32_at(src, at) as u64 | (u32_at(src, at + 4) as u64) << 32
}

pub fn decode_committed(src: &[u8]) -> Result<DecodedCommitted<'_>, WireError> {
    if src.len() < COMMITTED_HDR {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_COMMITTED {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    let plane = src[1];
    if !is_plane(plane) {
        return Err(WireError::BadPlane { observed: plane });
    }
    let mut source = [0u8; 16];
    source.copy_from_slice(&src[14..30]);
    let mut witness = [0u8; 32];
    witness.copy_from_slice(&src[46..78]);
    let proof = CommitProof {
        source,
        term: u64_at(src, 30),
        index: u64_at(src, 38),
        quorum: src[13],
        witness,
    };
    let inner_len = u16_at(src, COMMITTED_LEN_AT) as usize;
    bounded_inner(inner_len)?;
    if COMMITTED_HDR + inner_len > src.len() {
        return Err(WireError::Truncated);
    }
    Ok(DecodedCommitted {
        head: CommitHead {
            plane,
            partition: u16_at(src, 2),
            flags: src[4],
            id: u32_at(src, 5),
            correlation_id: u32_at(src, 9),
        },
        proof,
        inner: &src[COMMITTED_HDR..COMMITTED_HDR + inner_len],
    })
}

/// Make an encoded `Committed` the answer to this node's own proposal,
/// under the correlation id its producer chose.
pub fn mark_committed_own(rec: &mut [u8], correlation_id: u32) {
    if rec.len() >= COMMITTED_HDR {
        rec[4] |= COMMIT_OWN;
        rec[9..13].copy_from_slice(&correlation_id.to_le_bytes());
    }
}

// ── Snapshots ──────────────────────────────────────────────────────

/// The image's first piece.
pub const SNAP_BEGIN: u8 = 0x01;
/// The last piece, of an image or of a capture.
pub const SNAP_END: u8 = 0x02;
/// The image under way will not be finished.
pub const SNAP_ABORT: u8 = 0x04;
/// The capture is a copy for another node, not this node's own.
pub const SNAP_PORTABLE: u8 = 0x08;

/// Which snapshot a record belongs to. `(term, index)` is the log position
/// the state is of. A capture's `stream` is the id its answer carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapHead {
    pub partition: u16,
    pub flags: u8,
    pub stream: u32,
    pub term: u64,
    pub index: u64,
    /// Where the piece starts in the image.
    pub offset: u64,
}

const SNAP_HEAD: usize = 2 + 1 + 4 + 8 + 8 + 8;
/// A `SnapCapture`, whole.
pub const SNAP_CAPTURE_LEN: usize = 1 + SNAP_HEAD;
/// A `SnapImage` or `SnapPart` before its bytes.
pub const SNAP_PIECE_HDR: usize = 1 + SNAP_HEAD + 2;
/// The most bytes one piece carries.
pub const SNAP_PIECE_MAX: usize = 2000;
/// A `SnapDone`, whole.
pub const SNAP_DONE_LEN: usize = 1 + 2 + 8 + 1;

fn put_snap_head(dst: &mut [u8], op: u8, h: &SnapHead) {
    dst[0] = op;
    dst[1..3].copy_from_slice(&h.partition.to_le_bytes());
    dst[3] = h.flags;
    dst[4..8].copy_from_slice(&h.stream.to_le_bytes());
    dst[8..16].copy_from_slice(&h.term.to_le_bytes());
    dst[16..24].copy_from_slice(&h.index.to_le_bytes());
    dst[24..32].copy_from_slice(&h.offset.to_le_bytes());
}

fn snap_head(src: &[u8]) -> SnapHead {
    SnapHead {
        partition: u16_at(src, 1),
        flags: src[3],
        stream: u32_at(src, 4),
        term: u64_at(src, 8),
        index: u64_at(src, 16),
        offset: u64_at(src, 24),
    }
}

pub fn encode_snap_capture(dst: &mut [u8], h: &SnapHead) -> Result<usize, WireError> {
    if dst.len() < SNAP_CAPTURE_LEN {
        return Err(WireError::BufferTooSmall {
            needed: SNAP_CAPTURE_LEN,
            actual: dst.len(),
        });
    }
    put_snap_head(dst, OP_SNAP_CAPTURE, h);
    Ok(SNAP_CAPTURE_LEN)
}

pub fn decode_snap_capture(src: &[u8]) -> Result<SnapHead, WireError> {
    if src.len() < SNAP_CAPTURE_LEN {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_SNAP_CAPTURE {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    Ok(snap_head(src))
}

/// Encode one piece: `op` is `OP_SNAP_IMAGE` or `OP_SNAP_PART`.
pub fn encode_snap_piece(
    dst: &mut [u8],
    op: u8,
    h: &SnapHead,
    bytes: &[u8],
) -> Result<usize, WireError> {
    if op != OP_SNAP_IMAGE && op != OP_SNAP_PART {
        return Err(WireError::BadOpcode { observed: op });
    }
    if bytes.len() > SNAP_PIECE_MAX {
        return Err(WireError::InnerTooLarge {
            len: bytes.len(),
            max: SNAP_PIECE_MAX,
        });
    }
    let needed = SNAP_PIECE_HDR + bytes.len();
    if dst.len() < needed {
        return Err(WireError::BufferTooSmall {
            needed,
            actual: dst.len(),
        });
    }
    put_snap_head(dst, op, h);
    dst[SNAP_PIECE_HDR - 2..SNAP_PIECE_HDR].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    dst[SNAP_PIECE_HDR..needed].copy_from_slice(bytes);
    Ok(needed)
}

pub fn decode_snap_piece(src: &[u8]) -> Result<(SnapHead, &[u8]), WireError> {
    if src.len() < SNAP_PIECE_HDR {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_SNAP_IMAGE && src[0] != OP_SNAP_PART {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    let len = u16_at(src, SNAP_PIECE_HDR - 2) as usize;
    if SNAP_PIECE_HDR + len > src.len() {
        return Err(WireError::Truncated);
    }
    Ok((snap_head(src), &src[SNAP_PIECE_HDR..SNAP_PIECE_HDR + len]))
}

/// The partition's state is the image's as of `index`, or, with
/// `installed` false, an image could not be put in place and the state is
/// not to be used until another one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapDone {
    pub partition: u16,
    pub index: u64,
    pub installed: bool,
}

pub fn encode_snap_done(d: &SnapDone) -> [u8; SNAP_DONE_LEN] {
    let mut b = [0u8; SNAP_DONE_LEN];
    b[0] = OP_SNAP_DONE;
    b[1..3].copy_from_slice(&d.partition.to_le_bytes());
    b[3..11].copy_from_slice(&d.index.to_le_bytes());
    b[11] = d.installed as u8;
    b
}

pub fn decode_snap_done(src: &[u8]) -> Result<SnapDone, WireError> {
    if src.len() < SNAP_DONE_LEN {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_SNAP_DONE {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    Ok(SnapDone {
        partition: u16_at(src, 1),
        index: u64_at(src, 3),
        installed: src[11] != 0,
    })
}

// ── Aborted ────────────────────────────────────────────────────────

pub fn encode_aborted(dst: &mut [u8], correlation_id: u32) -> Result<usize, WireError> {
    if dst.len() < 5 {
        return Err(WireError::BufferTooSmall {
            needed: 5,
            actual: dst.len(),
        });
    }
    dst[0] = OP_ABORTED;
    dst[1..5].copy_from_slice(&correlation_id.to_le_bytes());
    Ok(5)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAborted {
    pub correlation_id: u32,
}

pub fn decode_aborted(src: &[u8]) -> Result<DecodedAborted, WireError> {
    if src.len() < 5 {
        return Err(WireError::Truncated);
    }
    if src[0] != OP_ABORTED {
        return Err(WireError::BadOpcode { observed: src[0] });
    }
    let correlation_id = u32::from_le_bytes(src[1..5].try_into().unwrap());
    Ok(DecodedAborted { correlation_id })
}

// ── Opcode peek ────────────────────────────────────────────────────

pub fn peek_opcode(src: &[u8]) -> Option<u8> {
    src.first().copied()
}

// ── Stream splitting ───────────────────────────────────────────────

/// Length of the record at the front of `src`, or `None` when `src`
/// does not yet hold a whole one.
///
/// These records travel on byte-stream channels, so a reader gets
/// whatever bytes have arrived — a partial record, or several at once.
/// Every consumer that drains such a channel needs this, and deriving
/// it from the layouts at each call site is how the layouts drift.
///
/// `None` means "wait for more bytes", not "malformed": an unknown
/// opcode is reported as `Err` so a caller can resync rather than stall
/// forever on a stream it cannot parse.
///
/// A length past its record's ceiling is an `Err` too. No encoder writes one, and
/// waiting for the bytes it announces would stall a reader whose buffer
/// is sized to the largest record.
pub fn record_len(src: &[u8]) -> Result<Option<usize>, WireError> {
    let opcode = match src.first() {
        Some(b) => *b,
        None => return Ok(None),
    };
    let (hdr, len_at, max) = match opcode {
        OP_ABORTED => (5, None, 0),
        OP_PROPOSE => (PROPOSE_HDR, Some(PROPOSE_HDR - 2), MAX_INNER),
        OP_COMMITTED => (COMMITTED_HDR, Some(COMMITTED_LEN_AT), MAX_INNER),
        OP_SNAP_CAPTURE => (SNAP_CAPTURE_LEN, None, 0),
        OP_SNAP_IMAGE | OP_SNAP_PART => (SNAP_PIECE_HDR, Some(SNAP_PIECE_HDR - 2), SNAP_PIECE_MAX),
        OP_SNAP_DONE => (SNAP_DONE_LEN, None, 0),
        observed => return Err(WireError::BadOpcode { observed }),
    };
    if src.len() < hdr {
        return Ok(None);
    }
    let body = match len_at {
        Some(at) => u16_at(src, at) as usize,
        None => 0,
    };
    if body > max {
        return Err(WireError::InnerTooLarge { len: body, max });
    }
    Ok(if src.len() >= hdr + body {
        Some(hdr + body)
    } else {
        None
    })
}
