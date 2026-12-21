// Step body for the `loam_volume` PIC: a `storage.block` source over
// one Loam volume.
//
// The volume is a copy-on-write map of content-addressed extent bodies,
// committed by a fenced, revisioned bind. This module is its one writer:
// it takes the volume's writer lease, reads through the committed map,
// stages written extents in memory, and makes them durable by the
// volume commit — BEGIN, the extent bodies,
// the leaf pages on changed paths, the root page, COMMIT at the next
// revision under the lease's fence. Every exchange is one admin-wire
// request and its ack, one at a time — save a commit's extent bodies,
// which overlap, and the lease's renewal, which is sent beside whatever is
// outstanding — through the admin client (`admin_client.rs`): over
// an in-graph link to `admin_gate`, or over the network through a
// client-mode `tls`, after presenting the capabilities in the module's
// capability file — one covering the volume's key, one the body plane.
//
// Block requests:
//
// - `EXEC` completes inside the call when it can: a read of resident
//   extents, a write that stages without a fetch, a flush with nothing
//   left to commit. Anything that needs the store answers `RETRY` and
//   arranges what it needs — the fetch, or the commit — so a retry
//   after the module has stepped completes. A retried write of the same
//   bytes changes nothing and so owes no new commit, which is what lets
//   a flush retried around a write converge.
// - `SUBMIT` queues the request; the module steps it to completion and
//   `REAP` hands the completion back. The write buffer is lent until the
//   completion is reaped: a queued write reads it when it stages.
//
// Fences: a write that is only staged completes `Volatile`. A flush, a
// FUA write, and a PREFLUSH complete only after the commit that covers
// them, with `RevisionMonotone { source, revision }` — the volume's
// commit point. That is the strongest fence the admin wire proves: its
// VOLUME ack carries the revision the bind landed at, not the replica
// group's commit proof, so a `ReplicatedDurable` claim here would be
// unsubstantiated.
//
// Failure is closed. A commit refused `CONFLICT` or `LEASE_LOST`, a
// lease that cannot be renewed before its deadline, a store that loses a
// committed body, or a peer that stops answering ends the device: every
// request after it fails `IO_FAILED`, staged writes are dropped, and nothing is
// merged. A new instance reopens the volume at its committed revision.
//
// The includer's scope provides `SyscallTable`, `abi` (block contract
// and fence), `admin` (loam_admin_wire), `admin_client`, `map_wire`
// (loam_volume_map_wire), `limits` and `sha256::Sha256`.
//
// PIC discipline: no division by a runtime value (the geometry is powers
// of two and moves by shifts), no slice index taken from the wire
// without a bound check, and per-step work bounded by the tables below.

use core::convert::TryInto;
use fluxor_rt::{dev_notify_waiters, dev_wake_self, StepReturn};

use super::abi::contracts::storage::block::{self as blk, Cpl, Description, Req};
use super::abi::fence::Fence;
use super::admin as aw;
use super::map_wire as map;

use fluxor_abi::answer;

/// Largest extent this module holds: the largest power of two one body
/// carries (`MAX_EXTENT_SIZE` is 60 KiB). The module moves through a
/// volume by shifts, so a volume whose extents are larger, or not a
/// power of two, is refused at open.
pub const EXTENT_CAP: usize = 32768;
/// Extents resident at once, staged or clean (profiled).
pub const EXTENT_SLOTS: usize = super::limits::VOLUME_EXTENT_SLOTS;
/// Extents staged before a write forces a commit. Below `EXTENT_SLOTS`
/// so a read can always find a clean slot to fetch into.
pub const STAGED_MAX: usize = EXTENT_SLOTS - 2;
/// Leaf pages of a depth-2 map held at once.
pub const LEAF_SLOTS: usize = 2;
/// Extents a stalled request can ask to be fetched at once.
pub const WANT_SLOTS: usize = 4;
/// Requests queued or completed and not yet reaped.
pub const QUEUE_DEPTH: usize = 8;
/// One admin frame in either direction: the largest is a PUT or GET of a
/// full map page.
pub const IO_CAP: usize = map::MAX_PAGE_LEN + 64;

/// An ack that has not arrived by then ends the device: a commit whose
/// outcome is unknown cannot be retried as if it had not happened.
///
/// Longer than a body router takes to fall back through every replica,
/// with a member deadline over for the admin plane in front of it: a store
/// that is still looking for a body is not one that stopped answering. A
/// node that did stop is noticed sooner, by the lease it no longer renews.
const ACK_TIMEOUT_MS: u64 = super::limits::BODY_ANSWER_MS + super::limits::MEMBER_DEADLINE_MS;
/// How long a flush waits for a GC sweep's reservation to lift.
const BEGIN_PATIENCE_MS: u64 = 10_000;
const RETRY_MS: u64 = 5;
const LEASE_RETRY_MS: u64 = 50;
/// Between two asks for committed data the node could not serve just then.
const FETCH_RETRY_MS: u64 = 100;
const TTL_MIN_MS: u32 = 100;
/// The namespace kind a volume binding carries.
const KIND_VOLUME: u8 = 3;
const DIGEST: usize = 32;
const SOURCE_DOMAIN: &[u8] = b"loam-volume-block\x01";

const P_LEASE: u8 = 0;
const P_LOOKUP: u8 = 1;
const P_ROOT: u8 = 2;
const P_READY: u8 = 3;
const P_FAILED: u8 = 4;

const J_NONE: u8 = 0;
const J_ACQUIRE: u8 = 1;
const J_LOOKUP: u8 = 3;
const J_ROOT: u8 = 4;
const J_LEAF: u8 = 5;
const J_EXTENT: u8 = 6;
const J_BEGIN: u8 = 7;
const J_PUT_LEAF: u8 = 9;
const J_PUT_ROOT: u8 = 10;
const J_COMMIT: u8 = 11;
const J_ABORT: u8 = 12;
/// A commit's extent bodies, sent back to back with their acks collected
/// as they come (`bodies_pump`).
const J_PUT_BODIES: u8 = 13;
/// The lease's release, the last request of a drain.
const J_RELEASE: u8 = 14;

const C_IDLE: u8 = 0;
const C_BEGIN: u8 = 1;
const C_BODIES: u8 = 2;
const C_LEAVES: u8 = 3;
const C_ROOT: u8 = 4;
const C_COMMIT: u8 = 5;
const C_ABORT: u8 = 6;

const S_FREE: u8 = 0;
const S_CLEAN: u8 = 1;
const S_STAGED: u8 = 2;
const S_FETCHING: u8 = 3;

/// One resident extent.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Extent {
    pub state: u8,
    /// Part of the commit in flight: its bytes are being uploaded.
    pub committing: u8,
    pub _pad: [u8; 2],
    /// Recency stamp; the lowest clean one is evicted first.
    pub used: u32,
    pub idx: u64,
    /// FETCHING: the digest the bytes must hash to. Committing: the
    /// digest the store named the staged bytes by.
    pub digest: [u8; DIGEST],
}

/// One resident leaf page of a depth-2 map.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Leaf {
    pub valid: u8,
    pub _pad: [u8; 3],
    pub used: u32,
    pub child: u64,
    pub digest: [u8; DIGEST],
}

/// A leaf the commit in flight replaces, and the digest of its new page.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct LeafNew {
    pub child: u64,
    pub digest: [u8; DIGEST],
}

/// A queued request and how far it has got.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Pending {
    pub used: u8,
    /// 0: waiting on its PREFLUSH; 1: to execute; 2: executed, waiting
    /// for the commit that makes it durable.
    pub stage: u8,
    pub _pad: [u8; 6],
    /// The write generation that must be durable before it completes.
    pub target: u64,
    pub req: Req,
    /// The request's buffer, borrowed from its consumer's lend from
    /// `SUBMIT` until its completion is queued; 0 for none.
    pub buf: usize,
}

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    /// The admin plane: requests out, answers in.
    pub client: super::admin_client::Client,
    /// Where the capability file is, and whether it has been loaded.
    pub cap_path: [u8; CAP_PATH_MAX],
    pub cap_path_len: u16,
    /// The chains themselves, handed over by whoever started this volume
    /// (`capability_chains`): a workload reads none of its node's files.
    pub cap_text: [u8; super::admin_client::CAP_FILE_MAX],
    pub cap_text_len: u16,
    pub cap_loaded: u8,
    /// The capability file's read, resumed across steps.
    pub cap_load: super::admin_client::ChainFileLoad,
    /// The gate's authority; empty, the module is a link session.
    pub admin: [u8; super::admin_client::AUTHORITY_MAX],
    pub admin_len: u8,
    /// The link session id.
    pub link_session: u32,
    /// The `storage.block` channel this source answers on.
    pub blocks_chan: i32,
    pub phase: u8,
    /// The admin exchange in flight, `J_*`.
    pub job: u8,
    /// The commit's progress, `C_*`.
    pub commit: u8,
    /// Something waits for everything written so far to be durable.
    pub flush_wanted: u8,
    /// Draining: no new request is admitted; what is staged commits, the
    /// lease is released, and the module reports itself done.
    pub draining: u8,
    pub drained: u8,
    /// Negative answer once the device has failed; every request gets it.
    pub fail: i32,
    pub ready_reported: u8,
    pub fail_reported: u8,
    pub depth: u8,
    pub _pad: u8,
    // ── Parameters ──
    pub block_size: u32,
    pub ttl_ms: u32,
    pub root_len: u16,
    pub path_len: u16,
    pub root: [u8; super::limits::MAX_ROOT],
    pub path: [u8; super::limits::MAX_PATH],
    // ── Lease ──
    pub holder: [u8; aw::LEASE_HOLDER_LEN],
    /// The fence the attach flow bound into its key release, or 0 for none.
    /// A lease acquired under any other fence is not the one the key was
    /// released for.
    pub expect_fence: u64,
    /// The renewal outstanding: its correlation id (0 for none), when it
    /// was asked for, and its request while the client has not taken it.
    pub renew_cid: u32,
    pub renew_len: u32,
    pub renew_at: u64,
    /// When a renewal refused busy may be asked again.
    pub renew_retry_at: u64,
    pub renew_io: [u8; aw::LEASE_REQ_MAX],
    /// A `holder` or `fence` parameter did not parse.
    pub bad_param: u8,
    pub lease_fence: u64,
    /// When the request behind the live grant was sent (local clock). The
    /// server's expiry is at least `ttl_ms` after it.
    pub lease_at: u64,
    // ── Admin exchange ──
    pub next_cid: u32,
    pub job_cid: u32,
    pub job_at: u64,
    /// A refused fetch is asked for again at this time; 0 when none is.
    pub refetch_at: u64,
    pub job_slot: u32,
    pub _pad2: u32,
    pub job_child: u64,
    pub retry_at: u64,
    pub begin_since: u64,
    /// The request built in `io`, and whether the client has taken it.
    pub io_len: u32,
    pub io_sent: u32,
    pub io: [u8; IO_CAP],
    // ── Committed view ──
    pub revision: u64,
    pub root_digest: [u8; DIGEST],
    pub new_root: [u8; DIGEST],
    pub volume_id: [u8; map::VOLUME_ID_LEN],
    /// The identity durable fences name: the volume, at its path.
    pub source: [u8; 16],
    pub device_id: u64,
    pub size_bytes: u64,
    pub extent_size: u32,
    pub extent_shift: u32,
    pub block_shift: u32,
    pub children_count: u32,
    pub block_count: u64,
    pub extent_count: u64,
    pub children: [[u8; DIGEST]; map::PAGE_ENTRIES],
    // ── Extents ──
    pub clock: u32,
    pub staged: u32,
    pub slots: [Extent; EXTENT_SLOTS],
    pub ext: [[u8; EXTENT_CAP]; EXTENT_SLOTS],
    pub leaves: [Leaf; LEAF_SLOTS],
    pub leaf_data: [[[u8; DIGEST]; map::PAGE_ENTRIES]; LEAF_SLOTS],
    pub wants: [u64; WANT_SLOTS],
    pub wants_len: u32,
    // ── Commit ──
    pub commit_cursor: u32,
    pub leaf_new: [LeafNew; STAGED_MAX],
    pub leaf_new_len: u32,
    pub _pad4: u32,
    /// Bumped by every write that changes staged bytes.
    pub write_gen: u64,
    /// The write generation the last commit covered.
    pub durable_gen: u64,
    pub commit_gen: u64,
    // ── Requests ──
    pub pending: [Pending; QUEUE_DEPTH],
    pub done: [Cpl; QUEUE_DEPTH],
    pub done_head: u32,
    pub done_count: u32,
    /// This module's port reference on the `blocks` edge: the session its
    /// consumer's lend is bound to. Set by `SUBMIT`.
    pub session: i32,
    pub _pad_session: u32,
    // ── Counters, readable by a host harness ──
    pub commits: u32,
    pub fetches: u32,
    /// Commits abandoned before their bind, and the admin status that
    /// ended the last one.
    pub abandoned: u32,
    pub abandon_status: u8,
    /// A commit was abandoned and no waiter has been told yet.
    pub refused: u8,
    pub _pad5: [u8; 2],
    // ── Pipelined bodies ──
    /// The PUTs of the commit's extents sent and not yet acknowledged:
    /// their correlation ids and slots, in the order they went out.
    pub pipe_cids: [u32; EXTENT_SLOTS],
    pub pipe_slots: [u8; EXTENT_SLOTS],
    pub pipe_len: u8,
    /// A PUT was refused: send no more, collect what is owed, then abort.
    pub pipe_refused: u8,
    /// A provider call moved state its waiters may be waiting on; the next
    /// step notifies them.
    pub notify_owed: u8,
    pub _pad6: u8,
}

/// Longest capability-file path: a string parameter's ceiling.
pub const CAP_PATH_MAX: usize = 255;

// ── Construction ────────────────────────────────────────────────────

/// Zero the state and bind the block channel. The admin transport
/// (`connect_link` / `connect_net`) and the parameters are set after
/// this, and checked on the first step.
///
/// # Safety
/// `state_ptr` is null or points to `state_size` writable bytes that outlive the module, and
/// `syscalls` is null or points to the runtime's syscall table, live for the module's whole life.
pub unsafe fn module_new_impl(
    blocks_chan: i32,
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
    core::ptr::write_bytes(state_ptr, 0u8, core::mem::size_of::<ModuleState>());
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.blocks_chan = blocks_chan;
    s.block_size = 4096;
    s.ttl_ms = 30_000;
    // A fresh holder per instance: nothing about it is secret, it only
    // has to differ from every other attachment's. Correlation ids start
    // at random too, so instances sharing one admin connection do not
    // collide.
    let mut seed = [0u8; aw::LEASE_HOLDER_LEN + 4];
    let rc = (sys(s).provider_call)(
        -1,
        super::abi::registry::kernel::RANDOM_FILL,
        core::ptr::null_mut(),
        0,
        seed.as_mut_ptr(),
        seed.len(),
    );
    if rc < 0 {
        s.phase = P_FAILED;
        s.fail = answer::IO_FAILED;
    }
    s.holder.copy_from_slice(&seed[..aw::LEASE_HOLDER_LEN]);
    s.next_cid = u32::from_le_bytes([seed[16], seed[17], seed[18], seed[19]]).max(1);
    0
}

/// Set the parameters directly, as the TLV parser does.
///
/// # Safety
/// `state_ptr` points to the `ModuleState` a `module_new_*` call initialised.
pub unsafe fn configure(
    state_ptr: *mut u8,
    root: &[u8],
    path: &[u8],
    ttl_ms: u32,
    block_size: u32,
) {
    let s = &mut *(state_ptr as *mut ModuleState);
    set_root(s, root);
    set_path(s, path);
    s.ttl_ms = ttl_ms;
    s.block_size = block_size;
}

/// Bring up the admin transport the parameters chose: the network
/// through a client-mode `tls` when an `admin` authority is set, else an
/// in-graph link as `link_session`.
///
/// # Safety
/// `state_ptr` points to the `ModuleState` `module_new_impl` initialised, whose syscall table is
/// still live, and `admin_in` / `admin_out` are channels the module holds.
pub unsafe fn connect(
    state_ptr: *mut u8,
    admin_in: i32,
    admin_out: i32,
    tag: super::abi::contracts::net::net_proto::RequesterTag,
) {
    let s = &mut *(state_ptr as *mut ModuleState);
    let t = now_ms(s);
    if s.admin_len > 0 {
        let authority: &[u8] = &*(&s.admin[..s.admin_len as usize] as *const [u8]);
        super::admin_client::init_net(&mut s.client, admin_in, admin_out, tag, authority, t);
    } else {
        super::admin_client::init_link(&mut s.client, admin_in, admin_out, s.link_session, t);
    }
}

/// The gate's authority. Longer than the client holds is refused at the
/// first step.
#[allow(
    clippy::manual_memcpy,
    reason = "set_admin copies a parameter of runtime length into the fixed authority buffer; copy_from_slice of that length pulls panic paths the PIC link does not carry"
)]
pub fn set_admin(s: &mut ModuleState, v: &[u8]) {
    if v.len() > s.admin.len() {
        s.bad_param = 1;
        return;
    }
    for i in 0..v.len() {
        s.admin[i] = v[i];
    }
    s.admin_len = v.len() as u8;
}

/// The capability file's path. Longer than a parameter can carry is
/// refused at the first step.
#[allow(
    clippy::manual_memcpy,
    reason = "set_capability copies the capability path, a parameter of runtime length, into its fixed buffer by index for the same PIC-link reason as set_admin"
)]
pub fn set_capability(s: &mut ModuleState, v: &[u8]) {
    if v.len() > CAP_PATH_MAX {
        s.bad_param = 1;
        return;
    }
    for i in 0..v.len() {
        s.cap_path[i] = v[i];
    }
    s.cap_path_len = v.len() as u16;
}

/// `capability_chains`: the chains as text, one per line, as a capability
/// file holds them. Refused (bad_param) past what a file may hold.
pub fn set_capability_chains(s: &mut ModuleState, v: &[u8]) {
    if v.len() > s.cap_text.len() {
        s.bad_param = 1;
        return;
    }
    s.cap_text[..v.len()].copy_from_slice(v);
    s.cap_text_len = v.len() as u16;
}

pub fn set_root(s: &mut ModuleState, v: &[u8]) {
    let n = v.len().min(s.root.len());
    s.root[..n].copy_from_slice(&v[..n]);
    s.root_len = if v.len() > s.root.len() { 0 } else { n as u16 };
}

pub fn set_path(s: &mut ModuleState, v: &[u8]) {
    let n = v.len().min(s.path.len());
    s.path[..n].copy_from_slice(&v[..n]);
    s.path_len = if v.len() > s.path.len() { 0 } else { n as u16 };
}

unsafe fn sys(s: &ModuleState) -> &super::SyscallTable {
    &*s.syscalls
}

unsafe fn now_ms(s: &ModuleState) -> u64 {
    let mut b = [0u8; 8];
    (sys(s).provider_call)(
        -1,
        super::abi::registry::timer::MILLIS,
        b.as_mut_ptr(),
        8,
        core::ptr::null_mut(),
        0,
    );
    u64::from_le_bytes(b)
}

unsafe fn log(s: &ModuleState, level: u8, msg: &[u8]) {
    (sys(s).provider_call)(
        level as i32,
        super::abi::registry::kernel::LOG_WRITE,
        core::ptr::null_mut(),
        0,
        msg.as_ptr() as *mut u8,
        msg.len(),
    );
}

// ── Geometry ────────────────────────────────────────────────────────

fn extent_len(s: &ModuleState, idx: u64) -> usize {
    let start = idx << s.extent_shift;
    let rest = s.size_bytes.saturating_sub(start);
    rest.min(s.extent_size as u64) as usize
}

fn leaf_len(s: &ModuleState, child: u64) -> usize {
    let first = child << 10;
    let rest = s.extent_count.saturating_sub(first);
    rest.min(map::PAGE_ENTRIES as u64) as usize
}

fn is_zero(b: &[u8]) -> bool {
    let mut acc = 0u8;
    for x in b {
        acc |= *x;
    }
    acc == 0
}

fn caps_of(s: &ModuleState) -> Description {
    let per = (s.extent_size >> s.block_shift).max(1);
    Description {
        logical_block_size: s.block_size,
        block_count: s.block_count,
        max_blocks: per,
        // A request is staged whole before any commit can take it, and a
        // commit lands whole or not at all.
        atomic_blocks: per,
        queue_depth: QUEUE_DEPTH as u16,
        flags: blk::describe::F_WRITE | blk::describe::F_FLUSH | blk::describe::F_ASYNC,
        device_id: s.device_id,
    }
}

fn durable_fence(s: &ModuleState) -> Fence {
    Fence::RevisionMonotone {
        source: s.source,
        revision: s.revision,
    }
}

fn with_fence(tag: u64, f: Fence) -> Cpl {
    let mut c = Cpl::bare(tag, 0);
    if let Some(n) = f.encode(&mut c.fence) {
        c.fence_len = n as u16;
    }
    c
}

// ── The admin exchange ─────────────────────────────────────────────

/// A correlation id no other request of this instance is using; never 0.
fn fresh_cid(s: &mut ModuleState) -> u32 {
    let c = s.next_cid;
    s.next_cid = c.wrapping_add(1).max(1);
    c
}

/// The correlation id of the exchange about to start.
fn take_cid(s: &mut ModuleState) -> u32 {
    let c = fresh_cid(s);
    s.job_cid = c;
    c
}

/// Start the exchange whose request is `io[..n]`.
unsafe fn issue(s: &mut ModuleState, job: u8, n: usize) {
    s.job = job;
    s.io_len = n as u32;
    s.io_sent = 0;
    s.job_at = now_ms(s);
    hand(s);
}

/// Hand the built request to the client once it can take one.
unsafe fn hand(s: &mut ModuleState) {
    if s.io_sent >= s.io_len {
        return;
    }
    let sys = &*s.syscalls;
    let n = s.io_len as usize;
    let frame: &[u8] = &*(&s.io[..n] as *const [u8]);
    if super::admin_client::send(&mut s.client, sys, frame) {
        s.io_sent = s.io_len;
    }
}

/// The next whole ack of the exchange in flight, held by the client until
/// it is taken. The renewal's ack is handled on the way past.
unsafe fn next_ack(s: &mut ModuleState, t: u64) -> Option<*const [u8]> {
    loop {
        let ack = super::admin_client::recv(&mut s.client)? as *const [u8];
        let frame: &[u8] = &*ack;
        if s.renew_cid == 0 || cid_of(frame) != s.renew_cid {
            return Some(ack);
        }
        on_renewed(s, t, frame);
        super::admin_client::take(&mut s.client);
        if s.phase == P_FAILED {
            return None;
        }
    }
}

/// Hand over the request, then collect its ack.
unsafe fn pump(s: &mut ModuleState, t: u64) {
    if s.job == J_NONE {
        // Nothing but a renewal's ack can be due.
        let _ = next_ack(s, t);
        return;
    }
    if s.job == J_PUT_BODIES {
        bodies_pump(s, t);
        return;
    }
    if s.refetch_at != 0 {
        if t < s.refetch_at {
            return;
        }
        s.refetch_at = 0;
        s.io_sent = 0;
    }
    if s.io_sent < s.io_len {
        hand(s);
        if s.io_sent < s.io_len {
            timeout_check(s, t);
            return;
        }
    }
    match next_ack(s, t) {
        Some(ack) => {
            // The ack stays in the client until `take`; nothing below
            // receives another before it has finished reading this one.
            let frame: &[u8] = &*ack;
            on_ack(s, t, frame);
            super::admin_client::take(&mut s.client);
        }
        None if s.phase != P_FAILED => timeout_check(s, t),
        None => {}
    }
}

unsafe fn timeout_check(s: &mut ModuleState, t: u64) {
    if t.saturating_sub(s.job_at) > ACK_TIMEOUT_MS {
        // One call per arm: a match yielding the message would lower to a
        // table of absolute pointers, which a PIC module cannot hold.
        match s.job {
            J_ACQUIRE => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the node stopped answering: lease",
            ),
            J_LOOKUP | J_ROOT | J_LEAF | J_EXTENT => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the node stopped answering: fetch",
            ),
            J_PUT_BODIES | J_PUT_LEAF | J_PUT_ROOT => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the node stopped answering: put",
            ),
            _ => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the node stopped answering: commit",
            ),
        }
    }
}

/// The commit's extent bodies: each committing extent's PUT is sent as
/// soon as the one before it has gone out, and the acks are matched by
/// correlation id as they arrive, so the round trips overlap instead of
/// adding up. Once every PUT is sent and acknowledged the commit moves on
/// to its map pages. A refusal stops the sending, and the commit aborts
/// once nothing it sent is still owed an answer: an ack left in flight
/// would otherwise arrive in the middle of the next exchange.
unsafe fn bodies_pump(s: &mut ModuleState, t: u64) {
    // Send: finish the PUT in hand, then start the next.
    while s.pipe_refused == 0 {
        if s.io_sent < s.io_len {
            hand(s);
            if s.io_sent < s.io_len {
                break;
            }
        }
        let Some(i) = next_body(s) else {
            break;
        };
        let len = extent_len(s, s.slots[i].idx).min(EXTENT_CAP);
        let cid = take_cid(s);
        let Ok(h) = aw::encode_admin_put_body_header(&mut s.io, cid, len) else {
            s.pipe_refused = 1;
            break;
        };
        s.io[h..h + len].copy_from_slice(&s.ext[i][..len]);
        let k = s.pipe_len as usize;
        s.pipe_cids[k] = cid;
        s.pipe_slots[k] = i as u8;
        s.pipe_len += 1;
        s.commit_cursor += 1;
        s.io_len = (h + len) as u32;
        s.io_sent = 0;
        hand(s);
    }
    // Receive: every whole ack in hand.
    while let Some(ack) = next_ack(s, t) {
        let frame: &[u8] = &*ack;
        let cid = cid_of(frame);
        let mut found = None;
        for k in 0..s.pipe_len as usize {
            if s.pipe_cids[k] == cid {
                found = Some(k);
                break;
            }
        }
        let Some(k) = found else {
            fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] ack for another request",
            );
            return;
        };
        let slot = s.pipe_slots[k] as usize;
        match aw::decode_admin_put_body_ack(frame) {
            Ok(a) if a.status == aw::STATUS_OK && a.digest.is_some_and(|d| d.len() == DIGEST) => {
                if let Some(d) = a.digest {
                    s.slots[slot].digest.copy_from_slice(d);
                }
            }
            Ok(a) => {
                if s.pipe_refused == 0 {
                    s.abandon_status = a.status;
                }
                s.pipe_refused = 1;
            }
            Err(_) => s.pipe_refused = 1,
        }
        super::admin_client::take(&mut s.client);
        // Drop the answered entry.
        let len = s.pipe_len as usize;
        for j in k..len - 1 {
            s.pipe_cids[j] = s.pipe_cids[j + 1];
            s.pipe_slots[j] = s.pipe_slots[j + 1];
        }
        s.pipe_len -= 1;
        s.job_at = t;
    }
    if s.phase == P_FAILED {
        return;
    }
    let sent_all = s.pipe_refused != 0 || (s.io_sent >= s.io_len && next_body_ahead(s).is_none());
    if sent_all && s.pipe_len == 0 {
        s.job = J_NONE;
        s.io_len = 0;
        s.io_sent = 0;
        if s.pipe_refused != 0 {
            begin_abort(s);
            return;
        }
        s.commit_cursor = 0;
        s.leaf_new_len = 0;
        s.commit = if s.depth == 2 { C_LEAVES } else { C_ROOT };
        return;
    }
    timeout_check(s, t);
}

/// The next committing extent to PUT, from `commit_cursor` on. An all-zero
/// extent is never stored (it reads as the zero digest) and is passed over.
/// `None` once every one has been sent.
fn next_body(s: &mut ModuleState) -> Option<usize> {
    while (s.commit_cursor as usize) < EXTENT_SLOTS {
        let i = s.commit_cursor as usize;
        if s.slots[i].committing == 0 {
            s.commit_cursor += 1;
            continue;
        }
        let len = extent_len(s, s.slots[i].idx).min(EXTENT_CAP);
        if is_zero(&s.ext[i][..len]) {
            s.slots[i].digest = map::ZERO_DIGEST;
            s.commit_cursor += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// Whether a committing extent is still to be sent, without moving on.
fn next_body_ahead(s: &ModuleState) -> Option<usize> {
    (s.commit_cursor as usize..EXTENT_SLOTS).find(|&i| s.slots[i].committing != 0)
}

fn cid_of(frame: &[u8]) -> u32 {
    if frame.len() < 5 {
        return 0;
    }
    u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]])
}

/// Handle the complete ack `frame`.
/// Is the extent being fetched one a write has since replaced whole?
fn superseded(s: &ModuleState) -> bool {
    let i = s.job_slot as usize;
    s.job == J_EXTENT && i < EXTENT_SLOTS && s.slots[i].state == S_STAGED
}

/// Did the node refuse a fetch only for now? A busy or failing body plane
/// can serve the same committed bytes later, so the same request, still in
/// `io`, is sent again until `ACK_TIMEOUT_MS` from the first. A body that
/// does not exist, or may not be read, never will be served.
fn refused_for_now(s: &ModuleState, t: u64, frame: &[u8]) -> bool {
    (s.job == J_ROOT || s.job == J_LEAF || s.job == J_EXTENT)
        && cid_of(frame) == s.job_cid
        && matches!(
            aw::decode_admin_get_body_ack(frame),
            Ok((_, aw::STATUS_BUSY | aw::STATUS_NAK, _))
        )
        && t.saturating_sub(s.job_at) <= ACK_TIMEOUT_MS
        && !superseded(s)
}

unsafe fn on_ack(s: &mut ModuleState, t: u64, frame: &[u8]) {
    if refused_for_now(s, t, frame) {
        s.refetch_at = t + FETCH_RETRY_MS;
        return;
    }
    let job = s.job;
    s.job = J_NONE;
    s.io_len = 0;
    s.io_sent = 0;
    if cid_of(frame) != s.job_cid {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] ack for another request",
        );
        return;
    }
    match job {
        J_ACQUIRE => on_lease(s, t, frame),
        J_LOOKUP => on_lookup(s, frame),
        J_ROOT => on_root(s, frame),
        J_LEAF => on_leaf(s, frame),
        J_EXTENT => on_extent(s, frame),
        J_BEGIN | J_COMMIT | J_ABORT => on_volume(s, t, job, frame),
        J_PUT_LEAF | J_PUT_ROOT => on_put(s, job, frame),
        // Released or not, the writer is done with the volume: a lease it
        // could not release lapses at its TTL.
        J_RELEASE => s.drained = 1,
        _ => fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] ack with nothing in flight",
        ),
    }
}

// ── Open ───────────────────────────────────────────────────────────

fn open_error(s: &ModuleState) -> i32 {
    let bs = s.block_size;
    if s.root_len == 0 || s.path_len == 0 || s.bad_param != 0 {
        return answer::INVALID;
    }
    if bs < 512 || !bs.is_power_of_two() || bs as usize > EXTENT_CAP {
        return answer::INVALID;
    }
    if s.ttl_ms < TTL_MIN_MS || s.ttl_ms > super::limits::LEASE_TTL_MAX_MS {
        return answer::INVALID;
    }
    0
}

unsafe fn on_lease(s: &mut ModuleState, t: u64, frame: &[u8]) {
    let Ok((_, status, fence, _)) = aw::decode_admin_lease_ack(frame) else {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] lease ack does not decode",
        );
        return;
    };
    match status {
        aw::STATUS_OK if s.expect_fence != 0 && fence != s.expect_fence => fail(
            s,
            answer::DENIED,
            b"[loam_volume] the lease is not under the fence the key was released for",
        ),
        aw::STATUS_OK => {
            s.lease_fence = fence;
            s.lease_at = s.job_at;
            s.phase = P_LOOKUP;
        }
        aw::STATUS_LEASE_HELD => fail(
            s,
            answer::BUSY,
            b"[loam_volume] the volume has another writer",
        ),
        aw::STATUS_BUSY => s.retry_at = t + LEASE_RETRY_MS,
        aw::STATUS_FORBIDDEN => fail(s, answer::DENIED, b"[loam_volume] no grant for the volume"),
        _ => fail(s, answer::IO_FAILED, b"[loam_volume] writer lease refused"),
    }
}

/// The renewal's ack.
unsafe fn on_renewed(s: &mut ModuleState, t: u64, frame: &[u8]) {
    s.renew_cid = 0;
    match aw::decode_admin_lease_ack(frame) {
        Ok((_, aw::STATUS_OK, fence, _)) if fence == s.lease_fence => s.lease_at = s.renew_at,
        // Asked again; the deadline decides whether it came in time.
        Ok((_, aw::STATUS_BUSY, _, _)) => s.renew_retry_at = t + LEASE_RETRY_MS,
        Ok((_, aw::STATUS_FORBIDDEN, _, _)) => {
            fail(s, answer::DENIED, b"[loam_volume] no grant for the volume")
        }
        Ok(_) => fail(s, answer::IO_FAILED, b"[loam_volume] writer lease lost"),
        Err(_) => fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] lease ack does not decode",
        ),
    }
}

unsafe fn on_lookup(s: &mut ModuleState, frame: &[u8]) {
    let Ok((_, status, binding)) = aw::decode_admin_lookup_ack(frame) else {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] lookup ack does not decode",
        );
        return;
    };
    match (status, binding) {
        (aw::STATUS_OK, Some(b)) if b.kind == KIND_VOLUME => match digest_of_oid(b.object_id) {
            Some(d) => {
                s.root_digest = d;
                s.revision = b.revision;
                s.phase = P_ROOT;
            }
            None => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] volume binding names no digest",
            ),
        },
        (aw::STATUS_OK, _) => fail(
            s,
            answer::INVALID,
            b"[loam_volume] the path is not a volume",
        ),
        (aw::STATUS_NOT_FOUND, _) => {
            fail(s, answer::NOT_FOUND, b"[loam_volume] no volume at the path")
        }
        (aw::STATUS_FORBIDDEN, _) => {
            fail(s, answer::DENIED, b"[loam_volume] no grant for the volume")
        }
        _ => fail(s, answer::IO_FAILED, b"[loam_volume] lookup refused"),
    }
}

/// The body digest of a volume's object id, `sha256:<64 lowercase hex>`.
fn digest_of_oid(oid: &[u8]) -> Option<[u8; DIGEST]> {
    if oid.len() != 7 + 2 * DIGEST || &oid[..7] != b"sha256:" {
        return None;
    }
    let mut out = [0u8; DIGEST];
    for i in 0..DIGEST {
        let hi = nibble(oid[7 + 2 * i])?;
        let lo = nibble(oid[8 + 2 * i])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn hex_digit(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + n - 10
    }
}

fn sha(bytes: &[u8]) -> [u8; DIGEST] {
    let mut h = super::sha256::Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// The body of an OK GET_BODY ack, `None` otherwise; `Err` when it names
/// a missing body.
fn got_body(frame: &[u8]) -> Result<Option<&[u8]>, ()> {
    match aw::decode_admin_get_body_ack(frame) {
        Ok((_, aw::STATUS_OK, Some(b))) => Ok(Some(b)),
        Ok((_, aw::STATUS_NOT_FOUND, _)) => Err(()),
        _ => Ok(None),
    }
}

unsafe fn on_root(s: &mut ModuleState, frame: &[u8]) {
    let page = match got_body(frame) {
        Ok(Some(p)) => p,
        _ => {
            fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the committed map root is unreadable",
            );
            return;
        }
    };
    if sha(page) != s.root_digest {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] map root does not match its digest",
        );
        return;
    }
    let Ok(root) = map::decode_root(page) else {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] map root does not decode",
        );
        return;
    };
    let es = root.extent_size;
    if !es.is_power_of_two() || es as usize > EXTENT_CAP || es < s.block_size {
        fail(
            s,
            answer::INVALID,
            b"[loam_volume] extent size unsupported here",
        );
        return;
    }
    let count = root.count();
    if count > map::PAGE_ENTRIES {
        fail(s, answer::IO_FAILED, b"[loam_volume] map root too wide");
        return;
    }
    for i in 0..count {
        s.children[i] = root.child(i).unwrap_or(map::ZERO_DIGEST);
    }
    s.children_count = count as u32;
    s.volume_id = root.volume_id;
    s.size_bytes = root.size_bytes;
    s.extent_size = es;
    s.extent_shift = es.trailing_zeros();
    s.block_shift = s.block_size.trailing_zeros();
    s.depth = root.depth;
    s.block_count = root.size_bytes >> s.block_shift;
    s.extent_count = (root.size_bytes + (es as u64 - 1)) >> s.extent_shift;
    if s.block_count == 0 {
        fail(
            s,
            answer::INVALID,
            b"[loam_volume] volume smaller than one block",
        );
        return;
    }
    let mut h = super::sha256::Sha256::new();
    h.update(SOURCE_DOMAIN);
    h.update(&s.volume_id);
    h.update(&s.root_len.to_le_bytes());
    h.update(&s.root[..s.root_len as usize]);
    h.update(&s.path[..s.path_len as usize]);
    let d = h.finalize();
    s.source.copy_from_slice(&d[..16]);
    s.device_id = u64::from_le_bytes(d[..8].try_into().unwrap_or([0; 8]));
    s.phase = P_READY;
}

// ── Reads through the map ──────────────────────────────────────────

fn find_extent(s: &ModuleState, idx: u64) -> Option<usize> {
    for i in 0..EXTENT_SLOTS {
        let e = &s.slots[i];
        if (e.state == S_CLEAN || e.state == S_STAGED) && e.idx == idx {
            return Some(i);
        }
    }
    None
}

/// The slot extent `idx` is being fetched into.
fn fetching(s: &ModuleState, idx: u64) -> Option<usize> {
    (0..EXTENT_SLOTS).find(|&i| s.slots[i].state == S_FETCHING && s.slots[i].idx == idx)
}

/// A free slot, or the least recently used clean one not in `keep`.
fn alloc_slot(s: &ModuleState, keep: &[usize]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for i in 0..EXTENT_SLOTS {
        if keep.contains(&i) {
            continue;
        }
        match s.slots[i].state {
            S_FREE => return Some(i),
            S_CLEAN => {
                let older = match best {
                    Some(b) => s.slots[i].used < s.slots[b].used,
                    None => true,
                };
                if older {
                    best = Some(i);
                }
            }
            _ => {}
        }
    }
    best
}

fn touch(s: &mut ModuleState, i: usize) {
    s.clock = s.clock.wrapping_add(1);
    s.slots[i].used = s.clock;
}

fn want(s: &mut ModuleState, idx: u64) {
    let n = s.wants_len as usize;
    for i in 0..n.min(WANT_SLOTS) {
        if s.wants[i] == idx {
            return;
        }
    }
    if n < WANT_SLOTS {
        s.wants[n] = idx;
        s.wants_len += 1;
    }
}

fn drop_want(s: &mut ModuleState, at: usize) {
    let n = (s.wants_len as usize).min(WANT_SLOTS);
    if at >= n {
        return;
    }
    for i in at..n - 1 {
        s.wants[i] = s.wants[i + 1];
    }
    s.wants_len = (n - 1) as u32;
}

fn leaf_find(s: &ModuleState, child: u64) -> Option<usize> {
    let digest = s.children.get(child as usize)?;
    for k in 0..LEAF_SLOTS {
        let l = &s.leaves[k];
        if l.valid != 0 && l.child == child && &l.digest == digest {
            return Some(k);
        }
    }
    None
}

fn leaf_claim(s: &mut ModuleState) -> usize {
    let mut best = 0usize;
    for k in 0..LEAF_SLOTS {
        if s.leaves[k].valid == 0 {
            return k;
        }
        if s.leaves[k].used < s.leaves[best].used {
            best = k;
        }
    }
    best
}

/// Make leaf `child` resident, or ask for it. `Some(slot)` when it is.
unsafe fn leaf_ready(s: &mut ModuleState, child: u64) -> Option<usize> {
    if let Some(k) = leaf_find(s, child) {
        s.clock = s.clock.wrapping_add(1);
        s.leaves[k].used = s.clock;
        return Some(k);
    }
    let digest = *s.children.get(child as usize)?;
    let k = leaf_claim(s);
    if digest == map::ZERO_DIGEST {
        // A never-written leaf is all zero digests, and is no body.
        s.leaf_data[k] = [map::ZERO_DIGEST; map::PAGE_ENTRIES];
        s.leaves[k] = Leaf {
            valid: 1,
            _pad: [0; 3],
            used: s.clock,
            child,
            digest,
        };
        return Some(k);
    }
    s.leaves[k].valid = 0;
    s.job_slot = k as u32;
    s.job_child = child;
    let cid = take_cid(s);
    match aw::encode_admin_get_body(&mut s.io, cid, &digest) {
        Ok(n) => issue(s, J_LEAF, n),
        Err(_) => fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] leaf request does not encode",
        ),
    }
    None
}

unsafe fn on_leaf(s: &mut ModuleState, frame: &[u8]) {
    let page = match got_body(frame) {
        Ok(Some(p)) => p,
        _ => {
            fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] a committed leaf page is unreadable",
            );
            return;
        }
    };
    let child = s.job_child;
    let k = s.job_slot as usize;
    let Some(want_digest) = s.children.get(child as usize).copied() else {
        fail(s, answer::IO_FAILED, b"[loam_volume] leaf past the map");
        return;
    };
    if k >= LEAF_SLOTS || sha(page) != want_digest {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] leaf page does not match its digest",
        );
        return;
    }
    let Ok(leaf) = map::decode_leaf(page) else {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] leaf page does not decode",
        );
        return;
    };
    if !map::leaf_fits(&leaf, child, s.size_bytes, s.extent_size) {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] leaf page does not fit the map",
        );
        return;
    }
    let count = leaf.count().min(map::PAGE_ENTRIES);
    for i in 0..map::PAGE_ENTRIES {
        s.leaf_data[k][i] = if i < count {
            leaf.digest(i).unwrap_or(map::ZERO_DIGEST)
        } else {
            map::ZERO_DIGEST
        };
    }
    s.clock = s.clock.wrapping_add(1);
    s.leaves[k] = Leaf {
        valid: 1,
        _pad: [0; 3],
        used: s.clock,
        child,
        digest: want_digest,
    };
}

/// Fetch the first wanted extent, one exchange at a time.
unsafe fn fetch_next(s: &mut ModuleState) {
    let mut rounds = 0;
    while s.wants_len > 0 && rounds < WANT_SLOTS {
        rounds += 1;
        let idx = s.wants[0];
        if idx >= s.extent_count || find_extent(s, idx).is_some() || fetching(s, idx).is_some() {
            drop_want(s, 0);
            continue;
        }
        let digest = if s.depth == 1 {
            match s.children.get(idx as usize) {
                Some(d) => *d,
                None => {
                    drop_want(s, 0);
                    continue;
                }
            }
        } else {
            let Some(k) = leaf_ready(s, idx >> 10) else {
                return;
            };
            s.leaf_data[k][(idx & 1023) as usize]
        };
        let Some(i) = alloc_slot(s, &[]) else {
            // Every slot is staged: a commit frees them.
            s.flush_wanted = 1;
            return;
        };
        s.slots[i].idx = idx;
        s.slots[i].committing = 0;
        s.slots[i].digest = digest;
        if digest == map::ZERO_DIGEST {
            s.ext[i].fill(0);
            s.slots[i].state = S_CLEAN;
            touch(s, i);
            drop_want(s, 0);
            continue;
        }
        s.slots[i].state = S_FETCHING;
        s.job_slot = i as u32;
        let cid = take_cid(s);
        match aw::encode_admin_get_body(&mut s.io, cid, &digest) {
            Ok(n) => issue(s, J_EXTENT, n),
            Err(_) => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] extent request does not encode",
            ),
        }
        return;
    }
}

unsafe fn on_extent(s: &mut ModuleState, frame: &[u8]) {
    let i = s.job_slot as usize;
    if i < EXTENT_SLOTS && s.slots[i].state == S_STAGED {
        // Overwritten whole while it was on its way: the write is the
        // extent now, and what was fetched is superseded.
        return;
    }
    if i >= EXTENT_SLOTS || s.slots[i].state != S_FETCHING {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] extent ack for no slot",
        );
        return;
    }
    let body = match got_body(frame) {
        Ok(Some(b)) => b,
        _ => {
            fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] a committed extent is unreadable",
            );
            return;
        }
    };
    let len = extent_len(s, s.slots[i].idx);
    if body.len() > len || sha(body) != s.slots[i].digest {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] extent does not match its digest",
        );
        return;
    }
    s.ext[i][..body.len()].copy_from_slice(body);
    s.ext[i][body.len()..].fill(0);
    s.slots[i].state = S_CLEAN;
    s.fetches = s.fetches.wrapping_add(1);
    touch(s, i);
    let idx = s.slots[i].idx;
    for w in 0..(s.wants_len as usize).min(WANT_SLOTS) {
        if s.wants[w] == idx {
            drop_want(s, w);
            break;
        }
    }
}

// ── Request execution ──────────────────────────────────────────────

/// One extent a request touches: which, where in it, and how much.
#[derive(Clone, Copy)]
struct Span {
    idx: u64,
    in_ext: usize,
    take: usize,
    off: usize,
}

/// Split `r`'s byte range at extent boundaries. A request is at most one
/// extent long, so it touches at most two.
fn spans(s: &ModuleState, r: &Req, out: &mut [Span; 2]) -> usize {
    let start = r.lba << s.block_shift;
    let len = r.buf_len as u64;
    let es = s.extent_size as u64;
    let mut n = 0usize;
    let mut done = 0u64;
    while done < len && n < 2 {
        let pos = start + done;
        let idx = pos >> s.extent_shift;
        let in_ext = (pos & (es - 1)) as usize;
        let take = (es - in_ext as u64).min(len - done) as usize;
        out[n] = Span {
            idx,
            in_ext,
            take,
            off: done as usize,
        };
        n += 1;
        done += take as u64;
    }
    n
}

/// Copy a read out of resident extents into `buf`, or ask for the missing
/// ones.
unsafe fn read_now(s: &mut ModuleState, r: &Req, buf: *mut u8) -> bool {
    let mut sp = [Span {
        idx: 0,
        in_ext: 0,
        take: 0,
        off: 0,
    }; 2];
    let n = spans(s, r, &mut sp);
    let mut missing = false;
    for p in sp.iter().take(n) {
        if find_extent(s, p.idx).is_none() {
            want(s, p.idx);
            missing = true;
        }
    }
    if missing {
        return false;
    }
    for p in sp.iter().take(n) {
        if let Some(i) = find_extent(s, p.idx) {
            core::ptr::copy_nonoverlapping(s.ext[i].as_ptr().add(p.in_ext), buf.add(p.off), p.take);
            touch(s, i);
        }
    }
    true
}

/// Staged.
const W_DONE: u8 = 0;
/// Waiting for an extent to be fetched, or for the commit in flight.
const W_WAIT: u8 = 1;
/// Waiting for a commit to make room.
const W_ROOM: u8 = 2;

/// Stage a write, or say why it must wait. Whole or not at all: every
/// extent it touches is checked before any byte moves.
unsafe fn write_now(s: &mut ModuleState, r: &Req, src: *const u8) -> u8 {
    if s.commit != C_IDLE {
        return W_WAIT;
    }
    let mut sp = [Span {
        idx: 0,
        in_ext: 0,
        take: 0,
        off: 0,
    }; 2];
    let n = spans(s, r, &mut sp);
    let mut resident = [usize::MAX; 2];
    let mut new_staged = 0usize;
    let mut new_slots = 0usize;
    let mut missing = false;
    for k in 0..n {
        let p = sp[k];
        match find_extent(s, p.idx) {
            Some(i) => {
                resident[k] = i;
                let cur = &s.ext[i][p.in_ext..p.in_ext + p.take];
                let data = core::slice::from_raw_parts(src.add(p.off), p.take);
                if cur != data && s.slots[i].state == S_CLEAN {
                    new_staged += 1;
                }
            }
            None => {
                if p.in_ext == 0 && p.take == extent_len(s, p.idx) {
                    new_staged += 1;
                    if fetching(s, p.idx).is_none() {
                        new_slots += 1;
                    }
                } else {
                    want(s, p.idx);
                    missing = true;
                }
            }
        }
    }
    if missing {
        return W_WAIT;
    }
    if s.staged as usize + new_staged > STAGED_MAX {
        s.flush_wanted = 1;
        return W_ROOM;
    }
    let keep = [resident[0], resident[1]];
    let mut free = 0usize;
    for i in 0..EXTENT_SLOTS {
        if !keep.contains(&i) && (s.slots[i].state == S_FREE || s.slots[i].state == S_CLEAN) {
            free += 1;
        }
    }
    if free < new_slots {
        s.flush_wanted = 1;
        return W_ROOM;
    }
    let mut changed = false;
    for k in 0..n {
        let p = sp[k];
        let i = resident[k];
        if i == usize::MAX {
            continue;
        }
        let data = core::slice::from_raw_parts(src.add(p.off), p.take);
        if &s.ext[i][p.in_ext..p.in_ext + p.take] != data {
            s.ext[i][p.in_ext..p.in_ext + p.take].copy_from_slice(data);
            if s.slots[i].state == S_CLEAN {
                s.slots[i].state = S_STAGED;
                s.staged += 1;
            }
            changed = true;
        }
        touch(s, i);
    }
    for k in 0..n {
        if resident[k] != usize::MAX {
            continue;
        }
        let p = sp[k];
        // An extent has one slot: a fetch under way for it gives up its own,
        // and `on_extent` drops what arrives.
        let Some(i) = fetching(s, p.idx).or_else(|| alloc_slot(s, &keep)) else {
            // Counted free above; unreachable, but never write blind.
            s.flush_wanted = 1;
            return W_ROOM;
        };
        let data = core::slice::from_raw_parts(src.add(p.off), p.take);
        s.ext[i][..p.take].copy_from_slice(data);
        s.ext[i][p.take..].fill(0);
        s.slots[i].state = S_STAGED;
        s.slots[i].committing = 0;
        s.slots[i].idx = p.idx;
        s.staged += 1;
        touch(s, i);
        changed = true;
    }
    if changed {
        s.write_gen += 1;
    }
    W_DONE
}

/// Advance `r`, whose buffer is `buf`, as far as it can go now. `Some` is
/// its completion.
unsafe fn run(
    s: &mut ModuleState,
    r: &Req,
    buf: *mut u8,
    stage: &mut u8,
    target: &mut u64,
) -> Option<Cpl> {
    if s.phase == P_FAILED {
        return Some(Cpl::bare(r.tag, s.fail));
    }
    if *stage == 0 {
        if r.flags & blk::F_PREFLUSH != 0 && s.durable_gen < *target {
            return commit_wait(s, r.tag);
        }
        *stage = 1;
    }
    if *stage == 1 {
        match r.op {
            blk::op::READ => {
                return if read_now(s, r, buf) {
                    Some(Cpl::bare(r.tag, 0))
                } else {
                    None
                };
            }
            blk::op::WRITE => {
                match write_now(s, r, buf) {
                    W_DONE => {}
                    W_ROOM => return commit_wait(s, r.tag),
                    _ => return None,
                }
                if r.flags & blk::F_FUA == 0 {
                    return Some(with_fence(r.tag, Fence::Volatile));
                }
                *target = s.write_gen;
            }
            blk::op::FLUSH => {}
            _ => return Some(Cpl::bare(r.tag, answer::INVALID)),
        }
        *stage = 2;
    }
    if s.durable_gen >= *target {
        Some(with_fence(r.tag, durable_fence(s)))
    } else {
        commit_wait(s, r.tag)
    }
}

/// Wait for a commit — unless the last one was abandoned and nobody has
/// been told. The first request to ask gets `IO_FAILED`, so a consumer that
/// retries in `EXEC` hears the store's refusal instead of `RETRY`
/// forever; its retry then starts a fresh commit.
fn commit_wait(s: &mut ModuleState, tag: u64) -> Option<Cpl> {
    if s.refused != 0 {
        s.refused = 0;
        return Some(Cpl::bare(tag, answer::IO_FAILED));
    }
    s.flush_wanted = 1;
    None
}

/// Give back the buffer a queued request borrowed: before its completion
/// becomes reapable.
unsafe fn give_back(s: &ModuleState, p: &Pending) {
    if p.buf != 0 {
        fluxor_rt::blk_give_back(sys(s), s.session, &p.req);
    }
}

fn push_done(s: &mut ModuleState, c: Cpl) {
    if s.done_count as usize >= QUEUE_DEPTH {
        return;
    }
    let tail = (s.done_head as usize + s.done_count as usize) & (QUEUE_DEPTH - 1);
    s.done[tail] = c;
    s.done_count += 1;
}

fn queued(s: &ModuleState) -> usize {
    let mut n = s.done_count as usize;
    for p in s.pending.iter() {
        if p.used != 0 {
            n += 1;
        }
    }
    n
}

/// Step every queued request as far as it goes.
unsafe fn service(s: &mut ModuleState) {
    for i in 0..QUEUE_DEPTH {
        if s.pending[i].used == 0 {
            continue;
        }
        let mut p = s.pending[i];
        match run(s, &p.req, p.buf as *mut u8, &mut p.stage, &mut p.target) {
            Some(c) => {
                s.pending[i].used = 0;
                give_back(s, &p);
                push_done(s, c);
            }
            None => s.pending[i] = p,
        }
    }
}

/// Fail every flush-bound request the commit that just gave up was to
/// cover. Their writes stay staged for the next commit.
unsafe fn fail_waiters(s: &mut ModuleState) {
    for i in 0..QUEUE_DEPTH {
        let p = s.pending[i];
        if p.used == 0 || s.durable_gen >= p.target {
            continue;
        }
        let bound = p.stage == 2 || (p.stage == 0 && p.req.flags & blk::F_PREFLUSH != 0);
        if bound {
            s.pending[i].used = 0;
            give_back(s, &p);
            push_done(s, Cpl::bare(p.req.tag, answer::IO_FAILED));
            s.refused = 0;
        }
    }
}

// ── The commit ─────────────────────────────────────────────────────

unsafe fn commit_next(s: &mut ModuleState, t: u64) {
    match s.commit {
        C_BEGIN => {
            if t < s.retry_at {
                return;
            }
            issue_volume(s, J_BEGIN, aw::VOLUME_BEGIN, 0, false);
        }
        C_BODIES => {
            s.job = J_PUT_BODIES;
            s.job_at = t;
            s.io_len = 0;
            s.io_sent = 0;
            s.pipe_len = 0;
            s.pipe_refused = 0;
            bodies_pump(s, t);
        }
        C_LEAVES => {
            while (s.commit_cursor as usize) < EXTENT_SLOTS {
                let i = s.commit_cursor as usize;
                if s.slots[i].committing == 0 || leaf_done(s, s.slots[i].idx >> 10) {
                    s.commit_cursor += 1;
                    continue;
                }
                let child = s.slots[i].idx >> 10;
                let Some(k) = leaf_ready(s, child) else {
                    // Fetching the base page; resumed on its ack.
                    return;
                };
                let count = leaf_len(s, child);
                let cid = take_cid(s);
                let body = map::LEAF_HDR + count * DIGEST;
                let Ok(h) = aw::encode_admin_put_body_header(&mut s.io, cid, body) else {
                    begin_abort(s);
                    return;
                };
                if map::encode_leaf(&mut s.io[h..], child << 10, &s.leaf_data[k][..count]).is_err()
                {
                    begin_abort(s);
                    return;
                }
                // The staged extents of this leaf, over its committed page.
                for j in 0..EXTENT_SLOTS {
                    let e = s.slots[j];
                    if e.committing != 0 && e.idx >> 10 == child {
                        let at = h + map::LEAF_HDR + ((e.idx & 1023) as usize) * DIGEST;
                        s.io[at..at + DIGEST].copy_from_slice(&e.digest);
                    }
                }
                if is_zero(&s.io[h + map::LEAF_HDR..h + body]) {
                    leaf_new(s, child, map::ZERO_DIGEST);
                    s.commit_cursor += 1;
                    continue;
                }
                s.job_child = child;
                issue(s, J_PUT_LEAF, h + body);
                return;
            }
            s.commit = C_ROOT;
        }
        C_ROOT => {
            let count = (s.children_count as usize).min(map::PAGE_ENTRIES);
            let body = map::ROOT_HDR + count * DIGEST;
            let cid = take_cid(s);
            let Ok(h) = aw::encode_admin_put_body_header(&mut s.io, cid, body) else {
                begin_abort(s);
                return;
            };
            if map::encode_root(
                &mut s.io[h..],
                &s.volume_id,
                s.size_bytes,
                s.extent_size,
                &s.children[..count],
            )
            .is_err()
            {
                begin_abort(s);
                return;
            }
            if s.depth == 1 {
                for j in 0..EXTENT_SLOTS {
                    let e = s.slots[j];
                    if e.committing != 0 && (e.idx as usize) < count {
                        let at = h + map::ROOT_HDR + e.idx as usize * DIGEST;
                        s.io[at..at + DIGEST].copy_from_slice(&e.digest);
                    }
                }
            } else {
                for j in 0..(s.leaf_new_len as usize).min(STAGED_MAX) {
                    let l = s.leaf_new[j];
                    if (l.child as usize) < count {
                        let at = h + map::ROOT_HDR + l.child as usize * DIGEST;
                        s.io[at..at + DIGEST].copy_from_slice(&l.digest);
                    }
                }
            }
            issue(s, J_PUT_ROOT, h + body);
        }
        C_COMMIT => {
            let expected = s.revision;
            issue_volume(s, J_COMMIT, aw::VOLUME_COMMIT, expected, true);
        }
        C_ABORT => issue_volume(s, J_ABORT, aw::VOLUME_ABORT, 0, false),
        _ => {}
    }
}

fn leaf_done(s: &ModuleState, child: u64) -> bool {
    for j in 0..(s.leaf_new_len as usize).min(STAGED_MAX) {
        if s.leaf_new[j].child == child {
            return true;
        }
    }
    false
}

fn leaf_new(s: &mut ModuleState, child: u64, digest: [u8; DIGEST]) {
    let n = s.leaf_new_len as usize;
    if n < STAGED_MAX {
        s.leaf_new[n] = LeafNew { child, digest };
        s.leaf_new_len += 1;
    }
}

unsafe fn issue_volume(s: &mut ModuleState, job: u8, mode: u8, expected: u64, with_root: bool) {
    let mut oid = [0u8; 7 + 2 * DIGEST];
    oid[..7].copy_from_slice(b"sha256:");
    for i in 0..DIGEST {
        oid[7 + 2 * i] = hex_digit(s.new_root[i] >> 4);
        oid[8 + 2 * i] = hex_digit(s.new_root[i] & 0x0f);
    }
    let cid = take_cid(s);
    let rl = s.root_len as usize;
    let pl = s.path_len as usize;
    let req = aw::DecodedAdminVolume {
        correlation_id: cid,
        mode,
        namespace_root: &s.root[..rl],
        path: &s.path[..pl],
        object_id: if with_root { &oid[..] } else { &[] },
        holder: s.holder,
        fence: s.lease_fence,
        expected,
    };
    match aw::encode_admin_volume(&mut s.io, &req) {
        Ok(n) => issue(s, job, n),
        Err(_) => fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] volume request does not encode",
        ),
    }
}

unsafe fn on_put(s: &mut ModuleState, job: u8, frame: &[u8]) {
    let digest = match aw::decode_admin_put_body_ack(frame) {
        Ok(a) if a.status != aw::STATUS_OK => {
            s.abandon_status = a.status;
            begin_abort(s);
            return;
        }
        Ok(a) => match a.digest {
            Some(d) if d.len() == DIGEST => {
                let mut out = [0u8; DIGEST];
                out.copy_from_slice(d);
                out
            }
            _ => {
                begin_abort(s);
                return;
            }
        },
        _ => {
            begin_abort(s);
            return;
        }
    };
    match job {
        J_PUT_LEAF => {
            let child = s.job_child;
            leaf_new(s, child, digest);
            s.commit_cursor += 1;
        }
        _ => {
            s.new_root = digest;
            s.commit = C_COMMIT;
        }
    }
}

unsafe fn on_volume(s: &mut ModuleState, t: u64, job: u8, frame: &[u8]) {
    let Ok((_, status, revision)) = aw::decode_admin_volume_ack(frame) else {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] volume ack does not decode",
        );
        return;
    };
    match (job, status) {
        (J_BEGIN, aw::STATUS_OK) => {
            for i in 0..EXTENT_SLOTS {
                if s.slots[i].state == S_STAGED {
                    s.slots[i].committing = 1;
                }
            }
            s.commit_gen = s.write_gen;
            s.commit_cursor = 0;
            s.commit = C_BODIES;
        }
        (J_BEGIN, aw::STATUS_BUSY) => {
            if t.saturating_sub(s.begin_since) > BEGIN_PATIENCE_MS {
                s.abandon_status = aw::STATUS_BUSY;
                give_up(s);
            } else {
                s.retry_at = t + RETRY_MS;
            }
        }
        (J_BEGIN, aw::STATUS_LEASE_LOST) => {
            fail(s, answer::IO_FAILED, b"[loam_volume] writer lease lost")
        }
        (J_BEGIN, st) => {
            s.abandon_status = st;
            give_up(s)
        }
        (J_COMMIT, aw::STATUS_OK) => apply(s, revision),
        // Another commit landed, or the lease passed on: this writer's
        // view is no longer the volume, and writing over what it has not
        // read is the corruption the commit exists to refuse.
        (J_COMMIT, _) => fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] commit refused; device closed",
        ),
        _ => give_up(s),
    }
}

/// A commit that cannot finish after BEGIN: close the open flush first,
/// so the GC is not held off until the next one.
fn begin_abort(s: &mut ModuleState) {
    s.commit = C_ABORT;
}

/// The commit is abandoned; its writes stay staged. The waiter that asks
/// next hears IO_FAILED; the log says what the node answered, at the 1st, 2nd,
/// 4th, … abandon, so a store that keeps refusing cannot flood it.
unsafe fn give_up(s: &mut ModuleState) {
    s.abandoned = s.abandoned.wrapping_add(1);
    // One call per arm: a value-yielding branch over the messages could
    // lower to a table of absolute pointers, which a PIC module cannot hold.
    if s.abandoned.is_power_of_two() && s.abandon_status == 0 {
        log(
            s,
            2,
            b"[loam_volume] commit abandoned before the node answered: a request did not encode; the writes stay staged",
        );
    } else if s.abandoned.is_power_of_two() {
        let mut m = *b"[loam_volume] commit abandoned: the node answered status 000; the writes stay staged";
        let at = m.iter().position(|&b| b == b'0').unwrap_or(0);
        let st = s.abandon_status;
        m[at] = b'0' + st / 100;
        m[at + 1] = b'0' + st / 10 % 10;
        m[at + 2] = b'0' + st % 10;
        log(s, 2, &m);
    }
    s.refused = 1;
    for i in 0..EXTENT_SLOTS {
        s.slots[i].committing = 0;
    }
    s.commit = C_IDLE;
    s.flush_wanted = 0;
    fail_waiters(s);
}

/// The bind landed at `revision`: the committed view is the new root.
unsafe fn apply(s: &mut ModuleState, revision: u64) {
    s.revision = revision;
    s.root_digest = s.new_root;
    for i in 0..EXTENT_SLOTS {
        let e = s.slots[i];
        if e.committing == 0 {
            continue;
        }
        if s.depth == 1 {
            if let Some(c) = s.children.get_mut(e.idx as usize) {
                *c = e.digest;
            }
        } else {
            let child = e.idx >> 10;
            for k in 0..LEAF_SLOTS {
                if s.leaves[k].valid != 0 && s.leaves[k].child == child {
                    s.leaf_data[k][(e.idx & 1023) as usize] = e.digest;
                }
            }
        }
        s.slots[i].state = S_CLEAN;
        s.slots[i].committing = 0;
    }
    if s.depth == 2 {
        for j in 0..(s.leaf_new_len as usize).min(STAGED_MAX) {
            let l = s.leaf_new[j];
            if let Some(c) = s.children.get_mut(l.child as usize) {
                *c = l.digest;
            }
            for k in 0..LEAF_SLOTS {
                if s.leaves[k].valid != 0 && s.leaves[k].child == l.child {
                    s.leaves[k].digest = l.digest;
                }
            }
        }
    }
    s.staged = 0;
    s.durable_gen = s.commit_gen;
    s.commit = C_IDLE;
    s.flush_wanted = 0;
    s.commits = s.commits.wrapping_add(1);
}

// ── Failure ────────────────────────────────────────────────────────

unsafe fn fail(s: &mut ModuleState, err: i32, why: &[u8]) {
    if s.phase == P_FAILED {
        return;
    }
    log(s, 1, why);
    s.phase = P_FAILED;
    s.fail = err;
    s.job = J_NONE;
    s.commit = C_IDLE;
    s.staged = 0;
    for i in 0..EXTENT_SLOTS {
        s.slots[i].state = S_FREE;
        s.slots[i].committing = 0;
    }
}

// ── Scheduling ─────────────────────────────────────────────────────

/// Keep the writer lease: from a third of its TTL on, ask for it to be
/// renewed. The renewal has its own request buffer and correlation id and
/// goes out beside the exchange in flight, so a fetch the store is slow to
/// answer does not cost the lease.
unsafe fn renew(s: &mut ModuleState, t: u64) {
    if s.renew_cid == 0 {
        // After the release there is no lease to renew.
        let due = t.saturating_sub(s.lease_at) >= u64::from(s.ttl_ms / 3);
        if !due || t < s.renew_retry_at || s.job == J_RELEASE {
            return;
        }
        let cid = fresh_cid(s);
        let rl = s.root_len as usize;
        let pl = s.path_len as usize;
        let Ok(n) = aw::encode_admin_lease(
            &mut s.renew_io,
            cid,
            aw::LEASE_RENEW,
            &s.root[..rl],
            &s.path[..pl],
            &s.holder,
            s.ttl_ms,
        ) else {
            fail(
                s,
                answer::INVALID,
                b"[loam_volume] lease request does not encode",
            );
            return;
        };
        s.renew_cid = cid;
        s.renew_at = t;
        s.renew_len = n as u32;
    }
    if s.renew_len != 0 {
        let sys = &*s.syscalls;
        let frame: &[u8] = &*(&s.renew_io[..s.renew_len as usize] as *const [u8]);
        if super::admin_client::send(&mut s.client, sys, frame) {
            s.renew_len = 0;
        }
    }
}

unsafe fn issue_lease(s: &mut ModuleState, job: u8, mode: u8) {
    let cid = take_cid(s);
    let rl = s.root_len as usize;
    let pl = s.path_len as usize;
    match aw::encode_admin_lease(
        &mut s.io,
        cid,
        mode,
        &s.root[..rl],
        &s.path[..pl],
        &s.holder,
        s.ttl_ms,
    ) {
        Ok(n) => issue(s, job, n),
        Err(_) => fail(
            s,
            answer::INVALID,
            b"[loam_volume] lease request does not encode",
        ),
    }
}

unsafe fn schedule(s: &mut ModuleState, t: u64) {
    match s.phase {
        P_LEASE => {
            if t < s.retry_at {
                return;
            }
            issue_lease(s, J_ACQUIRE, aw::LEASE_ACQUIRE);
        }
        P_LOOKUP => {
            let cid = take_cid(s);
            let rl = s.root_len as usize;
            let pl = s.path_len as usize;
            match aw::encode_admin_lookup(&mut s.io, cid, &s.root[..rl], &s.path[..pl]) {
                Ok(n) => issue(s, J_LOOKUP, n),
                Err(_) => fail(s, answer::INVALID, b"[loam_volume] lookup does not encode"),
            }
        }
        P_ROOT => {
            let cid = take_cid(s);
            let digest = s.root_digest;
            match aw::encode_admin_get_body(&mut s.io, cid, &digest) {
                Ok(n) => issue(s, J_ROOT, n),
                Err(_) => fail(
                    s,
                    answer::IO_FAILED,
                    b"[loam_volume] root request does not encode",
                ),
            }
        }
        P_READY => {
            if s.commit != C_IDLE {
                commit_next(s, t);
                return;
            }
            if s.draining != 0 && s.flush_wanted == 0 && queued(s) == 0 {
                // The drain's flush is decided — committed, or abandoned
                // with its waiters answered — and nothing waits: the lease
                // goes back, so the next writer need not wait it out. Not
                // beside a renewal, which could land after it.
                if s.renew_cid != 0 {
                    return;
                }
                issue_lease(s, J_RELEASE, aw::LEASE_RELEASE);
                return;
            }
            if s.flush_wanted != 0 {
                if s.staged > 0 {
                    s.commit = C_BEGIN;
                    s.abandon_status = 0;
                    s.begin_since = t;
                    s.retry_at = 0;
                    commit_next(s, t);
                    return;
                }
                s.flush_wanted = 0;
            }
            fetch_next(s);
        }
        _ => {}
    }
}

/// The device holds the writer lease.
fn leased(s: &ModuleState) -> bool {
    matches!(s.phase, P_LOOKUP | P_ROOT | P_READY)
}

/// Stop before the lease can lapse: past three quarters of its TTL with
/// no renewal granted, another writer may be about to take the volume.
unsafe fn lease_guard(s: &mut ModuleState, t: u64) {
    let ttl = s.ttl_ms as u64;
    if t >= s.lease_at + ttl - (ttl >> 2) {
        fail(
            s,
            answer::IO_FAILED,
            b"[loam_volume] lease not renewed in time; device closed",
        );
    }
}

/// Bring the admin client up: load the capability file, then drive the
/// client. True once it is ready; a client that fails ends the device.
unsafe fn admin_up(s: &mut ModuleState, t: u64) -> bool {
    let sys = &*s.syscalls;
    if s.cap_loaded == 0 && s.cap_text_len > 0 {
        // Handed over whole: loaded as a file's lines would be.
        let text: &[u8] = &*(&s.cap_text[..s.cap_text_len as usize] as *const [u8]);
        if !super::admin_client::load_chains(&mut s.client, text) {
            fail(
                s,
                answer::INVALID,
                b"[loam_volume] capability_chains holds a line that is not a chain, or too many",
            );
            return false;
        }
        if s.client.chain_count == 0 {
            fail(
                s,
                answer::INVALID,
                b"[loam_volume] capability_chains holds no chain",
            );
            return false;
        }
        s.cap_loaded = 1;
    }
    if s.cap_loaded == 0 {
        if s.cap_path_len == 0 {
            fail(
                s,
                answer::INVALID,
                b"[loam_volume] the capability parameter is required",
            );
            return false;
        }
        // `cap_text` holds no chains on this path, so it is the buffer the
        // read fills: the file arrives over as many steps as the provider
        // takes, and what has been read must outlive each one.
        let file: &mut [u8; super::admin_client::CAP_FILE_MAX] = &mut *(&mut s.cap_text as *mut _);
        let path: &[u8] = &*(&s.cap_path[..s.cap_path_len as usize] as *const [u8]);
        let ld: &mut super::admin_client::ChainFileLoad = &mut *(&mut s.cap_load as *mut _);
        match super::admin_client::load_chain_file(&mut s.client, sys, path, file, ld) {
            super::admin_client::LoadPoll::Pending => return false,
            super::admin_client::LoadPoll::Failed(why) => {
                // One call per arm: a match yielding the message would
                // lower to a table of absolute pointers.
                match why {
                    super::admin_client::LOAD_UNOPENABLE => {
                        fail(s, answer::INVALID, b"the capability file cannot be opened")
                    }
                    super::admin_client::LOAD_TOO_LARGE => fail(
                        s,
                        answer::INVALID,
                        b"the capability file is larger than MAX_CHAINS chains",
                    ),
                    super::admin_client::LOAD_BAD_LINE => fail(
                        s,
                        answer::INVALID,
                        b"the capability file holds a line that is not a chain, or too many",
                    ),
                    super::admin_client::LOAD_EMPTY => {
                        fail(s, answer::INVALID, b"the capability file holds no chain")
                    }
                    _ => fail(s, answer::INVALID, b"the capability file cannot be read"),
                }
                return false;
            }
            super::admin_client::LoadPoll::Loaded => {}
        }
        s.cap_loaded = 1;
    }
    super::admin_client::poll(&mut s.client, sys, t);
    if super::admin_client::has_failed(&s.client) {
        // One call per arm: a match yielding the message would lower to
        // a table of absolute pointers, which a PIC module cannot hold.
        match s.client.why {
            super::admin_client::WHY_REFUSED => fail(
                s,
                answer::DENIED,
                b"[loam_volume] the gate refused a capability",
            ),
            super::admin_client::WHY_UNAUTHENTICATED => fail(
                s,
                answer::DENIED,
                b"[loam_volume] the gate saw no authenticated peer",
            ),
            super::admin_client::WHY_TIMEOUT => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the admin plane did not answer",
            ),
            _ => fail(
                s,
                answer::IO_FAILED,
                b"[loam_volume] the admin plane connection failed",
            ),
        }
        return false;
    }
    super::admin_client::is_ready(&s.client)
}

/// # Safety
/// `state_ptr` is null or points to the `ModuleState` a `module_new_*` call initialised, whose
/// syscall table is still live.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    if state_ptr.is_null() {
        return StepReturn::error(-1);
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    if s.syscalls.is_null() {
        return StepReturn::error(-1);
    }
    let mark = progress_mark(s);
    let rc = step_body(s);
    if matches!(rc, StepReturn::Continue | StepReturn::Ready) {
        arm_wake(s, mark);
    }
    rc
}

/// Folds every piece of state a step or a provider call can move: two
/// equal marks around one mean it changed nothing.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut m = super::wake::Mark::new();
    m.all(&[
        u64::from(s.phase)
            | u64::from(s.job) << 8
            | u64::from(s.commit) << 16
            | u64::from(s.flush_wanted) << 24
            | u64::from(s.draining) << 32
            | u64::from(s.drained) << 40
            | u64::from(s.ready_reported) << 48
            | u64::from(s.fail_reported) << 56,
        u64::from(s.cap_loaded) | u64::from(s.pipe_len) << 8 | u64::from(s.pipe_refused) << 16,
        u64::from(s.refused) | (s.fail as u32 as u64) << 32,
        s.cap_load.progress(),
        u64::from(s.job_cid),
        u64::from(s.io_len) | u64::from(s.io_sent) << 32,
        u64::from(s.renew_cid) | u64::from(s.renew_len) << 32,
        s.lease_at,
        s.lease_fence,
        s.revision,
        u64::from(s.staged) | u64::from(s.wants_len) << 32,
        u64::from(s.commit_cursor) | u64::from(s.leaf_new_len) << 32,
        s.write_gen,
        s.durable_gen,
        s.commit_gen,
        u64::from(s.done_head) | u64::from(s.done_count) << 32,
        u64::from(s.commits) | u64::from(s.fetches) << 32,
        u64::from(s.abandoned),
        s.refetch_at,
        s.retry_at,
    ]);
    m.all(&super::admin_client::progress(&s.client));
    for p in s.pending.iter() {
        m.add(u64::from(p.used) | u64::from(p.stage) << 8);
    }
    m.get()
}

/// Notify the waiters when anything moved, and step again while it did;
/// otherwise wait for the earliest deadline the device has: the admin
/// client's setup, an exchange's ack timeout, a retry, the lease's renewal
/// and its guard. The rest waits on the admin channels and on calls.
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
    if s.drained != 0 {
        return;
    }
    let t = now_ms(s);
    let mut at = u64::MAX;
    if let Some(d) = super::admin_client::deadline_ms(&s.client) {
        at = at.min(d);
    }
    if s.phase != P_FAILED {
        if s.job != J_NONE {
            at = at.min(s.job_at.saturating_add(ACK_TIMEOUT_MS + 1));
        }
        if s.commit == C_BEGIN {
            at = at.min(s.begin_since.saturating_add(BEGIN_PATIENCE_MS + 1));
        }
        for d in [s.refetch_at, s.retry_at] {
            if d > t {
                at = at.min(d);
            }
        }
        if leased(s) {
            let ttl = u64::from(s.ttl_ms);
            if s.renew_cid == 0 && s.job != J_RELEASE {
                let due = s.lease_at.saturating_add(ttl / 3);
                at = at.min(if s.renew_retry_at > due {
                    s.renew_retry_at
                } else {
                    due
                });
            }
            at = at.min(s.lease_at + ttl - (ttl >> 2));
        }
    }
    // A deadline already past was acted on this step, or waits on a
    // channel that steps the module when it moves.
    if at != u64::MAX && at > t {
        let mut w = super::wake::Wake::new(super::wake::now_ms(sys));
        w.within((at - t).min(u64::from(u32::MAX)) as u32);
        w.arm(sys);
    }
}

unsafe fn step_body(s: &mut ModuleState) -> StepReturn {
    if s.phase == P_LEASE && s.job == J_NONE && s.fail == 0 {
        let e = open_error(s);
        if e != 0 {
            fail(s, e, b"[loam_volume] bad parameters");
        }
    }
    let t = now_ms(s);
    if s.drained != 0 || (s.draining != 0 && s.phase != P_READY && s.job == J_NONE) {
        // Drained, or draining with no lease to give back.
        return StepReturn::Done;
    }
    if s.phase != P_FAILED && !admin_up(s, t) {
        return if s.phase == P_FAILED && s.fail_reported == 0 {
            s.fail_reported = 1;
            StepReturn::error(s.fail)
        } else {
            StepReturn::Continue
        };
    }
    if leased(s) {
        renew(s, t);
    }
    if s.phase != P_FAILED {
        pump(s, t);
    }
    if leased(s) {
        lease_guard(s, t);
    }
    if s.phase == P_READY || s.phase == P_FAILED {
        service(s);
    }
    // More than one exchange per step would let a busy volume starve the
    // lane; one keeps the step bounded.
    if s.phase != P_FAILED && s.job == J_NONE {
        schedule(s, t);
    }
    if s.phase == P_READY && s.ready_reported == 0 {
        s.ready_reported = 1;
        log(s, 3, b"[loam_volume] ready");
        return StepReturn::Ready;
    }
    // An attach that failed is reported once, as the module's own
    // failure. A device that closed after it was ready keeps stepping,
    // so what is still queued is answered with the error.
    if s.phase == P_FAILED && s.fail_reported == 0 {
        s.fail_reported = 1;
        if s.ready_reported == 0 {
            return StepReturn::error(s.fail);
        }
    }
    StepReturn::Continue
}

/// Begin a drain: admit nothing new, commit what is staged, release the
/// writer lease, then report done. A stop that drains loses no
/// acknowledged-but-unflushed write and leaves the volume free at once.
pub fn drain(s: &mut ModuleState) {
    s.draining = 1;
    s.flush_wanted = 1;
}

// ── The block channel ──────────────────────────────────────────────

unsafe fn admitted(s: &ModuleState, body: &[u8]) -> Result<Req, i32> {
    if s.draining != 0 {
        return Err(answer::BUSY);
    }
    match s.phase {
        P_READY => {}
        P_FAILED => return Err(s.fail),
        _ => return Err(answer::RETRY),
    }
    match Req::decode(body) {
        Some(r) if caps_of(s).admits(&r) => Ok(r),
        _ => Err(answer::INVALID),
    }
}

/// Serves `storage.block` to the consumer wired to `blocks`: `DESCRIBE`,
/// `EXEC`, `SUBMIT` and `REAP`. `handle` is this module's own port
/// reference on that edge, the session its consumer's lend is bound to.
///
/// # Safety
/// `state` is the instance `module_new_impl` initialised; `arg[..arg_len]`
/// and `data[..data_len]` are valid for the call.
pub unsafe fn provider_dispatch(
    state: *mut u8,
    handle: i32,
    op: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    if state.is_null() || arg.is_null() {
        return answer::INVALID;
    }
    let s = &mut *(state as *mut ModuleState);
    if s.syscalls.is_null() {
        return answer::INVALID;
    }
    let mark = progress_mark(s);
    let rc = dispatch(
        s,
        handle,
        op,
        core::slice::from_raw_parts_mut(arg, arg_len),
        data,
        data_len,
    );
    // A call that queued work, arranged a fetch or commit, or took a
    // completion leaves the step something to do and other waiters
    // something to retry.
    if progress_mark(s) != mark {
        s.notify_owed = 1;
        dev_wake_self(&*s.syscalls);
    }
    rc
}

unsafe fn dispatch(
    s: &mut ModuleState,
    handle: i32,
    op: u32,
    arg: &mut [u8],
    data: *mut u8,
    data_len: usize,
) -> i32 {
    use super::abi::registry::storage_block as SB;
    match op {
        SB::DESCRIBE => match s.phase {
            P_READY => {
                if caps_of(s).encode(arg) {
                    0
                } else {
                    answer::INVALID
                }
            }
            P_FAILED => s.fail,
            _ => answer::RETRY,
        },
        SB::EXEC => {
            if arg.len() < blk::exec::ARG_LEN {
                return answer::INVALID;
            }
            let r = match admitted(s, arg) {
                Ok(r) => r,
                Err(rc) => return rc,
            };
            let want = if r.has_buffer() {
                r.buf_len as usize
            } else {
                0
            };
            if data_len != want || (want != 0 && data.is_null()) {
                return answer::INVALID;
            }
            let mut stage = 0u8;
            let mut target = s.write_gen;
            match run(s, &r, data, &mut stage, &mut target) {
                Some(c) => {
                    c.encode(&mut arg[blk::exec::CPL..]);
                    c.status
                }
                None => answer::RETRY,
            }
        }
        SB::SUBMIT => {
            let r = match admitted(s, arg) {
                Ok(r) => r,
                Err(rc) => return rc,
            };
            if queued(s) >= QUEUE_DEPTH {
                return answer::RETRY;
            }
            let buf = if r.has_buffer() {
                match fluxor_rt::blk_borrow(sys(s), handle, &r) {
                    Ok(b) => b as usize,
                    Err(rc) => return rc,
                }
            } else {
                0
            };
            s.session = handle;
            let mut p = Pending {
                used: 1,
                stage: 0,
                _pad: [0; 6],
                target: s.write_gen,
                req: r,
                buf,
            };
            match run(s, &r, buf as *mut u8, &mut p.stage, &mut p.target) {
                Some(c) => {
                    give_back(s, &p);
                    push_done(s, c);
                }
                None => {
                    for i in 0..QUEUE_DEPTH {
                        if s.pending[i].used == 0 {
                            s.pending[i] = p;
                            break;
                        }
                    }
                }
            }
            0
        }
        SB::REAP => {
            if s.done_count == 0 {
                // Requests in flight: the caller waits for their
                // completions, and the step that queues one notifies it.
                return if queued(s) != 0 { answer::RETRY } else { 0 };
            }
            let c = s.done[s.done_head as usize & (QUEUE_DEPTH - 1)];
            if !c.encode(arg) {
                return answer::INVALID;
            }
            s.done_head = ((s.done_head as usize + 1) & (QUEUE_DEPTH - 1)) as u32;
            s.done_count -= 1;
            1
        }
        _ => answer::UNKNOWN_OP,
    }
}

const _: () = assert!(QUEUE_DEPTH.is_power_of_two());
const _: () = assert!(STAGED_MAX < EXTENT_SLOTS);
const _: () = assert!(EXTENT_CAP <= map::MAX_EXTENT_SIZE as usize);
const _: () = assert!(IO_CAP >= 10 + map::MAX_PAGE_LEN);

/// Take the lease holder from 32 hex digits: the attach flow's own holder,
/// so acquiring here re-acquires the lease it already holds and keeps its
/// fence. Empty is the parameter's absence; anything else marks the
/// parameters bad.
pub fn set_holder(s: &mut ModuleState, hex: &[u8]) {
    if hex.is_empty() {
        return;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    if hex.len() != 2 * aw::LEASE_HOLDER_LEN {
        s.bad_param = 1;
        return;
    }
    let mut out = [0u8; aw::LEASE_HOLDER_LEN];
    for (i, b) in out.iter_mut().enumerate() {
        match (nib(hex[2 * i]), nib(hex[2 * i + 1])) {
            (Some(h), Some(l)) => *b = (h << 4) | l,
            _ => {
                s.bad_param = 1;
                return;
            }
        }
    }
    s.holder = out;
}

/// Take the expected lease fence from its decimal digits. Empty is the
/// parameter's absence.
pub fn set_fence(s: &mut ModuleState, digits: &[u8]) {
    let mut v: u64 = 0;
    if digits.is_empty() {
        return;
    }
    for &c in digits {
        let d = match c {
            b'0'..=b'9' => u64::from(c - b'0'),
            _ => {
                s.bad_param = 1;
                return;
            }
        };
        v = match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(x) => x,
            None => {
                s.bad_param = 1;
                return;
            }
        };
    }
    s.expect_fence = v;
}
