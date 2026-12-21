// Step body for the `object_provider` PIC: loam's `storage.object`.
//
// A consumer — an S3 server, a backup agent — calls the canonical object
// surface (`contracts/storage/object.rs`); this module answers it from
// loam's admin plane, reached over one in-graph link to `admin_gate`.
// Every operation runs under a grant: `PRESENT` carries a scope and a
// capability chain, and the provider opens a session of its own on the
// gate's link for each, presents the chain there, and answers the grant
// handle once the gate has verified it. A scope's authority therefore
// never mixes with another's, and the gate decides every request against
// the grant its session holds — the provider's own checks (scope,
// permission, window) only refuse early what the gate would refuse.
//
// Names: an object key is `root/path` — the root is the key up to its
// first `/`, the path the rest. An S3 server's `B/o/K` is root `B`,
// path `o/K`.
//
// Operations, and what each becomes on the admin wire:
//
//   PUT                one PUT_FILE, or OPEN / CHUNK… / COMMIT past one
//                      body (the digest computed over the caller's body,
//                      each record of it staged by the ask that carries it)
//   PUT_STREAMED_*     the bytes spooled to a file under `spool_dir` and
//                      hashed as they arrive; COMMIT uploads the spool as
//                      PUT does
//   GET / RANGE_GET    a LOOKUP, then READ_FILE_RANGE pinned to the object
//                      the lookup found, a window of one body at a time
//   HEAD               a LOOKUP
//   DELETE             DELETE_FILE
//   RETAIN             RETAIN
//   LIST               LIST_FILES
//
// A write's condition (`precondition`) is the admin wire's `WriteCond`,
// decided by the router at the namespace's single point of order. An
// etag is the content digest, so `ETAG` is "bound to `sha256:<etag>`".
// This store keeps what `Kept` names: a write's block travels with it to
// the namespace, which decides against a retained or held binding in the
// same log order, and every `HEAD` reports the binding's.
//
// A dispatch returns now and answers when the gate has: writes answer
// `IN_PROGRESS` and reads `RETRY` until then, and the caller asks
// again. An ask is recognised by who asked and what it names, so asking
// again is a second look at the same request, never a second request.
// `PUT_STREAMED_OPEN` and `PUT_STREAMED_WRITE` decide inside the call.
//
// The spool is fs work, and no fs call waits: each answers now, `RETRY`
// (ask again), or `IN_PROGRESS` (taken; ask again, byte-identical). A
// spool's sequence — clear a stale file of its name, create it, write it,
// rewind it, read it back, remove it — is therefore a state held with it
// (`Spool`) that the step resumes where it stopped. `PUT_STREAMED_OPEN`
// answers its handle while the file is still being made; the bytes a
// write hands over before the file can take them wait in the module's
// spill, in order. A write the file and the spill both cannot take now
// answers `RETRY` with nothing taken. `PUT_STREAMED_COMMIT` answers
// `IN_PROGRESS` meanwhile, as it does for the gate. The spool is scratch
// the upload reads back on this node; nothing relies on it surviving a
// crash, so it is never fenced.
//
// A write reports the fence the namespace achieved for its bind, which
// the admin plane's answer carries: `ReplicatedDurable` with the commit's
// proof, `LocalDurable` behind a WAL. This module claims nothing of its
// own; a read reports `Volatile`.
//
// The includer's scope provides `SyscallTable`, `abi`, `admin`
// (loam_admin_wire), `body_wire`, `hash`, `limits`, `Sha256` and
// `sha256` (the SDK's SHA-256).

use super::abi::contracts::mesh::capability as cap;
use super::abi::contracts::storage::object as obj;
use super::admin as aw;
use fluxor_rt::{dev_notify_waiters, dev_wake_self, StepReturn};

use fluxor_abi::answer;

const GRANTS: usize = super::limits::OBJECT_GRANTS;
const PENDING: usize = super::limits::OBJECT_PENDING;
const READS: usize = super::limits::OBJECT_READS;
const STREAMS: usize = super::limits::OBJECT_STREAMS;
const LISTS: usize = super::limits::OBJECT_LISTS;
const MAX_BODY: usize = super::body_wire::MAX_BODY;
const KEY_MAX: usize = super::abi::contracts::storage::handle::STORAGE_KEY_MAX;
/// What a write binds: a file (`loam_wire::KIND_FILE`).
const KIND_FILE: u8 = 0;
const SCOPE_MAX: usize = obj::grant::SCOPE_MAX;
const CTYPE_MAX: usize = super::limits::CONTENT_TYPE_MAX;
/// `sha256:` and 64 hex digits: an etag as the object id it names.
const OID_LEN: usize = 7 + 64;
const ETAG_LEN: usize = 32;
/// Longest spool directory. A spool file's name adds at most 24 bytes
/// to it: `/loam-`, a tag, the slot and generation in hex, `.spool`.
pub const SPOOL_DIR_MAX: usize = 192;
const SPOOL_NAME_MAX: usize = SPOOL_DIR_MAX + 24;
/// The spill: bytes streams handed over that their spool files have not
/// taken yet. One body's worth, held by one spool at a time.
const SPILL_MAX: usize = MAX_BODY;
/// Entries one listing page holds: the admin wire's page.
const PAGE_KEYS: usize = aw::LIST_PAGE_MAX;
/// A listing page as this module holds it: the contract's layout,
/// sixteen entries of the longest key, and the trailer.
const LIST_BYTES: usize = obj::list::PAGE_HEADER_LEN
    + PAGE_KEYS * obj::list::entry_len(KEY_MAX, ETAG_LEN)
    + obj::list::TRAILER_HEADER_LEN
    + KEY_MAX;
const OUT_MAX: usize = 4 + aw::REQUEST_MAX;
const RX_MAX: usize = 4 + aw::RESPONSE_MAX;
const FENCE_LEN: usize = super::abi::fence::WIRE_MAX_LEN;
const KEY_REF_MAX: usize = obj::KEY_REF_MAX;
const _: () = assert!(KEY_REF_MAX == super::limits::KEY_REF_MAX);
const _: () = assert!(
    obj::hold::LEAVE == aw::RETAIN_HOLD_LEAVE
        && obj::hold::SET == aw::RETAIN_HOLD_SET
        && obj::hold::CLEAR == aw::RETAIN_HOLD_CLEAR
);

// fs
const FS_READ: u32 = super::abi::registry::fs::READ;
const FS_SEEK: u32 = super::abi::registry::fs::SEEK;
const FS_CLOSE: u32 = super::abi::registry::fs::CLOSE;
const FS_WRITE: u32 = super::abi::registry::fs::WRITE;
const FS_OPEN_CREATE: u32 = super::abi::registry::fs::OPEN_CREATE;
const FS_UNLINK: u32 = super::abi::registry::fs::UNLINK;

const TIMER_MILLIS: u32 = super::abi::registry::timer::MILLIS;
/// How long a streamed write's upload, answered `STATUS_BUSY`, waits
/// before it starts over.
const COMMIT_RETRY_MS: u64 = 50;
/// A read not asked again for this long has been left by its caller.
const READ_LEFT_MS: u64 = 1_000;
const CALLER_OWNER: u32 = super::abi::kernel_abi::query_key::CALLER_OWNER;

// Indices this provider answers, which the kernel wraps in its handles:
// `[gen:5][kind:2][index:8]`, inside the handle's index field.
const KIND_GRANT: i32 = 1;
const KIND_READ: i32 = 2;
const KIND_STREAM: i32 = 3;
/// The low bits of a slot's generation an index carries.
const INDEX_GEN_MASK: u16 = 0x1F;
const _: () = assert!(10 + INDEX_GEN_MASK.count_ones() <= super::abi::registry::handle::INDEX_BITS);

fn handle_of(kind: i32, gen: u16, index: usize) -> i32 {
    (((gen & INDEX_GEN_MASK) as i32) << 10) | ((kind & 0x3) << 8) | (index as i32 & 0xFF)
}

/// `(kind, gen, index)` of an index this provider answered; `gen` as the
/// index carries it, to be checked with `gen_is`.
fn handle_parts(handle: i32) -> (i32, u16, usize) {
    (
        (handle >> 8) & 0x3,
        ((handle >> 10) as u16) & INDEX_GEN_MASK,
        (handle & 0xFF) as usize,
    )
}

/// Whether a slot of generation `slot_gen` is the one an index naming
/// `gen` was answered for.
fn gen_is(slot_gen: u16, gen: u16) -> bool {
    slot_gen & INDEX_GEN_MASK == gen
}

// ── State ──────────────────────────────────────────────────────────────────

/// Who asked: the kernel's owner of the calling module.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Owner {
    pub slot: u16,
    pub gen: u32,
}

const G_FREE: u8 = 0;
/// The presentation is owed to the gate.
const G_PRESENT: u8 = 1;
/// Presented; the gate has not answered.
const G_WAIT: u8 = 2;
const G_GRANTED: u8 = 3;
const G_REFUSED: u8 = 4;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Grant {
    pub state: u8,
    /// The answer has been collected: the handle is the caller's.
    pub collected: u8,
    /// The session's end is owed to the gate.
    pub close_owed: u8,
    pub refusal: u8,
    pub result: i32,
    pub gen: u16,
    pub owner: Owner,
    pub ask: [u8; 32],
    pub session: u32,
    pub scope: [u8; SCOPE_MAX],
    pub scope_len: u16,
    pub chain: [u8; cap::MAX_CHAIN_BYTES],
    pub chain_len: u16,
    pub permissions: u16,
    pub not_after: u32,
    pub decided_ms: u64,
}

const O_FREE: u8 = 0;
/// The next request is owed to the gate.
const O_SEND: u8 = 1;
/// A request is with the gate.
const O_SENT: u8 = 2;
const O_DECIDED: u8 = 3;

const K_PUT: u8 = 1;
const K_DELETE: u8 = 2;
const K_HEAD: u8 = 3;
const K_GET: u8 = 4;
const K_LIST: u8 = 5;
/// A streamed write's upload.
const K_COMMIT: u8 = 6;
/// A presentation, keyed in the ops table like a request.
const K_PRESENT: u8 = 7;
const K_RETAIN: u8 = 8;

/// Where an upload's bytes come from.
const SRC_MEM: u8 = 1;
const SRC_SPOOL: u8 = 2;

/// Which request of an upload is next.
const U_SINGLE: u8 = 0;
const U_OPEN: u8 = 1;
const U_CHUNK: u8 = 2;
const U_COMMIT: u8 = 3;

/// No condition this store can satisfy: an etag that is not a content
/// digest names no object here.
const MODE_NEVER: u8 = 0xFF;

/// No spool file, and nothing of one left to remove.
const SP_NONE: u8 = 0;
/// Clearing a stale file of its name: `UNLINK`, asked until decided.
const SP_UNLINK: u8 = 1;
/// `OPEN_CREATE`, asked until decided.
const SP_CREATE: u8 = 2;
/// Open for writing; the spill it holds drains into it first.
const SP_READY: u8 = 3;
/// Sealed, drained and rewound: the upload reads it from the start.
const SP_READING: u8 = 4;
/// Its fs work failed: what it holds is not what was written. Its file
/// is still removed once it is released.
const SP_FAILED: u8 = 5;
/// Released: its file is closed and being removed (`UNLINK`, asked
/// until decided). The slot holding it is not reused until it is gone.
const SP_REMOVE: u8 = 6;

/// A spool file and how far its fs work has got. Each state is where its
/// sequence resumes: a call that answered "not yet" is asked again, with
/// the same request, on a later step, never started over.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Spool {
    pub st: u8,
    /// Its bytes are all written: once the spill has drained, it is
    /// rewound for the upload to read back.
    pub sealed: u8,
    /// Released while its `OPEN_CREATE` was undecided. That create was
    /// taken and completes anyway, so it is asked to its decision, and
    /// the file it made is then closed and removed.
    pub doomed: u8,
    /// Holds the module's spill.
    pub spill: u8,
    pub file: i32,
    pub name: [u8; SPOOL_NAME_MAX],
    pub len: u16,
}

/// Bytes a stream took that its spool file has not yet: written while
/// the file was still being made, or the tail of a short `WRITE`. The
/// step drains it into the file ahead of anything written after.
#[repr(C)]
pub struct Spill {
    /// A spool holds it.
    pub busy: u8,
    /// `buf[off..len]` is still owed to the file.
    pub off: u32,
    pub len: u32,
    pub buf: [u8; SPILL_MAX],
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Op {
    /// The fence a decided write achieved, as the admin plane reported
    /// it (fluxor's fence wire form); empty for anything else.
    pub fence: [u8; FENCE_LEN],
    pub fence_len: u8,
    pub state: u8,
    pub kind: u8,
    pub grant: u8,
    /// The grant's session when it admitted this: the slot may since hold
    /// another's.
    pub session: u32,
    pub src: u8,
    pub stage: u8,
    pub pfid: u8,
    /// The stream this upload commits, or 0xFF once nobody waits on it.
    pub stream: u8,
    pub list: u8,
    pub owner: Owner,
    pub ask: [u8; 32],
    pub cid: u32,
    pub result: i32,
    /// When the request with the gate was sent, or the caller last asked.
    pub started_ms: u64,
    pub decided_ms: u64,
    /// When the request was taken.
    pub taken_ms: u64,
    /// Nothing is staged before this: an upload waiting to start over.
    pub resume_ms: u64,
    /// When the caller of a lookup or a listing last asked.
    pub asked_ms: u64,
    /// A write has already sent this read to the gate a second time.
    pub reread: u8,
    pub key: [u8; KEY_MAX],
    pub key_len: u16,
    /// LIST: the cursor; the page's size limit in `max_keys`.
    pub after: [u8; KEY_MAX],
    pub after_len: u16,
    pub max_keys: u16,
    pub ctype: [u8; CTYPE_MAX],
    pub ctype_len: u8,
    pub mode: u8,
    pub expect: [u8; OID_LEN],
    pub expect_len: u8,
    /// What a write asks the store to keep, or what a lookup found kept.
    pub key_ref: [u8; KEY_REF_MAX],
    pub key_ref_len: u8,
    pub retain_until_ms: u64,
    pub legal_hold: u8,
    /// RETAIN: the `hold` byte.
    pub retain_hold: u8,
    // An upload. `mem` is the caller's body while the ask carrying it
    // stages a record, and 0 otherwise.
    pub mem: u64,
    pub total: u64,
    pub sent: u64,
    pub digest: [u8; 32],
    /// A streamed write's spool, which the upload reads back.
    pub spool: Spool,
    // What a lookup answered.
    pub size: u64,
    pub stamp_ms: u64,
    pub etag_len: u8,
    pub etag: [u8; ETAG_LEN],
}

/// A read handle: the object a `GET` resolved, pinned, and one window of
/// its bytes.
#[repr(C)]
pub struct Read {
    pub in_use: u8,
    /// 0 idle, 1 a fetch is owed to the gate, 2 a fetch is with it.
    pub fetch: u8,
    pub grant: u8,
    pub gen: u16,
    pub owner: Owner,
    pub key: [u8; KEY_MAX],
    pub key_len: u16,
    pub oid: [u8; OID_LEN],
    pub size: u64,
    pub fetch_off: u64,
    pub fetch_len: u32,
    pub cid: u32,
    pub failed: i32,
    pub started_ms: u64,
    pub win_off: u64,
    pub win_len: u32,
    pub win: [u8; MAX_BODY],
}

#[repr(C)]
pub struct Stream {
    /// The fence its COMMIT achieved, kept with the decided answer.
    pub fence: [u8; FENCE_LEN],
    pub fence_len: u8,
    pub in_use: u8,
    pub grant: u8,
    /// The upload carrying the commit, 0xFF before COMMIT.
    pub op: u8,
    /// COMMIT decided; `result` is its answer.
    pub decided: u8,
    pub gen: u16,
    pub owner: Owner,
    pub result: i32,
    pub key: [u8; KEY_MAX],
    pub key_len: u16,
    pub ctype: [u8; CTYPE_MAX],
    pub ctype_len: u8,
    pub mode: u8,
    pub expect: [u8; OID_LEN],
    pub expect_len: u8,
    /// Stated at `PUT_STREAMED_OPEN`, judged at the commit.
    pub key_ref: [u8; KEY_REF_MAX],
    pub key_ref_len: u8,
    pub retain_until_ms: u64,
    pub legal_hold: u8,
    pub spool: Spool,
    /// Bytes taken: in the spool file, or in the spill on their way.
    pub written: u64,
    pub hash: super::Sha256,
}

/// An upload given up with its stream still open at the router: the
/// abort that ends it there, owed to the gate.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Abort {
    pub owed: u8,
    pub pfid: u8,
    pub session: u32,
}

#[repr(C)]
pub struct ListPage {
    pub in_use: u8,
    pub len: u32,
    pub page: [u8; LIST_BYTES],
}

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    pub link_in: i32,
    pub link_out: i32,
    pub spool_dir: [u8; SPOOL_DIR_MAX],
    pub spool_dir_len: u16,
    pub now_ms: u64,
    pub next_gen: u16,
    pub cid_next: u32,
    pub grants: [Grant; GRANTS],
    pub ops: [Op; PENDING],
    pub reads: [Read; READS],
    pub streams: [Stream; STREAMS],
    pub lists: [ListPage; LISTS],
    pub aborts: [Abort; PENDING],
    /// The link record owed to the gate.
    pub out: [u8; OUT_MAX],
    pub out_len: u32,
    pub rx: [u8; RX_MAX],
    /// A body read from a spool, on its way into `out`.
    pub chunk: [u8; MAX_BODY],
    /// The upload `chunk` is being read for (its index + 1), or 0. A read
    /// the file answers short or "not yet" resumes into it next step, so
    /// one upload holds it until its body is whole.
    pub chunk_holder: u16,
    /// Bytes of the held body read so far.
    pub chunk_len: u32,
    pub spill: Spill,
    /// Spool files whose removal failed: left behind in `spool_dir`.
    pub spool_faults: u32,
    pub sent_records: u32,
    pub answers: u32,
    pub stray_answers: u32,
    pub protocol_errors: u32,
    pub expired: u32,
    /// The provider selector (`provider_selector::hash` of `volume`), or 0:
    /// the graph's default `storage.object` provider.
    pub selector: u32,
    /// A call moved something a caller told `RETRY`, `BUSY` or
    /// `IN_PROGRESS` may be waiting on: the next step tells the waiters.
    pub notify_owed: u8,
}

unsafe fn sys(s: &ModuleState) -> &super::SyscallTable {
    &*s.syscalls
}

/// Copy `src` to the front of `dst` by index: a slice copy of a runtime
/// length pulls panic paths the PIC link does not carry.
fn put(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < src.len() && i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// The SHA-256 a scope's object is computed with.
struct ScopeHash;

impl cap::CapCrypto for ScopeHash {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        super::sha256(data)
    }
    fn ed25519_verify(&self, _key: &[u8; cap::KEY_LEN], _msg: &[u8], _sig: &[u8; 64]) -> bool {
        // The gate verifies chains; this module only names scopes.
        false
    }
}

// ── Construction ───────────────────────────────────────────────────────────

/// # Safety
/// `state_ptr` is this module's state of `state_size` bytes; `syscalls`
/// outlives the module.
pub unsafe fn module_new_impl(
    link_in: i32,
    link_out: i32,
    spool_dir: &[u8],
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
    if spool_dir.is_empty() || spool_dir.len() > SPOOL_DIR_MAX {
        return answer::INVALID;
    }
    core::ptr::write_bytes(state_ptr, 0, state_size);
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.link_in = link_in;
    s.link_out = link_out;
    put(&mut s.spool_dir, spool_dir);
    s.spool_dir_len = spool_dir.len() as u16;
    let mut i = 0;
    while i < STREAMS {
        s.streams[i].spool.file = -1;
        i += 1;
    }
    let mut i = 0;
    while i < PENDING {
        s.ops[i].spool.file = -1;
        i += 1;
    }
    0
}

unsafe fn now_ms(s: &ModuleState) -> u64 {
    let mut b = [0u8; 8];
    (sys(s).provider_call)(
        -1,
        TIMER_MILLIS,
        b.as_mut_ptr(),
        8,
        core::ptr::null_mut(),
        0,
    );
    u64::from_le_bytes(b)
}

unsafe fn trusted_clock(s: &ModuleState) -> Option<cap::Clock> {
    let mut rec = [0u8; super::abi::kernel_abi::trusted_time::LEN];
    let rc = (sys(s).provider_call)(
        -1,
        super::abi::kernel_abi::timer::TRUSTED_UNIX,
        rec.as_mut_ptr(),
        rec.len(),
        core::ptr::null_mut(),
        0,
    );
    if rc < 0 {
        return None;
    }
    cap::Clock::from_trusted(&rec)
}

/// The owner of the module calling in; `None` outside a dispatch.
unsafe fn caller(s: &ModuleState) -> Option<Owner> {
    let mut b = [0u8; 8];
    let rc = (sys(s).provider_query)(-1, CALLER_OWNER, b.as_mut_ptr(), b.len());
    if rc < 8 {
        return None;
    }
    Some(Owner {
        slot: u16::from_le_bytes([b[0], b[1]]),
        gen: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    })
}

fn next_gen(s: &mut ModuleState) -> u16 {
    s.next_gen = s.next_gen.wrapping_add(1) & 0x3FFF;
    if s.next_gen == 0 {
        s.next_gen = 1;
    }
    s.next_gen
}

fn next_cid(s: &mut ModuleState) -> u32 {
    s.cid_next = s.cid_next.wrapping_add(1);
    if s.cid_next == 0 {
        s.cid_next = 1;
    }
    s.cid_next
}

/// What an ask is recognised by: who asked, the kind of request
/// (`K_*`), and the bytes it names.
fn ask_of(owner: Owner, kind: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = super::Sha256::new();
    h.update(&[kind]);
    h.update(&owner.slot.to_le_bytes());
    h.update(&owner.gen.to_le_bytes());
    for p in parts {
        h.update(&(p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize()
}

// ── Keys, scopes and conditions ────────────────────────────────────────────

/// `(root, path)` of a key, or `None` when it is not one this store
/// holds: no `/`, an empty root or path, either past its ceiling, or not
/// UTF-8.
fn split_key(key: &[u8]) -> Option<(&[u8], &[u8])> {
    if key.is_empty() || key.len() > KEY_MAX || !super::hash::utf8_valid(key) {
        return None;
    }
    let mut i = 0;
    while i < key.len() && key[i] != b'/' {
        i += 1;
    }
    if i == 0 || i >= key.len() - 1 || i > super::limits::MAX_ROOT {
        return None;
    }
    let path = &key[i + 1..];
    if path.len() > super::limits::MAX_PATH {
        return None;
    }
    Some((&key[..i], path))
}

/// The admin condition a contract precondition and etag become.
fn condition(pre: u8, etag: &[u8], expect: &mut [u8; OID_LEN]) -> Option<(u8, usize)> {
    match pre {
        p if p == obj::precondition::ANY && etag.is_empty() => Some((aw::WRITE_ANY, 0)),
        p if p == obj::precondition::ABSENT && etag.is_empty() => Some((aw::WRITE_ABSENT, 0)),
        p if p == obj::precondition::ETAG => {
            if etag.len() != ETAG_LEN {
                return Some((MODE_NEVER, 0));
            }
            put(&mut expect[..7], b"sha256:");
            let mut d = [0u8; 32];
            put(&mut d, etag);
            super::body_wire::hex_lower_into(&d, &mut expect[7..]);
            Some((aw::WRITE_IF, OID_LEN))
        }
        _ => None,
    }
}

/// The etag a bound object id carries: its content digest, or nothing
/// when the id is not content-addressed.
fn etag_of(oid: &[u8], out: &mut [u8; ETAG_LEN]) -> usize {
    if oid.len() != OID_LEN || !eq(&oid[..7], b"sha256:") {
        return 0;
    }
    let mut i = 0;
    while i < ETAG_LEN {
        let (h, l) = (nibble(oid[7 + 2 * i]), nibble(oid[8 + 2 * i]));
        match (h, l) {
            (Some(h), Some(l)) => out[i] = (h << 4) | l,
            _ => return 0,
        }
        i += 1;
    }
    ETAG_LEN
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// The admin status a write answered, as the contract's answer.
fn write_errno(status: u8) -> i32 {
    match status {
        aw::STATUS_OK => 0,
        aw::STATUS_EXISTS => answer::EXISTS,
        aw::STATUS_CONFLICT => answer::RETRY,
        aw::STATUS_NOT_FOUND => answer::NOT_FOUND,
        aw::STATUS_BUSY => answer::BUSY,
        aw::STATUS_QUOTA => answer::NO_SPACE,
        aw::STATUS_FORBIDDEN => answer::DENIED,
        aw::STATUS_RETAINED => answer::RETAINED,
        _ => answer::IO_FAILED,
    }
}

/// The admin status a read answered, as the contract's answer.
fn read_errno(status: u8) -> i32 {
    match status {
        aw::STATUS_OK => 0,
        aw::STATUS_NOT_FOUND => answer::NOT_FOUND,
        aw::STATUS_BUSY => answer::BUSY,
        aw::STATUS_FORBIDDEN => answer::DENIED,
        // A pinned read whose key was rebound mid-read.
        aw::STATUS_CONFLICT => answer::IO_FAILED,
        _ => answer::IO_FAILED,
    }
}

/// Answer the caller's fence into the trailer of `arg`: `fence` as the
/// admin plane reported it, or `Volatile` when there is none to report —
/// a read, or a write the plane answered without one.
fn write_fence(arg: &mut [u8], fence: &[u8]) {
    use super::abi::fence::{trailer, Fence};
    if fence.is_empty() || fence.len() > FENCE_LEN {
        let _ = trailer::put(arg, &Fence::Volatile);
        return;
    }
    if let Some((_, t)) = trailer::split(arg) {
        t[..2].copy_from_slice(&(fence.len() as u16).to_le_bytes());
        put(&mut t[2..], fence);
    }
}

// ── Grants ─────────────────────────────────────────────────────────────────

/// The grant `handle` names for `owner`, admitted for `need` on `key`
/// (a key, or a listing prefix): its index, or the answer refusing it.
unsafe fn admit(
    s: &ModuleState,
    handle: i32,
    owner: Owner,
    write: bool,
    key: &[u8],
) -> Result<usize, i32> {
    let (kind, gen, i) = handle_parts(handle);
    if handle < 0 || kind != KIND_GRANT || i >= GRANTS {
        return Err(answer::DENIED);
    }
    let g = &s.grants[i];
    if g.state != G_GRANTED || g.collected == 0 || !gen_is(g.gen, gen) || g.owner != owner {
        return Err(answer::DENIED);
    }
    if !grant_live(s, i) {
        return Err(answer::DENIED);
    }
    let need = if write {
        cap::perm::SEND_COMMAND
    } else {
        cap::perm::READ_STATE
    };
    if g.permissions & need != need {
        return Err(answer::DENIED);
    }
    if !obj::grant::in_scope(&g.scope[..g.scope_len as usize], key) {
        return Err(answer::DENIED);
    }
    Ok(i)
}

/// The grant's window is open by the trusted clock.
unsafe fn grant_live(s: &ModuleState, i: usize) -> bool {
    match trusted_clock(s) {
        Some(c) => c.now.saturating_add(c.uncertainty) <= s.grants[i].not_after as u64,
        None => false,
    }
}

/// `PRESENT`: the scope in `arg`, the chain in `chain` (the call's data).
unsafe fn present(s: &mut ModuleState, owner: Owner, arg: &mut [u8], chain: &[u8]) -> i32 {
    let mut scope_buf = [0u8; SCOPE_MAX];
    let scope_len = match obj::grant::parse_present(arg) {
        Some(sc) if obj::grant::valid_scope(sc) && chain.len() <= cap::MAX_CHAIN_BYTES => {
            put(&mut scope_buf, sc);
            sc.len()
        }
        _ => return answer::INVALID,
    };
    let scope = &scope_buf[..scope_len];
    arg[obj::grant::REFUSAL_AT] = 0;
    let ask = ask_of(owner, K_PRESENT, &[scope, chain]);
    let mut i = 0;
    while i < GRANTS {
        let g = &mut s.grants[i];
        if g.state != G_FREE && g.collected == 0 && g.owner == owner && eq(&g.ask, &ask) {
            return match g.state {
                G_GRANTED => {
                    g.collected = 1;
                    handle_of(KIND_GRANT, g.gen, i)
                }
                G_REFUSED => {
                    arg[obj::grant::REFUSAL_AT] = g.refusal;
                    let rc = g.result;
                    free_grant(s, i);
                    rc
                }
                _ => answer::RETRY,
            };
        }
        i += 1;
    }
    // A slot whose session's end is still owed to the gate is not free:
    // its next session would reach the gate before the old one ended.
    let mut i = 0;
    while i < GRANTS && (s.grants[i].state != G_FREE || s.grants[i].close_owed != 0) {
        i += 1;
    }
    if i == GRANTS {
        return answer::NO_MEMORY;
    }
    let gen = next_gen(s);
    let now = s.now_ms;
    let g = &mut s.grants[i];
    g.state = G_PRESENT;
    g.collected = 0;
    g.refusal = 0;
    g.result = 0;
    g.gen = gen;
    g.owner = owner;
    g.ask = ask;
    g.session = ((gen as u32) << 8) | i as u32;
    put(&mut g.scope, scope);
    g.scope_len = scope.len() as u16;
    put(&mut g.chain, chain);
    g.chain_len = chain.len() as u16;
    g.permissions = 0;
    g.not_after = 0;
    g.decided_ms = now;
    answer::RETRY
}

/// Release grant `i`; the gate's session ends when the outbox can say so.
fn free_grant(s: &mut ModuleState, i: usize) {
    let g = &mut s.grants[i];
    if g.state != G_PRESENT {
        g.close_owed = 1;
    }
    g.state = G_FREE;
    g.collected = 0;
}

/// The gate answered grant `i`'s presentation.
fn grant_answered(s: &mut ModuleState, i: usize, payload: &[u8]) {
    let g = &mut s.grants[i];
    if g.state != G_WAIT || payload.len() < cap::ANSWER_FIXED {
        s.protocol_errors = s.protocol_errors.wrapping_add(1);
        return;
    }
    g.decided_ms = s.now_ms;
    let status = payload[4];
    if status == cap::status::GRANTED && payload.len() >= cap::ANSWER_GRANTED {
        let mut object = [0u8; 16];
        put(&mut object, &payload[6..22]);
        // The leaf must name this scope, or the grant would be for a
        // scope the caller did not ask for.
        match obj::grant::scope_object(&ScopeHash, &g.scope[..g.scope_len as usize]) {
            Some(o) if o == object => {
                g.permissions = u16::from_be_bytes([payload[22], payload[23]]);
                g.not_after =
                    u32::from_be_bytes([payload[24], payload[25], payload[26], payload[27]]);
                g.state = G_GRANTED;
            }
            _ => {
                g.state = G_REFUSED;
                g.result = answer::DENIED;
                g.refusal = cap::Refusal::ObjectMismatch as u8;
            }
        }
        return;
    }
    g.state = G_REFUSED;
    g.refusal = payload[5];
    g.result = if status == cap::status::GRANTS_FULL {
        answer::NO_MEMORY
    } else {
        answer::DENIED
    };
}

// ── Pending requests ───────────────────────────────────────────────────────

/// The pending request `ask` names, if one is held.
fn find_op(s: &ModuleState, owner: Owner, ask: &[u8; 32]) -> Option<usize> {
    let mut i = 0;
    while i < PENDING {
        let o = &s.ops[i];
        if o.state != O_FREE && o.kind != K_COMMIT && o.owner == owner && eq(&o.ask, ask) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn alloc_op(
    s: &mut ModuleState,
    kind: u8,
    grant: usize,
    owner: Owner,
    ask: [u8; 32],
) -> Option<usize> {
    let mut i = 0;
    // A free slot whose spool is still being removed is not free yet.
    while i < PENDING && (s.ops[i].state != O_FREE || s.ops[i].spool.st != SP_NONE) {
        i += 1;
    }
    if i == PENDING {
        return None;
    }
    let now = s.now_ms;
    let session = s.grants[grant].session;
    let o = &mut s.ops[i];
    o.session = session;
    o.state = O_SEND;
    o.kind = kind;
    o.grant = grant as u8;
    o.src = 0;
    o.stage = U_SINGLE;
    o.pfid = 0;
    o.stream = 0xFF;
    o.list = 0xFF;
    o.owner = owner;
    o.ask = ask;
    o.cid = 0;
    o.result = 0;
    o.started_ms = now;
    o.decided_ms = 0;
    o.taken_ms = now;
    o.resume_ms = 0;
    o.asked_ms = now;
    o.reread = 0;
    o.key_len = 0;
    o.after_len = 0;
    o.max_keys = 0;
    o.ctype_len = 0;
    o.mode = aw::WRITE_ANY;
    o.expect_len = 0;
    o.key_ref_len = 0;
    o.retain_until_ms = 0;
    o.legal_hold = 0;
    o.retain_hold = 0;
    o.mem = 0;
    o.total = 0;
    o.sent = 0;
    o.spool = spool_none();
    o.size = 0;
    o.stamp_ms = 0;
    o.etag_len = 0;
    Some(i)
}

unsafe fn free_op(s: &mut ModuleState, i: usize) {
    release_chunk(s, i);
    let sys = s.syscalls;
    spool_release(sys, &mut s.ops[i].spool, &mut s.spill, &mut s.spool_faults);
    if s.ops[i].list != 0xFF {
        let l = s.ops[i].list as usize;
        s.lists[l].in_use = 0;
        s.ops[i].list = 0xFF;
    }
    s.ops[i].state = O_FREE;
}

/// Decide request `i`. A write, whatever its answer, may have changed
/// what its key holds, so no lookup taken before it answers after it.
unsafe fn decide(s: &mut ModuleState, i: usize, result: i32) {
    // A decided upload reads no more of its spool.
    release_chunk(s, i);
    s.ops[i].state = O_DECIDED;
    s.ops[i].result = result;
    s.ops[i].decided_ms = s.now_ms;
    s.ops[i].fence_len = 0;
    if matches!(s.ops[i].kind, K_PUT | K_COMMIT | K_DELETE | K_RETAIN) {
        forget_reads(s, i);
    }
}

/// Have the lookups and listings that cover write `w`'s key read again:
/// each may have been answered from before the write, and a request made
/// after the write must not be. One its caller is still asking for is a
/// read beside the writes, which any of their orders satisfies, so it is
/// read again once and then left: a listing under a steady stream of
/// uploads still completes.
unsafe fn forget_reads(s: &mut ModuleState, w: usize) {
    let mut i = 0;
    while i < PENDING {
        let (o, written) = (&s.ops[i], &s.ops[w]);
        let key = &written.key[..written.key_len as usize];
        let named = &o.key[..o.key_len as usize];
        let covers = match o.kind {
            K_HEAD | K_GET => eq(named, key),
            K_LIST => named.len() <= key.len() && eq(named, &key[..named.len()]),
            _ => false,
        };
        let held = covers && (o.state == O_DECIDED || o.state == O_SENT);
        let left = s.now_ms.saturating_sub(o.asked_ms) > READ_LEFT_MS;
        if held && left && o.state == O_DECIDED {
            free_op(s, i);
        } else if held && (left || o.reread == 0) {
            s.ops[i].cid = 0;
            s.ops[i].state = O_SEND;
            s.ops[i].reread = 1;
        }
        i += 1;
    }
}

/// Owe the gate the end of stream `pfid` of `session`. With no room to
/// remember it, the router's own idle limit ends the stream.
fn owe_abort(s: &mut ModuleState, session: u32, pfid: u8) {
    let mut i = 0;
    while i < PENDING {
        if s.aborts[i].owed == 0 {
            s.aborts[i] = Abort {
                owed: 1,
                pfid,
                session,
            };
            return;
        }
        i += 1;
    }
}

/// Upload `i` is being given up: end the stream it holds at the router.
/// A commit already sent ends it by itself.
fn give_up_upload(s: &mut ModuleState, i: usize) {
    let o = &s.ops[i];
    let open = match o.stage {
        U_CHUNK => true,
        U_COMMIT => o.state == O_SEND,
        _ => false,
    };
    if (o.kind == K_PUT || o.kind == K_COMMIT) && open {
        let (session, pfid) = (o.session, o.pfid);
        owe_abort(s, session, pfid);
    }
}

/// Decide write `i`, keeping the fence the admin plane reported for it.
/// A fence too long to be one is not kept; the write then reports none.
unsafe fn decide_write(s: &mut ModuleState, i: usize, result: i32, fence: &[u8]) {
    decide(s, i, result);
    if result == 0 && fence.len() <= FENCE_LEN {
        put(&mut s.ops[i].fence, fence);
        s.ops[i].fence_len = fence.len() as u8;
    }
}

/// Store the key, content type and condition a write names on op `i`.
fn set_write(o: &mut Op, key: &[u8], ctype: &[u8], mode: u8, expect: &[u8]) {
    put(&mut o.key, key);
    o.key_len = key.len() as u16;
    put(&mut o.ctype, ctype);
    o.ctype_len = ctype.len() as u8;
    o.mode = mode;
    put(&mut o.expect, expect);
    o.expect_len = expect.len() as u8;
}

/// Store what a write asks the store to keep on op `i`.
fn set_kept(o: &mut Op, kept: &obj::Kept<'_>) {
    put(&mut o.key_ref, kept.key_ref);
    o.key_ref_len = kept.key_ref.len() as u8;
    o.retain_until_ms = kept.retain_until_ms;
    o.legal_hold = u8::from(kept.legal_hold);
}

/// The policy op `o` carries, as the admin wire takes it.
fn policy_of(o: &Op) -> aw::Policy<'_> {
    aw::Policy {
        key_ref: &o.key_ref[..o.key_ref_len as usize],
        retain_until_ms: o.retain_until_ms,
        hold: o.legal_hold != 0,
    }
}

// ── Dispatch ───────────────────────────────────────────────────────────────

/// # Safety
/// The loader passes this module's own state, a caller `arg` valid for
/// `arg_len` bytes and a disjoint `data` valid for `data_len`.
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
    if s.syscalls.is_null() {
        return answer::INVALID;
    }
    let mark = progress_mark(s);
    let rc = dispatch(s, handle, opcode, arg, arg_len, data, data_len);
    if progress_mark(s) != mark {
        // What the call took or freed is the step's to carry on: a record
        // owed to the gate, a spool to drive, a slot a waiter wants.
        s.notify_owed = 1;
        dev_wake_self(sys(s));
    }
    rc
}

unsafe fn dispatch(
    s: &mut ModuleState,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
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
    if opcode == obj::CAPS {
        return super::abi::kernel_abi::caps_word::answer(
            a,
            obj::caps::WRITE
                | obj::caps::IF_ABSENT
                | obj::caps::IF_ETAG
                | obj::caps::STREAMED
                | obj::caps::LIST
                | obj::caps::KEEP
                | obj::caps::GRANTS,
        );
    }
    s.now_ms = now_ms(s);
    let Some(owner) = caller(s) else {
        return answer::DENIED;
    };
    match opcode {
        obj::PRESENT => present(s, owner, a, d),
        obj::PUT => op_put(s, handle, owner, a, d),
        obj::GET => op_get(s, handle, owner, a),
        obj::HEAD => op_head(s, handle, owner, a),
        obj::RANGE_GET => op_range(s, handle, owner, a, d),
        obj::DELETE => op_delete(s, handle, owner, a),
        obj::RETAIN => op_retain(s, handle, owner, a),
        obj::CLOSE => op_close(s, handle, owner),
        obj::LIST => op_list(s, handle, owner, a, d),
        obj::PUT_STREAMED_OPEN => stream_open(s, handle, owner, a),
        obj::PUT_STREAMED_WRITE => stream_write(s, handle, owner, a, d),
        obj::PUT_STREAMED_COMMIT => stream_commit(s, handle, owner, a),
        obj::PUT_STREAMED_ABORT => stream_abort(s, handle, owner),
        _ => answer::UNKNOWN_OP,
    }
}

/// `put::Request` in `arg`, the body in `body` (the call's data). Each ask
/// carries the body again, and the record of it the gate is owed next is
/// staged by the ask that finds the outbox free.
unsafe fn op_put(s: &mut ModuleState, handle: i32, owner: Owner, a: &mut [u8], body: &[u8]) -> i32 {
    let Some(req) = obj::put::parse(a) else {
        return answer::INVALID;
    };
    let key = req.key;
    if split_key(key).is_none() || req.content_type.len() > CTYPE_MAX {
        return answer::INVALID;
    }
    if body.len() as u64 > super::body_wire::MAX_STREAM_TOTAL {
        return answer::INVALID;
    }
    let g = match admit(s, handle, owner, true, key) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let record = super::abi::fence::trailer::record(a).unwrap_or(&[]);
    let ask = ask_of(owner, K_PUT, &[record]);
    if let Some(i) = find_op(s, owner, &ask) {
        let same_len = s.ops[i].total == body.len() as u64;
        if s.ops[i].state != O_DECIDED {
            // The digest is compared where the bytes are about to be taken
            // whole; a streamed upload's the router checks at its commit.
            let taking = s.ops[i].state == O_SEND && s.ops[i].stage == U_SINGLE && s.out_len == 0;
            if !same_len || (taking && !eq(&super::sha256(body), &s.ops[i].digest)) {
                // Not the body this write was asked with.
                return answer::INVALID;
            }
            if s.ops[i].state == O_SEND {
                s.ops[i].started_ms = s.now_ms;
            }
            stage_from(s, i, body);
            return answer::IN_PROGRESS;
        }
        if same_len && eq(&super::sha256(body), &s.ops[i].digest) {
            let rc = s.ops[i].result;
            if rc == 0 {
                let f = s.ops[i].fence;
                write_fence(a, &f[..s.ops[i].fence_len as usize]);
            }
            free_op(s, i);
            return rc;
        }
        // The answer is for other bytes, to a caller that stopped asking:
        // this is a new write.
        free_op(s, i);
    }
    let mut expect = [0u8; OID_LEN];
    let Some((mode, elen)) = condition(req.precondition, req.etag, &mut expect) else {
        return answer::INVALID;
    };
    if mode == MODE_NEVER {
        return answer::RETRY;
    }
    let Some(i) = alloc_op(s, K_PUT, g, owner, ask) else {
        return answer::BUSY;
    };
    let o = &mut s.ops[i];
    set_write(o, key, req.content_type, mode, &expect[..elen]);
    set_kept(o, &req.kept);
    o.src = SRC_MEM;
    o.mem = 0;
    o.total = body.len() as u64;
    o.digest = super::sha256(body);
    o.stage = if body.len() <= MAX_BODY {
        U_SINGLE
    } else {
        U_OPEN
    };
    stage_from(s, i, body);
    answer::IN_PROGRESS
}

/// Stage write `i`'s next record from `body`, the caller's buffer for this
/// call alone, when the outbox is free and the record is owed.
unsafe fn stage_from(s: &mut ModuleState, i: usize, body: &[u8]) {
    if s.out_len != 0 || s.ops[i].state != O_SEND || s.ops[i].src != SRC_MEM {
        return;
    }
    s.ops[i].mem = body.as_ptr() as u64;
    stage_op(s, i);
    s.ops[i].mem = 0;
}

/// `delete::Request`, then the fence trailer.
unsafe fn op_delete(s: &mut ModuleState, handle: i32, owner: Owner, a: &mut [u8]) -> i32 {
    let Some(req) = obj::delete::parse_request(a) else {
        return answer::INVALID;
    };
    let (key, pre, etag) = (req.key, req.precondition, req.etag);
    if split_key(key).is_none() {
        return answer::INVALID;
    }
    let g = match admit(s, handle, owner, true, key) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let record = super::abi::fence::trailer::record(a).unwrap_or(&[]);
    let ask = ask_of(owner, K_DELETE, &[record]);
    if let Some(i) = find_op(s, owner, &ask) {
        if s.ops[i].state != O_DECIDED {
            return answer::IN_PROGRESS;
        }
        let rc = s.ops[i].result;
        if rc == 0 {
            let f = s.ops[i].fence;
            write_fence(a, &f[..s.ops[i].fence_len as usize]);
        }
        free_op(s, i);
        return rc;
    }
    let mut expect = [0u8; OID_LEN];
    let Some((mode, elen)) = condition(pre, etag, &mut expect) else {
        return answer::INVALID;
    };
    if mode == MODE_NEVER {
        return answer::RETRY;
    }
    // Deleting on condition of absence deletes nothing.
    if mode == aw::WRITE_ABSENT {
        return answer::INVALID;
    }
    let Some(i) = alloc_op(s, K_DELETE, g, owner, ask) else {
        return answer::BUSY;
    };
    set_write(&mut s.ops[i], key, &[], mode, &expect[..elen]);
    answer::IN_PROGRESS
}

/// `retain::Request`: change a live object's retention or hold. A write, so
/// it answers `IN_PROGRESS` until the namespace has decided it in log order.
unsafe fn op_retain(s: &mut ModuleState, handle: i32, owner: Owner, a: &mut [u8]) -> i32 {
    let Some(req) = obj::retain::parse_request(a) else {
        return answer::INVALID;
    };
    if split_key(req.key).is_none() {
        return answer::INVALID;
    }
    let g = match admit(s, handle, owner, true, req.key) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let record = super::abi::fence::trailer::record(a).unwrap_or(&[]);
    let ask = ask_of(owner, K_RETAIN, &[record]);
    if let Some(i) = find_op(s, owner, &ask) {
        if s.ops[i].state != O_DECIDED {
            return answer::IN_PROGRESS;
        }
        let rc = s.ops[i].result;
        if rc == 0 {
            let f = s.ops[i].fence;
            write_fence(a, &f[..s.ops[i].fence_len as usize]);
        }
        free_op(s, i);
        return rc;
    }
    let Some(i) = alloc_op(s, K_RETAIN, g, owner, ask) else {
        return answer::BUSY;
    };
    let (until, hold) = (req.retain_until_ms, req.hold);
    let o = &mut s.ops[i];
    set_write(o, req.key, &[], aw::WRITE_ANY, &[]);
    o.retain_until_ms = until;
    o.retain_hold = hold;
    answer::IN_PROGRESS
}

/// A lookup's answer for `key`, held for whoever asks it next: the op's
/// index once decided, or the answer to give now.
unsafe fn lookup(
    s: &mut ModuleState,
    kind: u8,
    handle: i32,
    owner: Owner,
    key: &[u8],
) -> Result<usize, i32> {
    if split_key(key).is_none() {
        return Err(answer::INVALID);
    }
    let g = admit(s, handle, owner, false, key)?;
    let ask = ask_of(owner, kind, &[key]);
    if let Some(i) = find_op(s, owner, &ask) {
        s.ops[i].asked_ms = s.now_ms;
        return if s.ops[i].state == O_DECIDED {
            Ok(i)
        } else {
            Err(answer::RETRY)
        };
    }
    let Some(i) = alloc_op(s, kind, g, owner, ask) else {
        return Err(answer::BUSY);
    };
    set_write(&mut s.ops[i], key, &[], aw::WRITE_ANY, &[]);
    Err(answer::RETRY)
}

/// `GET`: the argument is the `key` record.
unsafe fn op_get(s: &mut ModuleState, handle: i32, owner: Owner, a: &[u8]) -> i32 {
    let Some(key) = obj::key::parse(a) else {
        return answer::INVALID;
    };
    let i = match lookup(s, K_GET, handle, owner, key) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let rc = s.ops[i].result;
    if rc != 0 {
        free_op(s, i);
        return rc;
    }
    if s.ops[i].expect_len as usize != OID_LEN {
        // Bound, but not to content: there are no bytes to read.
        free_op(s, i);
        return answer::INVALID;
    }
    let mut r = 0;
    while r < READS && s.reads[r].in_use != 0 {
        r += 1;
    }
    if r == READS {
        // Keep the answer: the caller asks again once a handle closes.
        return answer::BUSY;
    }
    let gen = next_gen(s);
    let o = s.ops[i];
    let rd = &mut s.reads[r];
    rd.in_use = 1;
    rd.fetch = 0;
    rd.grant = o.grant;
    rd.gen = gen;
    rd.owner = owner;
    put(&mut rd.key, &o.key[..o.key_len as usize]);
    rd.key_len = o.key_len;
    put(&mut rd.oid, &o.expect);
    rd.size = o.size;
    rd.failed = 0;
    rd.win_off = 0;
    rd.win_len = 0;
    free_op(s, i);
    handle_of(KIND_READ, gen, r)
}

/// `head`: the key, then room for the answer, then the fence trailer. The
/// HEAD record is written over the `arg` from byte 0.
unsafe fn op_head(s: &mut ModuleState, handle: i32, owner: Owner, a: &mut [u8]) -> i32 {
    let Some(key) = obj::head::parse_request(a) else {
        return answer::INVALID;
    };
    let i = match lookup(s, K_HEAD, handle, owner, key) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let o = s.ops[i];
    if o.result != 0 {
        free_op(s, i);
        return o.result;
    }
    let Some(out) = obj::head::answer_area(a) else {
        free_op(s, i);
        return answer::INVALID;
    };
    let n = obj::range::encode_head(
        out,
        o.size,
        o.stamp_ms.saturating_mul(1_000_000),
        &o.ctype[..o.ctype_len as usize],
        &o.etag[..o.etag_len as usize],
        obj::Kept {
            key_ref: &o.key_ref[..o.key_ref_len as usize],
            retain_until_ms: o.retain_until_ms,
            legal_hold: o.legal_hold != 0,
        },
    );
    free_op(s, i);
    match n {
        Some(n) => {
            write_fence(a, &[]);
            n as i32
        }
        None => answer::NO_MEMORY,
    }
}

/// `[offset:u64]` on a `GET` handle; the range into `out` (the call's
/// data), up to its length.
unsafe fn op_range(
    s: &mut ModuleState,
    handle: i32,
    owner: Owner,
    a: &[u8],
    out: &mut [u8],
) -> i32 {
    let (kind, gen, r) = handle_parts(handle);
    if kind != KIND_READ || r >= READS || s.reads[r].in_use == 0 || !gen_is(s.reads[r].gen, gen) {
        return answer::INVALID;
    }
    if s.reads[r].owner != owner {
        return answer::DENIED;
    }
    let Some(off) = obj::range_get::parse(a) else {
        return answer::INVALID;
    };
    let len = out.len();
    let g = s.reads[r].grant as usize;
    if s.grants[g].state != G_GRANTED || !grant_live(s, g) {
        return answer::DENIED;
    }
    let rd = &mut s.reads[r];
    if rd.failed != 0 {
        let rc = rd.failed;
        rd.failed = 0;
        return rc;
    }
    if len == 0 || off >= rd.size {
        return 0;
    }
    let win_end = rd.win_off + rd.win_len as u64;
    if rd.win_len != 0 && off >= rd.win_off && off < win_end {
        let avail = (win_end - off) as usize;
        let n = if len < avail { len } else { avail };
        let from = (off - rd.win_off) as usize;
        put(&mut out[..n], &rd.win[from..from + n]);
        return n as i32;
    }
    if rd.fetch == 0 {
        let left = rd.size - off;
        rd.fetch_off = off;
        rd.fetch_len = if left < MAX_BODY as u64 {
            left as u32
        } else {
            MAX_BODY as u32
        };
        rd.fetch = 1;
        rd.started_ms = s.now_ms;
    }
    answer::RETRY
}

/// `LIST` under a grant: one page from the admin plane's listing.
unsafe fn op_list(
    s: &mut ModuleState,
    handle: i32,
    owner: Owner,
    a: &mut [u8],
    out: &mut [u8],
) -> i32 {
    let Some(req) = obj::list::parse_request(a) else {
        return answer::INVALID;
    };
    // The prefix names a root: up to its first `/`.
    let mut cut = 0;
    while cut < req.prefix.len() && req.prefix[cut] != b'/' {
        cut += 1;
    }
    if cut == 0
        || cut == req.prefix.len()
        || cut > super::limits::MAX_ROOT
        || !super::hash::utf8_valid(req.prefix)
    {
        return answer::INVALID;
    }
    if !req.cursor.is_empty()
        && (!req.cursor.starts_with(req.prefix) || !super::hash::utf8_valid(req.cursor))
    {
        return answer::INVALID;
    }
    let g = match admit(s, handle, owner, false, req.prefix) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let ask = ask_of(
        owner,
        K_LIST,
        &[req.prefix, req.cursor, &req.max_keys.to_le_bytes()],
    );
    if let Some(i) = find_op(s, owner, &ask) {
        s.ops[i].asked_ms = s.now_ms;
        if s.ops[i].state != O_DECIDED {
            return answer::RETRY;
        }
        let rc = s.ops[i].result;
        if rc != 0 {
            free_op(s, i);
            return rc;
        }
        let l = s.ops[i].list as usize;
        let rc = deliver_page(
            &s.lists[l].page[..s.lists[l].len as usize],
            out,
            req.max_keys,
        );
        free_op(s, i);
        if rc >= 0 {
            write_fence(a, &[]);
        }
        return rc;
    }
    let mut l = 0;
    while l < LISTS && s.lists[l].in_use != 0 {
        l += 1;
    }
    if l == LISTS {
        return answer::BUSY;
    }
    let Some(i) = alloc_op(s, K_LIST, g, owner, ask) else {
        return answer::BUSY;
    };
    s.lists[l].in_use = 1;
    s.lists[l].len = 0;
    let o = &mut s.ops[i];
    o.list = l as u8;
    put(&mut o.key, req.prefix);
    o.key_len = req.prefix.len() as u16;
    put(&mut o.after, req.cursor);
    o.after_len = req.cursor.len() as u16;
    o.max_keys = if (req.max_keys as usize) < PAGE_KEYS {
        req.max_keys
    } else {
        PAGE_KEYS as u16
    };
    answer::RETRY
}

/// Copy a held page into the caller's buffer: as many entries as fit it
/// and its `max_keys`, the trailer resuming after the last one copied.
fn deliver_page(held: &[u8], out: &mut [u8], max_keys: u16) -> i32 {
    let Some(page) = obj::list::decode_page(held) else {
        return answer::IO_FAILED;
    };
    let mut w = obj::list::PageWriter::new(out, max_keys);
    let mut last: &[u8] = &[];
    let mut all = true;
    for e in page.entries() {
        if !w.push(e.key, e.size, e.mtime, e.etag) {
            all = false;
            break;
        }
        last = e.key;
    }
    if w.count() == 0 && page.count() != 0 {
        return answer::NO_MEMORY;
    }
    let cursor = if all { page.cursor() } else { last };
    match w.finish(cursor) {
        Some(n) => n as i32,
        None => answer::NO_MEMORY,
    }
}

unsafe fn op_close(s: &mut ModuleState, handle: i32, owner: Owner) -> i32 {
    let (kind, gen, i) = handle_parts(handle);
    match kind {
        KIND_GRANT
            if i < GRANTS && gen_is(s.grants[i].gen, gen) && s.grants[i].state == G_GRANTED =>
        {
            if s.grants[i].owner != owner {
                return answer::DENIED;
            }
            free_grant(s, i);
            // Handles minted under it die with it.
            let mut r = 0;
            while r < READS {
                if s.reads[r].in_use != 0 && s.reads[r].grant as usize == i {
                    s.reads[r].in_use = 0;
                }
                r += 1;
            }
            let mut w = 0;
            while w < STREAMS {
                if s.streams[w].in_use != 0 && s.streams[w].grant as usize == i {
                    free_stream(s, w);
                }
                w += 1;
            }
            0
        }
        KIND_READ if i < READS && s.reads[i].in_use != 0 && gen_is(s.reads[i].gen, gen) => {
            if s.reads[i].owner != owner {
                return answer::DENIED;
            }
            s.reads[i].in_use = 0;
            0
        }
        KIND_STREAM if i < STREAMS && s.streams[i].in_use != 0 && gen_is(s.streams[i].gen, gen) => {
            if s.streams[i].owner != owner {
                return answer::DENIED;
            }
            free_stream(s, i);
            0
        }
        _ => answer::INVALID,
    }
}

// ── Streamed writes ────────────────────────────────────────────────────────

/// `put`'s record, no trailer.
unsafe fn stream_open(s: &mut ModuleState, handle: i32, owner: Owner, a: &[u8]) -> i32 {
    let Some(req) = obj::put::parse_record(a) else {
        return answer::INVALID;
    };
    let (key, ctype, pre, etag, kept) = (
        req.key,
        req.content_type,
        req.precondition,
        req.etag,
        req.kept,
    );
    let kl = key.len();
    if split_key(key).is_none() || ctype.len() > CTYPE_MAX {
        return answer::INVALID;
    }
    let g = match admit(s, handle, owner, true, key) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let mut expect = [0u8; OID_LEN];
    let Some((mode, elen)) = condition(pre, etag, &mut expect) else {
        return answer::INVALID;
    };
    // A free slot whose old spool is still being removed is not free yet:
    // "not now" while one is, "no room" when every slot is open.
    let mut i = 0;
    let mut removing = false;
    while i < STREAMS && (s.streams[i].in_use != 0 || s.streams[i].spool.st != SP_NONE) {
        removing |= s.streams[i].in_use == 0;
        i += 1;
    }
    if i == STREAMS {
        return if removing {
            answer::RETRY
        } else {
            answer::NO_MEMORY
        };
    }
    let gen = next_gen(s);
    let mut name = [0u8; SPOOL_NAME_MAX];
    let n = spool_name(s, b's', i, gen, &mut name);
    // The spool's file is made now if the fs can decide it now, and by
    // the step otherwise: the handle is the caller's either way.
    let sys = s.syscalls;
    let sp = &mut s.streams[i].spool;
    *sp = spool_none();
    sp.name = name;
    sp.len = n as u16;
    sp.st = SP_UNLINK;
    spool_poll(sys, sp, &mut s.spill, &mut s.spool_faults);
    if sp.st == SP_FAILED {
        // Decided now: the file cannot be made. A failed create holds no
        // file and leaves no file to remove.
        *sp = spool_none();
        return answer::IO_FAILED;
    }
    let st = &mut s.streams[i];
    st.in_use = 1;
    st.grant = g as u8;
    st.op = 0xFF;
    st.decided = 0;
    st.gen = gen;
    st.owner = owner;
    st.result = 0;
    put(&mut st.key, key);
    st.key_len = kl as u16;
    put(&mut st.ctype, ctype);
    st.ctype_len = ctype.len() as u8;
    st.mode = mode;
    put(&mut st.expect, &expect[..elen]);
    st.expect_len = elen as u8;
    put(&mut st.key_ref, kept.key_ref);
    st.key_ref_len = kept.key_ref.len() as u8;
    st.retain_until_ms = kept.retain_until_ms;
    st.legal_hold = u8::from(kept.legal_hold);
    st.written = 0;
    st.hash = super::Sha256::new();
    handle_of(KIND_STREAM, gen, i)
}

/// `<spool_dir>/loam-<tag><index>-<gen>.spool`, in hex; its length.
fn spool_name(
    s: &ModuleState,
    tag: u8,
    index: usize,
    gen: u16,
    out: &mut [u8; SPOOL_NAME_MAX],
) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let d = s.spool_dir_len as usize;
    put(out, &s.spool_dir[..d]);
    let mut n = d;
    for b in b"/loam-" {
        out[n] = *b;
        n += 1;
    }
    out[n] = tag;
    out[n + 1] = HEX[(index >> 4) & 0xF];
    out[n + 2] = HEX[index & 0xF];
    out[n + 3] = b'-';
    n += 4;
    let mut sh = 12;
    loop {
        out[n] = HEX[((gen >> sh) & 0xF) as usize];
        n += 1;
        if sh == 0 {
            break;
        }
        sh -= 4;
    }
    for b in b".spool" {
        out[n] = *b;
        n += 1;
    }
    n
}

// ── Spools ─────────────────────────────────────────────────────────────────

fn spool_none() -> Spool {
    Spool {
        st: SP_NONE,
        sealed: 0,
        doomed: 0,
        spill: 0,
        file: -1,
        name: [0; SPOOL_NAME_MAX],
        len: 0,
    }
}

/// An fs answer that is not a decision: `RETRY` (ask again) or
/// `IN_PROGRESS` (taken; ask again with the same request).
fn fs_pending(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

unsafe fn fs_call(
    sys: *const super::SyscallTable,
    handle: i32,
    op: u32,
    arg: *mut u8,
    len: usize,
) -> i32 {
    ((*sys).provider_call)(handle, op, arg, len, core::ptr::null_mut(), 0)
}

/// A bulk fs call (`READ`, `WRITE`): no argument, the bytes travel in
/// `data`.
unsafe fn fs_data(
    sys: *const super::SyscallTable,
    handle: i32,
    op: u32,
    data: *mut u8,
    len: usize,
) -> i32 {
    ((*sys).provider_call)(handle, op, core::ptr::null_mut(), 0, data, len)
}

fn spill_release(sp: &mut Spool, spill: &mut Spill) {
    if sp.spill != 0 {
        sp.spill = 0;
        spill.busy = 0;
        spill.off = 0;
        spill.len = 0;
    }
}

/// Hold `bytes` in the spill for `sp`, behind what it already holds
/// there. False, with nothing taken, when the spill is another spool's
/// or has no room for all of them.
fn spill_take(sp: &mut Spool, spill: &mut Spill, bytes: &[u8]) -> bool {
    let at = if sp.spill != 0 {
        spill.len as usize
    } else if spill.busy == 0 {
        0
    } else {
        return false;
    };
    let Some(dst) = spill.buf.get_mut(at..at + bytes.len()) else {
        return false;
    };
    put(dst, bytes);
    if sp.spill == 0 {
        sp.spill = 1;
        spill.busy = 1;
        spill.off = 0;
    }
    spill.len = (at + bytes.len()) as u32;
    true
}

/// The spool's file no longer holds what was written to it.
fn spool_fail(sp: &mut Spool, spill: &mut Spill) {
    spill_release(sp, spill);
    sp.st = SP_FAILED;
}

/// The spool has fs work the step must drive.
fn spool_busy(sp: &Spool) -> bool {
    match sp.st {
        SP_UNLINK | SP_CREATE | SP_REMOVE => true,
        SP_READY => sp.spill != 0 || sp.sealed != 0,
        _ => false,
    }
}

/// Advance the spool's fs work as far as the fs decides now. Every call
/// that answers "not yet" leaves the state where it is, so the next poll
/// asks it again with the same request; nothing here waits.
unsafe fn spool_poll(
    sys: *const super::SyscallTable,
    sp: &mut Spool,
    spill: &mut Spill,
    faults: &mut u32,
) {
    let n = sp.len as usize;
    if sp.st == SP_UNLINK {
        let rc = fs_call(sys, -1, FS_UNLINK, sp.name.as_mut_ptr(), n);
        if fs_pending(rc) {
            return;
        }
        // Removed, never there, or not removable: the create answers for
        // the file either way.
        sp.st = SP_CREATE;
    }
    if sp.st == SP_CREATE {
        let rc = fs_call(sys, -1, FS_OPEN_CREATE, sp.name.as_mut_ptr(), n);
        if fs_pending(rc) {
            return;
        }
        if rc >= 0 {
            sp.file = rc;
            sp.st = SP_READY;
        } else {
            sp.st = SP_FAILED;
        }
        if sp.doomed != 0 {
            spool_close(sys, sp);
            sp.st = SP_REMOVE;
        }
    }
    if sp.st == SP_READY {
        if sp.spill != 0 {
            let (off, len) = (spill.off as usize, spill.len as usize);
            let Some(rest) = spill.buf.get_mut(off..len) else {
                spool_fail(sp, spill);
                return;
            };
            let want = rest.len();
            let rc = fs_data(sys, sp.file, FS_WRITE, rest.as_mut_ptr(), want);
            if rc > 0 {
                // A short count moved that much: the rest waits.
                let moved = if (rc as usize) < want {
                    rc as usize
                } else {
                    want
                };
                spill.off = (off + moved) as u32;
                if off + moved >= len {
                    spill_release(sp, spill);
                }
            } else if rc != 0 && !fs_pending(rc) {
                spool_fail(sp, spill);
                return;
            }
            if sp.spill != 0 {
                return;
            }
        }
        if sp.sealed != 0 {
            // Back to the start for the read-back: the file was opened
            // read-write, so the file that wrote it reads it.
            let mut at = [0u8; 8];
            let rc = fs_call(sys, sp.file, FS_SEEK, at.as_mut_ptr(), at.len());
            if fs_pending(rc) {
                return;
            }
            sp.st = if rc < 0 { SP_FAILED } else { SP_READING };
        }
        return;
    }
    if sp.st == SP_REMOVE {
        let rc = fs_call(sys, -1, FS_UNLINK, sp.name.as_mut_ptr(), n);
        if fs_pending(rc) {
            return;
        }
        if rc < 0 && rc != answer::NOT_FOUND {
            *faults = faults.wrapping_add(1);
        }
        *sp = spool_none();
    }
}

/// Close the spool's file, if it holds one. `CLOSE` never waits and always
/// releases it; nothing here needs the bytes to have reached the device.
unsafe fn spool_close(sys: *const super::SyscallTable, sp: &mut Spool) {
    if sp.file >= 0 {
        let _ = fs_call(sys, sp.file, FS_CLOSE, core::ptr::null_mut(), 0);
        sp.file = -1;
    }
}

/// Let the spool go: drop what the spill holds for it, close its file and
/// remove it, as far as the fs decides now; the step finishes the rest.
/// A create still undecided is asked to its decision first.
unsafe fn spool_release(
    sys: *const super::SyscallTable,
    sp: &mut Spool,
    spill: &mut Spill,
    faults: &mut u32,
) {
    spill_release(sp, spill);
    match sp.st {
        SP_NONE | SP_REMOVE => {}
        SP_CREATE => sp.doomed = 1,
        // The removal asks the same `UNLINK` the clearing had asked.
        SP_UNLINK => sp.st = SP_REMOVE,
        _ => {
            spool_close(sys, sp);
            sp.st = SP_REMOVE;
        }
    }
    if sp.st != SP_NONE {
        spool_poll(sys, sp, spill, faults);
    }
}

/// Drive every spool with fs work owed, held by a stream or an upload,
/// or left by a slot already freed.
unsafe fn drive_spools(s: &mut ModuleState) {
    let sys = s.syscalls;
    let mut i = 0;
    while i < STREAMS {
        if spool_busy(&s.streams[i].spool) {
            spool_poll(
                sys,
                &mut s.streams[i].spool,
                &mut s.spill,
                &mut s.spool_faults,
            );
        }
        i += 1;
    }
    let mut i = 0;
    while i < PENDING {
        if spool_busy(&s.ops[i].spool) {
            spool_poll(sys, &mut s.ops[i].spool, &mut s.spill, &mut s.spool_faults);
        }
        i += 1;
    }
}

/// Upload `i` no longer reads into `chunk`.
fn release_chunk(s: &mut ModuleState, i: usize) {
    if s.chunk_holder as usize == i + 1 {
        s.chunk_holder = 0;
        s.chunk_len = 0;
    }
}

unsafe fn stream_of(s: &ModuleState, handle: i32, owner: Owner) -> Result<usize, i32> {
    let (kind, gen, i) = handle_parts(handle);
    if kind != KIND_STREAM
        || i >= STREAMS
        || s.streams[i].in_use == 0
        || !gen_is(s.streams[i].gen, gen)
    {
        return Err(answer::INVALID);
    }
    if s.streams[i].owner != owner {
        return Err(answer::DENIED);
    }
    let g = s.streams[i].grant as usize;
    if s.grants[g].state != G_GRANTED || !grant_live(s, g) {
        return Err(answer::DENIED);
    }
    Ok(i)
}

/// No `arg`; the chunk in `a` (the call's data).
unsafe fn stream_write(
    s: &mut ModuleState,
    handle: i32,
    owner: Owner,
    arg: &[u8],
    a: &[u8],
) -> i32 {
    if !arg.is_empty() {
        return answer::INVALID;
    }
    let i = match stream_of(s, handle, owner) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let sys = s.syscalls;
    let st = &mut s.streams[i];
    if st.op != 0xFF || st.decided != 0 {
        return answer::INVALID;
    }
    if a.is_empty() {
        return 0;
    }
    if st.written + a.len() as u64 > super::body_wire::MAX_STREAM_TOTAL {
        return answer::INVALID;
    }
    let spill = &mut s.spill;
    // What the file still owes goes in first: bytes taken earlier stay
    // ahead of these.
    spool_poll(sys, &mut st.spool, spill, &mut s.spool_faults);
    let sp = &mut st.spool;
    match sp.st {
        SP_FAILED => return answer::IO_FAILED,
        SP_UNLINK | SP_CREATE | SP_READY => {}
        _ => return answer::INVALID,
    }
    if sp.st == SP_READY && sp.spill == 0 {
        let rc = fs_data(sys, sp.file, FS_WRITE, a.as_ptr() as *mut u8, a.len());
        let moved = if rc > 0 {
            if (rc as usize) < a.len() {
                rc as usize
            } else {
                a.len()
            }
        } else if rc == 0 || fs_pending(rc) {
            0
        } else {
            spool_fail(sp, spill);
            return answer::IO_FAILED;
        };
        // The prefix the file took is the file's; the rest waits in the
        // spill, or nothing was taken and the caller asks again.
        if let Some(rest) = a.get(moved..) {
            if !rest.is_empty() && !spill_take(sp, spill, rest) {
                if moved == 0 {
                    return answer::RETRY;
                }
                // Part of the chunk is in the file and the rest has
                // nowhere to wait: the spool can no longer hold what was
                // written, so it is not committed.
                spool_fail(sp, spill);
                return answer::IO_FAILED;
            }
        }
    } else if !spill_take(sp, spill, a) {
        // The file cannot take them yet and the spill has no room.
        return answer::RETRY;
    }
    st.hash.update(a);
    st.written += a.len() as u64;
    0
}

/// `arg` is the fence trailer alone.
unsafe fn stream_commit(s: &mut ModuleState, handle: i32, owner: Owner, a: &mut [u8]) -> i32 {
    let i = match stream_of(s, handle, owner) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if a.len() != obj::COMMIT_ARG_LEN {
        return answer::INVALID;
    }
    if s.streams[i].decided != 0 {
        let rc = s.streams[i].result;
        if rc == 0 {
            let f = s.streams[i].fence;
            write_fence(a, &f[..s.streams[i].fence_len as usize]);
        }
        return rc;
    }
    if s.streams[i].op != 0xFF {
        let o = s.streams[i].op as usize;
        if s.ops[o].state != O_DECIDED {
            return answer::IN_PROGRESS;
        }
        let rc = s.ops[o].result;
        let (f, fl) = (s.ops[o].fence, s.ops[o].fence_len);
        free_op(s, o);
        let st = &mut s.streams[i];
        st.op = 0xFF;
        st.decided = 1;
        st.result = rc;
        st.fence = f;
        st.fence_len = fl;
        if rc == 0 {
            write_fence(a, &f[..fl as usize]);
        }
        return rc;
    }
    if s.streams[i].mode == MODE_NEVER {
        s.streams[i].decided = 1;
        s.streams[i].result = answer::RETRY;
        return answer::RETRY;
    }
    if s.streams[i].spool.st == SP_FAILED {
        s.streams[i].decided = 1;
        s.streams[i].result = answer::IO_FAILED;
        return answer::IO_FAILED;
    }
    let ask = [0u8; 32];
    let g = s.streams[i].grant as usize;
    let Some(o) = alloc_op(s, K_COMMIT, g, owner, ask) else {
        // Nothing taken: the stream is as it was, and the caller asks the
        // same commit again.
        return answer::BUSY;
    };
    let st = &mut s.streams[i];
    let digest = core::mem::take(&mut st.hash).finalize();
    let (key, kl) = (st.key, st.key_len as usize);
    let (ctype, cl) = (st.ctype, st.ctype_len as usize);
    let (mode, expect, el) = (st.mode, st.expect, st.expect_len as usize);
    let (key_ref, rl) = (st.key_ref, st.key_ref_len as usize);
    let kept_until = st.retain_until_ms;
    let kept_hold = st.legal_hold != 0;
    let total = st.written;
    st.op = o as u8;
    // The spool, sealed, now belongs to the upload, which drains it,
    // reads it back and removes it when done. The bytes it still owes
    // the file, in the spill, go with it.
    let mut spool = core::mem::replace(&mut st.spool, spool_none());
    spool.sealed = 1;
    let op = &mut s.ops[o];
    set_write(op, &key[..kl], &ctype[..cl], mode, &expect[..el]);
    set_kept(
        op,
        &obj::Kept {
            key_ref: &key_ref[..rl],
            retain_until_ms: kept_until,
            legal_hold: kept_hold,
        },
    );
    op.stream = i as u8;
    op.src = SRC_SPOOL;
    op.spool = spool;
    op.total = total;
    op.digest = digest;
    op.stage = if total as usize <= MAX_BODY {
        U_SINGLE
    } else {
        U_OPEN
    };
    let sys = s.syscalls;
    spool_poll(sys, &mut s.ops[o].spool, &mut s.spill, &mut s.spool_faults);
    answer::IN_PROGRESS
}

unsafe fn stream_abort(s: &mut ModuleState, handle: i32, owner: Owner) -> i32 {
    let (kind, gen, i) = handle_parts(handle);
    if kind != KIND_STREAM
        || i >= STREAMS
        || s.streams[i].in_use == 0
        || !gen_is(s.streams[i].gen, gen)
    {
        return answer::INVALID;
    }
    if s.streams[i].owner != owner {
        return answer::DENIED;
    }
    free_stream(s, i);
    0
}

/// Release stream `i`. An upload already carrying its commit runs to its
/// decision — it was taken — and only its answer goes uncollected.
unsafe fn free_stream(s: &mut ModuleState, i: usize) {
    if s.streams[i].op != 0xFF {
        let o = s.streams[i].op as usize;
        s.ops[o].stream = 0xFF;
        if s.ops[o].state == O_DECIDED {
            free_op(s, o);
        }
    }
    let sys = s.syscalls;
    spool_release(
        sys,
        &mut s.streams[i].spool,
        &mut s.spill,
        &mut s.spool_faults,
    );
    s.streams[i].in_use = 0;
    s.streams[i].op = 0xFF;
}

// ── The step ───────────────────────────────────────────────────────────────

/// # Safety
/// `state_ptr` is this module's state, built by `module_new_impl`.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    if state_ptr.is_null() {
        return StepReturn::error(-1);
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    if s.syscalls.is_null() {
        return StepReturn::error(-1);
    }
    s.now_ms = now_ms(s);
    let mark = progress_mark(s);
    read_answers(s);
    expire(s);
    drive_spools(s);
    let mut sent = 0;
    while sent < super::limits::OPS_PER_STEP {
        if s.out_len == 0 && !stage_next(s) {
            break;
        }
        if !flush(s) {
            break;
        }
        sent += 1;
    }
    arm_wake(s, mark);
    StepReturn::Continue
}

/// What a step or a call moves on, folded into one word: two equal marks
/// around one mean it changed nothing. Timestamps are left out, since a
/// caller asking again restamps them.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut m = super::wake::Mark::new();
    m.all(&[
        u64::from(s.answers),
        u64::from(s.expired),
        u64::from(s.sent_records),
        u64::from(s.out_len),
        u64::from(s.chunk_len),
        u64::from(s.chunk_holder),
        u64::from(s.spool_faults),
        u64::from(s.spill.off),
        u64::from(s.spill.len),
        u64::from(s.spill.busy),
        u64::from(s.protocol_errors),
        u64::from(s.stray_answers),
    ]);
    let mut i = 0;
    while i < GRANTS {
        let g = &s.grants[i];
        m.add(u64::from(g.state) | u64::from(g.collected) << 8 | u64::from(g.close_owed) << 16);
        i += 1;
    }
    let mut i = 0;
    while i < PENDING {
        let o = &s.ops[i];
        m.add(u64::from(o.state) | u64::from(o.stage) << 8 | u64::from(o.spool.st) << 16);
        m.add(o.sent);
        m.add(u64::from(o.cid));
        m.add(u64::from(s.aborts[i].owed));
        i += 1;
    }
    let mut i = 0;
    while i < STREAMS {
        let st = &s.streams[i];
        m.add(u64::from(st.in_use) | u64::from(st.decided) << 8 | u64::from(st.spool.st) << 16);
        m.add(st.written);
        i += 1;
    }
    let mut i = 0;
    while i < READS {
        let r = &s.reads[i];
        m.add(u64::from(r.in_use) | u64::from(r.fetch) << 8);
        m.add(r.win_off);
        m.add(u64::from(r.win_len));
        i += 1;
    }
    let mut i = 0;
    while i < LISTS {
        m.add(u64::from(s.lists[i].in_use) | u64::from(s.lists[i].len) << 8);
        i += 1;
    }
    m.get()
}

/// Tell the callers this provider answered `RETRY`, `BUSY` or
/// `IN_PROGRESS` when anything moved, carry on next pass while it does,
/// and otherwise arm the earliest deadline left: a request's hold, an
/// upload's restart, a grant's collection. The rest waits on the gate's
/// answers, a drained link or the `fs` provider.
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
    let now = s.now_ms;
    let hold = super::limits::OBJECT_HOLD_MS;
    let mut next = u64::MAX;
    let mut until = |at: u64| next = next.min(at.saturating_sub(now).max(1));
    let mut i = 0;
    while i < PENDING {
        let o = &s.ops[i];
        match o.state {
            O_DECIDED if o.stream == 0xFF => until(o.decided_ms.saturating_add(hold + 1)),
            O_SENT => until(o.started_ms.saturating_add(hold + 1)),
            O_SEND if o.src == SRC_MEM => until(o.started_ms.saturating_add(hold + 1)),
            O_SEND if o.resume_ms > now => until(o.resume_ms),
            _ => {}
        }
        i += 1;
    }
    let mut g = 0;
    while g < GRANTS {
        let gr = &s.grants[g];
        if gr.state != G_FREE && !(gr.state == G_GRANTED && gr.collected != 0) {
            until(gr.decided_ms.saturating_add(hold + 1));
        }
        g += 1;
    }
    let mut r = 0;
    while r < READS {
        let rd = &s.reads[r];
        if rd.in_use != 0 && rd.fetch == 2 {
            until(rd.started_ms.saturating_add(hold + 1));
        }
        r += 1;
    }
    if next != u64::MAX {
        let mut w = super::wake::Wake::new(super::wake::now_ms(sys));
        w.within(next.min(u64::from(u32::MAX)) as u32);
        w.arm(sys);
    }
}

/// Offer the owed record; true once the link has taken it.
unsafe fn flush(s: &mut ModuleState) -> bool {
    if s.out_len == 0 {
        return true;
    }
    if s.link_out < 0 {
        return false;
    }
    let n = s.out_len as usize;
    let rc = (sys(s).channel_write)(s.link_out, s.out.as_ptr(), n);
    if rc < 0 || rc as usize != n {
        return false;
    }
    s.out_len = 0;
    s.sent_records = s.sent_records.wrapping_add(1);
    true
}

/// Build the next owed record into `out`. False when nothing is owed.
unsafe fn stage_next(s: &mut ModuleState) -> bool {
    // Sessions first: a grant's presentation or its end.
    let mut i = 0;
    while i < GRANTS {
        if s.grants[i].close_owed != 0 && s.grants[i].state == G_FREE {
            let session = s.grants[i].session;
            put(&mut s.out[..4], &session.to_le_bytes());
            s.out_len = 4;
            s.grants[i].close_owed = 0;
            return true;
        }
        if s.grants[i].state == G_PRESENT {
            let g = &s.grants[i];
            let cl = g.chain_len as usize;
            let session = g.session;
            let presentation = g.gen as u32;
            put(&mut s.out[..4], &session.to_le_bytes());
            s.out[4] = cap::MSG_CAP_PRESENT;
            put(&mut s.out[5..7], &((4 + cl) as u16).to_le_bytes());
            put(&mut s.out[7..11], &presentation.to_le_bytes());
            let chain = s.grants[i].chain;
            put(&mut s.out[11..11 + cl], &chain[..cl]);
            s.out_len = (11 + cl) as u32;
            s.grants[i].state = G_WAIT;
            return true;
        }
        i += 1;
    }
    // Streams given up. One whose session has ended ended with it.
    let mut i = 0;
    while i < PENDING {
        let Abort {
            owed,
            pfid,
            session,
        } = s.aborts[i];
        if owed != 0 {
            s.aborts[i].owed = 0;
            let mut g = 0;
            while g < GRANTS && !(s.grants[g].state == G_GRANTED && s.grants[g].session == session)
            {
                g += 1;
            }
            if g < GRANTS {
                let cid = next_cid(s);
                put(&mut s.out[..4], &session.to_le_bytes());
                if let Ok(n) = aw::encode_put_file_abort(&mut s.out[4..], cid, pfid) {
                    s.out_len = (4 + n) as u32;
                    return true;
                }
            }
        }
        i += 1;
    }
    // Read windows.
    let mut r = 0;
    while r < READS {
        if s.reads[r].in_use != 0 && s.reads[r].fetch == 1 {
            let cid = next_cid(s);
            let g = s.reads[r].grant as usize;
            let session = s.grants[g].session;
            let rd = &s.reads[r];
            let key = &rd.key[..rd.key_len as usize];
            let Some((root, path)) = split_key(key) else {
                s.reads[r].fetch = 0;
                s.reads[r].failed = answer::INVALID;
                r += 1;
                continue;
            };
            put(&mut s.out[..4], &session.to_le_bytes());
            let out: &mut [u8] = &mut *(&mut s.out[4..] as *mut [u8]);
            match aw::encode_read_file_range(
                out,
                cid,
                rd.fetch_off,
                rd.fetch_len,
                root,
                path,
                &rd.oid,
            ) {
                Ok(n) => {
                    s.out_len = (4 + n) as u32;
                    s.reads[r].cid = cid;
                    s.reads[r].fetch = 2;
                    s.reads[r].started_ms = s.now_ms;
                    return true;
                }
                Err(_) => {
                    s.reads[r].fetch = 0;
                    s.reads[r].failed = answer::IO_FAILED;
                }
            }
        }
        r += 1;
    }
    // Requests.
    let mut i = 0;
    while i < PENDING {
        if s.ops[i].state == O_SEND && stage_op(s, i) {
            return true;
        }
        i += 1;
    }
    false
}

/// Build op `i`'s next request into `out`. False when it has none to
/// send: it was decided instead, or the spool has not yet given up the
/// bytes it needs, and it is staged again on a later step.
unsafe fn stage_op(s: &mut ModuleState, i: usize) -> bool {
    let g = s.ops[i].grant as usize;
    let session = s.ops[i].session;
    if s.grants[g].state != G_GRANTED || s.grants[g].session != session {
        // The grant went; nothing it admitted may be sent.
        decide(s, i, answer::DENIED);
        return false;
    }
    if s.now_ms < s.ops[i].resume_ms {
        return false;
    }
    let cid = next_cid(s);
    let o: &Op = &*(&s.ops[i] as *const Op);
    let key = &o.key[..o.key_len as usize];
    let ctype = &o.ctype[..o.ctype_len as usize];
    let cond = aw::WriteCond {
        mode: o.mode,
        expect: &o.expect[..o.expect_len as usize],
    };
    put(&mut s.out[..4], &session.to_le_bytes());
    let out: &mut [u8] = &mut *(&mut s.out[4..] as *mut [u8]);
    let encoded = match o.kind {
        K_PUT | K_COMMIT => {
            let Some((root, path)) = split_key(key) else {
                decide(s, i, answer::INVALID);
                return false;
            };
            match o.stage {
                U_SINGLE => match upload_bytes(s, i, o.total as usize) {
                    Bytes::Ready(body) => aw::encode_admin_put_file(
                        out,
                        cid,
                        root,
                        path,
                        KIND_FILE,
                        &cond,
                        &policy_of(o),
                        ctype,
                        body,
                    ),
                    Bytes::NotYet => return false,
                    Bytes::Failed => {
                        decide(s, i, answer::IO_FAILED);
                        return false;
                    }
                },
                U_OPEN => aw::encode_put_file_open(
                    out,
                    cid,
                    root,
                    path,
                    KIND_FILE,
                    &cond,
                    &policy_of(o),
                    ctype,
                    &o.digest,
                    o.total,
                ),
                U_CHUNK => {
                    let left = o.total - o.sent;
                    let n = if left < MAX_BODY as u64 {
                        left as usize
                    } else {
                        MAX_BODY
                    };
                    match upload_bytes(s, i, n) {
                        Bytes::Ready(bytes) => aw::encode_put_file_chunk(out, cid, o.pfid, bytes),
                        Bytes::NotYet => return false,
                        Bytes::Failed => {
                            give_up_upload(s, i);
                            decide(s, i, answer::IO_FAILED);
                            return false;
                        }
                    }
                }
                _ => aw::encode_put_file_commit(out, cid, o.pfid),
            }
        }
        K_DELETE => match split_key(key) {
            Some((root, path)) => aw::encode_admin_delete_file(out, cid, root, path, &cond),
            None => {
                decide(s, i, answer::INVALID);
                return false;
            }
        },
        K_RETAIN => match split_key(key) {
            Some((root, path)) => {
                aw::encode_admin_retain(out, cid, root, path, o.retain_until_ms, o.retain_hold)
            }
            None => {
                decide(s, i, answer::INVALID);
                return false;
            }
        },
        K_HEAD | K_GET => match split_key(key) {
            Some((root, path)) => aw::encode_admin_lookup(out, cid, root, path),
            None => {
                decide(s, i, answer::INVALID);
                return false;
            }
        },
        K_LIST => {
            // `root/prefix…` and a cursor `root/after…`.
            let mut cut = 0;
            while cut < key.len() && key[cut] != b'/' {
                cut += 1;
            }
            let after = &o.after[..o.after_len as usize];
            let after_path: &[u8] = if after.is_empty() {
                &[]
            } else {
                &after[cut + 1..]
            };
            aw::encode_admin_list_files(
                out,
                cid,
                &key[..cut],
                &key[cut + 1..],
                after_path,
                o.max_keys as u8,
            )
        }
        _ => {
            decide(s, i, answer::IO_FAILED);
            return false;
        }
    };
    match encoded {
        Ok(n) => {
            s.out_len = (4 + n) as u32;
            s.ops[i].cid = cid;
            s.ops[i].state = O_SENT;
            // The gate's deadline runs per request: an upload is many.
            s.ops[i].started_ms = s.now_ms;
            true
        }
        Err(_) => {
            decide(s, i, answer::INVALID);
            false
        }
    }
}

/// What an upload's next body is.
enum Bytes {
    Ready(&'static [u8]),
    /// The spool is not ready to give it up, or the read has not finished:
    /// staged again on a later step, resuming where it stopped.
    NotYet,
    /// The spool cannot give back what was written.
    Failed,
}

/// The next `n` bytes of op `i`'s upload: from the caller's buffer, or
/// read from the spool into `chunk`. A spool read moves what the fs has
/// now — a short count or "not yet" keeps what moved in `chunk` for the
/// next step — and only `0` is the end of the file.
unsafe fn upload_bytes(s: &mut ModuleState, i: usize, n: usize) -> Bytes {
    let o = &s.ops[i];
    if n == 0 {
        return Bytes::Ready(&[]);
    }
    if o.src == SRC_MEM {
        // The caller's body is there only inside the ask that carries it.
        if o.mem == 0 {
            return Bytes::NotYet;
        }
        let p = (o.mem as usize).wrapping_add(o.sent as usize) as *const u8;
        return Bytes::Ready(core::slice::from_raw_parts(p, n));
    }
    match o.spool.st {
        SP_READING => {}
        SP_UNLINK | SP_CREATE | SP_READY => return Bytes::NotYet,
        _ => return Bytes::Failed,
    }
    let me = (i + 1) as u16;
    if s.chunk_holder != 0 && s.chunk_holder != me {
        return Bytes::NotYet;
    }
    s.chunk_holder = me;
    let file = o.spool.file;
    let got = s.chunk_len as usize;
    if got < n {
        let Some(dst) = s.chunk.get_mut(got..n) else {
            return Bytes::Failed;
        };
        let want = dst.len();
        let rc = fs_data(s.syscalls, file, FS_READ, dst.as_mut_ptr(), want);
        if fs_pending(rc) {
            return Bytes::NotYet;
        }
        if rc <= 0 {
            // A failed read, or the file ended short of what was written.
            return Bytes::Failed;
        }
        let moved = if (rc as usize) < want {
            rc as usize
        } else {
            want
        };
        s.chunk_len = (got + moved) as u32;
        if got + moved < n {
            return Bytes::NotYet;
        }
    }
    // Whole: it goes into `out` now, so the next upload may read.
    s.chunk_holder = 0;
    s.chunk_len = 0;
    match s.chunk.get(..n) {
        Some(b) => Bytes::Ready(&*(b as *const [u8])),
        None => Bytes::Failed,
    }
}

// ── Answers ────────────────────────────────────────────────────────────────

unsafe fn read_answers(s: &mut ModuleState) {
    if s.link_in < 0 {
        return;
    }
    let mut taken = 0;
    while taken < 2 * super::limits::OPS_PER_STEP {
        let n = (sys(s).channel_read)(s.link_in, s.rx.as_mut_ptr(), RX_MAX);
        if n <= 0 {
            return;
        }
        taken += 1;
        let n = n as usize;
        if n < 5 {
            s.protocol_errors = s.protocol_errors.wrapping_add(1);
            continue;
        }
        s.answers = s.answers.wrapping_add(1);
        let session = u32::from_le_bytes([s.rx[0], s.rx[1], s.rx[2], s.rx[3]]);
        let frame: &[u8] = &*(&s.rx[4..n] as *const [u8]);
        if frame[0] == cap::MSG_CAP_ANSWER {
            let mut g = 0;
            while g < GRANTS && !(s.grants[g].state == G_WAIT && s.grants[g].session == session) {
                g += 1;
            }
            if g == GRANTS || frame.len() < cap::FRAME_HDR {
                s.stray_answers = s.stray_answers.wrapping_add(1);
                continue;
            }
            grant_answered(s, g, &frame[cap::FRAME_HDR..]);
            continue;
        }
        if frame[0] == aw::OP_PUT_FILE_ABORT {
            // Ended, or already gone: nothing waits on it.
            continue;
        }
        let Some(cid) = u32_at(frame, 1) else {
            s.protocol_errors = s.protocol_errors.wrapping_add(1);
            continue;
        };
        answer(s, session, cid, frame);
    }
}

/// Route an admin answer to what asked it.
unsafe fn answer(s: &mut ModuleState, session: u32, cid: u32, frame: &[u8]) {
    let mut r = 0;
    while r < READS {
        if s.reads[r].in_use != 0 && s.reads[r].fetch == 2 && s.reads[r].cid == cid {
            let rd = &mut s.reads[r];
            rd.fetch = 0;
            match aw::decode_read_file_range_ack(frame) {
                Ok((_, aw::STATUS_OK, Some(bytes))) if bytes.len() <= MAX_BODY => {
                    put(&mut rd.win, bytes);
                    rd.win_off = rd.fetch_off;
                    rd.win_len = bytes.len() as u32;
                    if bytes.is_empty() {
                        // Shorter than the binding said: the bytes ended.
                        rd.failed = answer::IO_FAILED;
                    }
                }
                Ok((_, status, _)) => {
                    rd.failed = if status == aw::STATUS_OK {
                        answer::IO_FAILED
                    } else {
                        read_errno(status)
                    }
                }
                Err(_) => rd.failed = answer::IO_FAILED,
            }
            return;
        }
        r += 1;
    }
    let mut i = 0;
    while i < PENDING {
        if s.ops[i].state == O_SENT && s.ops[i].cid == cid {
            op_answered(s, i, frame);
            return;
        }
        i += 1;
    }
    s.stray_answers = s.stray_answers.wrapping_add(1);
    if frame[0] == aw::OP_PUT_FILE_OPEN {
        // A stream opened for an upload that had already been given up.
        if let Ok((_, aw::STATUS_OK, pfid)) = aw::decode_put_file_open_ack(frame) {
            owe_abort(s, session, pfid);
        }
    }
}

unsafe fn op_answered(s: &mut ModuleState, i: usize, frame: &[u8]) {
    match s.ops[i].kind {
        K_PUT | K_COMMIT => upload_answered(s, i, frame),
        K_DELETE => match aw::decode_admin_delete_file_ack(frame) {
            Ok((_, status, fence)) => decide_write(s, i, write_errno(status), fence),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
        K_RETAIN => match aw::decode_admin_retain_ack(frame) {
            Ok((_, status, fence)) => decide_write(s, i, write_errno(status), fence),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
        K_HEAD | K_GET => match aw::decode_admin_lookup_ack(frame) {
            Ok((_, aw::STATUS_OK, Some(b))) => {
                let o = &mut s.ops[i];
                put(&mut o.key_ref, b.policy.key_ref);
                o.key_ref_len = if b.policy.key_ref.len() <= KEY_REF_MAX {
                    b.policy.key_ref.len() as u8
                } else {
                    0
                };
                o.retain_until_ms = b.policy.retain_until_ms;
                o.legal_hold = u8::from(b.policy.hold);
                o.size = b.size;
                o.stamp_ms = b.stamp_ms;
                put(&mut o.ctype, b.content_type);
                o.ctype_len = if b.content_type.len() <= CTYPE_MAX {
                    b.content_type.len() as u8
                } else {
                    0
                };
                let mut etag = [0u8; ETAG_LEN];
                o.etag_len = etag_of(b.object_id, &mut etag) as u8;
                o.etag = etag;
                // GET pins what it reads to the object it found.
                if o.etag_len as usize == ETAG_LEN {
                    put(&mut o.expect, b.object_id);
                    o.expect_len = OID_LEN as u8;
                } else {
                    o.expect_len = 0;
                }
                decide(s, i, 0);
            }
            Ok((_, status, _)) => decide(
                s,
                i,
                read_errno(if status == aw::STATUS_OK {
                    0xFF
                } else {
                    status
                }),
            ),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
        K_LIST => list_answered(s, i, frame),
        _ => decide(s, i, answer::IO_FAILED),
    }
}

/// An upload was refused with `status`, which ended its stream at the
/// router. A streamed write has handed its bytes over and cannot hand them
/// over again, so one the plane was too busy to take starts over from its
/// spool, until it has waited as long as any request does. Any other
/// caller still holds its bytes and is told.
unsafe fn upload_refused(s: &mut ModuleState, i: usize, status: u8) {
    if status != aw::STATUS_BUSY || s.ops[i].kind != K_COMMIT {
        decide(s, i, write_errno(status));
        return;
    }
    let now = s.now_ms;
    if s.ops[i].spool.st == SP_FAILED
        || now.saturating_sub(s.ops[i].taken_ms) > super::limits::OBJECT_HOLD_MS
    {
        decide(s, i, answer::IO_FAILED);
        return;
    }
    release_chunk(s, i);
    let o = &mut s.ops[i];
    if o.spool.st == SP_READING {
        // Sealed still, so it is rewound before it is read again.
        o.spool.st = SP_READY;
    }
    o.sent = 0;
    o.stage = if o.total as usize <= MAX_BODY {
        U_SINGLE
    } else {
        U_OPEN
    };
    o.resume_ms = now.saturating_add(COMMIT_RETRY_MS);
    o.state = O_SEND;
}

/// An upload's request answered: advance to its next request, or decide.
unsafe fn upload_answered(s: &mut ModuleState, i: usize, frame: &[u8]) {
    let stage = s.ops[i].stage;
    match stage {
        U_OPEN => match aw::decode_put_file_open_ack(frame) {
            Ok((_, aw::STATUS_OK, pfid)) => {
                let o = &mut s.ops[i];
                o.pfid = pfid;
                o.stage = if o.total == 0 { U_COMMIT } else { U_CHUNK };
                o.state = O_SEND;
            }
            Ok((_, status, _)) => upload_refused(s, i, status),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
        U_CHUNK => match aw::decode_put_file_chunk_ack(frame) {
            Ok((_, aw::STATUS_OK)) => {
                let o = &mut s.ops[i];
                let left = o.total - o.sent;
                o.sent += if left < MAX_BODY as u64 {
                    left
                } else {
                    MAX_BODY as u64
                };
                o.stage = if o.sent >= o.total { U_COMMIT } else { U_CHUNK };
                o.state = O_SEND;
            }
            Ok((_, status)) => upload_refused(s, i, status),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
        _ => match aw::decode_admin_put_file_ack(frame) {
            Ok((_, aw::STATUS_OK, Some(d), fence)) if eq(d, &s.ops[i].digest) => {
                decide_write(s, i, 0, fence)
            }
            // Stored under another digest than the bytes hashed to.
            Ok((_, aw::STATUS_OK, _, _)) => decide(s, i, answer::IO_FAILED),
            Ok((_, status, _, _)) => upload_refused(s, i, status),
            Err(_) => decide(s, i, answer::IO_FAILED),
        },
    }
}

/// A listing page answered: hold it in the contract's layout.
unsafe fn list_answered(s: &mut ModuleState, i: usize, frame: &[u8]) {
    let l = s.ops[i].list as usize;
    let root_len = {
        let o = &s.ops[i];
        let mut cut = 0;
        while cut < o.key_len as usize && o.key[cut] != b'/' {
            cut += 1;
        }
        cut
    };
    let mut root = [0u8; KEY_MAX];
    put(&mut root, &s.ops[i].key[..root_len]);
    let page: &mut [u8] = &mut *(&mut s.lists[l].page[..] as *mut [u8]);
    let mut w = obj::list::PageWriter::new(page, PAGE_KEYS as u16);
    let mut last = [0u8; KEY_MAX];
    let mut last_len = 0usize;
    let mut fault = 0i32;
    let decoded = aw::decode_admin_list_files_ack(frame, |path, b| {
        if fault != 0 {
            return;
        }
        let klen = root_len + 1 + path.len();
        if klen > KEY_MAX {
            fault = answer::OVERFLOW;
            return;
        }
        let mut key = [0u8; KEY_MAX];
        put(&mut key, &root[..root_len]);
        key[root_len] = b'/';
        put(&mut key[root_len + 1..], path);
        let mut etag = [0u8; ETAG_LEN];
        let el = etag_of(b.object_id, &mut etag);
        if !w.push(
            &key[..klen],
            b.size,
            b.stamp_ms.saturating_mul(1_000_000),
            &etag[..el],
        ) {
            fault = answer::IO_FAILED;
            return;
        }
        put(&mut last, &key[..klen]);
        last_len = klen;
    });
    let result = match decoded {
        _ if fault != 0 => fault,
        Ok((_, aw::STATUS_OK, more)) => {
            let cursor: &[u8] = if more { &last[..last_len] } else { &[] };
            match w.finish(cursor) {
                Some(n) => {
                    s.lists[l].len = n as u32;
                    0
                }
                None => answer::IO_FAILED,
            }
        }
        Ok((_, status, _)) => read_errno(status),
        Err(_) => answer::IO_FAILED,
    };
    decide(s, i, result);
}

/// Drop what nobody collects, and answer what the gate never did.
unsafe fn expire(s: &mut ModuleState) {
    let now = s.now_ms;
    let mut i = 0;
    while i < PENDING {
        let o = &s.ops[i];
        let stale = match o.state {
            O_DECIDED => {
                // An upload a stream still waits on is the stream's to
                // collect; the stream's own life bounds it.
                o.stream == 0xFF && now.saturating_sub(o.decided_ms) > super::limits::OBJECT_HOLD_MS
            }
            // A request owed but not yet sent waits on this module's own
            // outbox, which drains; one with the gate waits on its answer;
            // a write whose bytes the caller holds waits on being asked.
            O_SENT => now.saturating_sub(o.started_ms) > super::limits::OBJECT_HOLD_MS,
            O_SEND => {
                o.src == SRC_MEM && now.saturating_sub(o.started_ms) > super::limits::OBJECT_HOLD_MS
            }
            _ => false,
        };
        if stale {
            s.expired = s.expired.wrapping_add(1);
            match s.ops[i].state {
                O_DECIDED => free_op(s, i),
                O_SEND => {
                    give_up_upload(s, i);
                    free_op(s, i);
                }
                _ => {
                    give_up_upload(s, i);
                    decide(s, i, answer::IO_FAILED);
                }
            }
        }
        i += 1;
    }
    let mut g = 0;
    while g < GRANTS {
        let gr = &s.grants[g];
        let waiting = gr.state == G_WAIT || gr.state == G_PRESENT;
        let uncollected = (gr.state == G_GRANTED && gr.collected == 0) || gr.state == G_REFUSED;
        if (waiting || uncollected)
            && now.saturating_sub(gr.decided_ms) > super::limits::OBJECT_HOLD_MS
        {
            s.expired = s.expired.wrapping_add(1);
            free_grant(s, g);
        }
        g += 1;
    }
    let mut r = 0;
    while r < READS {
        let rd = &mut s.reads[r];
        if rd.in_use != 0
            && rd.fetch == 2
            && now.saturating_sub(rd.started_ms) > super::limits::OBJECT_HOLD_MS
        {
            rd.fetch = 0;
            rd.failed = answer::IO_FAILED;
        }
        r += 1;
    }
}
