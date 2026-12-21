// Step body for the `loam_cli` applet: the operator's command surface,
// `fluxor exec loam -- <command> …`.
//
// The applet is a client of a node's admin plane like any other: it
// dials the node's `admin_gate` through a client-mode `tls` (mutual TLS
// authenticates it), presents the capability chains in the file it is
// given, and works under the grants they earn. `export` holds a second
// session, to a second node, over the same `tls`.
//
// Every command runs the admin wire the node's own modules run
// (`loam_admin_wire`, `loam_volume_map_wire`, `loam_manifest_wire`), one
// request at a time: a command is a resumable sequence of requests, each
// sent when the last is answered. Files are read and written through the
// `fs` contract, a block at a time, so a command's memory does not grow
// with the data it moves. No `fs` call waits on the device: one that is
// not answered yet (`RETRY`, `IN_PROGRESS`) is asked again on a later
// step, and a file being read or written resumes where it stopped.
//
// A file a command writes is all or nothing: it is staged beside its
// destination as `<file>.part` and renamed onto it once it is whole,
// checked and fenced, so a command that fails leaves what was there.
//
//   lookup  <root> <path>                       the binding at a path
//   ls      <root> [prefix]                     the bindings under a prefix
//   put     <root> <path> <file> [--if-absent | --if <object-id>] [--type <t>]
//   get     <root> <path> <file>                bytes, verified against their digest
//   rm      <root> <path> [--if <object-id>]
//   volume create <root> <path> <size> <extent-size>
//   volume delete <root> <path>
//   volume read   <root> <path> <offset> <length> <file>
//   snapshot create  <src-root> <snap-root> <manifest-file>
//   snapshot restore <manifest-file> <dst-root>
//   snapshot delete  <snap-root>
//   export <manifest-file> <dst-root> --to <host:port> --to-capability <file>
//
// Options before the command: `--admin <host:port>` (default
// `localhost:7443`) and `--capability <file>` (required). A word that
// starts with `--` and is no option is refused, never passed over: a
// misspelt condition must not become an unconditional write. `--` alone
// ends the options, so a path or file may start with `--` after it.
//
// A snapshot binds every content-addressed entry of a root under another,
// at revision 1, as what it was — a volume through a fenced commit of the
// root it had — so it shares their bodies and pins them against the
// orphan sweep by the ordinary means. Its manifest describes it for
// restore and export. An export moves every body the destination lacks —
// a volume's pages and extents included — before it binds anything, so an
// interrupted export leaves unreferenced bodies, never dangling names.
//
// All three hold the orphan sweep off the namespace they bind in, from
// before they read what they will bind until after the last bind (see
// "The copy hold"), and the manifest names the snapshot's own root, which
// is what still pins the bodies when it is read.
//
// The includer's scope provides `SyscallTable`, `abi`, `admin`
// (loam_admin_wire), `admin_client`, `body_wire`, `limits`, `map_wire`,
// `manifest`, `Sha256` and `sha256`.

use super::admin as aw;
use super::admin_client as ac;
use super::manifest as mw;
use super::map_wire as mp;
use fluxor_rt::{dev_wake_self, StepReturn};

use fluxor_abi::answer;

const MAX_BODY: usize = super::body_wire::MAX_BODY;
pub const ARGV_MAX: usize = 8192;
const MAX_ARGS: usize = 24;
/// Milliseconds to wait for the argv record before answering with help.
const ARGV_WAIT_MS: u64 = 2000;
/// stdout held before it is written. A command's output past
/// `OUT_FLUSH` goes out in whole lines before the command produces more,
/// and nothing a command adds at once — a listing page at most — is
/// larger than the difference, so nothing is ever clipped.
pub const OUT_MAX: usize = 65536;
const OUT_FLUSH: usize = 32768;
const _: () = assert!(OUT_MAX - OUT_FLUSH > aw::RESPONSE_MAX / 2);
const PATH_MAX: usize = 1024;
/// What names a file's staging copy, beside it.
const STAGE_SUFFIX: &[u8; 5] = b".part";
const KIND_VOLUME: u8 = 3;
const LEASE_TTL_MS: u32 = 30_000;
/// How long a copy hold outlives its last renewal. Long enough for the
/// slowest answer between two renewals; a command that dies keeps the
/// sweep off for no longer.
const HOLD_TTL_MS: u32 = 2 * super::limits::BODY_ANSWER_MS as u32;
const _: () = assert!(HOLD_TTL_MS <= super::limits::LEASE_TTL_MAX_MS);
/// How long a volume commit waits out a flush the orphan sweep holds open.
const BEGIN_PATIENCE_MS: u64 = 10_000;
const BEGIN_RETRY_MS: u64 = 200;
const DEFAULT_ADMIN: &[u8] = b"localhost:7443";
/// The tags this applet's two dials carry on the shared `tls`.
const TAG_A: super::abi::contracts::net::net_proto::RequesterTag = 1;
const TAG_B: super::abi::contracts::net::net_proto::RequesterTag = 2;

pub const STEP_DONE: i32 = 1;

// fs
const FS_OPEN: u32 = super::abi::registry::fs::OPEN;
const FS_READ: u32 = super::abi::registry::fs::READ;
const FS_SEEK: u32 = super::abi::registry::fs::SEEK;
const FS_CLOSE: u32 = super::abi::registry::fs::CLOSE;
const FS_FSYNC: u32 = super::abi::registry::fs::FSYNC;
const FS_WRITE: u32 = super::abi::registry::fs::WRITE;
const FS_OPEN_CREATE: u32 = super::abi::registry::fs::OPEN_CREATE;
const FS_UNLINK: u32 = super::abi::registry::fs::UNLINK;
const FS_RENAME: u32 = super::abi::registry::fs::RENAME;
const TIMER_MILLIS: u32 = super::abi::registry::timer::MILLIS;
const RANDOM: u32 = super::abi::registry::kernel::RANDOM_FILL;

/// How the applet reaches the admin plane.
#[derive(Clone, Copy)]
pub enum Transport {
    /// net_proto to a client-mode `tls` clear side.
    Net { net_in: i32, net_out: i32 },
    /// In-graph links to `admin_gate`s: one `(in, out)` pair per session,
    /// the destination's second.
    Link { links: [(i32, i32); 2] },
}

const C_HELP: u8 = 1;
const C_LOOKUP: u8 = 2;
const C_LS: u8 = 3;
const C_PUT: u8 = 4;
const C_GET: u8 = 5;
const C_RM: u8 = 6;
const C_RETAIN: u8 = 30;
const C_VCREATE: u8 = 7;
const C_VDELETE: u8 = 8;
const C_VREAD: u8 = 9;
const C_SCREATE: u8 = 10;
const C_SRESTORE: u8 = 11;
const C_SDELETE: u8 = 12;
const C_EXPORT: u8 = 13;

/// The volume-bind sub-flow's stages: lease, begin, (store the root),
/// commit, release.
const VB_IDLE: u8 = 0;
const VB_LEASE: u8 = 1;
const VB_BEGIN: u8 = 2;
const VB_PUT: u8 = 3;
const VB_COMMIT: u8 = 4;
const VB_RELEASE: u8 = 5;
const VB_DELETE: u8 = 6;

#[repr(C)]
pub struct ModuleState {
    pub syscalls: *const super::SyscallTable,
    pub args_chan: i32,
    pub out_chan: i32,
    pub exit_chan: i32,
    pub transport: Transport,
    /// The clock when the first step found no argv record, and whether one
    /// did.
    pub argv_since: u64,
    pub argv_waiting: u8,
    pub started: u8,
    pub done: u8,
    pub exit_code: i32,
    pub exit_sent: u8,
    pub now_ms: u64,
    // argv
    pub argv: [u8; ARGV_MAX],
    pub argv_len: u32,
    pub args: [(u16, u16); MAX_ARGS],
    pub argc: u8,
    /// The command's own arguments start here, after the options.
    pub cmd_at: u8,
    pub admin_at: i8,
    pub cap_at: i8,
    pub to_at: i8,
    pub to_cap_at: i8,
    pub if_at: i8,
    pub type_at: i8,
    pub if_absent: u8,
    pub key_ref_at: i8,
    pub until_at: i8,
    pub hold_set: u8,
    pub hold_clear: u8,
    /// `--keep-retention`: a new name takes the entry's retention and hold.
    pub keep_retention: u8,
    // sessions
    pub clients: [ac::Client; 2],
    pub nclients: u8,
    pub reader: ac::NetReader,
    pub cap_scratch: [u8; ac::CAP_FILE_MAX],
    /// The capability file being read for the next session to open: a
    /// read that resumes across steps, with `cap_scratch`.
    pub cap_load: ac::ChainFileLoad,
    /// How many sessions the command needs; `nclients` counts the ones
    /// opened so far.
    pub want_clients: u8,
    // the command
    pub cmd: u8,
    pub st: u8,
    /// The session an answer is awaited on, +1; 0 when none is.
    pub waiting: u8,
    pub resume_at: u64,
    pub cid: u32,
    pub req: [u8; aw::REQUEST_MAX],
    pub ans: [u8; aw::RESPONSE_MAX],
    pub ans_len: u32,
    pub out: [u8; OUT_MAX],
    pub out_len: u32,
    /// Output that did not fit: the run fails rather than print less.
    pub out_over: u8,
    pub pfid: u8,
    // files
    pub file: i32,
    pub file2: i32,
    pub size: u64,
    pub off: u64,
    pub hash: super::Sha256,
    pub digest: [u8; 32],
    pub buf: [u8; MAX_BODY],
    /// `buf[..buf_len]` holds bytes read so far, or bytes staged for a
    /// write of which `buf[..wr_at]` the provider has already taken.
    pub buf_len: u32,
    pub wr_at: u32,
    /// Zeros still owed to the file after the staged bytes.
    pub zero_left: u64,
    /// Where a file creation stands: its `UNLINK` or its `OPEN_CREATE`.
    pub fc: u8,
    // a listing page held while its entries are worked through
    pub list: [u8; aw::RESPONSE_MAX],
    pub list_len: u32,
    pub list_at: u32,
    pub list_more: u8,
    pub after: [u8; PATH_MAX],
    pub after_len: u16,
    // the entry in hand
    pub key: [u8; PATH_MAX],
    pub key_len: u16,
    pub kind: u8,
    pub revision: u64,
    pub entry_digest: [u8; 32],
    /// What the entry's binding records besides its target.
    pub entry_size: u64,
    pub ctype: [u8; 128],
    pub ctype_len: u8,
    /// The entry in hand's key reference, retention and hold: what a
    /// listing answered or a manifest record stated.
    pub entry_key_ref: [u8; aw::KEY_REF_MAX],
    pub entry_key_ref_len: u8,
    pub entry_retain_until: u64,
    pub entry_hold: bool,
    // the volume-bind sub-flow
    pub vb: u8,
    pub vb_client: u8,
    pub vb_root: [u8; 64],
    pub vb_root_len: u8,
    pub vb_put_page: u8,
    pub vb_delete: u8,
    pub vb_expected: u64,
    pub vb_status: u8,
    pub vb_revision: u64,
    pub holder: [u8; aw::LEASE_HOLDER_LEN],
    pub fence: u64,
    pub begin_since: u64,
    // the copy hold
    pub hold: u8,
    pub hold_client: u8,
    pub hold_root: [u8; super::limits::MAX_ROOT],
    pub hold_root_len: u8,
    pub hold_key: [u8; super::limits::MAX_PATH],
    pub hold_key_len: u16,
    pub hold_holder: [u8; aw::LEASE_HOLDER_LEN],
    pub hold_fence: u64,
    /// When the lease in force was asked for.
    pub hold_at: u64,
    /// A renewal goes out between a request being built and it being
    /// sent, so it has its own buffer; `pend_*` is the request behind it.
    pub hold_req: [u8; aw::LEASE_REQ_MAX],
    pub pend_client: u8,
    pub pend_len: u32,
    // a plain bind in flight, kept to be sent again while a sweep has its
    // object reserved
    pub bind_client: u8,
    pub bind_len: u32,
    pub bind_since: u64,
    pub bind_again: u8,
    // map pages
    pub page: [u8; mp::MAX_PAGE_LEN],
    pub page_len: u32,
    pub leaf: [u8; mp::MAX_PAGE_LEN],
    pub leaf_len: u32,
    pub leaf_child: u64,
    pub child_i: u32,
    pub leaf_i: u32,
    // a manifest read a record at a time
    pub mf: [u8; mw::HEADER_MAX + mw::RECORD_MAX],
    pub mf_len: u32,
    pub mf_eof: u8,
    pub mf_count: u32,
    pub mf_seen: u32,
    pub mf_pass: u8,
    /// Where opening the manifest stands: `MF_CLOSED`, `MF_OPENED` (its
    /// header not yet taken), `MF_READY`.
    pub mf_stage: u8,
    pub count: u64,
    pub sent: u64,
    // a body moved during export
    pub mv: u8,
    pub mv_digest: [u8; 32],
    /// The body is a file entry larger than one answer: it moves as a
    /// streamed file, read by range and written by chunks.
    pub mv_large: u8,
    /// The root the manifest's entries are bound under at the source.
    pub mf_root: [u8; super::limits::MAX_ROOT],
    pub mf_root_len: u8,
}

unsafe fn sys(s: &ModuleState) -> &super::SyscallTable {
    &*s.syscalls
}

fn put(dst: &mut [u8], src: &[u8]) {
    let mut i = 0;
    while i < src.len() && i < dst.len() {
        dst[i] = src[i];
        i += 1;
    }
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && {
        let mut i = 0;
        while i < a.len() && a[i] == b[i] {
            i += 1;
        }
        i == a.len()
    }
}

// ── Construction ───────────────────────────────────────────────────────────

/// # Safety
/// `state_ptr` is this module's state of `state_size` bytes; `syscalls`
/// outlives the module.
pub unsafe fn module_new_impl(
    args_chan: i32,
    out_chan: i32,
    exit_chan: i32,
    transport: Transport,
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
    core::ptr::write_bytes(state_ptr, 0, state_size);
    let s = &mut *(state_ptr as *mut ModuleState);
    s.syscalls = syscalls;
    s.args_chan = args_chan;
    s.out_chan = out_chan;
    s.exit_chan = exit_chan;
    s.transport = transport;
    s.file = -1;
    s.file2 = -1;
    0
}

// ── Output ─────────────────────────────────────────────────────────────────

fn say(s: &mut ModuleState, b: &[u8]) {
    let at = s.out_len as usize;
    if b.len() > OUT_MAX - at {
        s.out_over = 1;
        return;
    }
    put(&mut s.out[at..], b);
    s.out_len += b.len() as u32;
}

fn say_u64(s: &mut ModuleState, mut v: u64) {
    let mut d = [0u8; 20];
    let mut n = 0;
    loop {
        d[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        let c = [d[n]];
        say(s, &c);
    }
}

fn say_hex(s: &mut ModuleState, b: &[u8]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    for &x in b {
        let c = [H[(x >> 4) as usize], H[(x & 15) as usize]];
        say(s, &c);
    }
}

fn say_oid(s: &mut ModuleState, d: &[u8; 32]) {
    say(s, b"sha256:");
    say_hex(s, d);
}

/// Output so far, written now as whole lines. False while the channel has
/// not taken it.
unsafe fn flush_out(s: &mut ModuleState) -> bool {
    if s.out_len == 0 {
        return true;
    }
    if s.out_chan < 0 {
        s.out_len = 0;
        return true;
    }
    let n = s.out_len as usize;
    if (sys(s).channel_write)(s.out_chan, s.out.as_ptr(), n) == n as i32 {
        s.out_len = 0;
        return true;
    }
    false
}

/// End the command with `code`, its message already said.
/// End the command. One that succeeded under a copy hold ends only once
/// the hold is shown to have lasted.
fn finish(s: &mut ModuleState, code: i32) {
    if code == 0 && s.hold == HOLD_HELD {
        s.hold = HOLD_LAST;
        return;
    }
    s.exit_code = code;
    s.done = 1;
}

fn fail(s: &mut ModuleState, why: &[u8]) {
    say(s, b"error: ");
    say(s, why);
    say(s, b"\n");
    finish(s, 1);
}

fn fail_status(s: &mut ModuleState, what: &[u8], status: u8) {
    say(s, b"error: ");
    say(s, what);
    say(s, b": ");
    say_status(s, status);
    say(s, b"\n");
    finish(s, if status == aw::STATUS_BUSY { 75 } else { 1 });
}

/// Say what an admin status means. Each branch says its own words: a
/// `match` that returned them would be a table of pointers, which a
/// module loaded where it was not linked cannot read.
fn say_status(s: &mut ModuleState, st: u8) {
    if st == aw::STATUS_OK {
        say(s, b"ok")
    } else if st == aw::STATUS_NOT_FOUND {
        say(s, b"not found")
    } else if st == aw::STATUS_BUSY {
        say(s, b"busy, try again")
    } else if st == aw::STATUS_QUOTA {
        say(s, b"quota exceeded")
    } else if st == aw::STATUS_CONFLICT {
        say(s, b"conflict: the key moved, or is not bound as asked")
    } else if st == aw::STATUS_LEASE_HELD {
        say(s, b"another writer holds the lease")
    } else if st == aw::STATUS_LEASE_LOST {
        say(s, b"the lease was lost")
    } else if st == aw::STATUS_FORBIDDEN {
        say(s, b"forbidden: no capability presented covers it")
    } else if st == aw::STATUS_EXISTS {
        say(s, b"exists")
    } else if st == aw::STATUS_RETAINED {
        say(
            s,
            b"retained: its retention or legal hold refuses this, whoever asks",
        )
    } else {
        say(s, b"refused")
    }
}

// ── argv ───────────────────────────────────────────────────────────────────

fn arg(s: &ModuleState, i: usize) -> &[u8] {
    let (a, b) = s.args[i];
    &s.argv[a as usize..b as usize]
}

/// The command's `i`th argument.
fn carg(s: &ModuleState, i: usize) -> Option<&[u8]> {
    let at = s.cmd_at as usize + i;
    if at < s.argc as usize {
        Some(arg(s, at))
    } else {
        None
    }
}

fn opt(s: &ModuleState, at: i8) -> Option<&[u8]> {
    if at < 0 {
        None
    } else {
        Some(arg(s, at as usize))
    }
}

/// Split the argv record and take the options, wherever they stand.
/// False with the reason said when the record is not a command line.
fn parse(s: &mut ModuleState) -> bool {
    let n = s.argv_len as usize;
    let mut argc = 0usize;
    let mut start = 0usize;
    let mut i = 0;
    while i <= n {
        if i == n || s.argv[i] == 0 {
            if i > start || i < n {
                if argc == MAX_ARGS {
                    fail(s, b"too many arguments");
                    return false;
                }
                s.args[argc] = (start as u16, i as u16);
                argc += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    s.argc = argc as u8;
    s.admin_at = -1;
    s.cap_at = -1;
    s.to_at = -1;
    s.to_cap_at = -1;
    s.if_at = -1;
    s.type_at = -1;
    s.key_ref_at = -1;
    s.until_at = -1;
    s.hold_set = 0;
    s.hold_clear = 0;
    s.keep_retention = 0;
    // Options are taken out; what is left, in order, is the command.
    let mut kept = [(0u16, 0u16); MAX_ARGS];
    let mut nk = 0;
    let mut k = 0;
    while k < argc {
        let a = s.args[k];
        let word = &s.argv[a.0 as usize..a.1 as usize];
        if eq(word, b"--") {
            k += 1;
            while k < argc {
                kept[nk] = s.args[k];
                nk += 1;
                k += 1;
            }
            break;
        }
        let slot: Option<*mut i8> = if eq(word, b"--admin") {
            Some(&mut s.admin_at)
        } else if eq(word, b"--capability") {
            Some(&mut s.cap_at)
        } else if eq(word, b"--to") {
            Some(&mut s.to_at)
        } else if eq(word, b"--to-capability") {
            Some(&mut s.to_cap_at)
        } else if eq(word, b"--if") {
            Some(&mut s.if_at)
        } else if eq(word, b"--type") {
            Some(&mut s.type_at)
        } else if eq(word, b"--key-ref") {
            Some(&mut s.key_ref_at)
        } else if eq(word, b"--retain-until") {
            Some(&mut s.until_at)
        } else {
            None
        };
        if eq(word, b"--if-absent") {
            s.if_absent = 1;
            k += 1;
            continue;
        }
        if eq(word, b"--hold") {
            s.hold_set = 1;
            k += 1;
            continue;
        }
        if eq(word, b"--keep-retention") {
            s.keep_retention = 1;
            k += 1;
            continue;
        }
        if eq(word, b"--no-hold") {
            s.hold_clear = 1;
            k += 1;
            continue;
        }
        match slot {
            Some(p) => {
                if k + 1 >= argc {
                    fail(s, b"an option is missing its value");
                    return false;
                }
                // The value's index in the final table is assigned below.
                unsafe { *p = -2 - (k + 1) as i8 };
                k += 2;
            }
            None => {
                if word.len() > 2 && word[0] == b'-' && word[1] == b'-' {
                    fail(s, b"unknown option (see `loam help`)");
                    return false;
                }
                kept[nk] = a;
                nk += 1;
                k += 1;
            }
        }
    }
    // Options' values go after the command's arguments in the table.
    let mut table = [(0u16, 0u16); MAX_ARGS];
    put_args(&mut table, &kept[..nk]);
    let mut at = nk;
    for p in [
        &mut s.admin_at,
        &mut s.cap_at,
        &mut s.to_at,
        &mut s.to_cap_at,
        &mut s.if_at,
        &mut s.type_at,
        &mut s.key_ref_at,
        &mut s.until_at,
    ] {
        if *p <= -2 {
            let src = (-2 - *p) as usize;
            table[at] = s.args[src];
            *p = at as i8;
            at += 1;
        }
    }
    s.args = table;
    s.argc = nk as u8;
    s.cmd_at = 0;
    true
}

fn put_args(dst: &mut [(u16, u16)], src: &[(u16, u16)]) {
    let mut i = 0;
    while i < src.len() {
        dst[i] = src[i];
        i += 1;
    }
}

/// `(a / b, a % b)` for `b` > 0, by shift and subtract: a division by a
/// value known only at run time links a panic path a module cannot carry.
fn divmod(a: u64, b: u64) -> (u64, u64) {
    if b == 0 {
        return (0, a);
    }
    let mut q = 0u64;
    let mut r = 0u64;
    let mut i = 64;
    while i > 0 {
        i -= 1;
        r = (r << 1) | ((a >> i) & 1);
        if r >= b {
            r -= b;
            q |= 1 << i;
        }
    }
    (q, r)
}

fn parse_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 19 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u64;
    }
    Some(v)
}

fn help(s: &mut ModuleState) {
    say(
        s,
        b"loam - the operator's admin applet\n\
          usage: loam [--admin <host:port>] --capability <file> <command> ...\n\
          \x20 lookup  <root> <path>\n\
          \x20 ls      <root> [prefix]\n\
          \x20 put     <root> <path> <file> [--if-absent | --if <object-id>] [--type <content-type>]\n\
          \x20         [--key-ref <name>] [--retain-until <ms>] [--hold]\n\
          \x20 retain  <root> <path> [--retain-until <ms>] [--hold | --no-hold]\n\
          \x20 get     <root> <path> <file>\n\
          \x20 rm      <root> <path> [--if <object-id>]\n\
          \x20 volume create <root> <path> <size> <extent-size>\n\
          \x20 volume delete <root> <path>\n\
          \x20 volume read   <root> <path> <offset> <length> <file>\n\
          \x20 snapshot create  <src-root> <snap-root> <manifest-file>\n\
          \x20 snapshot restore <manifest-file> <dst-root> [--keep-retention]\n\
          \x20 snapshot delete  <snap-root>\n\
          \x20 export <manifest-file> <dst-root> --to <host:port> --to-capability <file>\n\
          \x20        [--keep-retention]\n\
          A word starting with -- is an option; -- alone ends the options.\n\
          The capability file holds one fxcap1. chain per line, presented\n\
          to the node before anything else.\n",
    );
}

// ── Files ──────────────────────────────────────────────────────────────────
//
// No `fs` call waits on the device, so each helper here is one step of a
// file operation, its progress held in the state: `Pending` means ask
// again on a later step (the device moves only between steps), and the
// caller returns with its stage unchanged so the next step resumes it.

/// One step of a file operation.
enum Io {
    Done,
    /// Not answered yet: resume on a later step.
    Pending,
    Failed,
}

/// One step of an operation that yields a descriptor.
enum FilePoll {
    Ready(i32),
    Pending,
    Failed,
}

/// One step of a read into `buf`.
enum Fill {
    /// `buf[..n]` holds what was asked for, or less only at the end of
    /// the file.
    Done(usize),
    Pending,
    Failed,
}

/// True when `rc` is not an answer yet. Neither is ever a failure, an
/// end of data or an absence.
const fn pending(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

/// `op` on `path`. Every ask of one operation frames the same bytes, so
/// a re-asked `IN_PROGRESS` is the byte-identical request.
unsafe fn path_call(s: &ModuleState, op: u32, path: &[u8]) -> i32 {
    let mut p = [0u8; PATH_MAX];
    if path.len() > PATH_MAX {
        return -22;
    }
    put(&mut p, path);
    (sys(s).provider_call)(-1, op, p.as_mut_ptr(), path.len(), core::ptr::null_mut(), 0)
}

unsafe fn fs_open(s: &ModuleState, path: &[u8]) -> FilePoll {
    let open_file = path_call(s, FS_OPEN, path);
    if pending(open_file) {
        FilePoll::Pending
    } else if open_file < 0 {
        FilePoll::Failed
    } else {
        FilePoll::Ready(open_file)
    }
}

const FC_UNLINK: u8 = 0;
const FC_CREATE: u8 = 1;

/// `path`'s staging copy, or nothing when the name would be too long.
fn staged<'a>(p: &'a mut [u8; PATH_MAX], path: &[u8]) -> Option<&'a [u8]> {
    let n = path.len() + STAGE_SUFFIX.len();
    if path.is_empty() || n > PATH_MAX {
        return None;
    }
    put(p, path);
    put(&mut p[path.len()..], STAGE_SUFFIX);
    Some(&p[..n])
}

/// A new, empty staging copy for the file at `path`: one an earlier run
/// left is unlinked, then the copy is created. Both may be undecided for
/// some steps; `fc` holds which is being asked. `path` itself is not
/// touched until `fs_publish`.
unsafe fn fs_create(s: &mut ModuleState, path: &[u8]) -> FilePoll {
    let mut p = [0u8; PATH_MAX];
    let Some(path) = staged(&mut p, path) else {
        return FilePoll::Failed;
    };
    if s.fc == FC_UNLINK {
        let rc = path_call(s, FS_UNLINK, path);
        if pending(rc) {
            return FilePoll::Pending;
        }
        // Removed, absent or not removable: the creation decides.
        s.fc = FC_CREATE;
    }
    let open_file = path_call(s, FS_OPEN_CREATE, path);
    if pending(open_file) {
        return FilePoll::Pending;
    }
    s.fc = FC_UNLINK;
    if open_file < 0 {
        FilePoll::Failed
    } else {
        FilePoll::Ready(open_file)
    }
}

/// Remove the staging copy of `path`; `Pending` until the provider has
/// decided. Whether it was removed is not asked: the caller is failing
/// either way.
unsafe fn fs_discard(s: &ModuleState, path: &[u8]) -> Io {
    let mut p = [0u8; PATH_MAX];
    let Some(path) = staged(&mut p, path) else {
        return Io::Done;
    };
    if pending(path_call(s, FS_UNLINK, path)) {
        Io::Pending
    } else {
        Io::Done
    }
}

/// `CLOSE` never waits and always releases the descriptor; anything that
/// must be durable is fenced before it.
unsafe fn fs_close(s: &mut ModuleState) {
    if s.file >= 0 {
        let open_file = s.file;
        let _ = (sys(s).provider_call)(
            open_file,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.file = -1;
    }
}

unsafe fn fs_close2(s: &mut ModuleState) {
    if s.file2 >= 0 {
        let open_file = s.file2;
        let _ = (sys(s).provider_call)(
            open_file,
            FS_CLOSE,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        s.file2 = -1;
    }
}

/// Fence `open_file`'s bytes: `Done` once the provider answers that they are
/// durable.
unsafe fn fs_fsync(s: &ModuleState, open_file: i32) -> Io {
    let rc = (sys(s).provider_call)(
        open_file,
        FS_FSYNC,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
    if pending(rc) {
        Io::Pending
    } else if rc < 0 {
        Io::Failed
    } else {
        Io::Done
    }
}

/// Rename the staging copy of `path`, fenced and closed, onto it: `Done`
/// once the provider answers that a later mount finds the whole file by
/// its name, so no fence of the name follows.
///
/// The argument is framed from the same held path on every ask, so an
/// undecided rename is re-asked byte-identically. A provider without
/// `RENAME` answers a failure, and the command fails with the
/// destination as it was rather than write it in place.
unsafe fn fs_publish(s: &ModuleState, path: &[u8]) -> Io {
    let mut p = [0u8; PATH_MAX];
    let Some(from) = staged(&mut p, path) else {
        return Io::Failed;
    };
    // `[src_len:u16][src][dst_len:u16][dst]`
    let mut arg = [0u8; 2 + PATH_MAX + 2 + PATH_MAX];
    put(&mut arg, &(from.len() as u16).to_le_bytes());
    put(&mut arg[2..], from);
    let at = 2 + from.len();
    put(&mut arg[at..], &(path.len() as u16).to_le_bytes());
    put(&mut arg[at + 2..], path);
    let rc = (sys(s).provider_call)(
        -1,
        FS_RENAME,
        arg.as_mut_ptr(),
        at + 2 + path.len(),
        core::ptr::null_mut(),
        0,
    );
    if pending(rc) {
        Io::Pending
    } else if rc < 0 {
        Io::Failed
    } else {
        Io::Done
    }
}

/// Fill `buf` from `open_file` up to `n` bytes, on from the `buf_len` already
/// read. Reads while bytes keep moving; a read not answered yet resumes
/// on a later step, and only a read answering 0 is the end of the file.
/// The caller sets `buf_len` to 0 once it has taken what was read.
unsafe fn fs_fill(s: &mut ModuleState, n: usize) -> Fill {
    let open_file = s.file;
    let n = n.min(MAX_BODY);
    loop {
        let got = (s.buf_len as usize).min(n);
        if got == n {
            return Fill::Done(got);
        }
        let rc = (sys(s).provider_call)(
            open_file,
            FS_READ,
            core::ptr::null_mut(),
            0,
            s.buf.as_mut_ptr().add(got),
            n - got,
        );
        if pending(rc) {
            return Fill::Pending;
        }
        if rc < 0 {
            return Fill::Failed;
        }
        if rc == 0 {
            return Fill::Done(got);
        }
        s.buf_len = (got + (rc as usize).min(n - got)) as u32;
    }
}

/// Stage `b` in `buf` to be written by `fs_drain`.
fn stage(s: &mut ModuleState, b: &[u8]) {
    let n = b.len().min(MAX_BODY);
    put(&mut s.buf, b);
    s.buf_len = n as u32;
    s.wr_at = 0;
}

/// Offer `open_file` the staged bytes, then the `zero_left` zeros owed after
/// them. A short count advances by what the provider took and the rest
/// is offered again; once it answers that it can take none now, the
/// rest waits for a later step.
unsafe fn fs_drain(s: &mut ModuleState, open_file: i32) -> Io {
    loop {
        if s.wr_at >= s.buf_len {
            if s.zero_left == 0 {
                s.buf_len = 0;
                s.wr_at = 0;
                return Io::Done;
            }
            let n = if s.zero_left < MAX_BODY as u64 {
                s.zero_left as usize
            } else {
                MAX_BODY
            };
            let mut i = 0;
            while i < n && i < s.buf.len() {
                s.buf[i] = 0;
                i += 1;
            }
            s.buf_len = n as u32;
            s.wr_at = 0;
            s.zero_left -= n as u64;
        }
        let Some(b) = s.buf.get(s.wr_at as usize..s.buf_len as usize) else {
            return Io::Failed;
        };
        let len = b.len();
        let rc = (sys(s).provider_call)(
            open_file,
            FS_WRITE,
            core::ptr::null_mut(),
            0,
            b.as_ptr() as *mut u8,
            len,
        );
        if pending(rc) {
            return Io::Pending;
        }
        if rc <= 0 {
            return Io::Failed;
        }
        s.wr_at += (rc as usize).min(len) as u32;
    }
}

// ── Sessions and requests ──────────────────────────────────────────────────

/// Open session `k` to `authority` with the chains in `cap_file`, one
/// step of reading the file per call: `Pending` while it is not read.
unsafe fn open_session(
    s: &mut ModuleState,
    k: usize,
    authority: &[u8],
    cap_file: &[u8],
    tag: super::abi::contracts::net::net_proto::RequesterTag,
) -> Io {
    let now = s.now_ms;
    let sysp: &super::SyscallTable = &*s.syscalls;
    let mut path = [0u8; PATH_MAX];
    if cap_file.len() > PATH_MAX {
        fail(s, b"the capability file's path is too long");
        return Io::Failed;
    }
    put(&mut path, cap_file);
    let scratch: &mut [u8; ac::CAP_FILE_MAX] = &mut *(&mut s.cap_scratch as *mut _);
    let ld: &mut ac::ChainFileLoad = &mut *(&mut s.cap_load as *mut _);
    match ac::load_chain_file(
        &mut s.clients[k],
        sysp,
        &path[..cap_file.len()],
        scratch,
        ld,
    ) {
        ac::LoadPoll::Loaded => {}
        ac::LoadPoll::Pending => return Io::Pending,
        ac::LoadPoll::Failed(why) => {
            // One call per arm: a match yielding the message would lower
            // to a table of absolute pointers.
            match why {
                ac::LOAD_UNOPENABLE => fail(s, b"the capability file cannot be opened"),
                ac::LOAD_TOO_LARGE => {
                    fail(s, b"the capability file is larger than MAX_CHAINS chains")
                }
                ac::LOAD_BAD_LINE => fail(
                    s,
                    b"the capability file holds a line that is not a chain, or too many",
                ),
                ac::LOAD_EMPTY => fail(s, b"the capability file holds no chain"),
                _ => fail(s, b"the capability file cannot be read"),
            }
            return Io::Failed;
        }
    }
    match s.transport {
        Transport::Net { net_in, net_out } => {
            if !ac::init_net(&mut s.clients[k], net_in, net_out, tag, authority, now) {
                fail(s, b"the authority is too long");
                return Io::Failed;
            }
            ac::share_transport(&mut s.clients[k]);
        }
        Transport::Link { links } => {
            let (link_in, link_out) = links[k];
            ac::init_link(&mut s.clients[k], link_in, link_out, tag as u32, now);
        }
    }
    Io::Done
}

/// Send the `n`-byte request in `req` on session `k` and await its answer.
/// Send the request in `req[..n]` on session `k`, behind a renewal of the
/// copy hold when one is due.
unsafe fn ask(s: &mut ModuleState, k: usize, n: usize) {
    if s.hold == HOLD_HELD && s.now_ms - s.hold_at >= u64::from(HOLD_TTL_MS / 3) {
        s.pend_client = k as u8;
        s.pend_len = n as u32;
        s.hold = HOLD_RENEW;
        return hold_renew(s);
    }
    ask_now(s, k, n)
}

unsafe fn ask_now(s: &mut ModuleState, k: usize, n: usize) {
    let req: &[u8] = &*(&s.req[..n] as *const [u8]);
    send(s, k, req)
}

unsafe fn send(s: &mut ModuleState, k: usize, req: &[u8]) {
    let sysp: &super::SyscallTable = &*s.syscalls;
    if !ac::send(&mut s.clients[k], sysp, req) {
        fail(s, b"the session could not take a request");
        return;
    }
    s.waiting = k as u8 + 1;
}

fn next_cid(s: &mut ModuleState) -> u32 {
    s.cid = s.cid.wrapping_add(1);
    s.cid
}

/// The answer in hand.
fn answer(s: &ModuleState) -> &'static [u8] {
    unsafe { &*(&s.ans[..s.ans_len as usize] as *const [u8]) }
}

/// Fresh random bytes; false when the platform has none. A holder and a
/// volume id must be distinct from every other, so there is no stand-in.
unsafe fn random(s: &ModuleState, out: &mut [u8]) -> bool {
    (sys(s).provider_call)(
        -1,
        RANDOM,
        core::ptr::null_mut(),
        0,
        out.as_mut_ptr(),
        out.len(),
    ) >= 0
}

fn digest_of(oid: &[u8]) -> Option<[u8; 32]> {
    if oid.len() != 71 || !eq(&oid[..7], b"sha256:") {
        return None;
    }
    let mut d = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let h = nib(oid[7 + 2 * i])?;
        let l = nib(oid[8 + 2 * i])?;
        d[i] = (h << 4) | l;
        i += 1;
    }
    Some(d)
}

fn nib(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn oid_of(d: &[u8; 32]) -> [u8; 71] {
    let mut o = [0u8; 71];
    put(&mut o[..7], b"sha256:");
    super::body_wire::hex_lower_into(d, &mut o[7..]);
    o
}

// ── The step ───────────────────────────────────────────────────────────────

/// # Safety
/// `state_ptr` is this module's state, built by `module_new_impl`.
pub unsafe fn module_step_impl(state_ptr: *mut u8) -> StepReturn {
    if state_ptr.is_null() {
        return StepReturn::Done;
    }
    let s = &mut *(state_ptr as *mut ModuleState);
    if s.syscalls.is_null() {
        return StepReturn::Done;
    }
    let mut b = [0u8; 8];
    (sys(s).provider_call)(
        -1,
        TIMER_MILLIS,
        b.as_mut_ptr(),
        8,
        core::ptr::null_mut(),
        0,
    );
    s.now_ms = u64::from_le_bytes(b);
    let mark = progress_mark(s);
    let rc = step_body(s);
    if matches!(rc, StepReturn::Continue) {
        arm_wake(s, mark);
    }
    rc
}

/// Folds every piece of state a step can move: two equal marks around a
/// step mean it changed nothing.
fn progress_mark(s: &ModuleState) -> u64 {
    let mut m = super::wake::Mark::new();
    m.all(&[
        u64::from(s.started)
            | u64::from(s.done) << 8
            | u64::from(s.exit_sent) << 16
            | u64::from(s.nclients) << 24
            | u64::from(s.argv_waiting) << 32
            | u64::from(s.out_over) << 40
            | u64::from(s.st) << 48
            | u64::from(s.waiting) << 56,
        u64::from(s.vb)
            | u64::from(s.hold) << 8
            | u64::from(s.mv) << 16
            | u64::from(s.mf_pass) << 24
            | u64::from(s.mf_stage) << 32
            | u64::from(s.bind_again) << 40
            | u64::from(s.fc) << 48,
        u64::from(s.cid),
        s.cap_load.progress(),
        u64::from(s.out_len) | u64::from(s.ans_len) << 32,
        u64::from(s.buf_len) | u64::from(s.wr_at) << 32,
        u64::from(s.list_at) | u64::from(s.list_len) << 32,
        u64::from(s.pend_len) | u64::from(s.bind_len) << 32,
        u64::from(s.child_i) | u64::from(s.leaf_i) << 32,
        u64::from(s.mf_len) | u64::from(s.mf_seen) << 32,
        s.off,
        s.zero_left,
        s.count,
        s.sent,
        s.resume_at,
        u64::from(s.file as u32) | u64::from(s.file2 as u32) << 32,
    ]);
    m.all(&super::admin_client::progress(&s.clients[0]));
    m.all(&super::admin_client::progress(&s.clients[1]));
    m.get()
}

/// Step again while the step moved anything; otherwise wait for the
/// earliest deadline the command has: the argv wait, a retry, a session's
/// setup. The rest waits on the args, the transport and the `fs` provider.
unsafe fn arm_wake(s: &ModuleState, mark: u64) {
    let sys = &*s.syscalls;
    if progress_mark(s) != mark {
        dev_wake_self(sys);
        return;
    }
    let t = s.now_ms;
    let mut at = u64::MAX;
    if s.started == 0 && s.argv_waiting != 0 {
        at = at.min(s.argv_since.saturating_add(ARGV_WAIT_MS));
    }
    if s.resume_at > t {
        at = at.min(s.resume_at);
    }
    let mut k = 0;
    while k < s.nclients as usize {
        if let Some(d) = super::admin_client::deadline_ms(&s.clients[k]) {
            at = at.min(d);
        }
        k += 1;
    }
    if at != u64::MAX && at > t {
        let mut w = super::wake::Wake::new(super::wake::now_ms(sys));
        w.within((at - t).min(u64::from(u32::MAX)) as u32);
        w.arm(sys);
    }
}

unsafe fn step_body(s: &mut ModuleState) -> StepReturn {
    if s.done != 0 {
        if !flush_out(s) {
            return StepReturn::Continue;
        }
        if s.exit_sent == 0 {
            close_all(s);
            if s.out_over != 0 && s.exit_code == 0 {
                s.exit_code = 1;
            }
            if s.exit_chan >= 0 {
                let code = s.exit_code.to_le_bytes();
                if (sys(s).channel_write)(s.exit_chan, code.as_ptr(), 4) != 4 {
                    return StepReturn::Continue;
                }
            }
            s.exit_sent = 1;
        }
        return StepReturn::Done;
    }
    if s.started == 0 {
        if !start(s) {
            return StepReturn::Continue;
        }
        s.started = 1;
        if s.done != 0 {
            return StepReturn::Continue;
        }
    }
    if s.nclients < s.want_clients {
        open_sessions(s);
        if s.nclients < s.want_clients || s.done != 0 {
            return StepReturn::Continue;
        }
    }
    drive(s);
    if s.out_len as usize > OUT_FLUSH {
        let _ = flush_out(s);
    }
    StepReturn::Continue
}

unsafe fn close_all(s: &mut ModuleState) {
    fs_close(s);
    fs_close2(s);
    let sysp: &super::SyscallTable = &*s.syscalls;
    let mut k = 0;
    while k < s.nclients as usize {
        if ac::is_ready(&s.clients[k]) {
            ac::close(&mut s.clients[k], sysp);
        }
        k += 1;
    }
}

/// Take the argv record and choose the command; its sessions open after,
/// in `open_sessions`. False while the record has not arrived.
unsafe fn start(s: &mut ModuleState) -> bool {
    let n = if s.args_chan >= 0 {
        (sys(s).channel_read)(s.args_chan, s.argv.as_mut_ptr(), ARGV_MAX)
    } else {
        0
    };
    if n <= 0 {
        if s.argv_waiting == 0 {
            s.argv_waiting = 1;
            s.argv_since = s.now_ms;
        }
        if s.now_ms.saturating_sub(s.argv_since) < ARGV_WAIT_MS {
            return false;
        }
        help(s);
        finish(s, 2);
        return true;
    }
    s.argv_len = n as u32;
    if !parse(s) {
        return true;
    }
    let Some(c0) = carg(s, 0) else {
        help(s);
        finish(s, 2);
        return true;
    };
    let c1 = carg(s, 1).unwrap_or(&[]);
    let (cmd, skip) = if eq(c0, b"help") {
        (C_HELP, 1)
    } else if eq(c0, b"lookup") {
        (C_LOOKUP, 1)
    } else if eq(c0, b"ls") {
        (C_LS, 1)
    } else if eq(c0, b"put") {
        (C_PUT, 1)
    } else if eq(c0, b"get") {
        (C_GET, 1)
    } else if eq(c0, b"rm") {
        (C_RM, 1)
    } else if eq(c0, b"retain") {
        (C_RETAIN, 1)
    } else if eq(c0, b"volume") && eq(c1, b"create") {
        (C_VCREATE, 2)
    } else if eq(c0, b"volume") && eq(c1, b"delete") {
        (C_VDELETE, 2)
    } else if eq(c0, b"volume") && eq(c1, b"read") {
        (C_VREAD, 2)
    } else if eq(c0, b"snapshot") && eq(c1, b"create") {
        (C_SCREATE, 2)
    } else if eq(c0, b"snapshot") && eq(c1, b"restore") {
        (C_SRESTORE, 2)
    } else if eq(c0, b"snapshot") && eq(c1, b"delete") {
        (C_SDELETE, 2)
    } else if eq(c0, b"export") {
        (C_EXPORT, 1)
    } else {
        say(s, b"error: unknown command\n");
        help(s);
        finish(s, 2);
        return true;
    };
    s.cmd = cmd;
    s.cmd_at += skip;
    if cmd == C_HELP {
        help(s);
        finish(s, 0);
        return true;
    }
    let need = match cmd {
        C_LOOKUP | C_RM | C_RETAIN | C_VDELETE | C_SRESTORE => 2,
        C_LS | C_SDELETE => 1,
        C_PUT | C_GET | C_SCREATE => 3,
        C_VCREATE => 4,
        C_VREAD => 5,
        C_EXPORT => 2,
        _ => 0,
    };
    let have = s.argc as usize - s.cmd_at as usize;
    if have < need {
        fail(s, b"missing arguments (see `loam help`)");
        return true;
    }
    if have > need + (cmd == C_LS) as usize {
        fail(s, b"too many arguments (see `loam help`)");
        return true;
    }
    if opt(s, s.cap_at).is_none() {
        fail(s, b"--capability <file> is required");
        return true;
    }
    s.want_clients = if cmd == C_EXPORT { 2 } else { 1 };
    true
}

/// Open the command's sessions in turn, each once its capability file is
/// read; the file may take some steps. Called each step until
/// `nclients` reaches `want_clients` or the command has failed.
unsafe fn open_sessions(s: &mut ModuleState) {
    if s.nclients == 0 {
        let Some(cap) = opt(s, s.cap_at) else {
            return fail(s, b"--capability <file> is required");
        };
        let mut capb = [0u8; PATH_MAX];
        let cl = cap.len().min(PATH_MAX);
        put(&mut capb, cap);
        let admin = opt(s, s.admin_at).unwrap_or(DEFAULT_ADMIN);
        let mut adminb = [0u8; ac::AUTHORITY_MAX];
        let al = admin.len().min(ac::AUTHORITY_MAX);
        put(&mut adminb, admin);
        match open_session(s, 0, &adminb[..al], &capb[..cl], TAG_A) {
            Io::Done => s.nclients = 1,
            Io::Pending | Io::Failed => return,
        }
    }
    if s.nclients == 1 && s.want_clients == 2 {
        let (Some(to), Some(tocap)) = (opt(s, s.to_at), opt(s, s.to_cap_at)) else {
            return fail(
                s,
                b"export needs --to <host:port> and --to-capability <file>",
            );
        };
        let mut tob = [0u8; ac::AUTHORITY_MAX];
        let tl = to.len().min(ac::AUTHORITY_MAX);
        put(&mut tob, to);
        let mut tcb = [0u8; PATH_MAX];
        let tcl = tocap.len().min(PATH_MAX);
        put(&mut tcb, tocap);
        if let Io::Done = open_session(s, 1, &tob[..tl], &tcb[..tcl], TAG_B) {
            s.nclients = 2;
        }
    }
}

/// Move the sessions, deliver an answer, or advance the command.
unsafe fn drive(s: &mut ModuleState) {
    let sysp: &super::SyscallTable = &*s.syscalls;
    // The shared transport, read once and handed to every session.
    if let Transport::Net { net_in, .. } = s.transport {
        for _ in 0..16 {
            let mut room = true;
            let mut k = 0;
            while k < s.nclients as usize {
                room &= ac::has_room(&s.clients[k]);
                k += 1;
            }
            if !room {
                break;
            }
            let reader: &mut ac::NetReader = &mut *(&mut s.reader as *mut _);
            match ac::read_frame(reader, sysp, net_in) {
                ac::Frame::Whole(ty, p) => {
                    let n = s.nclients as usize;
                    ac::feed_all(&mut s.clients[..n], sysp, ty, p);
                }
                ac::Frame::None => break,
                ac::Frame::Broken => {
                    fail(s, b"the transport sent a frame no session can be");
                    return;
                }
            }
        }
    }
    let mut k = 0;
    while k < s.nclients as usize {
        ac::poll(&mut s.clients[k], sysp, s.now_ms);
        if ac::has_failed(&s.clients[k]) {
            session_failed(s, k);
            return;
        }
        k += 1;
    }
    let mut k = 0;
    while k < s.nclients as usize {
        if !ac::is_ready(&s.clients[k]) {
            return;
        }
        k += 1;
    }
    if s.waiting != 0 {
        let k = s.waiting as usize - 1;
        let Some(a) = ac::recv(&mut s.clients[k]) else {
            return;
        };
        let n = a.len();
        if n > aw::RESPONSE_MAX {
            fail(s, b"an answer larger than any the wire carries");
            return;
        }
        let src: &[u8] = &*(a as *const [u8]);
        put(&mut s.ans, src);
        s.ans_len = n as u32;
        ac::take(&mut s.clients[k]);
        s.waiting = 0;
        advance(s, true);
        return;
    }
    if s.resume_at != 0 && s.now_ms < s.resume_at {
        return;
    }
    s.resume_at = 0;
    if s.out_len as usize > OUT_FLUSH && !flush_out(s) {
        return;
    }
    advance(s, false);
}

fn session_failed(s: &mut ModuleState, k: usize) {
    let c = &s.clients[k];
    let (why, refusal) = (c.why, c.refusal);
    say(s, b"error: ");
    if k == 1 {
        say(s, b"the destination: ");
    }
    if why == ac::WHY_TRANSPORT {
        say(s, b"the connection could not be made, or closed");
    } else if why == ac::WHY_REFUSED {
        say(s, b"a capability was refused (reason ");
    } else if why == ac::WHY_UNAUTHENTICATED {
        say(s, b"the node saw no client certificate");
    } else if why == ac::WHY_GRANTS_FULL {
        say(s, b"the session holds as many capabilities as it may");
    } else if why == ac::WHY_TIMEOUT {
        say(s, b"the connection or the presentation timed out");
    } else {
        say(s, b"the node sent something no answer can be");
    }
    if why == ac::WHY_REFUSED {
        say_u64(s, refusal as u64);
        say(s, b")");
    }
    say(s, b"\n");
    finish(s, 1);
}

/// Advance the command: `answered` when an answer to its last request is
/// in `ans`.
unsafe fn advance(s: &mut ModuleState, answered: bool) {
    if s.hold != HOLD_NONE && s.hold != HOLD_HELD {
        return hold_step(s, answered);
    }
    if s.bind_again != 0 {
        s.bind_again = 0;
        let (k, n) = (s.bind_client as usize, s.bind_len as usize);
        return ask(s, k, n);
    }
    if answered && s.bind_len != 0 {
        // The orphan sweep has the object reserved, which ends shortly.
        if bind_status(s, true) == aw::STATUS_BUSY && s.now_ms - s.bind_since < BEGIN_PATIENCE_MS {
            s.bind_again = 1;
            s.resume_at = s.now_ms + BEGIN_RETRY_MS;
            return;
        }
        s.bind_len = 0;
    }
    if s.vb != VB_IDLE {
        vb_step(s, answered);
        if s.vb != VB_IDLE || s.done != 0 {
            return;
        }
        // The sub-flow ended: its caller resumes, with no answer of its own.
        return command(s, false);
    }
    if s.mv != 0 {
        mv_step(s, answered);
        if s.mv != 0 || s.done != 0 {
            return;
        }
        return command(s, false);
    }
    command(s, answered)
}

unsafe fn command(s: &mut ModuleState, answered: bool) {
    match s.cmd {
        C_LOOKUP => cmd_lookup(s, answered),
        C_LS => cmd_ls(s, answered),
        C_PUT => cmd_put(s, answered),
        C_GET => cmd_get(s, answered),
        C_RM => cmd_rm(s, answered),
        C_RETAIN => cmd_retain(s, answered),
        C_VCREATE => cmd_vcreate(s, answered),
        C_VDELETE => cmd_vdelete(s, answered),
        C_VREAD => cmd_vread(s, answered),
        C_SCREATE => cmd_screate(s, answered),
        C_SRESTORE => cmd_srestore(s, answered),
        C_SDELETE => cmd_sdelete(s, answered),
        C_EXPORT => cmd_export(s, answered),
        _ => finish(s, 2),
    }
}

/// The root and path the command names first.
fn key_args(s: &ModuleState) -> (&'static [u8], &'static [u8]) {
    let r = carg(s, 0).unwrap_or(&[]);
    let p = carg(s, 1).unwrap_or(&[]);
    unsafe { (&*(r as *const [u8]), &*(p as *const [u8])) }
}

unsafe fn send_lookup(s: &mut ModuleState, k: usize, root: &[u8], path: &[u8]) {
    let cid = next_cid(s);
    match aw::encode_admin_lookup(&mut s.req, cid, root, path) {
        Ok(n) => ask(s, k, n),
        Err(_) => fail(s, b"the key is not one the wire carries"),
    }
}

unsafe fn send_get_body(s: &mut ModuleState, k: usize, d: &[u8; 32]) {
    let cid = next_cid(s);
    match aw::encode_admin_get_body(&mut s.req, cid, d) {
        Ok(n) => ask(s, k, n),
        Err(_) => fail(s, b"a body request could not be encoded"),
    }
}

/// A binding a lookup found: revision, kind, object id and its length,
/// size.
type Found = (u64, u8, [u8; 96], usize, u64);

/// The binding a lookup answered, or `None` with the command ended
/// unless the key was simply unbound (`Some(None)`).
fn lookup_answer(s: &mut ModuleState) -> Option<Option<Found>> {
    match aw::decode_admin_lookup_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, Some(b))) => {
            let mut oid = [0u8; 96];
            put(&mut oid, b.object_id);
            Some(Some((b.revision, b.kind, oid, b.object_id.len(), b.size)))
        }
        Ok((_, aw::STATUS_NOT_FOUND, _)) => Some(None),
        Ok((_, st, _)) => {
            fail_status(s, b"lookup", st);
            None
        }
        Err(_) => {
            fail(s, b"the node's answer does not decode");
            None
        }
    }
}

// ── lookup, ls, rm ─────────────────────────────────────────────────────────

unsafe fn cmd_lookup(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    if !answered {
        return send_lookup(s, 0, root, path);
    }
    match aw::decode_admin_lookup_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, Some(b))) => {
            say(s, b"revision ");
            say_u64(s, b.revision);
            say(s, b"\nkind ");
            say_u64(s, b.kind as u64);
            say(s, b"\nobject ");
            say(s, b.object_id);
            say(s, b"\nsize ");
            say_u64(s, b.size);
            say(s, b"\ntype ");
            say(s, b.content_type);
            say(s, b"\nstamp_ms ");
            say_u64(s, b.stamp_ms);
            say(s, b"\nkey_ref ");
            say(s, b.policy.key_ref);
            say(s, b"\nretain_until_ms ");
            say_u64(s, b.policy.retain_until_ms);
            say(s, b"\nlegal_hold ");
            say_u64(s, b.policy.hold as u64);
            say(s, b"\n");
            finish(s, 0);
        }
        Ok((_, st, _)) => fail_status(s, b"lookup", st),
        Err(_) => fail(s, b"the node's answer does not decode"),
    }
}

/// Ask for the next listing page of `root` under `prefix`.
unsafe fn send_list(s: &mut ModuleState, k: usize, root: &[u8], prefix: &[u8]) {
    let cid = next_cid(s);
    let after: &[u8] = &*(&s.after[..s.after_len as usize] as *const [u8]);
    match aw::encode_admin_list_files(
        &mut s.req,
        cid,
        root,
        prefix,
        after,
        aw::LIST_PAGE_MAX as u8,
    ) {
        Ok(n) => ask(s, k, n),
        Err(_) => fail(s, b"the prefix is not one the wire carries"),
    }
}

/// Hold a listing answer and start on its entries. False with the
/// command ended when it is a refusal.
fn hold_list(s: &mut ModuleState) -> bool {
    let a = answer(s);
    match aw::decode_admin_list_files_ack(a, |_, _| {}) {
        Ok((_, aw::STATUS_OK, more)) => {
            put(&mut s.list, a);
            s.list_len = a.len() as u32;
            s.list_at = 0;
            s.list_more = more as u8;
            true
        }
        Ok((_, st, _)) => {
            fail_status(s, b"list", st);
            false
        }
        Err(_) => {
            fail(s, b"the node's answer does not decode");
            false
        }
    }
}

/// The held page's next entry into `key`, `kind`, `revision`,
/// `entry_digest` (zero when the binding names no content). False when
/// the page is spent; the cursor moves past every entry taken.
fn next_entry(s: &mut ModuleState) -> bool {
    let page: &[u8] = unsafe { &*(&s.list[..s.list_len as usize] as *const [u8]) };
    let want = s.list_at;
    let mut i = 0u32;
    let mut found = false;
    let mut key = [0u8; PATH_MAX];
    let mut key_len = 0usize;
    let (mut kind, mut rev, mut digest, mut size) = (0u8, 0u64, [0u8; 32], 0u64);
    let mut ctype = [0u8; 128];
    let mut ctype_len = 0usize;
    let mut key_ref = [0u8; aw::KEY_REF_MAX];
    let mut key_ref_len = 0usize;
    let mut retain_until_ms = 0u64;
    let mut hold = false;
    let _ = aw::decode_admin_list_files_ack(page, |path, b| {
        if i == want && path.len() <= PATH_MAX && b.content_type.len() <= 128 {
            put(&mut key, path);
            key_len = path.len();
            kind = b.kind;
            rev = b.revision;
            digest = digest_of(b.object_id).unwrap_or([0u8; 32]);
            size = b.size;
            put(&mut ctype, b.content_type);
            ctype_len = b.content_type.len();
            put(&mut key_ref, b.policy.key_ref);
            key_ref_len = b.policy.key_ref.len();
            retain_until_ms = b.policy.retain_until_ms;
            hold = b.policy.hold;
            found = true;
        }
        i += 1;
    });
    if !found {
        return false;
    }
    s.list_at += 1;
    put(&mut s.key, &key[..key_len]);
    s.key_len = key_len as u16;
    s.kind = kind;
    s.revision = rev;
    s.entry_digest = digest;
    s.entry_size = size;
    s.ctype = ctype;
    s.ctype_len = ctype_len as u8;
    s.entry_key_ref = key_ref;
    s.entry_key_ref_len = key_ref_len as u8;
    s.entry_retain_until = retain_until_ms;
    s.entry_hold = hold;
    put(&mut s.after, &key[..key_len]);
    s.after_len = key_len as u16;
    true
}

unsafe fn cmd_ls(s: &mut ModuleState, answered: bool) {
    let root = carg(s, 0).unwrap_or(&[]);
    let root: &[u8] = &*(root as *const [u8]);
    let prefix: &[u8] = &*(carg(s, 1).unwrap_or(&[]) as *const [u8]);
    if !answered {
        return send_list(s, 0, root, prefix);
    }
    let a = answer(s);
    let decoded = aw::decode_admin_list_files_ack(a, |path, b| {
        let sp: &mut ModuleState = &mut *(s as *mut ModuleState);
        say(sp, path);
        say(sp, b"\t");
        say_u64(sp, b.size);
        say(sp, b"\t");
        say(sp, b.object_id);
        say(sp, b"\n");
        put(&mut sp.after, path);
        sp.after_len = path.len() as u16;
    });
    match decoded {
        Ok((_, aw::STATUS_OK, true)) => send_list(s, 0, root, prefix),
        Ok((_, aw::STATUS_OK, false)) => finish(s, 0),
        Ok((_, st, _)) => fail_status(s, b"list", st),
        Err(_) => fail(s, b"the node's answer does not decode"),
    }
}

unsafe fn cmd_rm(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    if !answered {
        let expect: &[u8] = &*(opt(s, s.if_at).unwrap_or(&[]) as *const [u8]);
        let cond = aw::WriteCond {
            mode: if expect.is_empty() {
                aw::WRITE_ANY
            } else {
                aw::WRITE_IF
            },
            expect,
        };
        let cid = next_cid(s);
        return match aw::encode_admin_delete_file(&mut s.req, cid, root, path, &cond) {
            Ok(n) => ask(s, 0, n),
            Err(_) => fail(s, b"the key or condition is not one the wire carries"),
        };
    }
    match aw::decode_admin_delete_file_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, _)) => {
            say(s, b"deleted\n");
            finish(s, 0);
        }
        Ok((_, st, _)) => fail_status(s, b"delete", st),
        Err(_) => fail(s, b"the node's answer does not decode"),
    }
}

/// `--retain-until`'s value: 0 when absent, `None` when it is not digits or
/// does not fit.
fn until_arg(s: &ModuleState) -> Option<u64> {
    let Some(v) = opt(s, s.until_at) else {
        return Some(0);
    };
    if v.is_empty() {
        return None;
    }
    let mut n = 0u64;
    let mut i = 0;
    while i < v.len() {
        let c = v[i];
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((c - b'0') as u64)?;
        i += 1;
    }
    Some(n)
}

unsafe fn cmd_retain(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    if !answered {
        let Some(until) = until_arg(s) else {
            return fail(s, b"--retain-until takes milliseconds since the epoch");
        };
        let hold = if s.hold_set != 0 && s.hold_clear != 0 {
            return fail(s, b"--hold and --no-hold are one or the other");
        } else if s.hold_set != 0 {
            aw::RETAIN_HOLD_SET
        } else if s.hold_clear != 0 {
            aw::RETAIN_HOLD_CLEAR
        } else {
            aw::RETAIN_HOLD_LEAVE
        };
        if until == 0 && hold == aw::RETAIN_HOLD_LEAVE {
            return fail(s, b"retain changes --retain-until, --hold or --no-hold");
        }
        let cid = next_cid(s);
        return match aw::encode_admin_retain(&mut s.req, cid, root, path, until, hold) {
            Ok(n) => ask(s, 0, n),
            Err(_) => fail(s, b"the key is not one the wire carries"),
        };
    }
    match aw::decode_admin_retain_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, _)) => {
            say(s, b"kept\n");
            finish(s, 0);
        }
        Ok((_, st, _)) => fail_status(s, b"retain", st),
        Err(_) => fail(s, b"the node's answer does not decode"),
    }
}

// ── put ────────────────────────────────────────────────────────────────────

/// `put` stages. The file is read twice — once for the digest and size,
/// once to send — each read resuming across steps while the provider
/// has not answered.
const PUT_OPEN: u8 = 0;
const PUT_HASH: u8 = 1;
const PUT_REOPEN: u8 = 2;
/// Reading a file small enough for one request.
const PUT_WHOLE: u8 = 3;
const PUT_OPENED: u8 = 4;
const PUT_CHUNKED: u8 = 5;
/// Reading the next chunk.
const PUT_READ: u8 = 6;
const PUT_DONE: u8 = 7;

unsafe fn cmd_put(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    let file: &[u8] = &*(carg(s, 2).unwrap_or(&[]) as *const [u8]);
    let expect: &[u8] = &*(opt(s, s.if_at).unwrap_or(&[]) as *const [u8]);
    let ctype: &[u8] = &*(opt(s, s.type_at).unwrap_or(&[]) as *const [u8]);
    let cond = aw::WriteCond {
        mode: if s.if_absent != 0 {
            aw::WRITE_ABSENT
        } else if !expect.is_empty() {
            aw::WRITE_IF
        } else {
            aw::WRITE_ANY
        },
        expect,
    };
    let Some(retain_until_ms) = until_arg(s) else {
        return fail(s, b"--retain-until takes milliseconds since the epoch");
    };
    let policy = aw::Policy {
        key_ref: &*(opt(s, s.key_ref_at).unwrap_or(&[]) as *const [u8]),
        retain_until_ms,
        hold: s.hold_set != 0,
    };
    loop {
        match s.st {
            PUT_OPEN => {
                // Pass one: the digest and the size, a block at a time.
                s.file = match fs_open(s, file) {
                    FilePoll::Ready(open_file) => open_file,
                    FilePoll::Pending => return,
                    FilePoll::Failed => return fail(s, b"the file cannot be opened"),
                };
                s.hash = super::Sha256::new();
                s.size = 0;
                s.buf_len = 0;
                s.st = PUT_HASH;
            }
            PUT_HASH => {
                let n = match fs_fill(s, MAX_BODY) {
                    Fill::Done(n) => n,
                    Fill::Pending => return,
                    Fill::Failed => return fail(s, b"the file cannot be read"),
                };
                s.buf_len = 0;
                let b: &[u8] = &*(&s.buf[..n] as *const [u8]);
                s.hash.update(b);
                s.size += n as u64;
                if s.size > super::body_wire::MAX_STREAM_TOTAL {
                    return fail(s, b"the file is larger than the largest object (1 GiB)");
                }
                if n == MAX_BODY {
                    continue;
                }
                s.digest = core::mem::take(&mut s.hash).finalize();
                fs_close(s);
                s.st = PUT_REOPEN;
            }
            PUT_REOPEN => {
                s.file = match fs_open(s, file) {
                    FilePoll::Ready(open_file) => open_file,
                    FilePoll::Pending => return,
                    FilePoll::Failed => return fail(s, b"the file cannot be opened"),
                };
                s.off = 0;
                s.buf_len = 0;
                if s.size as usize <= MAX_BODY {
                    // One request carries it whole.
                    s.st = PUT_WHOLE;
                    continue;
                }
                s.st = PUT_OPENED;
                let cid = next_cid(s);
                let d = s.digest;
                return match aw::encode_put_file_open(
                    &mut s.req, cid, root, path, 0, &cond, &policy, ctype, &d, s.size,
                ) {
                    Ok(m) => ask(s, 0, m),
                    Err(_) => fail(s, b"the key, condition or type is not one the wire carries"),
                };
            }
            PUT_WHOLE => {
                let n = match fs_fill(s, s.size as usize) {
                    Fill::Done(n) => n,
                    Fill::Pending => return,
                    Fill::Failed => return fail(s, b"the file cannot be read"),
                };
                s.buf_len = 0;
                if n as u64 != s.size {
                    return fail(s, b"the file changed while it was being sent");
                }
                let body: &[u8] = &*(&s.buf[..n] as *const [u8]);
                s.st = PUT_DONE;
                let cid = next_cid(s);
                return match aw::encode_admin_put_file(
                    &mut s.req, cid, root, path, 0, &cond, &policy, ctype, body,
                ) {
                    Ok(m) => ask(s, 0, m),
                    Err(_) => fail(s, b"the key, condition or type is not one the wire carries"),
                };
            }
            PUT_OPENED | PUT_CHUNKED => {
                if !answered {
                    return;
                }
                if s.st == PUT_OPENED {
                    match aw::decode_put_file_open_ack(answer(s)) {
                        Ok((_, aw::STATUS_OK, pfid)) => s.pfid = pfid,
                        Ok((_, st, _)) => return fail_status(s, b"put", st),
                        Err(_) => return fail(s, b"the node's answer does not decode"),
                    }
                } else {
                    match aw::decode_put_file_chunk_ack(answer(s)) {
                        Ok((_, aw::STATUS_OK)) => {}
                        Ok((_, st)) => return fail_status(s, b"put", st),
                        Err(_) => return fail(s, b"the node's answer does not decode"),
                    }
                }
                if s.off >= s.size {
                    let cid = next_cid(s);
                    let pfid = s.pfid;
                    s.st = PUT_DONE;
                    return match aw::encode_put_file_commit(&mut s.req, cid, pfid) {
                        Ok(m) => ask(s, 0, m),
                        Err(_) => fail(s, b"a commit could not be encoded"),
                    };
                }
                s.buf_len = 0;
                s.st = PUT_READ;
            }
            PUT_READ => {
                let left = s.size - s.off;
                let want = if left < MAX_BODY as u64 {
                    left as usize
                } else {
                    MAX_BODY
                };
                let n = match fs_fill(s, want) {
                    Fill::Done(n) => n,
                    Fill::Pending => return,
                    Fill::Failed => return fail(s, b"the file cannot be read"),
                };
                s.buf_len = 0;
                if n != want {
                    return fail(s, b"the file changed while it was being sent");
                }
                s.off += n as u64;
                s.st = PUT_CHUNKED;
                let cid = next_cid(s);
                let pfid = s.pfid;
                let chunk: &[u8] = &*(&s.buf[..n] as *const [u8]);
                return match aw::encode_put_file_chunk(&mut s.req, cid, pfid, chunk) {
                    Ok(m) => ask(s, 0, m),
                    Err(_) => fail(s, b"a chunk could not be encoded"),
                };
            }
            _ => {
                if !answered {
                    return;
                }
                return match aw::decode_admin_put_file_ack(answer(s)) {
                    Ok((_, aw::STATUS_OK, Some(d), _)) if eq(d, &s.digest) => {
                        let dg = s.digest;
                        say(s, b"object ");
                        say_oid(s, &dg);
                        say(s, b"\nsize ");
                        say_u64(s, s.size);
                        say(s, b"\n");
                        finish(s, 0);
                    }
                    Ok((_, aw::STATUS_OK, _, _)) => {
                        fail(s, b"the node stored the bytes under another digest")
                    }
                    Ok((_, st, _, _)) => fail_status(s, b"put", st),
                    Err(_) => fail(s, b"the node's answer does not decode"),
                };
            }
        }
    }
}

// ── get ────────────────────────────────────────────────────────────────────

/// `get` stages.
const GET_LOOKUP: u8 = 0;
const GET_FOUND: u8 = 1;
/// Creating the file; then asking for the first range.
const GET_CREATE: u8 = 2;
/// A range asked for.
const GET_RANGE: u8 = 3;
/// A range's bytes, staged, being written.
const GET_WRITE: u8 = 4;
/// Every byte written: fenced before the file is said to be written.
const GET_SYNC: u8 = 5;
/// The bytes did not hash to the digest: the staging copy is removed.
const GET_DISCARD: u8 = 6;
/// The whole file being renamed into place.
const GET_PUBLISH: u8 = 7;

unsafe fn cmd_get(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    let file: &[u8] = &*(carg(s, 2).unwrap_or(&[]) as *const [u8]);
    loop {
        match s.st {
            GET_LOOKUP => {
                s.st = GET_FOUND;
                return send_lookup(s, 0, root, path);
            }
            GET_FOUND => {
                if !answered {
                    return;
                }
                let Some(found) = lookup_answer(s) else {
                    return;
                };
                let Some((_, _, oid, olen, size)) = found else {
                    return fail(s, b"not found");
                };
                let Some(d) = digest_of(&oid[..olen]) else {
                    return fail(s, b"the path is bound to something that is not content");
                };
                s.digest = d;
                s.size = size;
                s.off = 0;
                s.hash = super::Sha256::new();
                s.st = GET_CREATE;
            }
            GET_CREATE => {
                s.file = match fs_create(s, file) {
                    FilePoll::Ready(open_file) => open_file,
                    FilePoll::Pending => return,
                    FilePoll::Failed => return fail(s, b"the file cannot be created"),
                };
                s.st = GET_WRITE;
            }
            GET_RANGE => {
                if !answered {
                    return;
                }
                match aw::decode_read_file_range_ack(answer(s)) {
                    Ok((_, aw::STATUS_OK, Some(bytes))) if !bytes.is_empty() => {
                        let bytes: &[u8] = &*(bytes as *const [u8]);
                        if bytes.len() > MAX_BODY {
                            return fail(s, b"an answer larger than any the wire carries");
                        }
                        stage(s, bytes);
                        s.hash.update(bytes);
                        s.off += bytes.len() as u64;
                        s.st = GET_WRITE;
                    }
                    Ok((_, aw::STATUS_OK, _)) => {
                        return fail(s, b"the object ended before its size")
                    }
                    Ok((_, st, _)) => return fail_status(s, b"read", st),
                    Err(_) => return fail(s, b"the node's answer does not decode"),
                }
            }
            GET_WRITE => {
                let open_file = s.file;
                match fs_drain(s, open_file) {
                    Io::Done => {}
                    Io::Pending => return,
                    Io::Failed => return fail(s, b"the file cannot be written"),
                }
                if s.off >= s.size {
                    let got = core::mem::take(&mut s.hash).finalize();
                    if got != s.digest {
                        fs_close(s);
                        s.st = GET_DISCARD;
                        continue;
                    }
                    s.st = GET_SYNC;
                    continue;
                }
                let left = s.size - s.off;
                let n = if left < MAX_BODY as u64 {
                    left as u32
                } else {
                    MAX_BODY as u32
                };
                let oid = oid_of(&s.digest);
                let cid = next_cid(s);
                s.st = GET_RANGE;
                return match aw::encode_read_file_range(&mut s.req, cid, s.off, n, root, path, &oid)
                {
                    Ok(m) => ask(s, 0, m),
                    Err(_) => fail(s, b"a read could not be encoded"),
                };
            }
            GET_SYNC => {
                let open_file = s.file;
                match fs_fsync(s, open_file) {
                    Io::Done => {}
                    Io::Pending => return,
                    Io::Failed => return fail(s, b"the file cannot be written"),
                }
                fs_close(s);
                s.st = GET_PUBLISH;
            }
            GET_PUBLISH => {
                match fs_publish(s, file) {
                    Io::Done => {}
                    Io::Pending => return,
                    Io::Failed => return fail(s, b"the file cannot be put in place"),
                }
                say(s, b"wrote ");
                say_u64(s, s.size);
                say(s, b" bytes\n");
                return finish(s, 0);
            }
            _ => {
                if let Io::Pending = fs_discard(s, file) {
                    return;
                }
                return fail(s, b"the bytes read do not hash to the object's digest");
            }
        }
    }
}

// ── The copy hold ──────────────────────────────────────────────────────────
//
// A snapshot, a restore and an export each bind names to bodies that were
// there a moment before: listed, looked up, or just sent. Between the two
// the orphan sweep could find such a body unbound and delete it, and the
// bind would then name nothing. An open volume flush is what the namespace
// already offers against that: while one stands, no body anywhere in it is
// proven unreferenced. So these commands lease a key of their own (one that
// is never bound) in the namespace they bind in, open a flush on it before
// reading what they will bind, and end it after the last bind.
//
// The flush stands as long as its lease does. The lease is renewed before
// any request sent a third of its TTL after the last, and once more at the
// end: a renewal is granted only to a lease that never lapsed, so the last
// one shows the sweep was held off throughout. A command whose hold was lost
// fails, and running it again sends or refuses whatever went missing.

const HOLD_NONE: u8 = 0;
const HOLD_LEASE: u8 = 1;
const HOLD_BEGIN: u8 = 2;
const HOLD_HELD: u8 = 3;
/// A renewal is out, with a request waiting behind it.
const HOLD_RENEW: u8 = 4;
/// The command is done: the renewal that shows the hold lasted.
const HOLD_LAST: u8 = 5;
const HOLD_RELEASE: u8 = 6;

/// Take the hold on session `k`, in `root`. Its key is `near` with a name of
/// its own after it, so a capability for the keys beside it covers it; the
/// command resumes, unanswered, once it stands.
unsafe fn hold_start(s: &mut ModuleState, k: usize, root: &[u8], near: &[u8]) {
    let mut h = [0u8; aw::LEASE_HOLDER_LEN];
    if !random(s, &mut h) {
        return fail(s, b"the platform offers no randomness for a lease holder");
    }
    let mut name = [0u8; 1 + 16];
    name[0] = b'~';
    let mut i = 0;
    while i < 8 {
        name[1 + 2 * i] = hex(h[i] >> 4);
        name[2 + 2 * i] = hex(h[i] & 15);
        i += 1;
    }
    let at = near.len().min(super::limits::MAX_PATH - name.len());
    put(&mut s.hold_key, &near[..at]);
    put(&mut s.hold_key[at..], &name);
    s.hold_key_len = (at + name.len()) as u16;
    put(&mut s.hold_root, root);
    s.hold_root_len = root.len().min(super::limits::MAX_ROOT) as u8;
    s.hold_holder = h;
    s.hold_client = k as u8;
    s.hold = HOLD_LEASE;
    hold_lease(s, aw::LEASE_ACQUIRE)
}

fn hex(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + n - 10
    }
}

unsafe fn hold_renew(s: &mut ModuleState) {
    hold_lease(s, aw::LEASE_RENEW)
}

/// Ask for the hold's lease, from its own buffer.
unsafe fn hold_lease(s: &mut ModuleState, mode: u8) {
    let cid = next_cid(s);
    let root: &[u8] = &*(&s.hold_root[..s.hold_root_len as usize] as *const [u8]);
    let key: &[u8] = &*(&s.hold_key[..s.hold_key_len as usize] as *const [u8]);
    let h = s.hold_holder;
    if mode != aw::LEASE_RELEASE {
        s.hold_at = s.now_ms;
    }
    match aw::encode_admin_lease(&mut s.hold_req, cid, mode, root, key, &h, HOLD_TTL_MS) {
        Ok(n) => {
            let k = s.hold_client as usize;
            let req: &[u8] = &*(&s.hold_req[..n] as *const [u8]);
            send(s, k, req)
        }
        Err(_) => fail(s, b"the root is not one the wire carries"),
    }
}

unsafe fn hold_begin(s: &mut ModuleState) {
    let cid = next_cid(s);
    let req = aw::DecodedAdminVolume {
        correlation_id: cid,
        mode: aw::VOLUME_BEGIN,
        namespace_root: &*(&s.hold_root[..s.hold_root_len as usize] as *const [u8]),
        path: &*(&s.hold_key[..s.hold_key_len as usize] as *const [u8]),
        object_id: &[],
        holder: s.hold_holder,
        fence: s.hold_fence,
        expected: 0,
    };
    let k = s.hold_client as usize;
    match aw::encode_admin_volume(&mut s.req, &req) {
        Ok(n) => ask_now(s, k, n),
        Err(_) => fail(s, b"a volume request could not be encoded"),
    }
}

/// What the node answered the hold's lease request with: its fence.
unsafe fn hold_granted(s: &mut ModuleState) -> Option<u64> {
    match aw::decode_admin_lease_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, fence, _)) => Some(fence),
        Ok((_, st, _, _)) if s.hold == HOLD_LEASE => {
            fail_status(s, b"holding the orphan sweep off", st);
            None
        }
        Ok(_) => {
            fail(
                s,
                b"the hold on the orphan sweep was lost, so a body may be missing; run it again",
            );
            None
        }
        Err(_) => {
            fail(s, b"the node's answer does not decode");
            None
        }
    }
}

unsafe fn hold_step(s: &mut ModuleState, answered: bool) {
    match s.hold {
        HOLD_LEASE => {
            if let Some(fence) = hold_granted(s) {
                s.hold_fence = fence;
                s.hold = HOLD_BEGIN;
                s.begin_since = s.now_ms;
                hold_begin(s)
            }
        }
        HOLD_BEGIN => {
            if !answered {
                return hold_begin(s);
            }
            match aw::decode_admin_volume_ack(answer(s)) {
                Ok((_, aw::STATUS_OK, _)) => {
                    s.hold = HOLD_HELD;
                    command(s, false)
                }
                // The orphan sweep holds a reservation that ends shortly.
                Ok((_, aw::STATUS_BUSY, _)) if s.now_ms - s.begin_since < BEGIN_PATIENCE_MS => {
                    s.resume_at = s.now_ms + BEGIN_RETRY_MS;
                }
                Ok((_, st, _)) => fail_status(s, b"holding the orphan sweep off", st),
                Err(_) => fail(s, b"the node's answer does not decode"),
            }
        }
        HOLD_RENEW => {
            if hold_granted(s).is_some() {
                s.hold = HOLD_HELD;
                let (k, n) = (s.pend_client as usize, s.pend_len as usize);
                ask_now(s, k, n)
            }
        }
        HOLD_LAST => {
            if !answered {
                return hold_renew(s);
            }
            if hold_granted(s).is_some() {
                s.hold = HOLD_RELEASE;
                hold_lease(s, aw::LEASE_RELEASE)
            }
        }
        _ => {
            // Released or not, the command is done; a lease that could not
            // be released lapses.
            s.hold = HOLD_NONE;
            finish(s, 0)
        }
    }
}

// ── The volume-bind sub-flow ───────────────────────────────────────────────
//
// A volume binding exists only through a fenced commit: take the lease,
// open a flush (so the orphan sweep keeps what is about to be named),
// store the root page if it is new, commit it at revision 1 from 0, and
// release. The lease is released however the commit went. The same flow
// deletes a volume: lease, delete at its revision, release.

/// Start binding `entry_digest` (or the page in `page`, stored first) as
/// a volume at `vb_root`/`key` on session `k`.
unsafe fn vb_start(s: &mut ModuleState, k: usize, root: &[u8], store_page: bool, delete: bool) {
    s.vb_client = k as u8;
    put(&mut s.vb_root, root);
    s.vb_root_len = root.len() as u8;
    s.vb_put_page = store_page as u8;
    s.vb_delete = delete as u8;
    s.vb_status = aw::STATUS_OK;
    let mut h = [0u8; aw::LEASE_HOLDER_LEN];
    if !random(s, &mut h) {
        return fail(s, b"the platform offers no randomness for a lease holder");
    }
    s.holder = h;
    s.vb = VB_LEASE;
    let cid = next_cid(s);
    let (r, p) = vb_key(s);
    match aw::encode_admin_lease(&mut s.req, cid, aw::LEASE_ACQUIRE, r, p, &h, LEASE_TTL_MS) {
        Ok(n) => ask(s, k, n),
        Err(_) => {
            s.vb = VB_IDLE;
            fail(s, b"the key is not one the wire carries");
        }
    }
}

fn vb_key(s: &ModuleState) -> (&'static [u8], &'static [u8]) {
    unsafe {
        (
            &*(&s.vb_root[..s.vb_root_len as usize] as *const [u8]),
            &*(&s.key[..s.key_len as usize] as *const [u8]),
        )
    }
}

unsafe fn vb_volume(s: &mut ModuleState, mode: u8, oid: &[u8], expected: u64) {
    let cid = next_cid(s);
    let (r, p) = vb_key(s);
    let req = aw::DecodedAdminVolume {
        correlation_id: cid,
        mode,
        namespace_root: r,
        path: p,
        object_id: oid,
        holder: s.holder,
        fence: s.fence,
        expected,
    };
    let k = s.vb_client as usize;
    match aw::encode_admin_volume(&mut s.req, &req) {
        Ok(n) => ask(s, k, n),
        Err(_) => {
            s.vb = VB_IDLE;
            fail(s, b"a volume request could not be encoded");
        }
    }
}

unsafe fn vb_release(s: &mut ModuleState) {
    s.vb = VB_RELEASE;
    let cid = next_cid(s);
    let (r, p) = vb_key(s);
    let h = s.holder;
    let k = s.vb_client as usize;
    match aw::encode_admin_lease(&mut s.req, cid, aw::LEASE_RELEASE, r, p, &h, LEASE_TTL_MS) {
        Ok(n) => ask(s, k, n),
        Err(_) => s.vb = VB_IDLE,
    }
}

unsafe fn vb_step(s: &mut ModuleState, answered: bool) {
    match s.vb {
        VB_LEASE => match aw::decode_admin_lease_ack(answer(s)) {
            Ok((_, aw::STATUS_OK, fence, _)) => {
                s.fence = fence;
                if s.vb_delete != 0 {
                    s.vb = VB_DELETE;
                    let e = s.vb_expected;
                    return vb_volume(s, aw::VOLUME_DELETE, &[], e);
                }
                s.vb = VB_BEGIN;
                s.begin_since = s.now_ms;
                vb_volume(s, aw::VOLUME_BEGIN, &[], 0)
            }
            Ok((_, st, _, _)) => {
                s.vb = VB_IDLE;
                s.vb_status = st;
            }
            Err(_) => {
                s.vb = VB_IDLE;
                fail(s, b"the node's answer does not decode");
            }
        },
        VB_BEGIN => {
            if !answered {
                return vb_volume(s, aw::VOLUME_BEGIN, &[], 0);
            }
            match aw::decode_admin_volume_ack(answer(s)) {
                Ok((_, aw::STATUS_OK, _)) => {
                    if s.vb_put_page != 0 {
                        s.vb = VB_PUT;
                        let cid = next_cid(s);
                        let page: &[u8] = &*(&s.page[..s.page_len as usize] as *const [u8]);
                        let k = s.vb_client as usize;
                        return match aw::encode_admin_put_body(&mut s.req, cid, page) {
                            Ok(n) => ask(s, k, n),
                            Err(_) => fail(s, b"the root page could not be encoded"),
                        };
                    }
                    s.vb = VB_COMMIT;
                    let oid = oid_of(&s.entry_digest);
                    vb_volume(s, aw::VOLUME_COMMIT, &oid, 0)
                }
                // The orphan sweep holds a reservation that ends shortly.
                Ok((_, aw::STATUS_BUSY, _)) if s.now_ms - s.begin_since < BEGIN_PATIENCE_MS => {
                    s.resume_at = s.now_ms + BEGIN_RETRY_MS;
                }
                Ok((_, st, _)) => {
                    s.vb_status = st;
                    vb_release(s)
                }
                Err(_) => {
                    s.vb_status = 0xFF;
                    vb_release(s)
                }
            }
        }
        VB_PUT => match aw::decode_admin_put_body_ack(answer(s)) {
            Ok(a) if a.status == aw::STATUS_OK => {
                let want = super::sha256(&s.page[..s.page_len as usize]);
                match a.digest {
                    Some(d) if eq(d, &want) => {
                        s.entry_digest = want;
                        s.vb = VB_COMMIT;
                        let oid = oid_of(&want);
                        vb_volume(s, aw::VOLUME_COMMIT, &oid, 0)
                    }
                    _ => {
                        s.vb_status = 0xFF;
                        vb_release(s)
                    }
                }
            }
            Ok(a) => {
                s.vb_status = a.status;
                vb_release(s)
            }
            Err(_) => {
                s.vb_status = 0xFF;
                vb_release(s)
            }
        },
        VB_COMMIT | VB_DELETE => {
            match aw::decode_admin_volume_ack(answer(s)) {
                Ok((_, st, rev)) => {
                    s.vb_status = st;
                    s.vb_revision = rev;
                }
                Err(_) => s.vb_status = 0xFF,
            }
            vb_release(s)
        }
        _ => {
            // The release's answer: whatever it was, the flow is over.
            s.vb = VB_IDLE;
        }
    }
}

// ── volume create / delete / read ──────────────────────────────────────────

unsafe fn cmd_vcreate(s: &mut ModuleState, _answered: bool) {
    let (root, path) = key_args(s);
    if s.st == 0 {
        let (Some(size), Some(extent)) = (
            carg(s, 2).and_then(parse_u64),
            carg(s, 3).and_then(parse_u64),
        ) else {
            return fail(s, b"size and extent size are decimal byte counts");
        };
        if extent > u32::MAX as u64 {
            return fail(s, b"no map describes that geometry");
        }
        let Ok(depth) = mp::select_depth(size, extent as u32) else {
            return fail(s, b"no map describes that geometry: an extent of 1..=61440 bytes, at most 1048576 extents");
        };
        let span = if depth == 1 {
            extent
        } else {
            extent * mp::PAGE_ENTRIES as u64
        };
        let (q, r) = divmod(size, span);
        let children = (q + (r != 0) as u64) as usize;
        if children > mp::PAGE_ENTRIES || path.len() > PATH_MAX {
            return fail(s, b"no map describes that geometry");
        }
        let mut vid = [0u8; mp::VOLUME_ID_LEN];
        if !random(s, &mut vid) {
            return fail(s, b"the platform offers no randomness for a volume id");
        }
        // The root page's children: all unwritten. Laid out in the leaf
        // buffer, zeroed, rather than on the stack.
        let mut i = 0;
        while i < children * mp::DIGEST_LEN {
            s.leaf[i] = 0;
            i += 1;
        }
        let zeros: &[[u8; mp::DIGEST_LEN]] =
            core::slice::from_raw_parts(s.leaf.as_ptr() as *const [u8; mp::DIGEST_LEN], children);
        let page: &mut [u8] = &mut *(&mut s.page[..] as *mut [u8]);
        match mp::encode_root(page, &vid, size, extent as u32, zeros) {
            Ok(n) => s.page_len = n as u32,
            Err(_) => return fail(s, b"the root page could not be built"),
        }
        put(&mut s.key, path);
        s.key_len = path.len() as u16;
        s.st = 1;
        return vb_start(s, 0, root, true, false);
    }
    if s.vb_status != aw::STATUS_OK {
        return fail_status(s, b"volume create", s.vb_status);
    }
    let d = s.entry_digest;
    say(s, b"revision ");
    say_u64(s, s.vb_revision);
    say(s, b"\nroot ");
    say_oid(s, &d);
    say(s, b"\n");
    finish(s, 0);
}

unsafe fn cmd_vdelete(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    match s.st {
        0 => {
            s.st = 1;
            send_lookup(s, 0, root, path)
        }
        1 if answered => {
            let Some(found) = lookup_answer(s) else {
                return;
            };
            let Some((rev, kind, _, _, _)) = found else {
                return fail(s, b"no volume is bound there");
            };
            if kind != KIND_VOLUME {
                return fail(s, b"the path is bound, but not to a volume");
            }
            put(&mut s.key, path);
            s.key_len = path.len() as u16;
            s.vb_expected = rev;
            s.st = 2;
            vb_start(s, 0, root, false, true)
        }
        _ => {
            if s.vb_status != aw::STATUS_OK {
                return fail_status(s, b"volume delete", s.vb_status);
            }
            say(s, b"deleted\n");
            finish(s, 0);
        }
    }
}

/// `volume read` stages past the walk's own (3 to 5): creating the file,
/// and fencing it once every byte is written.
const VREAD_CREATE: u8 = 6;
const VREAD_SYNC: u8 = 7;
/// The whole file being renamed into place.
const VREAD_PUBLISH: u8 = 8;

/// `volume read`: the committed revision's bytes in a window, through the
/// map — root, leaf, extent — with unwritten extents reading as zeros.
unsafe fn cmd_vread(s: &mut ModuleState, answered: bool) {
    let (root, path) = key_args(s);
    let file: &[u8] = &*(carg(s, 4).unwrap_or(&[]) as *const [u8]);
    match s.st {
        0 => {
            let (Some(off), Some(len)) = (
                carg(s, 2).and_then(parse_u64),
                carg(s, 3).and_then(parse_u64),
            ) else {
                return fail(s, b"offset and length are decimal byte counts");
            };
            s.off = off;
            s.size = off.saturating_add(len);
            s.st = 1;
            send_lookup(s, 0, root, path)
        }
        1 => {
            let Some(found) = lookup_answer(s) else {
                return;
            };
            let Some((_, kind, oid, olen, _)) = found else {
                return fail(s, b"no volume is bound there");
            };
            let Some(d) = (if kind == KIND_VOLUME {
                digest_of(&oid[..olen])
            } else {
                None
            }) else {
                return fail(s, b"the path is bound, but not to a volume");
            };
            s.entry_digest = d;
            s.st = VREAD_CREATE;
            cmd_vread(s, false)
        }
        VREAD_CREATE => {
            s.file = match fs_create(s, file) {
                FilePoll::Ready(open_file) => open_file,
                FilePoll::Pending => return,
                FilePoll::Failed => return fail(s, b"the file cannot be created"),
            };
            s.st = 2;
            let d = s.entry_digest;
            send_get_body(s, 0, &d)
        }
        VREAD_SYNC => vread_sync(s),
        VREAD_PUBLISH => vread_publish(s, file),
        2 => {
            let Some(page) = body_answer(s, b"map root") else {
                return;
            };
            put(&mut s.page, page);
            s.page_len = page.len() as u32;
            match mp::decode_root(&s.page[..s.page_len as usize]) {
                Ok(r) if s.size <= r.size_bytes => {}
                Ok(_) => return fail(s, b"the window runs past the end of the volume"),
                Err(_) => return fail(s, b"the map root does not decode"),
            }
            s.leaf_len = 0;
            s.st = 3;
            vread_next(s, false)
        }
        _ => vread_next(s, answered),
    }
}

/// A body answer's bytes, or `None` with the command ended.
fn body_answer(s: &mut ModuleState, what: &[u8]) -> Option<&'static [u8]> {
    match aw::decode_admin_get_body_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, Some(b))) => Some(unsafe { &*(b as *const [u8]) }),
        Ok((_, st, _)) => {
            say(s, b"error: ");
            say(s, what);
            say(s, b": ");
            say_status(s, st);
            say(s, b"\n");
            finish(s, 1);
            None
        }
        Err(_) => {
            fail(s, b"the node's answer does not decode");
            None
        }
    }
}

/// Step 3 of `volume read`: the extent under `off`, or the leaf page that
/// names it; then its bytes into the file.
unsafe fn vread_next(s: &mut ModuleState, answered: bool) {
    let Ok(root) = mp::decode_root(&*(&s.page[..s.page_len as usize] as *const [u8])) else {
        return fail(s, b"the map root does not decode");
    };
    let es = root.extent_size as u64;
    if answered {
        let Some(b) = body_answer(s, b"map page or extent") else {
            return;
        };
        if s.st == 4 {
            // A leaf page arrived.
            put(&mut s.leaf, b);
            s.leaf_len = b.len() as u32;
            s.st = 3;
        } else {
            // An extent arrived: its part of the window, staged for the
            // file.
            let index = divmod(s.off, es).0;
            let start = (s.off - index * es) as usize;
            let end = ((s.size - index * es).min(es)) as usize;
            let Some(part) = b.get(start..end) else {
                return fail(s, b"an extent is shorter than the volume's geometry");
            };
            if part.len() > MAX_BODY {
                return fail(s, b"an extent is larger than any answer carries");
            }
            stage(s, part);
            s.off = index * es + end as u64;
            s.st = 3;
        }
    }
    // What is staged goes to the file before the walk moves on; a write
    // the provider cannot take now resumes on a later step, here.
    let open_file = s.file;
    match fs_drain(s, open_file) {
        Io::Done => {}
        Io::Pending => return,
        Io::Failed => return fail(s, b"the file cannot be written"),
    }
    while s.off < s.size {
        let index = divmod(s.off, es).0;
        let (child, slot) = mp::locate(root.depth, index);
        let Some(cd) = root.child(child as usize) else {
            return fail(s, b"the map root names fewer children than its geometry");
        };
        let extent = if root.depth == 1 {
            cd
        } else if cd == mp::ZERO_DIGEST {
            mp::ZERO_DIGEST
        } else {
            if s.leaf_len == 0 || s.leaf_child != child {
                s.leaf_child = child;
                s.leaf_len = 0;
                s.st = 4;
                return send_get_body(s, 0, &cd);
            }
            match mp::decode_leaf(&s.leaf[..s.leaf_len as usize]) {
                Ok(l) => l.digest(slot).unwrap_or(mp::ZERO_DIGEST),
                Err(_) => return fail(s, b"a leaf page does not decode"),
            }
        };
        if extent == mp::ZERO_DIGEST {
            let start = s.off - index * es;
            let end = (s.size - index * es).min(es);
            s.zero_left = end - start;
            s.off = index * es + end;
            s.st = 3;
            match fs_drain(s, open_file) {
                Io::Done => continue,
                Io::Pending => return,
                Io::Failed => return fail(s, b"the file cannot be written"),
            }
        }
        s.st = 5;
        return send_get_body(s, 0, &extent);
    }
    s.st = VREAD_SYNC;
    vread_sync(s)
}

/// Every byte of the window is written: fenced, put in place, then said.
unsafe fn vread_sync(s: &mut ModuleState) {
    let open_file = s.file;
    match fs_fsync(s, open_file) {
        Io::Done => {}
        Io::Pending => return,
        Io::Failed => return fail(s, b"the file cannot be written"),
    }
    fs_close(s);
    s.st = VREAD_PUBLISH;
    let file: &[u8] = &*(carg(s, 4).unwrap_or(&[]) as *const [u8]);
    vread_publish(s, file)
}

/// The window's bytes are durable: put the file in place.
unsafe fn vread_publish(s: &mut ModuleState, file: &[u8]) {
    match fs_publish(s, file) {
        Io::Done => {}
        Io::Pending => return,
        Io::Failed => return fail(s, b"the file cannot be put in place"),
    }
    say(s, b"read ");
    say_u64(s, s.size - carg(s, 2).and_then(parse_u64).unwrap_or(0));
    say(s, b" bytes\n");
    finish(s, 0);
}

// ── Manifests, a record at a time ──────────────────────────────────────────

/// Where opening the manifest stands.
const MF_CLOSED: u8 = 0;
const MF_OPENED: u8 = 1;
const MF_READY: u8 = 2;

/// What a manifest read answered.
enum Mf {
    /// The header, or the next record, is in hand.
    Got,
    /// Not read yet: ask again on a later step.
    Wait,
    /// The records are spent, or the command has ended (`done`).
    End,
}

/// Read more of the manifest from `file2`. A read not answered yet is
/// `Pending`, with nothing taken; only a read answering 0 is the end.
unsafe fn mf_fill(s: &mut ModuleState) -> Io {
    if s.mf_eof != 0 {
        return Io::Done;
    }
    let at = s.mf_len as usize;
    let room = s.mf.len().saturating_sub(at);
    if room == 0 {
        return Io::Done;
    }
    let open_file = s.file2;
    let rc = (sys(s).provider_call)(
        open_file,
        FS_READ,
        core::ptr::null_mut(),
        0,
        s.mf.as_mut_ptr().add(at),
        room,
    );
    if pending(rc) {
        return Io::Pending;
    }
    if rc < 0 {
        return Io::Failed;
    }
    if rc == 0 {
        s.mf_eof = 1;
    }
    s.mf_len += (rc as usize).min(room) as u32;
    Io::Done
}

/// Whether the manifest buffer is full: what it holds cannot grow.
fn mf_full(s: &ModuleState) -> bool {
    s.mf_eof == 0 && s.mf_len as usize >= s.mf.len()
}

fn mf_consume(s: &mut ModuleState, n: usize) {
    let have = s.mf_len as usize;
    let mut i = n;
    while i < have {
        s.mf[i - n] = s.mf[i];
        i += 1;
    }
    s.mf_len = (have - n) as u32;
}

/// Open a manifest and take its header, across steps while the file is
/// not read. `End` with the command ended.
unsafe fn mf_open(s: &mut ModuleState, file: &[u8]) -> Mf {
    if s.mf_stage == MF_CLOSED {
        s.file2 = match fs_open(s, file) {
            FilePoll::Ready(open_file) => open_file,
            FilePoll::Pending => return Mf::Wait,
            FilePoll::Failed => {
                fail(s, b"the manifest cannot be opened");
                return Mf::End;
            }
        };
        s.mf_len = 0;
        s.mf_eof = 0;
        s.mf_seen = 0;
        s.mf_stage = MF_OPENED;
    }
    if s.mf_stage == MF_READY {
        return Mf::Got;
    }
    loop {
        match mw::read_header(&s.mf[..s.mf_len as usize]) {
            Ok(Some((root, count, n))) => {
                s.mf_count = count;
                put(&mut s.mf_root, root);
                s.mf_root_len = root.len() as u8;
                mf_consume(s, n);
                s.mf_stage = MF_READY;
                return Mf::Got;
            }
            Ok(None) if s.mf_eof == 0 && !mf_full(s) => {}
            _ => {
                fail(s, b"the file is not a manifest");
                return Mf::End;
            }
        }
        match mf_fill(s) {
            Io::Done => {}
            Io::Pending => return Mf::Wait,
            Io::Failed => {
                fail(s, b"the manifest cannot be read");
                return Mf::End;
            }
        }
    }
}

/// Close the manifest, so that `mf_open` reads it from the start again.
unsafe fn mf_close(s: &mut ModuleState) {
    fs_close2(s);
    s.mf_stage = MF_CLOSED;
}

/// The manifest's next record into `key`, `entry_digest`, `kind`. `End`
/// at the end; the command is ended if the manifest is short or corrupt.
/// `Wait` while the record is not read: the same call on a later step
/// resumes it.
unsafe fn mf_next(s: &mut ModuleState) -> Mf {
    if s.mf_seen == s.mf_count {
        return Mf::End;
    }
    loop {
        let have: &[u8] = &*(&s.mf[..s.mf_len as usize] as *const [u8]);
        match mw::read_record(have) {
            Ok(Some((e, n))) => {
                put(&mut s.key, e.key);
                s.key_len = e.key.len() as u16;
                s.entry_digest = e.digest;
                s.kind = e.kind;
                s.entry_size = e.size;
                put(&mut s.ctype, e.content_type);
                s.ctype_len = e.content_type.len() as u8;
                put(&mut s.entry_key_ref, e.key_ref);
                s.entry_key_ref_len = e.key_ref.len() as u8;
                s.entry_retain_until = e.retain_until_ms;
                s.entry_hold = e.hold;
                mf_consume(s, n);
                s.mf_seen += 1;
                return Mf::Got;
            }
            Ok(None) if s.mf_eof == 0 && !mf_full(s) => {}
            _ => {
                fail(
                    s,
                    b"the manifest ends before its declared count, or is corrupt",
                );
                return Mf::End;
            }
        }
        match mf_fill(s) {
            Io::Done => {}
            Io::Pending => return Mf::Wait,
            Io::Failed => {
                fail(s, b"the manifest cannot be read");
                return Mf::End;
            }
        }
    }
}

/// Bind the entry in hand under `root` on session `k`: a volume through
/// the volume-bind flow, anything else at revision 1.
unsafe fn bind_entry(s: &mut ModuleState, k: usize, root: &[u8]) {
    if s.kind == KIND_VOLUME {
        return vb_start(s, k, root, false, false);
    }
    let oid = oid_of(&s.entry_digest);
    let cid = next_cid(s);
    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
    let ctype: &[u8] = &*(&s.ctype[..s.ctype_len as usize] as *const [u8]);
    let key_ref = entry_key_ref(s);
    match aw::encode_admin_bind(
        &mut s.req,
        cid,
        root,
        key,
        &oid,
        s.kind,
        1,
        s.entry_size,
        ctype,
        key_ref,
    ) {
        Ok(n) => {
            s.bind_client = k as u8;
            s.bind_len = n as u32;
            s.bind_since = s.now_ms;
            ask(s, k, n)
        }
        Err(_) => fail(s, b"an entry is not one the wire carries"),
    }
}

/// The entry in hand's key reference.
unsafe fn entry_key_ref(s: &ModuleState) -> &'static [u8] {
    &*(&s.entry_key_ref[..s.entry_key_ref_len as usize] as *const [u8])
}

/// Does the lookup just answered show the name already holding the entry
/// in hand? A bind at revision 1 is refused once a retain has moved the
/// name past it, though the name is exactly what the command wants, so a
/// refused bind asks this before it calls the name someone else's.
unsafe fn holds_entry(s: &ModuleState) -> bool {
    match aw::decode_admin_lookup_ack(answer(s)) {
        Ok((_, aw::STATUS_OK, Some(b))) => {
            b.kind == s.kind && digest_of(b.object_id) == Some(s.entry_digest)
        }
        _ => false,
    }
}

/// With `--keep-retention`, ask session `k` to give the entry just bound
/// under `root` the retention and hold its source held. False when there
/// is nothing to ask: no flag, nothing retained, or a volume, whose
/// binding changes only by a fenced commit.
///
/// A record of its own rather than part of the bind. A bind at the
/// revision the name already holds changes nothing, so it could not give
/// retention to a clone made without it; a retain can, and asking again
/// changes nothing. A crash between the two leaves the new name
/// unretained until the command is run again, and the source still
/// retained.
unsafe fn keep_retention(s: &mut ModuleState, k: usize, root: &[u8]) -> bool {
    let hold = if s.entry_hold {
        aw::RETAIN_HOLD_SET
    } else {
        aw::RETAIN_HOLD_LEAVE
    };
    if s.keep_retention == 0
        || s.kind == KIND_VOLUME
        || (s.entry_retain_until == 0 && hold == aw::RETAIN_HOLD_LEAVE)
    {
        return false;
    }
    let cid = next_cid(s);
    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
    let until = s.entry_retain_until;
    match aw::encode_admin_retain(&mut s.req, cid, root, key, until, hold) {
        Ok(n) => ask(s, k, n),
        Err(_) => fail(s, b"an entry is not one the wire carries"),
    }
    true
}

/// The status binding the last entry answered.
fn bind_status(s: &ModuleState, plain: bool) -> u8 {
    if !plain {
        return s.vb_status;
    }
    match aw::decode_admin_bind_ack(answer(s)) {
        Ok(a) => a.status,
        Err(_) => 0xFF,
    }
}

// ── snapshot create / restore / delete ─────────────────────────────────────

/// `snapshot create` stages past the listing's own (0 to 2): the header
/// and each record written, then the header again with the count, and
/// the fence that makes the manifest the command says it wrote.
const SC_HEAD: u8 = 3;
const SC_RECORD: u8 = 4;
const SC_SEEK: u8 = 5;
const SC_FINAL: u8 = 6;
const SC_SYNC: u8 = 7;
/// The manifest being renamed into place.
const SC_PUBLISH: u8 = 8;
/// The hold stands: the manifest is created, then the source listed.
const SC_HELD: u8 = 9;

unsafe fn cmd_screate(s: &mut ModuleState, answered: bool) {
    let src: &[u8] = &*(carg(s, 0).unwrap_or(&[]) as *const [u8]);
    let snap: &[u8] = &*(carg(s, 1).unwrap_or(&[]) as *const [u8]);
    let file: &[u8] = &*(carg(s, 2).unwrap_or(&[]) as *const [u8]);
    match s.st {
        0 => {
            s.st = SC_HELD;
            hold_start(s, 0, snap, b"/")
        }
        SC_HELD => {
            s.file2 = match fs_create(s, file) {
                FilePoll::Ready(open_file) => open_file,
                FilePoll::Pending => return,
                FilePoll::Failed => return fail(s, b"the manifest file cannot be created"),
            };
            let mut h = [0u8; mw::HEADER_MAX];
            let Ok(n) = mw::encode_header(&mut h, snap, 0) else {
                return fail(s, b"the root is longer than a root may be");
            };
            stage(s, &h[..n]);
            s.st = SC_HEAD;
            cmd_screate(s, false)
        }
        SC_HEAD => {
            let open_file = s.file2;
            match fs_drain(s, open_file) {
                Io::Done => {}
                Io::Pending => return,
                Io::Failed => return fail(s, b"the manifest file cannot be written"),
            }
            s.count = 0;
            s.after_len = 0;
            s.st = 1;
            send_list(s, 0, src, &[])
        }
        1 => {
            if !hold_list(s) {
                return;
            }
            s.st = 2;
            screate_next(s, src, snap)
        }
        2 => {
            // The last entry's binding answered.
            let plain = s.kind != KIND_VOLUME;
            if answered || !plain {
                let st = bind_status(s, plain);
                if st != aw::STATUS_OK {
                    return fail_status(s, b"snapshot bind", st);
                }
                let mut r = [0u8; mw::RECORD_MAX];
                let e = mw::Entry {
                    key: &*(&s.key[..s.key_len as usize] as *const [u8]),
                    digest: s.entry_digest,
                    kind: s.kind,
                    size: s.entry_size,
                    content_type: &*(&s.ctype[..s.ctype_len as usize] as *const [u8]),
                    key_ref: entry_key_ref(s),
                    retain_until_ms: s.entry_retain_until,
                    hold: s.entry_hold,
                };
                let Ok(n) = mw::encode_record(&mut r, &e) else {
                    return fail(s, b"an entry is not one a manifest carries");
                };
                stage(s, &r[..n]);
                s.count += 1;
                s.st = SC_RECORD;
                return cmd_screate(s, false);
            }
            screate_next(s, src, snap)
        }
        SC_RECORD => {
            let open_file = s.file2;
            match fs_drain(s, open_file) {
                Io::Done => {}
                Io::Pending => return,
                Io::Failed => return fail(s, b"the manifest file cannot be written"),
            }
            s.st = 2;
            screate_next(s, src, snap)
        }
        SC_SEEK | SC_FINAL | SC_SYNC | SC_PUBLISH => screate_finish(s, snap, file),
        _ => {}
    }
}

/// The next content-addressed entry of the held page bound under the
/// snapshot root; the next page, or the end.
unsafe fn screate_next(s: &mut ModuleState, src: &[u8], snap: &[u8]) {
    while next_entry(s) {
        if s.entry_digest == [0u8; 32] {
            // Names no content: nothing a manifest could carry.
            continue;
        }
        return bind_entry(s, 0, snap);
    }
    if s.list_more != 0 {
        s.st = 1;
        return send_list(s, 0, src, &[]);
    }
    s.st = SC_SEEK;
    let file: &[u8] = &*(carg(s, 2).unwrap_or(&[]) as *const [u8]);
    screate_finish(s, snap, file)
}

/// Every entry is in: the header again, with the count, then the fence.
/// Each part resumes on a later step while the provider has not
/// answered.
unsafe fn screate_finish(s: &mut ModuleState, snap: &[u8], file: &[u8]) {
    let open_file = s.file2;
    if s.st == SC_SEEK {
        let mut zero = super::abi::contracts::storage::fs::seek::encode(0);
        let rc = (sys(s).provider_call)(
            open_file,
            FS_SEEK,
            zero.as_mut_ptr(),
            zero.len(),
            core::ptr::null_mut(),
            0,
        );
        if pending(rc) {
            return;
        }
        if rc < 0 {
            return fail(s, b"the manifest file cannot be finished");
        }
        let mut h = [0u8; mw::HEADER_MAX];
        let n = mw::encode_header(&mut h, snap, s.count as u32).unwrap_or(0);
        stage(s, &h[..n]);
        s.st = SC_FINAL;
    }
    if s.st == SC_FINAL {
        match fs_drain(s, open_file) {
            Io::Done => {}
            Io::Pending => return,
            Io::Failed => return fail(s, b"the manifest file cannot be finished"),
        }
        s.st = SC_SYNC;
    }
    if s.st == SC_SYNC {
        match fs_fsync(s, open_file) {
            Io::Done => {}
            Io::Pending => return,
            Io::Failed => return fail(s, b"the manifest file cannot be finished"),
        }
        fs_close2(s);
        s.st = SC_PUBLISH;
    }
    match fs_publish(s, file) {
        Io::Done => {}
        Io::Pending => return,
        Io::Failed => return fail(s, b"the manifest file cannot be put in place"),
    }
    say(s, b"entries ");
    say_u64(s, s.count);
    say(s, b"\n");
    finish(s, 0);
}

/// `snapshot restore` stages.
const SR_OPEN: u8 = 0;
/// An entry's binding asked for.
const SR_BOUND: u8 = 1;
/// The next record being read.
const SR_NEXT: u8 = 2;
/// The entry's retention was asked for.
const SR_KEPT: u8 = 3;
/// A refused bind asked what the name holds.
const SR_CHECK: u8 = 4;
/// The entry in hand is to be looked up under the snapshot root.
const SR_PIN: u8 = 5;
/// That lookup was asked for.
const SR_PINNED: u8 = 6;

unsafe fn cmd_srestore(s: &mut ModuleState, answered: bool) {
    let file: &[u8] = &*(carg(s, 0).unwrap_or(&[]) as *const [u8]);
    let dst: &[u8] = &*(carg(s, 1).unwrap_or(&[]) as *const [u8]);
    loop {
        match s.st {
            SR_OPEN => match mf_open(s, file) {
                Mf::Got => {
                    s.count = 0;
                    s.st = SR_NEXT;
                }
                Mf::Wait | Mf::End => return,
            },
            SR_BOUND => {
                let plain = s.kind != KIND_VOLUME;
                if plain && !answered {
                    return;
                }
                let st = bind_status(s, plain);
                if st == aw::STATUS_CONFLICT && plain {
                    s.st = SR_CHECK;
                    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                    return send_lookup(s, 0, dst, key);
                }
                if st != aw::STATUS_OK {
                    return fail_status(s, b"restore bind", st);
                }
                if keep_retention(s, 0, dst) {
                    s.st = SR_KEPT;
                    return;
                }
                s.count += 1;
                s.st = SR_NEXT;
            }
            // Only what the snapshot still binds has its bodies, so an entry
            // is bound anew only while the snapshot holds it. The hold keeps
            // them from here on, whatever becomes of the snapshot.
            SR_PIN => {
                s.st = SR_PINNED;
                let snap: &[u8] = &*(&s.mf_root[..s.mf_root_len as usize] as *const [u8]);
                let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                return send_lookup(s, 0, snap, key);
            }
            SR_PINNED => {
                if !answered {
                    return;
                }
                if !holds_entry(s) {
                    return match aw::decode_admin_lookup_ack(answer(s)) {
                        Ok((_, aw::STATUS_OK | aw::STATUS_NOT_FOUND, _)) => {
                            say(s, b"error: the snapshot no longer holds ");
                            let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                            say(s, key);
                            say(s, b", so nothing keeps its bytes\n");
                            finish(s, 1)
                        }
                        Ok((_, st, _)) => fail_status(s, b"snapshot lookup", st),
                        Err(_) => fail(s, b"the node's answer does not decode"),
                    };
                }
                s.st = SR_BOUND;
                return bind_entry(s, 0, dst);
            }
            SR_CHECK => {
                if !answered {
                    return;
                }
                if !holds_entry(s) {
                    return fail_status(s, b"restore bind", aw::STATUS_CONFLICT);
                }
                if keep_retention(s, 0, dst) {
                    s.st = SR_KEPT;
                    return;
                }
                s.count += 1;
                s.st = SR_NEXT;
            }
            SR_KEPT => {
                if !answered {
                    return;
                }
                match aw::decode_admin_retain_ack(answer(s)) {
                    Ok((_, aw::STATUS_OK, _)) => {}
                    Ok((_, st, _)) => return fail_status(s, b"restore retain", st),
                    Err(_) => return fail(s, b"the node's answer does not decode"),
                }
                s.count += 1;
                s.st = SR_NEXT;
            }
            _ => {
                return match mf_next(s) {
                    Mf::Got => {
                        s.st = SR_PIN;
                        if s.hold == HOLD_NONE {
                            let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                            return hold_start(s, 0, dst, key);
                        }
                        continue;
                    }
                    Mf::Wait => {}
                    Mf::End => {
                        if s.done != 0 {
                            return;
                        }
                        say(s, b"bound ");
                        say_u64(s, s.count);
                        say(s, b"\n");
                        finish(s, 0);
                    }
                };
            }
        }
    }
}

unsafe fn cmd_sdelete(s: &mut ModuleState, answered: bool) {
    let snap: &[u8] = &*(carg(s, 0).unwrap_or(&[]) as *const [u8]);
    match s.st {
        0 => {
            s.count = 0;
            s.after_len = 0;
            s.st = 1;
            send_list(s, 0, snap, &[])
        }
        1 => {
            if !hold_list(s) {
                return;
            }
            s.st = 2;
            sdelete_next(s, snap)
        }
        _ => {
            let plain = s.kind != KIND_VOLUME;
            if answered || !plain {
                let st = if plain {
                    match aw::decode_admin_delete_file_ack(answer(s)) {
                        Ok((_, st, _)) => st,
                        Err(_) => 0xFF,
                    }
                } else {
                    s.vb_status
                };
                if st != aw::STATUS_OK && st != aw::STATUS_NOT_FOUND {
                    return fail_status(s, b"snapshot delete", st);
                }
                if st == aw::STATUS_OK {
                    s.count += 1;
                }
            }
            sdelete_next(s, snap)
        }
    }
}

unsafe fn sdelete_next(s: &mut ModuleState, snap: &[u8]) {
    if next_entry(s) {
        if s.kind == KIND_VOLUME {
            s.vb_expected = s.revision;
            return vb_start(s, 0, snap, false, true);
        }
        let cid = next_cid(s);
        let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
        return match aw::encode_admin_delete_file(&mut s.req, cid, snap, key, &aw::WriteCond::ANY) {
            Ok(n) => ask(s, 0, n),
            Err(_) => fail(s, b"an entry is not one the wire carries"),
        };
    }
    if s.list_more != 0 {
        s.st = 1;
        return send_list(s, 0, snap, &[]);
    }
    say(s, b"deleted ");
    say_u64(s, s.count);
    say(s, b"\n");
    finish(s, 0);
}

// ── export ─────────────────────────────────────────────────────────────────
//
// Pass one moves bodies: for each entry its body and, for a volume, every
// page and extent its root reaches — each sent only if the destination
// lacks it. A body that fits one answer moves whole; a file larger than
// that moves as a streamed file, which binds its key as it lands. Pass
// two binds. Nothing is bound before every body it needs has landed.

/// The body-move sub-flow: does the destination hold `mv_digest`? If
/// not, fetch it from the source, check it, and store it there.
const MV_ASK_DST: u8 = 1;
const MV_FETCH: u8 = 2;
const MV_STORE: u8 = 3;
// A file entry larger than one answer moves as a streamed file: opened at
// the destination under its key, read from the source by range (pinned to
// its object), written by chunks, committed. The commit binds the key at
// revision 1 with the same object the bind pass names, so that bind is the
// same write again and is answered done.
const MV_OPEN: u8 = 4;
const MV_READ: u8 = 5;
const MV_CHUNK: u8 = 6;
const MV_COMMIT: u8 = 7;

unsafe fn mv_start(s: &mut ModuleState, d: &[u8; 32]) {
    s.mv_digest = *d;
    s.mv = MV_ASK_DST;
    s.mv_large = 0;
    send_get_body(s, 1, d)
}

/// Move the body of the entry in hand.
unsafe fn mv_start_entry(s: &mut ModuleState) {
    let d = s.entry_digest;
    mv_start(s, &d);
    s.mv_large = u8::from(s.kind != KIND_VOLUME && s.entry_size > MAX_BODY as u64);
}

/// Open the destination's streamed write for the entry in hand.
unsafe fn mv_open(s: &mut ModuleState) {
    let d = s.mv_digest;
    let dst: &[u8] = &*(carg(s, 1).unwrap_or(&[]) as *const [u8]);
    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
    let ctype: &[u8] = &*(&s.ctype[..s.ctype_len as usize] as *const [u8]);
    let cond = aw::WriteCond {
        mode: aw::WRITE_ABSENT,
        expect: &[],
    };
    let key_ref = entry_key_ref(s);
    let cid = next_cid(s);
    s.off = 0;
    s.mv = MV_OPEN;
    match aw::encode_put_file_open(
        &mut s.req,
        cid,
        dst,
        key,
        s.kind,
        &cond,
        &aw::Policy {
            key_ref,
            ..aw::Policy::NONE
        },
        ctype,
        &d,
        s.entry_size,
    ) {
        Ok(m) => ask(s, 1, m),
        Err(_) => {
            s.mv = 0;
            fail(s, b"an entry is not one the wire carries")
        }
    }
}

/// Read the source's next range of the entry in hand.
unsafe fn mv_read(s: &mut ModuleState) {
    let left = s.entry_size - s.off;
    let n = if left < MAX_BODY as u64 {
        left as u32
    } else {
        MAX_BODY as u32
    };
    let oid = oid_of(&s.mv_digest);
    let root: &[u8] = &*(&s.mf_root[..s.mf_root_len as usize] as *const [u8]);
    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
    let cid = next_cid(s);
    s.mv = MV_READ;
    match aw::encode_read_file_range(&mut s.req, cid, s.off, n, root, key, &oid) {
        Ok(m) => ask(s, 0, m),
        Err(_) => {
            s.mv = 0;
            fail(s, b"a read could not be encoded")
        }
    }
}

unsafe fn mv_step(s: &mut ModuleState, _answered: bool) {
    let d = s.mv_digest;
    match s.mv {
        MV_ASK_DST => match aw::decode_admin_get_body_ack(answer(s)) {
            // Held — whole, or larger than one answer.
            Ok((_, aw::STATUS_OK | aw::STATUS_EXISTS, _)) => s.mv = 0,
            Ok((_, aw::STATUS_NOT_FOUND, _)) if s.mv_large != 0 => mv_open(s),
            Ok((_, aw::STATUS_NOT_FOUND, _)) => {
                s.mv = MV_FETCH;
                send_get_body(s, 0, &d)
            }
            Ok((_, st, _)) => {
                s.mv = 0;
                fail_status(s, b"the destination", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the destination's answer does not decode")
            }
        },
        MV_FETCH => match aw::decode_admin_get_body_ack(answer(s)) {
            Ok((_, aw::STATUS_OK, Some(b))) => {
                if super::sha256(b) != d {
                    s.mv = 0;
                    return fail(s, b"the source holds a body that does not hash to its name");
                }
                // A map page of a volume is read again from here below.
                let b: &[u8] = &*(b as *const [u8]);
                put(&mut s.buf, b);
                let n = b.len();
                s.mv = MV_STORE;
                let cid = next_cid(s);
                let body: &[u8] = &*(&s.buf[..n] as *const [u8]);
                match aw::encode_admin_put_body(&mut s.req, cid, body) {
                    Ok(m) => ask(s, 1, m),
                    Err(_) => {
                        s.mv = 0;
                        fail(s, b"a body could not be encoded")
                    }
                }
            }
            Ok((_, aw::STATUS_NOT_FOUND, _)) => {
                s.mv = 0;
                say(s, b"error: the source does not hold ");
                say_oid(s, &d);
                say(s, b", so this manifest cannot be exported whole\n");
                finish(s, 1)
            }
            Ok((_, st, _)) => {
                s.mv = 0;
                fail_status(s, b"the source", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the source's answer does not decode")
            }
        },
        MV_OPEN => match aw::decode_put_file_open_ack(answer(s)) {
            Ok((_, aw::STATUS_OK, pfid)) => {
                s.pfid = pfid;
                mv_read(s)
            }
            Ok((_, st, _)) => {
                s.mv = 0;
                fail_status(s, b"the destination", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the destination's answer does not decode")
            }
        },
        MV_READ => match aw::decode_read_file_range_ack(answer(s)) {
            Ok((_, aw::STATUS_OK, Some(bytes))) if !bytes.is_empty() => {
                let bytes: &[u8] = &*(bytes as *const [u8]);
                s.off += bytes.len() as u64;
                let cid = next_cid(s);
                let pfid = s.pfid;
                s.mv = MV_CHUNK;
                match aw::encode_put_file_chunk(&mut s.req, cid, pfid, bytes) {
                    Ok(m) => ask(s, 1, m),
                    Err(_) => {
                        s.mv = 0;
                        fail(s, b"a chunk could not be encoded")
                    }
                }
            }
            Ok((_, aw::STATUS_OK, _)) => {
                s.mv = 0;
                fail(s, b"the source's object ended before its size")
            }
            Ok((_, aw::STATUS_NOT_FOUND, _)) => {
                s.mv = 0;
                say(s, b"error: the source does not hold ");
                say_oid(s, &d);
                say(s, b", so this manifest cannot be exported whole\n");
                finish(s, 1)
            }
            Ok((_, st, _)) => {
                s.mv = 0;
                fail_status(s, b"the source", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the source's answer does not decode")
            }
        },
        MV_CHUNK => match aw::decode_put_file_chunk_ack(answer(s)) {
            Ok((_, aw::STATUS_OK)) if s.off < s.entry_size => mv_read(s),
            Ok((_, aw::STATUS_OK)) => {
                let cid = next_cid(s);
                let pfid = s.pfid;
                s.mv = MV_COMMIT;
                match aw::encode_put_file_commit(&mut s.req, cid, pfid) {
                    Ok(m) => ask(s, 1, m),
                    Err(_) => {
                        s.mv = 0;
                        fail(s, b"a commit could not be encoded")
                    }
                }
            }
            Ok((_, st)) => {
                s.mv = 0;
                fail_status(s, b"the destination", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the destination's answer does not decode")
            }
        },
        MV_COMMIT => match aw::decode_admin_put_file_ack(answer(s)) {
            Ok((_, aw::STATUS_OK, Some(g), _)) if eq(g, &d) => {
                s.sent += 1;
                s.mv = 0;
            }
            Ok((_, aw::STATUS_OK, _, _)) => {
                s.mv = 0;
                fail(
                    s,
                    b"the destination named a body differently than its content",
                )
            }
            Ok((_, st, _, _)) => {
                s.mv = 0;
                fail_status(s, b"the destination", st)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the destination's answer does not decode")
            }
        },
        _ => match aw::decode_admin_put_body_ack(answer(s)) {
            Ok(a) if a.status == aw::STATUS_OK && a.digest.is_some_and(|g| eq(g, &d)) => {
                s.sent += 1;
                s.mv = 0;
            }
            Ok(a) if a.status == aw::STATUS_OK => {
                s.mv = 0;
                fail(
                    s,
                    b"the destination named a body differently than its content",
                )
            }
            Ok(a) => {
                s.mv = 0;
                fail_status(s, b"the destination", a.status)
            }
            Err(_) => {
                s.mv = 0;
                fail(s, b"the destination's answer does not decode")
            }
        },
    }
}

/// Export stages.
const EX_OPEN: u8 = 0;
/// Moving an entry's own body.
const EX_ENTRY: u8 = 1;
/// Reading a volume entry's root page from the source.
const EX_ROOT: u8 = 2;
/// Walking a root's children (`child_i`).
const EX_CHILD: u8 = 3;
/// Reading a leaf page from the source.
const EX_LEAF: u8 = 4;
/// Walking a leaf's extents (`leaf_i`).
const EX_EXTENT: u8 = 5;
/// Binding at the destination.
const EX_BIND: u8 = 6;
/// Pass one's next record being read from the manifest.
const EX_NEXT: u8 = 7;
/// Pass two: the manifest opened again.
const EX_REOPEN: u8 = 8;
/// Pass two's next record being read.
const EX_BIND_NEXT: u8 = 9;
/// The entry's retention was asked for at the destination.
const EX_KEPT: u8 = 10;
/// A refused bind asked what the destination's name holds.
const EX_CHECK: u8 = 11;
/// The hold stands at the destination: the first entry moves.
const EX_HELD: u8 = 12;

unsafe fn cmd_export(s: &mut ModuleState, answered: bool) {
    let file: &[u8] = &*(carg(s, 0).unwrap_or(&[]) as *const [u8]);
    let dst: &[u8] = &*(carg(s, 1).unwrap_or(&[]) as *const [u8]);
    loop {
        if s.done != 0 {
            return;
        }
        match s.st {
            EX_OPEN => match mf_open(s, file) {
                Mf::Got => {
                    s.sent = 0;
                    s.count = 0;
                    s.mf_pass = 1;
                    s.st = EX_NEXT;
                }
                Mf::Wait | Mf::End => return,
            },
            EX_NEXT => match mf_next(s) {
                Mf::Got => {
                    s.st = EX_HELD;
                    if s.hold == HOLD_NONE {
                        let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                        return hold_start(s, 1, dst, key);
                    }
                }
                Mf::Wait => return,
                Mf::End => {
                    if s.done != 0 {
                        return;
                    }
                    s.st = EX_BIND;
                }
            },
            EX_HELD => {
                s.st = EX_ENTRY;
                return mv_start_entry(s);
            }
            EX_ENTRY => {
                // The entry's body is at the destination.
                if s.kind == KIND_VOLUME {
                    s.st = EX_ROOT;
                    let d = s.entry_digest;
                    return send_get_body(s, 0, &d);
                }
                s.st = EX_NEXT;
            }
            EX_ROOT => {
                if !answered {
                    return;
                }
                let Some(page) = body_answer(s, b"a volume's map root at the source") else {
                    return;
                };
                put(&mut s.page, page);
                s.page_len = page.len() as u32;
                if mp::decode_root(&s.page[..s.page_len as usize]).is_err() {
                    return fail(s, b"a volume's map root does not decode");
                }
                s.child_i = 0;
                s.leaf_len = 0;
                s.st = EX_CHILD;
                return export_child(s);
            }
            EX_CHILD => return export_child(s),
            EX_LEAF => {
                if !answered {
                    return;
                }
                let Some(page) = body_answer(s, b"a leaf page at the source") else {
                    return;
                };
                put(&mut s.leaf, page);
                s.leaf_len = page.len() as u32;
                if mp::decode_leaf(&s.leaf[..s.leaf_len as usize]).is_err() {
                    return fail(s, b"a leaf page does not decode");
                }
                s.leaf_i = 0;
                s.st = EX_EXTENT;
                return export_extent(s);
            }
            EX_EXTENT => return export_extent(s),
            EX_REOPEN => match mf_open(s, file) {
                Mf::Got => s.st = EX_BIND_NEXT,
                Mf::Wait | Mf::End => return,
            },
            EX_CHECK => {
                if !answered {
                    return;
                }
                if !holds_entry(s) {
                    return fail_status(s, b"export bind", aw::STATUS_CONFLICT);
                }
                if keep_retention(s, 1, dst) {
                    s.st = EX_KEPT;
                    return;
                }
                s.count += 1;
                s.st = EX_BIND_NEXT;
            }
            EX_KEPT => {
                if !answered {
                    return;
                }
                match aw::decode_admin_retain_ack(answer(s)) {
                    Ok((_, aw::STATUS_OK, _)) => {}
                    Ok((_, st, _)) => return fail_status(s, b"export retain", st),
                    Err(_) => return fail(s, b"the node's answer does not decode"),
                }
                s.count += 1;
                s.st = EX_BIND_NEXT;
            }
            EX_BIND_NEXT => {
                return match mf_next(s) {
                    Mf::Got => {
                        s.st = EX_BIND;
                        bind_entry(s, 1, dst)
                    }
                    Mf::Wait => {}
                    Mf::End => {
                        if s.done != 0 {
                            return;
                        }
                        say(s, b"sent ");
                        say_u64(s, s.sent);
                        say(s, b"\nbound ");
                        say_u64(s, s.count);
                        say(s, b"\n");
                        finish(s, 0)
                    }
                };
            }
            _ => {
                // Pass two: bind.
                if s.mf_pass == 1 {
                    s.mf_pass = 2;
                    mf_close(s);
                    s.st = EX_REOPEN;
                    continue;
                }
                let plain = s.kind != KIND_VOLUME;
                if plain && !answered {
                    return;
                }
                let st = bind_status(s, plain);
                if st == aw::STATUS_CONFLICT && plain {
                    s.st = EX_CHECK;
                    let key: &[u8] = &*(&s.key[..s.key_len as usize] as *const [u8]);
                    return send_lookup(s, 1, dst, key);
                }
                if st != aw::STATUS_OK {
                    return fail_status(s, b"export bind", st);
                }
                if keep_retention(s, 1, dst) {
                    s.st = EX_KEPT;
                    return;
                }
                s.count += 1;
                s.st = EX_BIND_NEXT;
            }
        }
    }
}

/// The root's next child: moved, and for a depth-2 root, walked.
unsafe fn export_child(s: &mut ModuleState) {
    let Ok(root) = mp::decode_root(&*(&s.page[..s.page_len as usize] as *const [u8])) else {
        return fail(s, b"a volume's map root does not decode");
    };
    while (s.child_i as usize) < root.count() {
        let i = s.child_i as usize;
        let c = root.child(i).unwrap_or(mp::ZERO_DIGEST);
        if c == mp::ZERO_DIGEST {
            s.child_i += 1;
            continue;
        }
        if root.depth == 2 && s.st == EX_CHILD && s.leaf_len == 0 {
            // Move the leaf first, then read it here to walk its extents.
            s.leaf_len = 1;
            return mv_start(s, &c);
        }
        if root.depth == 2 {
            s.leaf_len = 0;
            s.st = EX_LEAF;
            s.child_i += 1;
            return send_get_body(s, 0, &c);
        }
        s.child_i += 1;
        return mv_start(s, &c);
    }
    // Every child is across: the next entry, once the manifest yields it.
    s.leaf_len = 0;
    s.st = EX_NEXT;
    cmd_export(s, false)
}

/// The leaf's next extent moved; then back to the root's children.
unsafe fn export_extent(s: &mut ModuleState) {
    let Ok(leaf) = mp::decode_leaf(&*(&s.leaf[..s.leaf_len as usize] as *const [u8])) else {
        return fail(s, b"a leaf page does not decode");
    };
    while (s.leaf_i as usize) < leaf.count() {
        let d = leaf.digest(s.leaf_i as usize).unwrap_or(mp::ZERO_DIGEST);
        s.leaf_i += 1;
        if d != mp::ZERO_DIGEST {
            return mv_start(s, &d);
        }
    }
    s.leaf_len = 0;
    s.st = EX_CHILD;
    export_child(s)
}
