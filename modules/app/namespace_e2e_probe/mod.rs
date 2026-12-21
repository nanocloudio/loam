#![no_std]
// Namespace surface e2e probe: BIND, RENAME and DELETE through the
// `storage.namespace` contract, each read back with LOOKUP and STAT.
//
// A write the provider has not decided (`IN_PROGRESS`) is asked again with
// the same bytes when the provider says it may be, as the contract has it,
// so on a replicated namespace every step here is a commit. Once its own
// are done the probe looks every `PEER_POLL_MS` for each other node's,
// which it can only read if this node applies what it did not propose, or
// was sent it in an image.
//
// Every write may be repeated against a namespace that already holds its
// result, so a node that comes back runs the probe again.
//
// Params (TLV):
//   1  self_id   this node (default 0)
//   2  nodes     nodes whose probes run (default 1)

use core::ffi::c_void;

use abi::contracts::storage::namespace as ns;
use abi::contracts::storage::object::{write_answer, WriteAnswer};
use abi::{answer, SyscallTable};
use fluxor_abi as abi;

use fluxor_rt::*;

fluxor_rt::define_params! {
    ModuleState;

    1, self_id, u32, 0
        => |s, d, len| { s.self_id = p_u32(d, len, 0, 0); };
    2, nodes, u32, 1
        => |s, d, len| { s.nodes = p_u32(d, len, 0, 1); };
}

/// Milliseconds between two log lines. The composed-node and multi-node
/// gates read them, so they run whether or not telemetry is collected.
const REPORT_MS: u32 = 1_000;
/// Milliseconds between two looks for another node's key.
const PEER_POLL_MS: u32 = 50;
/// The first step that is not a write of this node's.
const PEERS: u8 = 10;
const PASSED: u8 = 0xFE;
const FAILED: u8 = 0xFF;

#[repr(C)]
pub struct ModuleState {
    syscalls: *const SyscallTable,
    self_id: u32,
    nodes: u32,
    /// When the next log line is due (`dev_millis`, wrapping).
    report_at_ms: u32,
    step: u8,
    /// The peer whose key is being waited for.
    peer: u32,
    /// What the step that failed was answered.
    failed_at: u8,
    failed_rc: i32,
}

fluxor_rt::module_facts! { state: ModuleState }

/// # Safety
/// The module ABI's constructor: `state_ptr` points to `state_size`
/// zeroed bytes this module owns, `params` to `params_len` bytes, and
/// `syscalls` to the runtime's table, all valid for the call.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if state_ptr.is_null() || syscalls.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }
        let s = &mut *(state_ptr as *mut ModuleState);
        s.syscalls = syscalls as *const SyscallTable;
        s.report_at_ms = 0;
        s.step = 0;
        s.peer = 0;
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        0
    }
}

/// Bytes in a key here; no target is longer.
const KEY_LEN: usize = 8;

/// `/e2e/<node>/<name>`.
fn key(node: u32, name: u8) -> [u8; KEY_LEN] {
    let mut k = *b"/e2e/0/_";
    k[5] = b'0' + (node & 7) as u8;
    k[7] = name;
    k
}

/// What `node` binds its key to.
fn target(node: u32) -> [u8; 6] {
    let mut t = *b"node-0";
    t[5] = b'0' + (node & 7) as u8;
    t
}

unsafe fn call(sys: &SyscallTable, handle: i32, op: u32, arg: &mut [u8]) -> i32 {
    (sys.provider_call)(
        handle,
        op,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

unsafe fn bind(sys: &SyscallTable, path: &[u8], target: &[u8]) -> WriteAnswer {
    let mut arg = [0u8; ns::bind::arg_len(KEY_LEN, KEY_LEN)];
    let req = ns::bind::Request {
        path,
        kind: ns::KIND_OBJECT,
        flags: ns::bind::FLAG_REPLACE,
        target,
    };
    match ns::bind::encode_request(&mut arg, &req) {
        Some(n) => write_answer(call(sys, -1, ns::BIND, &mut arg[..n])),
        None => WriteAnswer::Decided(answer::INVALID),
    }
}

unsafe fn delete(sys: &SyscallTable, path: &[u8]) -> WriteAnswer {
    let mut arg = [0u8; ns::bind::arg_len(KEY_LEN, KEY_LEN)];
    match ns::delete::encode_request(&mut arg, &ns::delete::Request { path, flags: 0 }) {
        Some(n) => write_answer(call(sys, -1, ns::DELETE, &mut arg[..n])),
        None => WriteAnswer::Decided(answer::INVALID),
    }
}

unsafe fn rename(sys: &SyscallTable, src: &[u8], dst: &[u8]) -> WriteAnswer {
    let mut arg = [0u8; ns::bind::arg_len(KEY_LEN, KEY_LEN)];
    match ns::rename::encode_request(&mut arg, &ns::rename::Request { src, dst, flags: 0 }) {
        Some(n) => write_answer(call(sys, -1, ns::RENAME, &mut arg[..n])),
        None => WriteAnswer::Decided(answer::INVALID),
    }
}

/// 0 when `path` is bound, to an object STAT describes as the contract
/// has it, else why not.
unsafe fn bound(sys: &SyscallTable, path: &[u8; KEY_LEN]) -> i32 {
    let mut arg = *path;
    let h = call(sys, -1, ns::LOOKUP, &mut arg);
    if h < 0 {
        return h;
    }
    let mut stat = [0u8; ns::stat::ARG_LEN];
    let n = call(sys, h, ns::STAT, &mut stat);
    call(sys, h, ns::CLOSE, &mut []);
    if n < 0 {
        return n;
    }
    match stat.get(..n as usize).and_then(ns::stat::decode) {
        Some(st) if st.kind == ns::KIND_OBJECT && st.mtime > 0 && !st.etag.is_empty() => 0,
        _ => answer::INVALID,
    }
}

/// # Safety
/// The module ABI's step: the state pointer is the state `module_new`
/// initialised, and the runtime steps it from one caller at a time.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state_ptr: *mut u8) -> StepReturn {
    unsafe {
        if state_ptr.is_null() {
            return StepReturn::error(-1);
        }
        let s = &mut *(state_ptr as *mut ModuleState);
        let Some(sys) = s.syscalls.as_ref() else {
            return StepReturn::error(-1);
        };
        let now = dev_millis(sys) as u32;
        if due(now, s.report_at_ms) {
            report(s, sys);
            s.report_at_ms = now.wrapping_add(REPORT_MS);
        }
        let me = s.self_id;
        let (a, b, c) = (key(me, b'a'), key(me, b'b'), key(me, b'c'));
        let gone = |a: WriteAnswer| match a {
            WriteAnswer::Decided(answer::NOT_FOUND) => WriteAnswer::Decided(0),
            a => a,
        };
        let read = |rc: i32| WriteAnswer::Decided(rc);
        let absent = |rc: i32| match rc {
            answer::NOT_FOUND => WriteAnswer::Decided(0),
            0 => WriteAnswer::Decided(answer::EXISTS),
            rc => WriteAnswer::Decided(rc),
        };
        let said = match s.step {
            0 => bind(sys, &a, &target(me)),
            // What an earlier run left there.
            1 => gone(delete(sys, &b)),
            2 => rename(sys, &a, &b),
            3 => absent(bound(sys, &a)),
            4 => read(bound(sys, &b)),
            5 => bind(sys, &c, b"first"),
            6 => bind(sys, &c, b"second"),
            7 => read(bound(sys, &c)),
            8 => delete(sys, &c),
            9 => absent(bound(sys, &c)),
            PEERS => {
                while s.peer < s.nodes && bound(sys, &key(s.peer, b'b')) == 0 {
                    s.peer += 1;
                }
                if s.peer >= s.nodes {
                    s.step = PASSED;
                    report(s, sys);
                    return arm(s, sys, now, 0);
                }
                // A key not bound yet is decided, not pending: nothing
                // wakes the probe for it, so it looks again later.
                return arm(s, sys, now, PEER_POLL_MS);
            }
            _ => return arm(s, sys, now, 0),
        };
        match said {
            // The provider steps the probe when it may be decided.
            WriteAnswer::Pending | WriteAnswer::Decided(answer::RETRY) => {}
            WriteAnswer::Decided(0) => {
                s.step += 1;
                dev_wake_self(sys);
            }
            WriteAnswer::Decided(rc) => {
                s.failed_at = s.step;
                s.failed_rc = rc;
                s.step = FAILED;
                report(s, sys);
            }
        }
        arm(s, sys, now, 0)
    }
}

/// `at` has come, across the clock's wrap.
fn due(now: u32, at: u32) -> bool {
    now.wrapping_sub(at) as i32 >= 0
}

/// Arm the next log line, or `poll_ms` from now when that is sooner.
unsafe fn arm(s: &ModuleState, sys: &SyscallTable, now: u32, poll_ms: u32) -> StepReturn {
    let mut ms = s.report_at_ms.wrapping_sub(now);
    if due(now, s.report_at_ms) {
        ms = 1;
    }
    if poll_ms != 0 && poll_ms < ms {
        ms = poll_ms;
    }
    dev_wake_in(sys, ms.min(REPORT_MS) * 1000);
    StepReturn::Continue
}

/// Say how far the probe is. The verdict repeats for the same reason the
/// other probes' does: the transport the log rides may come up later.
unsafe fn report(s: &ModuleState, sys: &SyscallTable) {
    let digit = |n: u32| b"0123456789abcdef"[(n & 0xF) as usize];
    match s.step {
        PASSED => dev_log(sys, 3, b"[ns_e2e] PASS".as_ptr(), 13),
        FAILED => {
            let mut m = *b"[ns_e2e] FAIL step=0 rc=-0x00";
            let rc = s.failed_rc.unsigned_abs();
            m[19] = digit(u32::from(s.failed_at));
            m[27] = digit(rc >> 4);
            m[28] = digit(rc);
            dev_log(sys, 3, m.as_ptr(), m.len())
        }
        step => {
            let mut m = *b"[ns_e2e] step=0 peer=0";
            m[14] = digit(u32::from(step));
            m[21] = digit(s.peer);
            dev_log(sys, 3, m.as_ptr(), m.len())
        }
    };
}
