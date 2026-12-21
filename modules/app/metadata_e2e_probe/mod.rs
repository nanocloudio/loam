#![no_std]
// Metadata-plane e2e probe: one Propose in, one Committed out,
// verified. Exercises proposer WAL → clustor_bridge → Raft (WAL,
// quorum, commit) → apply → bridge → Committed, end to end.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod wire;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/mechanics/loam_wire.rs"]
pub mod ns_wire;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

use wake::{due, Wake};

/// Milliseconds the group is given to elect a leader before the first
/// Propose.
const SETTLE_MS: u32 = 50;
/// Milliseconds between re-proposals while no commit has come.
const REPROPOSE_MS: u32 = 500;
/// No re-proposal starts this late; the verdict follows at `PATIENCE_MS`.
const REPROPOSE_UNTIL_MS: u32 = 29_500;
/// Milliseconds without a verdict before the probe reports a timeout.
const PATIENCE_MS: u32 = 30_000;
/// Milliseconds between repeats of the verdict line.
const REPORT_MS: u32 = 500;

/// The namespace bind this probe proposes.
///
/// It is a real `loam_wire` Bind record, not an opaque marker. A probe
/// that proposes arbitrary bytes proves the proposer, the bridge, the
/// replica and the commit stream — but it does not prove that what
/// round-tripped was a *binding*, which is the thing the plane exists
/// to replicate. The verdict below decodes the committed inner payload
/// back into a bind and checks its fields, so "the metadata plane
/// commits a bind" is a claim the probe actually tests.
const PROBE_ROOT: &[u8] = b"acme";
const PROBE_PATH: &[u8] = b"/probe/replicated-bind";
const PROBE_OBJECT: &[u8] = b"probe-object-1";
const PROBE_REVISION: u64 = 1;

/// Encode the probe's bind into `dst`, returning its length.
fn encode_probe_bind(dst: &mut [u8]) -> Option<usize> {
    ns_wire::encode_bind(
        dst,
        PROBE_ROOT,
        PROBE_PATH,
        PROBE_OBJECT,
        0,
        PROBE_REVISION,
        &ns_wire::BindMeta::NONE,
        ns_wire::COND_ANY,
        0,
    )
    .ok()
}

/// Does `inner` decode back to the bind this probe proposed?
fn is_probe_bind(inner: &[u8]) -> bool {
    match ns_wire::decode_bind(inner) {
        Ok(b) => {
            b.namespace_root == PROBE_ROOT
                && b.path == PROBE_PATH
                && b.object_id == PROBE_OBJECT
                && b.revision == PROBE_REVISION
        }
        Err(_) => false,
    }
}

#[repr(C)]
pub struct ModuleState {
    syscalls: *const SyscallTable,
    results_in: i32,
    ops_out: i32,
    phase: u8,
    /// The first step has run and `start_ms` holds its clock.
    started: u8,
    start_ms: u32,
    /// When the next re-proposal is due.
    propose_at_ms: u32,
    /// When the verdict line is next due.
    report_at_ms: u32,
    buf: [u8; 4400],
    /// Reassembly for `metadata_results`. The plane can answer with
    /// several records in one read — its own boot record's commit, a
    /// refusal and a bind's can all land together — and a read can end
    /// mid-record.
    asm: [u8; 4400],
    asm_len: usize,
    /// The verdict, re-emitted on a cadence once reached. A one-shot
    /// line is unobservable here: the network the diagnostic transport
    /// rides comes up as part of this same graph, so anything said in
    /// the first seconds is said to nobody. Repeating it is what makes
    /// it an assertable signal rather than a race.
    verdict: u8,
}

fluxor_rt::module_facts! { state: ModuleState }

/// # Safety
/// The module ABI's constructor: `state_ptr` points to `state_size`
/// zeroed bytes this module owns, `params` to `params_len` bytes, and
/// `syscalls` to the runtime's table, all valid for the call.
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<ModuleState>() {
            return -2;
        }
        let s = &mut *(state as *mut ModuleState);
        s.syscalls = syscalls as *const SyscallTable;
        s.results_in = in_chan;
        s.ops_out = out_chan;
        s.phase = 0;
        s.started = 0;
        s.asm_len = 0;
        s.verdict = 0;
        0
    }
}

/// # Safety
/// The module ABI's step: the state pointer is the state `module_new`
/// initialised, and the runtime steps it from one caller at a time.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut ModuleState);
        let sys = &*s.syscalls;
        let now = wake::now_ms(sys);
        if s.started == 0 {
            s.started = 1;
            s.start_ms = now;
        }
        let elapsed = now.wrapping_sub(s.start_ms);
        let mut w = Wake::new(now);
        if s.phase == 0 {
            // Give the group a moment to elect a leader.
            if elapsed < SETTLE_MS {
                w.at(s.start_ms.wrapping_add(SETTLE_MS));
                w.arm(sys);
                return StepReturn::Continue;
            }
            if !propose(s, sys) {
                s.verdict = 2;
                s.phase = 2;
                s.report_at_ms = now;
            } else {
                s.phase = 1;
                s.propose_at_ms = now.wrapping_add(REPROPOSE_MS);
            }
        }
        if s.phase == 1 {
            // Re-propose until committed: an early Propose can be dropped
            // while the group is still electing. Same correlation
            // semantics (proposer assigns fresh ids; duplicate binds are
            // idempotent at the namespace PIC).
            if elapsed < REPROPOSE_UNTIL_MS && due(now, s.propose_at_ms) {
                let _ = propose(s, sys);
                s.propose_at_ms = now.wrapping_add(REPROPOSE_MS);
            }
            match take_results(s, sys) {
                1 | 2 => {}
                // Patience covers election and dial races. A probe that
                // gives up before the group settles reports flakiness,
                // not failure.
                _ if elapsed > PATIENCE_MS => s.verdict = 3,
                _ => {
                    if elapsed < REPROPOSE_UNTIL_MS {
                        w.at(s.propose_at_ms);
                    }
                    w.at(s.start_ms.wrapping_add(PATIENCE_MS + 1));
                    w.arm(sys);
                    return StepReturn::Continue;
                }
            }
            s.phase = 2;
            s.report_at_ms = now;
        }
        if s.phase == 2 {
            // Verdict reached: repeat it on a cadence so it is observable
            // whenever the transport came up. The stream goes on being
            // taken: the plane hands over every commit or none, so a
            // reader that stops holds it up.
            while (sys.channel_read)(s.results_in, s.asm.as_mut_ptr(), s.asm.len()) > 0 {}
            if due(now, s.report_at_ms) {
                s.report_at_ms = now.wrapping_add(REPORT_MS);
                match s.verdict {
                    1 => dev_log(sys, 3, b"[meta_e2e] PASS".as_ptr(), 15),
                    2 => dev_log(sys, 3, b"[meta_e2e] FAIL mismatch".as_ptr(), 24),
                    _ => dev_log(sys, 3, b"[meta_e2e] FAIL timeout".as_ptr(), 23),
                };
            }
            w.at(s.report_at_ms);
        }
        w.arm(sys);
        StepReturn::Continue
    }
}

/// Offer the probe's bind as a Propose. False when it does not encode.
unsafe fn propose(s: &mut ModuleState, sys: &SyscallTable) -> bool {
    let mut inner = [0u8; 256];
    let Some(inner_len) = encode_probe_bind(&mut inner) else {
        return false;
    };
    let Ok(n) = wire::encode_propose(&mut s.buf, wire::PLANE_NAMESPACE, 0, 0, &inner[..inner_len])
    else {
        return false;
    };
    unsafe { (sys.channel_write)(s.ops_out, s.buf.as_ptr(), n) };
    true
}

/// Take what the plane has committed and judge it: 1 the probe's bind
/// committed, 2 a commit that is not it, 0 nothing decisive yet. Sets
/// `verdict` on 1 or 2.
unsafe fn take_results(s: &mut ModuleState, sys: &SyscallTable) -> u8 {
    loop {
        let space = s.asm.len() - s.asm_len;
        if space == 0 {
            break;
        }
        let n =
            unsafe { (sys.channel_read)(s.results_in, s.asm.as_mut_ptr().add(s.asm_len), space) };
        if n <= 0 {
            break;
        }
        s.asm_len += n as usize;
    }

    let mut off = 0usize;
    let mut verdict = 0u8; // 0 none, 1 pass, 2 mismatch
    while let Ok(Some(len)) = wire::record_len(&s.asm[off..s.asm_len]) {
        let rec_start = off;
        off += len;
        // A refusal the plane is entitled to make before its WAL is
        // open. A probe that treats it as failure reports flakiness — it
        // re-proposes and waits instead.
        if s.asm[rec_start] == wire::OP_ABORTED {
            continue;
        }
        match wire::decode_committed(&s.asm[rec_start..rec_start + len]) {
            // The stream is the whole log's: every node's commits, and
            // the plane's own boot records.
            Ok(c) if !c.head.own() || c.head.plane != wire::PLANE_NAMESPACE => {}
            // A commit the plane can substantiate: the proof carries a
            // log position, not just an opcode saying the word
            // "committed".
            Ok(c) if is_probe_bind(c.inner) && c.proof.index > 0 => {
                verdict = 1;
                break;
            }
            _ => {
                verdict = 2;
                break;
            }
        }
    }
    if off > 0 {
        let remaining = s.asm_len - off;
        let mut i = 0usize;
        while i < remaining {
            s.asm[i] = s.asm[off + i];
            i += 1;
        }
        s.asm_len = remaining;
    }
    if verdict != 0 {
        s.verdict = verdict;
    }
    verdict
}
