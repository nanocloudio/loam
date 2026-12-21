#![no_std]
// Loam's clustor_bridge PIC module: the metadata plane's one door to a
// Clustor replica group. The step body is
// `modules/common/replicated/clustor_bridge_body.rs`; this file is the
// `#[no_mangle] extern "C"` glue, the parameters and the heartbeat.
//
// Clustor never inspects the command bytes (opaque-command contract,
// consumer_facade.md), so no clustor-side change is required.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use fluxor_sdk::crypto::sha256;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/mechanics/reply_out.rs"]
pub mod reply_out;

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod decision;

#[path = "../../common/replicated/commit_proof.rs"]
pub mod proof;

// Clustor's consumer surface: its apply core, its frames and its channel
// envelopes, mounted from the staged copy so the bridge holds no copy of
// Clustor's wire vocabulary and cannot drift from it. `wire` is the name
// Clustor's own files reach it by.
#[path = "../../../target/fluxor/clustor-common/chan_seam.rs"]
pub mod chan_seam;
#[path = "../../../target/fluxor/clustor-common/committed_core.rs"]
pub mod committed_core;
#[path = "../../../target/fluxor/clustor-common/replica_facade.rs"]
pub mod replica_facade;
#[path = "../../../target/fluxor/clustor-common/types.rs"]
pub mod types;
#[path = "../../../target/fluxor/clustor-common/wire.rs"]
pub mod wire;
#[path = "../../../target/fluxor/clustor-common/wire_channels.rs"]
pub mod wire_channels;
use wire as clustor_wire;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

#[path = "../../common/replicated/clustor_bridge_body.rs"]
pub mod body;
use body::ModuleState;

fluxor_rt::define_params! {
    ModuleState;

    1, group_id, str, 0
        => |s, d, len| { s.group_id = p_group_id(d, len); };
}

/// Fold an operator-supplied group name into 16 bytes of log
/// identity.
///
/// Absent, it stays zero — the honest default, since this bridge
/// cannot know its deployment's name unless told. A name longer than
/// 16 bytes is MIXED rather than truncated, so two groups whose
/// names share a prefix do not collapse to the same source; see
/// `commit_source` for why a shared source is the thing to avoid.
unsafe fn p_group_id(d: *const u8, len: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < len {
        let slot = i % 16;
        out[slot] ^= (*d.add(i)).rotate_left((i / 16) as u32 % 8);
        i += 1;
    }
    out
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
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        let sys = syscalls as *const SyscallTable;
        let rc = body::init(state, state_size, sys);
        if rc != 0 {
            return rc;
        }
        let s = &mut *(state as *mut ModuleState);
        let sys = &*sys;
        // Port order per manifest. Unwired ports resolve to -1.
        s.proposals_in = in_chan;
        s.entries_in = dev_channel_port(sys, 0, 1);
        s.snapshot_ctl_in = dev_channel_port(sys, 0, 2);
        s.parts_in = dev_channel_port(sys, 0, 3);
        s.leader_state_in = dev_channel_port(sys, 0, 4);
        s.commits_out = out_chan;
        s.clustor_out = dev_channel_port(sys, 1, 1);
        s.snapshot_export_out = dev_channel_port(sys, 1, 2);
        s.install_ack_out = dev_channel_port(sys, 1, 3);
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        // Level 3: the diagnostic transport a bring-up watches carries
        // level 3, so a lifecycle signal logged quieter is invisible
        // exactly when it is needed.
        dev_log(sys, 3, b"[clustor_bridge] ready".as_ptr(), 22);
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
        let rc = body::module_step_impl(state);
        let s = &mut *(state as *mut ModuleState);
        if !s.syscalls.is_null() && matches!(rc, StepReturn::Continue) {
            let sys = &*s.syscalls;
            let now = wake::now_ms(sys);
            if wake::due(now, s.beat_at_ms) {
                s.beat_at_ms = now.wrapping_add(BEAT_MS);
                heartbeat(s);
            }
            // Armed whatever telemetry does: the rig scenarios read it.
            let mut w = wake::Wake::new(now);
            w.at(s.beat_at_ms);
            w.arm(sys);
        }
        rc
    }
}

/// Milliseconds between heartbeat lines.
const BEAT_MS: u32 = 2_000;

/// Proposals passed on, commits passed back, captures asked for, images
/// handed over, gaps a stream stopped at, records this module could not place,
/// and the quorum the last commit was proved under. ASCII only, since `dev_log` strips NULs, and eight digits each:
/// a counter that wraps at a hundred reads as "did nothing".
unsafe fn heartbeat(s: &ModuleState) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut m =
        *b"[bridge] f=00000000 c=00000000 s=00000000 i=00000000 g=00000000 e=00000000 q=00000000";
    let mut at = 11usize;
    for v in [
        s.forwarded,
        s.committed,
        s.captures,
        s.images,
        s.gaps,
        s.errors,
        s.last_quorum as u32,
    ] {
        let mut n = v;
        let mut i = at + 8;
        while i > at {
            i -= 1;
            m[i] = HEX[(n & 0xF) as usize];
            n >>= 4;
        }
        at += 11;
    }
    unsafe { dev_log(&*s.syscalls, 3, m.as_ptr(), m.len()) };
}
