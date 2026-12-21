#![no_std]

// Loam's raft_metadata_client PIC module. Implements the proposer
// adapter between the public-surface PICs (namespace_router,
// object_index) and a Clustor replica group.
//
// The step body lives in `modules/common/replicated/raft_proposer_body.rs`;
// this file is the `#[no_mangle] extern "C"` glue and the
// `fluxor_rt::define_params!` schema for `wal_path` + `mode`.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/mechanics/loam_hash.rs"]
pub mod hash;

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod wire;

#[path = "../../common/mechanics/fs_names.rs"]
pub mod fs_names;

#[path = "../../common/mechanics/reply_out.rs"]
pub mod reply_out;

#[path = "../../common/mechanics/wal_io.rs"]
pub mod wal;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

#[path = "../../common/replicated/raft_proposer_body.rs"]
pub mod body;

mod params_def {
    use super::body::{
        ModuleState, MAX_PARTITIONS, MODE_REPLICATED, MODE_SINGLE_REPLICA, WAL_PATH_BUF,
    };
    use fluxor_rt::*;

    fluxor_rt::define_params! {
        ModuleState;
        1, wal_path, str, 0
            => |s, d, len| {
                if len == 0 || len > WAL_PATH_BUF { return; }
                let mut i = 0usize;
                while i < len {
                    s.wal_path[i] = *d.add(i);
                    i += 1;
                }
                s.wal_path_len = len as u16;
            };
        2, mode, u8, MODE_SINGLE_REPLICA as u32
            => |s, d, len| {
                if len == 0 { return; }
                let m = *d;
                s.mode = if m == MODE_REPLICATED { MODE_REPLICATED } else { MODE_SINGLE_REPLICA };
            };
        3, self_id, u8, 0
            => |s, d, len| {
                if len == 0 { return; }
                s.self_id = *d;
            };
        // How many partitions the group hosts, as its `consensus` and
        // `durability` are told and as the consumers are.
        4, partitions, u16, 1
            => |s, d, len| {
                s.partitions = p_u16(d, len, 0, 1).clamp(1, MAX_PARTITIONS as u16);
            };
    }
}

fluxor_rt::module_facts! { state: body::ModuleState }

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
    state_ptr: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        let sys = syscalls as *const SyscallTable;
        // The kernel hands the first manifest input as `in_chan`
        // (= `metadata_ops`) and the first declared output as
        // `out_chan` (= `metadata_results`). The optional Clustor
        // channels are looked up by port index: clustor_requests =
        // out[1], clustor_commits = in[1]. Unwired ports resolve to
        // -1 and the body stays in single-replica mode.
        let clustor_out = dev_channel_port(&*sys, 1, 1);
        let clustor_in = dev_channel_port(&*sys, 0, 1);
        let rc = body::module_new_full_impl(
            in_chan,
            clustor_out,
            out_chan,
            clustor_in,
            state_ptr,
            state_size,
            sys,
        );
        if rc != 0 {
            return rc;
        }
        params_def::parse_tlv(
            &mut *(state_ptr as *mut body::ModuleState),
            params,
            params_len,
        );
        // Only arms the WAL's open and replay: no `fs` call may wait on
        // the device inside this constructor, so the steps run them. A
        // failed open is reported through the heartbeat and by refusing
        // proposals, not by refusing to instantiate: a module that never
        // starts never steps, so its absence is the only symptom and the
        // cause is invisible. Nothing is logged here — the network the
        // diagnostic transport rides comes up as part of this same
        // graph, so an init-time line has nowhere to go.
        let _ = body::begin_wal_boot_from_state(state_ptr);
        0
    }
}

/// # Safety
/// The module ABI's step: the state pointer is the state `module_new`
/// initialised, and the runtime steps it from one caller at a time.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state_ptr: *mut u8) -> StepReturn {
    // The heartbeat first: the step arms its next line with everything
    // else it leaves pending.
    unsafe { heartbeat(state_ptr) };
    unsafe { body::module_step_impl(state_ptr) }
}

/// Milliseconds between heartbeat lines. The composed-node gate and the
/// metadata-plane rig scenarios read them, so they run whether or not
/// telemetry is collected.
const BEAT_MS: u32 = 2_000;

/// Periodic heartbeat: what the plane has taken in and what it has
/// resolved.
///
/// Without it, a proposer that never opened its WAL and a proposer with
/// nothing to do are both simply silent — which is the pair a bring-up
/// most needs to tell apart, and telling them apart from outside is
/// otherwise guesswork. Fields: `w` the WAL descriptor (a leading `-`
/// means it is not open: `-0000000b`, `RETRY`, while the open is still
/// undecided, otherwise the provider's refusal code), `p`/`c`/`a`
/// proposals taken in, committed and refused, `e` decode and append
/// failures, `q` in flight, `b` partitions whose boot record has not
/// committed, so whose reads are still gated.
unsafe fn heartbeat(state_ptr: *mut u8) {
    if state_ptr.is_null() {
        return;
    }
    let s = &mut *(state_ptr as *mut body::ModuleState);
    let sys = match s.syscalls.as_ref() {
        Some(t) => t,
        None => return,
    };
    let now = wake::now_ms(sys);
    if !wake::due(now, s.beat_at_ms) {
        return;
    }
    s.beat_at_ms = now.wrapping_add(BEAT_MS);
    let mut line =
        *b"[loam-mp] wal=+00000000 p=00000000 c=00000000 a=00000000 e=00000000 q=00000000 b=00000000";
    // Report the descriptor when the WAL opened, and the provider's
    // refusal code when it did not — the code is what separates "no
    // such path" from "the provider rejected the name".
    let (sign_at, hex_at) = (14usize, 15usize);
    let wal_field = if s.wal_file >= 0 {
        s.wal_file
    } else {
        s.wal_open_rc
    };
    if wal_field < 0 {
        line[sign_at] = b'-';
    }
    write_hex(&mut line, hex_at, wal_field.unsigned_abs());
    write_hex(&mut line, 26, s.proposed);
    write_hex(&mut line, 37, s.committed);
    write_hex(&mut line, 48, s.aborted);
    write_hex(&mut line, 59, s.apply_errors);
    write_hex(&mut line, 70, body::in_flight(state_ptr));
    write_hex(&mut line, 81, body::boots_outstanding(s));
    dev_log(sys, 3, line.as_ptr(), line.len());
}

fn write_hex(dst: &mut [u8], at: usize, value: u32) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut n = value;
    let mut i = at + 8;
    while i > at {
        i -= 1;
        dst[i] = HEX[(n & 0xF) as usize];
        n >>= 4;
    }
}

// Panic handler comes from `runtime.rs` via the include! above.
