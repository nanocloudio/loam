#![no_std]
// Loam's namespace_router PIC module. The step-body logic lives in
// `modules/common/mechanics/namespace_pic_body.rs`, path-included below; this
// file is the thin `#[no_mangle] extern "C"` glue plus the
// `fluxor_rt::define_params!` schema that lets the fluxor build tool pack a
// YAML `params: { wal_path: "..." }` field into the TLV blob the
// kernel hands to `module_new`.
use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

// Pulls in memset / memcpy / panic helpers the embedded linker
// needs when the module body initializes fixed-size arrays or uses
// non-trivial slice indexing. See `fluxor/modules/sdk/runtime.rs`.
use fluxor_rt::*;

#[path = "../../common/mechanics/loam_change_wire.rs"]
pub mod change_wire;

#[path = "../../common/mechanics/loam_hash.rs"]
pub mod hash;

#[path = "../../common/mechanics/slot_order.rs"]
pub mod order;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/mechanics/reply_out.rs"]
pub mod reply_out;

#[path = "../../common/mechanics/fs_names.rs"]
pub mod fs_names;

#[path = "../../common/mechanics/loam_wire.rs"]
pub mod wire;

#[path = "../../common/mechanics/namespace_pic_state.rs"]
pub mod state;

#[path = "../../common/mechanics/wal_io.rs"]
pub mod wal;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

#[path = "../../common/mechanics/loam_snapshot.rs"]
pub mod snapshot;

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod decision;

#[path = "../../common/mechanics/namespace_pic_body.rs"]
pub mod body;

/// TLV parameter schema. `tag = 1` carries `wal_path` as a UTF-8
/// byte string; the handler copies bytes into the inline buffer on
/// `ModuleState` and records the length. `tag = 2` is `sub_quota`, the
/// subscriptions one workload owner may hold. The PIC mod.rs then arms the
/// boot with `body::open_wal_from_state`; `module_step` opens and
/// replays the file.
///
/// Tag 0 is reserved; `0xFF` is the TLV end marker.
mod params_def {
    use super::body::{ModuleState, WAL_PATH_BUF};
    use super::{p_u16, p_u32};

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
        // Subscriptions one workload owner may hold; 0 (or absent)
        // takes the register's default, `NAMESPACE_SUB_QUOTA`.
        2, sub_quota, u32, 0
            => |s, d, len| { s.sub_quota = p_u32(d, len, 0, 0); };
        // How many partitions the metadata plane hosts, as its
        // `raft_metadata_client` is told. Judged by `set_partitions`.
        3, partitions, u16, 1
            => |s, d, len| { s.partitions = p_u16(d, len, 0, 1); };
    }
}

// The heap the subscription records come from: the declared figure is
// the base the manifest's `heap_per_demand` adds the graph's planned
// subscriptions to (`pack` holds the two equal).
fluxor_rt::module_facts! { state: body::ModuleState, arena: body::SUB_ARENA_BASE }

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
        // Init the channel/arena state. `wal_file = -1` and
        // `wal_path_len = 0` until/unless the TLV handler runs.
        let rc = body::module_new_impl(in_chan, out_chan, state_ptr, state_size, sys);
        if rc != 0 {
            return rc;
        }

        params_def::parse_tlv(
            &mut *(state_ptr as *mut body::ModuleState),
            params,
            params_len,
        );

        // Replication channels (manifest: metadata_ops = out[1],
        // committed = in[1]). Unwired ports resolve to -1 and the
        // body stays in direct-apply mode.
        let metadata_ops = dev_channel_port(&*sys, 1, 1);
        let committed = dev_channel_port(&*sys, 0, 1);
        let snapshot_parts = dev_channel_port(&*sys, 1, 3);
        let partitions = (*(state_ptr as *const body::ModuleState)).partitions;
        body::set_replication_channels(state_ptr, metadata_ops, committed);
        let rc = body::set_partitions(state_ptr, partitions, snapshot_parts);
        if rc != 0 {
            return rc;
        }

        // If a wal path was set, arm the boot that opens + replays it.
        // Nothing is asked of the provider here: no `fs` call waits on
        // the device, so the open, its name fence, the snapshot open
        // and the replay run from `module_step`, which serves nothing
        // until they are done. Returns 0 when no path is configured, so
        // a channel-only graph profile is fine.
        body::open_wal_from_state(state_ptr)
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
        // The heartbeat first: the step arms its next line with
        // everything else it leaves pending.
        let s = &mut *(state_ptr as *mut body::ModuleState);
        if s.replicated != 0 && !s.syscalls.is_null() {
            let now = wake::now_ms(&*s.syscalls);
            if wake::due(now, s.beat_at_ms) {
                heartbeat(s);
                s.beat = s.beat.wrapping_add(1);
                s.beat_at_ms = now.wrapping_add(BEAT_MS);
            }
        }
        body::module_step_impl(state_ptr)
    }
}

/// Milliseconds between heartbeat lines. The multi-node and composed-node
/// gates read them, so they run whether or not telemetry is collected.
const BEAT_MS: u32 = 2_000;

/// Where each partition's state is in the group's log, one a beat: the
/// partition, its position, whether it answers reads, then records applied
/// and refused, captures written and images put in place. Replicas at one
/// position have applied the same log.
unsafe fn heartbeat(s: &body::ModuleState) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let beat = s.beat as usize;
    let Some(p) = s
        .parts
        .iter()
        .take(s.partitions as usize)
        .nth(beat & (body::NS_PARTITIONS - 1))
    else {
        return;
    };
    let at = beat & (body::NS_PARTITIONS - 1);
    let mut m =
        *b"[ns] p=00000000 i=00000000 r=00000000 a=00000000 e=00000000 s=00000000 m=00000000";
    let mut pos = 7usize;
    for v in [
        at as u32,
        p.index as u32,
        u32::from(p.serving()),
        s.ops_applied,
        s.apply_errors,
        s.captures,
        s.images,
    ] {
        let mut n = v;
        let mut i = pos + 8;
        while i > pos {
            i -= 1;
            m[i] = HEX[(n & 0xF) as usize];
            n >>= 4;
        }
        pos += 11;
    }
    dev_log(&*s.syscalls, 3, m.as_ptr(), m.len());
}

// ── storage.namespace provider exports ─────────────────────────────
//
// The loader registers a contract provider by resolving these two
// symbols. Without them a manifest's `provides = ["storage.namespace"]`
// advertises a surface nothing can reach.

/// # Safety
/// The loader passes this module's own state pointer, a caller `arg`
/// valid for `arg_len` bytes and a disjoint `data` valid for `data_len`.
#[export_name = "module_provider_dispatch"]
#[link_section = ".text.module_provider_dispatch"]
pub unsafe extern "C" fn namespace_provider_dispatch(
    state_ptr: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    body::provider_dispatch_impl(state_ptr, handle, opcode, arg, arg_len, data, data_len)
}

// Panic handler comes from `runtime.rs` via the include! above.
