#![no_std]
// Loam's placement_router PIC module. The step-body logic lives in
// `modules/common/replicated/placement_router_body.rs`, path-included below;
// this file is the thin `#[no_mangle] extern "C"` glue plus the
// `fluxor_rt::define_params!` schema that lets the fluxor build tool pack a
// YAML `params: { seed_members: [0,1,2] }` field into the TLV blob
// the kernel hands to `module_new`.
use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/replicated/loam_placement_wire.rs"]
pub mod placement_wire;

#[path = "../../common/replicated/placement_router_body.rs"]
pub mod body;

/// TLV parameter schema. `tag = 1` carries the launch-time fleet
/// member list as a raw byte array (one byte per member id, at most
/// `MAX_FLEET`; the build refuses a longer list). The handler hands
/// the bytes to the body's atomic-update path so the epoch ticks to 1
/// before the first `module_step`.
mod params_def {
    use super::body::ModuleState;
    use super::placement_wire::MAX_FLEET;

    fluxor_rt::define_params! {
        ModuleState;
        1, seed_members, str, 0, max MAX_FLEET
            => |s, d, len| {
                if len == 0 || len > MAX_FLEET { return; }
                // Re-use the body's atomic-update path so the epoch
                // bumps + emitted_current resets in one place.
                let slice = core::slice::from_raw_parts(d, len);
                super::body::apply_fleet_update_pub(s, slice);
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
        let rc = body::module_new_impl(in_chan, out_chan, state_ptr, state_size, sys);
        if rc != 0 {
            return rc;
        }
        params_def::parse_tlv(
            &mut *(state_ptr as *mut body::ModuleState),
            params,
            params_len,
        );
        0
    }
}

/// # Safety
/// The module ABI's step: the state pointer is the state `module_new`
/// initialised, and the runtime steps it from one caller at a time.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state_ptr: *mut u8) -> StepReturn {
    unsafe { body::module_step_impl(state_ptr) }
}
