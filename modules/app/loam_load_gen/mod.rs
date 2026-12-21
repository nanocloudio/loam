#![no_std]

// Metadata-plane load generator.
//
// Offers `loam_decision_wire` Propose records — each carrying a
// `loam_wire` Bind as its opaque inner payload — into
// `raft_metadata_client.metadata_ops`, which is the same shape the
// plane carries in production. Every record gets a distinct path and a
// distinct correlation id, so a downstream counter can pair each result
// with the request that produced it and no bind collides with another.
//
// Offered load is what this module controls; achieved load is what the
// plane does with it. The two diverge exactly when the plane is
// saturated, which is the measurement worth having, so the generator
// never paces itself off the consumer's progress.
//
// Params (TLV):
//   1  inject_period_ms  milliseconds between batches (default 1)
//   2  batch_per_step    records per batch, capped by
//                        LOAD_GEN_OPS_PER_STEP
//   3  total             records to offer, 0 = unbounded (default 0)
//   4  warmup_ms         milliseconds to wait before the first batch
//   5  report_ms         milliseconds between report lines (default 1000)
//   6  plane           0 = metadata plane (Propose records, default)
//                        1 = namespace surface (bare bind requests)
//   7  roots             namespace roots the records are spread over, in
//                        turn (default 1). A root is in one partition, so
//                        load for several needs several roots.
//
// A bounded run (`total` != 0) reports once more when its last record is
// on the channel and returns `Done`: its output then ends.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/replicated/load_helpers.rs"]
pub mod load_helpers;
use load_helpers::{copy_tag, write_hex_u32};

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

#[path = "../../common/mechanics/loam_wire.rs"]
pub mod wire;

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod decision;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

/// Ceiling on records emitted in one step, whatever `batch_per_step`
/// asks for. The step stays bounded so the scheduler keeps its budget.
///
/// Deliberately NOT `limits::OPS_PER_STEP`: this module's job is to
/// outrun the plane it measures, so pacing it with the plane would
/// make the generator the thing under test. Fixed at 8 on every
/// profile for the same reason — a load figure that moved with the
/// profile would not be comparable across them.
const LOAD_GEN_OPS_PER_STEP: u32 = 8;

/// The namespace root, its last two digits the number of the one in use.
const NAMESPACE_ROOT: [u8; 6] = *b"acme00";

fluxor_rt::define_params! {
    ModuleState;

    1, inject_period_ms, u32, 1
        => |s, d, len| { s.inject_period_ms = p_u32(d, len, 0, 1); };
    2, batch_per_step, u32, 4
        => |s, d, len| { s.batch_per_step = p_u32(d, len, 0, 4); };
    3, total, u32, 0
        => |s, d, len| { s.total = p_u32(d, len, 0, 0); };
    4, warmup_ms, u32, 0
        => |s, d, len| { s.warmup_ms = p_u32(d, len, 0, 0); };
    5, report_ms, u32, 1000
        => |s, d, len| { s.report_ms = p_u32(d, len, 0, 1000); };
    6, plane, u32, PLANE_METADATA
        => |s, d, len| { s.plane = p_u32(d, len, 0, PLANE_METADATA); };
    7, roots, u32, 1
        => |s, d, len| { s.roots = p_u32(d, len, 0, 1); };
}

/// Offer Propose records into the replicated metadata plane
/// (`raft_metadata_client.metadata_ops`).
pub const PLANE_METADATA: u32 = 0;
/// Offer bare bind requests into a namespace surface
/// (`namespace_router.requests`), which proposes them itself when it
/// is wired in replicated mode. Same load, entered a layer higher.
pub const PLANE_NAMESPACE: u32 = 1;

#[repr(C)]
pub struct ModuleState {
    syscalls: *const SyscallTable,
    out_chan: i32,
    /// The first step has set the clocks below.
    started: u8,
    /// When the next batch is due (`wake::now_ms`).
    batch_at_ms: u32,
    /// Sequence behind both the bind path and the correlation id, so
    /// every offered record is distinguishable from every other.
    seq: u32,
    emitted: u32,
    /// Records the channel refused. Offered-minus-emitted is the
    /// generator's own backpressure, distinct from the plane refusing a
    /// proposal it accepted off the channel.
    refused: u32,
    inject_period_ms: u32,
    batch_per_step: u32,
    total: u32,
    warmup_ms: u32,
    report_ms: u32,
    plane: u32,
    roots: u32,
    /// Which root the next record is for.
    root_at: u32,
    last_report_ms: u32,
    window_offered: u32,
    window_emitted: u32,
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
    out_chan: i32,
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
        s.out_chan = out_chan;
        s.started = 0;
        s.seq = 0;
        s.emitted = 0;
        s.refused = 0;
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        if s.inject_period_ms == 0 {
            s.inject_period_ms = 1;
        }
        if s.report_ms == 0 {
            s.report_ms = 1000;
        }
        s.window_offered = 0;
        s.window_emitted = 0;
        0
    }
}

/// Report write attempts against records accepted.
///
/// Without both numbers a shortfall downstream is unattributable: a
/// plane committing below the offered rate and a generator that never
/// got its records onto the channel look identical from the consumer's
/// end.
///
/// `o` counts write attempts and `e` counts records the channel took,
/// so `o - e` is this module's own backpressure. A refused write is
/// retried with the same sequence once the channel drains rather than
/// skipped — the
/// generator is lossless by construction — which is why a retried
/// record shows up in `o` more than once. `E` and `R` are the same
/// two quantities since boot.
/// `w` is the window's length in milliseconds.
unsafe fn emit_report(s: &mut ModuleState, syscalls: &SyscallTable, now: u32) {
    let mut line = [0u8; 96];
    let mut pos = 0usize;
    pos += copy_tag(&mut line[pos..], b"[loam-lg] w=");
    pos += write_hex_u32(&mut line[pos..], now.wrapping_sub(s.last_report_ms));
    pos += copy_tag(&mut line[pos..], b" o=");
    pos += write_hex_u32(&mut line[pos..], s.window_offered);
    pos += copy_tag(&mut line[pos..], b" e=");
    pos += write_hex_u32(&mut line[pos..], s.window_emitted);
    pos += copy_tag(&mut line[pos..], b" E=");
    pos += write_hex_u32(&mut line[pos..], s.emitted);
    pos += copy_tag(&mut line[pos..], b" R=");
    pos += write_hex_u32(&mut line[pos..], s.refused);
    dev_log(syscalls, 3, line.as_ptr(), pos);
    s.last_report_ms = now;
    s.window_offered = 0;
    s.window_emitted = 0;
}

/// A bounded run has offered every record it was asked for.
fn finished(s: &ModuleState) -> bool {
    s.total != 0 && s.emitted >= s.total
}

/// Write `value` as `width` lowercase hex digits ending at `end`.
fn write_hex(dst: &mut [u8], end: usize, width: usize, value: u32) {
    let mut n = value;
    let mut i = end;
    let mut w = 0;
    while w < width {
        i -= 1;
        dst[i] = HEX[(n & 0xF) as usize];
        n >>= 4;
        w += 1;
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
        let syscalls = match s.syscalls.as_ref() {
            Some(t) => t,
            None => return StepReturn::error(-1),
        };
        if s.out_chan < 0 {
            return StepReturn::Done;
        }
        let now = wake::now_ms(syscalls);
        if s.started == 0 {
            s.started = 1;
            s.batch_at_ms = now.wrapping_add(s.warmup_ms);
            s.last_report_ms = now;
        }

        if wake::due(now, s.last_report_ms.wrapping_add(s.report_ms)) {
            emit_report(s, syscalls, now);
        }

        if !wake::due(now, s.batch_at_ms) {
            return arm(s, syscalls, now, false);
        }

        let mut budget = s.batch_per_step;
        if budget > LOAD_GEN_OPS_PER_STEP {
            budget = LOAD_GEN_OPS_PER_STEP;
        }

        let mut done: u32 = 0;
        while done < budget {
            if s.total != 0 && s.emitted >= s.total {
                break;
            }

            let mut path_bytes = *b"/p000000";
            write_hex(&mut path_bytes, 8, 6, s.seq);
            let mut root = NAMESPACE_ROOT;
            write_hex(&mut root, 6, 2, s.root_at);
            let mut oid_bytes = *b"o000000";
            write_hex(&mut oid_bytes, 7, 6, s.seq);

            let mut inner = [0u8; 160];
            let inner_len = match wire::encode_bind(
                &mut inner,
                &root,
                &path_bytes,
                &oid_bytes,
                0,
                s.seq as u64 + 1,
                &wire::BindMeta::NONE,
                wire::COND_ANY,
                0,
            ) {
                Ok(n) => n,
                Err(_) => break,
            };

            // Entering at the namespace surface means offering the bind
            // itself; entering at the metadata plane means offering it
            // already wrapped as a proposal. The payload is the same
            // record either way, which is what makes the two comparable.
            let mut buf = [0u8; 128];
            let n = if s.plane == PLANE_NAMESPACE {
                if inner_len > buf.len() {
                    break;
                }
                buf[..inner_len].copy_from_slice(&inner[..inner_len]);
                inner_len
            } else {
                // Correlation ids start at 1: zero is reserved as
                // "untagged" and would make the record unaddressable.
                match decision::encode_propose(
                    &mut buf,
                    decision::PLANE_NAMESPACE,
                    0,
                    s.seq.wrapping_add(1),
                    &inner[..inner_len],
                ) {
                    Ok(n) => n,
                    Err(_) => break,
                }
            };

            s.window_offered = s.window_offered.wrapping_add(1);
            let wrote = (syscalls.channel_write)(s.out_chan, buf.as_ptr(), n);
            if wrote != n as i32 {
                // The channel is full: the plane is not draining as fast
                // as this batch offers. The refused write wakes this
                // module once the channel drains, and the batch goes on
                // from this record then.
                s.refused = s.refused.wrapping_add(1);
                return arm(s, syscalls, now, true);
            }
            s.seq = s.seq.wrapping_add(1);
            s.root_at += 1;
            if s.root_at >= s.roots {
                s.root_at = 0;
            }
            s.emitted = s.emitted.wrapping_add(1);
            s.window_emitted = s.window_emitted.wrapping_add(1);
            done += 1;
        }
        if finished(s) {
            emit_report(s, syscalls, now);
            return StepReturn::Done;
        }
        s.batch_at_ms = now.wrapping_add(s.inject_period_ms);
        arm(s, syscalls, now, false)
    }
}

/// Arm the next report and, unless a refused write waits on the channel,
/// the next batch.
unsafe fn arm(s: &ModuleState, syscalls: &SyscallTable, now: u32, blocked: bool) -> StepReturn {
    let mut w = wake::Wake::new(now);
    w.at(s.last_report_ms.wrapping_add(s.report_ms));
    if !blocked {
        w.at(s.batch_at_ms);
    }
    w.arm(syscalls);
    StepReturn::Continue
}

const HEX: [u8; 16] = *b"0123456789abcdef";
