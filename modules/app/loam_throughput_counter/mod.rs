#![no_std]

// Metadata-plane throughput counter.
//
// Drains `loam_decision_wire` results and reports what the plane
// actually resolved, per window and since boot:
//
//   [loam-tp] w=NNNNNNNN c=NNNNNNNN a=NNNNNNNN C=NNNNNNNN A=NNNNNNNN
//
//   w  ms in the window           c/a  committed/aborted this window
//   C/A  committed/aborted since boot          (all values hex)
//
// Counting RECORDS, not bytes, is the whole point: a Committed carries
// a variable-length payload, so a byte count reports payload size
// rather than operations resolved. The per-window pair is what a rate
// is read from; the totals are what a soak is checked against.
//
// Aborted is reported beside Committed rather than folded into it — a
// plane that refuses everything and a plane that commits everything
// both look busy, and only the split tells them apart.
//
// `stream` selects what the input carries. The plane emits decision
// records; a public surface emits an acknowledgement per operation —
// the opcode it applied, with the fence it achieved, or a refusal. Both
// resolve into the same committed/refused pair, so both are counted the
// same way and read the same way — but a surface's acks are not
// decision records, and parsing them as such would report every one of
// them as malformed.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

#[path = "../../common/replicated/load_helpers.rs"]
pub mod load_helpers;
use load_helpers::{copy_tag, write_hex_u32};

#[path = "../../common/mechanics/loam_decision_wire.rs"]
pub mod wire;

#[path = "../../common/mechanics/wake.rs"]
pub mod wake;

#[path = "../../common/mechanics/loam_limits.rs"]
pub mod limits;

// A surface's acks: its write acks carry the fence they achieved, so an
// ack is framed by the namespace wire rather than taken a byte at a time.
#[path = "../../common/mechanics/loam_wire.rs"]
pub mod ns_wire;

const READ_BUF: usize = 512;
/// Reassembly for records that span reads. Sized past the largest
/// record the plane emits so a single record always fits.
const ASM: usize = 8192;
const MAX_DRAIN_PER_STEP: u32 = 32;

fluxor_rt::define_params! {
    ModuleState;

    1, report_ms, u32, 1000
        => |s, d, len| { s.report_ms = p_u32(d, len, 0, 1000); };

    2, stream, u32, STREAM_DECISIONS
        => |s, d, len| { s.stream = p_u32(d, len, 0, STREAM_DECISIONS); };
}

/// Input carries `loam_decision_wire` records from the metadata plane.
const STREAM_DECISIONS: u32 = 0;
/// Input carries a public surface's acknowledgements (`loam_wire`).
const STREAM_ACKS: u32 = 1;

#[repr(C)]
pub struct ModuleState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    /// The first step has set `last_report_ms`.
    started: u8,
    last_report_ms: u32,
    report_ms: u32,
    stream: u32,
    window_committed: u32,
    window_aborted: u32,
    total_committed: u32,
    total_aborted: u32,
    /// Records whose opcode the wire does not know. A non-zero value
    /// means this channel is carrying something that is not a decision
    /// record, which invalidates the rate above it.
    unparsed: u32,
    asm: [u8; ASM],
    asm_len: usize,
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
        s.in_chan = in_chan;
        s.started = 0;
        s.last_report_ms = 0;
        s.window_committed = 0;
        s.window_aborted = 0;
        s.total_committed = 0;
        s.total_aborted = 0;
        s.unparsed = 0;
        s.asm_len = 0;
        s.stream = STREAM_DECISIONS;
        set_defaults(s);
        if !params.is_null() && params_len >= 4 {
            parse_tlv(s, params, params_len);
        }
        if s.report_ms == 0 {
            s.report_ms = 1000;
        }
        0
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
        let now = wake::now_ms(syscalls);
        if s.started == 0 {
            s.started = 1;
            s.last_report_ms = now;
        }
        let mut w = wake::Wake::new(now);

        if s.in_chan >= 0 {
            let mut drained: u32 = 0;
            while drained < MAX_DRAIN_PER_STEP {
                let space = ASM - s.asm_len;
                if space < READ_BUF {
                    break;
                }
                let n =
                    (syscalls.channel_read)(s.in_chan, s.asm.as_mut_ptr().add(s.asm_len), READ_BUF);
                if n <= 0 {
                    break;
                }
                s.asm_len += n as usize;
                drained = drained.wrapping_add(1);
                if drained == MAX_DRAIN_PER_STEP || ASM - s.asm_len < READ_BUF {
                    // Bytes left unread do not wake this module again.
                    w.again();
                }
            }

            let mut off = 0usize;
            if s.stream == STREAM_ACKS {
                // An applied write echoes its opcode (and carries its
                // fence); a refusal is a bare `NAK_*` byte.
                loop {
                    match ns_wire::response_record_len(&s.asm[off..s.asm_len]) {
                        Ok(Some(len)) => {
                            let op = s.asm[off];
                            if op == ns_wire::OP_BIND
                                || op == ns_wire::OP_RENAME
                                || op == ns_wire::OP_UNBIND
                            {
                                s.window_committed = s.window_committed.wrapping_add(1);
                                s.total_committed = s.total_committed.wrapping_add(1);
                            } else {
                                s.window_aborted = s.window_aborted.wrapping_add(1);
                                s.total_aborted = s.total_aborted.wrapping_add(1);
                            }
                            off += len;
                        }
                        Ok(None) => break,
                        Err(_) => {
                            s.unparsed = s.unparsed.wrapping_add(1);
                            off += 1;
                        }
                    }
                }
            } else {
                loop {
                    match wire::record_len(&s.asm[off..s.asm_len]) {
                        Ok(Some(len)) => {
                            match s.asm[off] {
                                wire::OP_COMMITTED if answers(&s.asm[off..off + len]) => {
                                    s.window_committed = s.window_committed.wrapping_add(1);
                                    s.total_committed = s.total_committed.wrapping_add(1);
                                }
                                wire::OP_ABORTED => {
                                    s.window_aborted = s.window_aborted.wrapping_add(1);
                                    s.total_aborted = s.total_aborted.wrapping_add(1);
                                }
                                // The rest of the group's stream: other
                                // nodes' commits, boot records, captures
                                // and images.
                                _ => {}
                            }
                            off += len;
                        }
                        // Incomplete tail: keep it for the next read.
                        Ok(None) => break,
                        // Not a decision record. Skip one byte to resync
                        // rather than stall on a stream we cannot parse.
                        Err(_) => {
                            s.unparsed = s.unparsed.wrapping_add(1);
                            off += 1;
                        }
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
        }

        if wake::due(now, s.last_report_ms.wrapping_add(s.report_ms)) {
            emit_report(s, syscalls, now);
            s.last_report_ms = now;
            s.window_committed = 0;
            s.window_aborted = 0;
        }
        // The report line is read by the load gates: it runs whether or
        // not telemetry is collected.
        w.at(s.last_report_ms.wrapping_add(s.report_ms));
        w.arm(syscalls);
        StepReturn::Continue
    }
}

/// Whether a `Committed` record is the outcome of an operation this node
/// was asked for.
fn answers(rec: &[u8]) -> bool {
    wire::decode_committed(rec).is_ok_and(|c| c.head.own() && c.head.plane != wire::PLANE_BOOT)
}

unsafe fn emit_report(s: &ModuleState, syscalls: &SyscallTable, now: u32) {
    let mut line = [0u8; 96];
    let mut pos = 0usize;
    pos += copy_tag(&mut line[pos..], b"[loam-tp] w=");
    pos += write_hex_u32(&mut line[pos..], now.wrapping_sub(s.last_report_ms));
    pos += copy_tag(&mut line[pos..], b" c=");
    pos += write_hex_u32(&mut line[pos..], s.window_committed);
    pos += copy_tag(&mut line[pos..], b" a=");
    pos += write_hex_u32(&mut line[pos..], s.window_aborted);
    pos += copy_tag(&mut line[pos..], b" C=");
    pos += write_hex_u32(&mut line[pos..], s.total_committed);
    pos += copy_tag(&mut line[pos..], b" A=");
    pos += write_hex_u32(&mut line[pos..], s.total_aborted);
    if s.unparsed != 0 {
        pos += copy_tag(&mut line[pos..], b" bad=");
        pos += write_hex_u32(&mut line[pos..], s.unparsed);
    }
    dev_log(syscalls, 3, line.as_ptr(), pos);
}
