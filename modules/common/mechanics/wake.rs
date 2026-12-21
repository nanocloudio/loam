// The one wake window a module arms before it returns `Continue`.
//
// A module is stepped when an input it reads is written, an output it
// found full drains, a provider it asked answers, or a window it armed
// comes due. Every deadline a step leaves pending (a timeout, a retry, a
// report) goes into one `Wake`, and `arm` asks the kernel for the earliest
// of them. Deadlines are wrapping `u32` milliseconds from `now_ms`.
//
// The includer's scope provides `SyscallTable`.

use fluxor_rt::{dev_millis, dev_wake_at, dev_wake_self};

/// The longest window armed at once. A later deadline is armed again when
/// this one fires, so `u32` microseconds never overflow.
const WINDOW_MAX_MS: u32 = 60_000;

/// The module's clock, wrapping milliseconds.
///
/// # Safety
/// `sys` is the runtime's table.
#[inline]
pub unsafe fn now_ms(sys: &super::SyscallTable) -> u32 {
    dev_millis(sys) as u32
}

/// `at` has come: `now` is at or past it, across the wrap.
#[inline]
pub fn due(now: u32, at: u32) -> bool {
    now.wrapping_sub(at) as i32 >= 0
}

/// The earliest deadline a step leaves pending.
pub struct Wake {
    now: u32,
    left_ms: u32,
    again: bool,
}

impl Wake {
    pub fn new(now: u32) -> Self {
        Self {
            now,
            left_ms: u32::MAX,
            again: false,
        }
    }

    /// The step's clock.
    pub fn now(&self) -> u32 {
        self.now
    }

    /// Work is left that the next pass should take up.
    pub fn again(&mut self) {
        self.again = true;
    }

    /// A deadline `ms` from now.
    pub fn within(&mut self, ms: u32) {
        if ms == 0 {
            self.again = true;
        } else if ms < self.left_ms {
            self.left_ms = ms;
        }
    }

    /// A deadline at `at`; one already past steps the module next pass.
    pub fn at(&mut self, at: u32) {
        if due(self.now, at) {
            self.again = true;
        } else {
            self.within(at.wrapping_sub(self.now));
        }
    }

    /// Ask the kernel for it: the next pass, or a window at the earliest
    /// deadline with an eighth of slack. Nothing pending arms nothing.
    ///
    /// # Safety
    /// `sys` is the runtime's table, called from this module's step or
    /// provider dispatch.
    pub unsafe fn arm(&self, sys: &super::SyscallTable) {
        if self.again {
            dev_wake_self(sys);
        } else if self.left_ms != u32::MAX {
            let us = self.left_ms.min(WINDOW_MAX_MS) * 1000;
            dev_wake_at(sys, us, us + (us >> 3).max(500));
        }
    }
}

/// A fold of the state a step can move: two equal marks around a step mean
/// it changed nothing. Each word is folded in order, so two fields that
/// change together never cancel.
pub struct Mark(u64);

impl Default for Mark {
    fn default() -> Self {
        Self::new()
    }
}

impl Mark {
    pub const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    pub fn add(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x0000_0100_0000_01b3);
    }

    pub fn all(&mut self, vs: &[u64]) {
        for v in vs {
            self.add(*v);
        }
    }

    pub fn get(&self) -> u64 {
        self.0
    }
}
