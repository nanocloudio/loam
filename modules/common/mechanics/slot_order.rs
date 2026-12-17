// Key order over a fixed slot arena.
//
// An arena's slots never move, because other state names them by index and
// each is large. What moves is this: one `u16` per slot, the occupied ones
// in key order and the free ones behind them. A key is found by binary
// search, and an ordered walk is a step along the list, so neither reads
// the arena from end to end.
//
// The caller owns the keys and the comparison. All zero is an empty order,
// so a module that zeroes its state in place needs no further setup.

#[repr(C)]
pub struct SlotOrder<const N: usize> {
    /// Occupied slots: `at[..len]`, in key order.
    len: u32,
    /// Slots ever used. `at[len..used]` are the free ones among them, and
    /// a slot past `used` has never been taken.
    used: u32,
    at: [u16; N],
}

impl<const N: usize> SlotOrder<N> {
    const FITS: () = assert!(N <= 1 << 16, "a slot index is a u16");

    pub const fn new() -> Self {
        let () = Self::FITS;
        Self {
            len: 0,
            used: 0,
            at: [0; N],
        }
    }

    /// Occupied slots.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The slot at place `i` in key order.
    pub fn get(&self, i: usize) -> Option<usize> {
        if i >= self.len as usize {
            return None;
        }
        self.at.get(i).map(|&s| s as usize)
    }

    /// Where a key is, or where it would go: `cmp` orders a slot's key
    /// against it.
    pub fn seek(&self, mut cmp: impl FnMut(usize) -> core::cmp::Ordering) -> Result<usize, usize> {
        let (mut lo, mut hi) = (0usize, self.len as usize);
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let Some(&slot) = self.at.get(mid) else {
                break;
            };
            match cmp(slot as usize) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Equal => return Ok(mid),
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        Err(lo)
    }

    /// Take a free slot for the key that goes at `place`, as `seek` gave
    /// it. `None` when every slot is occupied.
    pub fn take(&mut self, place: usize) -> Option<usize> {
        let len = self.len as usize;
        if len >= N || place > len {
            return None;
        }
        if self.len == self.used {
            if let Some(a) = self.at.get_mut(len) {
                *a = len as u16;
            }
            self.used += 1;
        }
        let slot = *self.at.get(len)?;
        let mut i = len;
        while i > place {
            self.at[i] = self.at[i - 1];
            i -= 1;
        }
        self.at[place] = slot;
        self.len += 1;
        Some(slot as usize)
    }

    /// Free the slot at `place`.
    pub fn give(&mut self, place: usize) {
        let len = self.len as usize;
        if place >= len || len > N {
            return;
        }
        let slot = self.at[place];
        let mut i = place;
        while i + 1 < len {
            self.at[i] = self.at[i + 1];
            i += 1;
        }
        self.at[len - 1] = slot;
        self.len -= 1;
    }
}

impl<const N: usize> Default for SlotOrder<N> {
    fn default() -> Self {
        Self::new()
    }
}
