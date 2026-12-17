// In-arena namespace state machine for the namespace_router PIC.
//
// PIC modules are no_std and arena-bounded. Real namespaces have
// millions of bindings; a PIC arena holds tens to hundreds. The PIC
// is therefore a HOT-PATH CACHE of recently-committed bindings, not
// the durable state — that lives in WAL + Raft log, accessible via
// other modules or host paths.
//
// State shape: a fixed-size array of binding slots that never move,
// and their indices in key order (`slot_order`), root then path. A
// lookup is a binary search and a listing or a merge steps along the
// order. Capacity is set at compile time via the const generic so
// different PIC builds can pick different sizes.
//
// IDENTITY IS THE KEY BYTES. Each slot stores the full root and path,
// and they are what a lookup compares. The ceilings in
// `loam_limits.rs` are what make this affordable: a key that is
// accepted is a key that fits inline, enforced by refusal at the
// wire, so the comparison is always definitive and every bound key
// is listable.
//
// Same code compiles under no_std (PIC) and under std (host tests).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceKindCode {
    File,
    Directory,
    Object,
    Volume,
    Symlink,
}

impl NamespaceKindCode {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::File),
            1 => Some(Self::Directory),
            2 => Some(Self::Object),
            3 => Some(Self::Volume),
            4 => Some(Self::Symlink),
            _ => None,
        }
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Self::File => 0,
            Self::Directory => 1,
            Self::Object => 2,
            Self::Volume => 3,
            Self::Symlink => 4,
        }
    }
}

/// Key ceilings. These are `loam_limits.rs`'s numbers, re-exported
/// under the names this module's consumers already use; they are
/// not independent knobs. Every one of them is enforced by refusal
/// at the wire, so a key that reaches this state machine always
/// fits inline.
pub use super::limits::{
    CONTENT_TYPE_MAX, KEY_REF_MAX, MAX_OBJECT_ID, MAX_PATH as MAX_LIST_PATH,
    MAX_ROOT as MAX_LIST_ROOT,
};

/// What a binding records besides its target: when its writer was
/// admitted, the size of what it bound, its content type, the name of the
/// key that sealed it, and its retention and hold. All of it arrives in
/// the record, so every replica and every replay stores the same values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta<'a> {
    pub stamp_ms: u64,
    pub size: u64,
    pub content_type: &'a [u8],
    pub key_ref: &'a [u8],
    pub retain_until_ms: u64,
    pub hold: bool,
}

impl Meta<'_> {
    pub const NONE: Meta<'static> = Meta {
        stamp_ms: 0,
        size: 0,
        content_type: &[],
        key_ref: &[],
        retain_until_ms: 0,
        hold: false,
    };
}

/// Whether a binding with this retention and hold refuses change at `now`,
/// a time the record being judged carries. A hold refuses until it is
/// cleared; retention until `now` has passed it. A record stamped 0, from a
/// platform with no wall clock, has passed nothing.
pub fn retained_at(retain_until_ms: u64, hold: bool, now: u64) -> bool {
    hold || (retain_until_ms != 0 && now <= retain_until_ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingSlot {
    /// FNV-1a of the root, which names the partition the key is in.
    pub namespace_hash: u64,
    pub object_id_hash: u64,
    pub revision: u64,
    pub kind: u8,
    pub occupied: bool,
    /// Full ObjectId bytes, stored inline so OP_LOOKUP can return
    /// the original id (not just its hash). `object_id_len = 0`
    /// when the binder supplied no id at all — the hash is still
    /// authoritative.
    pub object_id_bytes: [u8; MAX_OBJECT_ID],
    pub object_id_len: u8,
    /// Inline path bytes. Always the whole path of a bound key —
    /// `path_len = 0` means the slot is free or a tombstone, never
    /// "bound but too long to store", which is a state the wire's
    /// refusal makes unreachable. `u16` because MAX_LIST_PATH is
    /// 1024 on the host profile.
    pub path_bytes: [u8; MAX_LIST_PATH],
    pub path_len: u16,
    pub root_bytes: [u8; MAX_LIST_ROOT],
    pub root_len: u8,
    /// 1 = this slot's CURRENT revision is covered by the DURABLE
    /// on-disk snapshot, making it evictable. Any mutation clears
    /// it.
    pub snapshotted: u8,
    /// Compactor emit tag: set to the running compaction's
    /// generation byte when this slot's key has been merged into
    /// the not-yet-durable new snapshot; promoted to `snapshotted`
    /// only at durable finish. Any mutation clears it, so a slot
    /// freed and reused mid-compaction can never be mismarked.
    pub cmp_emitted: u8,
    /// Absolute expiry, in whatever millisecond epoch the operator's
    /// own nodes use. 0 means never.
    ///
    /// The PIC does NOT decide when this has passed — it has no
    /// clock it should be asserting into a durability record. It
    /// stores the number and compares it against a `now` the SWEEP
    /// DRIVER supplies, which is the host that already stamps
    /// `now_millis()` onto composed writes. So the store enforces
    /// "expire at T"; whose clock T is measured against stays the
    /// operator's problem, stated rather than hidden.
    pub expires_at: u64,
    /// Object lock. While set, this binding refuses rebind and
    /// deletion.
    ///
    /// GOVERNANCE mode, an in-arena guard against an accidental overwrite
    /// or a runaway delete loop: an explicit `set_lock(.., false)` clears
    /// it, and no record sets it. Retention and legal hold are the durable
    /// fields below, judged against the stamp a record carries, since a
    /// PIC has no clock it should be asserting into a durability record.
    pub locked: u8,
    /// Position of this slot's LAST mutation in the arena's change
    /// stream — a single monotone counter across every key, stamped
    /// automatically by the mutating methods below.
    ///
    /// Distinct from `revision`, which is the producer's per-key
    /// pointer version and is NOT comparable across keys: a freshly
    /// bound path starts at revision 1 whatever else has happened, so
    /// a `CHANGES(since=N)` window filtered on `revision` would drop
    /// every new key. `namespace::CHANGES` orders on this instead,
    /// which is what makes a delta window mean "everything that has
    /// happened since you last looked".
    pub change_rev: u64,
    /// The binding's metadata (`Meta`).
    pub stamp_ms: u64,
    pub size: u64,
    pub ctype_bytes: [u8; CONTENT_TYPE_MAX],
    pub ctype_len: u8,
    pub key_ref_bytes: [u8; KEY_REF_MAX],
    pub key_ref_len: u8,
    pub retain_until_ms: u64,
    pub hold: u8,
}

/// `kind` marking a deletion that must mask an on-disk snapshot
/// record until the next compaction drops both.
pub const KIND_TOMBSTONE: u8 = 0xFE;

impl BindingSlot {
    pub const fn empty() -> Self {
        Self {
            namespace_hash: 0,
            object_id_hash: 0,
            revision: 0,
            kind: 0,
            occupied: false,
            object_id_bytes: [0u8; MAX_OBJECT_ID],
            object_id_len: 0,
            path_bytes: [0u8; MAX_LIST_PATH],
            path_len: 0,
            root_bytes: [0u8; MAX_LIST_ROOT],
            root_len: 0,
            snapshotted: 0,
            cmp_emitted: 0,
            expires_at: 0,
            locked: 0,
            change_rev: 0,
            stamp_ms: 0,
            size: 0,
            ctype_bytes: [0u8; CONTENT_TYPE_MAX],
            ctype_len: 0,
            key_ref_bytes: [0u8; KEY_REF_MAX],
            key_ref_len: 0,
            retain_until_ms: 0,
            hold: 0,
        }
    }

    /// The binding's content type.
    pub fn content_type(&self) -> &[u8] {
        &self.ctype_bytes[..(self.ctype_len as usize).min(CONTENT_TYPE_MAX)]
    }

    /// The name of the key that sealed the binding's object.
    pub fn key_ref(&self) -> &[u8] {
        &self.key_ref_bytes[..(self.key_ref_len as usize).min(KEY_REF_MAX)]
    }

    /// The binding's metadata.
    pub fn meta(&self) -> Meta<'_> {
        Meta {
            stamp_ms: self.stamp_ms,
            size: self.size,
            content_type: self.content_type(),
            key_ref: self.key_ref(),
            retain_until_ms: self.retain_until_ms,
            hold: self.hold != 0,
        }
    }

    /// A live binding that refuses change at `now`.
    pub fn retained_at(&self, now: u64) -> bool {
        self.occupied
            && self.kind != KIND_TOMBSTONE
            && retained_at(self.retain_until_ms, self.hold != 0, now)
    }

    fn set_meta(&mut self, m: &Meta<'_>) {
        self.stamp_ms = m.stamp_ms;
        self.size = m.size;
        let n = m.content_type.len().min(CONTENT_TYPE_MAX);
        self.ctype_bytes[..n].copy_from_slice(&m.content_type[..n]);
        self.ctype_len = n as u8;
        let n = m.key_ref.len().min(KEY_REF_MAX);
        self.key_ref_bytes[..n].copy_from_slice(&m.key_ref[..n]);
        self.key_ref_len = n as u8;
        self.retain_until_ms = m.retain_until_ms;
        self.hold = u8::from(m.hold);
    }

    /// The slot's stored namespace root.
    pub fn root(&self) -> &[u8] {
        &self.root_bytes[..self.root_len as usize]
    }

    /// The slot's stored path.
    pub fn path(&self) -> &[u8] {
        &self.path_bytes[..self.path_len as usize]
    }

    /// A slot an eviction may free: the snapshot holds its record, and the
    /// record holds everything the slot does.
    fn evictable(&self) -> bool {
        self.occupied && self.snapshotted != 0 && self.locked == 0
    }

    /// Point the binding at an object.
    fn point_at(
        &mut self,
        object_id_hash: u64,
        object_id: &[u8],
        kind: u8,
        revision: u64,
        meta: &Meta<'_>,
    ) {
        self.object_id_hash = object_id_hash;
        self.object_id_bytes[..object_id.len()].copy_from_slice(object_id);
        self.object_id_len = object_id.len() as u8;
        self.kind = kind;
        self.revision = revision;
        self.set_meta(meta);
    }

    /// Make the binding a tombstone.
    fn bury(&mut self, revision: u64) {
        self.kind = KIND_TOMBSTONE;
        self.revision = revision;
        self.object_id_hash = 0;
        self.object_id_len = 0;
        self.set_meta(&Meta::NONE);
    }

    /// Take everything `from` holds but its key and its place in the
    /// change stream.
    fn take_content(&mut self, from: &Self) {
        self.point_at(
            from.object_id_hash,
            from.object_id(),
            from.kind,
            from.revision,
            &from.meta(),
        );
        self.expires_at = from.expires_at;
        self.locked = from.locked;
    }

    /// True when this slot already points at exactly `object_id` with
    /// exactly `kind`. Compares the inline bytes when the slot kept
    /// them (an oversize ObjectId is not inlined) and the hash
    /// otherwise, so a duplicate is never mistaken for a conflict and
    /// a conflict is never mistaken for a duplicate on a hash
    /// collision alone.
    pub fn binds_same(&self, object_id_hash: u64, object_id: &[u8], kind: u8) -> bool {
        if self.kind != kind || self.object_id_hash != object_id_hash {
            return false;
        }
        let inline = self.object_id();
        if inline.is_empty() {
            return true;
        }
        inline == object_id
    }

    /// Borrow the inline ObjectId bytes (empty slice if length == 0).
    pub fn object_id(&self) -> &[u8] {
        let len = self.object_id_len as usize;
        if len == 0 || len > MAX_OBJECT_ID {
            &[]
        } else {
            &self.object_id_bytes[..len]
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyError {
    /// `bind` against a slot that's already occupied for that key.
    AlreadyBound,
    /// `rename`/`unbind` against an empty key.
    NotBound,
    /// `rename` destination is already occupied.
    DestinationOccupied,
    /// Capacity exhausted — no free slot to use for a `bind` or
    /// `rename`.
    OutOfCapacity,
    /// The binding is locked and the operation would have changed
    /// or removed it. Distinct from every other refusal here because
    /// the remedy is distinct: unlock it deliberately, which is the
    /// whole point of the lock.
    Locked,
    /// A key component exceeded its ceiling in `loam_limits.rs`.
    /// The wire refuses these before they reach the state machine,
    /// so this is defence in depth: it keeps "accepted but not
    /// storable" unrepresentable even if a future caller forgets
    /// the wire check, rather than silently storing a prefix or a
    /// hash-only slot.
    KeyTooLong,
}

/// True when every component of a key fits its ceiling. The wire
/// enforces this at decode; the state machine re-checks so that a
/// slot can never hold a partial key.
pub fn key_fits(namespace_root: &[u8], path: &[u8], object_id: &[u8]) -> bool {
    namespace_root.len() <= MAX_LIST_ROOT
        && path.len() <= MAX_LIST_PATH
        && object_id.len() <= MAX_OBJECT_ID
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOk {
    Bound { revision: u64 },
    Renamed { new_revision: u64 },
    Unbound,
}

/// FNV-1a, from the one shared implementation — see `loam_hash.rs`.
pub use super::hash::fnv1a64;

/// Changes `changed_at` can still name the slot of.
pub const RECENT_CHANGES: usize = 64;

/// Fixed-capacity binding table. `N` must be a compile-time constant.
/// All zero is an empty one.
pub struct PicNamespaceState<const N: usize> {
    slots: [BindingSlot; N],
    /// The occupied slots in key order.
    order: super::order::SlotOrder<N>,
    /// Occupied slots the snapshot does not cover. Kept by `change` and
    /// the few that replace a slot whole.
    dirty: u32,
    /// Where the search for a slot to evict goes on from.
    hand: u32,
    /// The slot each of the last changes was made to, by position in the
    /// change stream.
    recent: [u16; RECENT_CHANGES],
    /// Monotone position in this arena's change stream. Bumped and
    /// stamped by every mutating method, so a caller cannot forget to
    /// order a change it just made.
    change_seq: u64,
    /// The newest change this arena can no longer account for,
    /// because the slot carrying it was evicted or its tombstone was
    /// dropped by compaction.
    ///
    /// `CHANGES(since)` below this must answer LOST. Without it a
    /// window would come back silently incomplete — the arena is a
    /// hot cache, so "what changed since N" is only answerable for
    /// as long as the evidence is still resident, and a consumer
    /// that trusted a short window would diverge with no way to
    /// notice.
    change_horizon: u64,
}

impl<const N: usize> PicNamespaceState<N> {
    pub const fn new() -> Self {
        Self {
            slots: [BindingSlot::empty(); N],
            order: super::order::SlotOrder::new(),
            dirty: 0,
            hand: 0,
            recent: [0; RECENT_CHANGES],
            change_seq: 0,
            change_horizon: 0,
        }
    }

    /// The newest change this arena can no longer account for. A
    /// `CHANGES(since)` at or below it must answer LOST.
    pub fn change_horizon(&self) -> u64 {
        self.change_horizon
    }

    /// Record that a change at `rev` has left the arena.
    fn forget_change(&mut self, rev: u64) {
        if rev > self.change_horizon {
            self.change_horizon = rev;
        }
    }

    /// The newest change-stream position this arena has issued. A
    /// `CHANGES` caller resumes from it.
    pub fn change_seq(&self) -> u64 {
        self.change_seq
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Where `(root, path)` is in key order, or would go.
    fn seek(&self, root: &[u8], path: &[u8]) -> Result<usize, usize> {
        self.order.seek(|i| {
            let s = &self.slots[i];
            super::hash::key_cmp(s.root(), s.path(), root, path)
        })
    }

    /// The slot holding `(root, path)`.
    fn find(&self, root: &[u8], path: &[u8]) -> Option<usize> {
        self.order.get(self.seek(root, path).ok()?)
    }

    pub fn lookup(&self, namespace_root: &[u8], path: &[u8]) -> Option<&BindingSlot> {
        self.slots.get(self.find(namespace_root, path)?)
    }

    /// The slot the change at `seq` was made to, as it stands now. `None`
    /// for one too old to say.
    pub fn changed_at(&self, seq: u64) -> Option<&BindingSlot> {
        if seq == 0 || seq > self.change_seq || self.change_seq - seq >= RECENT_CHANGES as u64 {
            return None;
        }
        let i = self.recent[seq as usize & (RECENT_CHANGES - 1)];
        // A slot freed since, or a place no change took, stands at less.
        self.slots
            .get(i as usize)
            .filter(|s| s.occupied && s.change_rev >= seq)
    }

    /// Stamp slot `i` with the next place in the change stream.
    fn stamp(&mut self, i: usize) {
        const _: () = assert!(RECENT_CHANGES.is_power_of_two());
        self.change_seq = self.change_seq.wrapping_add(1);
        self.slots[i].change_rev = self.change_seq;
        self.recent[self.change_seq as usize & (RECENT_CHANGES - 1)] = i as u16;
    }

    /// Change the content of occupied slot `i`: the change is stamped,
    /// and the slot is no longer what any snapshot holds.
    fn change(&mut self, i: usize, f: impl FnOnce(&mut BindingSlot)) {
        let s = &mut self.slots[i];
        if s.snapshotted != 0 {
            self.dirty += 1;
        }
        s.snapshotted = 0;
        s.cmp_emitted = 0;
        f(s);
        self.stamp(i);
    }

    /// A free slot for `(root, path)`, which no slot holds, filled with
    /// the key and stamped. The key fits its ceilings (`key_fits`), so it
    /// is always stored whole: every bound key is listable and every
    /// lookup byte-decided.
    fn insert(&mut self, root: &[u8], path: &[u8]) -> Option<usize> {
        let place = match self.seek(root, path) {
            Ok(_) => return None,
            Err(place) => place,
        };
        let i = self.order.take(place)?;
        let s = &mut self.slots[i];
        *s = BindingSlot::empty();
        s.occupied = true;
        s.namespace_hash = fnv1a64(root);
        s.path_bytes[..path.len()].copy_from_slice(path);
        s.path_len = path.len() as u16;
        s.root_bytes[..root.len()].copy_from_slice(root);
        s.root_len = root.len() as u8;
        self.dirty += 1;
        self.stamp(i);
        Some(i)
    }

    pub fn bind(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        object_id: &[u8],
        kind: u8,
        revision: u64,
        meta: &Meta<'_>,
    ) -> Result<ApplyOk, ApplyError> {
        if !key_fits(namespace_root, path, object_id)
            || meta.content_type.len() > CONTENT_TYPE_MAX
            || meta.key_ref.len() > KEY_REF_MAX
        {
            return Err(ApplyError::KeyTooLong);
        }
        let oid_h = fnv1a64(object_id);
        // Rebind-as-upsert, gated on a STRICTLY higher revision:
        // producers that advance a pointer (key → new content digest)
        // pass a monotone revision per write; replays of older binds
        // (e.g. WAL/commit-stream replay) land on the AlreadyBound arm
        // and cannot regress the pointer.
        //
        // A re-bind at the SAME revision to the SAME object is the
        // same write arriving twice — a composed PUT_FILE retried
        // after a crash between the bind and its reply, or a
        // commit-stream duplicate. It succeeds without mutating:
        // refusing it would make retry of an interrupted write
        // indistinguishable from a genuine conflict. Same revision,
        // DIFFERENT object is a genuine conflict and is refused.
        let i = match self.find(namespace_root, path) {
            Some(i) => {
                let s = &self.slots[i];
                let same = s.binds_same(oid_h, object_id, kind);
                if s.locked != 0 && !same {
                    // A rebind to the SAME object is not a change, so
                    // an idempotent retry still succeeds against a
                    // locked binding — refusing it would make a
                    // crash-retry indistinguishable from an attempt
                    // to overwrite.
                    return Err(ApplyError::Locked);
                }
                if revision == s.revision && same {
                    return Ok(ApplyOk::Bound { revision });
                }
                if revision <= s.revision {
                    return Err(ApplyError::AlreadyBound);
                }
                i
            }
            None => match self.insert(namespace_root, path) {
                Some(i) => {
                    self.slots[i].point_at(oid_h, object_id, kind, revision, meta);
                    return Ok(ApplyOk::Bound { revision });
                }
                None => return Err(ApplyError::OutOfCapacity),
            },
        };
        self.change(i, |s| s.point_at(oid_h, object_id, kind, revision, meta));
        Ok(ApplyOk::Bound { revision })
    }

    /// Bind `(namespace_root, path)` to `object_id` at `revision`,
    /// replacing whatever the arena holds for the key — a live binding
    /// or a tombstone — whatever its revision.
    ///
    /// This is the apply half of a volume commit, whose compare-and-set
    /// against the CURRENT revision has already been decided by the
    /// caller from the arena and the on-disk snapshot together. The
    /// revision order `bind` enforces cannot decide it: after a delete
    /// the tombstone's revision is higher than the re-created volume's
    /// first, and a snapshot-only binding is not in the arena at all.
    /// A lock still refuses it.
    pub fn commit_bind(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        object_id: &[u8],
        kind: u8,
        revision: u64,
        meta: &Meta<'_>,
    ) -> Result<ApplyOk, ApplyError> {
        if !key_fits(namespace_root, path, object_id)
            || meta.content_type.len() > CONTENT_TYPE_MAX
            || meta.key_ref.len() > KEY_REF_MAX
        {
            return Err(ApplyError::KeyTooLong);
        }
        if let Some(i) = self.find(namespace_root, path) {
            if self.slots[i].locked != 0 {
                return Err(ApplyError::Locked);
            }
            let oid_h = fnv1a64(object_id);
            self.change(i, |s| {
                s.point_at(oid_h, object_id, kind, revision, meta);
                s.expires_at = 0;
            });
            return Ok(ApplyOk::Bound { revision });
        }
        self.bind(namespace_root, path, object_id, kind, revision, meta)
    }

    /// Move a binding from `from` to `to` at `new_revision`, as the two
    /// changes a reader of the change stream has to see: `to` bound with
    /// the binding's content, and a tombstone at `from`. Re-keying the
    /// slot instead would leave no record that `from` ever went away, so
    /// `CHANGES` would never report it Deleted, and a snapshot record of
    /// `from` would show through again.
    ///
    /// Decided wholly from the arena before anything changes, so every
    /// replica — and every replay — applies it identically or refuses it
    /// identically: `from` must be live here and unlocked; `to` must not
    /// be live, and may be a tombstone, which the new binding replaces
    /// (stepping past its revision); otherwise `to` needs a free slot,
    /// and with none the rename is refused `OutOfCapacity` with the
    /// arena untouched, for the caller to retry behind an eviction.
    pub fn rename(
        &mut self,
        namespace_root: &[u8],
        from: &[u8],
        to: &[u8],
        new_revision: u64,
    ) -> Result<ApplyOk, ApplyError> {
        if !key_fits(namespace_root, from, &[]) || !key_fits(namespace_root, to, &[]) {
            return Err(ApplyError::KeyTooLong);
        }
        let Some(src_at) = self
            .find(namespace_root, from)
            .filter(|&i| self.slots[i].kind != KIND_TOMBSTONE)
        else {
            return Err(ApplyError::NotBound);
        };
        let dst_at = self.find(namespace_root, to);
        if dst_at.is_some_and(|i| self.slots[i].kind != KIND_TOMBSTONE) {
            return Err(ApplyError::DestinationOccupied);
        }
        let src = self.slots[src_at];
        if src.locked != 0 {
            // A move is a delete plus a create as far as the old name
            // is concerned, so a lock has to stop it or the lock is
            // trivially bypassed by renaming.
            return Err(ApplyError::Locked);
        }
        // The new name first: with no room for it nothing has changed. A
        // tombstone at `to` holds the revision a bind must exceed.
        let (dst, to_rev) = match dst_at {
            Some(d) => {
                let past = self.slots[d].revision.wrapping_add(1);
                (d, new_revision.max(past))
            }
            None => match self.insert(namespace_root, to) {
                Some(d) => (d, new_revision),
                None => return Err(ApplyError::OutOfCapacity),
            },
        };
        let moved = |d: &mut BindingSlot| {
            d.take_content(&src);
            d.revision = to_rev;
        };
        if dst_at.is_some() {
            self.change(dst, moved);
        } else {
            moved(&mut self.slots[dst]);
        }
        // The old name: a tombstone, in place.
        self.change(src_at, |t| {
            t.bury(new_revision);
            t.expires_at = 0;
        });
        Ok(ApplyOk::Renamed { new_revision })
    }

    /// Is `object_id` bound by ANY live slot, in any root?
    /// Used by orphan-body GC. Hash-narrowed and byte-decided like
    /// every other identity question here. A live slot with no id
    /// bytes still counts as a reference: that is a binding whose
    /// binder supplied no id at all, and keeping a blob is always safe
    /// where deleting a referenced one never is. A tombstone binds
    /// nothing.
    pub fn object_id_referenced(&self, object_id: &[u8]) -> bool {
        let h = fnv1a64(object_id);
        self.slots.iter().any(|s| {
            s.occupied
                && s.kind != KIND_TOMBSTONE
                && s.object_id_hash == h
                && (s.object_id_len == 0 || s.object_id() == object_id)
        })
    }

    /// Replace (or insert) a binding with a TOMBSTONE at
    /// `revision` — a deletion that must keep masking the on-disk
    /// snapshot until compaction drops both.
    pub fn tombstone(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        revision: u64,
    ) -> Result<ApplyOk, ApplyError> {
        if !key_fits(namespace_root, path, &[]) {
            return Err(ApplyError::KeyTooLong);
        }
        match self.find(namespace_root, path) {
            Some(i) if self.slots[i].locked != 0 => return Err(ApplyError::Locked),
            Some(i) => self.change(i, |s| s.bury(revision)),
            // Nothing to bury here, but the snapshot may hold the key.
            None => match self.insert(namespace_root, path) {
                Some(i) => self.slots[i].bury(revision),
                None => return Err(ApplyError::OutOfCapacity),
            },
        }
        Ok(ApplyOk::Unbound)
    }

    /// Set or clear a binding's expiry. `at == 0` means never.
    ///
    /// Like `set_lock`, this changes no content and so does not
    /// stamp the change stream: a consumer's table is identical
    /// after applying it. The DELETION when it expires is a change,
    /// and that one does.
    pub fn set_expiry(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        at: u64,
    ) -> Result<ApplyOk, ApplyError> {
        let i = self
            .find(namespace_root, path)
            .filter(|&i| self.slots[i].kind != KIND_TOMBSTONE)
            .ok_or(ApplyError::NotBound)?;
        let s = &mut self.slots[i];
        s.expires_at = at;
        Ok(ApplyOk::Bound {
            revision: s.revision,
        })
    }

    /// One page of bindings that have expired as of `now`.
    ///
    /// Cursor-paged and bounded per call, like every other sweep
    /// question here, so a driver can walk a service-class arena
    /// without holding the lane. `emit` receives `(root, path)`;
    /// the caller does the deleting, because the caller is the one
    /// that knows whether the deletion should replicate.
    ///
    /// A LOCKED, retained or held binding never appears, whatever its
    /// expiry. Lock and retention beat TTL: a retention hold that a
    /// lifecycle rule could silently overrule would not be a hold. That is
    /// also S3's rule, and it is the safe direction — the failure of
    /// keeping data too long is recoverable and the other is not.
    pub fn expired_page(
        &self,
        now: u64,
        cursor: u32,
        max: usize,
        mut emit: impl FnMut(&[u8], &[u8]),
    ) -> u32 {
        let mut idx = cursor as usize;
        let mut count = 0usize;
        while idx < N && count < max {
            let s = &self.slots[idx];
            if s.occupied
                && s.kind != KIND_TOMBSTONE
                && s.locked == 0
                && !s.retained_at(now)
                && s.expires_at != 0
                && s.expires_at <= now
            {
                emit(s.root(), s.path());
                count += 1;
            }
            idx += 1;
        }
        if idx >= N {
            0
        } else {
            idx as u32
        }
    }

    /// Has this binding expired as of `now`? False for a locked or
    /// retained one, for the reason in `expired_page`.
    pub fn is_expired(&self, namespace_root: &[u8], path: &[u8], now: u64) -> bool {
        self.lookup(namespace_root, path)
            .map(|s| {
                s.locked == 0 && !s.retained_at(now) && s.expires_at != 0 && s.expires_at <= now
            })
            .unwrap_or(false)
    }

    /// Set or clear a binding's lock.
    ///
    /// Clearing is an ordinary operation, not a privileged one —
    /// this is governance mode. The protection it gives is that
    /// unlocking is a DELIBERATE, separately-auditable act rather
    /// than a side effect of an overwrite, which is the failure that
    /// actually destroys data.
    ///
    /// Locking does not stamp the change stream: the binding's
    /// content has not changed, and a consumer's table would be
    /// identical after applying it.
    pub fn set_lock(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        locked: bool,
    ) -> Result<ApplyOk, ApplyError> {
        let i = self
            .find(namespace_root, path)
            .filter(|&i| self.slots[i].kind != KIND_TOMBSTONE)
            .ok_or(ApplyError::NotBound)?;
        let s = &mut self.slots[i];
        s.locked = u8::from(locked);
        Ok(ApplyOk::Bound {
            revision: s.revision,
        })
    }

    /// Is this binding locked?
    pub fn is_locked(&self, namespace_root: &[u8], path: &[u8]) -> bool {
        self.lookup(namespace_root, path)
            .map(|s| s.locked != 0)
            .unwrap_or(false)
    }

    /// Free ONE slot whose current revision the snapshot covers
    /// (never a tombstone — those mask the snapshot). Returns
    /// whether a slot was freed.
    pub fn evict_one_snapshotted(&mut self) -> bool {
        self.evict_one_snapshotted_sparing(None)
    }

    /// [`evict_one_snapshotted`](Self::evict_one_snapshotted), never
    /// choosing `spare`'s `(root, path)` slot — a rename retried behind
    /// an eviction must not evict the binding it is moving.
    pub fn evict_one_snapshotted_sparing(&mut self, spare: Option<(&[u8], &[u8])>) -> bool {
        if self.order.len() == self.dirty as usize {
            return false;
        }
        let spare = spare.and_then(|(r, p)| self.find(r, p));
        let mut i = self.hand as usize;
        for _ in 0..N {
            if i >= N {
                i = 0;
            }
            let s = &self.slots[i];
            // A locked binding is never evicted. The arena is a hot
            // cache over the snapshot, and the snapshot record does
            // not carry the lock — so evicting one would silently
            // unlock it on the next lookup. Pinning it costs a cache
            // slot; the alternative costs the guarantee.
            if s.evictable() && spare != Some(i) {
                let Ok(place) = self.seek(s.root(), s.path()) else {
                    return false;
                };
                // The slot's record survives in the snapshot, but its
                // POSITION in the change stream does not — a delta
                // window can no longer prove what happened at it.
                let rev = s.change_rev;
                self.forget_change(rev);
                self.order.give(place);
                self.slots[i] = BindingSlot::empty();
                self.hand = i as u32 + 1;
                return true;
            }
            i += 1;
        }
        false
    }

    /// Drop every entry whose root's hash `of` names, because something
    /// else now holds the truth about those keys. What they last changed
    /// at goes with them, and what replaced them has no place in this
    /// stream, so every window from before is LOST.
    pub fn drop_roots(&mut self, of: impl Fn(u64) -> bool) {
        let mut place = self.order.len();
        while place > 0 {
            place -= 1;
            let Some(i) = self.order.get(place) else {
                continue;
            };
            let s = &mut self.slots[i];
            if of(s.namespace_hash) {
                self.dirty -= u32::from(s.snapshotted == 0);
                *s = BindingSlot::empty();
                self.order.give(place);
            }
        }
        self.change_seq = self.change_seq.wrapping_add(1);
        self.change_horizon = self.change_seq;
    }

    /// Whether `n` more keys fit, in free slots or in ones that may be
    /// evicted.
    pub fn room_for(&self, n: usize) -> bool {
        let mut room = N - self.order.len();
        if room >= n {
            return true;
        }
        let mut i = self.hand as usize;
        for _ in 0..N {
            if i >= N {
                i = 0;
            }
            if self.slots[i].evictable() {
                room += 1;
                if room >= n {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// Occupied slots the snapshot does NOT cover (fresh writes +
    /// unprocessed tombstones) — the compactor's re-trigger fuel.
    pub fn dirty_count(&self) -> usize {
        self.dirty as usize
    }

    pub fn slot_ref(&self, i: usize) -> Option<&BindingSlot> {
        self.slots.get(i)
    }

    /// The compactor merged slot `i`'s key into the in-progress
    /// snapshot generation `tag`.
    pub fn mark_emitted(&mut self, i: usize, tag: u8) {
        if let Some(s) = self.slots.get_mut(i) {
            s.cmp_emitted = tag;
        }
    }

    /// The generation tagged `tag` is DURABLE: emitted slots — live
    /// bindings and tombstones alike, since the snapshot holds both —
    /// become snapshot-covered (evictable). Slots mutated since their
    /// emit cleared the tag and are untouched.
    pub fn finalize_emitted(&mut self, tag: u8) {
        for s in self.slots.iter_mut() {
            if s.occupied && s.cmp_emitted == tag {
                self.dirty -= u32::from(s.snapshotted == 0);
                s.snapshotted = 1;
                s.cmp_emitted = 0;
            }
        }
    }

    /// The occupied slot with the smallest key — root bytes, then path
    /// bytes — strictly greater than `after`, among the roots whose hash
    /// `of` names: the compactor's merge cursor over the arena.
    pub fn min_key_above(
        &self,
        after: Option<(&[u8], &[u8])>,
        of: impl Fn(u64) -> bool,
    ) -> Option<usize> {
        let mut place = after.map_or(0, |(root, path)| self.above(root, path));
        while let Some(i) = self.order.get(place) {
            if of(self.slots[i].namespace_hash) {
                return Some(i);
            }
            place += 1;
        }
        None
    }

    /// The first place in key order past `(root, path)`.
    fn above(&self, root: &[u8], path: &[u8]) -> usize {
        match self.seek(root, path) {
            Ok(place) => place + 1,
            Err(place) => place,
        }
    }

    /// The occupied slot under `namespace_root` whose path starts with
    /// `prefix` and sorts strictly after `after`, smallest first —
    /// tombstones included, since a listing merged with the snapshot
    /// must see the deletions that mask it. One step of a name-ordered
    /// listing.
    pub fn next_listed(&self, namespace_root: &[u8], prefix: &[u8], after: &[u8]) -> Option<usize> {
        // Nothing before `prefix` starts with it, and what does is
        // together from there on.
        let place = if super::hash::bytes_cmp(after, prefix) == core::cmp::Ordering::Less {
            match self.seek(namespace_root, prefix) {
                Ok(place) | Err(place) => place,
            }
        } else {
            self.above(namespace_root, after)
        };
        self.order.get(place).filter(|&i| {
            let s = &self.slots[i];
            s.path_len != 0 && s.root() == namespace_root && s.path().starts_with(prefix)
        })
    }
}

impl<const N: usize> Default for PicNamespaceState<N> {
    fn default() -> Self {
        Self::new()
    }
}

// ── Volume writer leases ───────────────────────────────────────────
//
// One writer per volume, named by (root, path), with a FENCE TOKEN
// that grows whenever the writer changes. A store that remembers the
// highest fence it has seen can then refuse a write from a holder that
// has since been replaced — the stale writer that paused, lost its
// lease, and woke up still believing it held it.
//
// Everything a verdict depends on is in the record: the holder, the
// TTL, and `now`, which the admin router stamps. The table never reads
// a clock, so every replica, and every replay of the same log, reaches
// the same verdict.
//
// Delivery is at-least-once, so the same record can be applied twice
// — a proposer replaying its log after a restart hands back commits
// the local WAL already holds. An acquire, release, acquire sequence
// replayed a second time would otherwise mint a fresh fence, or revive
// a released lease. Each entry therefore keeps the stamp of the last
// record it judged, and a record stamped no later than that is STALE
// and changes nothing. The admin router stamps monotonically, so a
// live request is never mistaken for a duplicate of its predecessor.
//
// Identity is the key bytes, as for bindings: a hash-only match would
// let a caller contend a lease on a volume that is not the one it
// named.

/// Width of a holder identity. Matches `loam_wire::LEASE_HOLDER_LEN`.
pub const LEASE_HOLDER_LEN: usize = 16;

pub use super::limits::LEASE_TTL_MAX_MS;

/// What a lease record asks for. The numeric codes are the wire's
/// `LEASE_ACQUIRE` / `LEASE_RENEW` / `LEASE_RELEASE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseOp {
    Acquire,
    Renew,
    Release,
}

impl LeaseOp {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Acquire),
            2 => Some(Self::Renew),
            3 => Some(Self::Release),
            _ => None,
        }
    }
}

/// The verdict on one lease record. The wire's `LEASE_*` status bytes
/// name the same outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseStatus {
    Granted,
    Held,
    Lost,
    Busy,
    BadRequest,
    Stale,
}

/// A verdict plus the lease it leaves standing. On a grant that is the
/// caller's lease; on `Held` or `Lost` it is whoever else's lease is
/// live, so a contender knows when to try again; otherwise zero. A
/// release answers the fence it ended and no expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseOutcome {
    pub status: LeaseStatus,
    pub fence: u64,
    pub expires_at: u64,
}

impl LeaseOutcome {
    const fn bare(status: LeaseStatus) -> Self {
        Self {
            status,
            fence: 0,
            expires_at: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseEntry {
    /// The slot names a volume. Stays set after the lease ends, since
    /// the entry's fence is what the next holder's is counted from.
    pub used: u8,
    /// A holder has the lease until `expires_at`.
    pub live: u8,
    pub holder: [u8; LEASE_HOLDER_LEN],
    /// The fence issued to the current (or last) holder.
    pub fence: u64,
    /// Absolute expiry in the stamping clock's milliseconds. The lease
    /// has expired once a record's `now` reaches it.
    pub expires_at: u64,
    /// `now` of the last record judged against this entry.
    pub stamp: u64,
    /// The holder has a volume flush open: it is writing bodies that
    /// no bound root reaches yet, so the orphan GC must treat every
    /// body as referenced until the flush commits or ends. Cleared by
    /// the commit, an abort, a release, and any change of writer — a
    /// deposed writer's commit is refused, so its bodies are garbage.
    pub flushing: u8,
    pub root_bytes: [u8; MAX_LIST_ROOT],
    pub root_len: u8,
    pub path_bytes: [u8; MAX_LIST_PATH],
    pub path_len: u16,
}

impl LeaseEntry {
    pub const fn empty() -> Self {
        Self {
            used: 0,
            live: 0,
            holder: [0u8; LEASE_HOLDER_LEN],
            fence: 0,
            expires_at: 0,
            stamp: 0,
            flushing: 0,
            root_bytes: [0u8; MAX_LIST_ROOT],
            root_len: 0,
            path_bytes: [0u8; MAX_LIST_PATH],
            path_len: 0,
        }
    }

    pub fn root(&self) -> &[u8] {
        &self.root_bytes[..(self.root_len as usize).min(MAX_LIST_ROOT)]
    }

    pub fn path(&self) -> &[u8] {
        &self.path_bytes[..(self.path_len as usize).min(MAX_LIST_PATH)]
    }

    fn names(&self, root: &[u8], path: &[u8]) -> bool {
        self.used != 0 && self.root() == root && self.path() == path
    }

    /// A holder has it and `now` has not reached its expiry.
    pub fn held_at(&self, now: u64) -> bool {
        self.live != 0 && now < self.expires_at
    }

    fn standing(&self, status: LeaseStatus, now: u64) -> LeaseOutcome {
        if self.held_at(now) {
            LeaseOutcome {
                status,
                fence: self.fence,
                expires_at: self.expires_at,
            }
        } else {
            LeaseOutcome::bare(status)
        }
    }
}

/// Fixed-capacity lease table. All-zero is the empty table, so a
/// zero-filled module state needs no constructor call.
pub struct LeaseTable<const N: usize> {
    entries: [LeaseEntry; N],
    /// Highest fence carried out of the table when an entry was
    /// recycled. A volume that later returns starts above it, so no
    /// fence is ever issued twice for it.
    fence_floor: u64,
    /// Highest stamp carried out with a recycled entry. A volume with
    /// no entry judges staleness against this, for the reason the
    /// per-entry stamp exists.
    stamp_floor: u64,
}

impl<const N: usize> LeaseTable<N> {
    pub const fn new() -> Self {
        Self {
            entries: [LeaseEntry::empty(); N],
            fence_floor: 0,
            stamp_floor: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub fn fence_floor(&self) -> u64 {
        self.fence_floor
    }

    pub fn stamp_floor(&self) -> u64 {
        self.stamp_floor
    }

    pub fn entry(&self, i: usize) -> Option<&LeaseEntry> {
        self.entries.get(i)
    }

    /// The entry naming `(root, path)`, live or not.
    pub fn lease(&self, namespace_root: &[u8], path: &[u8]) -> Option<&LeaseEntry> {
        self.entries.iter().find(|e| e.names(namespace_root, path))
    }

    fn find(&self, namespace_root: &[u8], path: &[u8]) -> Option<usize> {
        let mut i = 0;
        while i < N {
            if self.entries[i].names(namespace_root, path) {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Judge one lease record and apply it.
    ///
    /// - acquire: granted when no lease is held at `now`, or the caller
    ///   already holds it. A new holder gets the previous fence + 1;
    ///   the holder re-acquiring keeps its fence. Another holder's
    ///   unexpired lease refuses it `Held`.
    /// - renew: the caller's unexpired lease is extended to
    ///   `now + ttl_ms` under the same fence; anything else is `Lost`.
    /// - release: the caller's lease ends and its fence is kept;
    ///   anything else is `Lost`, including a second release. Release
    ///   ignores `ttl_ms`.
    ///
    /// Refusals change no lease, but on an existing entry they do
    /// advance its stamp: whatever is judged later must be later.
    pub fn apply(
        &mut self,
        mode: u8,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
        now: u64,
        ttl_ms: u32,
    ) -> LeaseOutcome {
        let op = match LeaseOp::from_u8(mode) {
            Some(op) => op,
            None => return LeaseOutcome::bare(LeaseStatus::BadRequest),
        };
        // Zero is what a platform with no wall clock reads. Expiry
        // cannot be judged against it.
        if now == 0 || !key_fits(namespace_root, path, &[]) || path.is_empty() {
            return LeaseOutcome::bare(LeaseStatus::BadRequest);
        }
        if op != LeaseOp::Release && (ttl_ms == 0 || ttl_ms > LEASE_TTL_MAX_MS) {
            return LeaseOutcome::bare(LeaseStatus::BadRequest);
        }
        let expires = now.saturating_add(ttl_ms as u64);
        let idx = match self.find(namespace_root, path) {
            Some(i) => i,
            None => return self.apply_absent(op, namespace_root, path, holder, now, expires),
        };
        let e = match self.entries.get_mut(idx) {
            Some(e) => e,
            None => return LeaseOutcome::bare(LeaseStatus::BadRequest),
        };
        if now <= e.stamp {
            return LeaseOutcome::bare(LeaseStatus::Stale);
        }
        e.stamp = now;
        let mine = e.live != 0 && e.holder == *holder;
        match op {
            LeaseOp::Acquire => {
                if e.held_at(now) && !mine {
                    return e.standing(LeaseStatus::Held, now);
                }
                if !(mine && e.held_at(now)) {
                    // A new holder, or the old one after its lease
                    // lapsed: either way the writer has changed.
                    e.fence = match e.fence.checked_add(1) {
                        Some(f) => f,
                        None => return LeaseOutcome::bare(LeaseStatus::Busy),
                    };
                    e.holder = *holder;
                    e.live = 1;
                    e.flushing = 0;
                }
                e.expires_at = expires;
                LeaseOutcome {
                    status: LeaseStatus::Granted,
                    fence: e.fence,
                    expires_at: e.expires_at,
                }
            }
            LeaseOp::Renew => {
                if mine && e.held_at(now) {
                    e.expires_at = expires;
                    LeaseOutcome {
                        status: LeaseStatus::Granted,
                        fence: e.fence,
                        expires_at: e.expires_at,
                    }
                } else {
                    e.standing(LeaseStatus::Lost, now)
                }
            }
            LeaseOp::Release => {
                if mine {
                    e.live = 0;
                    e.flushing = 0;
                    LeaseOutcome {
                        status: LeaseStatus::Granted,
                        fence: e.fence,
                        expires_at: 0,
                    }
                } else {
                    e.standing(LeaseStatus::Lost, now)
                }
            }
        }
    }

    /// A record naming a volume the table has no entry for.
    fn apply_absent(
        &mut self,
        op: LeaseOp,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
        now: u64,
        expires: u64,
    ) -> LeaseOutcome {
        if now <= self.stamp_floor {
            return LeaseOutcome::bare(LeaseStatus::Stale);
        }
        if op != LeaseOp::Acquire {
            return LeaseOutcome::bare(LeaseStatus::Lost);
        }
        let slot = match self.claim_slot(now) {
            Some(i) => i,
            None => return LeaseOutcome::bare(LeaseStatus::Busy),
        };
        // Counted from the floor AFTER the claim: a recycle may just
        // have raised it, and the entry it evicted could have been
        // this very volume's.
        let fence = match self.fence_floor.checked_add(1) {
            Some(f) => f,
            None => return LeaseOutcome::bare(LeaseStatus::Busy),
        };
        let mut e = LeaseEntry::empty();
        e.used = 1;
        e.live = 1;
        e.holder = *holder;
        e.fence = fence;
        e.expires_at = expires;
        e.stamp = now;
        e.root_bytes[..namespace_root.len()].copy_from_slice(namespace_root);
        e.root_len = namespace_root.len() as u8;
        e.path_bytes[..path.len()].copy_from_slice(path);
        e.path_len = path.len() as u16;
        match self.entries.get_mut(slot) {
            Some(dst) => *dst = e,
            None => return LeaseOutcome::bare(LeaseStatus::Busy),
        }
        LeaseOutcome {
            status: LeaseStatus::Granted,
            fence,
            expires_at: expires,
        }
    }

    /// A free slot, or the first entry whose lease has ended or
    /// expired at `now`, recycled by folding its fence and stamp into
    /// the floors. An entry stamped at or after `now` is not recycled:
    /// its history is later than this record, and folding it in would
    /// make this record stale against its own floor.
    fn claim_slot(&mut self, now: u64) -> Option<usize> {
        let mut i = 0;
        while i < N {
            if self.entries[i].used == 0 {
                return Some(i);
            }
            i += 1;
        }
        let mut i = 0;
        while i < N {
            let e = self.entries[i];
            if !e.held_at(now) && e.stamp < now {
                if e.fence > self.fence_floor {
                    self.fence_floor = e.fence;
                }
                if e.stamp > self.stamp_floor {
                    self.stamp_floor = e.stamp;
                }
                self.entries[i] = LeaseEntry::empty();
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Judge the stamp of a volume record against this volume's entry,
    /// as a lease record's is judged: `None` when there is no entry,
    /// `Some(false)` when `now` is no later than the last record judged
    /// here — a redelivered duplicate, which must change nothing — and
    /// `Some(true)` after advancing the entry's stamp to `now`.
    pub fn touch(&mut self, namespace_root: &[u8], path: &[u8], now: u64) -> Option<bool> {
        let i = self.find(namespace_root, path)?;
        let e = self.entries.get_mut(i)?;
        if now <= e.stamp {
            return Some(false);
        }
        e.stamp = now;
        Some(true)
    }

    /// End every open flush whose writer's lease has expired at `now`.
    /// Its writer is deposed — a commit from it is refused — so its
    /// flush guards nothing but orphans. Deterministic: it reads only
    /// the table and `now`, which the record carries. Answers how many
    /// were ended.
    pub fn end_expired_flushes(&mut self, now: u64) -> usize {
        if now == 0 {
            return 0;
        }
        let mut ended = 0;
        let mut i = 0;
        while i < N {
            let e = &mut self.entries[i];
            if e.used != 0 && e.flushing != 0 && !e.held_at(now) {
                e.flushing = 0;
                ended += 1;
            }
            i += 1;
        }
        ended
    }

    /// Does any volume have a flush open? While one does, a body with no
    /// binding may still be about to be reachable, so the orphan GC keeps
    /// everything.
    pub fn any_flushing(&self) -> bool {
        let mut i = 0;
        while i < N {
            if self.entries[i].used != 0 && self.entries[i].flushing != 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// The verdict on a volume record from `holder` under `fence` at
    /// `now`: whether it holds the volume's live lease under exactly
    /// that fence.
    pub fn holds(
        &self,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
        fence: u64,
        now: u64,
    ) -> bool {
        match self.lease(namespace_root, path) {
            Some(e) => e.held_at(now) && e.holder == *holder && e.fence == fence,
            None => false,
        }
    }

    /// Is `holder`'s flush open on this volume?
    pub fn is_flushing(
        &self,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
    ) -> bool {
        match self.lease(namespace_root, path) {
            Some(e) => e.flushing != 0 && e.holder == *holder,
            None => false,
        }
    }

    /// Open or end `holder`'s flush on this volume. Acts only on an
    /// entry naming `holder`: another holder's flush is not this one's
    /// to end. Answers whether the entry was found.
    pub fn set_flushing(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
        open: bool,
    ) -> bool {
        match self.find(namespace_root, path) {
            Some(i) => match self.entries.get_mut(i) {
                Some(e) if e.holder == *holder => {
                    e.flushing = u8::from(open);
                    true
                }
                _ => false,
            },
            None => false,
        }
    }

    /// Reinstate one entry and the table's floors exactly as recorded.
    /// This is how the table survives a WAL rotation: the rotated log
    /// opens with one of these per entry. False when the key does not
    /// fit or the table has no room, which a log written from a table
    /// of the same capacity never produces.
    #[allow(
        clippy::too_many_arguments,
        reason = "a lease row is restored from the rotated log's record exactly as it was written: key, holder, fence, expiry, stamp, liveness and both floors"
    )]
    pub fn restore(
        &mut self,
        namespace_root: &[u8],
        path: &[u8],
        holder: &[u8; LEASE_HOLDER_LEN],
        fence: u64,
        expires_at: u64,
        stamp: u64,
        live: bool,
        fence_floor: u64,
        stamp_floor: u64,
    ) -> bool {
        if !key_fits(namespace_root, path, &[]) || path.is_empty() {
            return false;
        }
        let slot = match self.find(namespace_root, path) {
            Some(i) => i,
            None => {
                let mut free = None;
                let mut i = 0;
                while i < N {
                    if self.entries[i].used == 0 {
                        free = Some(i);
                        break;
                    }
                    i += 1;
                }
                match free {
                    Some(i) => i,
                    None => return false,
                }
            }
        };
        if fence_floor > self.fence_floor {
            self.fence_floor = fence_floor;
        }
        if stamp_floor > self.stamp_floor {
            self.stamp_floor = stamp_floor;
        }
        let mut e = LeaseEntry::empty();
        e.used = 1;
        e.live = u8::from(live);
        e.holder = *holder;
        e.fence = fence;
        e.expires_at = expires_at;
        e.stamp = stamp;
        e.root_bytes[..namespace_root.len()].copy_from_slice(namespace_root);
        e.root_len = namespace_root.len() as u8;
        e.path_bytes[..path.len()].copy_from_slice(path);
        e.path_len = path.len() as u16;
        match self.entries.get_mut(slot) {
            Some(dst) => {
                *dst = e;
                true
            }
            None => false,
        }
    }
}

impl<const N: usize> Default for LeaseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}
