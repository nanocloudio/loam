# Durability and recovery

What loam promises when a machine loses power mid-operation, and what
it does with whatever it finds afterwards. Four contracts: which log
is authoritative, how an artefact reaches its name, what a composed
write leaves behind, and how many replicas must answer before a write
is acknowledged.

## Recovery authority

**Each public-surface module's own write-ahead log is authoritative
for that module's materialised state.** The metadata plane above it —
`raft_metadata_client`, and clustor behind it — is authoritative for
*acceptance*: which operations were admitted and in what order. It is
not a replayable history loam can rebuild state from.

That split is not a preference; it follows from what the plane keeps.
`raft_metadata_client` rotates its log once each boot's replay has
drained, because every record in it has committed downstream by then
and replaying it again would push the same decisions through Raft on
every subsequent boot. A record the plane has already delivered is
therefore not recoverable from the plane. If the module that received
it applied it and acknowledged it without logging it locally, the
operation is lost after a restart despite having been reported
successful.

Two rules follow, and every metadata module holds them:

- No in-memory mutation, durability claim, or success response may
  depend on an append whose outcome was not observed.
- A record arriving on the committed stream is subject to the same
  rule as one arriving on the request stream. Being committed upstream
  makes it *admitted*, not *durable here*.

### Appends span steps

A storage provider over a real device answers `answer::RETRY` for work it
has accepted but not finished. A module that treated that as failure
would convert ordinary device latency into operation refusal, so the
append is a state machine rather than a call: what a step takes is
staged, driven across as many steps as the device needs, and only a
completed fence licenses the mutations and the acknowledgements. While
records are with the device the module consumes no further work, so
nothing overtakes them and nothing is acknowledged ahead of them.

A fence costs the device the same however many records are behind it, so
the records a step takes go out as one write under one fence, up to
`GROUP_RECORDS` of them. They are then applied and answered one by one, in
the order they came. A read queued behind a write waits for it, and sees
it. A fence that fails refuses every record behind it.

The machine selects its tier from the provider's capability bitmap:
the pipelined asynchronous write plus fence-ticket tier where the
provider offers it, and checked synchronous write plus fsync
otherwise, with `answer::RETRY` retried across steps on either.

A hard failure — anything other than `answer::RETRY` — after frame bytes
have reached the log leaves a tail that no later record can be read
past. A log is only truncated with no writer open, so the module latches
it as unusable and refuses every subsequent operation rather than
acknowledging writes over a log that can no longer carry a durability
claim. The next boot repairs it.

### A torn tail is cut before the log is used

A power cut part-way through an append leaves bytes past the last whole
record. Replay ends before them, and nothing acknowledged them, but a
record appended after them would be acknowledged and then never replayed.
Each module that keeps a log therefore truncates it to the end of its last
whole record after replaying it, and takes no request until that is done.

One write is in flight at a time, one frame holding a group of records, so
a power cut tears at most one frame.
If more than one frame's worth of bytes follows the last whole record, the
log is damaged in the middle and acknowledged records lie beyond the
damage. The module then leaves the file alone and refuses to start, with
`IO_FAILED`, rather than discard them. It also refuses when the log cannot
be read back.

## Publishing an artefact

Fencing a file's bytes does not publish the name that finds them. A
body written with `OPEN_CREATE` and fsynced has durable bytes
reachable by no durable name: after a power cut the file may be
absent, or present with its previous contents. Publication therefore
has its own step, and `body_store` selects a recipe from what the
storage provider advertises:

| Provider offers | Recipe | Interrupted publication leaves |
| --- | --- | --- |
| Atomic rename | write staging file → fence bytes → rename onto the content path | nothing under the content path; a staging file the next boot removes |
| Durable name fence only | write the content path → fence bytes → fence the name | a short file under the content path, detectable because the path is the hash of its contents |
| Neither | refused | nothing |

The third row is the point of the table. A backend with no durable
name publication cannot publish, and the acknowledgement of a body
write is a durability claim — so the write is refused rather than
acknowledged over bytes no durable name reaches. Which row a backend
falls in is read from what it advertises, not assumed from what it
is: bare-metal FAT32 and the host filesystem both offer the rename,
and a provider that offers only the name fence gets the in-place
recipe with content addressing carrying the detection.

Retirement is publication in reverse and gets the same treatment: an
unlink whose directory entry is still volatile can reappear after a
power cut, so the name is fenced where the provider can.

Two consequences worth stating on their own:

- **A body already present at its full length is never rewritten.**
  The path is the hash of the contents, so an artefact there at the
  right length already is the bytes being written. Rewriting it would
  destroy something durable and open a window that did not need to
  exist. Because the in-memory slot table is empty after a restart,
  this is the ordinary path for a retried write, not a rare one.
- **A streamed write publishes by renaming its own temporary.** The
  temporary already holds every declared byte and has been verified
  against the declared digest, so where atomic rename exists the
  commit is one operation and no partial artefact is ever observable.

At boot, `body_store` sweeps its root: a `.wip_` temporary whose
session is gone belongs to a stream that died before its commit, and a
`.pub_` staging file belongs to a publication interrupted before its
rename. Neither is reachable by any content path, so both are removed
and an interrupted write leaves the same state every time.

Keyed blobs — erasure-coded shards — take the same recipe. A re-put
overwrites, which an atomic rename makes crash-visible as the old blob
or the new one, never as an absent or half-replaced one. Where the
provider offers no atomic replace, the old entry must be removed
before a shorter payload can be written over it, so the blob is
briefly absent — a property of that tier rather than of the
operation.

A block volume needs no such recipe, because nothing of it is
overwritten. Extents and map pages are content-addressed bodies, and
a flush is committed by one namespace bind of the volume's path to a
new map root at the next revision. The bind is the atomic point:
before it every reader resolves the previous root, after it the new
one, and a crash between the body writes and the bind leaves orphan
bodies and the previous revision whole. The commit is refused unless
the current revision is the one the writer started from and the
writer's lease fence is the live one, so a deposed or racing writer
cannot land a flush on top of a version it never read.

## Body names against the embedded profile's name length

A content-addressed artefact is named by its digest — 64 hex
characters — and its staging name is `.pub_` plus 16 more, 21. The
embedded profile's filesystem carries long names, so both forms are
representable and the rename recipe applies there unchanged. The
metadata plane never depended on this, because a WAL path is chosen by
its module (`PROPOSER.WAL`) rather than derived from content.

The published name is the constraint worth watching: at 64 characters
it sits exactly on the provider's long-name ceiling, which refuses a
longer name rather than clipping it. Nothing may be appended to a body
name — no extension, no suffix, no per-tier tag — and a wider digest
encoding would not fit. The staging name has room; the published one
has none.

## The composed write

`PUT_FILE` is three independently durable stages behind one request:
the body lands in the content-addressed store, an object descriptor
records its digest and size, and a namespace binding points a path at
that descriptor. The orchestration between them lives in the router's
memory and does not survive a restart.

<p align="center">
  <img src="diagrams/composed-write.svg"
       alt="PUT_FILE stores the body, then the descriptor, then binds the path. Nothing is reachable before the bind. A crash earlier leaves a staging file, an orphan body, or a body and an unbound descriptor, each cleared by a sweep. A crash after the bind leaves the whole write."
       width="920">
</p>

**The contract is idempotent retry, unreachable intermediate state,
and conservative reclamation — not coordinator replay.** A crash
abandons the composed operation; the client retries it whole, and each
stage recognises the retry as the same write it already performed. No
intermediate state is reachable, because a path binds only at the last
stage: until it does, nothing names the descriptor and nothing names
the body. What the crash leaves behind is unreachable, and the
lifecycle sweeps collect it.

Three properties make retry work, and all three are load-bearing:

- The body's identity is its content, so re-writing it yields the same
  digest and the same artefact.
- The descriptor's identity is derived from that digest, so
  re-creating it at the same size is the same descriptor.
- A binding at the same revision to the same object is the same write
  arriving twice and succeeds without mutating. Refusing it would make
  a retried write indistinguishable from a genuine conflict — which is
  a different thing, and is still refused: the same revision naming a
  *different* object is a conflict.

### Fault matrix

Every crash point, and what a client and the store are left with.
"Retry" throughout means the client re-sends the same request with the
same revision.

| Crash point | Client saw | Durable state | Retry | Left behind |
| --- | --- | --- | --- | --- |
| Before the body write | nothing | nothing | succeeds | nothing |
| Mid body write | nothing | staging file, or a short artefact on a backend without atomic rename | succeeds; a full-length artefact is reused, a short one is rewritten | staging file, swept at boot |
| After the body, before the descriptor | nothing | body only | succeeds | orphan body, collected by the body sweep |
| After the descriptor, before the bind | nothing | body and descriptor, neither reachable | succeeds | orphan body and unbound descriptor, collected by the two sweeps |
| After the bind, before the reply | nothing | complete and reachable | succeeds — the identical bind is recognised | nothing |
| After the reply | success | complete and reachable | succeeds | nothing |
| Mid streamed write, before commit | per-chunk acknowledgements | temporary only | client re-opens the stream | temporary, swept at boot |
| After commit, before the descriptor | digest | body only | succeeds | orphan body |

No row needs a coordinator log. The matrix has no cell where the store
must remember an intention it did not durably record, because no cell
makes a partial composition reachable and no cell makes a retry
ambiguous. A coordinator log would let the store finish an abandoned
write without the client, which is a different guarantee — worth
having only if a client that never returns becomes a requirement. It
is not a guarantee loam makes.

## Reclaiming what a crash left

The lifecycle sweep alternates over two inventories: the body store's
content-addressed blobs, and the object index's descriptors. Both are
cursor-paged, so a pass costs a bounded step regardless of how much is
stored.

For each entry the sweep asks the namespace whether the entry's object
id is bound anywhere. Absence alone is not licence to delete: an
ordinary bind can commit between the answer and the deletion, and the
sweep would then delete something reachable. So the sweep takes a
namespace **reservation** on the object id *before* it asks, and holds
it until the deletions complete. While an id is reserved the namespace
refuses to admit a bind naming it, with a distinct transient refusal
the client retries — so absence stays proven all the way to the
deletion, including across the cursor-paged pages of the proof itself.

Reservations do not survive a restart: the namespace skips them when
it replays its log, so a crash clears every one of them. That is the
correct restart state: an unfinished sweep leaves either the
descriptor, which a later pass collects, or a refused bind, which its
client re-issues — and a volume flush, which a reservation refuses to
open, is never locked out by a sweep that no longer exists.

A body no binding names may still be an extent or a map page of a
bound volume root. Before deleting one the body sweep walks every
volume root the namespace lists — live volumes and snapshots alike —
root page, then each written leaf, keeping the body at the first page
that names it and at any page it cannot read. The walk runs inside the
reservation, and while a reservation stands the namespace refuses to
open a volume flush, so no commit can bind a new root during it. The
other direction is covered by the flush itself: from the moment a
writer opens a flush until its commit or abort, the namespace answers
every reachability question "referenced", so the bodies of a commit
not yet decided are never collected. A flush is opened before its
first body is written and must still be open for its commit to be
admitted. A flush does not outlive its writer's lease: each
reservation carries the sweep's server time, and deciding one ends
every open flush whose lease has expired by then. The writer is
deposed — its commit is refused `LEASE_LOST` — so what it wrote is
ordinary garbage, and a writer that crashed mid-flush keeps the sweep
away only until its lease lapses. The stamp is in the record, so
replay ends the same flushes.

The reservation fences binds, and a write that finds its body already
stored relies on it before it has a bind to fence. On one node the sweep
sees every write the router has under way, and keeps what one of them
names. A store behind a fan-out or erasure-coding router takes writes from
other nodes' routers too, which no one sweep can see. There the store
decides: it refuses a sweep's delete of a body it acknowledged a write of
in the last `BODY_SETTLE_MS` (two minutes), and after a restart, of any
body for that long. The time is the store's own clock's, so no two clocks
have to agree. A bind that takes longer than that to commit is not covered.

Ordering is explicit. The descriptor is deleted before the body,
because the descriptor is the half a binding would reach. Neither
deletion can strand a reachable pointer — both happen only while the
id is unbound and reserved — so a crash between them leaves an orphan
body, which the body sweep collects on a later pass.

Two things are deliberately out of the sweep's reach. Keyed blobs (EC
shards) are their writers' to retire. And a descriptor whose object id is not
content-derived was minted by something other than a composed write;
its lifecycle belongs to whoever minted it, which is the same rule
keyed blobs follow.

The reservation is a record like any other. In a replicated namespace it
is proposed to every partition and commits before the sweep goes on, so it
fences binds taken at any node. It lasts `GC_RESERVE_TTL_MS` (ten minutes)
by the stamps the records carry, so a node that stops in the middle of a
sweep does not hold the fence for good. The sweep gives up at half of that:
it deletes nothing under a reservation older than five minutes, which
leaves the other half for the difference between two nodes' clocks.

## Retention and legal hold

A binding keeps three things beside its object: a key reference, opaque
and at most 64 bytes, naming the key that sealed the bytes; a time before
which it refuses change; and a legal hold, which refuses change until it
is cleared. They travel in the bind record, the snapshot record and every
lookup and listing answer.

**Decided in log order.** A bind over a retained or held binding, an
unbind, and a rename from or onto one answer `NAK_RETAINED` where the record
is applied, against the binding wherever it lives, arena or snapshot, after
the record's revision and condition. So a write that lost a race or failed
its precondition answers that first. The time compared is the record's
`stamp_ms`, which the router writes when it admits the record; nothing at
apply reads a clock, so every replica and every replay reaches the same
verdict. A record stamped 0, from a platform with no wall clock, has passed
no time: a retention there stands until the platform has one.

**A retain is a record too.** It extends retention, sets or clears the hold,
and leaves the object, mtime and key reference alone. It names a revision and
takes the binding to it when it changes anything, as every record that
changes a binding does. A binding at one revision therefore has one retention,
which is what lets a log replay over a snapshot generation later than some of
its records: a record at or below the key's revision finds its own effect, or
a later one, in place. A value earlier than the one held is refused whole, a
hold change with it. One that changes nothing succeeds and moves nothing.

**A rotation carries what the generation does not cover.** The merge writes
keys in order, and the rotation that ends it replaces the log. A key written
after the merge passed it is in neither unless the new log holds it, so the
new log opens with a `OP_BINDING_RESTORE` record for each arena entry the
generation does not cover, alongside the lease table. This holds for every
write, not only retention. Crash outcomes stay two: the old log, or the new
one already holding them.

**What else was checked.** Nothing that removes a binding or its bytes stands
outside this:

| Path | How retention holds |
|---|---|
| `DELETE`, `DELETE_FILE`, `RENAME` records | Refused in `apply_op` |
| `PUT`, `PUT_FILE`, a streamed commit, raw `BIND` | Refused in `apply_op`, at the commit for a stream |
| `storage.namespace` `BIND`, `DELETE`, `RENAME` | Records like any other, stamped by the router that takes them: refused in `apply_op`, and before they are logged where the retention already stands |
| `VOLUME` commit | A root laid over a retained object is refused `VOLUME_RETAINED`; a retain of a volume binding is refused as fenced |
| Raw `DELETE_BODY`, `PUT_BODY_KEYED` | The request waits under a reservation of the digest, which keeps out any bind naming it, until a paged proof says no retained binding names it; otherwise `STATUS_RETAINED` |
| Orphan sweep | Deletes only what no binding names, retained or not |
| Arena eviction | Drops only what the snapshot record holds, fields included |
| TTL (`expired_page`) | Never offers a retained binding. No module drives this yet, and the admin plane has no way to set an expiry |

The admin plane has no override. Its capabilities decide who may ask, and
retention decides what the answer is.

**Copies.** A snapshot's clone and an export are new names over the same
bytes. They keep the key reference, which describes those bytes. They take
retention and hold only with `--keep-retention`, as a retain after the bind;
a snapshot's own names never do. Either way the manifest records all three,
and the source's own retention is untouched.

**When to set it.** Retention refuses deletion of whatever it covers, finished
or not, and when it ends nothing removes the object: the orphan sweep leaves
anything a binding names. A job of several writes that might be abandoned
writes first and retains once it has succeeded, so what it leaves behind stays
deletable; a crash between the two leaves that object unretained until the
retain is retried. A writer whose object must be protected from the moment it
exists sets retention on the write, and accepts that a failed job's objects
stay until their retention ends and someone deletes them.

## Synchronous replication

**Every selected replica must acknowledge a body write before the
write is acknowledged.** Desired replicas and required synchronous
replicas are one number, and that is the contract.

The alternative — separate desired, minimum-durable, and repair
targets — buys write availability when a selected target is slow or
gone. It costs a durable record of which bodies owe copies, and an
owner for finishing them. Loam's scrub converges the fleet by
comparing member inventories, which heals under-replication once the
fleet is whole again but is not a work list: nothing durably records
that a particular write was acknowledged short. Without that ledger, a
write acknowledged below its desired replica count has no owner for
the remainder and no way to tell a reader that it is reading something
less durable than it asked for. Adding the availability without the
ledger would be a weaker promise wearing the same words.

What the current contract gives in exchange:

- **Read-after-write is exact.** Every selected replica holds the body
  by the time the write is acknowledged, so a read routed to any of
  them finds it. There is no window where a reader must be steered
  away from a replica that has not caught up.
- **Failure is visible at the write.** A selected target that cannot
  take the body fails the write, rather than converting into
  background debt the operator learns about later. Reads keep their
  own fallback: a read walks the ranked targets, so losing a replica
  after the write costs latency rather than the object.
- **Placement changes do not invalidate acknowledged writes.** The
  fleet snapshot is broadcast as an epoch and the routers rank targets
  locally from it. A write is acknowledged against the epoch it was
  ranked under; a later epoch can rank a different set, and reads
  tolerate that because they walk the ranked targets and fall back.
  Scrub is what moves bodies onto the current fleet.

Revisit when a named deployment cannot meet its availability target
under this rule. The change is the ledger first — durable
under-replication records with an owner that retires them — and the
separated replica counts second. Not the other way round.
