# Order and finality without a trusted clock

Status: design for page logs (`LogSession`, `LogApplicationSession`, `LogService`), implemented on
the `optional-notary` branch. It replaces the timestamp-receipt notary (`a070a4d6`). The last part of
this page keeps the input-settlement rules of the older `ApplicationSession`, which were in
`FINALITY_DESIGN.md`.

A page log needs no server to order, fold or finalize its facts. The order is the one the authors
sign. Finality is optional evidence from signers that the log names in its genesis. A service can
store and relay facts, and it can be one of those signers, but no rule of the log depends on it.

## Summary

- **Order.** Every domain folds in authored order: `(authorTime, factId)`, where `authorTime` is the
  author's signed clock and `factId` breaks ties. Facts can come from any peer or from a service, in
  any order. A late fact is folded at its own place and the facts after it are folded again (suffix
  replay), so every replica holding the same facts holds the same state. `order: 'arrival'` is
  gone.
- **Anchors.** A signer named by the log signs occasional *anchor statements*: "at my time `T` I
  hold these facts". It signs only when the log changed, at most once per `intervalMs` (default one
  minute). Each signer keeps its own hash chain of statements, so a statement can't be reordered or
  dropped without detection. A notary, a committee and the log's own admin devices all sign the same
  statement format.
- **Bounded backdating.** A signer *covers* a fact by listing it in a statement. Once one of its
  statements is dated at least `slackMs` after a fact's author time, its covering window for that
  fact has closed. A fact covered by a quorum of signers in time is accepted. A fact that enough
  signers did not cover in time is refused as `late`. A grossly backdated fact can therefore never
  rewrite more than `slackMs` of history.
- **Final cut.** A domain is final through `F` when every fact dated at or before `F` is decided and
  held. The final prefix is the accepted facts up to `F` in authored order. It can't change, whoever
  sends what later.
- **Policies.** The genesis names the signers per log, with an optional override per domain. The
  default is the log's owners and admins, with a majority quorum. A notary is a single key. A
  committee is a set of keys with a quorum. `'none'` means no finality at all, only eventual
  consistency.
- **Service.** A service is an untrusted store and relay. It holds facts under its own unsigned
  cursor, serves them over plain HTTP, and can sign anchors when the genesis names its key. It signs
  no receipts and keeps no watermark.

## Why the notary goes

The notary gave every fact a signed receipt time and folded arrival-ordered domains by it. It
decided finality with an unsigned watermark: a fact was final once its receipt time was more than
`watermarkLagMs` (5 s) behind the service's clock. Three problems follow.

1. The service was trusted for order, finality and authority positions. A member couldn't settle,
   check a permission at its place or start from a checkpoint without the service's receipts.
2. Facts that peers carried (`PAGE_PEERS.md`) still waited for the service's watermark. A log
   without a service never settled anything.
3. Even with the notary, authored-order finality was not final. A fact authored long ago and
   receipted late sorted before facts that were already final, and the settled fold was rebuilt.
   The checkpoint `lastAuthorKey` check existed to detect this.

The only real job of server time is the one the owner names: to stop a bug or an attacker from
bringing in a grossly backdated fact that rewrites a log's whole history. Anchors do that job with
one signature per log and domain per minute, from any signer the log trusts. A service can be one
of them, but doesn't have to be.

## Order

Authored order is `(authorTime, factId)` for every domain, including the authority domain. A fact's
author time is part of what its author signs. Envelopes of a private domain carry the inner fact's
author time in clear unless metadata is hardened. With hardened metadata a replica learns it only by
decrypting the envelope, and a blind signer doesn't learn it.

**The author's clock.** An author signs `authorTime = max(now, last own authorTime + 1, newest
anchor time it holds for the domain + 1, newest fact time it holds in the domain or the authority
domain + 1)`. The anchor term keeps an honest author with a slow clock from writing into a window
that is already closed. The fact terms make it a Lamport clock: a write sorts after every fact its
author had seen (a binding, its own admission, a key rotation), whatever the clocks. Facts held for
future dates don't count, so a fast clock can push others forward by at most `maxFutureSkewMs`.

**One writer's program order is kept.** Because each fact a device authors is dated at least 1 ms
after its previous one, a batch of offline writes (adds and deletes alike) made in one millisecond
still sorts in the order it was written, on every replica, whatever order the facts travel in. No
tie between one device's facts is ever broken by fact id. (The notary's per-receipt clock had to
solve the same problem for batches it received at once.) Two tabs over one device store each keep
their own counter, so only facts from different sessions can tie.

**Facts dated in the future are held, not refused.** A replica doesn't fold, forward or cover a
fact dated more than `maxFutureSkewMs` (default 60 s) after its own clock. It keeps the fact and takes
it up once its clock gets there. Refusing such facts outright would let replicas with different
clocks disagree. Holding them only delays them. The same rule holds for anchor statements dated in
the future. A service doesn't store a fact dated past its own clock plus that allowance: it answers
`FACT_FROM_FUTURE` with `retryAtMs`, and the author's session keeps the write queued and sends it
again on a later sync.

**Arrival order is removed.** `order: 'arrival'` made the notary's receipt times the order, so it
needed a trusted clock by definition. Anchors already bound backdating, which is what arrival order
was used for. A domain that needs an order agreed by others, not the order its authors signed, needs
consensus on a sequence. That is the `ApplicationSession` consensus contract described at the end
of this page, not a page-log mode. `DomainSpec.order` is deleted.

## Anchor statements

```
AnchorStatement = {
  v: 1,
  logId, domain,
  signer,            // ML-DSA-65 public key (hex)
  seq,               // 0, 1, 2, … per (logId, domain, signer)
  prev,              // hash of statement seq-1; null at seq 0
  atMs,              // the signer's clock (T); non-decreasing along the chain
  covers: [[entryId, authorTime | null], …],   // ascending entryId, at most 4,096
  signature,
}
hash      = SHA-256("chronolog/anchor/v1" ‖ CBOR([logId, domain, signer, seq, prev, atMs, covers]))
signature = ML-DSA-65(signer, the same bytes)
```

An `entryId` is a fact id on a public domain. On a private domain it is the envelope id the service
stores (`entryFactId`) or the inner fact id. A replica counts a listing for a fact if either id
matches. A blind signer lists envelope ids. A signer that reads the domain may list inner ids.
`authorTime` is the time the entry shows: a blind signer lists `null` for a hidden one. A listing
whose time differs from the fact's own author time doesn't count.

The chain hash commits to everything the signer has listed so far. It is the owner's proposed
`frontierDigest`, with the delta listed explicitly so that a reader knows which facts to fetch.
Successive statements of one signer must chain (`prev`), increase `seq` by one and never decrease
`atMs`. Two different statements with the same `(signer, seq)` are an *equivocation*: the replica
keeps both as evidence and ignores that signer's statements from the fork on.

**When a signer signs.** A signer signs a statement for a domain only when the log changed:

- it holds valid facts it hasn't listed and it has no statement yet past their windows (dated at
  or after `t + slackMs`), or
- a fact it holds is dated `t`, with `t + slackMs <= now`, and its latest statement is dated before
  `t + slackMs`. One statement then closes that window.

It never signs twice within `intervalMs`. An idle log gets no statements. A log that stops changing
gets one last statement `slackMs` later, which closes the window behind the last fact. A signer
lists every valid fact it holds and hasn't listed, including facts the log will refuse as
unauthorized, since the fold decides those. It doesn't list facts it holds for future dates. The
statement that first passes a fact's window may still list it: that statement is the deadline, so
a signer that was offline accepts what reached the log while it was away, and only a fact that turns
up after the signer already passed its window is vetoed. When one statement can't hold everything,
the facts whose deadline it is go into the first chunk.

### Votes and decisions

For a signer `s` and a fact `f` with author time `t`:

- `deadline_s(t)` is the first statement of `s` with `atMs >= t + slackMs`.
- `cover_s(f)` is the first statement of `s` that lists `f`.
- `s` **accepts** `f` when `cover_s(f)` exists and either no deadline exists yet or `cover_s(f)` is not
  after `deadline_s(t)`.
- `s` **vetoes** `f` when `deadline_s(t)` exists and `f` was not listed at or before it.
- Otherwise `s` hasn't voted.

A vote never changes once cast. Statements only extend a chain, and a fact is listed or not at each
position.

Let `S(t)` be the signers for time `t` (see [Policies](#policies)), `n = |S(t)|` and `q` the quorum.
`f` is **accepted** when at least `q` signers of `S(t)` accept it, and **refused** (`late`) when at least
`v = n - q + 1 + e` veto it, where `e` is the number of equivocating signers the policy tolerates
(see [Equivocating signers](#equivocating-signers)). Since `q + v > n + e`, an accepting and a refusing
quorum share at least `e + 1` signers, so no fact can be both, even on two replicas that `e` signers
showed different chains. Each decision is a function of the signed statements, so it is the same on
every replica that holds them, and it never changes.

A fact authored before the genesis (`authorTime < genesis.createdAtMs`, a missing time counting as 0)
is **refused** (`before_genesis`) with no vote at all: it is no fact of this log, every replica
refuses it the moment it holds it, and a listing of it holds nothing back. A session will not author
one (`AUTHOR_TIME_BEFORE_GENESIS`, and its own clock is clamped up to the genesis), and a service
refuses to store one (`BEFORE_GENESIS`). A family import of a parent's fact dated before a copy was
created is refused the same way: the copy's signers could only have vetoed it as late.

This needs no consensus: each fact gets its own yes-or-no decision, and the two quorums intersect.
Signers never have to agree on a sequence, because the order is authored.

### Equivocating signers

A signer equivocates when it shows two replicas different chains. Replicas detect it once both chains
meet and ignore that signer from the fork on, but until then each replica decides from the chain it
holds. With `v = n - q + 1`, an accepting and a refusing quorum overlap in one signer, so a single
equivocator could have one replica accept a fact (it listed it in time there) and another refuse it
(it passed the window without it there). TLC found this (`specs/tla/AnchorFinality.tla`,
`DecisionAgreement`); each tolerated equivocator therefore adds one veto to the refusal quorum.

| Policy | Tolerated `e` (default) |
| --- | --- |
| `notaryPolicy(key)` | 0. One signer: equivocating would only fork its own chain |
| default (owners and admins) | 0. The signers are the log's own admin devices, which can already change its authority |
| `committeePolicy(keys, q)` | `floor((n - 1) / 3)`, as for a consensus engine's validators |
| any policy | `equivocators: e`, capped at `q - 1` so that a fact no signer listed can still be refused |

**The liveness cost.** Refusal takes `e` more vetoes, and the cut takes `e` more signers past each
window (condition 1 below). So once every signer has voted, a fact with fewer than `q` accepts and fewer
than `v` vetoes stays undecided for good: with four committee members (`q = 3`, `e = 1`, `v = 3`), a
fact two list in time and two pass without it. Votes never change, so the cut stays before it until
the signer set changes after it (a new segment decides later facts). With `e = 0` such a fact would
be refused, at the price of the unsafety above. Apps never wait for it: the fact folds provisionally
(`factStatus` is `provisional`), writes, reads and replication go on, and `finality(domain)` shows the
cut and the signers it waits on. Only `whenFinal` waits, as it always may for a cut.

### The final cut

Domain `d` is **final through `F`** when:

1. for every `t <= F`, at least `v(t)` signers of `S(t)` have a statement dated `>= t + slackMs`, so any
   fact dated `<= F` that those signers didn't list is refused;
2. every fact dated `<= F` that any statement lists, or that this replica holds, is decided, and the
   replica holds every accepted one. It fetches a listed id it lacks from peers or the service, and the
   listing blocks `F` at its time until then, unless the fact is refused already: a late minority
   listing of a refused fact (one signer's, after the others passed its window) blocks nothing. A
   listing with time `null` blocks `F` only past the times at which the fact is refused whatever its
   time (`v` signers passed them without listing it, `AnchorBook.vetoesThrough`);
3. for an application domain, `F <=` the authority domain's final cut, so that permissions, bindings
   and signer sets are final at every `t <= F`.

The final prefix is the accepted facts with `t <= F`, in authored order. Its state is the same on
every replica, and no later fact or statement can change it unless more signers equivocate than the
policy tolerates. `F` never moves back: decided facts never change, and the rules above only ever
add to what blocks nothing (`CutMonotone` in the model). A session also keeps the highest cut it
reached per domain and never reports a lower one. A fact can be accepted before it is final: its inclusion is then certain, but an
earlier fact can still be decided before it.

`v` signers must have moved `slackMs` past `t`, so finality lags the signers' clocks by at least
`slackMs`. The defaults (`slackMs` ten minutes, `intervalMs` one minute) favour offline authoring over
fast finality. A domain that needs fast finality, for example process timers, sets a small `slackMs`.

### What a signer is trusted with

| A signer can | It cannot |
| --- | --- |
| Stall finality by going silent, if it is needed for `v` or `q` | Change the order: that is authored |
| Help refuse a fact by not listing it (one veto of `v`) | Make two replicas decide a fact differently, while at most `e` equivocate |
| Help accept any validly signed fact (one vote of `q`) | Make a fact final that a quorum didn't accept |
| Stall finality by listing an id nobody can produce | Change a fact or its author time: the listing must match |
| Equivocate. This is detected, and that signer's later votes are ignored | Speed up finality past `slackMs` behind the quorum's clocks |

With `q` of `n` signers, finality stays live while at least `max(q, v)` of them are online and
honest. It stays safe while at most `e` of them equivocate; a fact whose votes split short of both
quorums stays pending (see [Equivocating signers](#equivocating-signers)). A single notary
(`n = q = v = 1`) is trusted for liveness and can censor: it can refuse any fact by not listing it in
time. This is the trust the old notary had over inclusion, minus order and authority positions. A
log that doesn't want that names its admins, or its admins and the notary.

### Guest limits

A log that takes guest writes (`guest_writes`) limits them per window of `limits.windowMs`: each
guest key (`perKey`), each signed-in account over all its keys (`perAccount`) and all guests together
(`perLog`), and each fact's size (`maxFactBytes`). A key new to the log writes at most `perNewKey`
per window (default 5, never more than `perKey`) while `newKeyMs` is set (default 0, off; at most
ten windows): a key is new at a fact's time `t` unless one of its counted facts is dated in
`[t - 2·newKeyMs, t - newKeyMs]`. So a key is new until it has written for `newKeyMs`, and new again
after a pause longer than that; a banned guest who comes back under a fresh key starts slow. Every
replica and the service count the same way
([`log-guest-quota.ts`](../packages/peer-session/src/log-guest-quota.ts)):

- the guest facts of the log's public domains are counted in windows of their **author time**, in
  authored order `(authorTime, factId)`;
- a fact counts when its key, its account and the log's guests are all under their limits among the
  facts counted before it in its window, and it is not too large; a fact that does not count is
  **refused as `quota`**, for good, and counts toward nothing;
- a fact refused for another reason (late, withdrawn, unauthorized) is not counted.

So a fact past a limit is refused on every replica whether it came from the service, over a peer
link or by restore. A quota refusal is a decision like `late`: the fact does not fold, does not block
the cut (a signer listing it does not hold the cut back), and a member signing anchor statements
does not list it. A fact's count depends on every earlier fact of its window, in any public domain,
so while a log takes guest writes its public domains share one final cut: the least of theirs.

The quota decision is made before any fold and only removes facts from what folds, so every way a
device reaches its fold agrees: a fact folded at the tip of the live fold (this device's own write
past a limit is shown at once, then folded out and written again), a fold again from an engine kept
at most 64 facts back (a late, earlier-authored guest fact that displaces a later one changes the
facts from its place on), and a fold kept across reopen (restored only while the facts held begin
with exactly those it folded).

A checkpoint carries the counted guest facts at or before its cut whose window reaches past it, and,
while `newKeyMs` is set, those dated within `2·newKeyMs` of the cut, which say whether a later
fact's key is new (`LogCheckpointHeader.guestQuota`, covered by the state root). A device booted from
the checkpoint counts them as they stand: they were decided, so they are not judged again.

The service applies the rule before it stores a fact, over an index of the guest facts it holds by
author time (`gq/`, rebuilt by `completeRestore`), so a restart or a restore does not reset it. It
stores at most twice each limit of a window. A guest's fact authored earlier but delivered later can
still displace one the service already stored: the replicas then refuse the later-authored one as
`quota`. Content uploads (`putContent`) are no part of the log: the service counts a guest's uploads
together with the guest facts of the current window, but uploads never count against facts. A
guest's deferred claims-only fact is not counted (each claim names one of the guest's commands). A
new key's uploads count against `perNewKey` too, judged by the key's guest facts the service holds.

A device whose write is refused as `quota`, by the service or by the fold, writes it again as a new
fact with the same command id, dated at the start of the next window (or now, if later), and the
app sees it as a revision of the same operation: `op.inspect().revisions` lists the refused fact and
its code, `opId` names the new fact, and the local view shows the write provisionally throughout. It
never waits for finality to do so. A service refusal is recorded in the device store before the
write leaves the outbox (`StoredQuotaRefusal`), so a restart before the new fact is signed reads it
back and signs it then, once, under the same operation and command id (it reuses the write's own
sign-in credential if the device has not signed in again). A fold refusal needs no record: the
refused fact stays in the store.

### Bans and withdrawal

A ban (`app.ban(subject)`, a key or `account:<id>`) judges a guest fact at the fact's own date, like
every authority rule: a fact dated before the ban is decided as if the ban did not exist, and one
dated at or after it is refused. The service judges by the ban it holds when a fact arrives, so it
refuses a banned key's fact whatever its date. A peer link can still deliver a fact the key signed
after its ban but dated before it, while that date is within the slack (`slackMs`); every replica
then folds it alike. Withdrawal repairs that: `app.withdrawBy(subject, { sinceMs, provisional: true })`
withdraws the subject's facts dated from `sinceMs`, final and provisional, at once (no finality
wait). A sweep from `banTime - slackMs` run once the slack has passed after the ban catches every such
fact, since no fact dated before the ban is taken after that (it is `late`). A withdrawn fact never
happened: it does not fold when delivered again, and the service never sequences it.

## Policies

The genesis carries the policy. `settlement` applies to every domain, including the authority
domain, and `DomainSpec.settlement` can override it for one application domain:

```ts
type SettlementPolicy =
  | 'none'
  | {
      readonly signers: { readonly roles?: readonly ('owner' | 'admin')[]; readonly keys?: readonly string[] }
      readonly quorum?: number | 'majority' | 'all' | 'any'   // default 'majority' (floor(n/2) + 1)
      readonly slackMs?: number                               // default 600_000
      readonly intervalMs?: number                            // default 60_000
      readonly maxFutureSkewMs?: number                       // default 60_000
      readonly equivocators?: number                          // default 0 (committeePolicy: floor((n - 1) / 3))
    }
```

| Policy | Signers | Meaning |
| --- | --- | --- |
| default | `{ roles: ['owner', 'admin'] }`, majority | The log's admin devices anchor it. No server is needed |
| `notaryPolicy(key)` | `{ keys: [key] }`, quorum 1 | One key anchors, typically a service's. It keeps sparsely populated logs bounded |
| `committeePolicy(keys, q)` | `{ keys }`, quorum `q` | A fixed committee, for example the validators of a consensus engine |
| mixed | `{ roles: ['owner', 'admin'], keys: [service] }` | Admins and a service. With a majority quorum, neither can decide alone once there are two admins |
| `'none'` | none | Eventual consistency only. Nothing is ever final, and backdating is unbounded |

`S(t)` is the set of listed keys plus every principal whose role at `t` is one of `roles`, read from
the authority state just before `t`. The authority domain is decided in time order: an authority fact
at `t` is decided with `S(t)` from the accepted authority facts before it. Signer sets therefore
change as admins are admitted and removed, and every replica derives the same set for every `t` up to
the authority domain's final cut. A numeric quorum larger than `n` is capped at `n`.

A key listed in the policy needs no membership. It only signs statements. The genesis names no
notary key. A service that offers anchoring publishes its key (`LogService.info().anchorKeyHex`),
and a log creator who wants it puts that key in the policy.

### Offline signers, writers, joins and clocks

- **An offline writer** that isn't a signer goes on authoring. Its facts are held locally and fold
  provisionally on its own device. If they reach a quorum of signers before those signers sign past
  their windows (their first statements dated `slackMs` or more after the author times), they are
  accepted. Otherwise they are refused as `late`.
  The author sees `refusal.code === 'late'` and can sign the same request again under a new author
  time (`operations.retry`, same `commandId`). A late fact is never folded anywhere, so nothing it
  did is lost silently.
- **An offline signer** casts no votes. Finality waits only if the signers still online can't reach
  `q` or `v`. Provisional state, writes and replication go on regardless. Removing or demoting a
  signer is an ordinary authority change. It is decided like any other, and the signer is out of
  `S(t)` for every `t` after it.
- **Joins.** A principal admitted at `t` is a signer only after `t`. Its earlier facts are refused by
  authorization anyway. A self-admission (attestation, invite, open role) is an authority fact of a
  non-signer, so it is accepted only once a quorum of signers covers it in time.
- **Clock skew.** A signer with a fast clock closes windows early, but only its own vote. A signer
  with a slow clock delays finality. Facts dated beyond a replica's clock plus `maxFutureSkewMs` are
  held. Honest authors clamp their clocks above the newest anchor. Statements dated in the future
  are held too, so a signer can't close windows ahead of real time. A signer that did so would
  only stall its own chain, which must stay non-decreasing.
- **The revocation window.** A device removed at `r` can still sign facts dated before `r`. They are
  accepted only if a quorum lists them before `r + slackMs` on its clocks. This is the bounded
  rewrite window. Domains whose writes must stop at once use a small `slackMs`.

### Evaluating the proposed design

The owner proposed debounced anchors `(logId, domain, T, frontierDigest)` signed by a notary or a
quorum of members, facts citing the latest anchor they saw, refusal of uncovered facts once an anchor
is older than a slack window, and refusal of facts dated too far ahead. This design keeps the core of
it and refines four points.

1. **Per-signer chains instead of multi-signed statements.** A statement that needs `k` identical
   signatures needs `k` signers holding identical sets, which is consensus on a set. Two honest
   quorums can certify different sets for the same `T`. Per-signer chains with per-fact votes need no
   agreement. Each decision is binary, and the accept and refuse quorums intersect. The format is the
   same for a notary (one chain), a committee or the admins.
2. **The slack window is per fact.** "Facts before `T` that anchor `A` doesn't cover are refused once
   `A` is older than the slack" depends on which anchors a replica has seen. The deadline rule
   ("listed no later than the first statement dated `t + slackMs`") makes the same cut a function of
   each signer's chain alone.
3. **No citation field.** A signed citation of the latest anchor proves only that the fact was
   written after that anchor. A dishonest author can cite any old anchor, so the citation adds nothing
   to the deadline rule. For honest authors, the clock clamp above gives the same causal order without
   a wire field to validate.
4. **Future-dated facts are held, not refused.** See [Order](#order).

Server load is one statement per log and domain per `intervalMs`, only while the log changes, plus
one closing statement. That replaces one signature per fact.

## The authority domain

Admission, roles, key epochs and bindings live in the authority domain. It has no special path.

- **Order.** Authority facts fold in authored order. Each fact's rules are checked against the
  authority state just before it (`applyAuthorityFact(…, authorTime)`): the admitter's role, the
  attestation and its freshness, invite caps and expiry, and lockbox rules. Those signatures are
  the admission rule's own evidence. No receipt adds anything to them.
- **Concurrent conflicting changes.** These resolve by the same order. If admin A removes admin B at
  `t` and B removes A at `t' > t`, A's removal folds first and B's is rejected, because B is no longer
  an admin. Equal times break by fact id. Every replica agrees once it holds both facts. A fact that
  arrives later and sorts earlier causes a suffix replay of the authority fold and of every domain
  whose permissions depend on it, until the window closes.
- **Signer sets** come from the accepted facts before each `t` (see [Policies](#policies)).
- **Key rotation.** A `group_epoch` fact at `t` sets `minWriteEpoch` from `t` on. A write sealed under
  an older epoch and dated after `t` is rejected by the fold. A write dated before the rotation stays
  valid only while its window is open. Key delivery to a new member never waits for finality: a
  device that may deliver keys seals them as soon as it folds the admission and wrap key, and keeps
  a list of the keys it sealed on admissions not final yet (in its store). Once such an admission is
  final the entry is dropped. Should the log refuse the admission (late), the recipient is no member
  in that device's authority, and the device starts a new epoch of the group without it, so the
  recipient reads nothing written after. A private log's members deliver keys among themselves,
  with no service.
- **Expiries** (invites, proposals, delegation grants, join attestations) compare against author
  time. A backdated redemption can stretch an expiry by at most the open window, `slackMs`. Not-before
  checks (recovery delays) can only be stretched by future dating, which the hold rule bounds by
  `maxFutureSkewMs`.

## Everything else that used receipts

| Area | Before | Now |
| --- | --- | --- |
| Pull cursor | `(receivedAtMs, factId)`, signed by the notary | The service's opaque, unsigned `cursor`. It only pages |
| Settled history (`settledCommands`, `familyFacts`, `history()`) | Ordered by receipt time | Final facts in authored order. Cursor `{ authorTimeMs, factId }`. `history()` also lists the provisional commands of the current fold, each with `final: false` and its current outcome (`final: true` lists final commands only) |
| Settled fold | Receipted and at or before the watermark | Accepted and at or before the final cut |
| `isSettled`, `isFinal`, `queryFinal` | Watermark | `factStatus` and `queryFinal` at the final cut (`FinalCut.throughMs = F`) |
| Checkpoints | `NotaryCheckpoint` at a receipt cut, plus `lastAuthorKey` to detect reinsertion | `LogCheckpoint` at the final cut `F`, signed by an owner or admin device. Facts dated `<= F` can't appear later, so reinsertion can't happen and `lastAuthorKey` is gone |
| Persistence | Receipted entries, notary cursors and bases | Facts, anchor statements, service cursors and checkpoint bases |
| Recovery (`restoreHost`) | Notary identity required, receipts replayed | An owner or admin pushes the facts and statements it holds to an empty service, each signer's latest statement with the opening (`completeRestore`), so a service that signs for the log resumes its own chain after it and never signs a position twice. A device that boots hands the service each signer's latest statement it lacks, which a restored service also resumes after. A device with a service signs nothing before it has read the service's statements once (a boot or a pull), so the same key on an emptied store resumes its chain too |
| Family imports (`importFamilyFacts`) | Folded at receipt time, so an author admitted before the import could write | Folded at the fact's own author time, under the copy's authority at that time. `admitAuthors: role` admits each refused author from just before its earliest refused fact. A fact behind the copy's closed window is refused as late, so a copy follows its parent within the window |
| Peer fact protocol | Two Negentropy sets (receipted, unreceipted) | One set of facts per domain, items `(authorTime, id)`, plus anchor statements |
| Guest attestation clock | Authority fold at receipt time, data fold at author time | Author time in both. Expiry is bounded by the open window |
| Exported views and foreign imports | Cut signed by the source's notary at service time | Cut `(logId, domain, viewName, cutTimeMs, viewRoot)` signed by the source log's creator (the key its genesis names, so an importer checks it without the source's authority). The service computes the root (`draftExportedView`), the creator signs it, and the service stores the signed cut |
| Notices | `receivedAtMs` | The service's unsigned `atMs`: a wake-up hint only |
| Pruning | Behind the checkpoint, at the watermark | Behind a checkpoint at a final cut |
| sql-dbsp, read views | Final view at the watermark | Final view at the final cut. Provisional view as before |

## The service's role

A service is an untrusted peer with storage. It:

- stores facts, envelopes, anchor statements, content, lockboxes and checkpoints;
- serves them over plain HTTP: immutable `GET`s for content and statements, cursor pages for facts;
- refuses writes it can show are unauthorized under its own provisional authority fold, to protect
  its storage, and rate-limits ingress by its own clock (a local decision);
- relays signals and presence for members no link reaches, and keeps a rendezvous mailbox (see
  below);
- signs anchors for a log only when the genesis policy lists its key.

A member checks every fact, statement and checkpoint it gets from a service, exactly as if a peer
had sent it. A service that reorders, drops, delays or duplicates facts can delay convergence until
another path delivers them. It can't change the order (authored) or finality (signed statements),
unless it is a signer, and then only within its votes.

A checkpoint claim is a candidate, not verified state. A domain's cursor moves past a cut only
from that cut's installed state, whose header hashes to the claimed root: the device stores the
header text itself, so reopening hashes it again and drops a base (with its cursor) that no longer
matches. A boot answer's delta past a claim is taken only by a device that installed that claim,
and a sibling tab's cursor is taken only by a tab that stands on the same base (or none). Anything
else reads the domain from the genesis or the last verified checkpoint.

A device that holds nothing of a domain starts it from the checkpoint, never from whatever arrives
first. The application holds each empty domain (`LogSession.holdForCheckpoint`): it takes no facts
from peers and pulls nothing from the service until a boot tried the checkpoint with the domain
readable. A member whose key arrives after its first sync boots again once it holds the key. A
link offering a device the history behind the checkpoint it started from is not opened or kept.

### Service connection: one hibernating socket

A page holds one socket to the service, used only to be woken: relayed signal frames for members
no link reaches, announcements, rendezvous until a first link, and the log's change notices. The
socket hibernates between messages, so an idle page costs the service nothing but the held socket.
Facts, anchor statements, presence and further rendezvous travel over links. A member with links
skips the sync a change notice asks for when its links carried the change, so the service sees
the writer's pulls and the signers' syncs, not every member's. The socket is the page's only signal
channel: when it drops or cannot open, the page opens another within seconds, and its links carry
signals meanwhile. See [the service connection](PAGE_PEERS.md#the-service-connection).

Nothing in finality needs a push channel. Statements are small, immutable and content-addressed by
`(signer, seq)`. They travel with facts over links and come back in any fact pull. A page that needs
finality and has no links pulls when it wants an answer. One with links gets statements as they are
signed.

## Time-sensitive features

Each feature, the clock it read before, and what it needs now. "Fold" means every replica must agree.
"Local" means one node decides alone.

| Feature | Where | Clock before | Fold or local | Needs now |
| --- | --- | --- | --- | --- |
| Authority order and permission positions | `log-authority-view.ts`, `domain-fold.ts` | Notary receipt | Fold | Author time, with anchors bounding backdating (the revocation window) |
| Finality (watermark), `queryFinal`, settled history | `log-session.ts` | Service clock − 5 s | Fold boundary | The final cut from anchors |
| Arrival-order domains | `log-session.ts` | Notary receipt | Fold | Removed |
| Join attestation freshness (`IssuedAt − skew <= Now <= Expires`) | `datalog-authority.ts`, `presets.ts` | Receipt time vs issuer clock | Fold | Author time. The issuer's `issuedAtMs` is a lower bound, and anchors bound expiry stretching to `slackMs` |
| Guest attestation (`guestStanding`, 30 s PoP skew) | `datalog-authority.ts` | Author time (data fold), receipt time (service) | Fold | Author time in both. Anchors bound expiry |
| Invites (`expiresAtMs`, `maxUses`) | `datalog-authority.ts` | Receipt time | Fold | Author time with anchors. Use counts are order-only |
| Proposals (expiry, lapse) | `datalog-authority.ts` | Receipt time | Fold | Author time with anchors |
| Recovery delay (`requestedAtMs + delayMs`) | `datalog-authority.ts` | Receipt time | Fold | Author time. A not-before check is bounded by the hold rule. Choose `delayMs >> maxFutureSkewMs` |
| Delegation `expiresAtMs`, `maxStalenessMs` | `datalog-authority.ts` | Target receipt time vs source cut | Fold | Author time with anchors. The source cut must be final (signed exported cut at `F`) |
| Key epochs, `minWriteEpoch` | `datalog-authority.ts` | Receipt position | Fold | Authored position with anchors. `maxOpsPerEpoch` counts facts and needs no clock |
| Token-bucket quotas | `log-session-quota.ts` | Author time | Fold | Author time with anchors and the hold rule (future dating refills a bucket by at most `maxFutureSkewMs`) |
| Reducer clock (`op_time()`, `ctx.authorTimeMs`, proc-tree deadlines) | materializer, `log-programs.ts` | Author time | Fold | Unchanged |
| Sudo vote deadlines (request author time + 120 s) | chronolog-os `os-services-topic.mjs` | Author time | Fold | Author time with anchors. A late vote can be backdated only within the open window, so sensitive domains use `slackMs` below the vote period |
| Proc timers (fire when `authorTime >= nextDeadlineMs`) | proc-tree std program | Author time | Fold | Author time and the hold rule. Firing early is bounded by `maxFutureSkewMs` |
| Tendriller `TENDRIL_PROC_TIMERS` | `tools/cli/lib/proc-timers.mjs` | `queryFinal` (watermark) | Fold read | The final cut. Its domain should use a small `slackMs` |
| Tendriller key delivery (`latestTimeMs + watermarkLagMs`) | `server/src/log-service.ts` | Watermark | Local | Authority finality: trigger on a new final cut |
| Checkpoint claims | `log-service-runtime.ts` | Watermark | Fold-relevant | The final cut `F`. When to publish stays local |
| Pruning (`HISTORY_PRUNED`) | `log-service-runtime.ts` | Service clock and watermark | Local | Behind a checkpoint at a final cut. The age floor stays local |
| Exported view cuts, foreign import staleness | `log-service-runtime.ts`, `log-session-foreign.ts` | Notary-signed service time | Fold | Exporter-signed cut at `F` |
| Notices `receivedAtMs` | `log-session-notices.ts` | Service clock | Local | Unsigned hint |
| Request freshness, boot proofs, signal nonces | `log-service-runtime.ts`, `log-session-identity.ts` | Service clock | Local | Unchanged (a service guarding its own API) |
| Ingress rate limit | `log-service-runtime.ts` | Service clock | Local | Unchanged (a service guarding its storage) |
| Guest limits on facts | `log-guest-quota.ts`, `log-session.ts`, `log-service-runtime.ts` | Service clock (in-memory windows) | Local | Author-time windows in authored order, decided in the fold; refused as `quota` ([guest limits](#guest-limits)) |
| Guest limits on content uploads | `log-service-runtime.ts` | Service clock | Local | Unchanged, with the window's guest facts counted |
| Signal frames (TTL 120 s, skew 30 s), presence TTL | `log-signal-frame.ts`, `log-signals.ts` | Issuer vs receiver clock | Local | Unchanged |
| `serviceNowMs` / skew correction | `log-session.ts` | Service clock | Local | Removed. Authors use their own clock with the anchor clamp |
| `watermarkLagMs` | genesis | | | Removed. `slackMs` and `intervalMs` replace it |
| Game simulation ticks | none found | | | A reducer tick is a fact. It reads author time like proc timers |

Nothing on this list needs trusted time. Expiries need anchors to bound backdating, not-before checks
need the hold rule, and the rest is local.

## API

### LogSession

| Member | Meaning |
| --- | --- |
| `factStatus(domain, factId)` | `'provisional' \| 'accepted' \| 'final' \| 'refused' \| 'unknown'` |
| `finality(domain)` | `{ policy, finalThroughMs, signers, waitingOn, refused, equivocations }`. `waitingOn` lists the signers whose statements would move the cut |
| `queryFinal(domain, topic, input)` | As before, at the final cut. `cut.throughMs` is `F` |
| `finalCommands(domain, { after, limit })` | Replaces `settledCommands`. Cursor `{ authorTimeMs, factId }` |
| `anchorStatements(domain)` / `ingestAnchors(statements)` | The statements held, and taking statements from any source (validated) |
| `publishAnchors()` | Sign the statements this device owes as a signer (also run on every sync and on peer facts) |
| `refusalOf(factId)` | Now also `{ code: 'late' }` |
| `unfinalFacts(domain)`, `holdsFacts(domain)` | How many held facts are neither final nor refused; whether any is held |
| `peerItems`, `peerFacts`, `peerAnchorItems`, `peerAnchors`, `ingestPeerAnchors`, `onAnchors` | What the peer fabric reconciles and pushes (facts and statements) |

### LogApplicationSession

| Member | Meaning |
| --- | --- |
| `app.finality(domain?)` | `LogSession.finality` for a domain, by default the default domain |
| `app.whenFinal(domain?, { signal })` | Resolves once everything this device holds in the domain is final or refused |
| `operation.finalized()` | Resolves with the final outcome, or the refusal (`late` included) |
| `inspect().status` | `'provisional' \| 'accepted' \| 'final' \| 'refused'` |
| `LogEvent.final` | Replaces `settlement: { receivedAtMs }` |

A session opens without a service: `LogSession.open({ genesis, identity, store, … })` takes the
genesis directly (`buildLogGenesis` makes one), and `host` is optional. Facts and statements come from `ingestPeerFacts`,
`ingestPeerEnvelopes` and `ingestAnchors`, which is what the peer fabric calls.

## Observation coverage and anchors

Verifiable sharing (observations, outboxes, computation certificates, sequence proofs) needs to say
which facts a statement covers. Coverage is always the exact signed fact set: a list of fact ids, or
a digest of the frontier those ids form under authored order `(authorTime, author, factId)`. It never
needs a notary and never rests on a service's word.

An observation may also cite an anchor statement (by its hash) to show the facts it covers were
known to that signer by the statement's `atMs`. That citation adds evidence about time, bounded by
the signer's trust as described above. It is optional, and leaving it out changes nothing about what
the observation covers. An anchor statement's `covers` list is itself such a coverage statement, made
by a settlement signer. A verifier that wants finality checks the domain's policy and the statements
as `LogSession.finality` does. A verifier that only wants coverage checks the fact ids or the
frontier digest.

## Breaking changes for downstream

Chronolog OS and Tendriller migrate as follows.

| Removed or changed | Replacement |
| --- | --- |
| `DomainLogGenesis.notaryPublicKeyHex`, `watermarkLagMs` | `settlement: SettlementPolicy` (log level), `DomainSpec.settlement` |
| `CreateDomainLogOptions.watermarkLagMs` | `settlement` |
| `DomainSpec.order` (`'arrival'` and `'authored'`) | Removed: every domain is authored |
| `LogServiceInfo.notaryPublicKeyHex` | `anchorKeyHex?` (a service's anchoring key) and `issuerPublicKeyHex?` (guest join attestations). `trustedIssuers` defaults to the service's issuer key |
| `NotaryReceipt`, `signNotaryReceipt`, `verifyNotaryReceipt`, `compareReceipt`, `validReceiptedEntry`, `evaluateNotaryAuthority`, `notaryTimeKey`, `DEFAULT_NOTARY_WATERMARK_LAG_MS` | `AnchorStatement`, `signAnchorStatement`, `verifyAnchorStatement`, `validLogEntry`, `evaluateLogAuthority` (authored order), `logTimeKey`, `DEFAULT_SETTLEMENT`, `notaryPolicy`, `committeePolicy` |
| `NotaryCheckpoint`, `NotaryCheckpointClaim`, `signNotaryCheckpoint`, `verifyNotaryCheckpoint` | `LogCheckpoint`, `LogCheckpointClaim`, `signCheckpointClaim`, `verifyCheckpointClaim` (claim fields `throughMs`, `stateRoot`. `authorityThroughMs` and `lastAuthorKey` are gone) |
| `NotaryExportedViewSignature`, `signNotaryExportedView`, `verifyNotaryExportedView` | `ExportedViewCut`, `signExportedViewCut`, `verifyExportedViewCut` (signed by the source's creator). `publishExportedView` requests carry the signed `cut`; `draftExportedView` returns the root to sign; the helper `publishExportedView(service, logId, creator, body)` does both. `SourceGenesis.notaryPublicKeyHex` → `creatorPublicKeyHex`, `ImportRegister.notaryPublicKeyHex` → `exporterHex` |
| `StoredLogEntry.receipt` | Removed. Entries are `{ domain, label, factId, authorTime, publicFact? \| encryptedEnvelope? }` |
| `LogServiceApi.pullAfter(logId, domain, afterMs, { afterFactId })` | `pullAfter(logId, domain, cursor, { limit, reader })` → `{ entries, anchors, next, more }` |
| `PullAfterResponse.throughMs`, `BootResponse.throughMs`, `deltaAfter`, `BootRequest.knownTimes` | `BootRequest.cursors`, `BootResponse.cursors`, `BootResponse.anchors` |
| `LogSession.watermarkOf`, `isSettled`, `settledCommands`, `settledCommand`, `serviceNowMs` | `finality`, `factStatus`, `finalCommands`, `finalCommand`, `nowMs()` (this device's clock) and `nextAuthorTime(domain)` |
| `LogSession.familyFacts` / `fetchFamilyFacts` cursors `{ receivedAtMs, factId }`, `LogApplicationSession.familyFacts` places | `{ authorTimeMs, factId }` |
| `LogHistoryExport` format `chronolog-notary-history/v1`, `VerifiedLogEntry.receivedAtMs` | `chronolog-log-history/v2` with optional `anchors`; `receivedAtMs` removed; ranges are author-time ranges |
| Checkpoint format `chronolog-notary-checkpoint/v1`, `NotaryCheckpointBase`, `checkpointBaseOf().authorityThroughMs` | `chronolog-log-checkpoint/v2`, `LogCheckpointBase`; the cut is the domain's final cut |
| `publishCheckpointClaim(..., { authorityThroughMs, lastAuthorKey })` | `publishCheckpointClaim(service, logId, { domain, throughMs, stateRoot, signer, bundle? })` |
| `effect-release`: effects need an `'arrival'` domain | Effects need a domain with signers (policy not `'none'`); `effect-domain-never-final` otherwise |
| `LogSession.isFinal` | `factStatus(...) === 'final'` |
| `SettledCommand.receivedAtMs`, `FoldedCommand.settlement`, `SettledCommandRecord.receivedAtMs` | Removed (author time orders). `FoldedCommand.final: boolean` |
| `LogEvent.settlement`, history cursor `{ receivedAtMs, factId }` | `LogEvent.final`, cursor `{ authorTimeMs, factId }` |
| `PeerFactEvent.receipted`, `peerReceiptedItems`, `peerReceiptedEntries`, `ingestPeerEntries`, `peerUnreceiptedItems`, `peerUnreceiptedFacts` | `peerItems`, `peerFacts`, plus `ingestAnchors`. The wire's `neg.s` and the `entries` message are gone, and an `anchors` message is added (`PEER_FACT_PROTOCOL_VERSION = 2`) |
| `AuthorityChange.receivedAtMs`, `DeliveredNotice.receivedAtMs` | `authorTimeMs`, `atMs` (unsigned hint) |
| `LogService({ identity })` as notary | `LogService({ identity, autoAnchor? })`: one key, used to sign guest join attestations and, only for logs whose policy lists it (`notaryPolicy(info.anchorKeyHex)`), anchor statements. `anchor(logId?)` runs its signer duty (also on a timer after writes unless `autoAnchor: false`). New methods `putAnchors`, `anchorsAfter`, `draftExportedView` |
| (none) | `buildLogGenesis(options, info?)` builds a genesis and the creator's first facts with no service; `LogSession({ genesis })` opens with no `host`; `submitAuthority` works without a service (checked locally, passed to peers) |
| `beginRestore` requires the notary | Requires an owner or admin of the log |

## Verification

- **Model.** [`AnchorFinality.tla`](../specs/tla/AnchorFinality.tla) is a bounded model of signers'
  chains, facts with author times, delivery in any order to two replicas, and late injection. Its
  invariants: decisions agree across replicas and never change, final prefixes agree, a fact injected
  after `v` signers passed its window is never accepted, no fact is both accepted and refused, and the
  cut never moves back (`CutMonotone`). One signer equivocates (`Byz`, tolerated with `E = 1`): the
  replica sees one chain of it, and any other replica may see that signer vote either way. Its named
  mutations cover coverage counted after the deadline, refusal with fewer than `v` vetoes, a refusal
  quorum without the tolerated equivocators (`DecisionAgreement`), a final cut past an undecided
  fact, a cut sealed by fewer than `v` signers, and a refused fact's late listing holding the cut
  (`CutMonotone`). The model checks one replica against what the chains allow elsewhere (2 facts
  would exceed the checker's state bound, so the registered bound uses 1 fact, 3 signers, quorum 2).
  `before_genesis` is a function of the fact alone and adds no transition. `PeerFactDelivery.tla` has no notary or watermark:
  peers carry facts and statements, and a member's final cut comes from the statements it holds.
  [`GuestQuota.tla`](../specs/tla/GuestQuota.tla) models guest limits with the service as signer: three
  facts of one account in one window, two of them in one millisecond, submitted to the service in any
  order, pulled by two replicas or handed to them over links. No replica folds more than the limit,
  every final prefix is the service log's counted facts, and the service stores only facts that count
  unless an earlier-authored one reached it later. Its mutations: a fold that ignores the limits, a
  refused fact counted over a link, and a service that stores past the limit.
- **Tests.** `log-finality.test.ts`: logs with no `LogService`, members linked by the peer fact
  protocol in memory: writes, convergence after a partition, provisional to accepted to final, `late`
  refusal on every replica, admission over peers, key rotation on a private log, one writer's offline
  batch in program order, finality kept across a reopen from the device store, and a committee
  policy. A late minority listing of a refused fact keeps the cut, warm and after a reopen; with four
  committee members (one equivocator tolerated), a fact whose votes split two and two stays
  provisional and the cut waits before it; facts dated before the genesis are refused
  (`before_genesis`) at once on every replica and after a reopen, and a service refuses to store one. Then a notary policy with a relay that reverses entries, drops statements and forges one
  under a key the policy does not name: the order and the cut match the honest replica's.
  `log-anchors.test.ts` unit-tests chains, votes, quorums (an accepting and a refusing quorum overlap
  in more than `e` signers), one equivocator of four, and cuts, including late and hidden listings. `log-peer-facts.test.ts` rejects
  forged facts and statements from a peer. The `guest limits in the fold` tests in
  `log-guest-writes.test.ts`: on an owners-finality log, a guest's write the service refused and an
  owner received over a link leaves `[a, b]` folded and final on every replica, a fresh one included;
  a third write is re-authored and lands in the next window, also when the device restarts between
  the refusal and the re-author; the service keeps refusing after a
  reopen or a restore; a checkpoint carries the window's counted facts; two devices of one account
  writing offline at once converge on the account's earliest facts. `on every fold path` compares
  the fold written at the tip, refolded from the start and restored on reopen, for a guest's third
  write at the tip, a late earlier-authored guest fact displacing one inside the kept 64, and a
  device booted from a checkpoint reopening from its kept fold.
- **Mutations.** The `finality` group (`tools/mutations/finality.json`) covers the deadline
  comparison, the refusal quorum, the final cut's undecided check, statement signature checks, a
  refused fact being folded, a signer back from offline vetoing what reached it meanwhile, a write
  dated ahead of the service dropped instead of kept queued, a refused fact's listing or a hidden
  listing holding the cut, a refusal quorum without the tolerated equivocators, and a fact dated
  before the genesis voted on or stored. The session's cut ratchet has no mutation: with the rules
  above the cut is already monotone (`CutMonotone`), so removing it changes no outcome. The `guests` group covers the
  fold ignoring the limits, counting in arrival order, the service not checking or not rebuilding its
  index on restore, a signer listing a refused fact, a listing blocking the cut, a checkpoint not
  carrying counted facts, a dropped refusal, a service refusal not recorded or not read back after a
restart, a write re-authored twice, and a re-authored write in the same window.

## Input settlement in ApplicationSession

The rest of this page describes `ApplicationSession` (v2 sessions), which has its own optional
consensus contract. Page logs don't use it.

Chronolog has one application execution path. `ApplicationSession` authenticates original facts,
feeds the log's on-log admission rule, and executes the eligible history through `TopicKernel`.
Consensus is an optional provider of input-settlement evidence. It does not execute another copy
of the application, replace original signatures, or certify an application state root.

An ordinary log has no consensus contract. Its chronological input index, suffix folding, local
queries and eventual replication continue without a consensus engine or signing journal.

### The on-log contract

The optional authenticated genesis field `$admission.consensus` contains:

```ts
interface ConsensusContract {
  format: 'chronolog-consensus-contract/v1'
  epoch: number
  partition: 'public' | 'log'
  verifier: { module: string; export: string }
  config: JsonValue
}
```

The module is an exact public CAS reference. Its pure query receives configuration, the proposed
statement, proof, phase, previous frontier and receipt delta in the existing sandbox. A standard
quorum module checks distinct ML-DSA-65 signatures. A custom contract can choose a different
verification rule. The generic settlement type contains no Raft or BFT protocol enumeration.
Those profiles belong to the optional driver configuration.

The initial contract is fixed by genesis. A successor contract takes effect only through a
verified predecessor settlement. Editing the current `$admission` topic or supplying a static
host object cannot replace the verifier for an already certified epoch. The standard
`$admission.admit()` consumes the verified settlement at its existing admission boundary;
ordinary authorization and reducer acceptance still run afterward. Existing replay checkpoints
remain computation/retention evidence, with their own explicitly scoped admission rules. They
are not silently promoted into an opaque-input settlement or a stable effect release.

Implementation: [contract](../packages/authority/src/settlement.ts),
[common evaluator](../packages/materializer/src/settlement-admission.ts),
[session API](../packages/peer-session/src/session-settlement.ts),
[standard verifier](../packages/peer-session/src/settlement-program.ts).

### Receipt selection and authored time

Every settlement binds the log, exact contract identity, epoch, monotonically increasing height,
predecessor, inclusive `throughMs`, public CAS receipt delta, optional successor contract and
verifier-owned context. A delta names only newly received public operation IDs or opaque encrypted
envelope digests. It never contains a cumulative copy of application history.

For successive boundaries T0 and T1, the first interval containing an operation's signed author
time decides its eligibility. Receipt inclusion and author time have different jobs:

- A selected original received by that interval is eligible. Its ordinary authorization and
  execution can still reject it.
- An omitted original in the closed interval stays excluded when it arrives later.
- A future-dated envelope received early remains a candidate for its own later interval.
- Equal timestamp boundaries are allowed for read challenges and governance barriers. They close
  no additional authored-time interval and cannot reopen an earlier one.

A rewrapped envelope can establish timely inclusion only if an authenticated representation of
that same original was selected in the applicable prefix. Selected representations remain
recoverable through raw facts or authenticated packs. Local rewrapping cannot discard the only
selected representation, and public compaction cannot discard selected originals needed by this
settlement path.

The evaluator keeps parent-plus-delta certificates and an incremental receipt index. Normal
advancement processes the new delta. Captured coverage bounds its lookups by the captured height,
so a later receipt cannot change an older view. It detects valid conflicting siblings and stops
advancing; a durably pinned session does not rewind across the conflict. This exposes equivocation,
not a promise that a faulty single authority can never show disconnected clients conflicting cuts.

### Availability and private execution

A certificate is evidence of membership, not evidence that the replica has the bytes. A settled
read remains pending until the selected originals are available and the actual final kernel has
completed their computation. Whole-log private computation additionally requires authenticated
opening of the selected encrypted inputs. Possessing opaque bytes while missing an epoch key is
insufficient: acquiring that key later must not change a result already labeled stable.

Blind committees validate and order opaque envelopes without application keys. Authorized readers
open the selected originals and execute them through the same kernel. A blind host can know the
settlement chain without claiming a completed private application read. Partial private group
holders continue to use explicitly local/scoped computation; a whole-log stable capture currently
requires the complete selected private cut. Per-group stable reads require an explicit qualified
scope, rather than an implicit global state claim.

The current delta format is bounded to 65,536 inputs and 8 MiB canonical bytes. This is a declared
capacity, not an unbounded paged receipt journal. Committee configuration/signing messages have
explicit 2 MiB canonical limits; verifier fuel and memory still apply independently. Large data
and long application histories stay in ordinary fact/CAS storage rather than protocol proposals.

### Stable meaning requires a closed execution environment

Settled membership alone cannot make arbitrary retrospective interpretation irreversible. Nor
can an empty observation cache prove that future evidence will never change an earlier command.

The immutable genesis option `executionEnvironment: 'on-log'` closes external execution inputs.
Attempts to use observations, key-exposure inputs or external mount evaluation reject
permanently, including attempts caught inside user code or reached through a nested authorization
query. Host-provided interpreter views, proposal context and observation values cannot enter this
mode. The ordinary dependency-capable mode remains available for applications that need it.

`session.settledReadView()` captures the verified admission frontier, included operation IDs,
exact topic bindings and final kernel view together. It distinguishes:

| Stability | Meaning |
| --- | --- |
| `membership` | The selected input set is certified; future interpretation dependencies may still affect its meaning. |
| `prefix` | Exact chronological interpretation, immutable on-log execution environment and complete covered inputs provide a closed execution prefix. |

A captured query uses the retained kernel computation. It does not rebuild the log from genesis
on every read. The capture is a process-local verified capability; copying its fields does not
produce another verified capture. Release it when finished.

### Epoch rollover and fresh reads

A transition statement contains the complete next contract. The old contract verifies the commit;
the next contract verifies a separate readiness proof over that same statement. Both are required
before activation. Readiness does not independently install the new committee. A backdated
ordinary control command cannot rewrite the accepted epoch chain.

The optional [Rust drivers](CONSENSUS_ENGINES.md) stage successor readiness and durably close old
signing before publishing the terminal commit share. Restart recovery finishes the exact pending
share/delivery rather than reopening old signing. New epochs can select a different committee,
profile or pinned engine. Application computation and input selection continue through the session.

Local reads remain explicit and available without quorum. An attached driver supplies fresh reads:
Raft uses ReadIndex plus an applied settlement watermark; BFT orders an invocation-bound read
challenge. Both return the session's captured prefix view only after the actual barrier has been
satisfied. Losing quorum leaves the fresh read pending and does not change local read semantics.

### Shared-authority transactions and effects

[ApplicationSpace](OWNER_SPACES.md) hosts independent ordinary sessions. Its optional shared
transaction domain signs one joint settlement intent and atomically publishes ordinary admission
evidence for every participating owner. A fenced multi-owner read captures those exact session
frontiers. Independent committees need a separate distributed commit protocol before claiming
this guarantee.

An irreversible effect requires an accepted release command from an exact sealed on-log release
program within a qualified prefix capture. Delivery uses the existing stable effect identity and
one durable supervisor. A cooperating destination commits its business mutation and deduplication
receipt atomically after independently obtaining the source release. An arbitrary HTTP endpoint
still needs an explicit idempotency/reconciliation contract; source consensus cannot make an
uncooperative destination perform one business effect.

### Verification scope

Actual session tests cover late omitted facts, early future receipts, missing originals, epoch
readiness, joint owner publication, lost acknowledgments and captured-view retention. Driver tests
exercise real Rust cores, persistence barriers, partitions, restart, fresh reads and epoch changes.
Browser qualification uses the same reactor through IndexedDB in a real browser restart.

[Verification](VERIFICATION.md) records the exact model and proof boundaries. Replay witnesses
establish computation for a selected input cut; they do not prove freshness or general succinct
computation. Topic-level independent consensus domains and externally certified dependency vectors
remain a separate execution-isolation extension described in [partition boundaries](PARTITION_CONSENSUS.md).
