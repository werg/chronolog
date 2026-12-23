# Order and finality without a trusted clock

Status: implemented for page logs (`LogSession`, `LogApplicationSession`, `LogService`).

A page log needs no server to order, fold or finalize its facts. The order is the one the authors
sign. Finality is optional evidence from signers that the log names in its genesis. A service can
store and relay facts, and it can be one of those signers, but no rule of the log depends on it.

## Summary

- **Order.** Every domain folds in authored order: `(authorTime, factId)`, where `authorTime` is the
  author's signed clock and `factId` breaks ties. Facts can come from any peer or from a service, in
  any order. A late fact is folded at its own place and the facts after it are folded again (suffix
  replay), so every replica holding the same facts holds the same state.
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

## What server time is for

The only job server time has is the one the owner names: to stop a bug or an attacker from
bringing in a grossly backdated fact that rewrites a log's whole history. Anchors do that job with
one signature per log and domain per minute, from any signer the log trusts. A service can be one
of them, but doesn't have to be.

## Order

Authored order is `(authorTime, factId)` for every domain, including the authority domain. A fact's
author time is part of what its author signs. Envelopes of a private domain carry the inner fact's
author time in clear unless the domain's privacy seals it (`privacy.authorTime: 'sealed'`). Then a
replica learns it only by decrypting the envelope, and a blind signer doesn't learn it.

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
consensus on a sequence: a `settled-sequence` lane ([sovereign domains](SOVEREIGN_DOMAINS.md#2-ordering-lanes)),
not arrival order.

## Anchor statements

```
AnchorStatement = {
  v: 1,
  logId, domain,
  signer,            // ML-DSA-65 public key (hex)
  seq,               // 0, 1, 2, … per (logId, domain, signer)
  prev,              // hash of statement seq-1; null at seq 0
  atMs,              // the signer's clock (T); non-decreasing along the chain
  covers: [[entryId, authorTime | null], …],   // the list: ascending entryId, at most 4,096
  signature,
}
list      = root of the state tree over the list, one byte string an entry:
            entryId (32) ‖ authorTime (8, little-endian; left out when hidden)
hash      = SHA-256("chronolog/anchor/v2" ‖ CBOR([logId, domain, signer, seq, prev, atMs, list]))
signature = ML-DSA-65(signer, the same bytes)
```

The signature covers the list by its [root](STATE_TREE.md). So whoever holds no entries needs the statement
without the list (`anchorHeader`) to check it, and a path of at most 12 steps for one entry in it
(`proveAnchorCover`). Devices always get the list with the statement.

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
  `t + slackMs`. One statement then closes that window. This counts the facts of the log's other
  domains too, once the fact's own window has also passed: a domain's cut never passes the authority
  domain's, which may be quiet. It holds while writes go on, however close together they come.

It never signs twice within `intervalMs`. An idle log gets no statements. A log that stops changing
gets one last statement `slackMs` later, which closes the window behind the last fact. A signer
lists every valid fact it holds and hasn't listed, including facts the log will refuse as
unauthorized, since the fold decides those. It doesn't list facts it holds for future dates. The
statement that first passes a fact's window may still list it: that statement is the deadline, so
a signer that was offline accepts what reached the log while it was away, and only a fact that turns
up after the signer already passed its window is vetoed. When one statement can't hold everything,
the facts whose deadline it is go into the first chunk.

A signer's own writes are dated before they are signed and folded. While one is still being written,
the signer signs no statement that would pass its window. The next statement after the write lists
it, so a signer never vetoes its own write. A device's write that reached the signers after its
window (the device was offline, or its upload was slow) is refused as `late` like any other.
Unless it was dated at a time the caller asked for (`authorTimeMs`), the device writes it again
in the open window, as a new fact with the same command id, at most three times. The app's outcome
follows the new fact (`LogSession.revisedWrite`). A write refused for good reads as refused
(`refusalOf`) and is counted as `session.ownWrite.refused:<code>`.

**Late writes keep their order.** Someone offline for hours writes twice to one list, and only the
second write is still in time when the device is back. The first alone, written again now, would come
after the second. So the device reads what the signers said before it sends anything, and tries the
late write on a copy of the state, then its own newer writes to those topics on top:

- Each is accepted and changes nothing (two notes on one topic): only the late write is written
  again. The newer ones keep their dates.
- One would change something (a second entry of a list, a newer edit of the same record): the late
  write and the newer ones are written again now, in their old order. "Newer" is followed from write
  to write: one that writes topics `a` and `b` brings the later ones on `b`. What a write assumed of
  another that moves (`assumes`) names the new one. Nothing limits how many move. With more than 256
  newer ones the device doesn't try first whether the late one disturbs them: they all move.
- One would change something and has to keep its place: it is in the log, or its date was asked for.
  Then the late write stays refused, and `refusals()` names it with what it wrote, so the page can
  offer to send it again. One in its place that the moved writes leave as it is holds up nothing.

After such a move the person's writes stand behind what others wrote meanwhile, also where one of
them was still in time under its old date. `tx.opId`, `tx.factId` and `tx.authorTimestampMs` are those
of the new fact, while `tx.operationId` stays. A program that names a record by `tx.opId` gives it another name
then, so take record names from the input or from `tx.operationId`. `op.inspect().revisions` lists the
old fact with the code `late`, or `moved` where it was in time.

**No write counts twice.** A write moves only when no copy of it can count any more: the signers
refused it, or it never left the device. The store marks a write made offline as unsent
(`StoredOutboxItem.unsent`) and takes the mark off, durably, before the write goes to a link or the
service or into an exported history. Anything without the mark may be with somebody. The old facts
go and the new ones come in one step (`LogSessionStore.moveAuthored`): they are stored apart first, in
parts of about 1 MiB, then one small record makes them valid, and the next session finishes what is
left if the page dies in it. Two tabs over one store never both move a write.

**A reader who holds both copies shows one.** The new fact carries the id of the request, its author
and its commands, so a device that gets it before the signers' statement leaves the old copy out of what it
shows (`LogSession.#writtenAgain`). This decides nothing: which of them counts is up to the signers, and
the same on every device. Somebody else's write under the same id takes nothing out.

**The wait.** A newer write that was handed to a link, or sent without an answer, may still count.
Until its signers decide it, the late write waits, and with it everything newer on those topics: it
shows on the device, counts in `status.pendingOperations`, and is given to nobody. Other topics are
not held up.

- The signers refuse it: all go out in their old order.
- They accept it, or it comes back from the service or a link in time: somebody had it. The late
  write stays refused, and the others go out at once.
- Nobody says anything until its window and two statement intervals have passed: the signers are
  away. All go out as they are, and the late write is refused and named.

Signers state something only when there is something new. So where nobody else writes, the device
sends the late write itself once the newer ones' windows are over. It is refused already and counts
nowhere, but a service that signs lists it, seals the authority domain as far as that statement
reaches, and so decides the newer ones. In two cases the wait still runs to its end in such a log, and
the late write stays refused and named: the service holds it already, so there is nothing new to
state, or the device was asleep until the wait was over.

A log where that takes longer than 30 minutes (`LATE_HOLD_MAX_MS`) never waits: the others go out at
once and the late write is named. With the default settings it takes 12 minutes.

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

Let `S(t)` be the signers for time `t` (see [Policies](#policies)). Each signer has a weight: a
positive integer, 1 unless the policy weighs its key (see [Weighted signers](#weighted-signers)).
Let `n` be the weight of `S(t)` (its size when every weight is 1) and `q` the quorum, a weight.
`f` is **accepted** when signers of `S(t)` weighing at least `q` accept it, and **refused** (`late`)
when signers weighing at least `v = n - q + 1 + e` veto it, where `e` is the equivocating weight the
policy tolerates (see [Equivocating signers](#equivocating-signers)). Since `q + v > n + e`, an
accepting and a refusing quorum share signers weighing at least `e + 1`, so no fact can be both, even
on two replicas that signers weighing `e` showed different chains. Each decision is a function of the
signed statements, so it is the same on every replica that holds them, and it never changes. Each
signer counts once, however many of its statements list a fact; a key outside `S(t)` counts for
nothing.

A fact authored before the genesis (`authorTime < genesis.createdAtMs`, a missing time counting as 0)
is **refused** (`before_genesis`) with no vote at all: it is no fact of this log, every replica
refuses it the moment it holds it, and a listing of it holds nothing back. The anchor-quorum
verifier applies this rule from its context's `genesisMs`, which a session passes from its genesis.
A session will not author one (`AUTHOR_TIME_BEFORE_GENESIS`, and its own clock is clamped up to the
genesis), and a service refuses to store one (`BEFORE_GENESIS`). A family import of a parent's
fact dated before a copy was created is refused the same way: the copy's base holds it already.
An import itself is dated when the copy's device signs it, so it is never late, however old the
command it carries ([forks](FORKS.md#fork-families-following-and-merging)).

A command dated before its topic's first on-log binding is **refused** by the fold
(`TOPIC_UNBOUND_AT_TIME:<topic>`). Each fold knows the binding's author time from the authority
timeline, so the answer is the same whether the fold already holds the binding (a live fold, bound
at the newest time) or has not reached it yet (a settled fold, bound at each fact's time, or in a
domain with an order at the authority cut of the batch that settled it). The fold
goes on past the refused command, and the facts after it can still become final. Treating the
command as a fault of the device would stop the settled fold for good. A session will not author
such a command at an explicit time (`AUTHOR_TIME_BEFORE_BINDING`). A write dated by the device's
own clock before the binding arrived is folded and refused like any other write.

This needs no consensus: each fact gets its own yes-or-no decision, and the two quorums intersect.
Signers never have to agree on a sequence, because the order is authored.

### The edge of a window

A fact that reaches half of the signers just before its window closes and the other half just after
has neither quorum, votes never change, and it stays undecided for good, with everything after it.
One author can do that on purpose, and a slow connection does it by itself: with two of three
closers left, one lists a fact and the other signs past it.

So what votes leave open is settled in a second part, by agreement (`vote-closing.ts`). The voters
agree on one **closing**: a time, and what is in up to it since the closing before. All else is out.
A consensus engine decides, and a closing is one question to it, however many facts it is about.

- **A proposal names the time and votes:** of each voter one that closes that time, together weighing at
  least `W - e`. What is in is not in it, everybody works it out from these votes, each with those before
  it. So all come to the same answer, whatever else they hold, and a voter who is away holds nobody up.
- **The answer is a digest** over the time and the copies that are in ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11). So one entry can be shown to be in
  without the others. Each copy counts by itself: an entry sealed twice for two keys of its group is listed twice.
- **A fact is in** if more than `e` listed it in time, so at least one honest voter, and if nobody can
  hold it to be refused, however those not named voted and whomever the liars showed something else.
- **It never contradicts the votes.** What anybody holds to be accepted by votes is in every closing over
  its time, what anybody holds to be refused is in none, and later votes change nothing about that. For
  that, the weight that accepts and the weight that refuses must be more than `W + 3e` together
  (`voteWeights`): `floor((W + 3e) / 2) + 1` accepts, unless the policy asks for more.
- **More weight than before:** with four voters and one that may lie, votes alone settle a fact only if
  all four say the same. The second part does it with three.
- **Less than a third may lie,** or nothing could be settled. If voters leave and the policy's number no
  longer fits, that many count as may lie as those who remain allow, `floor((W - 1) / 3)` at most
  (`mayLie`), from the entry on that takes them out. Once enough are back, the policy's number holds
  again. So a lost device can always be taken out. Each fact goes by the voters of its own time.
- **A closing lies in one stretch of voters.** The chain of closings begins anew when the voters change.
  Nobody votes for a closing of the new stretch, and nobody counts one, before all of the stretch before
  is final. A device that is taken out counts until then. What keeps it to one result is the check when it is counted.
  The one before voting only saves an answer that nobody could use yet.
- **One that names a vote or a copy not held here** waits for it, and says which (`judgeClosing`). Some honest voter has it.

**Starting at a cut.** No vote says anything about an entry dated later than itself. So a device with the state at a cut needs only the votes dated after it,
and of those before it each voter's last one, those that prove a lie and those that later ones name (`VoteBook.startAt`, and `from` for the book made of
them). It decides everything after the cut like a device that holds all votes, and takes nobody's word for it ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11).

**Who holds back:** if voters weighing more than `e` stay away, neither part goes on until one is back.
Nobody ever decides differently.

**Roots stand beside all that.** A signer's root with a cut counts as soon as its vote is here, whatever is missing before it in the
chain, and a lie in the chain takes no root away. The latest cut counts for which signers with enough weight give the same root, under the same step of
the log and the same state of the authority (`VoteBook.latestRoot`). Of a signer that gives one cut two roots, neither counts there.

**Not wired yet:** votes as entries, what counts of them and what makes a closing are built
(`vote-book.ts`, `vote-decision.ts`, `vote-closing.ts`), and so is the driver that asks the engine
([one question at a time](CONSENSUS_ENGINES.md#one-question-at-a-time)). No session uses them yet, and signers
still sign statements. Those count by the policy's quorum alone, and what they leave open stays open.

### Members who validate while present

`presentSegments` (`member-presence.ts`) says who signs in each period, from the authority's final
entries alone. Each member present signs one list a period of everybody who answered it. Whoever is
on more lists than may lie is present in the next one, so the liars alone bring nobody in and keep
nobody out. How many may lie (`L`) is a share of all enrolled, since those who lie may always be
awake. More than `3 L` must be present; if fewer would be, those of the period before go on. A
segment carries its `L` (`SignerSegment.liars`), and with `n` signers a fact is in with more than
`(n + L) / 2` of them. **Not wired yet:** no policy names it, and nobody signs such lists.

### Histories by topic

`topic-histories.ts` decides the same question without windows. Signers vote on what comes next in the
history of each topic an entry writes, each for the first entry it holds. A change of who may write comes
first, a strong one (two keys, or switching a device off) before one by a single key, and then the date decides. More than `(n + 3 L) / 2` of
`n` make it final at once, in one exchange. Only an entry that writes the topic and is dated after the last
one there can come next, and only if the application lets it stand there (`MayComeNext`), above all because its
author may write the topic. A voter names an entry some time after its date, so that an earlier one can still come.
Counted from when it arrived, somebody could put that off for good by sending one after another, each dated a little earlier.
Where only the first one gets anything, as with a thing that is sold whole, it names one at once.
An entry that may be much work waits longer (`workMs`), and smaller ones go past it meanwhile, so nobody else's payment stands behind it.
Where a voter can't tell yet whether an entry may come next, it asks for what is missing. Such entries hold up the others only once,
however many there are, or anybody could stop a topic with some that nobody can judge. The same goes for an entry that the voter has named in its author's topic
and that isn't decided there yet, also where nothing else waits: otherwise whoever watches a buyer could be quicker each time.
Once an entry over several things had a place there and came to nothing, whoever wants just this one goes first. An entry counts when it is final in every topic it writes. It is out as soon as
one of them has gone past its date without it, and is then dated anew.
An entry that writes two topics can wait up to 10 s after a strong change in one of them: it is dated after that change, and in the other topic nobody votes for it before its date. An ordinary entry may be dated up to
now or right after the last one, and a change a few seconds ahead, so whoever is to be taken off can't get past it. A closing
stands in the topics' order like an entry that writes all of them: once it is final, everything dated before it is in or out. It is no entry
itself, but the next place in the domain's own history, and its digest says which copies are in ([the edge of a window](#the-edge-of-a-window)).
A voter doesn't name one as long as an entry before it is being decided in its author's topic, or the closing would overtake a payment.

If the signers do not agree, they settle that one place with Malachite. A proposal carries the votes of
just enough signers to leave out no more than may lie, and they leave no choice (`placeProposal`): it is
the entry with more than half of them, else the first one they name that isn't dated too far ahead by the clock of whoever checks it. So whatever is final by
votes is all that can be proposed, and a proposer that lies cannot prefer a later entry. Both steps
together are Bosco (Song and van Renesse, 2008).

One exchange needs `n > 5 L` where the liars do not help, the second step `n > 3 L`. There are never two
results, however late votes are, since nothing that keeps them apart goes by time. Clocks only say from
when an entry may be voted for. **Not wired yet:** the
second step has its driver ([one question at a time](CONSENSUS_ENGINES.md#one-question-at-a-time)), and no session opens it. A domain that takes entries written long ago keeps its windows, since a
history does not go back.

### The draw

With many members each topic is decided by a group of them (`member-groups.ts`). Whoever enrols fixes a
hash chain with a number for each period. Once the list of those present is closed, eight openers drawn
from all of them publish their next numbers, and the next seed is the hash of the last one and of the
numbers that are in. Keeping numbers back is all a liar can do, which gives at most 256 seeds to choose
from, and the groups are large enough for that. **Not wired yet.** A domain that takes entries written long
ago keeps its windows, since a history does not go back.

### Equivocating signers

A signer equivocates when it shows two replicas different chains. Replicas detect it once both chains
meet and ignore that signer from the fork on, but until then each replica decides from the chain it
holds. With `v = n - q + 1`, an accepting and a refusing quorum overlap in one signer, so a single
equivocator could have one replica accept a fact (it listed it in time there) and another refuse it
(it passed the window without it there). TLC found this (`specs/tla/VerifierFinality.tla`,
`DecisionAgreement`); each tolerated equivocator therefore adds one veto to the refusal quorum.

| Policy | Tolerated `e` (default) |
| --- | --- |
| `notaryPolicy(key)` | 0. One signer: equivocating would only fork its own chain |
| default (owners and admins) | 0. The signers are the log's own admin devices, which can already change its authority |
| `sharedPolicy(key)` | 0. One administrator of two, or the service, can split two devices by signing twice ([with or without a service](#with-or-without-a-service)) |
| `committeePolicy(signers, q)` | `floor((n - 1) / 3)` of its weight `n`, as for a consensus engine's validators |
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
quorums stays pending (see [Equivocating signers](#equivocating-signers)).

A replica that lacks a withdrawn fact takes its time from the signers' listings, but only where the
signers naming that time weigh at least `q`. So one signer that lists a wrong time doesn't move the
cut. If too few of the others name the right one, because one of them is away as well, the listing
blocks the cut of such a replica until `v` signers have refused it or `q` name one time.

A single notary (`n = q = v = 1`) is trusted for liveness and can censor: it can refuse any fact by not listing it in
time. This is the trust the old notary had over inclusion, minus order and authority positions. A
log that doesn't want that names its admins, or its admins and the notary.

### Guest limits

A log that takes guest writes (a grant of `write` on topics to `@anyone` or `@signed-in`) limits
them by its `guest_limits` per window of `limits.windowMs`: each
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

**The closed window.** A quota decision is made for good only at or before the shared cut. There,
every timely fact of every public domain is held and decided, so the count is a function of the
evidence alone. Past the cut a guest fact counted now may still be displaced by an earlier-authored
one that arrives late in a domain whose cut lags. So each replica keeps two views:
- **Provisional:** counted over every held fact. A fact past a limit is kept out of the live fold
  and of listings, and `refusalOf` reports it as `quota` at once. This is how a guest's third write
  in a window is refused immediately, before any cut.
- **Committed:** the provisional refusals at or before the shared cut. These go to the verifier,
  which never proposes them, and into the decision map as `refused`. The limits count in authored
  order, and a fact's standing depends only on the facts authored before it in its window. So for a
  fact at or before the cut, this equals counting the closed window alone.

A guest fact past the shared cut stays undecided in the decision map, whatever a leading domain's
verifier decided, and its status shows `provisional`. It is never shown accepted and then refused,
or refused and then accepted. Replicas that received the facts in different orders reach the same
decisions. A change in the provisional count folds the other public domains again.

The quota decision is made before any fold and only removes facts from what folds, so every way a
device reaches its fold agrees: a fact folded at the tip of the live fold (this device's own write
past a limit is shown at once, then folded out and written again), a fold again from a kept copy of
the engine (one every 8 facts over the last 64 and one every 128 over the last 512; a late, earlier-authored guest fact that displaces a later one changes the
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
fact, since no fact dated before the ban is taken after that (it is `late`).

**A ban keeps nobody out of a page that anyone may join or write to.** It holds for a key or an
account, and whoever is banned comes back with a new key. Close the page to new writers as well, or
admit them by name.

Banning an account stops each of its devices, and so do signals and direct links. Banning and lifting
a ban need `moderate` or `admit` on the page, and every capability that the account and each of its
devices hold (devices already removed don't count). The creator is never banned.

**Withdrawing** (`app.withdraw(factIds)`, needs `moderate`) takes facts out of a domain in authored
order. A withdrawn fact never happened: every device folds without it, it is in no list and no count,
it does not fold when delivered again, and the service never sequences it. A device that holds one
reads it as refused, with the code `withdrawn`. Once the withdrawal is final, the signers' votes on the
fact hold nothing up any more, whatever they were: finality goes past it, on devices that hold it and
on those that never got it.

**Hiding** (`app.hide(factIds)`, needs `moderate`) is for a domain with an order
([`settled-sequence`](SOVEREIGN_DOMAINS.md)). Nobody takes a settled fact out of an order, neither the
creator nor any number of voters: `withdraw` is refused there (`AUTHORITY_WITHDRAW_ORDERED`), also
after the domain went back to authored order. `hide` takes only the content away. The fact's id, its
place, its outcome and what it did to the state stay the same on every device, and lists show it with
`hidden: true` and no `input`. It works once a batch has settled the fact, so nobody who runs a log
can keep a write out with it. `withdrawBy` hides in such a domain what it would withdraw in others.

Whoever keeps a copy of the final commands (a table fed from `finalCommands`) asks
`session.takenBack(domain)` after each sync: the ids of all withdrawn and all hidden facts, once final.
The list is complete however long the copy was away, so nobody has to ask for each row.

What goes, for both:

- The service hands out neither the body nor any content that only this fact declared. In a private
  domain that is the sealed entry, so an old copy of the group's key gets nothing from the service.
- It deletes the bytes in the same commit, with everything only that content linked. What another fact
  names, or another log in the same store, stays. In a bucket the objects themselves go later: after the
  grace for readers, and packs at the next sweep ([deleting](PERFORMANCE.md#a-log-in-a-bucket)).
- The service drops the domain's earlier checkpoints as soon as there is a new one, since their state
  may hold the content.
- Devices no longer pass the fact on, neither over links nor in exports nor when they give a service
  its history back.

What can't be recalled:

- Copies on devices that already have the fact or its content, and in their browsers' caches. A device
  hands content it holds on to the peers linked to it, by its hash.
- Copies in a host's cache in front of the service, unless the host sees to it. Content is served as
  unchangeable, for a year. A host keeps a number per log that rises with every `withdraw` and `hide`
  (`authorityListener` tells it) and puts it into the cache's keys: then no older copy is found.
- Content somebody sends again. It is there again once a new fact names it.
- What a program keeps of it in its state. The state must stay the same everywhere, so only a command
  of the program can remove that.

**Removing a person** is something else. It takes nothing back, but they get nothing new: the groups they
were in go on with a new key, and what is written from then on is sealed with that one. The address of a
page stays the same. Whoever knows it and a piece of content's hash can still fetch it; content of a private
domain comes sealed, so an old key opens what it opened before and nothing later. The service asks for no
right on each read of content, since that would cost page loads a request. Whoever could read something
once may have kept it anyway.

No program can fold a fact without its body. A device that never had a hidden fact therefore starts
from a checkpoint past it. An owner's or administrator's device publishes one when it hides something,
or else at its next sync. Until there is one, a new device waits and says so (`HISTORY_PRUNED` in
`status.syncError`); so does a device that is set to trust no checkpoint.

## Policies

Each domain's record binds a verifier and its policy (`DomainRecord.finality`, a `VerifierBinding`;
so far only the anchor quorum: `{ verifier: 'anchor-quorum', policy }`). The genesis seeds each
domain's binding and the authority domain's (`authorityFinality`), and an admin rotates one with a
`domain_finality` authority fact, which `seal` with action `finality` can freeze
([sovereign domains](SOVEREIGN_DOMAINS.md)). `createLog`'s `finality` option is the policy of the
authority domain and of every domain that names none of its own (`DomainOptions.finality`):

```ts
type SettlementPolicy =
  | 'none'
  | {
      // A key weighs 1; { key, weight } any other positive integer (at least 2)
      readonly signers: {
        readonly roles?: readonly ('owner' | 'admin')[]
        readonly roleWeight?: number                          // what each role holder weighs: at least 2; absent: 1
        readonly keys?: readonly (string | { key: string; weight: number })[]
      }
      readonly quorum?: number | 'majority' | 'all' | 'any'   // a weight; default 'majority' (floor(n/2) + 1)
      readonly slackMs?: number                               // default 600_000
      readonly intervalMs?: number                            // default 60_000
      readonly maxFutureSkewMs?: number                       // default 60_000
      readonly equivocators?: number                          // a weight; default 0 (committeePolicy: floor((n - 1) / 3))
    }
```

| Policy | Signers | Meaning |
| --- | --- | --- |
| default | `{ roles: ['owner', 'admin'] }`, majority | The log's admin devices anchor it. No server is needed |
| `notaryPolicy(key)` | `{ keys: [key] }`, quorum 1 | One key anchors, typically a service's. It keeps sparsely populated logs bounded |
| `committeePolicy(signers, q)` | `{ keys }`, quorum `q` (a weight) | A fixed committee, for example the validators of a consensus engine, each a key or `{ key, weight }` |
| `sharedPolicy(key)` | `{ roles: ['owner', 'admin'], roleWeight: 2, keys: [key] }`, majority | Owners and administrators, and a service that breaks their ties |
| `'none'` | none | Eventual consistency only. Nothing is ever final, and backdating is unbounded |

`S(t)` is the set of listed keys plus every principal whose role at `t` is one of `roles`, read from
the authority state just before `t`. The authority domain is decided in time order: an authority fact
at `t` is decided with `S(t)` from the accepted authority facts before it. Signer sets therefore
change as admins are admitted and removed, and every replica derives the same set for every `t` up to
the authority domain's final cut. A numeric quorum larger than `n` is capped at `n`.

### With or without a service

`sharedPolicy(key)` gives each owner's and administrator's device 2 votes and the service 1. More than
half decides:

| Owners and administrators | Total | Needed | Who decides |
| --- | --- | --- | --- |
| 1 | 3 | 2 | The owner alone. The service alone decides nothing |
| 2 | 5 | 3 | Any two of the three |
| 3 | 7 | 4 | Any two of the people. The service with one of them doesn't |
| 4 | 9 | 5 | Three of them, or two and the service |

So the service never decides against most of the people, and is needed only where they are split evenly.
Naming it is the log creator's choice, and it changes what can go wrong (`signer-removal.test.ts`):

| | Default, no service | `sharedPolicy` |
| --- | --- | --- |
| One of two is gone for good | Nothing turns final any more | The log goes on, and they can be removed |
| The service is gone for good | Nothing changes | One owner, or two people who are both there, go on and can name another service |
| The only owner's only device is lost | Nothing turns final any more | The same ([proposal](SIGNER_REMOVAL.md)) |
| Who can split it: two devices, and each calls something else final for good | One of two administrators, alone, by signing twice | The same, and the service, alone |

A service that sides with one of two administrators can hold off what the other one does, their own
removal included, for as long as it does. The service is also what passes statements on, so it can show
each of two administrators another history and sign both. No device takes back what it called final. Once
the two signatures meet on a device, it keeps both, counts nothing that signer signed from there on, and names the signer
(`finality(domain).equivocations`; `onAnchors` tells when statements came). `notaryPolicy` trusts the
service with more: its key alone decides everything.

### Weighted signers

A policy may weigh its keys: `committeePolicy([{ key: a, weight: 4 }, b, c, d], q)` names four
signers of total weight 7, as a consensus engine's validators with voting power would. Every rule
above counts weight: `q` accepting weight accepts, `v = n - q + 1 + e` vetoing weight refuses, and the
cut passes a time once signers weighing `v` closed its window. With `q = 5` and `e = 1` here, `a`
and any one other signer accept, `a` alone refuses (`v = 4`), and three light signers can do neither.
Counted in members, the three light signers (three of four) could refuse a fact that `a` and an
equivocating light signer accepted on another replica.

- A weight is a positive integer. A weight of 1 is written as the bare key, so each policy has one
  encoding (`committeePolicy` writes it so). A role holder whom `keys` doesn't name weighs `roleWeight`, or 1.
- Keys are distinct and weigh at most `MAX_SETTLEMENT_WEIGHT` (2^52) together: weights are JSON
  numbers in the genesis and the authority registers, and the sums stay exact. The verifier's byte
  ABI carries weights and quorums as u64.
- `committeePolicy` tolerates `floor((n - 1) / 3)` of equivocating weight unless told otherwise.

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
  `S(t)` for every `t` after it. It still is in `S(t)` for the time before, the removal included, so
  its device goes on signing until it has closed that time, and then stops
  (`signer-removal.test.ts`). The same goes for a signer that a rotated policy no longer names.
- **Two signers without a third can block each other.** With the default policy and two
  administrators, accepting takes both and one alone refuses. If one is gone for good, nothing the
  other writes from then on turns final, and removing the one who is gone doesn't help, because the
  removal needs both too. One who works against the other can refuse their own removal, by a
  statement that leaves it out. A service in the policy is such a third
  ([with or without a service](#with-or-without-a-service)). What was final stays final, and writes go on, marked as not final.
  The same goes for a sole signer whose device is lost: the one that takes its place can't close its
  time. [A proposal](SIGNER_REMOVAL.md) covers both.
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

### Server load

Server load is at most one statement per domain per `intervalMs`, only while the log changes, plus
one closing statement, not one signature per fact. A statement that lists new writes also seals the
windows that have passed. A domain without writes of its own costs a service that signs for it about
eight statements per `slackMs` while the log's other domains are written to.
Entries that come after their window cost at most one more statement of the authority domain per
`intervalMs`, however many there are and however many domains the log has. The other domains get none.
A host with its own alarm (`autoAnchor: false`) runs `anchor(logId)` after a write and again at
`await nextAnchorAt(logId)`. That time is stored, so a service with timers of its own goes on where
an earlier one on the same store stopped, with no need for a write or for anyone to open the log.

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

## What each area uses

| Area | Now |
| --- | --- |
| Pull cursor | The service's opaque, unsigned `cursor`. It only pages |
| Settled history (`finalCommands`, `familyFacts`, `history()`) | Final facts in authored order. Cursor `{ authorTimeMs, factId }`. `history()` also lists the provisional commands of the current fold, each with `final: false` and its current outcome (`final: true` lists final commands only) |
| Settled fold | Accepted and at or before the final cut |
| `factStatus`, `queryFinal` | Read at the final cut (`FinalCut.throughMs = F`) |
| Checkpoints | `LogCheckpoint` at the final cut `F`, signed by an owner or admin device. Facts dated `<= F` can't appear later, so reinsertion can't happen |
| Persistence | Facts, anchor statements, service cursors and checkpoint bases |
| Recovery (`restoreHost`) | An owner or admin pushes the facts and statements it holds to an empty service, each signer's latest statement with the opening (`completeRestore`), so a service that signs for the log resumes its own chain after it and never signs a position twice. A device that boots hands the service each signer's latest statement it lacks, which a restored service also resumes after. A device with a service signs nothing before it has read the service's statements once (a boot or a pull), so the same key on an emptied store resumes its chain too |
| Family imports (`importFamilyFacts`) | Carried by an import a copy device signs now and folded at the import's place, the command's author judged as writing there (a guest counted in the import's window). No closed window refuses it, so a write final on the parent is never lost to a copy. `admitAuthors: role` admits each author that does not write as a member, authored now, before its imports. A command folds once per log however many imports carry it (`DomainFoldState.imported`); the fold refuses an import of the log's own command and a family command outside its home |
| Peer fact protocol | One set of facts per domain, items `(authorTime, id)`, plus anchor statements |
| Guest attestation clock | Author time in both. Expiry is bounded by the open window |
| Exported views and foreign imports | Cut `(logId, domain, viewName, cutTimeMs, viewRoot)` signed by the source log's creator (the key its genesis names, so an importer checks it without the source's authority). The service computes the root (`draftExportedView`), the creator signs it, and the service stores the signed cut |
| Notices | The service's unsigned `atMs`: a wake-up hint only |
| Pruning | Behind a checkpoint at a final cut |
| sql-dbsp, read views | Final view at the final cut. Provisional view as before |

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

No sync waits for that read. The bundle is read and installed in the background while the domain
stays held, and the sync resolves once the authority and the domains the device holds are current,
so a new device can write at once. The install accepts a held domain that holds facts dated after
the checkpoint's cut (what the device wrote meanwhile) and folds them on the base; a fact at or
before the cut refuses it. The boot answer's delta past the checkpoint, and the pull after it,
follow the install (`LogSession.catchUpFromBoot`). `LogApplicationSession.caughtUp` waits for all
of it.

#### Statements from a checkpoint

A device that starts a domain from a checkpoint reads the anchor statements after it, not every
statement since the page began. The checkpoint's header (`anchorHeads`, signed through the
claimed root) names each signer's chain head: the signer's last statement dated at or before the
cut, by seq, time and hash, with the listings its earlier statements made that the checkpoint does not
settle (`carried`: the first listing of each id its publisher cannot place as a fact dated at or
before the cut, at the time the listing shows). The device starts each such chain there
(`AnchorBook.startAt`):
- the named statement is the only one it takes at the head's position (another one there, even
  validly signed, is refused), and the chain links on from it as any chain does;
- a statement before the head is behind the checkpoint: it is taken as known, never verified,
  stored or fed to the verifier;
- pulls and boots name the heads (`anchorsFrom`, per signer the SHA-256 of its key and the first
  seq wanted), so the service sends nothing before them. A boot offering a checkpoint to a device
  with no cursor for the domain sends that domain no statements at all: the device reads them
  once it has started from the checkpoint.

The verifier is fed the chain from its head, positions counted from it, the carried listings
counted as the head's. On every fact dated past the cut each signer casts the vote the whole
chain casts (`anchorHeadsAt` gives the argument; `specs/tla/AnchorChainHeads.tla` checks it, with
late, hidden and mistimed listings):
- no statement before the head is dated past the cut, so none is a fact's deadline (its first
  statement dated `t + slackMs`);
- a listing before the head of a fact past the cut is carried, so it counts before the deadline as
  it did, under the time it showed (a mistimed first listing still voids the signer's acceptance);
- a dropped listing is of a fact the checkpoint settled, which the device never holds and never
  decides;
- the bound a listing puts on a hidden time (`vetoesThrough`) stays at or below the cut either
  way, and the device's floor lifts it to the cut.

A quiet domain gets statements for as long as others are written to, and no facts. So an owner's or
admin's device renews a domain's checkpoint for the statements behind its cut too
(`CHECKPOINT_STATEMENTS`, `AUTHORITY_CHECKPOINT_STATEMENTS`), and what opening costs does not grow
with the log's age.

The authority's checkpoint says how the authority stands at its cut, not how it stood before. So the
view that starts from it throws when asked about an earlier time (`LogAuthorityView.startsAtMs`,
`AUTHORITY_BEFORE_BASE`); it never answers with the state at the cut. What a question about "ever" or
"since when" needs is in the registers: the time each topic was bound, and whether guests were let in.
A device that holds a domain from before that cut (a checkpoint of the domain with an earlier cut, or
none) reads the authority's history first, keeps it, and judges each write by the authority at the
write's time. Until it has the history it takes no checkpoint of the domain cut before the
authority's, folds nothing of that domain, calls nothing past its base final or refused
(`DomainFinality.lacking`), takes no write there and publishes no checkpoint of it. Other domains go
on. So that few devices need the history, a publisher cuts the authority's checkpoint before the
first write that no checkpoint of its own domain covers.

That is for a device that never had the domain. One that shows it keeps showing it and takes writes,
online or not, and says that nothing new there is final:

- A device keeps the authority it follows. It takes no later checkpoint of the authority in its
  place, whoever offers it, so what answers for earlier times never goes. A service always keeps the
  bodies of authority facts; an entry without one is an error (`AUTHORITY_ENTRY_WITHOUT_BODY`).
- It stores the history before the domain's first facts from that time. Its store takes writes in
  order, so wherever that stopped (full, switched off), what is left of a domain can be folded.
- A write from before the authority's checkpoint that only comes later (another device was offline)
  waits until the history is there. The domain shows the rest meanwhile.

The history leaves out what the log refused as late, as a replica's fold does. The registers alone
show neither such a fact folded by mistake nor one that is missing: a later fact can overwrite what
it did. So the checkpoint names the facts it was folded from by a digest over their ids in log order
(`authority.history`, `LogAuthorityView.historyThrough`), and only facts with that digest, which fold
to its registers, are its history. Where the service holds others too, a session of its own, starting
from no checkpoint, decides by the signers' statements which counted (`LogSession.#decidedAuthority`).
A checkpoint that the decided history does not make was forged, and so is one that names exactly the
facts the service gives while they fold to something else: it is dropped with every domain
checkpoint taken under it, and the device replays the log. Any other difference shows nothing: a
service that lost a fact or the end of the log gives another history too, so the device goes on from
its checkpoint and asks again. A history that does not end within 4,096 pages is an error of its own
(`AUTHORITY_HISTORY_INCOMPLETE`). Every device checks this in the
background, also where no domain needs the history. A kept fold's digest names the authority facts it
stands on in the same way.

**A device's own writes before its base is replaced.** A rebase forgets the facts behind its cut. A
device rebases when the service dropped the bodies of entries it had not read (`prunedBehind`). First
it settles what it wrote itself behind the cut (`LogSession.settleOwnWrites`), and the installer
refuses while something is open there (`CHECKPOINT_OWN_WRITES_UNDECIDED`):

- It reads the signers' statements it lacks. They decide a fact without any other fact's body, and the
  service keeps them when it drops bodies.
- A write they took is in the checkpoint's state, also when the device never heard so.
- A write refused as late is written again now, on the state the device still holds, and stored before
  the old fact goes. One at a date the person chose is not moved; its refusal is kept.
- After a minute without a decision (no key to send it, a signer with two chains), the device goes on: a device behind the kept history can go on only from
  the checkpoint. The write stays in the store, outside the fold, and reads as refused with the code
  `undetermined`. It is not written again by itself, since the checkpoint may hold it. On the
  `settled-sequence` lane this is how every write behind dropped history ends: the batches decide
  there, and a device cannot take one that names a fact it does not hold.

An entry whose body the service dropped shows the time the service indexed it by. A hidden author time
would show as 0, which a device takes for one behind its base, and it would go on without the entry.

So a device that started from a checkpoint decides as a replica of the whole history, and its
verifier calls and statement checks follow the tail after the cut: the head and the statements
dated after it, per signer. A forked signer, one that signed nothing by the cut, or a domain whose
verifier is not `anchor-quorum` from the cut on gets no head: that chain is read whole. A chain a
device held before installing a checkpoint (a domain started again past pruned history) goes on as
it is. A device keeps its heads with its base and starts its chains there again on reopen, before
it takes its stored statements. A device that moves to a later checkpoint (a rebase) starts each
chain the new one names again at its head and seeds its verifier states again.

A listing that hides its time blocks the cut, for a fact nobody holds, until a refusal quorum
vetoes that fact whatever its time; with one signer, or wherever the lister's own refusal is
needed, that is never. A device that started from a checkpoint holds no fact dated at or before
the cut, so where author times are sealed, a listing in the head, or after it, of such a fact would
hold its cut at the floor for good, where a replica holding the fact passes it. An honest signer
lists a fact once, only while its last statement is dated before `t + slackMs`: after its head
only a fact dated past the head's time less `slackMs` that it had not listed by then. The
checkpoint names those facts (`settled`: `settledTailAt`, every alias, at most 4,096; a cut with
more waits for the next), with the ones the head lists, and the device holds their ids as decided,
never proposed, as a replica holding them does: the verifier skips listings of held ids. The
checkpoint's signed `settled` is the only source; nothing a statement says adds to it.
`AnchorChainHeads.tla` checks that an honest signer's listings of a settled fact hold nothing
outside it (`SettledTailCovers`). A signer that lists a fact twice, or shows a wrong time past the
cut, still holds such a device's cut where a replica of the whole history passes it; no decision
differs. A reader refuses a checkpoint of a domain with sealed author times that has no `settled`.
Entries whose author time is sealed show none, so a device that started from a checkpoint takes them
past the cut whatever the time shown, and decides them by their facts' own times.

#### Checkpoints from peers

The service is storage, not the only way in. While the service does not answer (a boot failed,
the device is offline or has no service, or none answered within `checkpoints.serviceWaitMs`,
default 10 s), a device asks each linked peer for the checkpoint it offers of each held domain it
reads (`ckpt-want` on the fact lane, `log-peer-facts.ts`). A peer offers the newest checkpoint it
installed or published: the signed claim, where the bundle is, and every content node the bundle's
parts reach, as stored (a private domain's bundle stays the ciphertext the service holds). It
serves a domain only to a peer the log lets read it, within a byte budget per link.

What is trusted, and what is still checked: the peer is not trusted at all. Each node is stored
only if it hashes to its name; the bundle is then read from the device's own store, and installed
through `installCheckpoints`, the same checks as a checkpoint from the service: the claim's
ML-DSA-65 signature, its cut inside the authority domain's final prefix (the authority comes over
the same link, with its statements), the claimer an owner or admin at that cut, and the bundle
hashing to the claimed root. Trusting the checkpoint is trusting the log's owners and admins, as
from the service. A refused offer is noted (`checkpointNotes`) and the next newest is tried. The
domain then reads only the facts after the cut, from the links, and is reconciled on every link
at once.

The hold has a bound. Once the wait for the service is over and the linked peers were asked, a
domain no peer offered an acceptable checkpoint for is released and read from the peers from the
genesis. A held domain with no link and no service stays held: nothing could arrive. A device
that read none of the log's authority yet (cold, no service answer) still announces its presence:
it cannot know its own admission, and every receiver judges its frames by its own authority. The
authority starts from the genesis the page was opened with, so the device knows the log's owners
before anything arrives.

Links carry facts, statements, keys, registry program bodies and checkpoints, not other content:
a topic's reducer module that is not already in the device's store (a checkpoint brings its
programs along) and blobs are still fetched from the service by hash. A device that reaches no service
at all reads a domain over its links only once those are held.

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

What each feature reads. "Fold" means every replica must agree. "Local" means one node decides alone.

| Feature | Where | Fold or local | Time it reads |
| --- | --- | --- | --- |
| Authority order and permission positions | `log-authority-view.ts`, `domain-fold.ts` | Fold | Author time, with anchors bounding backdating (the revocation window) |
| Finality, `queryFinal`, settled history | `log-session.ts` | Fold boundary | The final cut from anchors |
| Join attestation freshness (`IssuedAt − skew <= Now <= Expires`) | `datalog-authority.ts` | Fold | Author time. The issuer's `issuedAtMs` is a lower bound, and anchors bound expiry stretching to `slackMs` |
| Guest attestation (`guestStanding`, 30 s PoP skew) | `datalog-authority.ts` | Fold | Author time in both. Anchors bound expiry |
| Invites (`expiresAtMs`, `maxUses`) | `datalog-authority.ts` | Fold | Author time with anchors. Use counts are order-only |
| Proposals (expiry, lapse) | `datalog-authority.ts` | Fold | Author time with anchors |
| Recovery delay (`requestedAtMs + delayMs`) | `datalog-authority.ts` | Fold | Author time. A not-before check is bounded by the hold rule. Choose `delayMs >> maxFutureSkewMs` |
| Delegation `expiresAtMs`, `maxStalenessMs` | `datalog-authority.ts` | Fold | Author time with anchors. The source cut must be final (signed exported cut at `F`) |
| Key epochs, `minWriteEpoch` | `datalog-authority.ts` | Fold | Authored position with anchors. `maxOpsPerEpoch` counts facts and needs no clock |
| Token-bucket quotas | `chronolog/quotas` (`std/programs/quotas.mjs`) | Fold | Author time with anchors and the hold rule (future dating refills a bucket by at most `maxFutureSkewMs`) |
| Reducer clock (`op_time()`, `ctx.authorTimeMs`, proc-tree deadlines) | materializer, `log-programs.ts` | Fold | Author time |
| Sudo vote deadlines (request author time + 120 s) | chronolog-os `os-services-topic.mjs` | Fold | Author time with anchors. A late vote can be backdated only within the open window, so sensitive domains use `slackMs` below the vote period |
| Proc timers (fire when `authorTime >= nextDeadlineMs`) | proc-tree std program | Fold | Author time and the hold rule. Firing early is bounded by `maxFutureSkewMs` |
| Tendriller `TENDRIL_PROC_TIMERS` | `tools/cli/lib/proc-timers.mjs` in the Tendriller repository | Fold | Author time (`session.nextAuthorTime`). A timer reads the process tree as the device holds it and never waits for finality |
| Tendriller key delivery | `server/src/log-service.ts` | Local | Authority finality: a new final cut triggers it |
| Checkpoints | `log-service-runtime.ts` | Fold-relevant | The final cut `F`. When to publish stays local |
| Pruning (`HISTORY_PRUNED`) | `log-service-runtime.ts` | Local | Behind a checkpoint at a final cut. The age floor stays local |
| Exported view cuts, foreign import staleness | `log-service-runtime.ts`, `log-session-foreign.ts` | Fold | The exporter's signed cut at `F` |
| Request freshness, signal nonces | `log-service-runtime.ts` | Local | The service's clock (it guards its own API) |
| Ingress rate limit | `log-service-runtime.ts` | Local | The service's clock (it guards its storage) |
| Guest limits on facts | `log-guest-quota.ts`, `log-session.ts`, `log-service-runtime.ts` | Fold | Author-time windows in authored order; refused as `quota` ([guest limits](#guest-limits)) |
| Guest limits on content uploads | `log-service-runtime.ts` | Local | The service's clock, with the window's guest facts counted |
| Signal frames (TTL 120 s, skew 30 s), presence TTL | `log-signal-frame.ts`, `log-signals.ts` | Local | The receiver's clock: a frame from a device whose clock is off by more than 30 s, up to the request freshness (5 min), counts as issued on arrival and lives as long as its sender gave it (`signalClockOffset`) |

Nothing on this list needs trusted time. Expiries need anchors to bound backdating, not-before checks
need the hold rule, and the rest is local.

## API

### LogSession

| Member | Meaning |
| --- | --- |
| `factStatus(domain, factId)` | `'provisional' \| 'accepted' \| 'final' \| 'refused' \| 'unknown'` |
| `finality(domain)` | `{ policy, finalThroughMs, signers, waitingOn, refused, equivocations }`. `waitingOn` lists the signers whose statements would move the cut |
| `queryFinal(domain, topic, input)` | Query at the final cut. `cut.throughMs` is `F` |
| `finalCommands(domain, { after, limit })` | Cursor `{ authorTimeMs, factId }` |
| `anchorStatements(domain)` / `ingestAnchors(statements)` | The statements held, and taking statements from any source (validated) |
| `publishAnchors()` | Sign the statements this device owes as a signer (also run on every sync and on peer facts) |
| `refusalOf(factId)` | Why a fact was refused, including `{ code: 'late' }` |
| `unfinalFacts(domain)`, `holdsFacts(domain)` | How many held facts are neither final nor refused; whether any is held |
| `readEvidence(domain)` | What a read of the domain rests on now ([read evidence](#read-evidence)) |
| `peerItems`, `peerFacts`, `peerAnchorItems`, `peerAnchors`, `ingestPeerAnchors`, `onAnchors` | What the peer fabric reconciles and pushes (facts and statements) |

### LogApplicationSession

| Member | Meaning |
| --- | --- |
| `app.finality(domain?)` | `LogSession.finality` for a domain, by default the default domain |
| `app.whenFinal(domain?, { signal })` | Resolves once everything this device holds in the domain is final or refused |
| `operation.finalized()` | Resolves with the final outcome, or the refusal (`late` included) |
| `inspect().status` | `'provisional' \| 'accepted' \| 'final' \| 'refused'` |
| `LogEvent.final` | Whether the event is in the final cut |
| `view.evidenceForDomain(domain)`, `view.revision.evidence` | What the view's state of a domain rests on, and a digest of it for every domain ([read evidence](#read-evidence)) |

### Read evidence

A read view says what each domain's state rests on, as of its capture
(`view.evidenceForDomain(domain)`, `DomainReadEvidence`). It is not a finality API of its own: it
counts the decisions `factStatus` and `finality` make, so an app reads it to show where its data
stands and still uses `op.finalized()`, `whenFinal` or `queryFinal` for what needs finality.

| Part | Values | Source |
| --- | --- | --- |
| `ordering` | `state`: `final` when the state folds final facts only, else `provisional`; `finalThroughMs`; counts `final` (a checkpoint's facts included), `provisional` (folded on top, not final) and `refused` | The fold's final prefix and the domain's decisions: `final` is `finality(domain).finalCount`, `refused` its `refused`, and each provisional fact is `accepted` or `provisional` in `factStatus` |
| `computation` | `local-replay`, or `checkpoint-trusted` with the checkpoint's cut, root and fact count | Whether the domain started from a checkpoint whose claim a principal entitled to anchor it signed (`checkpoints.trust`) |
| `availability` | `history-complete`, `checkpoint` (nothing held at or before its cut) or `pruned` (the service dropped history this device had not read) | The checkpoint base and `prunedBehind` |

The authority domain is not a domain a view shows (`undefined`); `finality('authority')` reports
it. A read of the past (`readViewAt`) reports the facts of its moment as decided now: those final
now, those not final yet, and those refused dated at or before it.

`view.revision.evidence` is a digest of every domain's evidence. A fold that turns a fact final or
refused, or moves a cut, announces a change even when no state changed (a fact refused on arrival
was never folded), and a live view takes a revision with new evidence as new, at the same digest.
A trusting reader and a replica of the whole history count the same final facts.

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
by a signer of the domain's finality policy. A verifier that wants finality checks the domain's policy and the statements
as `LogSession.finality` does. A verifier that only wants coverage checks the fact ids or the
frontier digest.

## Verification

- **Model.** [`VerifierFinality.tla`](../specs/tla/VerifierFinality.tla) is a bounded model of the
  finality verifier runtime in two modes. The `abs` mode has an adversarial verifier per binding
  segment that may propose anything, an authority cut that moves up, and a rotation that applies once
  that cut reaches it. The guard keeps each cut monotone and behind the authority cut. A refused
  fact stays refused, only held facts are decided, and every decision stands in the segment whose
  binding governs its fact's time. The `aq` mode is the anchor-quorum verifier (the former
  `AnchorFinality.tla`, whole), a refinement check. It models signers' chains, facts with author
  times, delivery in any order to a replica and late injection. One signer equivocates (`Byz`,
  tolerated with `E = 1`): the replica sees one chain of it, and any other replica may see that
  signer vote either way. The signers weigh 1 each, or the first weighs 2 (the three-signer case of
  a committee such as `[4,1,1,1]` whose heavy signer is a quorum alone); both are checked. The replica evaluates the verifier on each delivery through the guard.
  Decisions agree with what any other replica may decide, final prefixes never change and are held,
  a fact injected after `v` signers passed its window is accepted nowhere, no fact is both accepted
  and refused, and the cut never moves back (`CutMonotone`). The guard never drops the proposal and
  the record is the replica's view (`RecordIsView`).
  - Named mutations of the anchor-quorum instance: coverage counted after the deadline, refusal with
    less than `v` of vetoing weight, a refusal quorum without the tolerated equivocators, a refusal
    quorum counted in signers instead of weight (`DecisionAgreement`), a final cut past an undecided
    fact, a cut sealed by less than weight `v`, a refused fact's late
    listing holding the cut (`CutMonotone`), and an evaluation that applies no acceptance
    (`RecordIsView`).
  - Named mutations of the guard: a cut moving back or passing the authority cut, an accepted fact
    refused, a fact not held decided, the old binding deciding past a rotation not final yet, and a
    rotation applied ahead of the authority cut.
  - Bound: the `aq` mode checks one replica against what the chains allow elsewhere with 1 fact,
    3 signers and quorum 2 (2 facts would exceed the checker's state bound), under both weightings;
    226,620 states. `before_genesis` is a function of the fact alone and adds no transition.
  - `PeerFactDelivery.tla` has no notary or watermark: peers carry facts and statements, and a
    member's final cut comes from the statements it holds.
  - [`GuestQuota.tla`](../specs/tla/GuestQuota.tla) models guest limits with the service as signer:
    three facts of one account in one window, two of them in one millisecond, submitted to the
    service in any order, pulled by two replicas or handed to them over links. No replica folds more
    than the limit, every final prefix is the service log's counted facts, and the service stores
    only facts that count unless an earlier-authored one reached it later. An owner may admit the
    guest while its writes are on their way: a fact dated before the admission stays a guest's, and
    the service judges its standing under the authority through its author time, never refusing it
    for want of a standing its author then held (`NoLostWrite`). Its mutations: a fold that ignores
    the limits, a refused fact counted over a link, a service that stores past the limit, and a guest
    write judged under the admission that followed it.
  - [`GuestQuotaCuts.tla`](../specs/tla/GuestQuotaCuts.tla) models [the closed window](#guest-limits):
    two public domains whose signers seal their cuts independently, one account with one fact
    counted per window, an earlier fact in the lagging domain, and two replicas that receive the
    facts over links in any order. A committed decision, once shown, never changes (`NoFlip`); only
    facts at or before the shared cut are committed accepted or quota (`CommittedInCut`); and the
    replicas show the same committed decisions (`Agreement`). Its mutations: a quota refusal
    committed past the shared cut, a cut passing listed facts the replica does not hold, a fact
    refused as late still counted, and a replica breaking same-millisecond ties the other way.
- **Tests.** `log-finality.test.ts`: logs with no `LogService`, members linked by the peer fact
  protocol in memory: writes, convergence after a partition, provisional to accepted to final, `late`
  refusal on every replica, admission over peers, key rotation on a private log, one writer's offline
  batch in program order, finality kept across a reopen from the device store, and a committee
  policy. A late minority listing of a refused fact keeps the cut, warm and after a reopen; with four
  committee members (one equivocator tolerated), a fact whose votes split two and two stays
  provisional and the cut waits before it; a finality program body only a linked peer holds is fetched
  from it (a silent source asked alongside holds nothing up), kept and served on, and one nobody
  holds is unavailable at once while its domain's writes still fold; facts dated before the genesis
  are refused (`before_genesis`) at once on every replica and after a reopen, and a service refuses
  to store one. Then a notary policy with a relay that reverses entries, drops statements and forges one
  under a key the policy does not name: the order and the cut match the honest replica's.
  `log-anchors.test.ts` unit-tests chains, votes, quorums (an accepting and a refusing quorum overlap
  in more than `e` signers), one equivocator of four, cuts with late and hidden listings, and facts
  before the genesis. Each decision there is checked against the same call over the verifier's state
  (`AnchorChains`). `finality-verifiers.test.ts` covers the jet's ratchet and proposal.
  `log-peer-facts.test.ts` rejects forged facts and statements from a peer. The `guest limits in
  the fold` tests in `log-guest-writes.test.ts`: on an owners-finality log, a guest's write the service refused and an
  owner received over a link leaves `[a, b]` folded and final on every replica, a fresh one included;
  a third write is re-authored and lands in the next window, also when the device restarts between
  the refusal and the re-author; the service keeps refusing after a
  reopen or a restore; a checkpoint carries the window's counted facts; two devices of one account
  writing offline at once converge on the account's earliest facts. `guest limits across public domains whose cuts
  differ`: an earlier guest fact arriving late in the lagging domain displaces a later one the
  leading domain's verifier already passed, and one the lagging domain refuses as late releases it.
  In both, the later fact is refused provisionally at once, stays undecided until the shared cut
  passes it, is never decided both ways, and a replica that got the facts in another order ends equal. `on every fold path` compares
  the fold written at the tip, refolded from the start and restored on reopen, for a guest's third
  write at the tip, a late earlier-authored guest fact displacing one inside the kept 64, and a
  device booted from a checkpoint reopening from its kept fold.
- **Defects the tests must catch.** For finality: the deadline
  comparison, the refusal quorum, the final cut's undecided check, statement signature checks, a
  refused fact being folded, a signer back from offline vetoing what reached it meanwhile, a write
  dated ahead of the service dropped instead of kept queued, a refused fact's listing or a hidden
  listing holding the cut, a refusal quorum without the tolerated equivocators, a fact dated before
  the genesis voted on or stored, and the jet's cut moving back. The session's cut ratchet has no
  test of its own: with the rules above the cut is already monotone (`CutMonotone`), so removing it changes
  no outcome. For guests: the fold ignoring the limits, counting in arrival order, the
  service not checking or not rebuilding its index on restore, a signer listing a refused fact, a
  listing blocking the cut, a checkpoint not carrying counted facts, a dropped refusal, a service
  refusal not recorded or not read back after a restart, a write re-authored twice, and a
  re-authored write in the same window.
