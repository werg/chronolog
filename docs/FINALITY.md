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
- **Votes.** A signer named by the log signs an occasional *vote*: "I hold these entries, and I have now
  listed all I ever will that are dated up to `T`". It votes only when the log changed: half a second after the
  last entry it heard of (`quietMs`), and while entries keep coming every ten seconds (`intervalMs`). Each vote names the one before it, so none can be reordered or
  dropped without detection. A service, a committee and the log's own admin devices all give the same
  kind of vote.
- **Bounded backdating.** A signer accepts an entry it listed before it closed that entry's time. An entry that
  enough signers listed in time is accepted. One that enough signers closed past without listing it is refused as
  `late`, and its author's device writes it again under a new date by itself. So nothing goes in before what is
  final already, which is what the log held a second ago.
- **Final cut.** A domain is final through `F` when every fact dated at or before `F` is decided and
  held. The final prefix is the accepted facts up to `F` in authored order. It can't change, whoever
  sends what later.
- **Policies.** The genesis names the signers per log, with an optional override per domain. The
  default is the log's owners and admins, with a majority quorum. A notary is a single key. A
  committee is a set of keys with a quorum. `'none'` means no finality at all, only eventual
  consistency.
- **Service.** A service is an untrusted store and relay. It holds facts under its own unsigned
  cursor, serves them over plain HTTP, and can vote when the genesis names its key. It signs
  no receipts and keeps no watermark.

## What server time is for

The only job server time has is the one the owner names: to stop a bug or an attacker from
bringing in a grossly backdated fact that rewrites a log's whole history. Votes do that job with
one signature per log and domain per minute, from any signer the log trusts. A service can be one
of them, but doesn't have to be.

## Order

Authored order is `(authorTime, factId)` for every domain, including the authority domain. A fact's
author time is part of what its author signs. Envelopes of a private domain carry the inner fact's
author time in clear unless the domain's privacy seals it (`privacy.authorTime: 'sealed'`). Then a
replica learns it only by opening the entry, and a blind signer doesn't learn it.

**The author's clock.** An author signs `authorTime = max(now, last own authorTime + 1, newest
time any signer has closed there + 1, newest fact time it holds in the domain or the authority
domain + 1)`. The term of the closed time keeps an honest author with a slow clock from writing into a time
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
clocks disagree. Holding them only delays them. The same rule holds for votes dated in
the future. A service doesn't store a fact dated past its own clock plus that allowance: it answers
`FACT_FROM_FUTURE` with `retryAtMs`, and the author's session keeps the write queued and sends it
again on a later sync.

**Arrival order is removed.** `order: 'arrival'` made the notary's receipt times the order, so it
needed a trusted clock by definition. Votes already bound backdating, which is what arrival order
was used for. A domain that needs an order agreed by others, not the order its authors signed, needs
consensus on a sequence: a `settled-sequence` lane ([sovereign domains](SOVEREIGN_DOMAINS.md#2-ordering-lanes)),
not arrival order.

## Votes

A vote is an entry like any other ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11), in a domain of its own: the votes on `notes`
stand in `votes/notes`, with the same readers and sealed for the same group. No program folds them. What it can say:

| Part | Says |
| --- | --- |
| `after` | The signer's vote before this one |
| `list/n` | It holds this copy of an entry, with this date (none where the entry hides it) |
| `also` | It lists what these votes of others list |
| `closed` | It has listed everything dated up to then that it ever will |
| `root` | The state of the domain at a cut ([below](#the-edge-of-a-closing)) |

A signer has one chain of votes for each domain, and its dates go up. A signature stands for every vote before it, so
whoever takes a chain needs only the last one checked. A list names copies and not ids: an entry sealed twice for two
keys of its group has two copies, and each counts by itself. A blind signer, which can't open the entries, lists them the same way:
the log's service, and a device that votes on a private domain without its group's key. The service and linked devices give it the sealed
copies, and it lists those that anybody can see are in order: signed, by somebody who may write there at that date (or, hidden, by one of the
epoch's pseudonyms), under a key the group still wrote under. Its votes are readable by all, since it knows nothing else. A copy that turns
out to hold no entry is none for every reader alike, so it holds up nobody, however many votes list it. When the key comes, the device checks
what it holds, and its earlier votes stay.

Two votes after the same one, or one dated no later than the one it follows, prove that the signer lied. Everybody
keeps the two as evidence, and from the date of the earlier one on nothing it says counts.

**A signer lists no entry whose declared content is missing**, a program that a `bind` names included. Where the policy
allows for signers who lie (`equivocators`, a committee `bft-qc`), each signer must hold that content itself. Elsewhere it is
enough that it lies in one of the log's places, and only where none of them can be asked the signer has to hold it. The log's
service is one: it takes no entry whose content it lacks and keeps that content as long as an entry declares it. Content that no
place has, since its author reaches none, is loaded by one signer after the other from whoever has it, a minute apart, until one of
them has given it to a place. Such a vote says that a place has the content, not that the signer has a copy: whoever wants it safe
whatever becomes of the service keeps one on a device of their own. No verifier and no proof reads in which place it lay.

**A vote speaks of nothing dated later than itself.** So no vote dated up to a cut says anything about what comes after
it, and whoever starts at the cut needs none of them for what they list.

#### When a signer votes

A signer closes no time because time passes, only because of what is dated there: the entries it holds. So a domain where
nothing happens costs nothing, and when a vote closes which time is up to the voter alone (`vote-due.ts`). Nothing that is decided goes by its clock.

- **Half a second after the last entry it heard of** (`quietMs`) it gives one vote that lists what is new and closes the time
  through the latest date. The half second is for what is still on its way.
- **Otherwise not sooner than ten seconds after its last vote** (`intervalMs`). So while entries keep coming it votes every ten seconds, and closes through what it has known for half a second.
- **Where somebody waits**, half a second after the entry they wait for ([below](#asking-for-it)).
- **An entry whose content isn't there yet** is not listed. It holds back the closing for `intervalMs` at most.
- **One dated ahead of its clock** waits until the clock is there, and holds up nothing else. More than `maxFutureSkewMs` ahead it isn't taken.
- **One that hides its date** counts as dated a quarter of a second after the signer first knew of it. It is closed past for good once it can't be
  dated ahead any more.

The authority domain is closed past the entries of all domains, because no domain is final further than it is. The other domains are closed
past an authority entry only where it takes a right away, or lets somebody vote (`turnsPage`): whoever lost the right could still date something
before that.
The same goes for a right that ends by the clock (`openEnds`, [AUTHORITY_MODEL.md §2.14](AUTHORITY_MODEL.md)): one vote closes past all the ends of an hour.

A log that stops changing gets one last vote for each domain. A signer lists every valid entry it holds and hasn't listed, including those the log will
refuse as unauthorized, since the fold decides that. The vote that closes an entry's time may still list it, so a signer that
was offline accepts what reached the log while it was away, and only what turns up after it closed its time is vetoed. When one
vote can't hold everything, the oldest go first, and only the last vote closes. No two votes of a key have the same date.

#### Asking for it

Whoever waits for an entry to be final asks its signers to vote soon (`LogSession.askClosing`). `finalized()` does, and so does whatever acts on
a program's final state: an effect, a payment, a merge. So a neighbour who types without a pause holds up nobody who waits, and nobody pays for ten times as many votes
where nobody waits.

The request names a time, the entry's date, and goes to linked devices and to the log's service, which tells the signers it reaches in its
notice. Of an entry that hides its date it says only that it lies before now. It only makes things faster: the signers vote without it too, `intervalMs` later at most, if they have the entry. Whoever asked and
still waits asks again by itself, each time after twice as long, up to every ten minutes. That matters above all to whoever orders a domain by batches: they may hold an entry that the authority's signers never hear of.

A signer closes that time also where it holds nothing dated then. So a device learns within a second that a write of its own can't count any more,
also where nobody else writes ([the wait](#late-writes-keep-their-order)).

Only who may write in the domain can ask, for the authority also who only reads the log, since whoever orders a domain waits for it. A time still to come is a [deadline](#deadlines). A signer votes at most once each `quietMs`, whoever
asks. Each entry that comes lets somebody ask once (`AskBudget`), so whoever writes one thing after the other and waits for each has the tenth final as soon as the first.
A busy domain then has at most as many votes as if each of its entries had come alone, and never more than two a second. Beyond that one person can ask eight times at once
and then once more each `intervalMs`, so whoever only asks and writes nothing at most doubles how often the signers vote.

Where somebody in a domain waits without a pause for minutes, the votes for that domain come further apart, up to two seconds after five minutes (`askedPause`), and as fast as before once nobody
has asked for `intervalMs`. Other domains don't notice. While one person types without a pause, each of three signers stores 3.8 MB of votes an hour if nobody waits (measured), and
about 14 MB if somebody waits all the time (worked out from the size of a vote, 3.7 kB, and two seconds between them).

#### Deadlines

An offer is open until Friday 18:00. On Sunday somebody accepts it, with an entry dated Friday 17:59. If nobody wrote in between, no voter has closed Friday yet, and the
entry would count. So a time limit holds only if the voters close the domain past it. They do that by themselves, within a second after it has passed, for each time
that a program names:

- **`ctx.before(time)`** says whether this entry's date is before `time`. Every rule with a time limit asks this and never compares `tx.authorTimestampMs` itself. A time to
  come in the command's own input becomes a deadline of the topic by asking.
- **`ctx.deadline(time)`** names a time that the program works out, and gives it back: `until: ctx.deadline(tx.authorTimestampMs + 86_400_000)`.
- **`deadline`** in the answer, a time or a list of them, does the same for a program that can't call either, such as a WASM one.

A command that does what it does because a time hasn't passed yet, which nobody has named, is refused: `DEADLINE_NOT_SET:<topic>`. Its author sees that at the first try, and
not when somebody uses the gap. A program that replaces another one and finds times in the old state has to name them with a command first.
The deadlines of a topic belong to the domain's state, so whoever starts from a checkpoint has them (`deadlines` in [PROVEN_LOGS.md](PROVEN_LOGS.md)).

**Who closes it.** A device that votes has the deadlines from its own fold. A service doesn't run programs, and in a private domain it can't read a thing. So the device
of whoever wrote the command tells it the time, by the same request that [asks for a closing](#asking-for-it): `askClosing` with a time to come. The service hears when, in which domain, and
from whom, not what for. Where a deadline has passed and nobody closed the domain in the next seconds, a device that has the page open asks for it.

**What it costs.** One vote for the domain and one for the authority at each deadline, and nothing before. A domain without deadlines costs nothing. A service keeps 256
of each person, and whoever names more shares those among their own: of two that lie close together the earlier is closed with the later. All guests count as one person. Of a domain it keeps
1,024. Where there are more, it closes the domain once a minute as long as that lasts, so nobody's deadline is open for longer than a minute. A voting device does the same.

**A voter that was away** closes the deadline first when it is back, and takes entries dated before it only then. A device that votes also shuts out an entry that
goes by a deadline and reached it only after that, unless another voter had listed it in time.

So where only devices vote and none was there at the deadline, somebody who was in time can be refused: nobody can tell their entry from one that was dated back.
**For authors of apps:** where a time limit matters, let the service vote too, since it is always there. If only people's devices vote, tell your users that
an answer counts once it is final, not once it is sent.

In a domain that is [ordered](CONSENSUS_ENGINES.md) or settles each topic by itself nobody has to name anything to the service: there time closes by itself.

**One key signs one chain,** however often its device stops or its page is open. Each vote stands in a journal in the
device's store before it goes out (`OwnVotes`, `ProtocolStepJournal`), and whoever opens the journal last is the one who votes. Where
the store is empty the votes that others hold are taken for all the key ever gave, so a device with a service votes
only once it has asked for them. A store that is an old copy shows itself by a newer vote of its own key. Then the device
votes no more (`LogSession.votingError`).

A signer's own writes are dated before they are signed and folded. While one is still being written,
the signer closes no time past its date. The next vote after the write lists
it, so a signer never vetoes its own write.

**A write that came too late is written again by itself.** The signers closed its date before it reached them: the device was
offline, its line is slow, or its clock is behind. Then the write is refused as `late`, and the device writes it again as a new entry with the same command id and
a new date, as often as it takes. Until then it shows on the device, and counts in `status.pendingOperations`. The app's
outcome follows the new entry (`LogSession.revisedWrite`). Only the signers' votes say that a write came too late, never a clock, and no
device gives one up because time passed. Not written again are one whose date the caller asked for (`authorTimeMs`), and one that would undo something newer
([below](#late-writes-keep-their-order)). Such a write reads as refused with its reason (`refusalOf`, `operations.subscribe`), and is counted as `session.ownWrite.refused:<code>`.

**Voters who are enough to decide can keep a write out for good.** They close each date without listing it, however often it is written again, and it stays provisional
where it was made. Votes alone can't prevent that, and `leftOut(factId)` tells the writer: how often it was left out, and which voters did so
every time. Voters who sign for the authority as well also decide whether anybody takes their vote away. Where that worries people, see
[one device with several votes](#a-person-with-most-of-the-devices).

**A device dates by what it has learnt**, or a slow one would come too late for ever where others write all the time. A signer that gets an entry
whose date is off by more than a quarter of a second says what its clock was. So does the service. The device takes how far that is
from when it sent the entry, and dates the next ones by it. So a slow line, a clock that is behind and one that is ahead are one thing. It goes by as many
signers as an entry needs, the middle one of three for example, so one signer whose clock is wrong moves nobody's dates. The offset is learnt anew with each entry, and never more than
`maxFutureSkewMs`. An entry dated ahead waits until the signers' clocks are there, and gets no place before what is final. With 3 s of
delay, or a clock 30 s off, a write is in at the second try and each later one at the first (`closings-pace.test.ts`).

#### Late writes keep their order

Someone offline for hours writes twice to one list, and only the
second write is still in time when the device is back. The first alone, written again now, would come
after the second. So the device reads what the signers said before it sends anything, and tries the
late write on a copy of the state, then its own newer writes to those topics on top:

- Each is accepted and changes nothing (two notes on one topic): only the late write is written
  again. The newer ones keep their dates.
- One would change something (a second entry of a list, a newer edit of the same record): the late
  write and the newer ones are written again now, in their old order. "Newer" is followed from write
  to write: one that writes topics `a` and `b` brings the later ones on `b`. What a write assumed of
  another that moves (`expects`) names the new one. Nothing limits how many move. With more than 256
  newer ones the device doesn't try first whether the late one disturbs them: they all move.
- One would change something and has to keep its place: it is in the log, or its date was asked for.
  Then the late write stays refused, and `refusals()` names it with what it wrote, so the page can
  offer to send it again. One in its place that the moved writes leave as it is holds up nothing.

After such a move the person's writes stand behind what others wrote meanwhile, also where one of
them was still in time under its old date. `tx.factId` and `tx.authorTimestampMs` are those
of the new fact, while `tx.opId` and `tx.operationId` stay, and so do `tx.clockMs` and what a run of it came to
([a run that takes long](WASI_PROCESSES.md#a-run-that-takes-long)). A program that names a record by `tx.opId` gives it the same name
again. Don't name one by `tx.operationId`: another author can use the same. `op.inspect().revisions` lists the
old fact with the code `late`, or `moved` where it was in time.

**No write counts twice.** A write moves only when no copy of it can count any more: the signers
refused it, or it never left the device. The store marks a write made offline as unsent
(`StoredOutboxItem.unsent`) and takes the mark off, durably, before the write goes to a link or the
service or into an exported history. Anything without the mark may be with somebody. The old facts
go and the new ones come in one step (`LogSessionStore.moveAuthored`): they are stored apart first, in
parts of about 1 MiB, then one small record makes them valid, and the next session finishes what is
left if the page dies in it. Two tabs over one store never both move a write.

**A reader who holds both copies shows one.** The new fact carries the id of the request, its author
and its commands, so a device that gets it before the signers' votes leaves the old copy out of what it
shows (`LogSession.#writtenAgain`). This decides nothing: which of them counts is up to the signers, and
the same on every device. Somebody else's write under the same id takes nothing out.

**The wait.** A newer write that was handed to a link, or sent without an answer, may still count.
Until its signers decide it, the late write waits, and with it everything newer on those topics: it
counts in `status.pendingOperations`, and is given to nobody. The newer ones show on the device; of the late one `inspect()` and
`operations.subscribe` say `pending: { reason: 'voters' }`. Other topics are not held up. The device asks the signers to close the date
of the newest one ([asking for it](#asking-for-it)), which takes a moment where they are there, whether they ever got it or not.

- The signers refuse it: all go out in their old order.
- They accept it: somebody had it. The late write stays refused, and the others go out at once.
- Nobody says anything for a minute (`LATE_HOLD_MS`): the signers are away. All go out as they are, and once the signers accepted them the late write is refused and named.

### Votes and decisions

For a signer `s` and a fact `f` with author time `t`:

- `s` **accepts** `f` when it listed it, with that time or a hidden one, in a vote dated `t` or later, and no later in
  its chain than in the vote that closed `t`.
- `s` **vetoes** `f` when it closed `t` and had not listed `f` by then.
- Otherwise `s` hasn't voted on it.

This never changes once it is so: votes only extend a chain. Which comes first is decided by the chain and never by
what arrived first.

Let `S(t)` be the signers for time `t` (see [Policies](#policies)). Each signer has a weight: a
positive integer, 1 unless the policy weighs its key (see [Weighted signers](#weighted-signers)).
Let `W` be the weight of `S(t)` (its size when every weight is 1), and `e` the weight that may lie by
the policy (see [Signers that lie](#signers-that-lie)). `f` is **accepted** when signers of `S(t)`
weighing at least `q` accept it, and **refused** (`late`) when signers weighing at least `v` veto it (`voteWeights`):

- `q` is what the policy asks for, and at least `floor((W + 3e) / 2) + 1` where some may lie;
- `v = W + 3e + 1 - q`.

An accepting and a refusing side then share signers weighing more than `3e`. So no fact can be both, even on two
replicas that liars showed different chains, and a closing can settle what the votes leave open without contradicting
anybody ([the edge of a closing](#the-edge-of-a-closing)). Each decision is a function of the signed votes, so it is the
same on every replica that holds them, and it never changes. Each signer counts once, however many of its
votes list a fact. A key outside `S(t)` counts for nothing.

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

### The edge of a closing

A fact that reaches half of the signers just before they close its date and the other half just after
has neither side, votes never change, and it stays undecided, with everything after it.
One author can do that on purpose, and a slow connection does it by itself: with two of three
signers left, one lists a fact and the other closes past it.

So what votes leave open is settled in a second part, by agreement (`vote-closing.ts`). The voters
agree on one **closing**: a span of time, and what is in of everything dated there. All else is out.
A consensus engine decides, and a closing is one question to it, however many facts it is about.

- **A proposal names the span and votes:** of each voter one that closes the end of the span, together weighing at
  least `W - e`. What is in is not in it, everybody works it out from these votes, each with those before
  it. So all come to the same answer, whatever else they hold, and a voter who is away holds nobody up.
- **The span begins where the domain is final already** for whoever proposes it, by votes or by the closing before. Nobody votes for
  it, and nobody counts it, before being final up to there too. So what votes alone settled is never gone through again, however long
  ago the last closing was, and a device that starts at a cut can check every closing that begins there or later.
- **The answer is a digest** over the span and the copies that are in ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11). So one entry can be shown to be in
  without the others. Each copy counts by itself: an entry sealed twice for two keys of its group is listed twice.
- **A fact is in** if more than `e` listed it in time, so at least one honest voter, and if nobody can
  hold it to be refused, however those not named voted and whomever the liars showed something else.
- **It never contradicts the votes.** What anybody holds to be accepted by votes is in every closing over
  its date, what anybody holds to be refused is in none, and later votes change nothing about that. For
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
  is final. A device that is taken out counts until then. In the authority's domain an entry inside the span can change who votes. Then
  the span ends right before what it changes (`untilIf`), and the next closing belongs to the new voters.
- **One that names a vote or a copy not held here** waits for it, and says which (`judgeClosing`). Some honest voter has it.

**Starting at a cut.** No vote says anything about an entry dated later than itself. So a device with the state at a cut needs only the votes dated after it,
and of those before it each voter's last one, those that prove a lie and those that later ones name (`VoteBook.startAt`, and `from` for the book made of
them). It decides everything after the cut like a device that holds all votes, and takes nobody's word for it ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11).

**Who holds back:** if voters weighing more than `e` stay away, neither part goes on until one is back.
Nobody ever decides differently.

**Roots stand beside all that.** A signer's root with a cut counts as soon as its vote is here, whatever is missing before it in the
chain, and a lie in the chain takes no root away. The latest cut counts for which signers with enough weight give the same root, under the same step of
the log and the same state of the authority (`VoteBook.latestRoot`). Of a signer that gives one cut two roots, neither counts there.

**In a session** (`log-session-closings.ts`, `vote-closings.ts`) votes and closings take turns: votes decide as far as they reach, the next closing that the votes show
goes on from there, then votes again. Where the policy reckons with nobody who lies, votes always suffice, and none of this is loaded.

- **A voter asks for a closing** once voters weighing at least `W - e` closed past the cut and the votes left it open for longer than one more vote would take
  (`intervalMs` and twice `quietMs`). It joins in as soon as somebody else asked. The steps of the agreement are parts of its votes, so they are
  stored, passed on and handed to new devices like all votes.
- **It votes on the next one only if it knows how far the last one went.** Otherwise two closings could settle the same time.
- **It needs the engine for that** (`engine` of `LogSession.open`, `loadCommitteeEngine` in Node). A device without it lists, closes and counts closings, and leaves
  the agreeing to the others. So does a service with a voting key.
- **Signers who were replaced close nothing past that,** also for somebody who starts with the genesis alone. But a quorum of them can hide that they were replaced, with a second chain of votes. Whoever
  hears of nothing else can't tell, so a replaced quorum has to be trusted not to do that, or its keys destroyed.
- **A new device whose checkpoint lies inside the span of a later closing** can't check that one, and is final only through its checkpoint until the next.

### Members who validate while present

With `signers: { keys, present: { oneLiarIn } }` whoever holds `anchor` on the page votes while they are there, one key a person
(`member-presence.ts`). A person is an account: a device that belongs to none never votes, or somebody with many of them would count as many people. `keys` are those who vote until that is settled for the first time. The authority's policy has to say it too,
with the same number: it settles who is there, by its own votes, for every domain of the log that goes by it. No service has a part in it.

Who votes stays the same for a period of an hour and is fixed five minutes before it begins.

1. **The call,** a minute before that. Whoever is there closes the authority's votes through this time, as a voter does anyway. One who may vote and
   doesn't yet gives this one vote and no other. That is all that anybody does to be there, and nobody can do it for somebody else.
2. **The entry.** From ten seconds after the call on one of those who vote now writes `present`: from when, who comes and who goes. The first in turn does it, and the
   next one five seconds later if no right one has come; each period another one begins. Where nobody comes or goes nothing is written.
3. **The voters judge it.** They list it only if they heard everybody who comes, and if nobody is left out whom they heard more than two seconds before its date.
   So as long as no more lie than reckoned with, nobody who was there is kept out, and nobody who wasn't is brought in. An entry that isn't right falls away
   like any other that voters didn't list. It gets in nobody's way: the last one dated in time counts.

How many may lie (`L`) is one in `oneLiarIn` of all enrolled, and at least one from four on, since those who lie may always be awake. More than `3 L` must be there;
if fewer would be, those of the period before go on, as they do when no entry becomes final. So the smaller part of a split network never goes on by itself with a few.
A segment carries its `L` (`SignerSegment.liars`), and with `n` signers a fact is in with more than `(n + L) / 2` of them.
Whoever loses `anchor` stops counting at once, but still weighs in what a decision takes until the period ends.

A device need not vote. With `validates: false`, or `validate(false)` in an application, it doesn't answer the next call and is no voter from the next period on. It reads, writes and pays as always.
An app may decide that by its battery and connection. The call is asked of a device again as soon as that is switched on.

Somebody who comes in the middle of a period reads, writes and pays as always, and votes from the next one on. Somebody who leaves without a word is waited for until
the period ends. Everybody enrolled who is there gives two or three votes an hour even if nothing else happens, and they reach everybody: at the call, and once the next voters are fixed (and drawn).
The second closes the authority through that time, so the first entry of a period waits for nothing.

#### Groups

In a domain that settles its [histories by topic](#histories-by-topic) the voters of a period are drawn into groups once they are enough (`member-groups.ts`).
Each group decides some of the topics, alone: it names, closes and settles them, and no word of anybody else counts there. The authority is always decided by all.
How many groups there are follows from how many voters there are and from `L` (`group-size.ts`): each has less than a fifth of liars, and one with more comes up less than once in a million years,
as calculated for hourly draws. It takes 469 voters for two groups with one liar in ten, and 115 with one in twenty. 5,000 are nine groups, or 24. While they are fewer all decide together.

**Everything counts and draws people, not keys** (`SignerSegment.people`). Somebody has one vote, however many devices they have, and what works for them has none.

1. **A chain for each voter.** Once there are enough for groups, every voter begins one with `opens`: the first number of a hash chain, with one more for each hour of about a year.
   So all its numbers are settled before anybody can know what they will draw. A device works its numbers out of its key and keeps nothing. A chain takes part from the third hour after its first on (`AGED`).
2. **Eight say their next number,** in the minute after the voters of the next period are fixed. Who they are the last seed draws. They wait until the authority is final up to when those
   are fixed, so no entry can change them any more: whoever knew the numbers could pick those people by them. In the first hour of a row 64 do, since the seed that they are drawn by has been known for long.
3. **The hash of the last seed and of the numbers that are in is the next seed.** A liar can only keep its number back, so eight of them choose between 256 seeds at most, and the size of the groups
   reckons with that. Each person's own hash with the seed says which group they are in, and each topic's which group decides it. So whoever stays away moves nobody else.
4. **Groups are drawn only by a seed that has three before it, hour by hour.** An hour in which nobody says a number begins that anew, and until then all decide everything together. That is slower,
   and never less safe.

**If all eight openers ever lie,** they know the next seed an hour before the others. That gives them nothing they could use: other keys draw the same people, a new chain is too young, and nobody can
move the others. The next eight are again anybody. To begin chains that suit them they would have to be all of the openers four times in a row. With one liar in five that happens less than once in ten
thousand million years, and with one in ten it is far rarer still (calculated).

A topic passes to another group only at the end of a period. That is a closing, and what stands for the history up to it is made of the time alone, so the next group needs nothing from the one before
but that it closed. What one of them left open is settled by it also after its period has ended, beside what comes next. An entry in topics of several groups is decided by each for its own, in turns, as always.

#### One signature for several domains

A device that has to vote on several domains at once signs the vote on the authority alone, and names the others in it by their copies (`signs`, [ENTRY_FORMAT.md §11](ENTRY_FORMAT.md)). Whoever gets one of
those counts it once that vote is there, and keeps it waiting until then. A device sends the vote on the authority along over a link with what it signs, and the service does at a start. Where the device stops in between, it signs what it had said when it starts again. A vote on one domain alone, and one with a root, has its
own signature. Everybody who reads the authority sees by this how many other domains the device voted on and when, but not which.

#### Votes by tag

Nearly all of a vote is its signature. Where at least 16 vote together, a tag of 16 bytes for each recipient stands in its place, made
with a key that only the two share. A tag proves nothing to a third, so a signature follows wherever something has to be shown. All of it is in public domains that settle each topic by itself.

- **Votes that name what comes next, and closings,** go out so (`own-votes.ts`), and only while enough of the group to settle it are reached with tags. The same goes for a vote on the authority that only moves its time on.
  Signed at once are the steps on a settlement, roots, what a vote on the authority lists, the answer to the call, and the first closing at or after the end of a period.
- **One signature stands for all before it**, as in every chain of votes. So once an hour a signature makes the whole hour good for anybody. A voter signs its last vote earlier where a settlement
  begins, since a proposal names only votes that everybody can check, when its tab is hidden or closes, and for two seconds where somebody asks (`askClosing`) who isn't in the group: a payer who doesn't vote, or a device that
  starts from a checkpoint. Nobody else needs those signatures in between: a device that only reads learns what is final within the hour, and at once when it asks.
- **Nobody is offered a vote that no signature stands for** (`KeptEntry.tagged`), neither the service nor a device outside the group. Those in the group aren't sent it a second time when it is signed for, and ask for one
  that they miss. When two voters link they tell each other their last votes by tag, so whoever was away for a while finds what it missed (`TagLink.sendLast`). Whom no link leads to hears it through the relay.
- **A voter that comes back, or starts from its store,** says its last vote again to those who were away, by tag.

- **The key of a pair** (`pair-keys.ts`) comes out of two boxes: each of the two makes one for the other's wrap key, which the authority names (ML-KEM-768). Only the holder of a wrap key learns what is
  in a box for it, so nothing here is signed. A box that somebody else sends in another's name leads to a key that neither uses, since both show each other that they have the same one. A device keeps the key,
  and one that lost it makes a new box.
- **On its way** (`vote-spread.ts`) a vote goes from link to link, each time with the tags for those whom that link is closest to on the ring of all ids. In a group of 500 with the 14 links that the
  mesh makes, it reaches everybody once, after 3.8 hops on average and 7 at most, with some 60 bytes of tags each.
- **Whom no link leads to** gets it through the service's relay (`tag-mail.ts`), from the voter that no other link is closer to them than. One frame holds the vote with a tag for each of them, and the relay
  gives each its own part and keeps nothing. What is in it proves itself, so the frame isn't signed: it shows the relay by a [hash chain](PAGE_PEERS.md) whose it is, with one signature every two minutes. A relay
  that drops such a vote, or changes it, does what it could do with a signed one: whoever misses it asks for it.

- **Whoever isn't in a group** doesn't need its votes. Its members say in their votes which entries came in with each closing (`came`, [ENTRY_FORMAT.md §11](ENTRY_FORMAT.md)), and what more of them say than
  may lie is so. The device compares it with what it holds. If that comes to something else, it asks any of them for the list, which the digest checks. `PlaceVoter` says it with `saysCame`, and
  `PlaceHistories` goes by it. In random networks with liars such a device found the same as the members for every entry, and was never behind them.

- **Not built yet: tags on ordinary pages,** where a few signers wait only for each other, private domains too. It changes no format. A vote that only signers asked for goes out by tag alone. Once each
  `intervalMs`, one vote on the authority signs all that went out so (`signs`). It does so at once when somebody waits who doesn't sign, for a root or a certificate, before the signers change, and
  when a tab is hidden or closes. What it takes: the service passes on who asked for a closing (today it doesn't say), not where a domain hides its authors; `companions` and `voters` for domains that
  close by time; sealed votes in `SessionTags.receive`; and a higher limit on votes a minute (`VOTES_EACH`). Until the signature is there, an entry is final only for the signers.

### Histories by topic

`topic-histories.ts` decides the same question topic by topic. Signers vote on what comes next in the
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
itself, but the next place in the domain's own history, and its digest says which copies are in ([the edge of a closing](#the-edge-of-a-closing)).
A voter doesn't name one as long as an entry before it is being decided in its author's topic, or the closing would overtake a payment.

**Topics close by a calendar** (`place-histories.ts`). The end of every so many milliseconds is a closing, and it comes in each topic behind all entries dated up to it.
A voter says once for all topics that nothing more comes up to a time (`closed`), wherever it has named nothing. It does so once nothing with a claim is open there any more, and an entry has one if it
came before the closing was due. A quiet domain says nothing. In a topic that has been quiet for long a voter says in one vote that it closed and what comes next after that.
What stands for a topic's history that is closed through a time follows from the time alone, so whoever starts at a closing knows it for every topic.

**What the signers' words leave open they settle for all topics at once,** with one agreement of Malachite and one chain of settlements for each stretch of voters. A settlement
names the last votes of signers that leave out no more than may lie. In every place where all of these have a word they leave no choice (`placeSettled`): it is
the entry with more than half of them, else the first one they name that isn't dated too far ahead, by the dates of these votes and no clock of a reader. So whatever is final by
votes is all that can be settled, and a proposer that lies cannot prefer a later entry. Only the places without such a majority are listed. Both steps
together are Bosco (Song and van Renesse, 2008). Whoever names an entry that nobody has is left out of the next proposal, and so holds up nothing.

One exchange needs `n > 5 L` where the liars do not help, the second step `n > 3 L`. There are never two
results, however late votes are, since nothing that keeps them apart goes by time. Clocks only say from
when an entry may be voted for.

**A domain does this with `settles: 'topics'` in its policy,** from its start on and for good. `PlaceVoter` (`place-voter.ts`) then names, closes and settles by itself in every session of a voter (`log-session-places.ts`).
An entry is `accepted` as soon as it stands in the history of every topic it writes, and `final` from the next closing on. The final cut is always a closing that the authority is final past.
The authority itself keeps to votes and closings, and so does a domain that takes entries written long ago, since a history does not go back.

- **Who votes is the same for a whole period** (one hour, `voting-periods.ts`): whom the authority named five minutes before it began. So nothing that is written waits for the authority. Where nobody
  could vote by that, or fewer are present than the liars reckoned with allow, those of the period before go on.
- **Whoever starts from a state starts at a closing,** and what a voter says of a topic counts only if it said it after the last closing there. So nobody who starts there lacks a word that others count. With the
  state it gets the votes of the last settlement before, and goes on from that one. Where signers have their say by role, a device whose authority starts within the period can't tell who they were, and counts from the next period on.
- **A batch program says itself which topics an entry uses,** by its bytes alone, and in which turns ([BATCH_PROGRAMS.md](BATCH_PROGRAMS.md)). It alone says who may write. Of any other program an entry writes the
  topics of its commands, and voters name it if its author may write in the log at its date.
- **A program that takes the place of another does so with the next period** whose voters are fixed after the change was written, as `sinceMs` of the binding says. By then every voter knows it.
  So no change that somebody hasn't heard of can alter what is in. A topic's first program holds from its own date on.
- **`accepted` says that an entry counts, `lasts` that its effect stays** (`LogSession.lasts`, `lasts` of an app's operation). Show a payment as paid once it lasts, mostly after the same exchange. It doesn't last yet
  while something earlier in a topic it uses is open, while it is refused here, or while a program is the first there and the authority isn't final past the entry. Where it reads or writes something that others may
  still add to or change, it lasts once that time is closed, unless its program says that this can't make it fail (`fixed`, `spend`). An entry for any other program lasts once the authority is final past it. So with more
  than the liars reckoned with, and only then, can what lasts still change.
- **When topics close stays as it was chosen at the start** (`closingEveryMs`, `quietMs`, `maxFutureSkewMs`), since every place is named after it. Who votes can change.
- **What anybody can check is its signed root,** as for every domain.

### Signers that lie

A signer that shows two replicas different votes lies. Replicas see it once both votes
meet, and from the earlier one's date on nothing that signer says counts. Until then each replica decides from what it
holds. That is why each signer that may lie makes both sides heavier: with a plain majority, one liar could have
one replica accept a fact (it listed it in time there) and another refuse it (it closed the time without it there). TLC
found this (`specs/tla/VerifierFinality.tla`, `DecisionAgreement`).

| Policy | Tolerated `e` (default) |
| --- | --- |
| `notaryPolicy(key)` | 0. One signer: a second chain would only end its own word |
| default (owners and admins) | 0. The signers are the log's own admin devices, which can already change its authority |
| `sharedPolicy(key)` | 0. One administrator of two, or the service, can split two devices by signing twice ([with or without a service](#with-or-without-a-service)) |
| `committeePolicy(signers, q)` | `floor((n - 1) / 3)` of its weight `n`, as for a consensus engine's validators |
| any policy | `equivocators: e`, and never more than `floor((W - 1) / 3)` of those who sign at that time |

**What it costs.** With four committee members (`e = 1`), votes alone settle a fact only if all four say the same. What
three of them agree on takes [a closing](#the-edge-of-a-closing). Until one is there the fact stays undecided and the cut stays
before it. Apps never wait for it: the fact folds provisionally
(`factStatus` is `provisional`), writes, reads and replication go on, and `finality(domain)` shows the
cut and the signers it waits on. Only `whenFinal` waits, as it always may for a cut.

### The final cut

Domain `d` is **final through `F`** when:

1. for every `t <= F`, signers of `S(t)` weighing at least `v(t)` have closed `t`, so any
   fact dated `<= F` that those signers didn't list is refused;
2. every fact dated `<= F` that any vote lists, or that this replica holds, is decided, and the
   replica holds every accepted one. It fetches a listed copy it lacks from peers or the service, and the
   listing blocks `F` at its time until then, unless the fact is refused already: a late minority
   listing of a refused fact (one signer's, after the others closed its time) blocks nothing. A
   listing with a hidden time blocks `F` only past the times at which the fact is refused whatever its
   time (signers weighing `v` closed them without listing it, `Votes.vetoesThrough`);
3. for an application domain, `F <=` the authority domain's final cut, so that permissions, bindings
   and signer sets are final at every `t <= F`.

The final prefix is the accepted facts with `t <= F`, in authored order. Its state is the same on
every replica, and no later fact or vote can change it unless more signers lie than the
policy tolerates. `F` never moves back: decided facts never change, and the rules above only ever
add to what blocks nothing (`CutMonotone` in the model). A session also keeps the highest cut it
reached per domain and never reports a lower one. A fact can be accepted before it is final: its inclusion is then certain, but an
earlier fact can still be decided before it.

Signers weighing `v` must have closed `t`. They do so half a second after they heard of an entry dated there, or after `intervalMs` at most while others go on writing. So an entry is
final about a second after it was written, plus the way it takes.

### What a signer is trusted with

| A signer can | It cannot |
| --- | --- |
| Stall finality by going silent, if it is needed for `v` or `q` | Change the order: that is authored |
| Help refuse a fact by not listing it (one veto of `v`) | Make two replicas decide a fact differently, while at most `e` lie |
| Help accept any validly signed fact (one vote of `q`) | Make a fact final that a quorum didn't accept |
| Stall finality by listing a copy nobody can produce | Change a fact or its author time: the listing must match |
| Show others different votes. Once the two meet, nothing it says from then on counts | Close a time later than its own vote, or make others close one |

With `q` of `n` signers, finality stays live while at least `max(q, v)` of them are online and
honest. It stays safe while at most `e` of them lie. A fact whose votes split short of both
sides stays undecided until a closing settles it.

A replica that lacks a withdrawn fact takes its time from the signers' listings, but only where the
signers naming that time weigh at least `q`. So one signer that lists a wrong time doesn't move the
cut. If too few of the others name the right one, because one of them is away as well, the listing
blocks the cut of such a replica until `v` signers have refused it or `q` name one time.

A single notary (`n = q = v = 1`) is trusted for liveness and can censor: it can refuse any fact by not listing it in
time. This is the trust the old notary had over inclusion, minus order and authority positions. A
log that doesn't want that names its admins, or its admins and the notary.

### Guest limits

Where a log takes guest writes (a grant of `write` on topics to `@anyone` or `@signed-in`), each **domain** counts its own guests and has its own
limits (`domain_guest_limits`, `setGuestLimits(limits, domain)`): in a window of `windowMs`, so many entries of a key (`perKey`), of a signed-in
account over all its keys (`perAccount`) and of all guests together (`perDomain`), and how large an entry may be (`maxEntryBytes`, over its parts).
Nothing is counted over several domains, so none waits for another. A log with two open domains takes as much as both allow.

- **Windows begin at fixed times,** at the multiples of `windowMs`, not with somebody's first write. So everybody knows beforehand when the next one begins.
- **The fold counts** ([`spendGuest`](../packages/kernel/src/allowance.ts)): one entry after the other in the domain's order, by the time that counts there,
  before anything of the entry runs. An entry within the limits counts for the work it makes, also when the program refuses it. One past a limit changes
  nothing, counts for nothing, and has the outcome `GUEST_LIMIT:<ms>` with the time from which on its author can write again; one that is too large has
  `GUEST_ENTRY_TOO_LARGE:<bytes>`. Such an entry is in the log like any other that was refused, and final when its place is.
- **What is counted lies under the domain's signed root** (`guests`): 16 bytes for a key, an account and all together, the number of the last window and
  how many entries. With the first entry of a new window the rows of those before it go. So a device that starts from a checkpoint, folds again or comes
  back counts on alike, and votes on the root are votes on the counts.
- **A new key writes less.** While `newKeyMs` is set (default 0, off; at most ten windows), a key writes at most `perNewKey` a window (default 5) until it
  has written for `newKeyMs`, and again after a pause of more than twice that: a banned guest who comes back under a fresh key starts slow. Its row then
  has two more times: since when it writes, and when it last did. Those rows go once they are too old to matter.
- **An entry for a batch program alone is not counted.** Such a program counts by itself, with the same function
  ([units that are free](BATCH_PROGRAMS.md#units-that-are-free)).
- A guest's deferred entry of claims alone is not counted: each claim names one of the guest's commands. Nor is what was withdrawn or came too late.

Before an entry is final, one dated earlier can still arrive and take its place within the limits. Then it is refused after all, on every device alike.

**Nobody has to write anything twice.** A write past a limit is given to nobody. It waits in its device's outbox, also while the page is closed, and is
written again by itself in the next window, as a new entry with a new date and the same request id. Until then
`op.inspect()` says `pending: { reason: 'guest-limit', againMs }` and has no outcome, and `app.withdraw([op.id])` takes it back.
If the sign-in it was written under is over by then, it waits for a new one of the same account (`pending: { reason: 'sign-in' }`, `app.writeAsGuest`).
`app.guestAllowance(domain)` says beforehand how many are left and until when. A device that didn't know how much the others wrote may have sent one that is
past the limit. That one is written again too, but only once its refusal is final, so the first can't count any more. In a domain where nothing becomes
final (`finality: 'none'`) it stays refused. An import of another log's entry stays refused too; whoever imported it can do so again.

**The service** counts nothing for the log. For its own sake, so that nobody fills its store with what counts nowhere, it takes twice each limit in a
window, by its own clock and from memory, entries and content uploads (`putContent`) together. Past that it answers `INGRESS_RATE_LIMITED`, and the entry
stays in the outbox. No outcome depends on that count.

### Bans and withdrawal

A ban (`app.ban(subject)`, a key, its id or `acct:<id>`) judges a guest fact at the fact's own date, like
every authority rule: a fact dated before the ban is decided as if the ban did not exist, and one
dated at or after it is refused. The service judges by the ban it holds when a fact arrives, so it
refuses a banned key's fact whatever its date. A peer link can still deliver a fact the key signed
after its ban but dated before it, until the signers have closed the time of the ban, which they do half a second after they heard of
it; every replica then folds it alike. Withdrawal repairs that: `app.withdrawBy(subject, { sinceMs, provisional: true })`
withdraws the subject's facts dated from `sinceMs`, final and provisional, at once (no finality
wait). Run once the ban is final, a sweep catches every such fact from the last cut before it on, since none dated before the ban is taken after that (it is `late`).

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
on those that never got it. Votes list the sealed copies of a private fact, so the withdrawal names those too.
What a withdrawn fact asked for `once` stays asked for: a second try is refused as before
([entry format](ENTRY_FORMAT.md) §3).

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
      readonly quietMs?: number                               // a voter votes so long after the last entry it heard of; default 500
      readonly intervalMs?: number                            // while entries keep coming, so often; default 10_000
      readonly maxFutureSkewMs?: number                       // default 60_000
      readonly equivocators?: number                          // a weight; default 0 (committeePolicy: floor((n - 1) / 3))
      readonly settles?: 'topics'                             // each topic by itself; then quietMs is 2_000 by default and maxFutureSkewMs 5_000
      readonly closingEveryMs?: number                        // with settles: 'topics': all topics close at its multiples; default 60_000
    }
```

| Policy | Signers | Meaning |
| --- | --- | --- |
| default | `{ roles: ['owner', 'admin'] }`, majority | The log's admin devices vote on it. No server is needed |
| `notaryPolicy(key)` | `{ keys: [key] }`, quorum 1 | One key votes, typically a service's. It keeps sparsely populated logs bounded |
| `committeePolicy(signers, q)` | `{ keys }`, quorum `q` (a weight) | A fixed committee, for example the validators of a consensus engine, each a key or `{ key, weight }` |
| `sharedPolicy(key)` | `{ roles: ['owner', 'admin'], roleWeight: 2, keys: [key] }`, majority | Owners and administrators, and a service that breaks their ties |
| `'none'` | none | Eventual consistency only. Nothing is ever final, and backdating is unbounded |

`S(t)` is the set of listed keys plus every principal whose role at `t` is one of `roles`, read from
the authority state just before `t`. The authority domain is decided in time order: an authority fact
at `t` is decided with `S(t)` from the accepted authority facts before it. Signer sets therefore
change as admins are admitted and removed, and every replica derives the same set for every `t` up to
the authority domain's final cut. A numeric quorum larger than `n` is capped at `n`.

### A person with most of the devices

By `roles` each device of an owner or administrator has a vote, not each person. A proposal's approvals count people
([AUTHORITY_MODEL](AUTHORITY_MODEL.md)), but someone with three of five devices decides alone what becomes final. They can't
write in anybody's name, or change what is final. They can leave out what somebody writes for as long as they like, and also the entry that would remove them.

With [`present`](#members-who-validate-while-present) each person has one vote, whatever number of devices they have. It is worth it where several people hold something in common
and don't rely on each other: a group's money, a ledger. It costs a vote an hour by one device of each person, two more files to load, and nothing becomes final
while too many are away. No service breaks ties.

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
| One of two is gone for good | Nothing turns final until the owner removes them with two keys, or one and the days | The log goes on, and they can be removed |
| The service is gone for good | Nothing changes | One owner, or two people who are both there, go on and can name another service |
| The only owner's only device is lost | Nothing turns final until the owner takes it off with passkey and code, or one of them and the days | The same |
| Who can split it: two devices, and each calls something else final for good | One of two administrators, alone, by signing twice | The same, and the service, alone |

A service that sides with one of two administrators can hold off what the other one does, their own
removal included, for as long as it does. The service is also what passes votes on, so it can show
each of two administrators another history and sign both. No device takes back what it called final. Once
the two votes meet on a device, it keeps both, counts nothing that signer said from then on, and names the signer
(`finality(domain).forks`; `onEvidence` tells when votes came). `notaryPolicy` trusts the
service with more: its key alone decides everything.

### A voter that lost its votes

Two votes of a key after the same one are a lie and cost it its voice. So each voter, a device, a service or a member of a
committee, writes down what it signs before anybody sees it, in one journal for the key and the log
(`ProtocolStepJournal`). A journal that is gone, or older than what the log shows, can't say what else the key signed. Such a
key is `lost`: it signs nothing new in that log, in any domain, for good. Its earlier votes stay valid.

Another key takes its place by an ordinary step of the signers ([who signs](AUTHORITY_MODEL.md#211-who-signs-for-the-log)).
A device that lost its store is let in again like any new device. A service does it without anybody noticing:

1. It knows by itself. In a log that was given back, or where a vote of its own arrives that it doesn't have, it compares its
   journal with the log. `LogServiceOptions.voteStore` puts the journal into a store that isn't lost or set back together with the
   logs. If all it signed is back, it goes on under the same key. A vote that was written down and not stored goes out
   first, as it was. In every other case, and wherever it isn't sure, the key counts as lost.
2. The lost key signs one thing more: it asks for its successor (`{ service: old, with: new }`). The new key comes of the service's own and
   of the step before, so the service keeps no list of keys.
3. The first device of the owner that syncs gives the service what it lacks, and then says yes by itself. Nobody has to click.
4. The new key lists what is not settled yet and closes nothing for `intervalMs`, so that whoever has more of the log, or
   votes of the old key, can bring it.

A vote of the old key that turns up later is one more vote in its chain. It proves no lie, since that key signed nothing beside it.

### Weighted signers

A policy may weigh its keys: `committeePolicy([{ key: a, weight: 4 }, b, c, d], q)` names four
signers of total weight 7, as a consensus engine's validators with voting power would. Every rule
above counts weight: `q` accepting weight accepts, `v = W + 3e + 1 - q` vetoing weight refuses, and the
cut passes a time once signers weighing `v` closed it. With `e = 1` here, `q` is at least 6: `a`
and any two others accept, `a` and one other refuse (`v = 5`), and the three light signers can do neither.
Counted in members, the three light signers (three of four) could refuse a fact that `a` and a
lying light signer accepted on another replica.

- A key is named by its id, and a weight is a positive integer. A weight of 1 is written as the bare id, so each policy has one
  encoding (`committeePolicy` writes it so). A role holder whom `keys` doesn't name weighs `roleWeight`, or 1.
- Keys are distinct and weigh at most `MAX_SETTLEMENT_WEIGHT` (2^52) together: weights are JSON
  numbers in the genesis and the authority registers, and the sums stay exact. The verifier's byte
  ABI carries weights and quorums as u64.
- `committeePolicy` tolerates `floor((W - 1) / 3)` of lying weight unless told otherwise.

A key listed in the policy needs no membership. It only votes. The genesis names no
service by itself. A service that votes says who it is (`LogService.info().voterId`), and a log's
creator who wants it puts that id in the policy. The whole key comes with its first vote.

### A service that is silent

A log whose policy doesn't name its service becomes final without it. Signers send each other their votes over
links. But others may have given the service entries that a signer hasn't got, and whoever closed their time at the first failed
request would shut those out. So:

- A signer closes no time while the service has been silent for less than 30 s (`SERVICE_SILENT_MS`). They count from the first
  request that failed since its last answer; any answer ends the count. It asks once more right before it votes.
- After that it votes at each due time by what it holds and its links bring, and goes on asking. A signer with no link gives no
  vote: it would close a time in which others wrote what it doesn't know of.
- A log that has no service waits for none.

What a device behind a broken connection wrote in that time is late once the others are final past it, as with any offline writer.

### Offline signers, writers, joins and clocks

- **An offline writer** that isn't a signer goes on authoring. Its facts are held locally and fold
  provisionally on its own device. In a log where nobody else wrote meanwhile they are accepted as they are, however old. Otherwise
  the signers have closed their dates, and the device writes them again in their order when it is back. One it can't write again
  shows as `refusal.code === 'late'`, and its author can sign the same request again (`operations.retry`, same `commandId`).
  Nothing is lost silently.
- **A change of the rights made offline** (a removal, a role, a device let in) takes effect at once on the device that made it and
  on those linked to it. For everybody else it doesn't yet, and the device says so: `ownChanges()` lists each with its state, `here`
  (no service has it), `sent` (one has it, not final yet), `late` or `refused`, and `status.ownChanges` counts them. If the signers
  closed its time without it, the device writes the same again under a new date, a removal with a new key; what others wrote meanwhile
  under the old key stays. It doesn't if somebody changed the same thing since: then the newer change holds, and the
  old one is listed as `refused` (`superseded`) until its person has seen it (`dismissChange`).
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
  vote that leaves it out. A service in the policy is such a third
  ([with or without a service](#with-or-without-a-service)). What was final stays final, and writes go on, marked as not final.
  The same goes for a sole signer whose device is lost: the one that takes its place can't close its
  time. **A step of the owner's keys ends that.** It names the last votes of those before and up to which time they decide, and after that those
  vote who are left ([where a domain goes on](AUTHORITY_MODEL.md#211-who-signs-for-the-log), `going-on.test.ts`). `removeDevice(device, { proofs })` does it
  in the same act, `goOnWithout` afterwards.
- **Joins.** A principal admitted at `t` is a signer only after `t`. Its earlier facts are refused by
  authorization anyway. A self-admission (attestation, invite, open role) is an authority fact of a
  non-signer, so it is accepted only once a quorum of signers covers it in time.
- **Clock skew.** A signer closes only through dates of entries it has known for `quietMs`, so a wrong clock closes nothing
  early. One with a slow clock lists what is dated ahead of it later, and so delays finality where it is needed. Facts dated beyond a replica's clock plus `maxFutureSkewMs` are
  held. Honest authors keep their clocks above the newest time that any signer closed. Votes dated in the future
  are held too, so a signer can't close times ahead of real time.
- **The revocation window.** In a domain ordered in batches there is none: once whoever orders has the removal as final, nothing of the removed device
  gets in ([a removal](SOVEREIGN_DOMAINS.md#2-ordering-lanes)). In a domain that voters close, a device removed at `r` can still sign facts dated before `r`. They are
  accepted only if a quorum lists them before it closes `r`, in every such domain about half a second after it heard of the removal.

### Server load

A service that votes gives at most one vote per domain and `intervalMs`, only while the domain is written to, plus one when it goes quiet, not one signature per
fact, and more only where somebody waits ([asking for it](#asking-for-it)). One vote lists and closes. The authority domain is closed past the writes of all others, so it gets as many
votes as the busiest of them. A domain without writes of its own gets none.
Entries that come too late cost no vote on their domain, however many there are.
However many writes come within `quietMs`, the service looks once what it owes for them, when that is due.
A host with its own alarm (`autoVote: false`) runs `vote(logId)` at
`await nextVoteAt(logId)`, which a write or an `askClosing` can bring forward. That time is stored, so a service with timers of its own goes on where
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
  whose permissions depend on it, until its time is closed.
- **Signer sets** come from the accepted facts before each `t` (see [Policies](#policies)).
- **Key rotation.** A `group_epoch` fact at `t` starts the group's newest epoch from `t` on. A write sealed
  under an older one and dated after `t` waits until its author seals it again. A write dated before the
  rotation stays valid only until its time is closed. A copy under the older epoch that a link brings too late, from a
  device that hadn't heard of the rotation, breaks no rule: it waits, shown nowhere, until a vote lists
  it, its writer seals the entry again under the new key, or the domain is final past its date. At most
  1,024 entries or 8 MiB of one link wait like that, and 4,096 or 32 MiB of all; the oldest go first, and
  are asked for again when a vote lists them. Key delivery to a new member never waits for finality: a
  device that may deliver keys seals them as soon as it folds the admission and wrap key. Should the log refuse the
  admission (late), the group gets a new key without them, so they read nothing written after. Two things see to that.
  An epoch's entry names the readers whose admission wasn't final when it was started (`pending`); if one of them isn't let in,
  the group is marked stale on every device, also on one that never heard of the admission, and any writer starts the next epoch.
  And every member's device keeps a list, in its store, of those it saw let in and whose admission isn't final. Where one is refused who may have
  the group's newest key, a device that hands out keys starts a new one, whether it was the one that let them in or not. A private log's members deliver
  keys among themselves, with no service.
- **Expiries** (invites, proposals, grants, join attestations) compare against author
  time. A backdated redemption can stretch an expiry only up to what the signers have closed, about a second behind while the log is in use. Not-before
  checks (recovery delays) can only be stretched by future dating, which the hold rule bounds by
  `maxFutureSkewMs`.

## What each area uses

| Area | Now |
| --- | --- |
| Pull cursor | The service's opaque, unsigned `cursor`. It only pages |
| Settled history (`finalCommands`, `familyFacts`, `history()`) | Final facts in authored order. Cursor `{ authorTimeMs, factId }`. `history()` also lists the provisional commands of the current fold, each with `final: false` and its current outcome (`final: true` lists final commands only) |
| Settled fold | Accepted and at or before the final cut |
| `factStatus`, `queryFinal` | Read at the final cut (`FinalCut.throughMs = F`) |
| Checkpoints | `LogCheckpoint` at the final cut `F`, whose root enough of the log's signers gave in votes. Facts dated `<= F` can't appear later, so reinsertion can't happen |
| Persistence | Facts, votes, service cursors and checkpoint bases |
| Recovery (`restoreHost`) | A device gives an empty service the facts and votes it holds, and others add what they have beyond that copy (docs/ARCHITECTURE.md, "A restored log says so and takes more"). Each vote is checked as any vote is. What becomes of its own votes: [a voter that lost its votes](#a-voter-that-lost-its-votes) |
| Family imports (`importFamilyFacts`) | Carried by an import a copy device signs now and folded at the import's place, the command's author judged as writing there (a guest counted in the import's window). Nothing that is closed refuses it, so a write final on the parent is never lost to a copy. `admitAuthors: role` admits each author that does not write as a member, authored now, before its imports. A command folds once per log however many imports carry it (`DomainFoldState.imported`); the fold refuses an import of the log's own command and a family command outside its home |
| Peer fact protocol | One set of facts per domain, items `(authorTime, id)`, and one of its votes |
| Guest attestation clock | Author time in both. Expiry is bounded by what is closed |
| Notices | The service's unsigned `atMs`: a wake-up hint only |
| Pruning | Behind a checkpoint at a final cut |
| sql-dbsp, read views | Final view at the final cut. Provisional view as before |

## The service's role

A service is an untrusted peer with storage. It:

- stores entries, votes, content, lockboxes and checkpoints;
- serves them over plain HTTP: immutable `GET`s for content, cursor pages for facts and votes;
- refuses writes it can show are unauthorized under its own provisional authority fold, to protect
  its storage, and rate-limits ingress by its own clock (a local decision);
- relays signals and presence for members no link reaches, and keeps a rendezvous mailbox (see
  below);
- votes in a log only when the genesis policy lists its key.

A member checks every fact, vote and checkpoint it gets from a service, exactly as if a peer
had sent it. A service that reorders, drops, delays or duplicates facts can delay convergence until
another path delivers them. It can't change the order (authored) or finality (signed votes),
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

#### Votes from a checkpoint

A device that starts a domain from a checkpoint reads the votes dated after its cut, not every vote since the page began.
No vote speaks of anything dated later than itself, so none from before the cut says anything about what comes after it. Of those the device needs only
what shows how each chain goes on (`LogCheckpoint.before`, `VoteBook.startAt`):

- each signer's last one, which its first one after the cut follows;
- the two that prove a lie;
- those that a later vote names in `also`.

A service gives these with the later ones. The checkpoint need not be believed for any of them: each is signed, and the first vote after
the cut names the one before it. If somebody gives an older one as the last, a vote is missing, and the device asks for it. So it decides everything
after the cut as a replica of the whole history does, and the work follows the tail after the cut.

Where dates are hidden, a listing may be of an entry that is dated before the cut and settled. The device asks for that copy: once it is open, its
date shows that. Until then the listing holds the cut.

A quiet domain gets votes for as long as others are written to, and no facts. So an owner's or
admin's device renews a domain's checkpoint for the votes behind its cut too
(`CHECKPOINT_VOTES`, `AUTHORITY_CHECKPOINT_VOTES`), and what opening costs does not grow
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
from no checkpoint, decides by the signers' votes which counted (`LogSession.#decidedAuthority`).
A checkpoint that the decided history does not make was forged, and so is one that names exactly the
facts the service gives while they fold to something else: it is dropped with every domain
checkpoint taken under it, and the device replays the log. Any other difference shows nothing: a
service that lost a fact or the end of the log gives another history too, so the device goes on from
its checkpoint and asks again. A history that does not end within 4,096 pages is an error of its own
(`AUTHORITY_HISTORY_INCOMPLETE`). A kept fold's digest names the authority facts it
stands on in the same way.

**A device's own writes before its base is replaced.** A rebase forgets the facts behind its cut. A
device rebases when the service dropped the bodies of entries it had not read (`prunedBehind`). First
it settles what it wrote itself behind the cut (`LogSession.settleOwnWrites`), and the installer
refuses while something is open there (`CHECKPOINT_OWN_WRITES_UNDECIDED`):

- It reads the votes it lacks. They decide a fact without any other fact's body, and the
  service keeps them when it drops bodies.
- A write they took is in the checkpoint's state, also when the device never heard so.
- A write refused as late is written again now, on the state the device still holds, and stored before
  the old fact goes. One at a date the person chose is not moved; its refusal is kept.
- After a minute without a decision (no key to send it, a signer that lied), the device goes on: a device behind the kept history can go on only from
  the checkpoint. The write stays in the store, outside the fold, and reads as refused with the code
  `undetermined`. It is not written again by itself, since the checkpoint may hold it. On the
  `settled-sequence` lane this is how every write behind dropped history ends: the batches decide
  there, and a device cannot take one that names a fact it does not hold.

An entry whose body the service dropped shows the time the service indexed it by. A hidden author time
would show as 0, which a device takes for one behind its base, and it would go on without the entry.

#### A device that comes back after a while

It takes the signed state like a new device where that is cheaper than what it missed: with more than 32 entries under the newest
checkpoint that it doesn't have (`SIGNED_AHEAD_ENTRIES`), the service answers its opening as it answers a new device's, with what came
after the state. With fewer it gets the entries.

- What it had shows at once, and until the newer state and all that came after it are here. Then the page goes over in one step.
- What was written offline shows all the time. What isn't settled yet is settled first, as above. Where that doesn't come to an end the
  device reads on from where it stood.
- What it had read stays in its store. The entries in between come when there is time, and check the state ("What a device checks itself").

#### When it takes several signers

A signature under a state is part of a vote, so it reaches every device as votes do, by the service or over links.
Whoever publishes a checkpoint first gives its own vote for the root. A signer that sees another's root compares it with
what its own entries come to, and if they agree, it votes for the same root. Each device that then holds enough of these
votes has the checkpoint. The one that made it offers it to linked devices at once and hands it to the service, whole, or
with a later sync if the service is away. The service gathers nothing and refuses a checkpoint with too few votes
(`checkpoint-without-service.test.ts`).

#### What a device checks itself

A root that a signer votes for says: these entries come to this state. Anybody with the entries can check that, so no device
goes by the signers' word for longer than it has to. The root at a cut `(throughMs, authorityMs)` is one thing on every
device: the state after the last final entry dated through `throughMs`, with everything bound that the authority had bound by
`authorityMs`, however the device came there and whatever it has folded since.

- **Every root that others sign** is compared with the state that this device's own entries give at the same cut, as soon as it has
  them all. That holds with one signer as with a committee, for the authority as for every other domain. It costs a hash where
  the state was kept, and otherwise one fold of the past at a time, never while somebody waits.
- **A state it started from** on others' signatures is checked by reading what lies under it, in idle time (`checkpoints.checkAfterMs`,
  10 s after opening): a session of its own goes on where this device's own reading stood, from the log's start where there was none
  (`LogSession.checkBases`). It asks for 256 entries at a time, only while the page waits for nothing, and not where the browser says
  to save data. What it has read lies in the device's store beside the rest (`own-reading.ts`), so it goes on from there after the
  app was closed. If the state comes out as it was signed, it is from then on the device's own word, and the device has the log's
  whole history (`holdsHistory`): one more place that a service which lost the log can get it back from. In a log with more than
  `checkpoints.checkEntries` entries (5,000) still to be read the signatures stand. This session only reads: it signs no vote,
  since a key's votes are one chain.
- **With little room left** (under 256 MB) a device keeps no history for others. It checks the state all the same, a piece at a time,
  and lets each piece go again. What it kept before goes too. The state, and what it wrote itself, stay.
- **If another state comes out, those who signed said what the log doesn't hold.** `status.wrongRoots` names the domain, the cut, the
  root and the signers. A device that had started there goes over to what the entries say.
- **No verdict** where the service no longer has all of the entries, or this device lacks a key. Then the signatures are all there is.

Nothing on the page waits for any of this. A signer alone can so mislead a new device for as long as it takes to read the
entries, and never without leaving its signature under the lie.

#### Checkpoints from peers

The service is storage, not the only way in. While the service does not answer (a boot failed,
the device is offline or has no service, or none answered within `checkpoints.serviceWaitMs`,
default 10 s), a device asks each linked peer for the checkpoint it offers of each held domain it
reads (`ckpt-want` on the fact lane, `log-peer-facts.ts`). A peer offers the newest checkpoint it
installed or published: the claim with the signers' votes for its root, where its header is, and the content nodes the header
reaches, with the parts of the state and the programs that go along, as stored (a private domain's header and state stay the ciphertext the service holds). It
serves a domain only to a peer the log lets read it, within a byte budget per link.

What is trusted, and what is still checked: the peer is not trusted at all. Each node is stored
only if it hashes to its name; the bundle is then read from the device's own store, and installed
through `installCheckpoints`, the same checks as a checkpoint from the service: votes for
its root by enough of those who sign the log's states (list `roots`), and the bundle hashing to that
root. Trusting the checkpoint is trusting those signers, as from the service. A refused offer is noted (`checkpointNotes`) and the next newest is tried. The
domain then reads only the facts after the cut, from the links, and is reconciled on every link
at once.

The hold has a bound. Once the wait for the service is over and the linked peers were asked, a
domain no peer offered an acceptable checkpoint for is released and read from the peers from the
genesis. A held domain with no link and no service stays held: nothing could arrive. A device
that read none of the log's authority yet (cold, no service answer) still announces its presence:
it cannot know its own admission, and every receiver judges its frames by its own authority. The
authority starts from the genesis the page was opened with, so the device knows the log's owners
before anything arrives.

Links carry facts, votes, keys, registry program bodies and checkpoints, not other content:
a topic's reducer module that is not already in the device's store (a checkpoint brings its
programs along) and blobs are still fetched from the service by hash. A device that reaches no service
at all reads a domain over its links only once those are held.

### Service connection: one hibernating socket

A page holds one socket to the service, used only to be woken: relayed signal frames for members
no link reaches, announcements, rendezvous until a first link, and the log's change notices. The
socket hibernates between messages, so an idle page costs the service nothing but the held socket.
Facts, votes, presence and further rendezvous travel over links. A member with links
skips the sync a change notice asks for when its links carried the change, so the service sees
the writer's pulls and the signers' syncs, not every member's. The socket is the page's only signal
channel: when it drops or cannot open, the page opens another within seconds, and its links carry
signals meanwhile. See [the service connection](PAGE_PEERS.md#the-service-connection).

Nothing in finality needs a push channel. Votes are small and never change. They travel with facts over links and
come back in any pull. A page that needs finality and has no links pulls when it wants an answer. One with links gets votes as they are
given.

## Time-sensitive features

What each feature reads. "Fold" means every replica must agree. "Local" means one node decides alone.

| Feature | Where | Fold or local | Time it reads |
| --- | --- | --- | --- |
| Authority order and permission positions | `log-authority-view.ts`, `domain-fold.ts` | Fold | Author time, with votes bounding backdating (the revocation window) |
| Finality, `queryFinal`, settled history | `log-session.ts` | Fold boundary | The final cut from votes |
| Join attestation freshness (`IssuedAt − skew <= Now <= Expires`) | `datalog-authority.ts` | Fold | Author time. The issuer's `issuedAtMs` is a lower bound, and votes bound expiry stretching to what isn't closed yet |
| Guest attestation (`guestStanding`, 30 s PoP skew) | `datalog-authority.ts` | Fold | Author time in both. Votes bound expiry |
| Invites (`expiresAtMs`, `maxUses`) | `datalog-authority.ts` | Fold | Author time with votes. Use counts are order-only |
| Proposals (expiry, lapse) | `datalog-authority.ts` | Fold | Author time with votes |
| Recovery delay (`requestedAtMs + delayMs`) | `datalog-authority.ts` | Fold | Author time. A not-before check is bounded by the hold rule. Choose `delayMs >> maxFutureSkewMs` |
| Key epochs | `datalog-authority.ts` | Fold | Authored position with votes. `maxOpsPerEpoch` counts facts and needs no clock |
| Token-bucket quotas | `chronolog/quotas` (`std/programs/quotas.mjs`) | Fold | Author time with votes and the hold rule (future dating refills a bucket by at most `maxFutureSkewMs`) |
| Reducer clock (`op_time()`, `ctx.authorTimeMs`, proc-tree deadlines) | materializer, `log-programs.ts` | Fold | Author time |
| Sudo vote deadlines (request author time + 120 s) | chronolog-os `os-services-topic.mjs` | Fold | Author time with votes. A late vote can be backdated only up to what the signers have closed |
| Proc timers (fire when `authorTime >= nextDeadlineMs`) | proc-tree std program | Fold | Author time and the hold rule. Firing early is bounded by `maxFutureSkewMs` |
| Tendriller `TENDRIL_PROC_TIMERS` | `tools/cli/lib/proc-timers.mjs` in the Tendriller repository | Fold | Author time (`session.nextAuthorTime`). A timer reads the process tree as the device holds it and never waits for finality |
| Tendriller key delivery | `server/src/log-service.ts` | Local | Authority finality: a new final cut triggers it |
| Checkpoints | `log-service-runtime.ts` | Fold-relevant | The final cut `F`. When to publish stays local |
| Pruning (`HISTORY_PRUNED`) | `log-service-runtime.ts` | Local | Behind a checkpoint at a final cut. The age floor stays local |
| How old the word of another log may be (`age`, `old` of a source) | `state-tree/src/shown.ts`, `authority-sources.ts` | Fold | The entry's author time, against the times under that log's signed root |
| Request freshness, signal nonces | `log-service-runtime.ts` | Local | The service's clock (it guards its own API) |
| Ingress rate limit | `log-service-runtime.ts` | Local | The service's clock (it guards its storage) |
| Time limits in a program's own rules (`ctx.before`, `ctx.deadline`) | `command-deadlines.ts`, `domain-fold.ts`, `vote-due.ts` | Fold | Author time with votes that close the domain past each limit ([deadlines](#deadlines)) |
| Guest limits of a domain | `allowance.ts`, `domain-fold.ts` | Fold | Fixed windows of the time that counts in the domain, in its order ([guest limits](#guest-limits)) |
| How much of guests the service stores | `log-service-runtime.ts` | Local | The service's clock, entries and uploads together, twice the limits |
| Signal frames (TTL 120 s, skew 30 s), presence TTL | `log-signal-frame.ts`, `log-signals.ts` | Local | The receiver's clock: a frame from a device whose clock is off by more than 30 s, up to the request freshness (5 min), counts as issued on arrival and lives as long as its sender gave it (`signalClockOffset`) |

Nothing on this list needs trusted time. Expiries need votes to bound backdating, not-before checks
need the hold rule, and the rest is local.

## API

### LogSession

| Member | Meaning |
| --- | --- |
| `factStatus(domain, factId)` | `'provisional' \| 'accepted' \| 'final' \| 'refused' \| 'unknown'` |
| `lasts(domain, factId)` | Whether its effect stays: it is final, or its domain settles each topic by itself and nothing it rests on is open |
| `finality(domain)` | `{ policy, finalThroughMs, signers, waitingOn, refused, forks }`. `waitingOn` lists the signers whose votes would move the cut, `forks` the proofs that one lied |
| `queryFinal(domain, topic, input)` | Query at the final cut. `cut.throughMs` is `F` |
| `finalCommands(domain, { after, limit })` | Cursor `{ authorTimeMs, factId }` |
| `votesOn(domain)` | The votes held on a domain |
| `publishVotes()`, `nextVoteDueAt()` | Give the votes this device owes as a signer (also run on every sync and on peer facts), and when the next is due |
| `votingError` | Why this device votes no more, or takes no part in closings, or null |
| `refusalOf(factId)` | Why a fact was refused, including `{ code: 'late' }` |
| `unfinalFacts(domain)`, `settled(domain)`, `holdsFacts(domain)` | How many held facts are neither final nor refused; whether none is and no write of this device waits to go out or to be written anew; whether any is held |
| `readEvidence(domain)` | What a read of the domain rests on now ([read evidence](#read-evidence)) |
| `peerItems`, `peerEntries`, `ingestPeerEntries`, `peerVoteItems`, `peerVotes`, `ingestPeerVotes`, `onVotes`, `onEvidence` | What the peer fabric reconciles and pushes (entries and votes) |

Votes decide before this device has folded what they decide, and the fold may have to fetch content first.
All of these say what the fold has worked out (`FoldedCut.decided`), never what is decided and not shown yet.

### LogApplicationSession

| Member | Meaning |
| --- | --- |
| `app.finality(domain?)` | `LogSession.finality` for a domain, by default the default domain |
| `app.whenFinal(domain?, { signal })` | Resolves once everything this device holds in the domain is final or refused, and shown so: in `finalCommands`, the final state and `finality`, with the change event given. A write of this device that came too late is waited for until it is in anew. What comes by itself is waited for: a connection, a slow answer, content or a key that is on its way, and `status` says what is waited for. Once five syncs in a row were answered and brought nothing, it rejects with `FOLD_INTERRUPTED` (`interruption` says why the fold stopped), `CONTENT_MISSING` (a program nobody has) or `KEY_MISSING` (`missing` names group and epoch); `LOG_GONE` at once. It can be asked again |
| `operation.finalized()` | Resolves with the final outcome, or the refusal (`late` included): `rejectionCode`, and in `rejectionReason` what whoever refused it says beside it |
| `inspect().status` | `'provisional' \| 'accepted' \| 'final' \| 'refused'`. One that its signers accepted stays `'provisional'` while the fold here has not got to it. One that was accepted here and is refused for good later, by the service or as late, turns `'refused'` with its reason in `materialized`: `operations.subscribe` gives that as its last value, also to whoever subscribes after a restart |
| `inspect().pending` | What a write without an outcome waits for: what the fold stopped at (`FoldInterruption`), or null for one that is folded, or is in a moment. A fold that stopped goes on by itself |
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
| `computation` | `local-replay`, or `checkpoint-trusted` with the checkpoint's cut, root and fact count | Whether the domain started from a checkpoint whose root enough of the log's signers voted for (`checkpoints.trust`) |
| `availability` | `history-complete`, `checkpoint` (nothing held at or before its cut) or `pruned` (the service dropped history this device had not read) | The checkpoint base and `prunedBehind` |

The authority domain is not a domain a view shows (`undefined`); `finality('authority')` reports
it. A read of the past (`readViewAt`) reports the facts of its moment as decided now: those final
now, those not final yet, and those refused dated at or before it.

`view.revision.evidence` is a digest of every domain's evidence. A fold that turns a fact final or
refused, or moves a cut, announces a change even when no state changed (a fact refused on arrival
was never folded), and a live view takes a revision with new evidence as new, at the same digest.
A trusting reader and a replica of the whole history count the same final facts.

A session opens without a service: `LogSession.open({ genesis, identity, store, … })` takes the
genesis directly (`buildLogGenesis` makes one), and `host` is optional. Entries and votes come from `ingestPeerEntries`
and `ingestPeerVotes`, which is what the peer fabric calls.

## Verification

- **Model.** [`VerifierFinality.tla`](../specs/tla/VerifierFinality.tla) is a bounded model of the
  finality verifier runtime in two modes. The `abs` mode has an adversarial verifier per binding
  segment that may propose anything, an authority cut that moves up, and a rotation that applies once
  that cut reaches it. The guard keeps each cut monotone and behind the authority cut. A refused
  fact stays refused, only held facts are decided, and every decision stands in the segment whose
  binding governs its fact's time. The `aq` mode is the program that decides by votes, a refinement
  check: signers' chains of votes, each with what it lists and through when it closes, facts with author
  times, delivery in any order to a replica and late injection. One signer lies (`Byz`, `E = 1`): the
  replica sees one chain of it, and any other replica may see that signer vote either way. The signers
  weigh 2, 1 and 1, or 2, 2 and 1. Decisions agree with what any other replica may decide, final
  prefixes never change and are held, a fact injected after enough signers closed its date is accepted
  nowhere, and the cut never moves back (`CutMonotone`). A closing never contradicts what votes decide
  on any replica, whichever voters it names (`ClosingTells`). The guard never drops the proposal and
  the record is the replica's view (`RecordIsView`).
  - Bound: one fact and three signers. `before_genesis` is a function of the fact alone and adds no transition.
  - `PeerFactDelivery.tla` has no notary or watermark: peers carry facts and votes, and a
    member's final cut comes from the votes it holds.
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
  to store one. Then a notary policy with a relay that reverses entries, drops votes and forges one
  under a key the policy does not name: the order and the cut match the honest replica's.
  `log-closings.test.ts` does it with four voters, one of whom may lie, and one away: closings settle what votes leave open, on every device to the same.
  `vote-book.test.ts` and `vote-decision.test.ts` unit-test chains, votes, forks, weights, cuts with late and hidden listings, and facts before the genesis,
  `vote-closing.test.ts` what a closing says, against votes in random order. `finality-verifiers.test.ts` covers the jet's ratchet and proposal.
  `log-peer-facts.test.ts` rejects a forged fact and a forged vote from a peer. The `guest limits in
  the fold` tests in `log-guest-writes.test.ts`: a write past the limit waits on its device over a reopen and past closed windows, goes by itself in the
  next one and counts once; one that was sent is written again once its refusal is final; one that comes over a link or from the service has the same
  outcome and root everywhere, on a fresh device too; a device that starts from a checkpoint goes on counting; two devices of one account writing offline
  at once end with the account's earliest entries; and the fold at the tip, folded again and after a reopen agree. Another test has two domains with other
  limits, one of them behind. `guest-write-budget.test.ts` checks the function and the service against models that keep every entry.
- **Defects the tests must catch.** For finality: the deadline
  comparison, the refusal quorum, the final cut's undecided check, vote signature checks, a
  refused fact being folded, a signer back from offline vetoing what reached it meanwhile, a write
  dated ahead of the service dropped instead of kept queued, a refused fact's listing or a hidden
  listing holding the cut, a refusal quorum without the tolerated equivocators, a fact dated before
  the genesis voted on or stored, and the jet's cut moving back. The session's cut ratchet has no
  test of its own: with the rules above the cut is already monotone (`CutMonotone`), so removing it changes
  no outcome. For guests: the fold ignoring the limits, counting in arrival order, a
  checkpoint without the counts, a write past the limit sent or lost, one written again twice, and one written
  again while its first entry could still count.
