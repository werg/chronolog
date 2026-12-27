# Sovereign domains: per-domain ordering, finality, privacy and authority, declared in the log

The log states, in its own authority domain, how each domain is ordered, what makes it final, who
may write, which interpreters and proof verifiers it trusts, and what each domain exposes. On-log
governance can rotate each of these at a cut. Native code may only *speed up* a pinned program it is
proven equivalent to (a jet). It never adds a second semantics.

## Principles

1. **One mechanism per concern.** Each concern has one declaration (an authority relation), one
   evaluation path (a pinned program, possibly jetted) and one answer (`factStatus`, `whenFinal`,
   `queryFinal` and `AcceptancePolicy` all read the same decision).
2. **Declared in the log, rotatable at a cut.** The genesis only seeds the first values. Changes are
   authority facts, and they take effect for evidence about times after the authority domain's
   final cut that includes them (see [Rotation](#7-governance-rotation)).
3. **Evidence producers are untrusted.** Malachite committees, sequencers, signers, provers
   and the log service produce bytes. The log verifies them deterministically. Nobody is believed
   because of who they are; only signatures and checks the log's own programs perform count.
4. **No waits, no per-write cost.** Writes apply locally at once. Verifiers run per evidence item or
   cut evaluation, never per write. Programs load lazily and only for the domains that bind them.
5. **The runtime keeps the invariants no program may break:**
   - the final cut never moves back;
   - a refused fact stays refused;
   - an accepted fact stays accepted;
   - each verifier call is fuel-bounded, memory-bounded and evidence-size-capped;
   - a verifier decides only about facts the replica holds.

## 1. The domain declaration

A domain is the root of the log, `/`, or a topic that has an order or readers of its own, with all topics below it down to the next one that has ([topics as a tree](TOPIC_TREE.md#which-domain-a-name-is-in)).
It goes by the name of that topic. Nobody writes down which topics it has: their names say it. The genesis has the first settings, by topic:

```ts
type Settings = Readonly<Record<string, TopicSettings>>   // '/' is always there, with an order; 'authority' has only an order

interface TopicSettings {
  readonly order?: VerifierBinding                      // §3: also says how the domain is ordered (§2)
  readonly readers?: 'public' | { readonly group: string }   // §6
  readonly authorTime?: 'shown' | 'sealed'              // §6
  readonly limits?: { readonly fuel?: number; readonly guests?: Partial<GuestLimits> }   // the most one command may use, and what guests may write
  readonly allows?: readonly string[]                   // §4: the registry names it may use (the root's default: every standard name)
  readonly rulesMs?: number                             // §2: how old the rules can be that a batch goes by (default: the order's windowMs)
}
```

What a topic leaves out is that of the nearest name above it with settings, also when that one changes later. **`limits` and `allows` only get tighter on the way down:** a topic that asks for more than it has above it is refused
(`SETTINGS_WIDER`), and if there is less above later, less counts below at once, whatever the topic said itself. Each device works out a `DomainRecord` from this (`domain`, `finality`, `privacy`, `limits`, `uses`, `rulesMs`), which is written down nowhere.

**One public domain opens the log's rights to everybody**: who is on it, in which groups, under what names. They stay
with the log's readers only where every domain is private ([authority model](AUTHORITY_MODEL.md) §11). So something
public and something private go in one log only if everybody may see who takes part in it.

These authority relations change it, each needing `govern` (docs/AUTHORITY_MODEL.md §2.3) and each sealable
(like `bind`) so a log can freeze a choice for good:

| Relation | Sets | Seal action |
| --- | --- | --- |
| `settings` | `{ topic, order?, readers?, authorTime?, limits?, allows?, rulesMs? }` | `settings.order` (with `rulesMs`), `settings.readers` (with `authorTime`), `settings.limits`, `settings.allows` |
| `registry_entry` | `{ registry: 'interpreter' \| 'proof' \| 'finality' \| 'rules' \| 'hook', name, ref, profile, body? }` | `registry:<name>` |
| `authority_rules` | `{ rules: cas ref, source?, hooks? }` (§5) | `authority_rules` |

`settings` names a topic that begins a domain, and what it leaves out stays as it is. For another name it begins one ([topics as a tree](TOPIC_TREE.md#domains-that-begin-later)), and then has to come to an order or readers. For a name like `game/*` it
says what each domain that begins right below goes on from, and `{ topic: 'game/7' }` alone, from whoever may introduce that topic, then begins one. `null` for `rulesMs`, `limits.fuel` or `limits.guests` takes back what the topic said itself, so that what is above counts again. It is one statement, but no one
right: what needs more voices, waits or is sealed is each part by its name ([authority model](AUTHORITY_MODEL.md) §2.9), and a statement that names two has to meet both. A seal on a part of a domain's settings keeps what holds there, also
where it came from a topic above: that one can still change, and it no longer reaches the sealed domain. Only less fuel, tighter guest limits or fewer names than a sealed domain below has are refused above it. `authority` takes an `order` and nothing else.

**Who orders a domain is changed by none of these**, only by a step of the log's signers
([authority model](AUTHORITY_MODEL.md) §2.11): `{ orders: { <topic>: <its whole new finality> } }`, which reaches the domains below that say nothing themselves. `settings`
changes everything else about it: times, the state's format, the verifier's version, and who closes a domain in
authored order. If its `order` names other keys that order, or gives a domain an order or takes it away, it is refused (`SIGNERS_BY_STEP`).
Where `settings.order` is sealed, no step changes the domain's either.

The genesis keeps only what must exist before the first authority fact:
- the creator;
- the initial `settings`, the order of the authority domain among them;
- the initial authority rule set (§5, a CAS ref).

## 2. Ordering lanes

A domain has one of two lanes, and its finality says which: a policy whose keys certify batches makes it
`settled-sequence`, any other `authored-order`.

### `authored-order`

The domain folds in `(authorTime, factId)`. Finality is a final cut `F` in author time: every fact
with `t <= F` is decided (accepted or refused as `late`), and the fold of that prefix never changes.
Above `F` the fold is provisional and eventually consistent. The voting
windows bound how far back a fact can arrive.

### `settled-sequence`

Implemented; a domain takes this lane by its finality policy (`sequencerPolicy`, `bftPolicy` or
`crashQuorumPolicy`). `authored-order` stays the default, and a log that names no such policy keeps
no record of the lane and loads no driver.

Order is decided by evidence: certified batches of fact ids. The settled prefix is the batches at
heights `1..H`, one after the other, in the certificates' order and not by author time.

```ts
interface SequenceBatch { height; prev; step; atMs; authorityMs; programs; ids; stateBefore? }   // height from 1; prev: the batch before, or the domain's genesis head
interface SequenceCertificate { v: 1; logId; domain; batch; proof }  // proof: the signatures the domain's policy asks for
```

- **No rewinds below `H`.** A certificate only extends the chain. The runtime refuses a decision that
  would reorder, drop or repeat anything at or below `H`, whatever the verifier says (invariant 5).
- **Local writes apply at once.** A device folds what no batch settled yet as a speculative tail on
  top of the settled base, in authored order. When a batch settles in another order than the device
  showed, the change comes back as an ordinary revision (`onChange`, `LogRevision`).
- **What a batch settles.** Its ids in order, less those settled before, those dated before the
  floor, and those dated after the batch itself, `atMs` (which stay pending). The floor is the highest
  `atMs - windowMs` of the chain's batches.
- **Time goes up.** A batch is dated later than the one before it, by the verifier's rule, so a time
  names at most one height. A producer waits for its clock to pass the last batch's time, and at least
  `intervalMs` after it. A certificate dated more than `maxFutureSkewMs` ahead of a replica's clock is
  held until due. In a `bft-qc` committee nobody votes for a batch dated more than `maxLeadMs` (1 s
  by default) ahead of its own clock ([a wrong date](CONSENSUS_ENGINES.md#dates-that-are-ahead)).
- **Before the first batch.** The state the programs start with is final at height 0 as soon as the
  authority is final past their bindings. Nobody signs anything for it. `queryFinal` answers with that
  state and `cut.sequence: { height: 0, head }`, `head` the domain's genesis head, and
  `finality(domain).sequence.atMs` is the time the domain's topics last got a program or an initial state, the
  same on every device. The first batch is dated after that time and folds under an authority cut at or past
  it; no honest member votes for another. Height 0 is the last one only as far as the device knows: it asks its
  service first, and has no final state while it knows of a batch it cannot settle yet.
- **A quiet domain's time stands still.** Nobody orders batches by the clock. A write that never got in is
  settled by sending it again: the orderer takes it in, or dates one batch past its window and it is refused.
  That one batch ends every write from before it, so later ones from as long ago bring no other.
- **Refusal.** A fact dated before the floor and not settled is refused (`late`), whether a batch
  names it or not. A fact a batch leaves out is otherwise still pending.
- **Two times.** `authorityMs` says up to where the batch goes by the authority: as far as that is final where the batch is made, also
  past the batch's own time, and it never goes back. `atMs` is the batch's own time. Every entry in it is judged by the programs, rights and
  keys as of `authorityMs`. Whether one of these rights had run out by the clock goes by the date of the entry: who wrote in time gets in, even
  if the batch comes later. So somebody whose right ran out can still date an entry back, by `windowMs` at most. A program is told `atMs` as the time, and a guest's entries are counted by it.
- **An entry waits for no vote on the authority.** The orderer names what it holds, whatever the authority has
  closed meanwhile. Only a batch that names entries may be no more than `rulesMs` past its `authorityMs`; every device checks
  that by the header. So nobody orders by rights from long ago, and a log whose authority nobody closes any more
  comes to a stop after that time. The authority's voters don't close it for each entry of such a domain, only for those dated more than half of `rulesMs`
  after the last time they closed, at the latest `intervalMs` after them (by default ten seconds, and ten minutes for `rulesMs`). So while entries keep
  coming nobody waits for that. After a pause longer than `rulesMs` whoever orders asks for it, and the first entry waits for one vote.
- **`rulesMs` is a setting of its own,** so a domain that has to outlive the rules can be given days without letting late entries in for as long. A removal may then reach it that much later. It can also be shorter than the window. It goes with who
  orders: one binding of the domain has one `rulesMs`, and a change of it begins a new one.
- **A removal counts from its place in the order.** So does every other change that takes a right. Once a batch has the removal under its
  `authorityMs`, nothing of that device gets in any more, whenever it says it wrote it. That goes for what it wrote honestly just before, too:
  what is in no batch yet is refused, and the author hears why.
- **What a removed device can still get in: nothing**, once those who order have the removal as final, which takes them about a second
  while they are connected, as in a domain that voters close. Each of their batches goes by all they have as final, however old an entry says it is and however
  long the domain was quiet. They make one that goes by the removal at once, also when no entry is
  waiting, and from there on every device refuses what the removed one brings, however few have heard of the removal. What got in before stays.
  A service judges what it is given by its author's rights at the entry's date, so it may refuse one that whoever orders had taken by then. The
  batch decides: a device keeps what a batch names and gives it again, and a service takes it once it has the batch, whoever brings it.
  Where so many of a committee are cut off from the authority that the others can't make a batch without them, or a sole orderer is, it ends
  with the batches dated `rulesMs` after the removal (by default the window of the order, ten minutes), since none with entries goes by an older authority. A
  domain that voters close has no such limit: what a removed device dates before its removal counts there until its voters hear of that.
- **The orderer waits for a change that is on its way**, whatever the dates of the entries, if one in the next batch would come out otherwise by it: its
  author loses or changes a right, or the domain gets another program, key or orderer. A name, or somebody who joins, holds
  nobody up. It asks the authority's voters for that change at once and waits until it is final or refused, at most as long as they
  take without being asked (`intervalMs` and twice `quietMs`), and never longer than half the domain's window. Then the batch goes without it. No height waits longer than that in all, and
  the changes of one author hold a domain up for no longer than that in each window. So nobody who may propose changes can stop a log.
- **In a committee nobody votes for a batch that leaves out a final change it knows of**, whatever time the batch gives itself, if an entry in it would come out
  otherwise. That is so if its author's rights, the program or the keys changed, and also if its program could see the change, such as a new member or
  role. A name or a new closing decides nothing, and a program with lists of its own of who may do what sees none of it. One orderer who keeps quiet
  about a removal finds no votes, and the next one names it. A member stops asking for
  that once more than two thirds were for a batch in one round: some of them hold to it then, and the height
  could not end otherwise. The members of a `crash-quorum` don't lie, so only its leader looks at this, when it proposes.
- **An entry whose author is not let in yet,** or whose topic runs no program yet, as far as `authorityMs`, stays out of the batch and stays open, as long as
  the change that it needs is on its way. The orderer asks the authority's voters for that change at once: a new log is
  written to right after its members and programs came. The entry holds nobody up, and it is late like any other once its window has passed.
- **A right that was given later doesn't reach back.** An entry dated before its author had the right stays out, and is refused once its window
  has passed. It holds nobody up. The orderer leaves it out, and in a committee nobody votes for a batch that names it. Whoever only reads a batch doesn't check
  that, since a device that began at a checkpoint may not know the rights of before; an orderer who takes one in gives its author nothing but an
  earlier date. An honest device never writes such an entry: it dates what it writes after every change of the authority it knows.
- **One authority for a whole batch.** A program changes between two batches and never
  inside one. `programs` names what ran: the root of the domain's topics with the program each is
  bound to at that cut. A member that finds another root there refuses the batch.
- **Every batch names the log's last step.** A step changes who signs or orders in the log. `step` is
  `{ number, hash }`: how many there were, and the hash over the last one and all before it. Before the
  first step they are 0 and 32 zero bytes. A header under another step than the binding's settles nothing there. If the
  reader knows no such step, the facts that made it are missing here (`waiting: { kind: 'step', step }`). From
  `checkSequenceHeader` it is an error of its own (`SEQUENCE_STEP_OTHER`). A forged one costs nothing,
  because the chain goes on meanwhile.
- **The hash tells steps apart, the number does not.** Two steps can follow the same one, and both can keep
  the orderer. If it goes over from one to the other, it makes a batch of the same height under each,
  and that is no contradiction. A device that goes over can also come from a longer chain of steps, so a lower
  number is no sign of an earlier step.
- **Facts first.** A replica that lacks a fact a batch names waits for it and does not decide without
  it. `finality(domain).sequence.waiting` says what the chain waits for: a certificate, the authority
  domain, named facts, a verifier program, a conflict, a step that goes on from further back, a step it was not
  told of, the group's key, or the application's state (below).
- **Two batches for one height** that both verify are a conflict. The replica keeps what it settled
  and stops there. The next step ends it, with another key.
- **Every step needs a first batch**, also one that keeps the orderer. Its `prev` says which batch it goes on
  from. Once a replica holds a step as final, nothing made under an earlier one settles there, but for the
  batches that lead to that first one. Whoever orders from then on goes on from the newest batch it was shown.
  If it names two batches to go on from, that is a conflict too, at whatever heights they are.
- **A replica that settled more than the first batch goes on from goes back to it**, by itself, over nothing it
  has held for longer than the log's waiting time (`waitMs`, 7 days by default). For that it waits for its person
  (`waiting: { kind: 'back', height }`). See "Going back" below.
- **After a step the later chain may be the shorter one.** So a service and a peer say where their chain ends by
  height and digest (`CertificatePage.tip`), under the log's last step once there is a batch of it. Whoever does
  not know that batch asks from further down, twice as deep each time, until the two chains meet. A service keeps two
  batches of each step at one height, so nobody can fill a height up before the next orderer's batch comes.
  When it is given batches, it says which one below them it lacks (`putCertificates`, `lacks`). It also says which entries they name
  that it doesn't hold (`wants`, with `certificatesAfter` too), and whoever has one gives it.
- **An orderer that a step names in place of another gathers first.** For ten minutes (`gatherMs`) it takes what
  others hold, then reads the service's batches once more, and goes on from the newest one it was shown. What it
  holds of batches that fell away it enters first and by itself, in its old order. So a removal or a freeze is back
  before anybody can use the gap. No replica can check any of this. An orderer that the step keeps waits for nothing.
- **Batch atomicity is per fact.** A batch is an order, not a transaction. Reducers see facts one at
  a time. A multi-resource transaction is *one fact* with several parts, which every lane folds
  all-or-nothing.

#### Going back

What was final can fall away after a step, if the new orderer goes on from before it. That happens when the last
orderer was lost with its newest batches, or a stolen key split the chain.

- **The waiting time runs only while the device is in touch** with anybody, the service included (`ContactClock`). The
  time between two contacts counts, but at most a seventh of the waiting time. What a contact brings is judged before
  its time is added. So a phone that was off for a month follows by itself, and one that is opened once a week does so
  for seven weeks.
- **Nothing falls away silently.** `givenUp(domain)` lists each entry that did: since when it was final here, and what has
  become of it. It stays on the list until `acknowledgeGivenUp`. `onGivenUp` tells at once.
- **The entries stay and are open again.** Mostly they get the same outcome. The device looks after its own: one that comes
  too late now is written again under the same request, and `again` names the new one. One that is refused is among the
  `refusals()`.
- **`ordererToFollow(domain)` is the question for the person**, with the entries that are missing on the other chain.
  `followOrderer(domain)` is their yes. Until then everything stays readable, and nothing new turns final here.
  `settledFor` says for how much longer in touch an entry could still fall away without that question.
- **From before the checkpoint a device started at**, it reads the domain again from its start. It has held the
  checkpoint since it installed it, or since the oldest batch it replaced. The question then can't name every entry
  (`earlier`). It never starts from that checkpoint again. A service keeps the bodies of an ordered domain
  for the waiting time at least, whatever its retention says. If they are gone all the same, the device starts from
  the next checkpoint of the chain that counts.

#### The application's state in a batch

A batch can carry a root over the application's state. `stateBefore` is
`{ format, root, key, authority }`. `format` is a name for the kind of root, and `root` its 32 bytes. The
committee's signature covers all of it, so one header proves that state to whoever checks it, for example
another log's ledger. Chronolog does not know what the bytes of `root` mean. `authority` is the root of the
[state tree](STATE_TREE.md) of the authority's registers at `authorityMs`, which every member computes for itself.

**Which state.** The batch at height `h` carries the state at height `h - 1`: everything the batches
below it settled, and nothing it settles itself. At height 1 that is the state with nothing settled.
The state after height `h` is in the batch at `h + 1`.

**The policy requires it.** A domain asks for a root by naming its format in the sequence policy, for
example `stateBefore: 'accounts/smt/v1'` (1 to 32 of `a-z 0-9 . _ / -`, the first a letter or digit).
Under such a policy the verifier refuses a batch without a root or with one in another format,
whoever signed it. Under any other policy it refuses a batch with one. A new kind of root is a new
name, and a domain changes to it with a new policy (§7).

**Which key.** `key` is the number (epoch) of the group key that what this batch writes is written under: 0 in a
public domain, never 0 in a private one. The number only goes up while the domain keeps its group.
- A member checks a new key against the commitment in the log *before it votes* for the first batch that names
  its number. Without the key it does not vote. That says nothing about the batch: it follows the others, and
  votes again when the key arrives.
- A device names a new number only once it has held the key for a minute. If the committee does not settle that
  batch, it goes on under the old key and tries the new one after a minute, then two, up to an hour. So a
  key that was sealed to nobody, or to too few, does not stop the domain.
- Where no batch named a state before, the whole state is written under the key the first one names.

Two guarantees hold for every domain with such a policy:

1. **A log that goes quiet names its last state.** After the last batch with facts, the members
   certify one more batch without facts, which carries the state those facts led to. The same happens
   when a new policy asks for another format and nobody writes, and when the authority changed. It waits until
   `quietMs` (1 s by default) after the last batch, so a busy domain makes none. It takes what any batch takes: a
   quorum of members that know their state. The exception is a domain that leaves this lane: the
   batch that ends the lane can carry facts, and none follows it.
2. **A batch without facts leaves the root as it is.** If the batch at `h` has no facts, the batch at
   `h + 1` carries the same root, unless the format changed. So the root in a header with `count` 0 is
   also the state after that batch. Every member that holds the batch at `h` checks this before it
   signs. The verifier does not: like the root itself, it rests on the committee.

A device that certifies the domain supplies the root:

```ts
const app = session.attachAppState('ledger', async (at, format) => {   // at: { height, head, stateKey }
  if (at.height === 0) return EMPTY_STATE_ROOT
  const r = await session.queryFinal('ledger/accounts', { root: true })
  return r.kind === 'final' && r.cut.sequence?.head === at.head ? r.value : null
})
```

It is asked for the state after each settled height, once the final fold got there, and not again
over a batch without facts. Until it answers, the device neither proposes nor votes, and `waiting` is
`{ kind: 'app-state' }` (with `error`, if it threw). Call `app.again()` when an earlier `null` would be
an answer now. The root must be a function of the final state alone and must not depend on how the
device got there (a restart, a checkpoint). A device that answers something else than before over a
batch without facts gets `APP_STATE_CHANGED` and certifies nothing. In a private domain the root is made with the
group key `at.stateKey` names. Do not pair `finality(domain)`
with `finalCommands(domain)` elsewhere to compute the root: the chain moves before the fold does.

Replicas that certify nothing supply nothing and do not compare the root.

**No fact is withdrawn from an order.** A withdrawn fact would leave the settled state as well, so the
roots and batches signed before and after would belong to different states of the same facts. The
authority therefore refuses `withdraw` (`AUTHORITY_WITHDRAW_ORDERED`) in a domain that is, or ever was,
on this lane. What was withdrawn before the domain had an order stays withdrawn. Instead, undo a fact's
effect with a new fact, as a ledger books a payment back, `ban` its author to stop more, and `hide` its
content if nobody should get it any more ([bans and withdrawal](FINALITY.md#bans-and-withdrawal)).

One thing does not combine with this lane. Branches and forks of such a domain are refused
(`BRANCH_LANE_UNSUPPORTED`), because a fork base names a cut in author time.

`compareAuthored` stays the order of the tail on both lanes.

## 3. Finality verifiers

### Interface

A finality verifier is a pinned CAS program: wasm, metered and deterministic, run in the same
sandbox profile as reducers (no floats, no host imports beyond the read-only CAS getter, fuel and
memory limits). It has one entry point with an incremental state, so that work is per evidence item:

```
verifyFinality(verifierState, evidence, proposal) -> { verifierState', decision }
```

- `verifierState`: the verifier's own accumulated state for the domain, as a CAS-rooted value; for
  example, each voter's chain of votes, a QC chain, an open challenge set. The runtime stores it
  per domain and caches it. It is part of what a checkpoint records.
- `evidence`: one item, capped in bytes, typed by the verifier itself. Examples: a vote,
  a certified batch (`SequenceCertificate`), a fraud proof, an external
  Merkle inclusion against a committed root, a zk validity receipt. The registry (§4) supplies proof
  verifiers that a finality verifier may call.
- `proposal`: what the runtime asks it to decide, drawn from held facts only:
  - `authored-order`: the held facts' `(id, shownTime | null)` above the current cut, and the
    signer or committee context the authority domain fixes at those times (its segments);
  - `settled-sequence`: the held facts of the batch at height `H + 1`, and those it leaves out that its
    window would refuse.
- `decision`:
  - `authored-order`: `{ finalThroughMs, accepted: ids, refused: ids }`;
  - `settled-sequence`: the chain after the batch (`{ height, head, atMs, authorityMs, floorMs }`) with
    `order: ids` and `refused: ids`.

The runtime applies a decision only if it keeps every invariant in Principle 5:
- the cut is monotone;
- no decided fact changes;
- decisions name only held facts;
- the call stayed within fuel and evidence caps.

A violating decision is dropped and reported (`FINALITY_VERIFIER_VIOLATION`). It never reaches state.
A verifier that runs out of fuel decides nothing for that item. The domain simply does not advance
on that evidence.

### Standard verifiers

The standard verifier programs are compiled from one
Rust crate (`rust/core/finality-verifiers`) with the pinned toolchain and recorded in a manifest of
source and artifact hashes (`node tools/build-finality-verifiers.mjs --check`/`--update`), like `nanoda-lean4.wasm`.
They are built on **Linux on x64** (GitHub's `ubuntu-latest`, say): there everybody gets the same bytes, in any folder. On an ARM machine the
same functions come out in another order, because Cargo puts the kind of machine into the names of some crates. `--check` says so there, and
then only compares the committed files with each other. The state tree's modules (`tools/build-tree-wasm.mjs`) are built there too.

| Program | For | Evidence |
| --- | --- | --- |
| `chronolog/finality/none` | a domain nothing makes final | none |
| `chronolog/finality/anchor-quorum` | notary, owners/admins, committee, weighted committee (`decideVotes`) | votes; signer sets and their weights come from the authority context |
| `bft-qc` | Malachite committees | a certified batch: precommits of more than two thirds of the weight, all in one round |
| `crash-quorum` | Raft committees (one organization's servers) | a certified batch: signed commits of a majority of the named nodes |
| `sequencer` | a single sequencer | a certified batch: its signature |

The three `settled-sequence` verifiers are one program, `chronolog/finality/sequence`, under three
registry entries whose profile names the kind (`finality-verifier-v1/sequence/<kind>`). A genesis
seeds an entry only when one of its domains binds it (`SEQUENCE_REGISTRY`). There is no jet for it.

#### What the members sign

The members sign the digest of a batch's header. The header is 161 bytes, or 261 with the
root of the application's state, however many facts the batch names. Numbers are little-endian:

| Bytes | Field |
| --- | --- |
| 8 | `height`, u64 |
| 32 | `prev`, the digest of the batch before (`sequenceGenesisHead` at height 1) |
| 4 | `step.number`, u32 |
| 32 | `step.hash` |
| 8 | `atMs`, i64 |
| 8 | `authorityMs`, i64 |
| 32 | `programs`, the root of the domain's topics with the program each is bound to |
| 4 | `count`, u32: how many ids, at most 4,096 |
| 32 | `ids`, the root of their list in the [state tree](STATE_TREE.md), each a byte string of 32 |
| 1 | 1 if a state root follows, else 0 |
| 32 or 0 | `stateBefore.format`: its characters, then zeros |
| 32 or 0 | `stateBefore.root`: the state at `height - 1`, before this batch |
| 4 or 0 | `stateBefore.key`, u32 |
| 32 or 0 | `stateBefore.authority`: the authority's state at `authorityMs` |

```
digest     = SHA-256("chronolog/sequence-header/v2" ‖ sequenceId ‖ header)
sequenceId = SHA-256("chronolog/sequence/v1" ‖ CBOR([logId, domain]))
```

A sequencer signs the digest. A committee's members sign it with their committee's id, which covers
the kind, log, domain, the step's hash, members with weights, and the position the binding is in force from.

`checkSequenceHeader({ logId, domain, policy, epoch, step, header, proof })` checks a certificate from its
header with the pinned verifier. It needs neither the ids nor the chain below. The caller must know
that `policy` was in force at that height under `step`, and that the height follows a chain it trusts. Whoever has
the ids checks them with `headerNamesIds(header, ids)`. A header alone cannot show that the ids are
distinct: a full replica checks that and refuses a batch with a duplicate. `proveBatchId(ids, index)`
shows one id of a batch in at most about 0.5 KB, and `batchIdAt(header, index, proof)` reads it.
The verifier does not judge `programs`, `stateBefore.authority` and the order of the key numbers: like the
state's root, they rest on the committee, whose members check them before they sign.

`test/fixtures/sequence/headers.json` holds vectors from a separate implementation (`headers.py`).

#### The key that orders

The keys a sequence policy names sign batches and committee votes, and nothing else. Such a key is no
device of the log, holds no role and belongs to no account. Whoever steals one can order, leave out,
fork, and date batches a little early, but writes for nobody and changes no rights. And it is replaced
without touching anybody's device.

- A session that orders gets it beside its identity: `new LogSession({ identity, orderingKey, … })`,
  and likewise `LogApplicationSession.open`. Make one with `createLogIdentity()`. `identity` signs
  everything else: writes and votes. It also reads, so in a private domain it
  must hold the group's key.
- `ORDERING_KEY_IN_USE` refuses a genesis or an authority fact that would mix the two: a policy that names
  a device of the log (also a removed one), a key with a role or in a group, a trusted issuer, or a key
  that makes a domain in authored order final. It also refuses to admit a key that orders or has ordered,
  to give it a role, or to remove it as a device: replace it in the policy instead.
- It protects against a stolen key, not against a stolen machine: there both keys are gone, and the
  device has to be removed too.

`DEFAULT_SETTLEMENT` becomes `anchor-quorum` with owners and admins, a majority, and the same
windows. `notaryPolicy`, `sharedPolicy` and `committeePolicy` stay as *constructors* of verifier bindings, so the
app-facing API keeps its shape.

### `bft-qc` or `crash-quorum`

Both order batches for the `settled-sequence` lane from a small named committee, and both producers
run from the same reactor wasm (`protocols/`, Malachite and raft-rs), loaded lazily only on member
devices. No extra bundle is added.

| | `bft-qc` (Malachite) | `crash-quorum` (Raft) |
| --- | --- | --- |
| Nodes for `f` faults | `3f + 1` | `2f + 1` |
| Rounds to commit | propose, prevote, precommit | one fewer: append, then commit on a majority ack |
| Safety holds if | at most `f` nodes are Byzantine | no node lies; nodes may only crash |
| Misbehaviour | two conflicting precommits from one node prove equivocation | two conflicting signed commits `(H, digest)` from one node prove misbehaviour, recorded as evidence like two votes after the same one |

`crash-quorum` suits a domain run by a few servers of one organization, where a Byzantine fault is
out of scope but crash tolerance and a cheaper round matter. `bft-qc` suits mutually distrusting
operators. Raft's read path (ReadIndex) is not used, because reads come from the log. Each node
signs the batches it commits, so a Raft commit is verifiable evidence.

### Jets

Every fast path goes through the kernel `JetRegistry` (`packages/kernel/src/contracts.ts`,
`chronolog-jet-manifest/v1`). There is no second mechanism. A jet is registered under
`(programHash, profileId)` of the standard verifier program it accelerates:
- `decideVotes` is the `anchor-quorum` verifier's jet, with a `host-js` abi;
- weighted and `bft-qc` signature-batch jets register the same way, if they are needed.

The runtime asks the registry by the binding's program hash. An unregistered or quarantined
program always runs in the sandbox. Equivalence is shown two ways:
- a differential property test over random vote chains, held-fact sets, segments and late
  injections (pinned program against jet, decision for decision);
- in production, the registry's deterministic audit sampling (`auditSampleRate`), which runs the
  pinned program beside the jet and quarantines a jet on divergence (`jetDiagnostics`).

The authority fold runs the incremental Datalog engine with no jet: a Rust jet was slower on
every incremental case ([measured](AUTHORITY_MODEL.md#10-performance)).

### Malachite and Raft

Raft runs exactly like the Malachite driver below, for domains bound to `crash-quorum`, each node signing its commits.

The `LogSession` committee driver runs the step machine over the session's `signing`
journal, and the WASI transport, lazily imported only for domains whose binding is `bft-qc` *and*
whose local device is a committee member. It produces batch certificates as ordinary evidence and
publishes them as it does votes. Every replica, members included, accepts them only through
the `bft-qc` verifier. [Consensus engines](CONSENSUS_ENGINES.md#the-drivers) describes both drivers.

A sequencer needs no driver: a session whose `orderingKey` is the sequencer's and that holds the
domain's facts signs the batches itself (`publishBatches`). Two devices must not share that key, as
with a voter's.

Give such a session a journal of what its `orderingKey` signed (`signing`, a `ProtocolStepJournal`
opened for the log and that key). Every batch is written there before anyone sees it. After a crash the same
bytes are given again, never a second batch at that height. Before the session signs, it compares the
journal with the log. If the log holds something else by this key, or more than the journal knows,
the key is in use elsewhere, or the journal is gone or an old copy: `publishBatches` throws, and that key
signs nothing new any more. A step then names a new one. A journal can't notice a copy that hears of
nobody, so a sequencer started from a backup has to read the log from others first. The same journal holds the key's votes in committees
([what the operator must keep](CONSENSUS_ENGINES.md#what-the-operator-must-keep)).
Whoever replaces a sequencer names a new key, and that key starts with a new journal. If a policy
names the same key again at an earlier height, the session signs nothing there.

### One finality answer

`factStatus`, `whenFinal`, `queryFinal`, `op.finalized()`, `LogEvent.final`, read evidence
(`view.evidenceForDomain()`, `view.isSettled()`) and `AcceptancePolicy` all read the runtime's
per-domain decision record (cut, decided ids, verifier binding and state root). The evidence
framework's "finality" source is a claim *about that record*. It is not re-derived.

## 4. Registries declared in the log

Two registries live in the authority domain as `registry_entry` facts: `name -> { ref, profile }`.
- **Interpreter registry.** Program runtimes a binding may name: QuickJS (the default), `crl-interpreter.wasm`
  (from `crates/crl-interpreter`), batch programs and any later one. A topic's `bind` or `rebind` names an
  interpreter by registry name (default `quickjs`), which its domain must list. The fold resolves
  the name at the fact's position and pins the binding to that ref (`BindRegister.interpreter`,
  `interpreterRef`), so a later rotation of the entry moves no binding. The ref is part of the
  program hash (`bindingProgramHash`, `chronolog/bind/v3`): changing only the interpreter is a
  program change, which takes a `rebind` and moves the revision. The identical-`bind` and no-op
  `rebind` checks compare the hash under the resolved ref. A bind of a bound topic is refused as
  existing (`AUTHORITY_BIND_EXISTS`), and a stale rebind as stale (`AUTHORITY_REBIND_STALE`), before
  the interpreter name is checked. Batch programs have an interpreter of their own, which every client embeds
  (`BATCH_INTERPRETER_REF`, profile `batch-program/v1`, [Batch programs](BATCH_PROGRAMS.md)). All others are
  [interpreters of JavaScript reducers](#interpreters-of-javascript-reducers), which a log can carry.
- **Proof-verifier registry.** Pinned proof verifiers by profile. The pinned verifier of process proofs
  (`WASM_NATIVE_CHECKER_CAS_REF`) is the first entry, and the Lean/nanoda checker is another.
  Finality verifiers (zk validity, fraud proofs) and process proofs call a verifier only through the registry.

The registries are keyed by name, and each entry keeps its kind (`interpreter`, `proof`,
`finality`, `rules`, `hook`) for the log's whole life. The genesis seeds every log's registry with
the standard entries (`STANDARD_REGISTRY` in `program-registry.ts`) and its interpreter, at the genesis position and in
the committed registers like any other entry:
- `anchor-quorum` (finality);
- `wasm-native` (proof, `WASM_NATIVE_CHECKER_CAS_REF`);
- `lean-kernel` (proof, the nanoda checker's `NANODA_VERIFIER_REF`);
- `quickjs` (interpreter, the one that the genesis names itself);
- `batch` (interpreter, `BATCH_INTERPRETER_REF`).

There is no implicit fallback: `registryAt(registers, name, position)` answers only what the
registry holds at that position. A `registry_entry` fact rotates an entry for the facts authored
after it.

Every domain has a list of the names it may use (`allows`, from the topic itself or the nearest above that has one), so a replica loads only those programs. `createLog` gives the root every
standard name, ascending (`STANDARD_USES`), and each verifier that a domain of the log starts under. The authority domain has the root's list. A new entry is
unlisted until `settings` of the root lists it. The fold refuses three kinds of name:
- a name the registry lacks, or one of another kind (`REGISTRY_NAME_UNKNOWN`);
- a name the domain does not list (`REGISTRY_NAME_UNLISTED`);
- a list that drops the finality verifier of the domain, or of one below that follows it (`REGISTRY_NAME_UNLISTED`).

A genesis binding must name a standard `finality` entry, because the log's own entries come after
its genesis.

A finality binding names its verifier by registry name. The name resolves where the binding's
segment starts, so a later rotation of the entry never changes an existing segment's program. A
domain moves to the rotated build only by binding again. Evidence produced under the old entry
therefore keeps verifying with the old ref, which stays named in the record of the cut it decided
(§7).

The session takes a verifier's body from one of three places:
- inline in its registry entry;
- this device's CAS;
- every linked peer and the host, asked at once ([program bodies](PAGE_PEERS.md)).

The runtime checks the bytes against the ref before it compiles them. A body that cannot be had,
or does not hash to its ref, is reported as `FINALITY_PROGRAM_UNAVAILABLE`, and that segment
decides nothing. No write waits on it.

### Interpreters of JavaScript reducers

An interpreter is one body, and its ref is the hash of it (profile `reducer-sandbox/v1`): the WebAssembly of QuickJS, with one more custom section, `chronolog.interpreter`. The section holds the name of the host bridge that the build is written for, a line break, and the prelude, which every fresh context runs first. `interpreterBody` (`@chronolog/peer-session/quickjs-interpreter`) makes one from such WebAssembly. `QUICKJS_INTERPRETER_REF` is the one a client was built with, so a change of QuickJS or of the prelude is another interpreter.

**The genesis names one, and the log carries it.** `interpreter` in the genesis is what `quickjs` stands for from the start: the build of the device that made the log. A genesis without it is none. The body gets into the log's content behind everything else: the device that made the log puts it there some seconds after it opened, or the next one with that build that may write and finds it missing. Each device asks the host for it once and notes the answer in its store. Creating a log, opening it and writing never wait for that. Until the body is there, a device with the same build notices nothing, and one with another waits as for a missing module.

**Where it comes from.** If a binding is pinned to the client's own build, nothing is loaded. Any other is taken like every program that the registry names: from its entry, this device's CAS, a linked peer or the host, checked against the ref and kept in the CAS. It is compiled once for all sandboxes of a thread, and the four used last are kept compiled.
- An entry of an interpreter without its body declares the ref as content, so the service takes it only once the log has the body (`CONTENT_UNAVAILABLE`). That goes for the client's own build too, since later clients won't have it. QuickJS is larger than a body in an entry can be (256 KiB).
- While a device can't get it, its fold waits (`missing-content`), as for a module. Nothing is refused.

**Going over to another.** An entry under a name that a log uses already, `quickjs` too, gives the name another build from its place on. A topic keeps the build that it was bound under until it is bound again, and a replay runs each write under the build of its place. A shared branch gets the builds of its topics into its own log. A branch from a past moment runs what comes after it under the latest bindings, as it does for programs, so under the interpreters of these.

**What is checked.** The body has to have the section, the memory, imports and exports of the bridge with their exact types, and nothing else to import. Beside its memory it may keep one mutable global, the stack pointer, and it changes no table and gives up no data segment. So a call can't leave anything to the next one: each begins with the memory written whole, and an instance whose stack pointer moved or whose memory grew is replaced. While such a build runs in grown memory, which it can tell, no memory image and no remembered query stands for running it. It is metered as other WebAssembly is, and has to start: the prelude must answer as the bridge needs it, within 2^30 instructions. A body that fails is refused as `vm:module_rejected`, on every device alike, and so is a call in which the interpreter ends itself (a trap). Fuel is the ticks of QuickJS's interrupt handler, as with the client's own build. A build that runs 2^34 instructions without polling is stopped as a fault of the device, never as an outcome.

**What stays with the device** is the host's side: the functions that the build calls and is called by, JSON views, what a tick costs, the memory that an instance begins with, how the heap is measured (setting the limit collects garbage first), and the stack sizes. Its name is `DEFAULT_RUNTIME_MANIFEST.js` (`quickjs-bridge@1`), and changes with any of them. A device whose bridge has another name than the one an interpreter is written for can't judge that interpreter: it waits (`UNSUPPORTED_REDUCER_RUNTIME`) and goes on once its client has that bridge. The shims of `chronolog:` modules stay with the device as well. A binding names each by its own id (`builtins`). Clock, time zone, environment and files answer the same everywhere to a build that is loaded.

**Runs beside the reducers.** The device host of a machine (`chronolog:derive`, profile `riscv-linux-v1`) runs under the interpreter that its descriptor names (`host.interpreter`), so a claim on it says the same everywhere. A converter of a release line runs under the one of the binding that it converts for.

**The build that clients come with** is `packages/materializer/wasm/quickjs.wasm`: quickjs-ng 0.19.0 with the interface of quickjs-emscripten 0.32.0, with changes of ours. `packages/materializer/quickjs/` is its recipe: `engine.patch` for quickjs-ng (no random numbers from the system, and five faults with closures and scopes), `interface.patch` for quickjs-emscripten, and `build.sh`, which pins the sources and the compiler by commit and gives the same bytes each time (CI builds them again when any of this changes). `quickjs.manifest.json` beside the build has the hashes, which `pnpm check:quickjs` compares.

To put in another:
1. Change the pins or patches, and run `packages/materializer/quickjs/build.sh <work folder> <out folder>` (x86-64 Linux). With `plain` as third argument it builds npm's engine, byte for byte, which checks the recipe itself.
2. `pnpm exec tsx tools/check-quickjs.ts <out folder>/quickjs.wasm 25` prints what a reducer can reach in it and not in the pinned one, where its errors and limits differ, and any of 100,000 random programs that Node runs otherwise.
3. `node tools/pin-quickjs.ts --from <out folder>` copies it here and writes the hashes and `QUICKJS_INTERPRETER_REF`.
4. Run the `quickjs-*.test.ts` files and `pnpm test:quickjs-stack --require-all`. If the engine expects something else of the host, `DEFAULT_RUNTIME_MANIFEST.js` gets a new name.

**Limits.**
- If no device with the build of the genesis comes back before the body is in the log, others can only wait for one.
- A host that can't compile WebAssembly while it runs (Cloudflare Workers) runs only the build it came with.

Seals only accumulate. `registry:<name>` on `authority` freezes an entry, `settings.allows` on a domain its
list, and `settings.order` on a domain its binding.

## 5. Programmable authority

The authority domain keeps its Datalog engine and analyzer, but the rule set becomes data:
- `authority_rules` binds a CAS-pinned rule set; a set other than the standard one carries its
  source inline;
- every page starts under the one standard rule set (`STANDARD_AUTHORITY_RULES`,
  docs/AUTHORITY_MODEL.md §2.6); open, signed-in and invitation-only pages differ in their genesis
  grants, not their rules;
- a log can bind its own rule set, which must pass the same analyzer the standard set passes
  (syntax, safety, stratified negation, bounded recursion, the ingress profile, the runtime input
  arities and the required outputs `subject_cap/4` and `group_closure/3`). A rule set the analyzer
  refuses, or under which no one would govern the page, is refused as a fact. Seals, dominance and
  the creator's ownership are the runtime's to keep, whatever the set derives.

Optional pinned hooks, each a WebAssembly body carried inline in the `authority_rules` fact,
compiled under the pinned float-free profile and metered by instruction count:
- `authorize(registers, fact) -> allow | deny`: runs after the rules allow, never instead of them;
- `post(registersBefore, registersAfter, fact) -> ok | refuse`: post-conditions on authority state.

Running out of instructions, trapping or answering anything but 1 refuses the fact
(`AUTHORITY_HOOK_REFUSED`) on every replica alike.

Hooks can only narrow what the rules allow. The fold of the authority domain itself stays in
TypeScript Datalog on the incremental engine (§3 explains why it has no jet).

The rule set's own rotation is governed by the rules in force at the rotating fact's position. A
log can seal `authority_rules` to freeze its constitution.

## 6. Privacy per domain

`DomainPrivacy` says what a domain exposes, one field per concern:

```ts
interface DomainPrivacy {
  readonly content: 'public' | { readonly group: string }  // a group: sealed under its ML-KEM-768 lockboxes
  readonly authorTime: 'shown' | 'sealed'                   // sealed: sync items carry time 0, entries seal the time
}
```

### What each party sees

| | Host / relays | Signers, sequencer, committee | Readers (key holders) |
| --- | --- | --- | --- |
| Public, time shown | entry, author, time | same | same |
| Group, time shown | sealed entry, author, time | copy, time | what is inside |
| Group, time sealed | sealed entry, pseudonym, no time | copy only (lists `null`) | what is inside, and the time |

### Ordering and finality with hidden times

- **`authored-order`, time sealed.** Blind signers list copies with `null` times.
  Readers decrypt and decide with the real time: a listing counts for the fact's window when its
  vote comes no later in the signer's chain than the one that closed the fact's time. Readers who hold the key all reach the same decision; blind
  replicas cannot decide private facts and do not need to. The backdating window still binds, since
  the author signs the time inside the sealed part and readers check it. The cost is that a blind
  signer cannot refuse a backdated fact by itself; its listing time is the bound.
- **`settled-sequence`.** Who orders a private domain must hold its group's key. Without it a device
  can read no author time and cannot tell a fact from junk, so it orders nothing and its
  `finality(domain).sequence.waiting` is `{ kind: 'key' }`. A genesis cannot refuse this, because it
  does not say who will hold the key. A member that holds the sequencer's key works, also beside public
  domains with other verifiers in the same log. A blind orderer is not supported.
- **What the lane shows of a private domain.** The settings are public: the topic's name, the
  certifying keys, timing and the group's label. A certificate shows the domain, height, `prev`,
  `atMs`, `authorityMs`, the roots of the programs and of the authority, how many facts it orders, their ids, the root of the
  application's state and its key's number if the policy asks for them, and who signed. A header without its ids shows the same, less the ids. Peers send it only to
  holders of the key and a service only to readers it may serve, but the service itself sees it. A
  checkpoint's header is sealed; its claim shows the domain, `throughMs`, the state root and the names of the
  programs and of the first parts of the state. Bindings name the programs in the open anyway, a private one by its sealed copies.
- **Pseudonymous authors.** Voting rights, rate limits and admission checks that need the principal run
  over the pseudonym's registered epoch commitment.

### Changing privacy

A privacy change applies to facts authored after the governance cut. It never applies retroactively:
- **public → group:** future facts are sealed. Past facts stay public; they were already
  disclosed.
- **group → public:** future facts are public. Past facts stay sealed unless someone discloses them
  explicitly (`show`, an export). Nothing is published again by itself.
- **group A → group B, or member removal:** a new epoch (rotation and rewrap). Old epochs
  stay readable to their holders, and the next epoch excludes removed members.
- **time shown → sealed:** future facts only. The time of already-shown facts is public history.
- **sealed → shown:** future facts only.

Whoever reads the rights sees the authority fact that carries the change, so a privacy change is never hidden from them.

## 7. Governance rotation

Every declaration in §§1–6 can rotate. An application domain's declarations
come from the authority domain's final cut:
- A rotation fact at author time `r` in the authority domain takes effect for the domain from
  `from = r + 1` (for `authored-order`), or from the next height after the batch that settles the
  rotation's authority cut (for `settled-sequence`).
- On `settled-sequence` that means: a rotation takes effect after the batch whose `authorityMs`
  includes it. The old binding certifies that last batch, without facts if there are none. So `authorityMs` decides under which binding an entry
  is ordered, and not the date of the entry; the next stretch leaves out what the last one settled. The first batch under a binding has an
  `authorityMs` at or past it, and every device refuses another. After a step it is the
  new orderer's first batch that counts (§2), and nobody waits for the old one. A committee's id covers its members and the position of its
  binding, so votes of one committee mean nothing in the next.
- A change of lane is a step that names the domain's new finality. A log that did not bind the verifier at its
  genesis adds its `registry_entry` and lists it in the root's `allows` first. When a domain leaves its order, the last batch is still its
  orderer's: if that one is lost, a step names another first.
- **Every segment of a finality names the log's last step** (`step`, by number and hash). Each step begins a new segment
  in every domain that has an order, also where the domain's finality stays the same.
- The authority domain has voters and authored order, or somebody who orders it, from the start of the log
  ([ONE_TREE.md](ONE_TREE.md#who-orders-the-rules)). Either way each of its changes counts from one position that all devices know, and that is what lets
  a rotation reach every other domain, whatever their lanes. Batches of the authority name their own time as `authorityMs`, and who judges the next one
  stands in those below it.
- A segment is known only once the authority domain is final through it (`signersKnownThrough`). A domain's cut never passes the authority domain's final cut (`ceiling`). So no
  replica can apply a rotation another replica has not decided yet.
- Evidence about times in a segment is judged by that segment's verifier. A vote listing facts
  on both sides of `from` is split by fact time; each side is judged by its own verifier and state.
- The per-domain decision record lists, for each segment, the verifier ref and its state root. That
  record is what checkpoints and offline verifiers carry.
- The authority domain's own finality is self-determined (`selfDetermined`): a rotation of
  its verifier applies only after every earlier authority fact is final. So the signers it replaces
  accept or refuse the rotation itself, and the new ones decide nothing until that is done. A
  rotation that arrives behind the cut is refused as late, and nothing changes. The old signers must
  stay online until the rotation is final. The new ones should be online when it is made: they refuse
  a write whose window closed before it reached them.
- A replaced signer's votes still count for the times before the rotation. A service therefore
  takes votes from the signers of every binding the domain ever had, and a service whose own key
  was replaced goes on signing: it does not judge whether the replicas refused the rotation as late.

## 8. Offline and checkpoint verifiers

- **Checkpoints (`chronolog-checkpoint/v4`).** In addition to the state, the header records:
  - the decision record at the checkpoint: the cut or height, plus segment refs and verifier state
    roots;
  - for `settled-sequence`, `sequence`: the height and head of the chain, its times and floor, and the
    settled facts dated after the checkpoint's `throughMs`, so none of them folds twice. A checkpoint
    in authored order has no such field.
  A reader starting from a checkpoint resumes the verifier from the recorded state. By default
  owners or admins claim checkpoints, and `checkpoints.trust = 'none'`
  replays.

## 9. Performance and UX budget

| Path | Cost added | Guard |
| --- | --- | --- |
| Local write | none | the verifier is never called per write |
| Receiving a fact | one signature check and the fold | finality is re-evaluated on evidence, debounced |
| Evidence item | one verifier call, fuel-capped; jet when qualified | counter: `finality.verifierCalls`, `finality.fuel`, `finality.jetHits` |
| Cut evaluation | one `decide` over held undecided facts | at most once per evidence batch per domain; counter `finality.evaluations` |
| Program load | once per program per process, lazily, only for bound domains | counter `programs.loads`; test: a domain with no binding loads nothing |
| Bundle | standard verifier wasm and Malachite are lazy chunks | bundle-size check in `pnpm package:all` |

Counter tests assert exact numbers for a reference workload: 1,000 writes and 20 votes
give 0 verifier calls on write, 20 on evidence, and at most 20 evaluations.

No normal path waits for finality. `whenFinal`, `queryFinal`, `factStatus` and `op.finalized()`
stay opt-in.

## 10. Models

- `VerifierFinality.tla`: an abstract verifier is any function from (state, evidence) to a decision.
  The model checks that the runtime's guard keeps the cut from moving back, that refused stays
  refused, and that rotations apply only behind the authority cut, for an adversarial verifier that
  may propose anything.
- `SettledSequence.tla`: one settled history, extended only by certificates the binding in force
  accepts, a shown decision never taken back, only held facts, and nothing dated after
  the batch.
- `OrderedRules.tla`: changes of the rules in batches of whoever orders them. What a branch called final by them stays so, and only
  the signers' step that names the batch to go on from takes a batch back.
- `PrivacyRotation.tla`: a fact's exposure is fixed by the privacy segment at its author time,
  a later change never widens it, and an epoch rotation excludes removed members from later epochs.
- `PageLogCheckpoint.tla`: a checkpoint carries the decision record (verifier state root).

## Open points

- **The state after a batch, sooner.** It is signed with the next batch, so it comes one
  interval and one round later ([which state](#the-applications-state-in-a-batch)). A separate state
  vote could shorten that without a change to the header. Once a member has folded height `h`, it signs
  its committee's id, `h`, the batch's digest, the format and the root after it. A quorum of these
  signatures certifies the state after `h`. No agreement protocol is needed, because the settled order
  already determines the state. A slow member would delay this proof and never the order. It costs
  one more signature per member and height, and a second kind of certificate for the verifier.
