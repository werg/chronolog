# Sovereign domains: per-domain ordering, finality, privacy and authority, declared in the log

Status: design approved, 2026-12-14. Branch `feat/ledger-cr1-cr8`, on Chronolog main `a20f857a`
plus the CR-1 deletion. Sections 1 to 8 are implemented except where they say otherwise; the
`settled-sequence` lane (§2, step 6 of §12) came last.

## Why

Under v2 a log defined its own admission and consensus rules as pinned programs. Main's page logs
(v3) gained a much better core: `LogSession`, `DomainFoldEngine`, authored order and anchor
finality without a notary. But they hard-wired four things the log used to choose for itself:

| Concern | Main today | Where |
| --- | --- | --- |
| Order | Every domain folds in authored order `(authorTime, factId)` | `compareAuthored`, `DomainFoldEngine` |
| Finality | Fixed TypeScript (`decideDomain`) evaluating one of the static genesis policies `none`, notary, owners/admins, committee | `log-anchors.ts`, `DomainLogGenesis.settlement`, `DomainSpec.settlement` |
| Admission | Fixed Datalog engine with two presets (`attestedAdmission`, `openAdmission`) chosen in the genesis | `datalog/presets.ts`, `datalog-authority.ts` |
| Proofs | One hard-coded verifier (`SEQUENCE_VERIFIER_CAS_REF`) | `sequence-proof-artifact.ts`, `log-observations.ts` |
| Privacy | Per-domain content label (public or key group), but metadata hiding (`trustAxes.metadata`) and data-path hardening are log-wide and frozen in the genesis | `DomainSpec.label`, `TrustAxesConfig` |

This design restores self-sovereignty on the v3 architecture without reviving v2. The log states,
in its own authority domain, how each domain is ordered, what makes it final, who may write, which
interpreters and proof verifiers it trusts, and what each domain exposes. On-log governance can
rotate each of these at a cut. Native code may only *speed up* a pinned program it is proven
equivalent to (a jet). It never adds a second semantics.

## Principles

1. **One mechanism per concern.** Each concern has one declaration (an authority relation), one
   evaluation path (a pinned program, possibly jetted) and one answer (`factStatus`, `whenFinal`,
   `queryFinal` and `AcceptancePolicy` all read the same decision).
2. **Declared in the log, rotatable at a cut.** The genesis only seeds the first values. Changes are
   authority facts, and they take effect for evidence about times after the authority domain's
   final cut that includes them (see [Rotation](#7-governance-rotation)).
3. **Evidence producers are untrusted.** Malachite committees, sequencers, anchor signers, provers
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

Today a domain is a `DomainSpec` frozen in the genesis: `{ domain, label, isDefaultDomain, topics,
settlement? }`. It becomes the *initial value* of a domain record that lives in the authority
domain:

```ts
interface DomainRecord {
  readonly domain: string
  readonly topics: readonly string[]
  readonly finality: VerifierBinding         // §3: also says how the domain is ordered (§2)
  readonly privacy: DomainPrivacy            // §6
  readonly uses: readonly string[]           // §4: the registry names the domain uses (default: every standard name)
}
```

New authority relations, each needing `govern` (docs/AUTHORITY_MODEL.md §2.3) and each sealable
(like `bind`) so a log can freeze a choice for good:

| Relation | Sets | Seal action |
| --- | --- | --- |
| `domain_finality` | `{ domain, verifier: VerifierBinding }` | `finality` |
| `domain_privacy` | `{ domain, privacy: DomainPrivacy }` | `privacy` |
| `domain_uses` | `{ domain, uses: registry names }` (§4) | `uses` |
| `registry_entry` | `{ registry: 'interpreter' \| 'proof' \| 'finality' \| 'rules' \| 'hook', name, ref, profile, body? }` | `registry:<name>` |
| `authority_rules` | `{ rules: cas ref, source?, hooks? }` (§5) | `authority_rules` |

**Who orders a domain is changed by none of these**, only by a step of the log's signers
([authority model](AUTHORITY_MODEL.md) §2.11): `{ orders: { <domain>: <its whole new finality> } }`. `domain_finality`
changes everything else about it: times, the state's format, the verifier's version, and who closes a domain in
authored order. If it names other keys that order, or gives a domain an order or takes it away, it is refused (`SIGNERS_BY_STEP`).
Where `finality` is sealed, no step changes the domain's either.

The genesis keeps only what must exist before the first authority fact:
- the creator;
- the initial domain records;
- the initial authority rule set (§5, a CAS ref);
- the authority domain's own finality verifier binding.

`DomainLogGenesis.settlement`, `admissionPreset` and `trustAxes` are removed. Their values become
initial domain records and the initial rule set. This is a breaking change, and it is intended.

## 2. Ordering lanes

A domain has one of two lanes, and its finality says which: a policy whose keys certify batches makes it
`settled-sequence`, any other `authored-order`.

### `authored-order` (today)

The domain folds in `(authorTime, factId)`. Finality is a final cut `F` in author time: every fact
with `t <= F` is decided (accepted or refused as `late`), and the fold of that prefix never changes.
Above `F` the fold is provisional and eventually consistent. This is today's behaviour, bounded by
anchor windows. Nothing changes for existing apps except that the policy is now a verifier binding.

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
  floor, and those dated after `authorityMs` (which stay pending). The floor is the highest
  `atMs - windowMs` of the chain's batches.
- **Time goes up.** A batch is dated later than the one before it, by the verifier's rule, so a time
  names at most one height. A producer waits for its clock to pass the last batch's time, and at least
  `intervalMs` after it. A certificate dated more than `maxFutureSkewMs` ahead of a replica's clock is
  held until due. In a `bft-qc` committee nobody votes for a batch dated more than `maxLeadMs` (1 s
  by default) ahead of its own clock ([a wrong date](CONSENSUS_ENGINES.md#dates-that-are-ahead)).
- **Refusal.** A fact dated before the floor and not settled is refused (`late`), whether a batch
  names it or not. A fact a batch leaves out is otherwise still pending.
- **The authority cut.** `authorityMs` is the authority domain's final cut that the batch folds
  under, and a replica waits for it. So a domain on this lane settles no sooner than the authority
  domain does: with the default slack that is ten minutes, and a log that wants fast batches gives
  its authority domain a short slack, for example `notaryPolicy(key, { slackMs: 1_000, intervalMs: 250 })`.
  A sequencer never closes the window of a timely fact it holds while it waits.
- **One authority for a whole batch.** Settled facts fold under the programs bound at their batch's
  `authorityMs`, not at their own author times. So a program changes between two batches and never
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
  When it is given batches, it says which one below them it lacks (`putCertificates`, `lacks`).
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
  const r = await session.queryFinal('ledger', 'accounts', { root: true })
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

Two things do not combine with this lane yet. Branches and forks of such a domain are refused
(`BRANCH_LANE_UNSUPPORTED`), because a fork base names a cut in author time. The guest limits count
only domains in authored order, because their shared cut is in author time too.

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
  example, an anchor book (signer chains), a QC chain, an open challenge set. The runtime stores it
  per domain and caches it. It is part of what a checkpoint records.
- `evidence`: one item, capped in bytes, typed by the verifier itself. Examples: an anchor statement,
  a certified batch (`SequenceCertificate`), a fraud proof, an external
  Merkle inclusion against a committed root, a zk validity receipt. The registry (§4) supplies proof
  verifiers that a finality verifier may call.
- `proposal`: what the runtime asks it to decide, drawn from held facts only:
  - `authored-order`: the held facts' `(id, shownTime | null)` above the current cut, and the
    signer or committee context the authority domain fixes at those times (today's segments);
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

The built-in policies become standard verifier programs behind the same interface, compiled from one
Rust crate (`rust/finality-verifiers`) with the pinned toolchain and recorded in a manifest of
source and artifact hashes (`--check`/`--update`), like `nanoda-lean4.wasm`:

| Program | Replaces | Evidence |
| --- | --- | --- |
| `chronolog/finality/none` | `'none'` | none (nothing is ever final) |
| `chronolog/finality/anchor-quorum` | notary, owners/admins, committee, weighted committee (`decideDomain`) | anchor statements; signer sets and their weights come from the authority context |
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
  everything else: writes, anchor statements and checkpoints. It also reads, so in a private domain it
  must hold the group's key.
- `ORDERING_KEY_IN_USE` refuses a genesis or an authority fact that would mix the two: a policy that names
  a device of the log (also a removed one), a key with a role or in a group, a trusted issuer, or a key
  that makes a domain in authored order final. It also refuses to admit a key that orders or has ordered,
  to give it a role, or to remove it as a device: replace it in the policy instead. A delegation from another
  log that lists such a key gives it nothing.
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
| Misbehaviour | two conflicting precommits from one node prove equivocation | two conflicting signed commits `(H, digest)` from one node prove misbehaviour, recorded as evidence like anchor equivocations |

`crash-quorum` suits a domain run by a few servers of one organization, where a Byzantine fault is
out of scope but crash tolerance and a cheaper round matter. `bft-qc` suits mutually distrusting
operators. Raft's read path (ReadIndex) is not used, because reads come from the log. Each node
signs the batches it commits, so a Raft commit becomes verifiable evidence; v2's unsigned commits
were not.

### Jets

Every fast path goes through the kernel `JetRegistry` (`packages/kernel/src/contracts.ts`,
`chronolog-jet-manifest/v1`). There is no second mechanism. A jet is registered under
`(programHash, profileId)` of the standard verifier program it accelerates:
- `decideDomain` is the `anchor-quorum` verifier's jet, with a `host-js` abi;
- weighted and `bft-qc` signature-batch jets register the same way, if they are needed.

The runtime asks the registry by the binding's program hash. An unregistered or quarantined
program always runs in the sandbox. Equivalence is shown two ways:
- a differential property test over random statement books, held-fact sets, segments and late
  injections (pinned program against jet, decision for decision);
- in production, the registry's deterministic audit sampling (`auditSampleRate`), which runs the
  pinned program beside the jet and quarantines a jet on divergence (`jetDiagnostics`).

The authority fold runs the incremental Datalog engine with no jet. A measured Rust jet lost to it
on every incremental case (docs/PERFORMANCE.md) and is deleted.

### Malachite and Raft

Malachite and Raft both stay. Raft runs exactly like the Malachite driver below, for domains bound to `crash-quorum`, each node signing its commits.

Malachite stays as agreed. The `LogSession` committee driver runs the step machine, the durable
journal and the WASI transport, lazily imported only for domains whose binding is `bft-qc` *and*
whose local device is a committee member. It produces batch certificates as ordinary evidence and
publishes them like anchor statements. Every replica, members included, accepts them only through
the `bft-qc` verifier. [Consensus engines](CONSENSUS_ENGINES.md#the-drivers) describes both drivers.

A sequencer needs no driver: a session whose `orderingKey` is the sequencer's and that holds the
domain's facts signs the batches itself (`publishBatches`). Two devices must not share that key, as
with anchors.

### One finality answer

`factStatus`, `whenFinal`, `queryFinal`, `op.finalized()`, `LogEvent.final`, read evidence
(`view.evidenceForDomain()`, `view.isSettled()`) and `AcceptancePolicy` all read the runtime's
per-domain decision record (cut, decided ids, verifier binding and state root). The evidence
framework's "finality" source is a claim *about that record*. It is not re-derived.

## 4. Registries declared in the log

Two registries live in the authority domain as `registry_entry` facts: `name -> { ref, profile }`.
- **Interpreter registry.** Program runtimes a binding may name: QuickJS (the default), `crl-interpreter.wasm`
  (from `crates/crl-interpreter`) and any later one. A topic's `bind` or `rebind` names an
  interpreter by registry name (default `quickjs`), which its domain must list. The fold resolves
  the name at the fact's position and pins the binding to that ref (`BindRegister.interpreter`,
  `interpreterRef`), so a later rotation of the entry moves no binding. The ref is part of the
  program hash (`bindingProgramHash`, `chronolog/bind/v2`): changing only the interpreter is a
  program change, which takes a `rebind` and moves the revision. The identical-`bind` and no-op
  `rebind` checks compare the hash under the resolved ref. A bind of a bound topic is refused as
  existing (`AUTHORITY_BIND_EXISTS`), and a stale rebind as stale (`AUTHORITY_REBIND_STALE`), before
  the interpreter name is checked. This client runs only the QuickJS build it embeds
  (`QUICKJS_INTERPRETER_REF`, the ref of `DEFAULT_RUNTIME_MANIFEST.js`, profile
  `reducer-sandbox/v1`). A binding pinned to any other ref has its writes and reads refused as
  `vm:module_rejected`, on every replica of this build.
- **Proof-verifier registry.** Pinned proof verifiers by profile. The pinned sequence verifier
  (`SEQUENCE_VERIFIER_CAS_REF`) is the first entry, and the Lean/nanoda checker is another.
  Observations, page-proof certificates, finality verifiers (zk validity, fraud proofs) and the
  evidence framework call a verifier only through the registry.

The registries are keyed by name, and each entry keeps its kind (`interpreter`, `proof`,
`finality`, `rules`, `hook`) for the log's whole life. The genesis seeds every log's registry with
the standard entries (`STANDARD_REGISTRY` in `program-registry.ts`), at the genesis position and in
the committed registers like any other entry:
- `anchor-quorum` (finality);
- `risc0-sequence` (proof, `SEQUENCE_VERIFIER_CAS_REF`);
- `lean-kernel` (proof, the nanoda checker's `NANODA_VERIFIER_REF`);
- `quickjs` (interpreter, `QUICKJS_INTERPRETER_REF`).

There is no implicit fallback: `registryAt(registers, name, position)` answers only what the
registry holds at that position. A `registry_entry` fact rotates an entry for the facts authored
after it.

Every domain lists the names it uses (`uses`, seeded by the genesis and rotated by
`domain_uses`), so a replica loads only those programs. `createLog` defaults the list to every
standard name, ascending (`STANDARD_USES`), and the authority domain uses that list. A new entry is
unlisted until a `domain_uses` fact lists it. The fold refuses three kinds of name:
- a name the registry lacks, or one of another kind (`REGISTRY_NAME_UNKNOWN`);
- a name the domain does not list (`REGISTRY_NAME_UNLISTED`);
- a `uses` list that drops the domain's finality verifier (`REGISTRY_NAME_UNLISTED`).

A genesis binding must name a standard `finality` entry, because the log's own entries come after
its genesis.

A finality binding names its verifier by registry name. The name resolves where the binding's
segment starts, so a later rotation of the entry never changes an existing segment's program. A
domain moves to the rotated build only by binding again. Evidence produced under the old entry
therefore keeps verifying with the old ref, which stays named in the record of the cut it decided
(§7).

The session takes a program's body from one of three places:
- inline in its registry entry;
- this device's CAS;
- the host's content fetch. A peer CAS fetch of program bodies is still to come.

The runtime checks the bytes against the ref before it compiles them. A body that cannot be had,
or does not hash to its ref, is reported as `FINALITY_PROGRAM_UNAVAILABLE`, and that segment
decides nothing. No write waits on it.

Seals only accumulate. `registry:<name>` on `authority` freezes an entry, `uses` on a domain its
list, and `finality` on a domain its binding.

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

`DomainPrivacy` collects what is log-wide or scattered today into one record per domain:

```ts
interface DomainPrivacy {
  readonly content: 'public' | { readonly group: string }  // today's DomainSpec.label
  readonly authorTime: 'shown' | 'sealed'                   // today's log-wide trustAxes.metadata
  readonly author: 'shown' | 'pseudonym'                    // today's hidden-sender pseudonyms, log-wide
  readonly hostView: 'store-and-relay' | 'opaque'           // today's trustAxes.dataPath
  readonly disclosure: { readonly exports: 'none' | 'consented' | 'public' }  // page observations
}
```

Main today:
- `DomainSpec.label` already makes content per domain: `'public'` or a key-group label with
  ML-KEM-768 lockboxes.
- `trustAxes.metadata = 'hardened'` hides author times (negentropy items carry time 0; envelopes
  seal the inner time) and enables pseudonymous senders. It is log-wide, frozen in the genesis, and
  can only be hardened further locally.
- `dataPath` is log-wide as well.
- Exports and consent live in the page outbox program.

The design moves each of these into `DomainPrivacy`, one field per concern. It removes `trustAxes`
from the genesis and keeps no second switch.

### What each party sees

| | Host / relays | Anchor signers, sequencer, committee | Readers (key holders) |
| --- | --- | --- | --- |
| Public, time shown | fact, author, time | same | same |
| Group, time shown | envelope, author or pseudonym, time | envelope id, time | inner fact |
| Group, time sealed | envelope, pseudonym, no time | envelope id only (lists `null`) | inner fact and time |

### Ordering and finality with hidden times

- **`authored-order`, time sealed.** Blind signers list envelope ids with `null` times, as today.
  Readers decrypt and decide with the real time: a listing counts for the fact's window when the
  statement's `atMs <= t + slack`. Readers who hold the key all reach the same decision; blind
  replicas cannot decide private facts and do not need to. The backdating window still binds, since
  the author signs the time inside the envelope and readers check it. The cost is that a blind
  signer cannot refuse a backdated fact by itself; its listing time is the bound.
- **`settled-sequence`.** Who orders a private domain must hold its group's key. Without it a device
  can read no author time and cannot tell a fact from junk, so it orders nothing and its
  `finality(domain).sequence.waiting` is `{ kind: 'key' }`. A genesis cannot refuse this, because it
  does not say who will hold the key. A member that holds the sequencer's key works, also beside public
  domains with other verifiers in the same log. A blind orderer is not supported.
- **What the lane shows of a private domain.** The domain record is public: name, topics, the
  certifying keys, timing and the group's label. A certificate shows the domain, height, `prev`,
  `atMs`, `authorityMs`, the roots of the programs and of the authority, how many facts it orders, their ids, the root of the
  application's state and its key's number if the policy asks for them, and who signed. A header without its ids shows the same, less the ids. Peers send it only to
  holders of the key and a service only to readers it may serve, but the service itself sees it. A
  checkpoint's bundle is sealed; its claim shows the domain, `throughMs` and state root.
- **Pseudonymous authors.** Anchors, rate limits and admission checks that need the principal run
  over the pseudonym's registered epoch commitment, as today's hidden-sender scheme does.

### Changing privacy

A privacy change applies to facts authored after the governance cut. It never applies retroactively:
- **public → group:** future facts are sealed. Past facts stay public; they were already
  disclosed.
- **group → public:** future facts are public. Past facts stay sealed unless someone discloses them
  explicitly with an export or observation under the domain's disclosure rule. No automatic
  re-publication happens.
- **group A → group B, or member removal:** a new epoch (today's rotation and rewrap). Old epochs
  stay readable to their holders, and the next epoch excludes removed members.
- **time shown → sealed:** future facts only. The time of already-shown facts is public history.
- **sealed → shown:** future facts only.

The authority fact carrying the change is itself public (the authority domain is public), so the
existence of a privacy change is never hidden.

## 7. Governance rotation

Every declaration in §§1–6 can rotate. The rule generalizes today's signer segments, where an
application domain's signer sets come from the authority domain's final cut:
- A rotation fact at author time `r` in the authority domain takes effect for the domain from
  `from = r + 1` (for `authored-order`), or from the next height after the batch that settles the
  rotation's authority cut (for `settled-sequence`).
- On `settled-sequence` that means: a rotation takes effect after the batch whose `authorityMs`
  includes it. The old binding certifies that last batch, without facts if there are none. After a step it is the
  new orderer's first batch that counts (§2), and nobody waits for the old one. A committee's id covers its members and the position of its
  binding, so votes of one committee mean nothing in the next.
- A change of lane is a step that names the domain's new finality. A log that did not bind the verifier at its
  genesis adds its `registry_entry` and `domain_uses` first. When a domain leaves its order, the last batch is still its
  orderer's: if that one is lost, a step names another first.
- **Every segment of a finality names the log's last step** (`step`, by number and hash). Each step begins a new segment
  in every domain that has an order, also where the domain's finality stays the same.
- The authority domain itself always folds in authored order under an anchor quorum. That is what lets
  a rotation reach every other domain, whatever their lanes, at one position.
- A segment is known only once the authority domain is final through it (`signersKnownThrough`
  today). A domain's cut never passes the authority domain's final cut (`ceiling` today). So no
  replica can apply a rotation another replica has not decided yet.
- Evidence about times in a segment is judged by that segment's verifier. A statement covering facts
  on both sides of `from` is split by fact time; each side is judged by its own verifier and state.
- The per-domain decision record lists, for each segment, the verifier ref and its state root. That
  record is what checkpoints, finality certificates and offline verifiers carry.
- The authority domain's own finality is self-determined, as today (`selfDetermined`): a rotation of
  its verifier applies only after every earlier authority fact is final. So the signers it replaces
  accept or refuse the rotation itself, and the new ones decide nothing until that is done. A
  rotation that arrives behind the cut is refused as late, and nothing changes. The old signers must
  stay online until the rotation is final. The new ones should be online when it is made: they refuse
  a write whose window closed before it reached them.
- A replaced signer's statements still count for the times before the rotation. A service therefore
  takes statements from the signers of every binding the domain ever had, and a service whose own key
  was replaced goes on signing: it does not judge whether the replicas refused the rotation as late.

## 8. Offline and checkpoint verifiers

- **Finality certificate (CBOR, offline).** It carries:
  - the genesis;
  - the authority facts that fix each segment's binding;
  - the verifier programs' CAS bytes, or refs into a bundled CAS;
  - the evidence items, and the decided cut.
  An offline verifier (Carol) replays the same pinned wasm, with no TypeScript and no trust in the
  producer. It checks that the segments come from authority facts it verifies itself and that the
  recomputed decision matches. This is the "Carol" path from the ledger specs, and it uses exactly
  the runtime's programs.

  The format is `chronolog-finality-certificate/v2`, in kernel canonical CBOR with every program,
  fact and evidence item a CAS ref in the packet closure:
  - `genesis`, `domain`, and `cut` (`{ lane: 'authored-order', finalThroughMs }` or
    `{ lane: 'settled-sequence', height, head, atMs, authorityMs }`, whose evidence is the batch
    certificates from height 1 to that height; the digest and times are the last batch's, and are
    checked against it);
  - `segments: [{ from, binding, authority: [factRef] }]`, where `binding` is the canonical
    `VerifierBinding` the authority facts fix (read `ref` and `profile`). An `anchor-quorum`
    binding states its policy resolved: roles, keys (`{ key, weight }` past weight 1), quorum,
    `equivocators` (0 when none is declared) and timing, so two policies that differ only in the
    equivocating weight they tolerate (and so in their refusal quorum) bind differently. There is
    one segment for each `domain_finality` rotation the cut covers. The first names every authority
    fact, and the others name none. A verifier works the rotations out from those facts and refuses
    segments that say otherwise. On `settled-sequence` each height must be certified by the members in
    force after the batches below it, so a new committee stands on what the one before it certified.
    A domain that ever changed lanes refuses with `FINALITY_CERTIFICATE_UNSUPPORTED:lane`.
    For the authority domain itself, a reader who holds only the genesis learns each new signer set
    from facts the signers before it accepted. Once a certificate holds a rotation, the replaced
    signers decide nothing past it. But a quorum of them can hide the rotation: each signs a second
    chain of statements that leaves it out, and the certificate over those still verifies, at any
    later time. The reader can only see that by comparing with another certificate, or with a replica
    of the log. So a replaced quorum has to be trusted not to do that, or its keys destroyed;
  - `authority`: `null` for the authority domain itself, otherwise a nested certificate for the
    authority domain. Every segment's authority facts must be in its accepted set, none in its
    refused set, and this certificate's cut is at most the nested cut (the runtime's ceiling);
  - `held`: a prolly map of the facts the decision ranges over (`{ shownTime | null, aliases? }`, or
    `{ batchHeight, aliases? }`). The decided sets name canonical ids. A covered alias counts as
    held for its fact, as in the runtime, and an id that is both a key and an alias fails;
  - `evidence: [ref]`, in the order fed to `verifyFinality`. Before each item the verifier gets the
    proposal (every held fact not yet decided) and, separately, all held facts. Decisions cover only
    the proposal, and a decision once made is kept. Cut blocking uses all held facts, decided ones
    included. The runtime uses the same rule;
  - `start` (`null`, or a checkpoint/v4 decision record) and `end: { verifierStateRoot }`, so
    certificates chain;
  - `decided: { accepted, refused, count }`, each a hash-keyed prolly set of fact ids, so one id's
    inclusion or absence is provable on its own.
  - `quota`: `null`, or, for a public domain of a log that takes guest writes (now or ever, as
    the session decides it), `{ facts: [factRef], excluded, window, peers }`. The limits count a
    guest across every public domain, and a decision is final only where every domain's is, so:
    - `facts` are every held fact itself, at the time the held map shows;
    - `peers: [{ domain, held, evidence: [ref], facts: [factRef] }]` are every other public domain
      of the genesis, sorted by name, each with its held map, evidence in feed order and held facts,
      decided under its own genesis binding (one with no verifier carries no evidence);
    - `window` is the shared cut of the trial: the least cut the public domains with a verifier
      reach deciding with nothing excluded;
    - `excluded` is SHA-256 of `u32le n ‖ the sorted 32-byte ids` of this domain's facts past a
      limit at or before `window`.

    The verifier decides every public domain with nothing excluded, counts the limits again over
    the guest facts none refused (log-guest-quota.ts), and recomputes `window` and `excluded`;
    any other value refuses (`quota-window`, `quota-mismatch`), and so does a missing or extra
    peer (`quota-peers`). Excluded facts leave every proposal, their aliases are
    `decidedElsewhere` (their listings block nothing), and they are refused. Each domain is
    decided again with the exclusions; the cut is at most the least of those cuts and `window`,
    and a counted guest fact past it is in neither decided set, even if its own verifier accepted
    it. This is the session's committed side (log-session.ts `#decidePublic`,
    specs/tla/GuestQuotaCuts.tla `CommittedInCut`): a refusal past the shared cut is provisional,
    since an earlier fact can still reach a lagging domain, and no certificate commits to it.
    v1 counted every held fact and committed provisional refusals; it is not accepted.

  Facts authored before the genesis (`t < createdAtMs`) are refused as `before_genesis`, as on
  every replica.

  Carol replays the authority facts, checks each binding, runs the pinned verifiers from `start`, and
  requires a cut at least `cut` with the same accepted and refused sets. One codec and
  `verifyFinalityCertificate(cert, cas)` live in `packages/peer-session/src/finality-certificate.ts`.
  Replay observations (docs/VERIFIABLE_SHARING.md, Tier R) carry this certificate to say "complete
  through cut".
- **Checkpoints (`chronolog-checkpoint/v4`).** In addition to the state, the header records:
  - the decision record at the checkpoint: the cut or height, plus segment refs and verifier state
    roots;
  - for `settled-sequence`, `sequence`: the height and head of the chain, its times and floor, and the
    settled facts dated after the checkpoint's `throughMs`, so none of them folds twice. A checkpoint
    in authored order has no such field.
  A reader starting from a checkpoint resumes the verifier from the recorded state. The default
  trust rule is unchanged: owners or admins claim checkpoints, and `checkpoints.trust = 'none'`
  replays. The Codex worker's partial header (`inputCommitment`, frontier hashes) fits here and
  is kept.

## 9. Performance and UX budget

| Path | Cost added | Guard |
| --- | --- | --- |
| Local write | none | the verifier is never called per write |
| Receiving a fact | none beyond today (signature, fold) | finality is re-evaluated on evidence, debounced |
| Evidence item | one verifier call, fuel-capped; jet when qualified | counter: `finality.verifierCalls`, `finality.fuel`, `finality.jetHits` |
| Cut evaluation | one `decide` over held undecided facts | at most once per evidence batch per domain; counter `finality.evaluations` |
| Program load | once per program per process, lazily, only for bound domains | counter `programs.loads`; test: a domain with no binding loads nothing |
| Bundle | standard verifier wasm and Malachite are lazy chunks | bundle-size check in `pnpm package:all` |

Counter tests assert exact numbers for a reference workload, as main's perf tests do. For example,
1,000 writes and 20 statements should give 0 verifier calls on write, 20 on evidence, and at most 20
evaluations. The numbers are reported in the PR.

No normal path waits for finality. `whenFinal`, `queryFinal`, `factStatus` and `op.finalized()`
stay opt-in.

## 10. TLA+ changes

- `AnchorFinality.tla` becomes `VerifierFinality.tla`. An abstract verifier is any function from
  (state, evidence) to a decision. The model checks that the runtime's guard preserves cut
  monotonicity, that refused stays refused, and that rotations apply only behind the authority cut,
  for an adversarial verifier that may propose anything. The anchor-quorum verifier is one instance,
  which keeps today's safety properties as a refinement check.
- `SettledSequence.tla`: one settled history, extended only by certificates the binding in force
  accepts, a shown decision never taken back, only held facts, and nothing past the authority cut
  the batch names.
- New `PrivacyRotation.tla`: a fact's exposure is fixed by the privacy segment at its author time,
  a later change never widens it, and an epoch rotation excludes removed members from later epochs.
- `PageLogCheckpoint.tla` gains the decision record (verifier state root) in the checkpoint.

## 11. Reconciling the stopped Codex work

| Work | Fit | Action |
| --- | --- | --- |
| u64 weighted anchors (`log-anchors.ts`) | the weighting logic fits; the TypeScript policy shape does not | landed in `anchor-quorum` itself (one verifier, not a second): a policy key may be `{ key, weight }`, and every quorum counts weight ([FINALITY.md](FINALITY.md#weighted-signers)) |
| `DomainReadEvidence`, `evidenceForDomain`, removal of `revision.basis` | fits; the owner's API mandate | kept; read evidence reads the per-domain decision record (§3) |
| `chronolog-checkpoint/v4` header fields | fits | kept; the decision record added (§8) |
| forbidFloats, proof-cert/v2, nanoda and `crl.rs` | independent | reviewed and committed separately; nanoda rebuilt with `build-lean-checker.mjs` |
| protocols/ deletion | conflicts with keeping Malachite and Raft | protocols/ restored in full |

## 12. Order of implementation

1. Restore protocols/ (Malachite and Raft). Rebuild nanoda. Review and commit the CR-6 work.
2. Domain records and authority relations (§1), seeded from the genesis. Delete
   `settlement`, `admissionPreset` and `trustAxes` from the genesis.
3. Verifier runtime: the sandbox profile, the decision record, the invariant guard and counters.
   `anchor-quorum` as a pinned program with `decideDomain` as its jet, plus the differential.
4. Registries (§4), with the sequence verifier and the nanoda checker as entries.
5. Checkpoint/v3 with the decision record, and the CBOR finality certificate with its offline
   verifier.
6. The `settled-sequence` lane, with the `sequencer`, `crash-quorum` and `bft-qc` verifiers and the
   Raft and Malachite drivers.
7. The evidence framework (`AcceptancePolicy`) on the decision record. Port the five zk/observation
   pieces (LEDGER_PORT.md).
8. Programmable authority (§5).
9. Per-domain privacy (§6).

Each step adds regression and refusal tests, a test that fails without each new guard, and TLA+ updates.

**Staffing.** Steps 1–7 share the verifier runtime and the engine, and need one implementer. Steps
8 and 9 (programmable authority and per-domain privacy) touch `datalog-authority.ts`,
the presets/analyzer, key groups and authoring. They depend only on step 2. They are a good
fit for a second implementer working in parallel once step 2 lands.

## Decisions (2026-12-14)

The coordinator's defaults, pending the owner's review:

1. Batch-atomic folding on `settled-sequence` is deferred. Atomicity comes from the fact (see §2).
2. A domain may switch lanes by governance at a cut. The switch follows the rotation rule in §7: it
   takes effect behind the authority domain's final cut, and the settled base continues from the
   authored-order final fold.
3. Hooks (§5) read authority registers only in v1, which keeps them deterministic, cheap and
   analyzable. Widening them is possible later.

## Open points

- **The state after a batch, sooner.** Today it is signed with the next batch, so it comes one
  interval and one round later ([which state](#the-applications-state-in-a-batch)). A separate state
  vote could shorten that without a change to the header. Once a member has folded height `h`, it signs
  its committee's id, `h`, the batch's digest, the format and the root after it. A quorum of these
  signatures certifies the state after `h`. No agreement protocol is needed, because the settled order
  already determines the state. A slow member would delay this proof and never the order. It costs
  one more signature per member and height, and a second kind of certificate for the verifier.
