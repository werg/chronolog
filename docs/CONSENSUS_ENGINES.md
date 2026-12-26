# Consensus engines: the Raft and Malachite cores

Status: both produce batches for the `settled-sequence` lane. A device that has a seat in a domain's
committee takes it with `joinCommittee`; a session that joins none loads neither engine.

Chronolog keeps two Rust agreement cores in [`protocols/`](../protocols/README.md): TiKV
`raft-rs` and Informal Systems Malachite. Both run behind one synchronous step machine with a
durable journal. One WebAssembly reactor carries both profiles and is loaded only on request.

## The role: settled-sequence producers

A domain on the `settled-sequence` lane folds batches in an order agreed by a small named committee,
not in authored order ([sovereign domains §2](SOVEREIGN_DOMAINS.md#2-ordering-lanes)). The two cores
produce those batches. They produce evidence and have no other authority. Every replica, members
included, accepts a batch only through the verifier the domain binds
([§3](SOVEREIGN_DOMAINS.md#3-finality-verifiers), [Malachite and Raft](SOVEREIGN_DOMAINS.md#malachite-and-raft)):

| Core | Verifier | Evidence | Faults tolerated |
| --- | --- | --- | --- |
| Malachite (Tendermint) | `chronolog/finality/bft-qc` | precommits over the batch digest by more than two thirds of the weight, in one round | `f` Byzantine of `3f + 1` |
| Raft | `chronolog/finality/crash-quorum` | each node signs `(height, batch digest)` it commits; a majority of the named nodes accepts a batch | `f` crashed of `2f + 1`, no liar |

### The drivers

`BatchVoter` (Malachite) and `CrashCommittee` (Raft) each run one member of one domain's
committee, behind one host interface: where the chain stands, what to propose, whether a batch is
valid, where a certificate goes. `joinCommittee(session, options)` connects the one the binding names
to a session and changes it with a rotation. Both work alike:

- **A fresh engine for each height**, with its own journal. A member that was away catches up from
  certificates alone, and the journals of heights left behind are dropped.
- **Journal before signature.** The height a member takes part in only rises, and is written before it
  signs anything there. After a write whose outcome is unknown it signs nothing until it is reopened.
- **Batches wait for their facts.** A member votes for or signs a batch only when it holds what the
  batch orders, so a certificate also says that a quorum holds it.
- **Batches wait for the state they name.** Where the policy asks for `stateBefore`, a member votes only
  for a batch that names its own application's state before that batch ([how a host supplies it](SOVEREIGN_DOMAINS.md#the-applications-state-in-a-batch)).
  In a private domain it also votes for no batch that names a key it does not hold. A Raft member signs one
  batch a height, so there a leader must not try: every Raft message says which new keys its sender holds, and
  a leader names a new one only once a majority holds it.
- **Lost frames are asked for** (`want`). Malachite members pass on each other's messages. Raft
  messages are for one reader, so every member of a Raft committee needs a link to every other.

| | `BatchVoter` | `CrashCommittee` |
| --- | --- | --- |
| One certificate a height rests on | the protocol, with fewer than a third of the weight lying | each member signing one batch a height, whatever Raft did |
| Leader | another each height | the last height's, until it is gone |
| Weights | yes | no: Raft counts members |

### One question at a time

`Agreement` (`agreement.ts`) is the part around Malachite: a few members with weights, one engine, one
record in the journal, one answer. `VoteAgreements` (`vote-agreements.ts`) runs one for each open question.
There are two kinds, and **a vote says the same thing in both: only where it is kept differs.**

- **In a log, whatever first votes left open:** a closing, or a settlement of what comes next in many topics'
  [histories](FINALITY.md#histories-by-topic) at once. On one topic alone there is no agreement. The votes are entries (`agree/n`, [ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11). They
  travel, are kept and are shown to others like any vote, and one vote carries this device's steps on all open
  questions. What was agreed is shown by the votes that precommit it (`agreedBy`), without the engine. A session opens it for the closings of windows, and `PlaceVoter` for the settlements of a domain whose topics are settled singly.
- **For batches, which one comes after the last** (`BatchVoter`). Nobody gives a first word on that. Each step is a short
  signed message, sent from member to member and gone once the batch is settled. The precommits make the
  certificate. A log would otherwise get two votes of each member for every batch.

What follows goes for both, if it doesn't say otherwise.

- **The voters come with each question,** and may be others for the next one. Nobody is named beforehand,
  and they take turns to propose. A vote on one question counts for no other. Whoever has no vote in a question
  counts the precommits and never loads the engine.
- **First words are no business of the driver.** They stand in the voter's own chain of votes, where only the first one on a place counts. A session votes automatically (a service uses `autoVote`), and its internal vote writer (`packages/peer-session/src/own-votes.ts`) records each vote into the same journal before it goes out, so after a crash the same one goes out again and never another.
- **After every start a voter first asks the others what it said before** (`askOwn`), and says nothing until they answer.
  Its journal may be an old copy, and several voters restored from one backup would otherwise all
  contradict themselves at once. It takes answers of more than two thirds of the weight, its own included, however long that
  takes: with fewer nothing gets agreed anyway. Whoever votes alone waits for anybody who holds the log, 5 s at most.
- **A voter that knows of a loss is silent on everything that could have been open.** It writes an entry of its own with a
  random number, and votes again only on what has that entry in its past (`after`): behind the batch that holds it, or a closing that covers it.
  That was made after the loss, so it can't have voted there before. No clock is asked, and any number of voters may have lost theirs.
  If too few are left to settle what is open, only a step of the log helps.
- **If the others show it a vote that its journal doesn't know, the journal is an old copy,** and counts as lost, also where the question is decided already. The vote is never taken over:
  there may be others that nobody has yet. If one turns up only after it has spoken since the start, it says nothing more at all until the next start: somebody else may be using its key.
- **An old copy that nobody notices counts like a liar.** That takes a copy of a whole running machine, put back while the votes it gave since were still on
  their way, or had reached only those who are silent. Asking makes that rarer and can't rule it out: nobody shows a vote that nobody has.
- **New voters begin only behind a closing by the ones before,** up to where they start (`follow`). `open` refuses them until
  that closing is shown. Otherwise two sets of voters could each give an answer for the same time.
- **After a step of the log everything is asked anew,** under that step ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §11, `under`). A step names its voters
  itself (`named`). First they agree on the closing that everything goes on from, and then they have the say from there (`follow`), each with a new first word.
  One vote is given under one step. A device that changes sides leaves its open questions (`leave`) and can take them up again.
- **A proposal leaves its proposer no choice.** It names the first votes it rests on, and these allow one
  answer (`placeSettled` for topics). A voter who lacks one of those votes, an entry they name, or what tells whether that
  entry may come next gives no vote. The host asks for it, first of all the proposer, who has to have it.
  An entry dated too far ahead by the voter's own clock doesn't count, unless more than half of the named votes are for it. That
  can come out otherwise in the next try, so voters whose clocks differ agree as soon as the slowest is there.
- **The turn to propose moves on by one with every answer.** Between closings it follows from the digest of the last one, and a settlement says its own number. After a settlement those
  whose votes it went by have their turns before all others (`ahead`), so somebody who is asleep is waited for once. A liar that votes all the time gets no more turns than any other that does.
- **The wait for a proposal follows the voter.** It begins with 3 s. After that it goes by how long this voter's
  words take to get here after the own ones (`took`), which come all the time: there and back, and half as much again, between 0.5 and 6 s. One that proposes nothing at its turn gets half as long each time, until a proposal of its comes.
  *Nobody gets more than three times what the middle one of the voters needs,* so a liar that is always just in time
  holds up little, and one on a far slower line leaves its turn to the others. Every further try adds half a second, so an answer comes also when all lines get slow at once.
- **Something missing never ends in silence.** The driver looks again when something arrives (`poke`), and by
  itself after 1 s, then after twice as long, up to an hour. When the try is over the voter says "none in this try", and the
  next one proposes. With enough others who can judge, the question is settled without it.
- **Tries don't run out quickly.** The engine's record has room for a limited number of them, at least 64 by its
  own count. The first 17 grow evenly, and after that each lasts twice as long as the one before, up to a day.
  A voter that knows a valid answer itself doesn't sit out that time for a proposer who says nothing. It does where a
  proposal is there that too few find valid, so a liar can't use up the tries by saying no in each. Once what was
  missing arrives, that try or one right after it answers. Only if more than two proposers in a row are silent by then can
  it take up to a day. When the record
  is full (`status().phase` is `stopped`) this device gives no more steps on that question, and follows what the others agree on.
- **A proposal may name an earlier try.** It counts once more than two thirds of the weight prevoted its own
  answer there. The engine waits for these prevotes, and whoever proposes hands them on.
- **Two answers by one voter in one step are a lie,** and the two votes prove it. Each still counts for the
  answer it names, once enough others name it too ([below](#a-member-that-says-different-things)).
- **What the application is asked for may fail.** It is asked again, and nothing else waits for it. An answer goes to the application first and then to the others.
- **Whoever sees an answer hands on the votes that show it.** A liar can give its last precommit to one device
  alone, and the others would wait for good.
- **A vote leaves only after its step is in the journal.** If the log shows a step by this device's key that the journal
  doesn't know, the key is in use elsewhere or the journal is an old copy, and the device stops (`CONSENSUS_SIGNED_ELSEWHERE`).

### A member that says different things

Malachite counts what a member says first in a step. A liar can tell each member something else first,
so members can count different votes, and hold different proposals. Two answers never both win while
liars weigh less than a third. To go on, the engine (`protocols/src/bft.rs`) takes a second word too:

- **A second vote or proposal is taken once more than a third of the weight has named the same answer
  first.** Until then it is `missing`, and the host offers it again. Any answer that can win has that
  much from honest members, and a liar's inventions never fill the journal.
- **Second votes count for the answer they name.** Once an answer has a quorum with them, the engine
  gives Malachite a certificate of these votes. Members send each other no certificates: everybody makes
  them from the votes that reach everybody anyway.
- **What it rests on:** what one member was told has to reach the others. In a log every vote does anyway. In a
  committee each member names what it holds once a second (`want`) and the others send it the rest, second words included.

Once messages arrive in time, one turn through the proposers brings a decision. It can take that long: a
member may have bound itself to a batch for votes the others heard of only after that round, and then it
has to propose it itself. `protocols/tests/bft_stateright.rs` tries it with random liars in committees of
4, 7 and 10; the most in 7,100 runs was 4 rounds.

### When members disagree about the application's state

A member that does not know its state yet waits, as it does for a missing fact. The others go on
without it if they are enough. It settles what they certify and votes again once it knows its state.

A member that knows another state gives the batch no vote. `status().committee.appState.mismatch`
shows the height, its own value and the proposed one. It is not blocked: it follows the certificates
of the others. Look into it all the same, because two members computed different states from the same
facts.

If no quorum agrees, the domain stands still. In a `bft-qc` committee rounds go on, and the height
settles as soon as enough members agree. In a `crash-quorum` committee a leader that finds no majority
gives way after a while, so members that agree settle under another leader. But each member commits to
one batch a height. If all of them committed to different ones, a step of the log's signers has to
name another committee.

### Dates that are ahead

Nobody begins a height before the last batch's time, so a batch dated ahead holds up the next one.

- **`bft-qc`.** A member votes for a batch only once it is dated at most `maxLeadMs` ahead of its own
  clock (default 1,000; at most `maxFutureSkewMs`). Until then it waits and does not refuse, and it
  votes the moment its clock gets there. A member that dates its batches far ahead loses its round,
  about 4 s with the default timing, when it is its turn. One that stays within the limit costs at
  most `maxLeadMs`. Honest members whose clocks differ by more still settle: the votes come later,
  and rounds grow longer until they fit. Keep the members' clocks closer than `maxLeadMs`.
- **`crash-quorum` and `sequencer`** trust their members, so `maxFutureSkewMs` (default 60 s) is the
  only limit. A Raft leader with a fast clock keeps its own pace. When another member takes over, the
  chain stands still once, for as long as that clock was ahead. A sequencer paces only itself.
- **`authorityMs`** gives no such hold. A member votes only when the authority domain is final through
  it here, so a batch that names a later cut loses its round. It may be later than `atMs`, but not
  earlier than the last batch's, nor more than the window before `atMs` where the batch names entries. The entries themselves may be
  dated up to `atMs` ([two times](SOVEREIGN_DOMAINS.md#2-ordering-lanes)).

### What the operator must keep

- One journal holds everything that an ordering key signs in a log: its batches as a sequencer and its votes in every committee.
  `ProtocolStepJournal.open({ store, logId, signer, owner })` (from `@chronolog/peer-session/committee`) opens it and shuts out whoever had it open. The session takes it as `signing`.
- A sequencer signs one batch at a height under each step of the log's signers (`SigningPlace`). When a step names the same key again,
  the heights begin where that step goes on from, which can be below the last one it signed. Under a step that it signed anything after, it signs no more.
- With no journal in the store it refuses to open (`CONSENSUS_SAFETY_STATE_MISSING`), before any seat is taken. For a key that has **never signed**
  in this log, such as a new device's, say `create: true`, for that one start and never as a setting. A new key needs nobody else to be online.
- **Keep the journal's store out of every backup.** An older copy looks like a valid journal, and nothing in it shows that it is old.
- **A key that signed something its journal doesn't know signs nothing new any more**, in any domain and after every start (`ProtocolStepJournal.lost`,
  `CONSENSUS_JOURNAL_LOST`). Nobody can say what else it signed. It is noticed by a settled batch with its vote, by its own messages that the
  others show it, and by its votes and batches in the log. Its holder follows the log as before, and votes again under a new key, which a step
  of the signers names. What the old key signed before that step stays valid.
- After a write whose outcome is unknown, everything that uses the journal stands still, and each member's `status().error` says so
  (`CONSENSUS_JOURNAL_RECOVERY_REQUIRED`). Open the journal and the session again.
- `status().waiting` says what a silent member waits for: `asking` with the members that haven't answered yet, or `journal-lost`, a new key.

Reads come from the log. Neither core serves reads: Raft has no ReadIndex, and Malachite has no
ordered-read barrier. A reader folds the domain's settled sequence like any other domain, and the
verifier's decision is its finality ([one finality answer](SOVEREIGN_DOMAINS.md#one-finality-answer)).

## Step ABI and journal

The step machine (`chronolog-consensus-step/v1`, `protocols/src/step/`) is synchronous. A command
returns a result or exactly one numbered effect. The host completes that effect and the same
machine resumes. It accepts no new command while an effect is outstanding, and a stale or mismatched
completion fences the instance until it is recovered. The effects (persist, authenticate, validate,
validateCheckpoint, acceptCheckpoint) are listed in [the protocol README](../protocols/README.md#explicit-effects).

The journal comes before the send. `ProtocolStepController` and `ProtocolStepJournal`
(`packages/materializer/src/protocol-step-*.ts`) commit the state and the unsigned signing and
delivery intents strictly before any signature or dependent output is exposed. The journal appends
structural deltas, checkpoints at a bounded interval and fences obsolete writers. A lost
acknowledgment requires recovery from durable state, so a restart never signs twice. The safety
journal is separate from rewindable application state: restoring application state never restores
votes, locks or a signing identity.

### A voter's own chain

Votes are entries (`ENTRY_FORMAT.md` §11); a session votes by itself (a service uses `autoVote`),
and its internal vote writer (`packages/peer-session/src/own-votes.ts`) writes those of one key
using the same journal:

- **A vote is in the journal before anybody sees it.** If the process stops there, the same bytes go
  out first at the next start. If storing it fails, it is tried again, and nothing else is signed.
- **Before each vote it compares the journal with the votes held.** A vote of this key that the
  journal doesn't know, or two after the same one, and it signs nothing any more: the key is in use
  elsewhere, or the journal is an old copy. A copy that hears of nobody can't notice that, so the
  host lets it wait (`ready`) until the others were heard.
- **A journal that is gone ends its key**, as soon as one vote of that key turns up. Nothing is taken over
  from the log: a vote that nobody has shown yet could contradict the next one.
- **A vote is dated by the clock and never ahead of it.** After a clock was set back it waits.
- **What is said in the same moment shares one vote** and its signature. What belongs to another step of the log goes into a vote of its own, and one
  that names no step is given under the last one.

## One WASI reactor, loaded lazily

`packages/materializer/wasm/engine.wasm` is the `protocols/abi` crate built for `wasm32-wasip1`. It
exports `chronolog_init(profile)` and the step entry points, and imports only `random_get`,
`environ_get`, `environ_sizes_get`, `fd_write` (stderr) and `proc_exit`. It has no stdin loop,
Asyncify transform or saved stack, and needs no SharedArrayBuffer.

`@chronolog/peer-session` ships it for committee members. In Node, `loadCommitteeEngine` from
`@chronolog/peer-session/native` reads it when a seat is taken. Elsewhere, fetch
`@chronolog/peer-session/engine.wasm` and pass the bytes to `createCommitteeEngine(kind, bytes)`.

```js
import { joinCommittee } from '@chronolog/peer-session/committee'
import { loadCommitteeEngine } from '@chronolog/peer-session/native'

// `session` was opened with its `orderingKey` and `signing`, the journal of what that key signed
await joinCommittee(session, { domain: 'pay', engine: loadCommitteeEngine })
```

The session votes with its `orderingKey`, which is no device of the log
([the key that orders](SOVEREIGN_DOMAINS.md#the-key-that-orders)). Without one `joinCommittee` refuses
(`ORDERING_KEY_MISSING`), and without a journal too (`SIGNING_JOURNAL_MISSING`). A device tells its peers which domains it takes committee frames of, and
gets only those.

`@chronolog/materializer` ships it as `./engine.wasm` too, for other hosts of the step machine.
Nothing imports it eagerly: a caller reads the bytes and asks for an engine.

```js
import { readFile } from 'node:fs/promises'

const { createWasiProtocolEngine } = await import('@chronolog/materializer/protocol-wasi')
const { PROTOCOL_ENGINE_MANIFESTS } = await import('@chronolog/materializer/protocol-artifacts')
const bytes = await readFile(new URL(import.meta.resolve('@chronolog/materializer/engine.wasm')))
const raft = await createWasiProtocolEngine({ bytes, manifest: PROTOCOL_ENGINE_MANIFESTS.raft })
const step = await raft.open() // one local protocol identity
```

`createWasiProtocolEngine` checks the bytes against the manifest's `wasm32-wasip1-step` hash before
it compiles them. It also checks the import allowlist, the reactor ABI and a 256 MiB memory bound.
A manifest (`chronolog-protocol-engine/v1`) names the profile (`raft-cft` or `tendermint-bft`), the
pinned core, the step wire and the artifact hash. Its commitment is the engine id. A browser serves
the same bytes from a URL it controls, and persists through the journal's asynchronous effects.

## Build and checks

`node tools/build-protocol-wasm.mjs` builds the reactor with the pinned toolchain
(`tools/protocol-cargo.mjs`). It writes `engine.wasm`, `raft.manifest.json`, `bft.manifest.json` and
`protocol-artifacts.generated.ts`. Commit them with the Rust change that produced them.
`pnpm test:protocols` runs the crate's tests, including the Stateright models.
`protocol-runtime-journal.test.ts` checks the journal. [The protocol README](../protocols/README.md) lists the models and their bounds.
