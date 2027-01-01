# Private states

A topic can hold a state that nobody but its owner can read, and still change only by its rules. The log has a commitment. Whoever changes the state proves that a public program did it, in a
[hidden run](WASI_PROCESS_PROOFS.md#hidden-runs) whose input stays hidden. Every device checks the proof. No member, host or enclave is trusted with the state or for the rules, unless the topic
says so ([Without a proof](#without-a-proof)).

| | One head (`advance`) | Notes (`spend`) |
|---|---|---|
| The log has | the commitment of the state now | the commitments of all notes, and a mark for each that was spent |
| A run shows | "this became that", and what the program says | "some notes of this topic were spent, these were made", and what the program says |
| Hidden | the state | which notes, their values, and whom they are for |
| For | a balance, a limit, a game's hand: one state of one owner | what changes hands |

## In a log

```js
await app.session.bindTopic({ topic: 'purse', module: STANDARD_MODULE_IMPORTS['chronolog/private-state'],
  initialState: { head: privateHead(key, state) },              // notes: {}
  config: { program: PRIVATE_BALANCE_REF, checker, adds: 'bind', derive: { descriptors: [checker] } } })   // checker: the descriptor of `zk`
```

| Command | |
|---|---|
| `advance { proof, says? }`, `spend { proof, says? }` | `proof` is a blob: the bundle of a hidden run's proof. `says` are public words that the proof was made for, such as whom a payment is for |
| `advance { run, says? }`, `spend { run, says? }` | says what a run came to before its proof is there. The state has it under `unproven`, by its author, and doesn't move |
| `add { notes }` | puts in notes without a proof, for whoever holds the word that `adds` names (or is in the circle, or `agent`, `confirmed`). Guests don't count, unless the config says `guests: true`. What a note is worth is then that person's word |

A proof counts if the run is by `program`, ended well, and was made **for this topic, by this author and for these words**. So nobody can hand in somebody else's proof, and it can't be used in another topic. It counts once:
the head has moved on, or the notes have their marks. For `advance` the head has to be the one the run began with (`private-state:stale`). For `spend` any root that the topic ever had will do, since a proof takes
minutes and others go on meanwhile.

The program can be hidden as well, and be held to axioms that everybody sees: [HIDDEN_CODE.md](HIDDEN_CODE.md#axioms-of-a-hidden-programs-runs).

A program of one's own imports `sealedRun`, `advance` and `spend` from `chronolog/private-state` and decides what follows from what a run says, for example that `taken` is paid out in another topic (`applies`).

## From outside of the log

Whoever is given a topic's steps with their proofs can follow it without the log, its members or its program that keeps the state:

```js
import { checkPrivateHistory, verifySealedBundle } from '@chronolog/peer-session/private-history'

const { now, says, unproven } = await checkPrivateHistory({ log, topic, rules, from, steps }, verifySealedBundle)
```

`rules` is the topic's config, `from` its first state, and each step has its author, public words and proof. The answer is the commitment that these steps lead to, or an error at the first step that no proof shows. It holds for hidden
programs and their laws too ([HIDDEN_CODE.md](HIDDEN_CODE.md)).

- **The log's signers are needed for one thing: which history is the log's own.** Two histories can both be valid. The caller compares `now` with what a signed root shows for the topic ([SHOWN.md](SHOWN.md)), and `rules` with the
  config that it binds.
- `unproven` counts the notes that `add` put in. What they are worth is the word of whoever had the right.
- It reads each proof, so it takes longer the more steps there are.

### One proof for a whole history

The steps of a topic with one commitment (`advance`) can be made into one proof, as large as that of one step. `private-history` (`rust/core/private-history`) is a public program. It checks the proof of the history so far, if there is one, and those
of the next steps, in a hidden run of its own, and says to which commitment they lead:

```js
import { privateHistoryArgs, privateHistoryInput, readPrivateHistory } from '@chronolog/peer-session/private-history'

const rules = { log, topic, from, program, code, axioms }           // public
// Prove a run of PRIVATE_HISTORY_REF with privateHistoryArgs(rules) on
const stdin = privateHistoryInput({ earlier, steps })               // hidden runs with their proofs, as `readableRun` makes them. `earlier`: what this gave the last time, or nothing
// Whoever checks that proof
const { now, steps, words } = readPrivateHistory(opened, rules)
```

- **It says no less than all proofs together.** Each step is by the topic's program, for this topic, and begins where the one before ended. `words` is a hash of who took which step with which public words and what it said. Whoever is told
  these computes the same one (`privateHistoryWords`).
- **It can go on from any point,** by whoever has the last proof and its openings. The older proofs aren't needed any more.
- **By which program the earlier parts were made** a program can't check of itself, since none knows its own hash. So each run says which one proved the parts before (`by`), and `readPrivateHistory` takes only its own.
- Laws of a hidden program (`laws`) are proved once and not here. Histories of notes (`spend`) have no such proof yet: it would have to know every mark that was spent.
- No proof of it can be made yet: the prover has no way to fold a proof that a run took ([Runs that take other proofs](WASI_PROCESS_PROOFS.md#runs-that-take-other-proofs)). It is tested with stand-ins.

### From one root to another

A signed root says what a topic's state is, and its signers are believed for that. `root-follows` (`rust/core/root-follows`) takes a part of that away: it shows that what a later root has of the topic follows, by the topic's rules,
from what an earlier root had. It reads the topic's commitment and the hash of its program under both roots, the bytes of that program, and the one proof of the history between:

```js
import { readRootFollows, rootFollowsInput, rootFollowsRows } from '@chronolog/peer-session/root-follows'

const { rows: [from] } = await app.show(domain, rootFollowsRows(topic))   // `to`: the same, later
const { program } = await app.showBinding(topic)
const stdin = rootFollowsInput({ log, topic, named: false, program, from, to, history })
// Whoever checks the proof. `reducer`: the module of `chronolog/private-state` that they go by. `image`: what the steps were proved by, null for the reference guest
const { log, from, to, topic, rules, steps } = readRootFollows(opened, { reducer, image: null })
```

- **The rules are the log's own.** They are read from the binding that both roots name, so nobody can show a history by other rules. That the topic had them all the time between isn't said, and doesn't matter: each step was proved by them.
- **Whoever reads it has to compare the rest:** `log`, `from` and `to` with roots that the log's signers signed, the `topic`, and `rules.program` with `code` and `axioms` with the rules that they mean. Whoever binds a topic picks
  all of these. `readRootFollows` compares the reducer and the images alone, and takes no image that wasn't named: one of somebody's own could have proved any step.
- `named: false` keeps the topic's name hidden, and its commitments are never shown.
- **The signers are still needed for this:** that these are roots of the log at all, which one is the newest, and that a step was asked for by its author. The proof has the author's id (`words`) and not their signature.
- **It is about one topic.** Of the rest of the root it says nothing. Topics whose reducer is JavaScript, or that go by their members' word, have no such proof.
- `laws` of the binding aren't looked at. If there are any, `rules` has them with their `keeper`, and the reader asks for their proofs (`kept-code`) too.

## Without a proof

A proof takes minutes. A topic can go by its members' word in place of it. **That is not zero knowledge**: they see the state, and enough of them together can make something false pass. The config has
`members: [ids], needs: 2` in place of `checker`, never both, so nothing falls back from a proof to a word.

1. The owner makes the same hidden run, stores it as a blob with the fields open that a proof would open (`showWasiProcessRun`), and sends `advance { run, says? }` or `spend { run, says? }`. The run waits.
2. The owner gives the members the input and the salt, encrypted. Each runs it too, and sends `vouch { author, run }` with the name of the run that came out **for them**.
3. With the last one that it needs, the state moves on. Its `by` has who vouched.

`vouch` is a command like any other. The log's own signatures, order and rights are all that it rests on, and there is no other signed statement. An enclave can be a member too: it has a key, and signs commands with it. Whoever
puts that key into `members` has to have checked its maker's quote, and nothing here does that for them yet.

## The owner's side

```js
import { advanceInput } from '@chronolog/peer-session/private-state'

const { said, shown, proven } = await app.privateStep({ topic: 'purse', command: 'advance', input: advanceInput({ key, state, nextKey, asks }), says })
```

The device runs the program and sends what it says at once (`shown`). It makes the proof meanwhile ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)), on the session's run lane if it has one (`derive.runLane`), and sends that too
(`proven`). **Nothing waits for a proof:** the next step can go on from one that has none yet, and the proofs are made and sent in the order of the steps. The input, the key and the salt stay on the device.

- **Until the proof is there, others have only the author's word.** Whoever acts on a step before then believes its author. A state that was moved never has such a step in it.
- **The proof needs this device to stay on until it is made.** After a reload nobody can make it, and the step has to be made again from the same state. Up to 16 runs of an author stay under `unproven`.
- What the program refuses is not sent (`PRIVATE_STEP_REFUSED`).

To make the run elsewhere, `privateStateRun({ log, topic, author, says })` says how to start it, what it is for and what its proof opens.

**Whoever loses the key or the state can't go on, and nobody can help them:** the log has neither. Keep both before the command is sent. Each key is 32 random bytes and is used for one state or one note only.
A note is made for `privateNoteOwner(secret)`; its maker tells the owner `key` and `value`, encrypted. They see the note then, but only the owner knows the secret, so only the owner can spend it or see when it was spent.

## Programs

`rust/core/sealed-guest` has what such a program needs: a start without a standard library, `advance` and `spend`. The rules are one function. This is the whole of `private-balance`:

```rust
advance(input, |state, asks| {
    let (has, takes) = amount(state).zip(amount(asks)).ok_or("private-balance:input")?;
    let left = has.checked_sub(takes).ok_or("private-balance:too_little")?;
    Ok((left.to_le_bytes().to_vec(), format!("{{\"taken\":\"{takes}\"}}")))
})
```

- **All that isn't opened is the owner's to choose**: the input, but also the clock, the environment and the drive. A program must not go by them as if they were true. What has to be true stands in `says`, which the log checks, or
  comes in the input with a proof of its own.
- It says only what may be known. A refusal is an exit code other than 0, and then the log takes nothing.
- `private-notes` keeps amounts: as much comes out as went in, less what leaves the topic (`leaves`).

## What others see

- That somebody changed the state, when, and who sent the command. **The author isn't hidden.** For notes, that links a spend with its sender, though not with a note. Whoever wants neither sends it from a key made for it.
- What the program says, `says`, and the run's limits.
- How many notes a run spent and made. A program that always makes the same number, some of them worth nothing, hides that too.
- How well proofs hide is [our own claim](WASM_NATIVE_PROOFS.md#for-reviewers). Neither the proof system nor these programs were reviewed by anybody else yet.
  **Nothing of value should depend on it before that.**
