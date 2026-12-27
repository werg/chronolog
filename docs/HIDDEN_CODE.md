# Hidden programs

A log can keep its program to itself and still say something of it that nobody has to take on trust. The program that says it, `bound-code`, is public (`rust/core/bound-code`). It reads the
hidden parts in a [hidden run](WASI_PROCESS_PROOFS.md#hidden-runs), and only its answer is opened.

```js
import { boundCodeAsk, readBoundCode } from '@chronolog/peer-session/shown'

const stdin = boundCodeAsk({
  binding: await app.showBinding('ledger'),      // SHOWN.md §8. Stays with the owner, like all of this input
  among: null, topic: false, unchangedSinceMs,
  runs: [key],                                   // `runKey(salt, 'program')` of a hidden run by the hidden program
  claims: [['builtins-within', []], ['imports-within', []]],
})
// The owner proves a run of BOUND_CODE_REF on it with a salt and the checker's `place`, and opens `program`, `limits`, `outcome` and `stdout`
const said = readBoundCode(open)                 // the checker, with what `verifyWasiProcessProof` gives as `open`
```

`readBoundCode` takes only the words of `bound-code` itself, and only if it exited with 0. The checker compares what `said` names with what it asked for. An answer names everything that it claims, and the program
exits with 1 and an empty output if any of it isn't so.

| `said` | Means |
|---|---|
| `under.root` | The binding stands in the authority under this root. **Whose root it is, the proof doesn't say.** The checker needs the word of the log's signers for it, and so knows the log |
| `under.logs`, `throughMs` | (`BOUND_CODE_SIGNATURES_REF`, `among`) The signers of one of these logs signed it. Which log stays hidden |
| `topic` | The topic, or null if it isn't said |
| `unchangedSinceMs` | The program has been the same since then or longer |
| `sealed` | It is shown that nobody can change the binding any more |
| `modules` | Leaves of the bound module. If one is the `program` leaf of another hidden run, the bound program made that run |
| `claims` | What is so of the program |

| Claim | Of what |
|---|---|
| `builtins-within`, `imports-within`, `interpreter` | The binding: what the sandbox gives the program besides its state, which modules it loads, and what runs it |
| `wasm-imports-within`, `wasm-memory-pages` | The module's own bytes, if it is WebAssembly: which functions of its host it can call at all (`module.name`), and the most memory it can have. A module without a limit, or that imports a table or global, has no such claim |

- **What it doesn't say:** what the program computes. [Axioms of its runs](#axioms-of-a-hidden-programs-runs) do. It doesn't say either that the log's state is what the program makes of its entries.
- **What stays visible:** that somebody asked `bound-code`, the limits of the run, and in `under.logs` how many logs there are to choose from. With `under.root` the log is known.
- **How well it hides** is what the proof system's authors claim, and nobody has written down a proof of it ([Hidden runs](WASI_PROCESS_PROOFS.md#hidden-runs)).
- **Cost:** 0.4 million fuel under a root, 25 million with the signatures. `bound-code` is public, so its translated program (jet) may prove it.

## Axioms of a hidden program's runs

What a hidden program does is held to axioms that everybody sees. The proof of the program's own run opens nothing. `run-axioms` (`rust/core/run-axioms`) is public. It reads that run in a hidden run of its own,
checks its proof and the axioms, and says [the run's name](RUN_STATEMENT.md). [The first proof becomes a part of the second](WASI_PROCESS_PROOFS.md#runs-that-take-other-proofs), so one is left, and nobody but
the owner sees the program, its input or its output.

```js
import { privateCode, runAxiomsArgs, runAxiomsInput, readRunAxioms } from '@chronolog/peer-session/run-axioms'

const axioms = [
  ['between', ['output', 'state', 'accounts', '*'], 0, null],                       // no account is below 0
  ['sum', [['output', 'state', 'accounts', '*'], ['output', 'says', 'fee']], '=', [['input', 'state', 'accounts', '*']]],
  ['between', ['output', 'says', 'fee'], 0, 10],
  ['changes', ['input', 'state'], ['output', 'state'], ['accounts']],               // and nothing else changes
]
```

| Axiom | Holds if |
|---|---|
| `['same', a, b]` | two values are equal |
| `['in', path, list]` | each value is one of the list |
| `['between', path, min, max]` | each is a whole number within these. Null is no limit |
| `['sum', paths, '=' or '<=', paths]` | all numbers at the first paths together are equal to, or no more than, all at the others |
| `['names', path, names]` | each is an object with no other names |
| `['changes', a, b, names]` | two objects are the same but for what stands under these names |

- A path begins with `input` or `output` (what the program read and printed, as JSON) or another field of the run that is opened to `run-axioms`, such as `reads`. `'*'` is all there are.
  Numbers are whole, or whole numbers written in a text.
- An axiom about something that isn't there doesn't hold. Neither does one that nobody knows, or an empty list. The program exits with 1 then, and there is no answer to prove.
- The run has to show that it took no other proofs (`given`), or there is no answer (`run-axioms:given`).
- The output's `says` is shown to everybody. The hidden program puts there what may be known.
- **It is a rule for each run, and no proof about the program.** That it would keep the axioms on an input that nobody tried isn't said. A log that takes only steps with such a proof needs no more: whatever the program
  is, the log's state has kept them at every step.

### In a log

`chronolog/private-state` ([PRIVATE_STATE.md](PRIVATE_STATE.md)) holds a topic to them. Its config has `program: RUN_AXIOMS_REF`, `axioms`, and `code: privateCode(codeKey, values)`. The hidden program reads
`{"state":…, "asks":…}` and prints `{"state":…, "says":…}`. Each step is `advance { proof, says? }`, the proof of `run-axioms`. The log takes it if it holds and is for this topic, the
axioms are the topic's, the state before is the log's, and **the code is the topic's code**. Axioms may speak of `words`, the public words of the command, and of `author` too.

`code` is a commitment to everything that a run is given besides its input: program, arguments, environment, grants, limits, and what it read of the drive. The program alone would say little: an interpreter
with another script is another program. A run that took other proofs (`given`) has no code: its proof shows that there are such proofs, not that the program had one in its hands, so on one input it could say two things
(`run-axioms:code`). So the state is what one hidden program makes of the owner's commands, one after the other, and each time the axioms held.

The hidden run is proved on the reference image, since a jet's image names its program. That costs about 250 to 300 cycles for each byte of the hidden module and 25 for each unit of its fuel, so it is for small programs as yet.
`run-axioms` itself is public and may be proved on a jet. No proof of either has been made and measured yet.

## A hidden program that was proved to keep a law

Axioms of runs say what a program did. A machine-checked proof says what it does **whatever it is asked**: the program's bytes keep a promise, for every input and in every state. Whoever has such a proof can let others know
that it holds, and show neither the program nor the proof. Two runs are proved, both hidden:

1. The law's checker, a public program, reads the statement about the hidden program in its arguments and the proof on its input. It ends with 0 if the proof holds. This run opens nothing.
2. `kept-code` (`rust/core/kept-code`), public too, reads that run and checks its proof. It sees that the checker was the law's, that it was asked for just this law of just this program, and that it passed. It then links the program with
   the law's shell and says which module that makes: by the leaf of `program` in the runs of it, or by the `code` of a topic.

```js
import { keptCodeArgs, keptCodeInput, lawCheckerArgs, readKeptCode } from '@chronolog/peer-session/kept-code'

const law = { checker, statement: '"Kept.program" : "Wasm.Promise.FileKeeps" "Fund.Passes" ({file})', shell }   // public. `checker` and `shell` are refs of modules
// 1. The owner proves a run of `checker` with lawCheckerArgs(law, program) and the proof as its input
// 2. and a run of KEPT_CODE_REF with keptCodeArgs(law) on
const stdin = keptCodeInput({ run, program, shell: shellBytes, codes: [{ codeKey, values }] })
// Whoever checks the second proof, which has the first in it
readKeptCode(opened, { law, of: topicConfig.code })     // throws unless the program behind `of` keeps the law
```

A `chronolog/private-state` topic with a hidden program (`code`, `axioms`) can ask for this itself. Its config names `laws: [{ checker, statement, shell, image? }]` and `keeper: { program: KEPT_CODE_REF, image? }`, and
it takes no step (`private-state:law`) before `keep { law, proof }` has brought a proof for each law, about the topic's own `code`. Anybody may send them. With another code or another law in the config they have to
be brought again.

- **What has to be right:** the law's checker, the statement as somebody reads it, the model of WebAssembly that it speaks of, and `link`, which gives the program the host that the model describes. Whoever has the hidden
  program needs no trust: a false proof has no run that ends with 0.
- **What it says is about the program, and not about the shell.** The shell reads what a log gives the program and hands on what it answers, and the law's owner writes it. A program that is to run in a log needs a shell
  that is a WASI command. The program itself can't call WASI.
- **What stays visible:** which law it is, and that some program was proved to keep it.
- **It is proved once for a program,** not at each step. Afterwards a topic goes on as it did, with the same `code`.
- The checker's run may have had nothing but its arguments and its input: no other variables, no files, and no other proofs.
- The checkers are those of Chronolog Rattle, as commands (`antt/image/command.sh`). A law names a checker by the module that runs, so one that throws or catches would have to be named by what Chronolog lowers it to. `rust/core/kept-code/src/link.rs` has to make the same bytes as `link` of `@chronolog/proof-checker`, and
  `rust/core/kept-code/tests/linked.json` holds it to that.
