# Hidden programs

A log can keep its program to itself and still say something of it that nobody has to take on trust. The program that says it, `bound-code`, is public (`rust/core/bound-code`). It reads the
hidden parts in a [sealed process proof](WASI_PROCESS_PROOFS.md#sealed-runs), and only its answer is opened.

```js
import { boundCodeAsk, readBoundCode } from '@chronolog/peer-session/shown'

const stdin = boundCodeAsk({
  binding: await app.showBinding('ledger'),      // SHOWN.md §8. Stays with the owner, like all of this input
  among: null, topic: false, unchangedSinceMs,
  runs: [key],                                   // the key of `module` of a sealed run by the hidden program
  claims: [['builtins-within', []], ['imports-within', []]],
})
// The owner proves a run of BOUND_CODE_REF on it with a salt and the checker's purpose, and opens `module`, `limits`, `outcome` and `stdout`
const said = readBoundCode(opened)               // the checker, with what `verifyWasiProcessSealedProof` opened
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
| `modules` | Commitments to the bound module. If one is `sealed.module` in the journal of another sealed run, the bound program made that run |
| `claims` | What is so of the program |

| Claim | Of what |
|---|---|
| `builtins-within`, `imports-within`, `interpreter` | The binding: what the sandbox gives the program besides its state, which modules it loads, and what runs it |
| `wasm-imports-within`, `wasm-memory-pages` | The module's own bytes, if it is WebAssembly: which functions of its host it can call at all (`module.name`), and the most memory it can have. A module without a limit, or that imports a table or global, has no such claim |

- **What it doesn't say:** what the program computes. For that a run is checked, or a proof about the code. It doesn't say either that the log's state is what the program makes of its entries.
- **What stays visible:** that somebody asked `bound-code`, the limits of the run, and in `under.logs` how many logs there are to choose from. With `under.root` the log is known.
- **How well it hides** is what the proof system's authors claim, and nobody has written down a proof of it ([Sealed runs](WASI_PROCESS_PROOFS.md#sealed-runs)).
- **Cost:** 0.4 million fuel under a root, 25 million with the signatures. `bound-code` is public, so its translated program (jet) may prove it.
