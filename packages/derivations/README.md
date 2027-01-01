# `@chronolog/derivations`

Verifiable computation derivations, claims, challenges, sanctions, and disclosure-scoped clean-fork SQLite-CAS reconstruction (`reconstructCleanForkDb`, from `@chronolog/derivations/clean-fork`) that rebuilds only permitted live tables and FTS indexes with zero leaked deleted bytes or freeblocks.

## Asking somebody else for a run (`@chronolog/derivations/runs`)

The formats of [private computing, phase 1](https://github.com/werg/chronolog/blob/main/docs/PRIVATE_COMPUTE_PHASE1.md#3-formats): a request names a run and who may do it, its input is sealed to that executor, and 40 bytes say what came out.

```ts
import { openOutput, openWork, runRequest, runRequestId, saidOf, sealOutput, sealWork, unitsOf } from '@chronolog/derivations/runs'

// The asker. `store` keeps bytes as content and gives their reference
const { key, draft, box } = await sealWork(work, runId, { maxFuel: 5_000_000, runs: { mode: 'trusted', executor } }, executorKey)
const request = runRequest(draft, await store(box))

// The executor
const opened = await openWork(request, box, mySecretKey, record => runIdOf(readRunRecord(record)))
const said = saidOf(opened.salt, resultOfRun(ran), unitsOf(ran.output, request.maxFuel))
const delivered = await sealOutput(opened.key, runRequestId(request), { output: ran.output, nodes })

// The asker again
const { output } = await openOutput(key, runRequestId(request), delivered)
```

- **Keep `key`** until you have the output. It opens the input and the output, and nothing else does.
- **The executor reads the input.** In a dispute `makeOpening` shows it to checkers too.
- **Units are in clear.** If a program's fuel depends on its input, a guess of the input can be tried against them.
- **The sealing is our own composition** of ML-KEM-768 in HPKE, HKDF-SHA256 and AES-256-GCM, and awaits a review from outside. What is checked by machine is in [`sealed_run.pv`](https://github.com/werg/chronolog/blob/main/specs/crypto/README.md#coverage).

`runs.vectors.json` holds test vectors for a second implementation. After a change of a format, write them anew with `WRITE_RUN_VECTORS=1 pnpm vitest run packages/derivations/src/runs.test.ts`.

Zero native C/C++ builds. Runs in Node.js, browsers, and edge runtimes.
