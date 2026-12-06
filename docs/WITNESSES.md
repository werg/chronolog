# Execution and complete-query witnesses

A session can export the signed input cut, pinned program dependencies and exact query results for another owner to check. The producer uses one retained live computation. The receiver authenticates the originals and evaluates the same `TopicKernel`, interpreter and query programs in an isolated content store.

This is authenticated replay evidence. It is not a succinct general-computation proof, a settlement certificate, or a zero-knowledge disclosure mechanism. The optional `@chronolog/peer-session/proofs` entry also exposes the separately qualified narrow sequence-proof verifier; those receipts have their own supported statements and do not certify arbitrary application execution.

## Capture from the application owner

```js
const queries = [{
  topic: 'tasks',
  input: { query: 'board', arguments: null },
}];
const result = await session.createWitness({ queries });
if (result.kind !== 'created') {
  // Missing inputs, unsupported capacity/runtime, and invalid input remain distinct.
  throw new Error(JSON.stringify(result));
}
const { witness, statement, id } = result;
```

The capture retains one committed revision while reading original signed facts, including cold packed and decrypted private originals. It takes the fact IDs from that revision's interpreter input, so a newly arrived pending fact cannot be mixed into an older query result. It captures the query's state, execution ledger, interpreter context and resource roots together. Later local writes do not alter the exported computation.

Producing this witness does not replay the source history or re-run reducers. It executes the requested queries and performs an explicit bounded walk of retained content dependencies. Ordinary queries and materialization do not install a witness observer or traverse that closure. Repeated source exports reuse the owner's already executed state, while each export still packages the complete originals required by general retrospective interpretation.

Queries used as evidence run in the consensus query lane. Local retained-history tables and local timeouts are not part of their statement. Local and consensus query caches have distinct keys; a previously displayed local query cannot satisfy an evidence query. Normal read views retain their original presentation behavior.

The owner attachment forwards `createWitness` only when the attachment has replication access and unrestricted query access. A named-query allowlist is insufficient because the witness can contain other original application inputs.

## Verify the intended statement

```js
import { verifyExecutionWitness } from '@chronolog/peer-session/proofs';

const checked = await verifyExecutionWitness({
  kernel: { genesis: expectedGenesis, cas: receiverCas, sqliteDriver },
  expected: { revision: requestedRevision, queries },
  witness,
});
if (checked.kind !== 'verified') throw new Error(JSON.stringify(checked));
try {
  const completeResults = checked.statement.queries;
  // Use the independently checked results for the application's stated purpose.
} finally {
  checked.candidate.dispose();
}
```

The receiver selects the expected genesis, exact revision and complete query list. A statement binds query input as well as result. A named SQL range, absence query or aggregate is checked by re-executing the entire query; authenticating a few returned rows would not establish completeness. Deterministic query rejection codes and details are also part of the statement.

Verification imports only the witness's authenticated nodes into a closed CAS view. A warm ambient receiver store cannot hide an omitted dependency. A changed node, result, predicate, original fact, revision or scope fails verification or produces an explicit missing requirement. The returned `VerifiedRevision` is a process-local capability produced by replay, never a trusted serialized flag.

Supply the runtime declared by the source definition. In Node, `createReplaySqliteDriver` from `@chronolog/peer-session/kernel` loads the standard SQLite driver lazily; browser and worker callers can pass the declared static WebAssembly module. A missing or differently pinned runtime is a capability requirement, not a different valid business result.

Successful replay establishes correctness for that input cut. It does not show that the producer disclosed every fact in existence, that the cut is fresh, or that its outcomes are irreversible. Common on-log settlement evidence must independently establish the relevant input boundary. `session.settledReadView()` captures that verified frontier with its final view; its `membership` stability label must not be interpreted as a stable outcome for an arbitrary retrospective interpreter. A `prefix` capture additionally requires immutable genesis `executionEnvironment: 'on-log'`, the exact chronological interpretation, complete certified inputs, and a whole-log settlement for private state. This environment permanently rejects `ctx.observe`, `ctx.keyExposures` and `ctx.mountQuery`, including caught or nested calls, and excludes external interpreter views and proposal context. Empty evidence today does not establish that restriction: dependency-capable owners retain `membership` stability. To use foreign information in an on-log workflow, author the reviewed value and its evidence reference as a new command; it then has an explicit position in the same settled history.

## Disclosure, capacity and continuation

Private originals and private content are plaintext inside a disclosed witness. Choosing one small query does not make the accompanying history private. Export only to a recipient authorized to receive the complete disclosed cut. Knowledge of a hash alone never grants access to private bytes in another log's source store.

The default witness budget is 16,384 CAS nodes, 64 MiB of canonical transport data and 64 queries. A caller may choose a smaller budget. A resource limit reports `unsupported`; it must not be reinterpreted as a rejected application command or fabricated absence. Missing original operations are distinct from missing CAS nodes. Expanding a deliberately incomplete cut requires a new producer statement.

For explicit continuation or adoption, use the same prepared computation:

```js
const prepared = await session.prepareInterpretation();
if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared));
try {
  const result = await prepared.candidate.createWitness({ queries, continuation: true });
} finally {
  prepared.candidate.dispose();
}
```

`prepareInterpretation` explicitly reconstructs an independently reusable candidate from retained originals. Once prepared, its `createWitness` queries the existing frozen candidate without a second replay. Complete continuation publication includes original evidence and dependency closure; the receiver regenerates the continuation root before adoption. Ordinary adoption uses the existing fenced frontier store. The optional destination CAS must have the same log scope.

General interpretation can reorder, omit or reinterpret old commands when later facts arrive. Keeping the original signed input cut is therefore part of continuation correctness. This implementation does not claim history-free cold verification for arbitrary QuickJS/SQLite programs.

## Interpreter resource policy and scaling

The pinned interpreter binding accepts the same `FuelPolicy` as a reducer binding. Its complete `derive` invocation uses the shared resolver, including its nested calls and host operations. `{ mode: 'unmetered' }` works only when the exact resolved module reference appears in the initial `$reducers.unmetered` list. A different source cannot inherit that permission. `createLogGenesis({ fuel: 'trusted' })` explicitly compiles the corresponding declaration; the runtime does not infer permission from a host-side standard-library allowlist.

A receiver's `verificationMaxFuel` rejects unmetered or larger declared invocations before execution. Default chronology retains its existing indexed path. An explicitly metered chronological interpreter runs through the pinned program so that its requested cap is honored. Private exact chronology receives the same unwrapped public-and-own-input semantics; general private interpreters use the separately qualified scoped execution contract.

Fuel is the runtime's deterministic interruption and host-work budget, not an instruction-by-instruction wall-clock estimate. Unmetered code still has deterministic memory/state limits and a local stuck-runtime watchdog. It does not have unlimited capacity.

General `derive` currently receives the complete cut again after a changed input set. A retrospective program may reorder or reject any old command, so treating every added fact as an append would change its semantics. The live witness path avoids replay on export; it does not make arbitrary interpretation incremental. A future resumable interpreter optimization needs a pinned transition contract binding its prior input/context and exact additions/removals, with evidence that the result refines full derivation. A separate host-side authority shortcut would not establish that equivalence.

## Checked boundaries

The production tests in `packages/verify/src/live-session-witness.test.ts` cover live owner capture without reducer replay, context coherence across later writes, isolated receiver replay, tampered query results, and cold packed private SQL inputs. `execution-witness.test.ts` covers complete ranges, absence, aggregates, rejections, retries/conflicts, missing dependencies, private scope, continuation/GC and budget exhaustion. The owner transport test exercises both a successful MessagePort export and capability denials.

The Lean contracts in `specs/lean/ChronologCore.lean` are separate assurance. The read-program induction proves that a completed authenticated sub-oracle evaluation equals the corresponding full-oracle evaluation. The atomic publication lemmas apply to the stated abstract fence/update transition. The two public-projection equalities are definitional obligations: the mathematical function is explicitly given only public input. They do not prove that the TypeScript implementation enforces that projection, that CAS isolation is implemented correctly, or that the entire runtime refines the model. The real scoped execution and adversarial tests supply additional implementation evidence; they do not turn those equalities into a whole-system proof.
