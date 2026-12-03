# Derivations, claims, challenges and sanctions

Chronolog has one model for every derived value: reducer packages built from source, page publications built from a source commit, state and control snapshots, and notary checkpoints. Each is a **derivation** (a pinned function applied to pinned inputs). A signer vouches for its result with a **claim**. Anyone who re-derives it can **challenge** the claim, and a dishonest signer is **sanctioned**. Verification stays optional: a client that trusts its page's policy uses claimed outputs and state without history and without recomputing anything.

## The model in brief

1. **Derivation.** A `chronolog-drv/v2` node names a pinned `fn`, pinned inputs (private ones salted), params and limits. `profile` says how to re-run it: `quickjs-inline`, `wasi-cas-v1` (including the pinned esbuild-wasm packer), `chronolog-replay-v1` (snapshots and checkpoints), or `external` (not re-runnable, so `verifiable: false`).
2. **Claim.** A signer vouches `{ kind, drvRef, outputRef, runtime, steps? }` with an ML-DSA-65 signature. Sealed snapshots carry their sealer's claim in the bundle header.
3. **Use.** Clients choose `trust`, `sample` or `full`. A trust client uses authorized claims and state without history, with no recomputation on the fast path. A cautious client re-derives, and its own output wins.
4. **Replay derivations step from state.** They step from a previous computation (`base`) or from an accepted state without history (`state`), replaying only later ops. Coverage has one format: a history v3 root or a `chronolog-coverage/v1` blob.
5. **Challenge.** Anyone who re-derives a different output can dispute the claim in `$builders` in one of two ways:
   - **Proof:** a replay claim with `steps` is settled by one non-interactive step proof, which the kernel verifies before the reducer runs.
   - **Quorum:** any other claim is settled by at least two independent verifiers, excluding both parties.
6. **Sanction.** Whoever the verdict shows wrong is distrusted or loses roles. Sanctions are reversible state.
7. **Reopen.** No verdict is final. New verifiers, versions, evidence or proofs reopen it, and a reversal swaps the sanctions. A known-bug `fault` declaration pardons everyone a verdict sanctioned and forces re-derivation of everything that used the buggy function.

## Contents

- [Derivation nodes](#derivation-nodes)
- [Salted private inputs](#salted-private-inputs)
- [Claims](#claims)
- [Where derivations appear](#where-derivations-appear)
- [Verification policy](#verification-policy)
- [Challenges](#challenges)
- [Sanctions](#sanctions)
- [Reopening verdicts and known bugs](#reopening-verdicts-and-known-bugs)
- [Step commitments and one-step proofs](#step-commitments-and-one-step-proofs)
- [Non-reproducible derivations](#non-reproducible-derivations)
- [Design notes and trade-offs](#design-notes-and-trade-offs)

## Derivation nodes

A `chronolog-drv/v2` node is canonical CBOR in the CAS:

| Field | Meaning |
|---|---|
| `fn` | The pinned function (`cas:sha256-…`): a builder package, a WASI module, the replay engine descriptor, or an identifier of an external tool. |
| `profile` | How `fn` runs: `quickjs-inline`, `wasi-cas-v1`, `chronolog-replay-v1`, or `external` (not runnable by Chronolog). |
| `inputs` | `[{ name, ref }]` for public inputs, `[{ name, salted, sealed, group, epoch }]` for private ones, sorted by unique `name`. |
| `params` | Canonical JSON parameters. |
| `limits` | `maxMemoryBytes`, `maxFuel`. |
| `verifiable` | `false` for an `external` build, `true` otherwise. |

`evaluateDerivation()` runs a node deterministically (CAS to CAS) and memoizes `drvHash -> outputHash` only for complete recomputations. `derivationInputRefs(node)` and `derivationInput(node, name)` read public inputs.

## Salted private inputs

A node in the public partition (served by mirrors, readable by the blind host) must never confirm a guess about private content: the plain hash of a private tree is computable by anyone who guesses its bytes. So a private input is stored salted:

- `salt = HKDF-SHA256(epochKey, info = "chronolog/drv-salt/v1:<group>:<epoch>")`
- `salted = sha256(salt ‖ hash)`
- `sealed = AES-256-GCM(HKDF(epochKey, "chronolog/drv-seal/v1:<group>:<epoch>"), nonce = salted[0..12], hash)`

The node records the key group and epoch. A member opens the input with that epoch key (`openSaltedDerivationInput`, or `evaluateDerivation({ saltKeys })`) and the opening is checked against `salted`. With the key chain, members reach old epochs' keys, so old nodes stay openable. The host and the public see only `salted`, which is not a CAS link. The seal is deterministic (synthetic IV), so every member who salts the same input builds the same node bytes and the same `drvRef`.

Salting is the default: `putDerivationNode(cas, node, 'public')` rejects an unsalted input that the store holds only in the private partition (`DRV_PRIVATE_INPUT_UNSALTED`). Build input lists with `derivationInputs([{ name, ref, private: { group, epoch, epochKey } }, …])`. Public inputs stay unsalted. A node stored in the encrypted partition (for example the replay derivation of a private log's state) is sealed as a whole and does not salt its inputs.

## Claims

A claim is one signed statement `{ drvRef, outputRef, signer, kind }` in the envelope `chronolog-attestation/v1` (`signClaim`, `verifyClaim`, `claimId`). Kinds:

| Kind | Derivation | Output |
|---|---|---|
| `build` | A reducer or library package built from source | `chronolog-pkg/v1` |
| `publication` | A page release built from the source commit's tree | `chronolog-tree/v1` |
| `state` / `control` | A state or control snapshot (`chronolog-replay-v1`) | `chronolog-replay-output/v2` (state root, history digest) |
| `checkpoint` | A notary or quorum history checkpoint (`context` holds the checkpoint payload) | as `state` |
| `audit` | A verdict (`approved` / `revoked`) on an output, optionally naming the derivation reviewed | n/a |

Build receipts, audit receipts and checkpoint signatures are all claims: there is one signer, one verifier and one id (`sha256("chronolog/claim-id/v1:" ‖ signer ‖ ":" ‖ message)`, the same in TypeScript and in `chronolog/builders`). Mirrors serve derivation claims under `/derivations/:drvHash` and audits under `/audits/:outputHash`. Trusted signers that contradict each other make `resolveTrustedBuildOutput` return no output, so the caller re-derives.

## Where derivations appear

- **`$reducers`:** a binding references `{ module (the outputRef), derivation? }`. The package itself carries no provenance. Under `chronolog/builders:attestedReducers`, build claims must name the binding's derivation.
- **`$publications`:** a release built from source carries `treeRoot` (the outputRef), `derivation` and a `publication` claim signed by the publisher or a `$builders` builder. `putPublicationDerivation()` builds the node: the input is the source commit tree, salted when the source is private. `publicationProvenance()` signs the claim.
- **State and control snapshots:** a bundle that carries a derivation also carries the sealer's signed `state` / `control` claim in its header (`header.claim`, verified on read). When replay disproves the bundle, its rejection (`session.snapshotRejections`) includes that claim, so the client can challenge the sealer on-log. Replay derivations are incremental. Their inputs are the previous checkpoint (`base`, an exact prior computation) plus the delta (`operations`), with the cumulative `history`, `genesis`, admission `context` and pinned `resources` (the reducer packages and state pages the replay reads). Re-deriving a challenged step re-runs only that step. A bundle sealed by its `sealer` is a `state` or `control` claim.
- **State-only base:** a replica booted from a snapshot that carried no derivation holds the state but not its history. Its checkpoints, forks and derivation-bearing exports step from that state: input `state` (a `chronolog-replay-state/v1` record naming the frontier cache, its state and history roots, and its `coverage`) in place of `base`. `history` then equals `operations`, the ops after the state. Later steps chain with `base` and carry the same `state` input forward, so a step's coverage is read from its own node, never by walking the chain. No step needs the prefix history, so the 100,000-op limit applies only to the ops a single step replays. A forged state (topics that do not match its root) is refused (`REPLAY_STATE_BASE_INVALID`). The state is a claim like any other: re-deriving the step proves only the suffix, so the state's own trust (its seal, or an earlier challenge) still applies.
- **Coverage:** one representation end to end, used by snapshot headers, replay steps, the server archive manifest and the frontier's covered set. It is either a `chronolog-history/v3` root (ops with their signed bodies) or a `chronolog-coverage/v1` blob (sorted op ids with their `computeIncludedSetDigest`, for state held without history). `readCoverageIds(cas, ref)` reads either; `replayHistoryHas` / `replayHistoryIds` read a v3 root from its bucket headers alone.
- **Notary checkpoints:** a `checkpoint` claim whose `context` is the checkpoint payload (`signAdmissionCheckpoint`). `$admission` verifies it as history-admission evidence.

## Verification policy

Every client picks a mode (`createApplicationSession({ derivationVerification })`, `session.derivations`, `new ClaimVerifier({ mode })`):

| Mode | Behaviour |
|---|---|
| `trust` (default) | Use any claim or seal the page's policy authorizes, with zero recomputation. Recompute only when no authorized claim exists. |
| `sample` | Like `trust`, but re-derive a `sampleRate` fraction (default 0.1) and every challenged or contradicted claim. |
| `full` | Re-derive everything. Every foreign snapshot bundle, even an administrator's, is adopted only provisionally and replayed. |

The page's half of the policy is `$admission.snapshotTrust` (`verify` / `administrators` / `none`), which every admission preset keeps. It says which seals a `trust` client adopts without replay. A client always serves reads from the adopted state at once; verification runs off the fast path.

How a client accepted an output is one vocabulary (`ClaimVerification`, also `ReplayCheckpointBase.verification`): `replayed` (recomputed here), `admitted` (an authorized claim, admission evidence, or a seal by this device), or `administrator-trusted` (a current administrator's seal under `snapshotTrust: 'administrators'`).

**On a mismatch a client uses its own recomputed output, never the claimed one.** It distrusts the signer locally (`session.derivations.locallyDistrusted`), and it can publish a challenge (`ClaimVerifier.challengeFor(mismatch, me)`). A snapshot that replay disproves is discarded, reported in `session.snapshotRejections`, and its sealer is distrusted. From then on that sealer's bundles are only provisional.

### Strict replay ancestry for independent verification

Call `evaluateDerivation({ ..., replayOptions: { requireVerifiedAncestry: true } })`
or `runReplayDerivation(drv, cas, partition, { requireVerifiedAncestry: true })`
when a foreign computation must be independently verified from its root genesis.
The evaluator recursively replays every base computation and rejects state-only
bases anywhere in the ancestry, even if a caller previously labeled their state
`replayed`. It also rejects nonempty `trustedReplayBases` and currently rejects
branched genesis/origin provenance: a signed rewrite or origin state commitment
does not independently establish the branch's source computation.

Strict evaluation bypasses both reads and writes of the legacy derivation memo.
That memo may contain compatibility replay results rooted in asserted state, so
an existing cached output cannot establish the stronger ancestry guarantee.
The option belongs to the evaluator; a declaration inside a CAS object cannot
enable a trust shortcut or certify its own provenance. Default evaluation keeps
the existing compatibility behavior. This verifies computation over the named
history; it does not prove that the history includes every operation in existence.

## Challenges

A challenge is a signed control op on `$builders`:

```ts
{ action: 'challenge', drvRef, claimedOutput, recomputedOutput, challenger, claim }
```

The op's author is the challenger, and `claim` is the full signed claim as evidence. The reducer checks the claim's signature and consistency, and it never re-derives anything itself. One challenge exists per claim, and each challenger may hold at most `maxOpenChallenges` (default 8) open.

**Resolution is objective and quorum-confirmed.** Eligible verifiers re-derive outside consensus and relay their own signed claims on the same `drvRef`:

```ts
{ action: 'attest', challenge: claimId, claims: [SignedClaim, …] }
```

Anyone may relay these claims, because each one carries its verifier's signature. Builders, auditors, `verifiers` and administrators are eligible. The claim's signer, the challenger and any distrusted key are not. The first output that `quorum` (minimum 2) distinct verifiers agree on resolves the challenge:

- `claim-refuted`: the challenger was right, and the claim's signer is sanctioned;
- `claim-upheld`: the challenge was false, and the challenger is sanctioned;
- `both-refuted`: the quorum found a third output, and both parties are sanctioned.

A verifier who voted for a different output is sanctioned as well. Every replica folds the same ops in canonical order, so all peers agree once they hold the refutation and its evidence.

**Evidence for re-derivation.** A verifier needs the derivation's inputs. For builds and publications these are CAS trees from peers or mirrors (`GET /cas/sha256-<hash>?subgraph=1`). For a snapshot step they are the step's `operations`, `history` and `base`. Recent operations come from peers over sync. Folded or old operations come from a history archive (the host's cold archive or any peer that retained them). This is the slow path, and only verifiers take it.

## Sanctions

The sanction policy lives in `$builders`: `sanctions.onRefuted` and `sanctions.onFalseChallenge`, each `'distrust'` (default) or `'revoke-role'`.

- A sanctioned key is recorded in `$builders.distrusted` and emitted as `$builders.sanctioned`. Its future claims are ignored on the page: by `attestedReducers` (build and audit claims), by `$publications` (as publisher or claim signer), by challenges and votes, by `session.evaluateDerivation()`'s mirror shortcut, and by every client's `session.derivations`.
- Snapshots and checkpoints sealed or signed by a distrusted key lose trust: clients adopt them only provisionally and replay them.
- `revoke-role` also removes the key from `builders`, `auditors` and `verifiers`.
- A refuted host notary (`kind: 'checkpoint'`) is distrusted like any signer. `session.derivations.sanctions()` lists it with its kind so owner UIs can surface it.
- Administrators can lift a sanction with `{ action: 'pardon', signer }`.
- Sanctions are reversible state, never deletions. Each `distrusted[pk]` entry lists the verdicts (`by`) that sanction the key and the roles it lost. Lifting the last one restores the key and its roles. `sanctionLog` keeps the history (sanction, lift, pardon). A cleared key's claims count again from that log position.

## Reopening verdicts and known bugs

A bug in a reducer, the replay engine, the bundler or a verifier can make honest parties disagree, so no verdict is final.

- **Reopen:** `{ action: 'reopen', challenge, claims, evidence? }` reopens a settled or faulted verdict. It must bring something new: a claim from a verifier who has not voted on it before, a verifier `runtime` (version) not used before, or an `evidence` ref not cited before. An identical re-challenge is rejected (`reopen_not_new`). The new round needs its own quorum. When it settles, the previous round's sanctions are lifted, and everyone now shown wrong is sanctioned: the claim's signer, the challenger, or a voter of any round. At most 8 rounds per challenge.
- **Fault, not fraud:** an administrator declares `{ action: 'fault', fn, challenges, notes? }`, naming the buggy function's hash. Every sanction those verdicts applied is lifted, no one is sanctioned instead, and the verdicts become `faulted`. `$builders.faults[fn]` flags every derivation using `fn`. Clients re-derive those whatever their mode (`ClaimVerifier({ reverify })`, `session.derivations.verifier({ fnOf })`), under the fixed version. A faulted verdict can be reopened once a fixed verifier exists.
- Every peer folds the same ops in canonical order, so all of them agree on each round, lift and fault.

## Step commitments and one-step proofs

A quorum is a fallback. A replay claim can also be proven wrong by anyone, without interaction or deadlines, by checking a single step.

- **Commitment:** the claimer splits the ops the derivation replays into chunks of `every` ops (canonical order, at most 4,096) and commits to the state after each chunk. `createReplaySteps({ cas, derivation, every })` writes one `chronolog-replay-step/v1` leaf per chunk: cumulative op count, the last op's order key, the state root, the state as a `chronolog-replay-state/v1` record, and the chunk as a history root. Leaf 0 is the derivation's pre-state. It also writes a `chronolog-replay-steps/v1` record: a binary Merkle root over the leaves' CAS hashes plus a leaf list. The claim names it (`payload.steps`). A claim without `steps` can only be challenged by quorum; policy can refuse such claims (`requireVerifiable`).
- **First divergence:** a false final state means some step `i` does not follow from step `i - 1`. A challenger makes its own steps with the same `every`, finds `i` with `findFirstDivergence`, and builds the proof with `replayStepProof(cas, steps, i)`: both leaves and their Merkle paths.
- **Verification:** `verifyReplayStep({ cas, derivation, proof })` checks the following:
  - both leaves are in the committed tree;
  - leaf `i`'s chunk is the next ops of the derivation, ascending, after leaf `i - 1`'s last op and ending at its own;
  - re-executing that chunk from leaf `i - 1`'s state gives leaf `i`'s root.
  
  Leaf 0 must be the derivation's pre-state. The last leaf must be its output, with the derivation's op count.
  - An `omitted` op id proves that a chunk skipped an op inside its range.
  - Verdicts: `step-invalid` (the claim is false), `step-valid` (the proof refutes nothing), or `proof-invalid` (the proof does not match the claim).
- **Cost:** the verifier reads two leaves, the pre-state, the chunk's signed ops and one history bucket per op. It reads no other step's ops or states. It is a pure function of content-addressed inputs, so every peer reaches the same verdict.
- Supported for replay derivations with an open admission context (no evidence, no pinned frontier, no branch origin). Other derivations fall back to the quorum.
- **On-log:** `$builders` `{ action: 'prove', claim, verify: { kind: 'replay-step', proof, derivation } }`. The kernel's verifier binding runs `verifyReplayStep` before the reducer and passes its verdict as `verified`. Any `verified` an author supplies is discarded, so reducers can rely on it. The verdict is a pure function of content-addressed inputs, so every replica agrees, and it is memoized. A missing input suspends the op like any CAS dependency.
  - `step-invalid`: the claim is refuted and its signer sanctioned.
  - `step-valid`: the claim is upheld and the prover sanctioned (a false challenge).
  - `proof-invalid`: the op is rejected (`proof_invalid`, with the reason as detail).
  
  A new proof replaces an earlier round of the same claim, lifting that round's sanctions. The same proof again is rejected (`reopen_not_new`). A proven refutation is final except through a known-bug `fault` declaration.
- **Verifier fuel:** `$reducers.verifierFuel` is the verifier binding's fuel policy. Its budget is counted as the step's op count times the verified log's per-call `maxFuel`. `'inherit'` (or absent) means any valid step: 4,096 ops (`MAX_STEP_OPS`) times this log's `limits.maxFuel`; `{ mode: 'metered', max }` and `{ mode: 'unmetered' }` work as for bindings. A step over budget gets `proof-invalid` / `verifier_fuel_exceeded` and falls back to the quorum. It is never a judgment of the claim.
- Private logs refuse in-kernel verification (`private_log_unsupported`), because the blind host could not reach the same verdict. Their claims use the quorum.

## Non-reproducible derivations

`packReducers` builds are verifiable. The `fn` is a pinned `esbuild-wasm` (its exact version and the SHA-256 of its WebAssembly binary and JS glue, `ESBUILD_BUILDER_REF`). The inputs are `src` (a tree of every file the bundler reads: workspace files relative to the pack root, npm files by their path under `node_modules/`), `lock` (`chronolog-pack-lock/v1`: the entry and every import's resolved file, or `null` for an external) and `dep:<name>` (Chronolog dependencies). The params are every bundler option. The build runs over a virtual file system that serves only those inputs, so output never depends on the host's path, environment or clock. Verifiers register `createPinnedBuildRunner()` for `ESBUILD_BUILDER_REF` and re-derive the package byte for byte. Only a tool Chronolog genuinely cannot pin or re-run is `profile: 'external'`, `verifiable: false`. `evaluateDerivation` refuses it (`DerivationNotVerifiableError`), so verifiers accept it only on an authorized claim. Policy can require verifiable builds: `$builders.requireVerifiable = { reducers, publications }`. In consensus, the reducer reads the node from public CAS, decodes it fully and validates its shape exactly as `assertValidDerivationNode` does (`std/drv-node.ts`), then requires `verifiable: true`.

## Design notes and trade-offs

- **Why consensus verifies at most one step.** Re-running a whole build or snapshot inside consensus would cost unbounded fuel, and every peer, including the blind host, would have to fetch every input before folding the op. A step proof reduces any dispute about a replay claim to one bounded step: two leaves, the pre-state and at most 4,096 ops, budgeted by `$reducers.verifierFuel`. Everything else is settled by signatures and independent recomputation, which is objective because `fn` and inputs are pinned.
- **Why private logs use the quorum.** `$builders` is a control topic, which the blind host replays too. On a private log the host cannot read the private derivation inputs, so it could not reproduce an in-kernel verdict, and replicas would diverge. The kernel therefore answers `private_log_unsupported`, and private-log claims are settled by quorum.
- **Why there are no deadlines.** A step proof needs no answer from the claimer, so nothing waits on a timeout. Author time is self-asserted and could be backdated anyway. An open quorum challenge simply stays open, and every verdict can be reopened.
- **No single party flips state.** The quorum is at least 2 and excludes both parties, and one administrator vote counts as one vote. Until the quorum lands, a challenge changes nothing on-log. A `sample` client still re-derives a challenged claim, and a `trust` client keeps the fast path: a lone false challenger cannot degrade it.
- **Local before global.** Each client acts on its own recomputation at once (it uses its own output and distrusts the signer locally). The on-log sanction comes later and applies to everyone.
- **Rejected alternatives.** Administrator-only confirmation lets one key flip a verdict. In-consensus re-derivation for small derivations would split the fuel and dependency model into two cases. Timeouts that settle unanswered challenges are not objective.
- **Future work: proofs for builds.** Build claims (`wasi-cas-v1`, including the pinned packer) are settled by quorum plus reopen. Builds are made by builders and administrators, and cautious clients re-derive them locally. Two options would bring step proofs to builds:
  - **Per-module derivation chains:** one drv per bundled module or chunk, so a dispute re-runs one module in consensus.
  - **WASM execution checkpoints:** a Merkle root over linear memory and machine state every K instructions, with one-step re-execution. This is general but a large job.
- **Governance stays trusted.** Administrators choose who may verify. A compromised administrator quorum can appoint colluding verifiers. That risk is the same as for any `$builders` or `$admission` change.
