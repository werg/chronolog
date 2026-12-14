# Derivations, claims, challenges and sanctions

Chronolog has one model for every derived value: reducer packages built from source, page publications built from a source commit, state and control snapshots, and notary checkpoints. Each is a **derivation** (a pinned function applied to pinned inputs). A signer vouches for its result with a **claim**. Anyone who re-derives it can **challenge** the claim, and a dishonest signer is **sanctioned**. Signatures authenticate provenance, not computation. A claimed output is usable as verified state only after independent recomputation or a qualified proof of the pinned computation.

This document describes computationally verified derivations, including the separate `TopicKernel` replay profile. Page-log reader bootstrap (`LogSession` / `LogApplicationSession`) has an explicit trust policy: readers start from acceptable owner/admin-claimed checkpoints by default and fetch/fold only the needed tail. Full genesis replay is opt-in through `checkpoints: { trust: 'none' }` (Paranoid pages), or the fallback when no acceptable checkpoint exists. Accepting that authorized trusted seed does not assert independently verified ancestry, and the computation-verification rules below do not override the page-log policy. See [page-log checkpoints](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them).

## The model in brief

1. **Derivation.** A `chronolog-drv/v2` node names a pinned `fn`, pinned inputs (private ones salted), params and limits. `profile` says how to re-run it: `quickjs-inline`, `wasi-cas-v1` (including the pinned esbuild-wasm packer), `wasi-proc-v2` (bounded deterministic processes), `wasi-proc-v3` (Chronolog-native Wasm OS & resumable process trees over demand-paged `/mnt`, immutable CAS `/pkg`, and `chronolog_proc` imports), `chronolog-replay-v1` (snapshots and checkpoints), or `external` (not re-runnable, so `verifiable: false`).
2. **Claim.** A signer vouches `{ kind, drvRef, outputRef, runtime, steps? }` with an ML-DSA-65 signature. Sealed snapshots carry their sealer's claim in the bundle header.
3. **Use.** Every client independently verifies the computation. `ClaimVerifier` recomputes; a signer or quorum cannot substitute for that result.
4. **Replay ancestry.** A previous computation (`base`) is independently replayed before its suffix. State-only asserted ancestry is rejected. Coverage identifies operations; it does not certify their computed state.
5. **Challenge.** Anyone who re-derives a different output can dispute the claim in `$builders` in one of two ways:
   - **Proof:** a replay claim with `steps` is settled by one non-interactive step proof, which the kernel verifies before the reducer runs.
   - **Quorum:** any other claim is settled by at least two independent verifiers, excluding both parties.
6. **Sanction.** Whoever the verdict shows wrong is distrusted or loses roles. Sanctions are reversible state.
7. **Reopen.** No verdict is final. New verifiers, versions, evidence or proofs reopen it, and a reversal swaps the sanctions. A known-bug `fault` declaration pardons everyone a verdict sanctioned and forces re-derivation of everything that used the buggy function.

## Contents

- [Derivation nodes](#derivation-nodes)
- [Process derivations and views](#process-derivations-and-views)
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
| `profile` | How `fn` runs: `quickjs-inline`, `wasi-cas-v1`, `wasi-proc-v2`, `wasi-proc-v3`, legacy `wasi-proc-v1`, `chronolog-replay-v1`, or `external` (not runnable by Chronolog). |
| `inputs` | `[{ name, ref }]` for public inputs, `[{ name, salted, sealed, group, epoch }]` for private ones, sorted by unique `name`. |
| `params` | Canonical JSON parameters. |
| `limits` | `maxMemoryBytes`, `maxFuel`. |
| `verifiable` | `false` for an `external` build, `true` otherwise. |

`evaluateDerivation()` runs a node deterministically (CAS to CAS) and memoizes `drvHash -> outputHash` only for complete recomputations. `derivationInputRefs(node)` and `derivationInput(node, name)` read public inputs.

The `wasi-proc-v3` profile (`putWasiProcV3Descriptor`, format `chronolog-wasi-process-descriptor/v2`) is the primary Chronolog-native Wasm process and process-tree runtime:
- Mounts `chronolog/vfs` demand-paged at `/mnt` with fine-grained path/directory read-set digests (`validateWasiProcV3Reads`), immutable CAS `/pkg/<name>` tool packages (`chronolog-pkg/v1`, `runtime: 'wasi-proc-v3'`, including lazy CAS `tool.libRoot` trees), and ephemeral `/tmp`.
- Exposes direct `chronolog_proc` host imports (`log_query`, `sql_query`, `sql_exec`, `source_query`, `source_push`, `cas_get`, `cas_put`, `sha256`, `sha1`, `deflate_raw`, `inflate_raw`, `spawn`, `await_input`, `poll_event`) and supports Asyncify 4 KiB Merkle-paged resumable continuations inside `chronolog/proc-tree` (`chronolog-proc-spec/v1`).
- Supports `JetRegistry` local acceleration with deterministic differential audit & quarantine, global context-free cross-log memoization when `reads.pure === true`, and non-blocking `attest: 'deferred'` execution claims for low-contention shared computers.

`chronolog_proc.user_lookup(namePtr, nameLen, uid, outPtr, outCap) -> i32` looks up
`{ user, uid }` in `context.accounts` (a map or array). A nonempty name takes priority over
`uid`; otherwise a nonnegative `uid` selects a user, and a negative one enumerates users sorted by
UID and then name. The result is `{ ok: true, value }` with `null` for a miss. As with `log_query`,
the return value is the JSON byte length, and `last_out_len` / `read_last_out` can retrieve a
response larger than the provided buffer. Read digests are recorded per lookup, including misses.
Only enumeration (`user:*`) freezes the whole list; adding unrelated users leaves a name/UID claim
valid. Put accounts in `context`, not `inputs.env`, to keep them out of the computation key.

The ordinary command path also exposes `chronolog_proc.topic_write(topicPtr, topicLen, reqPtr, reqLen) -> i32`.
It stages a JSON `{ command, arguments }` in `output.writes[topic]`, returning `0`, `-2` for a malformed
request or `-3` for a topic not named by `inputs.writes`. Staging neither folds the command nor grants
standing to write: the reducer and the target's `applyFrom` still authorize the resulting update.

On page logs, `guest_writes` admits commands, not capabilities. Standard data commands accept the
kernel-supplied `tx.guest`; `ctx.can('writer')`, explicit role/scope checks, administrative SQL and
key/dispute governance retain their meaning. `derivation_deciders` controls which claims count;
explicit guest accounts need a verified sign-in, and bans take precedence. A cached claim needs a
still-eligible quorum when a later invocation uses it, without a policy-only rewind of settled results.

`app.simulate({ updates, operationId, authorTimeMs })` can reuse the same local derivation answers on
an immediately matching `app.submit`. It does not publish a fact or reserve the ID. The
semantic intent (`tx.opId`) is reused; `tx.factId` is not a stable derivation input. A different
invocation or changed reads still require normal execution/validation.

### VFS, process snapshots and scratchpads

A `chronolog/vfs` binding may set `config.policy`:

| Field | Effect |
| --- | --- |
| `accountsTopic` / `homePrefix` | Under the home prefix, a non-admin can write only in their registered user's directory. `ctx.topic(accountsTopic).accounts` maps principal IDs to `{ user, uid }`. The principal is the verified `tx.account`, or `tx.author`; IDs outside `[A-Za-z0-9_.-]{1,128}` are represented as `sha256-` plus their lowercase SHA-256. Creating the home prefix itself with `mkdir` is allowed. |
| `adminPaths` | Absolute prefixes reserved for administrators. |
| `lockedPaths` | `{ prefix, topic, flag }[]`: a truthy flag on the named topic locks the prefix to non-admin writes. |
| `maxFileBytes` | Limits resulting file bytes (UTF-8, decoded base64, sparse growth or inspectable CAS blob length). `writeFile` accepts `casRef` for a raw blob or blob DAG. |

`writeFile { path, pageRoot }` copies a file by reference: the file takes the pages another file
(or an earlier version, as a restore from a past moment does) holds, with the size and page size
those pages record, and no byte crosses again. It must come alone (no `text`, `base64`, `bytes`,
`ref`, `casRef` or `replace: false`), else `vfs:invalid_ref`; a different `pageSize` is
`vfs:page_size_mismatch`, and `maxFileBytes` applies to the copy.

These are write ACLs, not read confidentiality. Direct commands and staged `applyFrom` use the same
policy and normalized absolute paths; `.` and `..` are not path segments. Moves and deletes cannot
cross protected subtrees. Size checks also apply to administrators. Bind account and lock-flag
topics in the VFS domain, and govern changes to them separately from file writes.

`chronolog/proc-tree` retains at most 64 step records per process. `fork` can select an existing
checkpoint by `fromStep`, `fromCheckpointRoot`, or both. The child shares the selected checkpoint
and RAM roots without copying their content or refunding spent fuel. `spawn` accepts `initialCheckpointRoot`,
`initialRamRoot`, and `initialFrame`; use `runFirstQuantum: false` to stage a promotion without
running the Wasm yet. `capabilities.vfsAllow` is a narrowing allowlist of `/mnt` path prefixes;
malformed paths are rejected even without an allowlist.

`app.branch({ domain, follow: false, scratchpad: true })` gives a local writable branch to a reader
without conferring any parent-log capabilities. It runs the actual programs and executes local
derivations in a copy-on-write in-memory CAS. Cold reads consult the parent CAS and remote service;
fetches and outputs stay in the overlay. It cannot be shared or published and closing it discards
its local content. Scratchpads do not follow the parent by default.

**Reading a past moment.** `app.readViewAt({ factId })` (or `{ atMs }`) is a `LogReadView` of the
application just after that write in this device's fold order (or after every write at or before
that time), with `at: { factId, authorTimeMs, final, pending, withheld }` and `cost: { reused,
folded }`. Each domain goes on from the furthest engine this device kept at or before the moment
(a copy of the live fold kept every 64 facts, the live or settled fold, a copy an earlier read of
the past kept, else the latest checkpoint at or before the moment, or the genesis) and folds the facts after it with the answers this
device recorded (executed or proved) and the claims it trusts. A session that executes trusts its
own claims there, so its answers outlive a reopen. Nothing runs (an engine it reuses from the live fold gets programs that never run first): a step neither answers stays
pending (`at.pending` names it, and its domain shows the state before its fact), and content is
fetched as the fold asks for it, as in any fold. The view commits to the authority and bindings as
of the moment and to no local view, so its state root and query answers are those of a replica that
folded exactly up to the moment, also after a reopen and on a cold replica. It refuses with
`TIME_TRAVEL_UNKNOWN_FACT`, `TIME_TRAVEL_BEFORE_HISTORY` (before the log, or before a domain's
checkpoint, whose history this device does not hold, other than at a checkpoint's own cut) and `TIME_TRAVEL_NO_ACCESS` (a write in a
private domain this device could not read then or cannot now; `access` says which). Other private
domains it cannot read are left out and listed in `at.withheld`. The owner port serves it
(`RemoteLogApplication.readViewAt`). `app.keepPastCheckpoints(checkpoints)` keeps published
checkpoints (checked as a checkpoint to start from is, and outdated by a later withdrawal) as
starting points, the newest eight per domain, across reopen (also over the owner port; a domain
that starts again from a newer checkpoint after the service dropped history it had not read keeps
the base it leaves the same way): a read at or after one starts there
rather than at the genesis, and a device that started from a newer checkpoint reads the state at an
older one's exact cut (`{ atMs: checkpoint.throughMs }`); moments between them stay before its
history. It is a read: it adds no transition to the fold, so the
bounded fold models are unchanged.

`app.branch({ domain, shared, follow: false, at: { factId } })` starts a branch from that moment,
folded the same way and then run with the log's own programs and latest bindings. A shared one
names the moment as its fork base (the final prefix through a time every fact of which is at or
before it, then the tail through it), which every participant folds. A branch from the past does
not follow the log (`follow: true` is `BRANCH_AT_FOLLOW_UNSUPPORTED`), a rebase returns it to that
moment, and a moment with a pending step is `BRANCH_AT_PENDING`.

In the ordinary `executeWasiProcV3` command path, `fd_read` and `fd_pread` copy only the requested ranges from committed drive files and immutable package blobs into guest buffers. A package directory can be inspected without fetching its `libRoot` index. A file stat reads its blob root to determine logical size. The first write to a committed drive file still materializes a writable copy. Repeated append writes grow that copy geometrically. The per-invocation program cache reuses compiled modules on CAS and query retries while each execution gets fresh guest memory.

Compilers that track header identity by inode can set `inputs.packageInodes` to `"path-v1"`. For descendants of `/pkg`, both directory entries and file stat use 2^48 plus the first 48 bits of SHA-256 over the normalized absolute UTF-8 path. Two headers with identical bytes at different paths therefore have independent identities. Older requests retain their original inode values. This option is part of the derivation key.

The virtual `/dev` directory offers `stdin`, `stdout`, `stderr`, `null`, `zero` and `full`. Stream aliases refer to this invocation's descriptors. Writes to `full` report `ENOSPC`. `fd_allocate` can extend a writable file up to the descriptor's memory ceiling. The separate resumable quantum adapter retains its own descriptor model.

For finite standalone continuation chains, see [finite continuation
chains](CONTINUATION_CHAINS.md). The separate `wasm-continuation-v1` adapter
requires a pinned local runner and an accepted seed. A reader re-executes each
edge before using its stored step reference as a predecessor.

External execution adapters register by profile and function: `runners[profile][fn]`, with an optional `'*'` fallback inside that profile. `createWasiCasRunner()` and `createWasiProcessRunner()` use this interface. The direct evaluator needs a `sandbox` only for `quickjs-inline`. Sessions accept the same `runners` option, and `verificationRunners` supplies their default audit/verification registry. A registered runner implements the profile's pinned computation; registering a host callback does not prove its correctness.

The current process runner accepts `wasi-proc-v2` only. Legacy v1 records remain
inspectable and can be dispatched to an explicitly supplied pinned legacy
runtime. Their profile, derivation hash, claims and memo results are never
silently upgraded to v2. See [process profile migration](WASI_PROCESSES.md#upgrading-from-wasi-proc-v1).

## Process derivations and views

`createWasiProcessRunner()` evaluates a complete, explicit command through the same derivation API. The `wasi-proc-v2` profile binds the Wasm program, argv, environment, stdin, initial file tree and page roots, logical time, RNG intent, fuel and memory limits. It returns a `chronolog-wasi-process-result/v1` CAS node containing the exit code, stdout/stderr/file references, committed page roots and deterministic usage. The runner admits no host filesystem, network, native jet, external precompiled-module override or wall clock. See [Deterministic WASI processes](WASI_PROCESSES.md) for the exact contract, examples, limits and failure behavior.

Page-log reducers can invoke that same runner through `chronolog:derive` with a
`putWasiProcessDescriptor()` grant in their binding. The shared `DerivationTable`
resolves WASI command descriptors and emulated machine descriptors through the
same claim, context-validity and independent-verification pipeline. A command's
result becomes part of the invoking fact's ordinary atomic state transition;
there is no separate host-side adoption transaction. See [commands inside
reducers](WASI_PROCESSES.md#commands-inside-reducers).

A bounded computation over a captured input cut can be a derived view. Its artifacts and intermediate cache values need no new fact merely because a worker computed them. `readView()` captures coherent inputs; `createLiveView()` and `createProjection()` can derive revision-tagged presentation values. These host callbacks do not execute in consensus, establish finality or authorize state changes. A supervisor must drive computations that must progress without view subscribers or new input facts.

An application records facts for decisions that select authoritative inputs, schedules, state adoption or external effects. To adopt a newly claimed output as an independently verified process result, it verifies the derivation and checks the captured read set and current ownership/state fences. Effects use the existing settled effect-release and durable-delivery APIs. An attestation authenticates who claimed an output; independent execution establishes the output relative to the named inputs. A deterministic step may consume an explicitly authorized application checkpoint as its starting CAS input without claiming independent proof of the seed's earlier history. This does not change the default page-log checkpoint policy. The process profile does not serialize arbitrary Wasm stacks or turn fuel traps into continuations.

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
| `state` / `control` | A state or control snapshot (`chronolog-replay-v1`) | `chronolog-replay-output/v3`, naming its `chronolog-replay-state/v2` cut (cache, state root, history digest) |
| `checkpoint` | A notary or quorum history checkpoint (`context` holds the checkpoint payload) | as `state` |
| `audit` | A verdict (`approved` / `revoked`) on an output, optionally naming the derivation reviewed | n/a |

Build receipts, audit receipts and checkpoint signatures are all claims: there is one signer, one verifier and one id (`sha256("chronolog/claim-id/v1:" ‖ signer ‖ ":" ‖ message)`, the same in TypeScript and in `chronolog/builders`). Mirrors serve derivation claims under `/derivations/:drvHash` and audits under `/audits/:outputHash`. The mirror API returns authenticated attestations only; signer filters select provenance and never establish output correctness. Every consumer independently evaluates the pinned computation or verifies a qualified proof. Neither an individual claim nor an M-of-N quorum replaces that check.

## Where derivations appear

- **`$reducers`:** a binding references `{ module (the outputRef), derivation? }`. The package itself carries no provenance. Under `chronolog/builders:attestedReducers`, build claims must name the binding's derivation.
- **`$publications`:** a release built from source carries `treeRoot` (the outputRef), `derivation` and a `publication` claim signed by the publisher or a `$builders` builder. `putPublicationDerivation()` builds the node: the input is the source commit tree, salted when the source is private. `publicationProvenance()` signs the claim.
- **State and control snapshots:** a bundle that carries a derivation also carries the sealer's signed `state` / `control` claim in its header (`header.claim`, verified on read). When replay disproves the bundle, its rejection (`session.snapshotRejections`) includes that claim, so the client can challenge the sealer on-log. Replay derivations are incremental. Their inputs are the previous checkpoint (`base`, an exact prior computation) plus the delta (`operations`), with the cumulative `history`, `genesis`, admission `context` and pinned `resources` (the reducer packages and state pages the replay reads). Re-deriving a challenged step re-runs only that step. A bundle sealed by its `sealer` is a `state` or `control` claim.
- **State-only assertions:** rejected as computation ancestry. A `chronolog-replay-state/v2` cut can describe a conditional step input, but cannot bootstrap a live log or establish an ancestor's correctness.
- **Coverage:** one representation end to end, used by snapshot headers, replay steps, the server archive manifest and the frontier's covered set. It is either a `chronolog-history/v4` root (ops with their signed bodies) or a `chronolog-coverage/v1` blob (sorted op ids with their `computeIncludedSetDigest`, for compact coverage metadata; the IDs do not replace original signed bodies for replay). `readCoverageIds(cas, ref)` reads either; `replayHistoryHas` / `replayHistoryIds` read a history root from its map headers alone.
- **Notary checkpoints:** a `checkpoint` claim whose `context` is the checkpoint payload (`signAdmissionCheckpoint`). `$admission` verifies it as history-admission evidence.

## Verification policy

Computation verification is mandatory. `new ClaimVerifier({ recompute })` always derives its own result and records signed claims only as matching provenance or mismatch evidence. `session.derivations` exposes `DerivationVerification` diagnostics, not trust or sampling modes. External, non-reproducible build claims remain provenance and cannot produce a verified computation result.

Foreign snapshots are staged until original signed facts can be replayed. A sealer's role, a signature quorum, local serialization, or history-admission evidence cannot authorize the supplied state. Missing history leaves verification pending; admitted local operations continue to derive independently. A mismatched bundle is rejected and recorded in `session.snapshotRejections`.

`evaluateDerivation()` and `runReplayDerivation()` independently replay every ancestor from the root genesis. State-only bases and caller trust declarations are not supported. Fork origin signatures do not establish the source computation; this replay profile rejects fork ancestry until an independent source-provenance verifier is available. The protocol identity pins this ancestry requirement.

A compiler accepts `base: { computation }`, recursively verifies it, then derives the suffix. Late earlier facts, changed inclusion decisions and unusable local frontier receipts trigger full replay when originals are available. An arbitrary persisted memo cannot bypass this check. Only results independently computed in the same process and execution context qualify for memo reuse. Recursive ancestry is bounded to 64 levels; exceeding it requires complete replay, not an asserted checkpoint boundary.

History-admission policy remains separate: it selects which signed operations participate in replay. Correct replay over a named history does not prove that the history contains every operation in existence. Independent evidence and later earlier operations may still revise provisional outcomes.

`TopicKernel.evaluateTransition()` and replay step proofs verify only the conditional relation from an explicitly supplied pre-state to a post-state. The sandbox cannot install live state or mint a verified frontier receipt, so a valid step is never a certificate of its input state's legitimacy.

## Challenges

A challenge is a signed control op on `$builders`:

```ts
{ action: 'challenge', drvRef, claimedOutput, recomputedOutput, challenger, claim }
```

The op's author is the challenger, and `claim` is the full signed claim as evidence. The reducer checks the claim's signature and consistency, and it never re-derives anything itself. One challenge exists per claim, and each challenger may hold at most `maxOpenChallenges` (default 8) open.

**Quorum resolution is an explicit governance policy, not independent computational proof.** Eligible verifiers re-derive outside consensus and relay their own signed claims on the same `drvRef`:

```ts
{ action: 'attest', challenge: claimId, claims: [SignedClaim, …] }
```

Anyone may relay these claims, because each one carries its verifier's signature. Builders, auditors, `verifiers` and administrators are eligible. The claim's signer, the challenger and any distrusted key are not. The first output that `quorum` (minimum 2) distinct verifiers agree on resolves the challenge:

- `claim-refuted`: the challenger was right, and the claim's signer is sanctioned;
- `claim-upheld`: the challenge was false, and the challenger is sanctioned;
- `both-refuted`: the quorum found a third output, and both parties are sanctioned.

A verifier who voted for a different output is sanctioned as well. Every replica folds the same ops in canonical order, so all peers agree once they hold the refutation and its evidence.

**Evidence for re-derivation.** A verifier needs the derivation's inputs. For builds and publications these are CAS trees from peers or mirrors (`GET /cas/sha256-<hash>?subgraph=1`). For a snapshot step they are the step's `operations`, `history` and `base`. Recent operations come from peers over sync. Folded or old operations come from a history archive (the host's cold archive or any peer that retained them). Receivers using this independent derivation-replay profile need these original inputs; a signed state claim does not replace them.

## Sanctions

The sanction policy lives in `$builders`: `sanctions.onRefuted` and `sanctions.onFalseChallenge`, each `'distrust'` (default) or `'revoke-role'`.

- A sanctioned key is recorded in `$builders.distrusted` and emitted as `$builders.sanctioned`. Its future claims are ignored on the page: by `attestedReducers` (build and audit claims), by `$publications` (as publisher or claim signer), by challenges and votes, by `session.evaluateDerivation()`'s mirror shortcut, and by every client's `session.derivations`.
- Signer sanctions affect whether its claims count under the relevant governance policy. They do not create a weaker computation-verification mode: every ordinary session snapshot candidate requires independent original-fact replay, regardless of the sealer's status.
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

- **Commitment:** the claimer splits the ops the derivation replays into chunks of `every` ops (canonical order, at most 4,096) and commits to the state after each chunk. `createReplaySteps({ cas, derivation, every })` writes one `chronolog-replay-step/v1` leaf per chunk: cumulative op count, the last op's order key, the state root, the state as a `chronolog-replay-state/v2` cut (the record a replay output names, so the last leaf and the output share one format), and the chunk as a history root. Leaf 0 is the derivation's pre-state. It also writes a `chronolog-replay-steps/v1` record: a binary Merkle root over the leaves' CAS hashes plus a leaf list. The claim names it (`payload.steps`). A claim without `steps` can only be challenged by quorum; policy can refuse such claims (`requireVerifiable`).
- **First divergence:** a false final state means some step `i` does not follow from step `i - 1`. A challenger makes its own steps with the same `every`, finds `i` with `findFirstDivergence`, and builds the proof with `replayStepProof(cas, steps, i)`: both leaves and their Merkle paths.
- **Verification:** `verifyReplayStep({ cas, derivation, proof })` checks the following:
  - both leaves are in the committed tree;
  - leaf `i`'s chunk is the next ops of the derivation, ascending, after leaf `i - 1`'s last op and ending at its own;
  - re-executing that chunk from leaf `i - 1`'s state gives leaf `i`'s root.
  
  Leaf 0 must be the derivation's pre-state. The last leaf must be its output, with the derivation's op count.
  - An `omitted` op id proves that a chunk skipped an op inside its range.
  - Verdicts: `step-invalid` (the claim is false), `step-valid` (the proof refutes nothing), or `proof-invalid` (the proof does not match the claim).
- **Cost:** the verifier reads two leaves, the pre-state, the chunk's signed ops and one history bucket per op. It reads no other step's ops or states. It is a pure function of content-addressed inputs, so every peer reaches the same verdict.
- Supported for replay derivations with an open admission context (no evidence, no pinned frontier, no fork origin). Other derivations fall back to the quorum.
- **On-log:** `$builders` `{ action: 'prove', claim, verify: { kind: 'replay-step', proof, derivation } }`. The kernel's verifier binding runs `verifyReplayStep` before the reducer and passes its verdict as `verified`. Any `verified` an author supplies is discarded, so reducers can rely on it. The verdict is a pure function of content-addressed inputs, so every replica agrees, and it is memoized. A missing input suspends the op like any CAS dependency.
  - `step-invalid`: the claim is refuted and its signer sanctioned.
  - `step-valid`: the claim is upheld and the prover sanctioned (a false challenge).
  - `proof-invalid`: the op is rejected (`proof_invalid`, with the reason as detail).
  
  A new proof replaces an earlier round of the same claim, lifting that round's sanctions. The same proof again is rejected (`reopen_not_new`). A proven refutation is final except through a known-bug `fault` declaration.
- **Verifier fuel:** `$reducers.verifierFuel` is the verifier binding's fuel policy. Its budget is counted as the step's op count times the verified log's per-call `maxFuel`. `'inherit'` (or absent) means any valid step: 4,096 ops (`MAX_STEP_OPS`) times this log's `limits.maxFuel`; `{ mode: 'metered', max }` and `{ mode: 'unmetered' }` work as for bindings. A step over budget gets `proof-invalid` / `verifier_fuel_exceeded` and falls back to the quorum. It is never a judgment of the claim.
- Private logs refuse in-kernel verification (`private_log_unsupported`), because the blind host could not reach the same verdict. Their claims use the quorum.

## Non-reproducible derivations

`packReducers` builds are verifiable. The `fn` is a pinned `esbuild-wasm` (its exact version and the SHA-256 of its WebAssembly binary and JS glue, `ESBUILD_BUILDER_REF`). The inputs are `src` (a tree of every file the bundler reads: workspace files relative to the pack root, npm files by their path under `node_modules/`), `lock` (`chronolog-pack-lock/v1`: the entry and every import's resolved file, or `null` for an external) and `dep:<name>` (Chronolog dependencies). The params are every bundler option. The build runs over a virtual file system that serves only those inputs, so output never depends on the host's path, environment or clock. Verifiers register `createPinnedBuildRunner()` for `ESBUILD_BUILDER_REF` and re-derive the package byte for byte. Only a tool Chronolog genuinely cannot pin or re-run is `profile: 'external'`, `verifiable: false`. `evaluateDerivation` refuses it (`DerivationNotVerifiableError`), so verifiers accept it only on an authorized claim. Policy can require verifiable builds: `$builders.requireVerifiable = { reducers, publications }`. In consensus, the reducer reads the node from public CAS, decodes it fully and validates its shape exactly as `assertValidDerivationNode` does (`std/programs/shared/drv-node.mjs`), then requires `verifiable: true`.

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

Bounded replay step proofs currently require a source without `$admission` state or binding and refuse `$admission`/`$reducers` mutations. An empty evidence list alone does not establish open history admission; custom admission needs an exact policy-state witness before this proof profile can support it. Full independent replay still supports history-admission policies.

## Sharing pinned public builds

Use `createPureBuildCache` from `@chronolog/peer-session/mirror` for a package or tree whose output root is already known independently, for example from a signed lock or a previous local build.

```js
const cache = createPureBuildCache({ mirror, trustedSigners: new Set(builderKeys), threshold: 2 })
const pin = { pure: true, drvRef, outputRef, runtime: 'build/v1' }
// Each builder publishes after reproducing this output.
await cache.publish(buildCas, pin, builderPublicKeyHex, builderPrivateKey)
// A different log with the same public derivation can restore the pinned output.
if (!await cache.restore(consumerCas, pin)) await rebuildLocally()
```

Only the public output closure and signed build claim are published. The cache rejects salted inputs and private or missing output nodes before upload. Restore checks distinct ML-DSA signers, ignores conflicting signers, verifies all reachable node hashes and requires a complete closure within 16,384 nodes and 64 MiB. A failed transfer or missing quorum is a cache miss. These are artifact transfers. Deterministic folds retain their execution policy, and no remote answer is inserted into the verified execution memo.
