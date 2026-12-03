# Branching and merging Chronologs

A fork is a new log with a cryptographically linked origin and its own state-defined authority. Every fork starts from a checkpoint derived from an exact parent history, followed by an unrestricted origin rewrite. Whether it subsequently accepts parent operations is a separate admission policy. Incoming parent operations run under the branch's rules; they never reconstruct its starting state from an evolving parent. Branch creation, permission to import, transport and reducer compatibility are separate decisions.

## Choose the operation

| Goal | API / policy | Result |
| --- | --- | --- |
| Independent copy of the current state | `session.fork({ mode: 'closed' })` | A new identity and starting state; parent operations require explicit approval. |
| Keep accepting parent changes after the fork | `session.fork({ mode: 'open' })` | The same checkpoint-based starting state, with target rules admitting later transferred parent application operations under the child's roles and reducers. |
| Notify the parent community | `parent.registerBranch({ genesisBytes, label? })` | A public `$branches` notice; no automatic authority or subscription. |
| Accept future application operations from a registered child | `parent.setBranchStatus({ logId, action: 'include' })` | Registry-dependent target admission at each operation's canonical position. |
| Bring selected historical changes into a destination | `setBranchStatus({ action: 'select', opIds })`, then `cherryPick` / `mergeBranch` / `includeHistory` | A destination-signed import, with original signed bytes preserved as provenance; a history inclusion is atomic. |
| Stop subsequent branch imports | `setBranchStatus({ logId, action: 'close' })` | Later candidates fail target admission; earlier accepted history is unchanged. |

Whole-branch inclusion in the standard library means application operations. Control topics such as `$admission`, `$reducers`, `$keys` and `$publications` require an explicit source-topic rule or a custom target hook. `$branches` management always requires an ordinary local operation.

## Identity and the branch origin

A root log ID is its genesis hash. A branch adds a lineage to genesis: its root log ID and a sequence of signed origins. The identity is calculated from root to tip:

```text
originId = hashDomain('branchOrigin', encodeSignedBranchOrigin(origin))
branchId = hashDomain('branch', canonicalCbor([parentId, originId]))
```

An origin commits its parent, author, timestamp, nonce and the child's effective-genesis hash. It also commits the exact source-history manifest and its `sourceDerivation: { drvRef, outputRef, runtime }`. The effective genesis is the child's genesis without its lineage field; it includes the chosen execution-state roots and encrypted bootstrap commitments. A nested branch appends another origin, so its identity commits the complete ancestry chain. Following policy is ordinary child state committed by that genesis; it is not a separate identity or replay mode.

The branch author can replace application data, reducer bindings, admission, keys, seals, and limits for the child. Existing seals still bind the parent; they do not prevent a new branch choosing different rules. A signed branch origin grants no rights in the parent.

A branch's initial state is fixed at creation. Its origin is provenance and a genesis rewrite, not a synthetic operation replayed alongside parent history. A late earlier parent operation may enter the branch's operation set if the branch admits it, but it executes against branch state and policy. It cannot move the fork point or rerun the origin under the parent's rules.

Every branch pins `sourceHistoryRef`, the exact manifest used by its mandatory `sourceDerivation`. `sourceStateRoot` and `sourceHistoryDigest` can additionally describe that source result. These commitments identify a concrete input set; they do not assert that no other parent operations exist, or that an arbitrary rewrite faithfully preserves all source state. Ordinary operation signatures authenticate each authored operation independently, and the checkpoint's computation attestation binds the replay result.

`genesisLogId` / `genesisLineage` verify the origin signatures, parent links and final effective-genesis commitment. The protocol bounds a lineage to 64 origins and 8 MiB of proof bytes. Source-prefix coverage lives in the destination's persistent execution-state maps instead of growing the signed origin with an operation-ID list.

## A checkpoint is a replay derivation

Builds and checkpoints use one content-addressed computation model: a `chronolog-drv/v2` names a pinned function, exact inputs, parameters and execution limits; its output is another CAS object. A state checkpoint uses the `chronolog-replay-v1` profile and a hash-pinned Chronolog replay-engine descriptor as its builder.

The replay derivation's named inputs make the claimed computation inspectable and reproducible:

| Input | Contents |
| --- | --- |
| `genesis` | Canonical source genesis, including branch ancestry when present. |
| `history` | A `chronolog-history/v3` 256-bucket binary manifest keyed by operation hash; each entry points to a raw binary signed-operation node (`coreBytes` + `signature`) and carries its canonical ordering metadata. Untouched buckets are shared across checkpoints. |
| `operations` | The signed operations executed by this step: the complete set for an initial derivation, or only the suffix for a composed derivation. |
| `context` | Replay scope (`state` or `control`), admission evidence and the pinned frontier. |
| `resources` | Optional explicit CAS dependency roots (pinned reducer packages, SQLite pages, referenced content) carried for closure transfer. |
| `origin` | Decrypted private branch initial topics and execution roots when needed; restricted to private CAS. |
| `base` | Optional exact preceding computation, including its derivation, output and runtime. Replaces `origin` for a composed step. |

The output commits a materialized cache and its state/history/partition commitments. It also retains the raw public policy cache and exclusion metadata needed to continue history admission; that policy cache can differ from admitted application state. Re-evaluation rechecks signed operation bytes, source targets, canonical ordering, visibility, key-group metadata and referenced resources. The history manifest identifies the exact set being claimed; it does not claim that no additional source operations exist elsewhere. Extending a `chronolog-history/v3` manifest updates only the affected 256-way buckets without reading earlier signed operation bodies, and its root directly links payload resources, nested histories and attachment roots so the exact CAS closure is transferable and garbage-collectable. See [Execution state and replay history](PACKAGES_AND_DERIVATIONS.md#execution-state-and-replay-history).

The replay engine identity (`chronolog-replay-engine/v1`) pins the semantic protocol and runtime versions (`replayFormat`, `runtime`, `fuelPolicy`, `executionStateFormat`, `historyFormat`, `snapshotFormat`) rather than raw source files, so formatting edits or lockfile churn never invalidate checkpoints while protocol or runtime changes produce a distinct engine hash.

`createReplayCheckpoint` compiles this derivation. It takes `{ genesis, cas, inputs, signedOperation, evidence?, pinnedFrontier?, scope?, branchInitialState?, base?, throughMs?, sandboxOptions? }`, where `signedOperation(opId)` supplies the original signed bytes. `branchInitialState` holds decrypted initial topics and execution roots. An optional `base: { computation, verification }` retains exact prior history after fact compaction, with `verification` set to `replayed`, `admitted` or `administrator-trusted` by the caller's established trust decision. A bare provenance reference or provisional snapshot is insufficient. `throughMs` restricts the source time boundary. The compiler returns the derivation, exact history root, materialized cache, snapshot, partition roots and covered operation IDs. `derivation` is the shared `ComputationResult`: `{ drvRef, outputRef, runtime }`. Branch origins remain genesis provenance and never become operation facts.

A composed checkpoint restores complete state from its verified base and executes the new signed suffix. It extends the history map without fetching earlier signed bodies, so a thin client can create another checkpoint or fork after receiving state. The resulting history root is identical to one constructed from the complete signed set. Late operations, a rewound time boundary or admission changes that alter the covered prefix require full replay; the compiler falls back when the old signatures are available and otherwise reports an explicit rewind error. Compact operation headers, frontier arrays and admission metadata still take O(history count) space in this format.

Generic `evaluateDerivation` recursively verifies preceding computations. An evaluator can supply independently verified exact tuples in `replayOptions.trustedReplayBases` to establish a trusted boundary; trust labels are never serialized into derivations or inferred from CAS data. Evaluations using these external boundaries do not use the generic computation memo. Recursive audits are bounded to 64 base levels; longer chains can be audited in sections using previously verified boundaries. A session's state-only snapshot settlement does not certify the remote computation's additional policy metadata: it discards that computation as a reusable base and compiles fresh local provenance from the signed facts when needed.

`evaluateDerivation({ drvRef, cas, ... })` runs this profile through the same derivation API as a build. `readReplayCheckpoint(cas, outputRef, partition?)` reads the committed materialized state. `session.checkpoint()` returns the session's `ReplayCheckpoint`, including its derivation and shared `historyRef`; `session.admission.createCheckpoint` uses this replay derivation when producing admission evidence. Every origin directly signs its history and computation-result references. `branchInfo().sourceCheckpoint` exposes `{ historyRef, derivation }` from that signed origin; genesis `$branches.origin.sourceCheckpoint` carries the same convenient metadata.

Build and checkpoint signatures also share one envelope, `chronolog-attestation/v1`, through `signComputationAttestation` and `verifyComputationAttestation`. A checkpoint uses `kind: 'checkpoint'` and binds its log, admission scope, frontier and state commitments as `context`; a build uses `kind: 'build'`. Standard admission requires the derivation descriptor and verifies this common checkpoint envelope. There is no separate root-only checkpoint signature format.

Sharing the computation and signature format does not merge trust policies. A build signer authorized by `$builders` is not thereby a trusted checkpoint signer. Checkpoint acceptance still comes from `$admission`, and a signature alone does not make an output's computation correct; replay or the selected attestation policy establishes trust. Full private replay manifests and outputs stay in private CAS; a blind host can evaluate public control checkpoints without private operation plaintext.

On private logs, `session.admission.createCheckpoint` produces public control evidence only. It does not finalize encrypted application operations, close their author time, or certify their private state. `session.checkpoint()` instead computes the full private state derivation locally, and encrypted materialized snapshots carry private state between authorized devices. `bootstrapFromCheckpoint` requires the matching derivation output and preserves its explicit execution state, including coverage, revisions, receipts and epoch counters; using a public control proof for a full private bootstrap fails with `CHECKPOINT_CONTROL_SCOPE_ONLY`.

Administrator-trusted snapshots retain their original signed bundle across reopen so the administrator's current role and the trust policy are checked again. Such state can support reads, an explicitly trusted computation or a new fork. Until an audit establishes the state independently, self-sealed snapshot export returns `null`, and `session.admission.createCheckpoint` rejects with `CHECKPOINT_BASE_AUDIT_REQUIRED`. This prevents an automatic new signature or local cache from erasing the original trust dependency. Application snapshots start that audit in the background once every covered signed fact is held, including packed journal history; `auditSnapshot()` waits for it and also audits control snapshots on demand. A completed state audit allows fresh local provenance to be compiled from the signed facts.

## Creating and opening a fork

Enable the cooperative registry for new parent logs with `createLogGenesis({ ...options, enableBranches: true })`, or call `session.enableBranches()` on an existing log using standard admission. This binds `$branches` to `chronolog/branches:registeredBranches` and enables registry-dependent target admission. A fork can exist without notifying its parent.

With an existing `parent` session and an application `device`:

```ts
import { createApplicationSession } from '@chronolog/peer-session'

const created = await parent.fork({
  mode: 'closed',
  label: 'New navigation proposal',
})

const child = await createApplicationSession({
  device,
  genesis: created.genesisBytes,
  casNodes: created.casNodes,
  ...(created.epoch0Key === undefined
    ? {}
    : { epochKeys: new Map([[0, created.epoch0Key]]) }),
})

await child.initializeBranchKeys(created.groupEpochKeys, {
  operationId: 'initialize-navigation-fork-keys',
})
const lineage = child.branchInfo()
// { logId, rootLogId, parentLogId, originHash, depth, privateLog, mode, label }
```

`fork` returns `CreatedLogBranch`, extending `CreatedLogGenesis` with `parentLogId`, `rootLogId`, `originHash`, its initial `mode` label and private `groupEpochKeys`. The initial recipient plan is ordinary key-policy state in `genesis.initialTopics.$keys.groups[group].members`. The result contains the new genesis and its required CAS nodes; it does not publish a page or create a background parent subscription. `initializeBranchKeys` installs fresh partition keys and grants the initial epochs to their planned recipients. The checkpoint state is already the child's starting state; its source operations need not be replayed into the child.

An explicit `mode: 'closed'` or `mode: 'open'` selects a convenience preset for standard target admission after the origin rewrite. Both start from the same fixed derived state. The open preset adds parent-source rules for copied application topics; the closed preset starts with no source grants. When supplying an origin's own policy or a custom admission module, omit `mode` to preserve that policy. Explicit presets require the standard admission module. The mode label records construction metadata; the current target hook and state determine actual admission. Changing target policy later does not change the origin or branch identity.

The standard open preset records its topic allowlist in public `$admission`. Selecting a private application binding that exists only in encrypted `chronolog.reducers.<group>` therefore rejects with `BRANCH_PRIVATE_FOLLOW_REQUIRES_TARGET_POLICY` before compiling a checkpoint or publishing fork dependencies. Use a closed fork for these bindings. An application that supplies its own target policy can omit `mode`; that policy is responsible for both source authorization and private metadata. Private logs whose selected names already appear in public `$reducers` retain the standard open preset. An encrypted follow-policy format is not provided by this preset.

`rewrite` supplies complete replacement values for named topics after copying the selected source state, and `removeTopics` removes named topics and their bindings from the starting state. The origin commits the result. `expectedStateRoot` guards against forking a different materialized state from the one the caller reviewed. `casNodes` supplies dependencies for replacement state or reducers; `resourceRoots` explicitly names additional canonical `cas:sha256-…` references used by opaque selected data. `authorTimestampMs` can set the branch origin time. `epoch0Key` supplies the child's default-group key when the caller needs to coordinate key provisioning. Explicit `groupRecipients` can choose a new audience for a fresh child group.

Private reducer registries participate in topic selection. A selected private binding and its retained static import closure stay in the child's encrypted registry for that same group; selected private reducer/path seals are projected alongside it. They never become public `$reducers` entries. Omitted private bindings, code and state are excluded from the returned CAS closure. Public origin annotations omit hidden removed names. Default selection includes application topics only; reserved private registry, seal and publication topics are not independently copied wholesale. A private publication topic must be selected explicitly when its release state is wanted.

A control-only destination origin can inherit explicitly selected private application bindings. For a clean fork that retains a binding but starts without its data, pass a filtered `chronolog.reducers.<group>` config in `rewrite` while excluding that application's state from `topics`. A corresponding private-seals rewrite remains encrypted. Each decrypted bootstrap partition must match both its signed state commitment and its declared key group; a valid partition cannot be substituted under another group's key.

The default origin establishes fresh creator authority and copies the selected application bindings. To choose different permissions and reducers, supply an ordinary destination genesis as an origin template, then select the source topics whose state should be copied:

```ts
const created = await source.fork({
  origin: destination.genesisBytes,
  topics: ['notes'],
  casNodes: destination.casNodes,
  mode: 'closed',
})
```

Here `destination` is a prepared genesis/template. Its controls, reducer configuration and execution limits define the child's rules, `topics` chooses copied application state, and explicit `rewrite` replaces the resulting topic values. Omitting `topics` copies all source application topics for a fresh default origin; with a supplied origin, it copies only source topics also bound in that origin. The provenance still names the exact source checkpoint even when only part of its state is copied. Parent authority is not inherited as an incidental consequence of copying data, and an open target rule does not grant parent actors child roles. An independent fork can intentionally choose a different privacy setting; continued raw parent following requires matching privacy partitions.

### Explicit execution state

A reducer receives topic state, its operation and an immutable view of the execution-state roots it may read. These roots contain small per-operation receipts, idempotency handles, applied-effect coverage, topic revisions, stamped author heads and epoch counters. They are part of the partition's state commitment. They do not contain the original signed operation stream or application payloads.

The familiar `ctx.opOutcome`, `ctx.topicLastOpId` and `ctx.authorLastOpId` helpers, standard guards, signed assumptions and SQL equivalents perform lazy lookups in this state. A cold read fetches only the selected shared-map path. A missing node suspends execution; it is never interpreted as a missing receipt. `chronolog_history` remains a local top-level query diagnostic and is empty in reducers, assumption queries and nested queries.

The corresponding session methods are asynchronous: await `opOutcome`, `topicLastOpId`, `authorLastOpId`, `inspectOperation`, `operation.inspect()` and `operations.get()`. Captured read-view lookups use their immutable execution roots, even after the live session advances. `GuardedTx.requireTopicUnchanged` and `requireOwnHistory` also need `await` before adding more predicates or submitting. The VM's `ctx` helpers remain synchronous and suspend the invocation while the host fetches a missing state node.

`fork({ execution: 'project' })` is the default. It retains guard receipts only when all topics touched by the original operation are copied without a state rewrite, carries selected topic revisions and recomputes the retained author heads. A complete unchanged partition can share its existing maps. Selecting one topic from an atomic operation spanning several topics does not falsely retain a receipt claiming that the whole operation was copied. `execution: 'reset'` starts with fresh guard context. Both choices preserve the applicable source-prefix and applied-effect coverage, so changing guard context does not apply copied effects twice. Fresh branch key epochs start with fresh counters.

An atomic effect keeps duplicate-import protection when any of its affected topics is copied. A history-container marker survives only when its complete selected footprint is copied; omitted leaves can then be included later under their own effect checks. When a fork joins previously separate partitions, matching effect markers combine their topic footprints, preserving this protection through later selective forks.

An origin starts a new execution generation. A new accepted child operation advances its author's head beyond copied source heads, even when its signed timestamp is earlier than a source timestamp. Within one generation, heads follow the same canonical timestamp, author and operation-hash order as replay. This records that copied state is the child's starting point without changing the order of its new operations.

Application history that is itself useful state remains explicit application data. For example, a selected SQL database carries its row `_last_op_id` values, audit rows and conflict records. An application that needs its feed after a fork stores the feed in its state; it does not reconstruct it from a hidden source event stream. The origin's exact source history remains independently available as audit provenance to a reader authorized to obtain it.

### Selected dependencies

Provisioning carries the selected state and its reachable reducer and data dependencies, including SQLite `dbRoot` page graphs and typed attachment references. Active reducer dependencies include direct hash imports as well as aliases. An explicit origin's `unmetered` permission list remains intact, but unused allowlisted module bytes are not automatically exported. Provisioning also omits the source checkpoint's private audit graph, which can contain omitted topics and earlier deleted data. The origin still commits those exact provenance hashes; reproducing that source computation requires access to its original private history. An explicitly public destination publishes the selected state and dependencies, while retained encrypted attachment bytes still require their original recipient keys.

Resources encoded inside opaque data need an explicit declaration. For example, a typed attachment reference serialized into an SQL text cell is not a link in the SQLite page graph. Query the selected current rows and pass their referenced manifest roots:

```ts
const created = await source.fork({
  topics: ['notes'],
  resourceRoots: selectedAttachments.map(ref => `cas:sha256-${ref.id}`),
})
```

Here `selectedAttachments` is the application's reviewed set of current attachment references. `resourceRoots` transfers only each named root's reachable CAS closure; it does not scan unrelated source history or guess references from arbitrary text.

The lower-level `createBranchGenesis` builder accepts the parent genesis, signing identity, initial topics, explicit `executionState`, `sourceCheckpoint: { historyRef, derivation }` and CAS dependencies. Use it when preparing a new log outside a live session. `session.fork` handles the live session's replay inputs, state derivation and execution-state projection for either admission preset.

### Private state and bootstrap

Genesis and `$*` topics are public to blind hosts. Private application state and private execution roots must not be inserted as plaintext genesis fields. The branch builder encrypts each private partition's starting topics and execution root together in CAS and commits its descriptor in genesis `$branches.bootstrap`; the session restores it after obtaining the child's key. The registry reducer preserves this bootstrap metadata when notices and status change.

The explicit coverage maps prevent later source synchronization from applying the checkpoint state twice, including when the child follows its parent. Bootstrap descriptors are read from immutable genesis, so later registry edits cannot replace the origin's private topics or execution state.

`CreatedLogBranch.groupEpochKeys` contains fresh keys for encrypted partitions. These are private provisioning material and must never be published as page metadata or ordinary public CAS. The example supplies the default key at session opening, then `initializeBranchKeys` installs and grants the returned groups. The default group serves child readers. Other groups retain source current-epoch recipients who remain child readers, plus a supplied creator who is also a child reader. An explicit destination origin need not admit the source signer; no creator grant is invented in that case, and a new group can have no automatic recipients. `groupRecipients` deliberately chooses that audience rather than silently granting every private group to every child reader.

Copying private state requires access to its source keys. Choose new keys and recipient grants when the child has a different audience. Imported encrypted operations retain their original signed contents and are authored into the destination's encryption context; possession of original signed bytes is still required for a verified cherry-pick.

Sealed recipient boxes and private group boxes carry their original cryptographic `logId`; group boxes also identify the exact key commitment. A copied box keeps that source scope, and tampering with it fails authenticated decryption. Epoch records similarly retain `scopeLogId`. Immutable genesis `$branches.sealedKeyScopes` preserves source recipient lockboxes separately from the child's fresh envelope keys. A merge does not grant private group access to the destination roster: a recipient needs the original group key or an explicitly authorized transfer of its original group registry and lockboxes.

Encrypted attachments follow the same rule. A `ContentReference.id` is the `chronolog-enc-blob/v1` manifest's CAS root; its closure contains the ciphertext chunks, so a fork can retain an attachment without copying local cache metadata. Immutable `$branches.contentScopes` maps original application IDs to their source log identities. A child's content reader resolves only those declared scopes and original recipient keys, and uses the original application ID as authenticated data. A newly admitted child reader does not thereby receive the parent's attachment keys. New uploads always use the child's application ID and current epoch.

## Target admission is configurable

Every operation signs a `logId`. The kernel exposes that exact value as `tx.logId`; `ctx.logId` identifies the receiving log. Before any reducer runs, including an admission-only operation, it invokes:

```js
authorizeLogTarget(state, tx, ctx)
```

The hook must return `true` or `{ ok: true }` to allow the target. A failure rejects the operation. A module without this hook defaults to exact-log matching and rejects imported provenance. The separate `authorize` and topic reducer checks still decide whether the current actor can perform the requested work.

Standard admission presets share this policy:

```ts
{
  sources: [
    {
      logId: sourceLogId,
      topics: ['notes', 'tasks'],       // optional exact topic names
      fromTimestampMs: 1000,           // optional inclusive source-time lower bound
      throughTimestampMs: 5000,        // optional inclusive source-time upper bound
      opIds: [selectedOriginalOpId],   // optional exact original operation hashes
      importsOnly: true,               // optional: destination-signed imports only
    },
  ],
  registryTopic: '$branches',          // optional cooperative registry grants
}
```

Rules are alternatives. Every update in an operation must satisfy the same rule, and time/ID constraints refer to the original source operation during a local cherry-pick. A raw operation followed from another log is matched by its signed outer target and metadata, even if that operation was itself an import in its source log. An omitted `topics` allows application topics only; an empty list allows none. Omitted `opIds` allows any operation satisfying the other fields, and omitted `sources` means an empty source list. Local non-imported operations remain allowed by the target gate so administrators can repair a policy; their role checks are unchanged.

Administrators set this policy with `session.setLogTargets(policy, operationOptions)`, or an ordinary `$admission` update `{ action: 'setLogTargets', policy }`. Query it with `session.query('$admission', { kind: 'logTargets' })`. Multisig admission supports `setLogTargets` proposals. Policy updates take effect at their canonical positions.

For a closed child accepting two reviewed parent changes without following raw parent operations:

```ts
await child.setLogTargets({
  sources: [{
    logId: parent.logId,
    importsOnly: true,
    opIds: [firstOriginalOpId, secondOriginalOpId],
  }],
})
```

This does not require registering the parent as a child. Cooperative registry notices describe direct children; explicit source rules can describe any source log.

For custom applications, `createAdmission({ authorizeLogTarget })` replaces the target hook independently. Its `authorize` overlay still only tightens the base role decision. Reducers can inspect `tx.importedFrom` to apply their own provenance-dependent rules.

## Cooperative parent notices and status

Registering a child is an ordinary public parent operation. The helper verifies the provided child genesis and builds the notice:

```ts
await parent.registerBranch({
  genesisBytes: created.genesisBytes,
  label: 'New navigation proposal',
}, { operationId: 'register-navigation-proposal' })
```

The standard reducer's raw input is `{ action: 'register', logId, parentLogId, originHash, label? }`. A current member may register a notice. Its metadata is not itself proof of ancestry, and registration grants no import authority. Applications receiving arbitrary notices should inspect the referenced child genesis before approving it.

Destination administrators manage a registered branch:

| Action | Input | Effect |
| --- | --- | --- |
| Select | `{ action: 'select', logId, opIds }` | Adds exact source hashes to `selectedOpIds`; maximum 1,024 per action and 4,096 per branch. |
| Include | `{ action: 'include', logId }` | Sets `status: 'included'` and admits application operations; explicitly reopens a closed branch. |
| Close | `{ action: 'close', logId }` | Sets `status: 'closed'`; subsequent target checks deny registry grants. |

`select` on a closed branch rejects with `branch_closed`; it does not implicitly reopen it. Selecting IDs on an included branch records those IDs but does not narrow its existing whole-branch permission. For precise reconfiguration, use explicit `logTargets.sources` rules or a custom registry reducer.

Use `session.query('$branches', { kind: 'get', logId })` for one row, or `{ kind: 'list' }` for rows sorted by log ID. Rows include the registering author/time, identity metadata, optional label, status and selected hashes. Events are `$branches.registered`, `$branches.selected`, `$branches.included` and `$branches.closed`.

All standard registry mutations must target the destination itself and have no `importedFrom`. A branch cannot use an imported management operation to approve itself or change another branch's status.

## Historical cherry-picks and selective merges

There are two ways an operation from another log can enter the destination:

| Behavior | Raw source operation | Reviewed import |
| --- | --- | --- |
| Signed target | Original source `logId` | Destination `logId` |
| Acting author and time | Original author/time | Destination signer/time |
| Provenance | Its existing signature | Embedded original signed bytes, verified by the protocol |
| Ordering | Original canonical position | New destination canonical position |
| Best use | Continuing parent/branch operations | Bringing historical changes in after review |

This distinction matters when approval follows the source change. If a branch authored an operation at time 100 and the parent included the branch at time 200, the raw operation is evaluated before the inclusion decision. A cherry-pick authored after time 200 sees that approval and can apply the change. Transport arrival time never changes this rule.

Export accepted local original operations from a source:

```ts
const operations = await child.exportBranchOperations({ opIds: selectedIds })
```

The default excludes control changes, including control leaves inside a nested history inclusion. `includeControl: true` opts into exporting them, but destination target policy still has to authorize them explicitly. Exporting a list is not proof that another independent replica accepted it; the destination always verifies signatures and runs its own reducers. Exports retain original signed history across fact compaction.

For a registered child, approve the source operation hashes before importing them:

```ts
await parent.setBranchStatus({
  logId: child.logId,
  action: 'select',
  opIds: selectedIds,
})

const report = await parent.mergeBranch({ operations, opIds: selectedIds }, {
  operationId: 'merge-navigation-proposal',
})
```

`mergeBranch` builds one exact history and submits one atomic destination operation. It returns a receipt for each selected original: `{ sourceOpId, opId, outcome, rejectionCode }`. Every receipt has the same destination `opId` and aggregate outcome. A reducer rejection rolls back the whole inclusion. `cherryPick(signedOperationBytes, operationOptions)` is the single-source-operation form and returns `ApplicationOperation`.

To transfer a reviewable selection and its exact resources, export a shared history:

```ts
const shared = await child.exportBranchHistory({ opIds: selectedIds })
// Transfer shared.casNodes to the parent's CAS through your application transport.
const included = await parent.includeHistory({
  historyRef: shared.historyRef,
}, { operationId: 'include-reviewed-history' })
const outcome = await included.materialized()
```

`exportBranchHistory` returns `{ historyRef, opIds, casNodes }` for the selected originals and their reachable resources. Private signed plaintext remains in private CAS. A checkpoint's existing `historyRef` can also be included directly, with an optional selection; transferring a checkpoint's entire closure may expose more history than a selective export.

An inclusion signs `{ historyInclusion: { historyRef, opIds? }, updates: [] }`. Omitting `opIds` selects the entire committed history. The manifest identifies original signed operations by hash, and expansion verifies their signatures and derives their canonical source order. Nested history inclusions retain their signed containers and recursively expand their selections, with a maximum depth of 16 and 10,000 selected containers/leaves. Each container and each leaf receives its own source-target check. A single inclusion is confined to one destination partition; select compatible public operations or operations of one private key group. Application code should split independent work across partitions explicitly.

Verified imports preserve each source operation's visibility as well as its updates. An independent fork can choose a different privacy setting for its initial state, but that does not make its subsequent application operations directly mergeable across public/private topic boundaries. An intentional change of disclosure or update shape requires a new ordinary destination operation with application-level provenance.

Authorization is decided against the state before the inclusion. The outer signer needs ordinary writer or administrator permission. Every selected original must satisfy the destination's source-target rules and the importer's normal per-topic permissions. Those checks use destination author/time, with verified original metadata in `importedFrom`. The kernel then runs destination reducers, seals and semantic verification sequentially as one atomic operation. Roles exposed through `ctx.can` remain fixed at the pre-inclusion view; reducer state and integrity predicates continue to evolve. An admitted control change can remove the importer without invalidating its own enclosing transaction. A policy change within the inclusion cannot approve a previously unauthorized source in that same inclusion. The resulting policy applies to subsequent operations.

Use a stable explicit `operationId` when retrying an uncertain request. Accepted imports also deduplicate by the original signed operation hash, including across different destination operation IDs. An original already represented by a fork's initial state cannot be applied again by an import. A source operation's updates and their order must remain unchanged; to adapt only part of a multi-topic source transaction, author a new ordinary destination operation with application-level provenance instead.

Nested `importedFrom` envelopes are not accepted. To review a change that another destination already imported, use its original signed source operation and explicitly approve that original source in the new destination. Raw following can still admit the other destination's signed outer operation under its source rule.

### Preview against destination rules

The source can have different reducers, schema, permissions or state. Inspect changes and simulate the exact atomic inclusion before committing:

```ts
const preview = await parent.previewBranchMerge({ operations, opIds: selectedIds })
// preview = { historyRef, sourceOpIds, before, simulation }
if (preview.simulation.ok) {
  await parent.mergeBranch({ operations, opIds: selectedIds }, {
    operationId: 'merge-reviewed-changes',
  })
}
```

Simulate after granting the intended source permission so target authorization is included in the preview. A successful preview is a check of the current state; intervening or late earlier operations can still revise an outcome. Rejections, assumptions, missing CAS dependencies and reducer-specific conflicts remain explicit results to resolve. Chronolog does not silently translate one schema into another or make different application semantics compatible.

## Transport and runtime requirements

Creating a branch or including a registry row does not automatically connect two logs. The caller chooses which source facts to transfer, which CAS subgraphs are needed, and whether to maintain a continuing synchronization process. Standard peer links are still scoped to one log identity. A received source fact must satisfy the destination's target policy and the existing cryptographic/partition rules.

Private CAS access is also bound to each session's verified log identity. Parent and child may share a physical device store, but the child can read and export only its explicitly provisioned private nodes. A signed source-checkpoint reference proves provenance without granting access to that checkpoint's private history or omitted state. Supplying verified node bytes grants that node only; linked descendants require their own supplied bytes. This rule applies to reducer/SQL reads and authenticated peer dependency requests, while physical storage still shares one copy of each body. Custom stores must expose a real atomic `conditionalBatch` and enumeration capability for private writes; see [private CAS access](../packages/records/README.md#private-access-in-a-shared-device-store).

Existing device stores are upgraded before new branch or session data is written. The upgrade freezes grants from pre-existing, fully verified local caches and retains every original physical body; a newly supplied branch origin or source hash cannot claim another log's old private content. See [storage upgrades](STORAGE_UPGRADES.md) for supported backends, crash recovery and cache-less-store diagnostics.

`session.followOperations(originalSignedBytes)` forwards original signed operations into the receiving log, where the branch's current rules decide admission and execution. Public originals are ingested directly. Encrypted originals are wrapped under the destination's current key group and epoch while preserving their signed source target, original author/time and operation hash. Each encrypted original signs `encryptionContext: { group, epoch }`; replay budgets use that immutable authored epoch, so transport rewrapping cannot change acceptance. Public operations cannot carry this encrypted context. The receiving session needs reader access and the relevant destination keys. Application code decides when to call this transport bridge and how to obtain source facts and dependencies. It never reconstructs the origin from parent history.

Branch origins and imported provenance require the same protocol and reducer versions on participating replicas. Upgrade every replica and blind host that will participate before enabling these features. Admission modules without an explicit source policy remain isolated by default.

See [the CRDT contract](CRDT_CONTRACT.md) for ordering, partitions and snapshot trust, [the authored operation guide](authored-operation-set.md) for retries and simulation, and [the session API](../packages/peer-session/README.md) for storage and transport.
