# Changelog

Chronolog separates changes into two categories so applications and coding agents can tell at a
glance whether an upgrade only requires updating the **Outer Shell** packages (SemVer) or also
upgrading **On-Log** pinned standard modules / deterministic-core versions.

## Unreleased

### Outer shell

- Delegated roles across logs: a Home log publishes a `chronolog-delegation-view/v1` view (`publishDelegationView`, `delegationViewEntries`; entries keyed `account:<id>` or by device key, valued `{ role, expiresAtMs? }`), a page log imports it whole (`import` with `grants`, verified against the Home sequencer's signed view root with the new in-memory `prollyTreeRoot` from `@chronolog/prolly`) and delegates to it (`delegate` assertion, admin and quorum-gated, never `owner`; `LogApplicationSession.setDelegation`, `delegations()`, `importView`, `followDelegation`). Devices listed by key, or signed in as a listed account (skipping approval), hold the listed role capped at `maxRole` while the current cut lists them; the page's own removals win; grants lapse by `expiresAtMs` and the delegation's `maxStalenessMs`; push delivery relays cuts with their grants. `LogService.readExportedView` serves a whole `order-keyed` view cut. Layer 3 property in `@chronolog/verify`.
- Optional quorum (M-of-N) governance for page logs: the authority register `quorum` (`{ threshold, approvers: { roles, accounts, principals } }`, off by default, so administrators still act alone) is turned on by an owner's device. While it is set, every assertion that needs the `admin` capability (granting, changing or removing owner and admin roles, lifting approval, `owner_grant`, `open_roles`, `org_group_role`, `group_policy`, `branch_policy`, `route`, `seal`, the quorum itself) is refused directly (`AUTHORITY_QUORUM_REQUIRED`) and goes through `propose` / `endorse` / `withdraw_proposal`: a proposal applies atomically, each assertion checked as an administrator's, at the fact where the distinct accounts among its endorsers that are still approvers reach the threshold (one person's devices count once). Joins, reader and writer admissions, invites, key epochs and releases stay direct. Making a device an approver is governance too: approver `roles` are `admin` or `owner` only (`QUORUM_APPROVER_ROLES`; a lower role is malformed), and an ordinary fact after which a device counts as an approver (or for another account) is refused (`AUTHORITY_QUORUM_REQUIRED`) unless it counts for the account the sign-in service attested for that device, the quorum names its key, or relayed delegated cuts made it one, so one administrator binding keys to approver accounts no longer mints votes. A delegated role makes an approver only of a device signed in with an attested account, counted as that account. The quorum trusts the sign-in service's account attestations; a log that trusts no host for votes names approvers by device key. A quorum or departure the remaining approvers could not reach is refused (`AUTHORITY_QUORUM_LOCKOUT`); pending proposals are bounded per account and per log and lapse. `LogApplicationSession`: `quorum`, `quorumApprovers()`, `setQuorum`, `proposals()`, `propose`, `endorse`, `withdrawProposal`; a governance setter under a quorum throws a `QuorumRequiredError` (`isQuorumRequired`) whose `assertions` `propose` takes. Layer 3 property in `@chronolog/verify`.
- A join fact carries the joining device's wrap key (`wrap_key` last, after `join`, `open_join` or a bound redemption), and a device waiting as a join request may publish one: an admitter's next sync, or the approval, seals it the group keys without the new device coming back first.
- An account role can be taken away: `account_role` with `role: null` (`admit`, or `admin` when the role was admin or owner; the creator's owner account stays the creator's to change). The account's devices keep only what their other sources give them, so a Home can list members it knows from elsewhere and drop them later.
- Default join role as a register: `default_join_role` (`{ role | null }`, admin and quorum-gated, never `owner`) replaces the genesis `defaultSelfAdmitRole` from then on (`defaultJoinRoleOf`; left out of the registers until set). With `null`, a host-attested sign-in holds a role only from its account's role, the owner grant, a delegation, an organization group rule or an open role; otherwise it waits as a join request, and a device whose sources stop giving a role holds none (a Home dropping an account removes its devices' roles completely). `approve_join` approves a signed-in device's request with no fixed role, so it inherits what its sources give it now and later (`admin` needed when that is admin or owner). `LogApplicationSession`: `defaultJoinRole`, `setDefaultJoinRole`, `approveJoin(principalHex, 'inherit')` (the default for a request nothing gives a role; `joinRequests()` roles may be `null`). `@chronolog/peer-session/log-service` exports `delegationViewEntries`, `delegationViewRoot`, `parseDelegationViewEntries`, `delegatedMembers` and `defaultJoinRoleOf`. Layer 3 delegation property covers a null and changing default.
- One capability vocabulary on logs with Datalog authority (`LOG_CAPABILITIES` in `@chronolog/protocol`): the authority actions (`admin`, `bind`, `admit`, `deliver_keys`, `write`, `read`), the role words they imply (`administrator`, `publisher`, `writer`, `reader`, `member`) and `agent`. Reducers' `ctx.can`, SQL `chronolog_can()` and `LogApplicationSession.can` throw `capability:unknown` for any other name (a v2 `scope:<name>`, `guardian`, a typo) instead of answering a silent no.
- `LogService` takes `suspendedAccount(logId, accountId)`: the service refuses a suspended account's signed requests and writes at once (`PRINCIPAL_SUSPENDED`). Takeovers may name `successorEndpoint`; sessions given `resolveService` follow a handed-over log there.
- Removed `@chronolog/kernel`'s `mls-pq` module (`createPqMlsGroup`, `createPqMlsCommit`, `processPqMlsCommit`, `verifyMlsCommitDeterministic`, `SUITE_MLS_PQ_HASH`, `ApplicationSession.createPqMlsGroup`; it was not RFC 9420 and bypassed the on-log `$keys` key commitment) and the in-memory `joint-and-saga` module (`DeterministicTwoPhaseCoordinator`, `CrossLogSaga`, `executeCoupledJointStep`). Key-Tagged TreeKEM (`@chronolog/crypto`) is the group-key mechanism.
- Removed `createOverlayCas` (use `cas.createOverlay({ readThrough: true })`), the `diffMerkleDbRoots` alias (use `diffMerklePageRoots`) and `chronolog-db`'s re-exports of `@chronolog/records` page symbols. `MerklePageFile` commits an all-zero page as a hole, rejects manifests whose depth does not match their length, and reopens a root at its recorded page size. Prolly value blobs link every `cas:sha256-` reference they name (`prollyValueLinks`), so a tree's CAS closure holds what its values reference. `exportVfsToGitTree` exports `ref`-written files (`resolveRef` for refs that are not CAS blobs; unresolved refs fail instead of exporting empty files) and `checkoutGitTreeToVfs` deletes paths the tree does not name. Added `bytesToBase64` / `base64ToBytes` to `@chronolog/canonical`.
- Jets are metered: `ChronologJet.invoke` returns a `JetOutcome` (`{ value, usage, maxCallDepth }`), the host charges its usage and enforces the WASM call-depth limit exactly as the canonical path would, and `verifyJetEquivalence` compares canonical JSON of value and usage. A malformed outcome quarantines the jet.
- `runWasiProcess` / `wasi-cas-v1`: module memory is clamped to `maxMemoryBytes` (`compileInstrumentedWasiModule(bytes, { maxMemoryBytes })`; `instrumentWasmModule`'s `requireMemoryMax` became `memoryMaxBytes`); host I/O fuel is linear (`WASI_HOST_FUEL_WEIGHTS`, `wasiHostFuel`) and every byte a seek-then-write, `fd_pwrite` or `fd_filestat_set_size` allocates is charged; `maxWallMs` is refused on sovereign runs (`WASI_WALL_CLOCK_FORBIDDEN_SOVEREIGN`). Removed `wasi-worker.ts` (`runWasiProcessIsolated`).
- Every ordering that reaches a hash, a bundle or a replay uses code-point order (`compareCodePoints`, `compareEntryKeys` in `@chronolog/canonical`), never `localeCompare`.
- `CasMap.entries(cas, root, partition)` reads a cold map loading each node once (was quadratic in faults); history and execution-state readers use it. A missing CAS blob node throws `CasMissingNodeError`.
- `TopicKernel` reports CAS retention failures (`onRetentionError`, `retentionError`) instead of swallowing them.
- `createLiveRuntime` reduces relayed ephemeral facts against their anchor state when held (else current state, flagged `stale`), captures only the durable topics a program declares (`EphemeralTopicSpec.reads`), takes `ChannelFrame.authorId` from the verified fact signer, and reports relay failures (`onDiagnostic`, `diagnostics()`).
- Removed: `InvocationPreconditions`, `ExecutionProfile`, `SettlementTakeoverEvidence`, `ChronologicalStrategy` (use `OrderKeyStrategy.chronological`), `effectiveNormalizedRefutation`, `isParanoid` (topic-constraints), the `'strict'` admission-mode alias, and the `CAS_BLOB_MISSING_NODE` error string.

- Invitations can be bound to an account (`createInvite({ accountId })`, an email invite): the log stores only `inviteAccountDigest(logId, accountId)`, and the invite redeems only together with an attested join for that account in the same fact (`join({ inviteToken, accountId, attestation })`); otherwise `AUTHORITY_INVITE_ACCOUNT`. A group policy's `roles` now admit stronger roles too (`roles: ['writer']` includes admins and owners).
- Clients verify the service's statement chain: fact ids are recomputed, each statement must extend the verified tip (predecessor, sequencer chain, contiguous positions), gaps are re-pulled (`PULL_GAP` while they last) and signed conflicts stop the domain (`DOMAIN_DIVERGED`, `LogSession.divergence`, `chainTipOf`, `LogApplicationStatus.diverged`). Notices are acknowledged (`ackNotices`) only after they are processed.
- Ephemeral stream metadata is signed into the fact (`ephemeralStreamPart` / `ephemeralStreamOf`); relays carry none, and streams are keyed by author. Filtered `history()` pages never rescan skipped commands.
- Tendermint committees may have any size (`f = ⌊(n−1)/3⌋`, threshold `⌊2n/3⌋+1`); BFT recovery reuses journaled proposal verdicts; Raft traffic to a peer keeps only its latest undelivered message.
- Removed replica-local fee and cost settings: `FeePolicyHook`, and the `costSchedule` / `feePolicy` options of `ApplicationSession`, `TopicKernel` and `DomainFoldEngine`. Removed the unused `rich-doc.wasm` export and the `latePolicy` contract field.
- Open roles change after genesis and work on every log: `open_roles` (admin; `reader` and `writer` at most; `app.setOpenRoles`, `app.openRoles`). An attested log takes open joins too, and an open join holds only while its role stays open; while approval is required an open join waits as a join request with its role.
- Organization groups: a join attestation (`chronolog/join-attestation/v4`) names the groups its issuer verified (`issueJoinAttestation({ groups })`, `JoinAttestation.groups`), and `org_group_role` rules (admin; `app.setOrgGroupRole`, `app.orgGroupRoles()`) give their members' devices a role, only while the rule stands. The `join` assertion's tuple carries the groups.
- Join requests are fair: one account keeps at most `MAX_JOIN_REQUESTS_PER_ACCOUNT` pending requests, and over `MAX_JOIN_REQUESTS` the requester holding the most gives up its oldest, so a flood from one account (or from open joins together) never pushes out another's.
- A service that lost a log's store (or deleted the log) but kept its sequencer identity gets the log back from a device that holds its whole history: `LogService.beginRestore` / `restoreRecords` / `completeRestore` / `abortRestore` (signed `restore_log` requests; driven by `restoreLog`, or `LogSession.restoreHost` / `LogApplicationSession.restoreHost`, with `canRestoreHost` and `LogApplicationStatus.hostMissing`) check every statement against the sequencer chain, its predecessor, positions and recomputed delta root, replay the authority facts to every committed authority root, and open the log only for an admin of the restored authority; nothing is re-signed. Devices keep the statements and settled entries they verified (`LogSessionStore`, under `lsh/<logId>/`), link trailing statements that settle no entry (`pullAfter` returns `tipHeight`), and a deleted log loads as not found. Lockboxes, subscriptions, notices, exported views, checkpoint claims and content are not restored.

### On-log modules

- `chronolog/proc`: only the spawning device or an administrator signals a process, a terminated process refuses signals (`proc:already_terminated`), and consumed steps and fork descriptors keep their latest 256 entries. Append-only path seals now hold scalar values (a string only grows at its end). A history inclusion stays inside one settled topic scope and runs its sources with that scope's view.
- `chronolog:pages` and `chronolog:prolly` are pinned by descriptor hash (`pages@1#sha256-…`, `prolly@1#sha256-…`). Prolly roots cross as `cas:sha256-` references; page content crosses as `ArrayBuffer`, text or base64 (`read`, `readText`, `readBase64`, `pageSize()`); both builtins charge fuel per CAS node visited and report non-state roots they read as operation inputs. `chronolog/vfs` stores its tree root as a reference, accepts `base64` content, answers `readRange` as base64 (or `text` with `encoding: 'utf8'`), refuses a symlink over a directory (`vfs:path_is_dir`) and a move onto a non-empty directory (`vfs:destination_not_empty`), and documents mode bits as unenforced metadata. Narrowed builtin grants: `chronolog/vfs` (no `chronolog:cas`), `chronolog/fs` and `chronolog/observations` (none), `chronolog/proc` (no `chronolog:pages`).
- Replay change: no standard module runs unmetered implicitly. A binding runs unmetered only when its resolved module hash is listed on `$reducers.unmetered` (genesis `fuel: 'trusted'` lists them explicitly); everything else is metered.
- New program hashes for `chronolog/outbox`, `chronolog/effects` and `chronolog/authority` (and the open std modules sharing the SQLite and derivation helpers). Malformed outbox content now rejects with `outbox:content_invalid` instead of `reducer:crash`; a `$publications` branch named `constructor` is a new branch (admin check applies); `defineSqlReducer` no longer lists built-in `sql`/`schema`/`tables` queries next to application queries of the same name; `$admission` no longer reads `mode: 'strict'` as paranoid.

## [0.2.1] - 2026-12-07

### Outer shell

- Hardened `LogService`, `LogSession`, `log-wire`, `DatalogAuthorityEngine`, `DomainFoldEngine`, PQ-MLS (`welcomes`, `createMlsUpdateProposal`, transcript binding, `applicationSecret`), DRed simultaneous-negation propagation, `SovereignFuelMeter`, and `reconstructCleanForkDb` (preserving `SQLITE_BLOB` / `sqlite-vec` vectors).
- Fixed `copyBytes` aliasing Node `Buffer` backing storage, private-log query topic/execution-state isolation in `PartitionPolicy`/`TopicKernel`, `AppendOnlyStrategy` rewind safety and height continuity, `BlindHostControl` serialization and append-only batch forwarding, `settlement-admission` takeover supersession, `WasmSandbox` fuel delta accounting, and `IndexedDbBytesStore` `compareAndSwap` atomicity.
- Bundled `wasm/authority-jet.wasm` inside `@chronolog/authority` and added bounded paged log sync + clock-skew handling for long logs.

### On-log modules

- Granted `chronolog:sqlite` to `chronolog/source` in `manifest.mjs`, enforced member expiry and observation checks in `chronolog/admission` `member-quorum` and `$keys` `members` queries, and enforced `blocked` checks in `openAdmission.can('publisher' | 'member')`.

## [0.2.0] - 2026-12-07

### Outer shell (SemVer: `0.2.0`)

- Published all 14 zero-native-build packages on npm at `0.2.0`: umbrella `@chronolog/peer-session`, developer CLI & packer `@chronolog/pack`, `@chronolog/authority`, `@chronolog/signals`, `@chronolog/consensus-engines`, and 9 à-la-carte building blocks (`@chronolog/protocol`, `@chronolog/crypto`, `@chronolog/records`, `@chronolog/prolly`, `@chronolog/datalog`, `@chronolog/kernel`, `chronolog-db`, `@chronolog/materializer`, `@chronolog/derivations`).
- Added the `chronolog` CLI (`init`, `pack`, `pack --watch`, `check`, `verify`, `plan-upgrade`, `pack-npm`, `inspect`) and universal `.mjs` + `.d.ts` bundle emitters in `@chronolog/pack`.
- Shipped portable reducer TypeScript interfaces (`./reducer-types`) and 37 verified ambient module declarations (`./reducer-env`) for `chronolog:*` builtins and `chronolog/*` standard modules, guarded by `tools/check-reducer-env.mjs`.
- Expanded `@chronolog/peer-session/testing` with `createReducerTest`, `createTestLog`, `testReplayDeterminism`, and `createLogSessionTest`.
- Added cross-bundle `Symbol.hasInstance` brands to shared error classes (`CasMissingNodeError`, `MissingDependencyError`, `FuelExhaustedError`, etc.) for safe à-la-carte multi-package composition.
- Unified v1 runtime: all 7 Datalog presets in `authority-jet.wasm`, sovereign 3-layer fuel, clean-fork SQLite reconstruction, PQ-MLS, O(1) prefix-XOR Negentropy sync, and `LogService`/`LogSession` HTTP & SQL host storage.
- Node applications can carry sync-v3 and live signals over Iroh. The optional peer binding exposes its current direct or relay route. The session archive includes runnable JavaScript and two-process SQLite examples. [Iroh replication](docs/IROH.md)
- The browser playground runs two independent SQLite replicas and supports manual one-way delivery. [Getting started](docs/GETTING_STARTED.md)

### On-log modules

- New versions of `chronolog/publications` read host reservations from the public binding’s `config.reservedPathRoots`. Configure them before upgrading a host that reserves URL namespaces. Existing logs retain their pinned module until explicitly upgraded. Public and group-private releases use the same path policy. [Publication path configuration](docs/ARCHITECTURE.md)
- Deterministic core runtime profile updated to `quickjs-ng@0.32.0-chronolog.4` and `chronolog:crypto` `crypto@5`.

## [0.1.0] - 2026-12-01

### Outer Shell (SemVer: `0.1.0`)
- Exported `CHRONOLOG_VERSION`, `CHRONOLOG_PROTOCOL_VERSIONS`, `CHRONOLOG_RUNTIME_INFO`,
  `isValidSemver`, `parseSemver`, `compareSemver`, and `checkRuntimeManifestCompatibility` from
  `@chronolog/protocol`, `@chronolog/peer-session`, and `@chronolog/peer-session/kernel`.
- Enforced strict `$reducers.runtime` compatibility in `TopicKernel` (`UnsupportedReducerRuntimeError`
  on open, `$reducers` transitions, and cache/checkpoint restore) so older clients never silently
  diverge when opening logs created for a newer deterministic runtime.
- Added `session.minClientVersion()`, `session.setMinClientVersion()`, and advisory
  `session.status.minClientVersion` / `session.status.clientUpgradeRecommended`.
- Enhanced `planReducerSync` with `includeStandardModules` and `seals` (`blockedBySeals`).

### On-Log (Standard Modules & Deterministic Core)
- **Deterministic core (`DEFAULT_RUNTIME_MANIFEST`):** `quickjs-ng@0.32.0-chronolog.1` pins the
  Chronolog string bridge and kernel semantics and changes the replay-engine hash. The former
  `quickjs-ng@0.32.0` identifier was used by builds with differing replay semantics. This build
  refuses that identifier. Move legacy logs through a coordinated state migration before
  switching their hosts and peers to this runtime.
- **`chronolog/builders` (`attestedBuilders`, `attestedReducers`):** added per-topic (and `'*'`)
  `topicPolicies` with `allowAdminBypass: false` (trusted-authority-only upgrades enforced even
  against log administrators, including alias swaps and deletions). A path seal on the policy map
  also pins inherited defaults and prevents new exact entries from shadowing a sealed wildcard.
  Added `setTopicPolicy`,
  `removeTopicPolicy`, and `topicPolicies` / `topicPolicy` queries.
- **`chronolog/admission`:** added advisory `minClientVersion` register (`setMinClientVersion`,
  `{ kind: 'minClientVersion' }`) across all admission presets.
- Logs on the supported runtime that want these control-topic actions can upgrade their pinned
  `chronolog/admission` and `chronolog/builders` modules using
  `planReducerSync({ current, seals, includeStandardModules: true })`.
- Forward-only key-group joins carry linked private reducer package nodes in the new epoch so
  newcomers can resolve reducers from encrypted mailbox facts.
