# Authored Operation-Set Lifecycle

This guide follows an operation from local authoring through replication, suffix replay, key rotation, and optional history checkpoints. The formal invariants are in the [CRDT contract](CRDT_CONTRACT.md).

## 1. Genesis & Log Identity

`createLogGenesis()` from `@chronolog/peer-session`:

- pins the standard modules (`chronolog/admission`, `chronolog/seals`, `chronolog/groups`, `chronolog/keybox`, `chronolog/publications`, `chronolog/sql`, `chronolog/rls`, ...) and your modules or packages (`imports`, `privateImports`, `packages`, `bundle`) into CAS;
- binds `$reducers`, `$admission` (`attestedAdmission` by default), `$seals` (`monotonicSeals`), `$keys` (`chronolog/groups:keyGroups`), `$publications`, and optionally `$mounts` and `$builders`, plus your application topics;
- writes the signed `limits` (`maxMemoryBytes`, `maxTopicStateBytes`, `maxUpdatesPerOp`, `maxFuel`; omitted fields take `DEFAULT_GENESIS_LIMITS`);
- returns `genesisBytes`, the deterministic `logId`, `casNodes`, and on private logs the `default` group's `epoch0Key`.

`frozenReducers: true` leaves `$reducers` unbound, freezing topic bindings and the import map permanently.

## 2. Local Durable Authoring

`session.submit()` / `session.command()` signs an `OperationCore` with the device's ML-DSA-65 key and stores it before any network I/O:

- Public control updates (`$*` topics) are stored as `SignedOperation` bytes.
- Application updates on private logs are encrypted under the current epoch key of the topics' key group into an `EncryptedOperationEnvelope` (single suite `hkdf-aes-256-gcm`, 24-byte nonce, the group id bound in the AAD, optional bucket padding). With `hideEnvelopeAuthor`, the envelope names `ANONYMOUS_AUTHOR` and carries a `mailboxTag` signed by the epoch's mailbox key.
- The signed plaintext of an own encrypted operation is kept in a `local-pending` record, so it can be rewrapped if the group rotates before the operation reaches another member or a host.
- Repeating `submit()` / `command()` with the same `operationId` returns the original durable operation without changing its timestamp or bytes. Every rejection except `operation_conflict` consumes the idempotency key. Use `session.operations.retry(id)` to resend an uncertain operation with its original bytes.

To test an operation first, `session.simulate(submission)` runs it against current state with zero side effects and returns the outcome, rejection code, events, changed topics and resulting `stateRoot`.

## 3. Replication & Reconnect Rewrapping

Peers exchange facts over authenticated `ApplicationSecureChannel` connections (WebRTC or WebSocket) using sync-v3 range-fingerprint reconciliation with live push and on-demand CAS pulls, or over HTTP with `connectHttpSync(session, { baseUrl })` (see [peer-session HTTP sync](../packages/peer-session/README.md#http-sync)). `exportFacts()` / `mergeFacts()` move facts by any other means.

- Encrypted envelopes are identified by `encryptedEnvelopeDigest`, never by `opId` alone.
- If Peer B authored offline at epoch 0 while Peer A rotated the group to epoch 1, Peer B unseals epoch 1 from `$keys` on reconnect, re-encrypts its exact original signed bytes under epoch 1, and syncs the new envelope. Every peer converges on the same `opId` and `stateRoot`.
- Peers send batched retention receipts for what they hold. A replica signs receipts only for operations it holds and counts receipts only from members. Once another member retains an own operation, its `local-pending` record is dropped.
- A blind host signs no receipts, so delivery counts too: once a host (or peer) stores an own envelope, `connectHttpSync` settles it (`session.settleDelivered(envelopeDigests)`, fed by `HttpSyncReconcileResult.delivered`). A sent envelope cannot be recalled, so rewrapping it would hide nothing from a removed member and only add a second envelope for every reader to fetch, on every rotation. An envelope sealed under a key that lost a concurrent rotation stays pending and is rewrapped. Noting a delivery writes nothing and never waits for the session's queue: the next rotation's rewrap pass drops the records it would otherwise rewrap (or a bulk settle does, once 4,096 digests are noted). Noted digests live in RAM, so after a restart an unsettled op is rewrapped once more.

## 4. Reactive Views & Event Forwarding

Late earlier operations can revise SQL rows, topic states and emitted events, so:

- derive UI state from coherent snapshots with `createLiveView(session, derive)` and keep drafts separate (`createViewStore`), rather than accumulating arrival events;
- for durable external side effects (webhooks, notifications, agent dispatch), use `forwardSessionEvents()`, which reconciles snapshots by stable event id and emits explicit `retract` callbacks when a late operation changes a provisional outcome;
- for writes that depend on reads, `createGuardedTx(session)` turns exactly the rows and queries a write read into signed preconditions and assumptions.

## 5. Snapshots & Checkpoint Bootstrap

An ordinary session stages a materialized snapshot as a candidate while it obtains and independently replays the covered original signed facts. Neither the sealer's role nor embedded admission evidence proves the supplied state. Explicit provisional UI views may present application data using verified code and controls; verified reads, permissions and checkpoints continue to use original-fact replay. Serialized local caches are also checked against retained originals on reopen. `snapshotProvisional` reports pending verification; `auditSnapshot()` and `settleProvisionalSnapshot()` coordinate that independent replay.

When `$admission.schedule` has a policy other than `open`:

- authorized signers call `session.admission.createCheckpoint({ throughMs })`, which produces `AdmissionEvidence` committing to `includedSetDigest`, `stateRoot` (including execution state), `historyDigest` and the replay derivation, plus a `CheckpointBootstrapSnapshot`;
- a new replica calls `session.admission.bootstrapFromCheckpoint(evidence, snapshot)`, which requires matching derivation provenance, locally held original coverage and independent replay matching the claimed state. It can then pin the non-rewinding `PinnedFrontier` and continue from that verified computation; missing originals leave verification unavailable.

Missing checkpoints never block local authoring; `session.admission.opStatus(opId)` reports `local`, `synced`, `finalized`, `excluded` or `equivocated`.
