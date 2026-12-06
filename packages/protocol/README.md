# `@chronolog/protocol`

Wire formats of a Chronolog log: genesis, signed operations, encrypted envelopes, topic and reducer configuration, and the canonical operation order. Every replica and blind host decodes these with the same code.

## Genesis and operations

- **`LogGenesis`:** `{ version, privateLog, initialTopics, limits, salt, branch? }`. A root identity is its genesis hash. Optional `branch` carries a root identity plus signed origins; `genesisLogId` verifies the Merkle chain and the final origin's effective-genesis commitment. `GenesisLimits` (`maxMemoryBytes`, `maxTopicStateBytes`, `maxUpdatesPerOp`, `maxFuel`) is committed by genesis, so every replica enforces the same budgets; `maxFuel` is required (`DEFAULT_GENESIS_LIMITS` supplies 200,000 when a genesis builder fills defaults; control topics inheriting a larger one are capped at `CONTROL_INHERITED_MAX_FUEL`, 200,000). `encodeLogGenesis`, `decodeLogGenesis`, `genesisLogId`, `genesisLineage`, `effectiveGenesisHash`.
- **`OperationCore` / `SignedOperation`:** `encodeOperationCore`, `decodeOperationCore`, `signOperationCore`, `verifySignedOperation`, `encodeSignedOperation`, `decodeSignedOperation`, `operationIdDigest`. An operation carries `TopicUpdate`s and optional `OperationAssumption`s (`op_accepted`, `op_rejected`, `op_present`, `topic_revision`, `author_last_op`, `query_match`). An atomic history inclusion instead signs `historyInclusion: { historyRef, opIds? }` and an empty `updates` array. Encrypted operations require signed `encryptionContext: { group, epoch }`; public operations forbid it.
- **Order:** `compareOperationOrder` sorts by `(authorTimestampMs, author, opId)`. Nothing else assigns order.
- **Topics:** `CONTROL_TOPICS`, `isControlTopic`, `isApplicationTopic`, `assertValidTopicName`, `ReducersConfig` / `TopicBinding` / `assertValidReducersConfig`, `DEFAULT_RUNTIME_MANIFEST`.

## Branch origins and import provenance

`BranchOrigin` commits `{ parentLogId, author, authorTimestampMs, nonce, genesisHash, sourceHistoryRef, sourceDerivation }` and optional `sourceStateRoot` / `sourceHistoryDigest`. Every origin pins its exact source history and `sourceDerivation: { drvRef, outputRef, runtime }`, then commits the unrestricted rewrite as its effective genesis. The effective genesis commits initial execution-state roots as well as topics and policy; private roots are carried in encrypted partition bootstrap state. There is one state-based branch representation. Continuing to accept parent operations is ordinary admission policy in that state, and all incoming operations execute under branch rules. `signBranchOrigin`, `verifyBranchOrigin`, `encodeBranchOrigin`, `encodeSignedBranchOrigin`, `branchLogId` and `verifyBranchLineage` build and verify the identity chain. A branch origin may commit any effective child state; it confers no authority in its parent. Lineages are bounded to 64 origins and 8 MiB of origin proof bytes.

`OperationCore.importedFrom` optionally embeds an original `SignedOperation`. `verifyImportedOperation` verifies its author signature and requires matching updates and visibility. A reviewed import has a new destination target, author, timestamp and operation ID. There is no required signature over the source's total history and no assertion that its original reducer accepted it. See [Branching and merging](../../docs/BRANCHING.md).

`HistoryInclusion` commits a CAS history root and optional exact source operation hashes. Its selector has at most 10,000 unique hashes; canonical encoding normalizes their order. A container cannot also carry direct updates, `importedFrom`, or `assumptions.onFailed: 'record_conflict'`. Materialization resolves nested history containers up to depth 16 and authorizes each original container and leaf before atomically applying the selected updates.

## Computation attestations

Builds and replay checkpoints share `ComputationResult` (`{ drvRef, outputRef, runtime }`) and `ComputationAttestationPayload` / `SignedComputationAttestation`. `signComputationAttestation`, `verifyComputationAttestation` and `canonicalComputationAttestationMessage` use the same `chronolog-attestation/v1` envelope, binding `kind: 'build' | 'checkpoint'` and optional purpose-specific `context`. Verification of the signature is separate from the application's decision to trust the signer for that purpose. Standard checkpoint admission requires the replay derivation descriptor and a checkpoint-purpose signature.

## Encrypted envelopes

`EncryptedOperationEnvelope` is `{ version, logId, opId, author, epoch, nonce, ciphertext, group?, mailboxTag? }`:

- `group` is the opaque 32-byte key-group id (omitted for the log's `default` group, `DEFAULT_KEY_GROUP`). It is bound into the AEAD associated data (`envelopeAad`, `chronolog/envelope-aad/v2`), so an envelope cannot be moved to another group. `isKeyGroupId` validates ids.
- `nonce` is the 24-byte HKDF salt of the single AEAD suite (`ENVELOPE_NONCE_BYTES`).
- `author` may be `ANONYMOUS_AUTHOR`; the envelope then carries a 3309-byte `mailboxTag`, an ML-DSA-65 signature over `envelopeMailboxSigningBytes` by the epoch's mailbox key, which a blind host checks against the published `mailboxVerifyKey`.

`encodeEncryptedEnvelope`, `decodeEncryptedEnvelope`, `encryptedEnvelopeDigest` (the fact id of an envelope).

The signed operation's `encryptionContext` records its original group and authored epoch. Transport can rewrap the same signed bytes in a newer envelope epoch, including when following them into a branch. Replay group rules and epoch operation budgets use the signed context, so delivery or rewrapping cannot alter those decisions.

## Partitioned control families

`reducers`, `seals` and `publications` are control families: one public `$<family>` topic and, on private logs, one encrypted `chronolog.<family>.<group>` topic per key group. `controlFamilyTopic(family, group | null)` names a family's topic in a partition (`null` is public) and `controlFamilyOf(topic)` parses one; a private log's application bindings, path seals and private releases live in the group's own family topics.

## Primitives

- **ML-DSA-65:** one FIPS 204 external verification rule everywhere (`verifyMLDSA65Sync`, `verifyMLDSA65`), with exact 1952-byte public keys, 3309-byte signatures and the fixed `SIGNING_CONTEXT`. `signMLDSA65` and `signDomain` use hedged randomness. `generateSigningKeyPair`, `importSigningPrivateKey` and `exportSigningPrivateKey` use compact 32-byte private seeds. `prewarmMLDSA65` and `clearMLDSA65Memo` manage a bounded verification cache; no classical fallback exists.
- **Canonical JSON in CBOR:** `canonicalJson`, `normalizeJsonValue`, `jsonToCbor`, `cborToJson`, `encodeCanonicalJsonCbor`, `decodeCanonicalJsonCbor`, `canonicalEventPayload`.
- **Bytes, CBOR, schema and errors:** re-exports from `@chronolog/canonical` plus `ProtocolError` / `protocolInvariant`.
