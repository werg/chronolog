# `@chronolog/protocol`

Wire formats of a Chronolog log: genesis, signed operations, encrypted envelopes, topic and reducer configuration, and the canonical operation order. Every replica and blind host decodes these with the same code.

## Genesis and operations

- **`LogGenesis`:** `{ version, privateLog, initialTopics, limits, salt }`. `GenesisLimits` (`maxMemoryBytes`, `maxTopicStateBytes`, `maxUpdatesPerOp`, `maxFuel`) is part of the signed genesis, so every replica enforces the same budgets; `maxFuel` is required (`DEFAULT_GENESIS_LIMITS` supplies 200,000 when a genesis builder fills defaults). `encodeLogGenesis`, `decodeLogGenesis`, `genesisLogId`.
- **`OperationCore` / `SignedOperation`:** `encodeOperationCore`, `decodeOperationCore`, `signOperationCore`, `verifySignedOperation`, `encodeSignedOperation`, `decodeSignedOperation`, `operationIdDigest`. An operation carries `TopicUpdate`s and optional `OperationAssumption`s (`op_accepted`, `op_rejected`, `op_present`, `topic_revision`, `author_last_op`, `query_match`).
- **Order:** `compareOperationOrder` sorts by `(authorTimestampMs, author, opId)`. Nothing else assigns order.
- **Topics:** `CONTROL_TOPICS`, `isControlTopic`, `isApplicationTopic`, `assertValidTopicName`, `ReducersConfig` / `TopicBinding` / `assertValidReducersConfig`, `DEFAULT_RUNTIME_MANIFEST`.

## Encrypted envelopes

`EncryptedOperationEnvelope` is `{ version, logId, opId, author, epoch, nonce, ciphertext, group?, mailboxTag? }`:

- `group` is the opaque 32-byte key-group id (omitted for the log's `default` group, `DEFAULT_KEY_GROUP`). It is bound into the AEAD associated data (`envelopeAad`, `chronolog/envelope-aad/v2`), so an envelope cannot be moved to another group. `isKeyGroupId` validates ids.
- `nonce` is the 24-byte HKDF salt of the single AEAD suite (`ENVELOPE_NONCE_BYTES`).
- `author` may be `ANONYMOUS_AUTHOR`; the envelope then carries a 64-byte `mailboxTag`, an Ed25519 signature over `envelopeMailboxSigningBytes` by the epoch's mailbox key, which a blind host checks against the published `mailboxVerifyKey`.

`encodeEncryptedEnvelope`, `decodeEncryptedEnvelope`, `encryptedEnvelopeDigest` (the fact id of an envelope).

## Private path seals

`PRIVATE_SEALS_PREFIX` and `privateSealsTopic(group)` name the encrypted `chronolog.seals.<group>` topic that holds application-path seals on private logs.

## Primitives

- **Ed25519:** one rule everywhere (operations, attestations, signals, reducers; CRDT contract "Signatures"): `ed25519Precheck` (`S < L`, canonical `A`/`R`, no small-order `A`/`R`) then cofactorless `[S]B = R + [k]A`. `verifyEd25519` (async) uses WebCrypto Ed25519 when the platform has it (`hasPlatformEd25519`), `verifyEd25519Sync` reads remembered results and computes misses in pure JS, `prewarmEd25519(items)` pre-verifies a batch, `clearEd25519Memo()` resets the memo. `verifyEd25519`, `signDomain`, `verifyDomain`, `generateEd25519KeyPair`, `importEd25519PublicKey`, `importEd25519PrivateKey`, `exportEd25519PrivateKey`.
- **Canonical JSON in CBOR:** `canonicalJson`, `normalizeJsonValue`, `jsonToCbor`, `cborToJson`, `encodeCanonicalJsonCbor`, `decodeCanonicalJsonCbor`, `canonicalEventPayload`.
- **Bytes, CBOR, schema and errors:** re-exports from `@chronolog/canonical` plus `ProtocolError` / `protocolInvariant`.
