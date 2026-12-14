# `@chronolog/protocol`

Shared primitives every Chronolog package decodes with the same code: ML-DSA-65 signing, canonical JSON in CBOR, derivation claims, interpretation and effect identities, standard constants and the pinned standard program refs. Page-log facts, domains and authority live in `@chronolog/kernel`, `@chronolog/authority` and `@chronolog/peer-session`.

## Primitives

- **ML-DSA-65:** one FIPS 204 external verification rule everywhere (`verifyMLDSA65Sync`, `verifyMLDSA65`), with exact 1952-byte public keys, 3309-byte signatures and the fixed `SIGNING_CONTEXT`. `signMLDSA65` and `signDomain` use hedged randomness. `generateSigningKeyPair`, `importSigningPrivateKey` and `exportSigningPrivateKey` use compact 32-byte private seeds. `clearMLDSA65Memo` clears its bounded verification cache; no classical fallback exists.
- **Canonical JSON in CBOR:** `canonicalJson`, `normalizeJsonValue`, `jsonToCbor`, `cborToJson`, `encodeCanonicalJsonCbor`, `canonicalEventPayload`.
- **Bytes, CBOR, schema and errors:** re-exports from `@chronolog/canonical` plus `ProtocolError` / `protocolInvariant`.

## Claims

`signClaim`, `verifyClaim`, `claimId` and `canonicalClaimMessage` sign and check a `chronolog-attestation/v1` claim: a signer's `drvRef -> outputRef` for a derivation kind (`build`, `publication`, `state`, `control`, `checkpoint`), or an `audit` verdict. Verifying the signature is separate from deciding whether to trust the signer. See [derivations](../../docs/DERIVATIONS.md#claims).

## Interpretation and effect identities

`commandRequestKey` names a command's logical request (log, owner topic, public or encrypted-group partition, author and command ID), so equivalent retries keep one identity; `applicationEffectId` derives an effect ID from it, a slot and a generation. `interpretationCommitment` names pinned engine and journal manifests.

## Standard constants and helpers

`standard-constants.ts` holds key and signature sizes and the hex patterns built on them. `std-program-refs.generated.ts` pins the standard programs' CAS refs (regenerate with `pnpm std:generate`). `keyed-map.ts` is the bounded map layout the standard programs share, and `branch-policy.ts` is the TypeScript twin of `chronolog/publications` branch reads.

## JSON values and reducer bindings

`json.ts` holds bounded canonical JSON (`canonicalJson`, `normalizeJsonValue`) and its canonical CBOR bridge (`jsonToCbor`, `cborToJson`). `reducers.ts` holds the `$reducers` binding schema (`ReducersConfig`, `assertValidReducersConfig`), control topics, the reducer runtime manifest and per-call limits. The v2 operation and genesis codec (`chronolog/op/v1`) and fork lineages are gone with the v2 sequence-records proof: page logs prove over `SignedFact`s (`proofs/sequence/page`).
