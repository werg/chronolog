# `@chronolog/authority`

Portable signed records, application input schemas, and protocol-agnostic `$admission` evidence evaluation. It runs identically in Node.js, browsers and Cloudflare Workers and imports no materializer, SQLite or storage code.

## Exports

Optional `./effects` exports portable release-policy and certificate verification. It shares the
package verifier capability registry and imports no application executor or durable storage.

- **Signed records (`codec.ts`):** `createSigningIdentity`, `exportSigningIdentity`, `importSigningIdentity`, `signRecord`, `verifyRecord`, `encodeRecord`, `decodeRecord`, `recordDigest`, `equalRecord`.
- **Application descriptions (`definition.ts`):** `validateApplicationDescription`, `applicationDescriptionDigest`, `checkedApplicationInputSchema`, `parseApplicationInput`.
- **History admission (`admission.ts`):** `AdmissionEvidence` (`{ kind, payload, data }`, interpreted only by the log's own `$admission.admit`), `AdmissionCheckpointPayload` (`logId`, `epochId`, `closedThroughMs`, `includedSetDigest`, `stateRoot`, `historyDigest`, `derivation`, `coverageRef`: public CAS coverage of the exact covered op ids), `hasCheckpointCoverage`, `PinnedFrontier`, `AdmissionDecision`, `AdmissionEquivocation`, `evaluateAdmission`, `computeAdmissionEpochId`, `computeIncludedSetDigest`, `canonicalAdmissionCheckpointMessage`, `checkpointPayloadToJson`, `signAdmissionCheckpoint`, `signAdmissionMessage`, `evidenceDigest`.
- **Host attestations:** `signHostAttestationV2(payload, hostIdentity)` and `verifyHostAttestationV2(attestation, hostPublicKeyHex, { logId, atMs })` over the domain `chronolog/host-attestation/v2` (`HOST_ATTESTATION_DOMAIN`). The payload is `{ logId, publicKey, expiresAtMs, wrapKey?, ... }`; verification fails unless `logId` matches and `expiresAtMs` is after `atMs`. `chronolog/admission` additionally rejects attested wrap keys that differ from the member record.

This package is internal: it ships inside `@chronolog/peer-session`, not on its own. A host, CLI or
tab that only signs or verifies imports `@chronolog/peer-session/signing` (ML-DSA-65 and the
signed-record codec, about 180 KB minified), so every entry it loads shares one ML-DSA module and
one verification memo, and workerd installs one `mldsa65.wasm`.
