# `@chronolog/authority`

Portable signed records, application input schemas, and protocol-agnostic `$admission` evidence evaluation. It runs identically in Node.js, browsers and Cloudflare Workers and imports no materializer, SQLite or storage code.

## Exports

- **Signed records (`codec.ts`):** `createSigningIdentity`, `exportSigningIdentity`, `importSigningIdentity`, `signRecord`, `verifyRecord`, `encodeRecord`, `decodeRecord`, `recordDigest`, `equalRecord`.
- **Application descriptions (`definition.ts`):** `validateApplicationDescription`, `applicationDescriptionDigest`, `checkedApplicationInputSchema`, `parseApplicationInput`.
- **History admission (`admission.ts`):** `AdmissionEvidence` (`{ kind, payload, data }`, interpreted only by the log's own `$admission.admit`), `AdmissionCheckpointPayload` (`logId`, `scopeId`, `closedThroughMs`, `includedSetDigest`, `stateRoot`, `historyDigest`, `derivation`, `coverageRef`: public CAS coverage of the exact covered op ids), `hasCheckpointCoverage`, `PinnedFrontier`, `AdmissionDecision`, `AdmissionEquivocation`, `evaluateAdmission`, `computeAdmissionScopeId`, `computeIncludedSetDigest`, `canonicalAdmissionCheckpointMessage`, `checkpointPayloadToJson`, `signAdmissionCheckpoint`, `signAdmissionMessage`, `evidenceDigest`.
- **Host attestations:** `signHostAttestationV2(payload, hostIdentity)` and `verifyHostAttestationV2(attestation, hostPublicKeyHex, { logId, atMs })` over the domain `chronolog/host-attestation/v2` (`HOST_ATTESTATION_DOMAIN`). The payload is `{ logId, publicKey, expiresAtMs, wrapKey?, pqWrapKey?, ... }`; verification fails unless `logId` matches and `expiresAtMs` is after `atMs`. `chronolog/admission` additionally rejects attested wrap keys that differ from the member record.

`pnpm package:authority` builds the standalone tarball, which includes this README.
