# `@chronolog/home-identity`

Design S faceted Home identity, keyless zero-knowledge pseudonyms, device delegation matrix, log-signed Membership Roll verification (`LogRollHead` / `LogRollAnchor` / `RollHeadTracker`), unified revocation inbox & parallel fan-out (`RevocationInbox` / `fanOutRevocation`), standing agent power chains over `@chronolog/authority` (`rights.wasm`), and the Sign in with Home protocol (`chronolog/home-signin/v1`).

## Key Exports

- **Device Keys (`device-keys.ts`)**:
  - `createDeviceIdentity`, `deviceIdentityFromSeed`, `deriveFacetDeviceKey`, `mldsaKeyPairFromSeed`, `sealForDevice`, `openForDevice`, `signBytes`, `verifyBytes`.
- **Log-Signed Membership Roll Verification (`membership-roll.ts`)**:
  - Trust anchor & log-signed heads over the `chronolog/roll` Chronolog domain program (zero single-key Roll signers, zero PII on the Roll):
    - `LogRollAnchor`, `LogRollHead`, `VerifiedLogRollHead`, `isValidRollAnchor`, `encodeLogRollHead`, `verifyLogRollHead`.
    - `RollHeadTracker` — stateful signer-step progression, rollback refusal, and split-root / epoch equivocation detection (`verifyHead`, `exportState`, `RollHeadTracker.fromState`).
  - Salted commitments & cohort/audience rules: `rollSubjectCommitment`, `rollHandleCommitment`, `rollPaymentCommitment`, `DEFAULT_ROLL_MIN_BATCH_SIZE`, `COHORT_VERIFIED_HUMAN`, `COHORT_CURRENT_MEMBER`, `COHORT_STANDING`, `COHORT_AGENT`, `COHORT_VOTING_MEMBER`, `AUDIENCE_ADMITTED`, `AUDIENCE_CURRENT_MEMBER`, `AUDIENCE_STANDING`, `AUDIENCE_VOTING_MEMBER`, `GRACE_WINDOW_MIN`, `memberUnnamedSeat`, `memberCohortsList`, `audienceCohortMask`, `audienceForbiddenCohortMask`.
  - Proof verifiers & zero-leak local witness builder: `verifyNamedRight`, `verifyNamedRightAtHead`, `openZkSeatWitnessFromPublicSeats`, `verifyNonRevocationProof`, `rollHeadRowPaths`, `rollNamedRightPaths`, `rollNonRevocationPath`.
- **Home Faceted Identity (`home-facets.ts`)**:
  - `HomeIdentity` (`create`, `addDevice`, `revokeDevice`, `createZkPseudonymFacet`, `grantDeviceFacet`, `mintZkFacetCredential`, `sealDelegationForDevice`, `openDelegatedFacet`, `createZkDeviceRevocation`).
  - Vault secret lifecycle: `exportHomeVaultState`, `importHomeVaultState`, `rotateVaultChangingSecret`, `rotateVaultLastingSecret`.
  - `ZkFacetCredential` (version 2, log-signed `rollHead`), `ZkDeviceRevocationProof` (version 2, log-signed `rollHead`), `DEFAULT_FACET_POWERS`, `hashPowers`, `givenPowersProblem`.
- **Standing Agent Power Chains (`agent-chain.ts`)**:
  - `StandingAgentChain`, `NamedStandingParent`, `ZkPseudonymStandingParent`, `VouchedStandingParent`, `SignedAgentPowerLink`, `SignedAgentRekey`, `SignedPowerRevocation`.
  - `signAgentPowerLink`, `signAgentRekey`, `appendAgentRekey`, `verifyAgentRekey`, `signPowerRevocation`, `verifyPowerRevocation`, `evaluateStandingAgentChain`, `linkPowerIdHex`, `chainPowerIds`, `powerIdToUuid`, `activeKeyOfLink`, `agentRekeyHashHex`.
- **Revocation Inbox, Parallel Fan-Out & Batch Scheduling (`revocations.ts`)**:
  - `RevocationInbox` (`ingestSignedRevocation`, `ingestZkRevocation`, `ingestRekey`, `revokeMadeBy`, `isRevoked`, `onRevocation`, `exportState`, `RevocationInbox.fromState`).
  - `fanOutRevocation` — validates revocation envelopes before parallel dispatch across log, peer, and direct channels.
  - Anti-timing-correlation helpers: `nextBatchBoundaryMs`, `computeJitteredRevocationDelayMs`, `createCoverRotationInput`.
- **Sign in with Home (`signin-with-home.ts`)**:
  - `createSignInChallenge`, `signNamedSignIn`, `signZkPseudonymSignIn`, `signAgentSignIn`, `verifySignInWithHome`, `verifyZkFacetCredential`, `verifyZkDeviceRevocation`, `isValidRelyingOrigin`, `placeMatchesRelyingOrigin`.

To operate a live Membership Roll on a Chronolog log, bind `chronolog/roll` using `rollBinding` and `RollClient` from `@chronolog/peer-session/home-identity`.
