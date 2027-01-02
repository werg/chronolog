# `@chronolog/home-identity`

Design S faceted Home identity, keyless zero-knowledge pseudonyms, device delegation matrix, signed `MembershipRoll`, standing agent power chains over `@chronolog/authority` (`rights.wasm`), and the Sign in with Home protocol (`chronolog/home-signin/v1`).

External consumers import it directly via `@chronolog/peer-session/home-identity`.

## Modules and exports

### Device keys and envelope sealing (`device-keys.ts`)

- `createDeviceIdentity(label, masterSeed?)`, `mldsaKeyPairFromSeed(seed)` — ML-DSA-65 signing keys (using `principalIdSync` from `@chronolog/canonical`) and ML-KEM-768 wrap keys per device (`DeviceIdentity`, `MlDsaKeyPair`).
- `deriveFacetDeviceKey(masterSeed, ctx)` — deterministic per-facet, per-place, per-season ML-DSA-65 key derivation (`FacetDeviceContext`).
- `signBytes(key, domain, payload)` / `verifyBytes(publicKey, domain, payload, signature)` — domain-separated ML-DSA-65 signatures.
- `sealForDevice(wrapPublicKey, aad, payload)` / `openForDevice(device, aad, envelope)` — ML-KEM-768 HPKE envelopes (`SealedEnvelope`) for sealing delegated facet packages to restricted devices.

### Signed Membership Roll (`membership-roll.ts`)

- `MembershipRoll` — append-only, ML-DSA-65 signed roll of seats backed by `@chronolog/state-tree`, containing zero personal identifiers (`accountId`, `handle`, and `homeLogId` never appear in Roll log entries or records):
  - Construction & persistence: `MembershipRoll.create`, `MembershipRoll.fromPersisted`, `MembershipRoll.fromLog`, `exportState`, `release`.
  - Salted commitments: `rollSubjectCommitment(accountId, salt)` and `rollHandleCommitment(handle, salt)` bind `accountId` and optional `handle` into the seat slot tree while revealing cleartext values only bilaterally inside Named proofs (`NamedSeatBinding` / `NamedSeatProofPayload`).
  - Lifecycle: `admitMember`, `renewMembership`, `setStanding`, `addDevice`, `rotateChangingSecret`, `rotateLastingSecret`, `revokeMember`, `reinstateMember`, `publishWeeklySnapshot`, `signPoint`.
  - A change writes its one seat into the tree and signs one log entry. `latestPoint` signs when somebody asks for it. A revoked seat stays empty until explicitly reactivated on the exact same seat index via `reinstateMember` (which requires a fresh `newChangingDigest` and preserves or resets `continuousSinceMin` per policy and `GRACE_WINDOW_MIN`).
  - Continuous membership tenure: `renewMembership` tracks `continuousSinceMin` against `GRACE_WINDOW_MIN` (14 days in minutes) and writes active continuous paid tenure into `UnnamedSeat.memberSince` (`NO_END` when unpaid so tenure checks fail closed).
  - Proofs & witnesses: `openNamedRight`, `exportPublicSeatsBundle`, `openZkSeatWitness`, `getMember`, `findMemberBySubjectCommitment`.
- `exportPublicSeatsBundle` gives a `PublicSeatsBundle`: the signed point and every seat, without account or device ids. It is the same for everybody, and a device takes its witness from it (`openZkSeatWitnessFromPublicSeats`, or `publicSeatsBundle` of `mintZkFacetCredential`), so fetching it tells nobody which seat is asking.
- Standalone verification & witness helpers: `verifyRollLogEntry`, `verifyRollLog`, `verifyRollPoint`, `verifyNamedRight`, `openZkSeatWitnessFromPublicSeats`, `memberUnnamedSeat`, `audienceCohortMask`, `audienceForbiddenCohortMask`.
- Built-in cohorts and audiences: `COHORT_VERIFIED_HUMAN` (0), `COHORT_CURRENT_MEMBER` (1, timed), `COHORT_STANDING` (2), `COHORT_AGENT` (3), `COHORT_VOTING_MEMBER` (4, composite timed: verified human, not agent, not revoked, paid); `AUDIENCE_ADMITTED`, `AUDIENCE_CURRENT_MEMBER`, `AUDIENCE_STANDING`, `AUDIENCE_VOTING_MEMBER`; `GRACE_WINDOW_MIN`, `MINUTE`, `NO_END`.

### Faceted Home identity & device delegation (`home-facets.ts`)

- `HomeIdentity` — manages devices, named/ZK-pseudonym facets, `Power[]` grants, and delegation bundles:
  - Setup & queries: `HomeIdentity.create`, `exportState`, `setHandle`, `listDevices`, `listFacets`, `listGrants`, `getFacet`, `getActiveGrant`, `deviceSecurityTier`, `canDeviceProveDirectly`, `listAuthorizedFacetsForDevice`.
  - Mutations: `addDevice`, `revokeDevice`, `createZkPseudonymFacet`, `grantDeviceFacet`.
  - Proving & delegation: `computeFacetMark`, `mintZkFacetCredential`, `sealDelegationForDevice`, `openDelegatedFacet`, `createZkDeviceRevocation`.
- Power helpers & vault helpers: `DEFAULT_FACET_POWERS`, `hashPowers`, `givenPowersProblem`, `canonicalPowerCbor`, `CLOCK_SKEW_MS`, `exportHomeVaultState`, `importHomeVaultState`, `rotateVaultChangingSecret`, `rotateVaultLastingSecret`.
- Security tiers: `'vault_prover'` (standing device holding `s_lasting`) vs `'daily_delegated'` (restricted device that receives sealed seasonal `ZkFacetCredential` envelopes and never holds `s_lasting`).

### Standing Agent Power Chains (`agent-chain.ts`)

- `StandingParent`: `NamedStandingParent` (`named`, verified live against the Roll via `verifyNamedDevice` while the human is offline), `ZkPseudonymStandingParent` (`zk_pseudonym`, backed by a `ZkFacetCredential` confined to its `place`), or `VouchedStandingParent` (`vouched`, issued by a trusted ML-DSA-65 vouch key).
- `SignedAgentPowerLink` (`chronolog/agent-power-link/v1:`): carries `@chronolog/authority` `Power[]` (`who: '@guest'`, `from: 'me'`, validated with `powerProblem(p, 'lends')`), stable `agentAccountId`, and append-only `rekeys`. Helpers: `signAgentPowerLink`, `standingParentIdHex`, `linkPowerIdHex`, `chainPowerIds`, `powerIdToUuid`, `activeKeyOfLink`, `evaluateStandingAgentChain`.
- `SignedAgentRekey` (`chronolog/agent-rekey/v1:` + `chronolog/agent-rekey-accept/v1:`): dual-signed offline self-rekey preserving `agentAccountId` and pre-existing helpers while retiring the old key. Helpers: `signAgentRekey`, `verifyAgentRekey`, `appendAgentRekey`.
- `SignedPowerRevocation` (`chronolog/power-revocation/v1:`): instant revocation of a `key` or `power` signed by an ancestor key, the target key itself, or a trusted vouch issuer. Helpers: `signPowerRevocation`, `verifyPowerRevocation`.

### Adding and removing a holder of the vault

The secrets of a seat (`RollSecrets`) live in a `HomeVaultState`. The package doesn't send it to anybody: the Home keeps it where only vault devices can read it.

- **Add a device:** `home.addDevice(device, true)` makes a `vault_prover`, and `home.addDevice(device)` a `daily_delegated` device. Then `home.grantDeviceFacet({ deviceId, facetId, role })`. Only a standing device gets `role: 'prover'`. For named sign-in the Roll has to list the device too (`roll.addDevice(seat, keyIdHex)`). A device keeps its tier until it is revoked and added again.
- **Remove a `daily_delegated` device:** `home.revokeDevice(deviceId)` ends its grants and drops what was sealed to it. `rotateVaultChangingSecret(vault)` and `roll.rotateChangingSecret(seat, newChangingDigest, keyIdHex)` take it off the seat, and pseudonym marks stay as they are. A credential it already holds lasts to `seasonEndMs`: `home.createZkDeviceRevocation` makes a proof that ends it earlier for a relying party, which checks it with `verifyZkDeviceRevocation` and answers `isRevoked` of `verifySignInWithHome` from then on.
- **Remove a `vault_prover`:** `home.revokeDevice(deviceId)` as well. It held `s_lasting`, so rotate both: `rotateVaultLastingSecret(vault)` and `roll.rotateLastingSecret(seat, newChangingDigest, newLastingDigest, keyIdHex)`. Pseudonym marks change.

### Ending a key or power at a relying party

`verifySignInWithHome` asks `isRevoked(query: RevocationQuery)` across the parent device key, every link's `made_by` cutoff, every link's `powerIdHex`, and every key (including superseded rekey keys). Revoking any ancestor key or power immediately terminates everything below it.

### Sign in with Home (`signin-with-home.ts`)

- `SIGNIN_PROTOCOL` (`'chronolog/home-signin/v1'`), `MAX_AGENT_DEPTH` (`8`, equal to `MAX_LOANS`), `DEFAULT_MAX_ROLL_AGE_MS`, `DEFAULT_MAX_SEASON_DURATION_MS`, `DEFAULT_MAX_AGENT_DELEGATION_MS`.
- Relying-origin binding: every challenge, assertion (`named`, `zk_pseudonym`, `agent`), signed payload (`['rp', rp]`), and `VerifiedHomeIdentity` carries the normalized relying-party origin `rp` (`isValidRelyingOrigin`: `https://...` or loopback `http://...`). For `http:`/`https:` URL places, `placeMatchesRelyingOrigin` requires `new URL(place).origin === rp`. `VerifySignInOptions.expectedRp` is required so verifiers always pin their own origin explicitly.
- Standing (`Power.until` omitted) agent chains are accepted ONLY when `challenge.maxAgentDelegationMs === null` AND `options.isRevoked` is supplied (fail-closed otherwise).
- Challenge & assertion builders: `createSignInChallenge`, `signNamedSignIn`, `signZkPseudonymSignIn`, `signAgentSignIn`.
- Verifiers: `verifySignInWithHome` (returns `VerifiedHomeIdentity` with `authMode: 'named' | 'zk_pseudonym' | 'agent'`, `powers`, `powerIdHex`, `powerUuid`, `ancestorPowerIds`, `ancestorKeyIds`, and evaluated `rights: ChainRights`), `verifyZkFacetCredential`, `verifyZkDeviceRevocation`.

### Re-exported helpers

Re-exports `bytesToHex`, `hexToBytes`, `nameInKey` (`@chronolog/canonical`), `memberChanging`, `memberLasting` (`@chronolog/crypto`), `Power`, `powerProblem`, `readPower`, `isPlace`, `isAtOrBelow`, `wayTo`, `depthOf`, `lowestAbove`, `GUEST`, `MAX_LOANS`, `NEVER`, `NOT_HELD` (`@chronolog/authority`), `ChainRights`, `evaluatePowers`, `installRights`, `preloadRights`, `DeclaredWord`, `DeclaredWords` (`@chronolog/authority/chain-rights`), `UnnamedSeat` (`@chronolog/authority/seats`), and `facetPurposeHash`, `facetScopeHash`, `govPurposeHash`, `installZkSeatWasm`, `loadZkSeat`, `markToUuid`, `proveSeat`, `verifySeatProof`, `GovPurposeAction`, `GovPurposeFields`, `SeatsListWitness`, `ZkSeatRuntime` (`@chronolog/zk-seat`).

## Further reading

- [One authority model](../../docs/AUTHORITY_MODEL.md)
- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
- [`@chronolog/zk-seat`](../zk-seat/README.md)
- [`@chronolog/state-tree`](../state-tree/README.md)
