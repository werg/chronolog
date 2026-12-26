# `@chronolog/home-identity`

Design S faceted Home identity, keyless zero-knowledge pseudonyms, device delegation matrix, signed `MembershipRoll`, and the Sign in with Home protocol (`chronolog/home-signin/v1`).

External consumers import it directly via `@chronolog/peer-session/home-identity`.

## Modules and exports

### Device keys and envelope sealing (`device-keys.ts`)

- `createDeviceIdentity(label, masterSeed?)`, `mldsaKeyPairFromSeed(seed)` — ML-DSA-65 signing keys (using `principalIdSync` from `@chronolog/canonical`) and ML-KEM-768 wrap keys per device (`DeviceIdentity`, `MlDsaKeyPair`).
- `deriveFacetDeviceKey(masterSeed, ctx)` — deterministic per-facet, per-place, per-season ML-DSA-65 key derivation (`FacetDeviceContext`).
- `signBytes(key, domain, payload)` / `verifyBytes(publicKey, domain, payload, signature)` — domain-separated ML-DSA-65 signatures.
- `sealForDevice(wrapPublicKey, aad, payload)` / `openForDevice(device, aad, envelope)` — ML-KEM-768 HPKE envelopes (`SealedEnvelope`) for sealing delegated facet packages to restricted devices.

### Signed Membership Roll (`membership-roll.ts`)

- `MembershipRoll` — append-only, ML-DSA-65 signed roll of seats backed by `@chronolog/state-tree`:
  - Construction & persistence: `MembershipRoll.create`, `MembershipRoll.fromPersisted`, `MembershipRoll.fromLog`, `exportState`, `release`.
  - Lifecycle: `admitMember`, `renewMembership`, `addDevice`, `rotateChangingSecret`, `rotateLastingSecret`, `revokeMember`, `publishWeeklySnapshot`, `signPoint`.
  - Proofs & witnesses: `openNamedRight`, `exportPublicSeatsBundle`, `openZkSeatWitness`, `getMember`, `findMemberByAccount`.
- Standalone verification & witness helpers: `verifyRollLogEntry`, `verifyRollLog`, `verifyRollPoint`, `verifyNamedRight`, `openZkSeatWitnessFromPublicSeats`, `memberUnnamedSeat`, `audienceCohortMask`.
- Built-in cohorts and audiences: `COHORT_VERIFIED_HUMAN`, `COHORT_CURRENT_MEMBER`, `COHORT_STANDING`, `COHORT_AGENT`; `AUDIENCE_ADMITTED`, `AUDIENCE_CURRENT_MEMBER`, `AUDIENCE_STANDING`; `MINUTE`, `NO_END`.

### Faceted Home identity & device delegation (`home-facets.ts`)

- `HomeIdentity` — manages devices, named/ZK-pseudonym facets, capability grants, and delegation bundles:
  - Setup & queries: `HomeIdentity.create`, `exportState`, `setHandle`, `listDevices`, `listFacets`, `listGrants`, `getFacet`, `getActiveGrant`, `deviceSecurityTier`, `canDeviceProveDirectly`, `listAuthorizedFacetsForDevice`.
  - Mutations: `addDevice`, `revokeDevice`, `createZkPseudonymFacet`, `grantDeviceFacet`.
  - Proving & delegation: `computeFacetMark`, `mintZkFacetCredential`, `sealDelegationForDevice`, `openDelegatedFacet`, `createZkDeviceRevocation`.
- Capability attenuation & vault helpers: `FULL_FACET_CAPS`, `READ_ONLY_FACET_CAPS`, `hashFacetCaps`, `facetCapsAttenuate`, `exportHomeVaultState`, `importHomeVaultState`, `rotateVaultChangingSecret`, `rotateVaultLastingSecret`.
- Delegated agent chains: `signFacetAgentDelegation`, `verifyFacetAgentDelegationLink`.
- Security tiers: `'vault_prover'` (standing device holding `s_lasting`) vs `'daily_delegated'` (restricted device that receives sealed seasonal `ZkFacetCredential` envelopes and never holds `s_lasting`).

### Sign in with Home (`signin-with-home.ts`)

- `SIGNIN_PROTOCOL` (`'chronolog/home-signin/v1'`), `MAX_AGENT_DEPTH` (`8`), `DEFAULT_MAX_ROLL_AGE_MS`, `DEFAULT_MAX_SEASON_DURATION_MS`.
- Challenge & assertion builders: `createSignInChallenge`, `signNamedSignIn`, `signZkPseudonymSignIn`, `signAgentFacetSignIn`.
- Verifiers: `verifySignInWithHome` (returns `VerifiedHomeIdentity` for named, ZK-pseudonym, or delegated agent sign-ins), `verifyZkFacetCredential`, `verifyZkDeviceRevocation`.

### Re-exported helpers

Re-exports `bytesToHex`, `hexToBytes` (`@chronolog/canonical`), `memberChanging`, `memberLasting` (`@chronolog/crypto`), `UnnamedSeat` (`@chronolog/authority/seats`), and `facetPurposeHash`, `facetScopeHash`, `installZkSeatWasm`, `loadZkSeat`, `markToUuid`, `proveSeat`, `verifySeatProof`, `SeatsListWitness`, `ZkSeatRuntime` (`@chronolog/zk-seat`).

## Further reading

- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
- [`@chronolog/zk-seat`](../zk-seat/README.md)
- [`@chronolog/state-tree`](../state-tree/README.md)
