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

- `HomeIdentity` — manages devices, named/ZK-pseudonym facets, capability grants, and delegation bundles:
  - Setup & queries: `HomeIdentity.create`, `exportState`, `setHandle`, `listDevices`, `listFacets`, `listGrants`, `getFacet`, `getActiveGrant`, `deviceSecurityTier`, `canDeviceProveDirectly`, `listAuthorizedFacetsForDevice`.
  - Mutations: `addDevice`, `revokeDevice`, `createZkPseudonymFacet`, `grantDeviceFacet`.
  - Proving & delegation: `computeFacetMark`, `mintZkFacetCredential`, `sealDelegationForDevice`, `openDelegatedFacet`, `createZkDeviceRevocation`.
- Capability attenuation & vault helpers: `FULL_FACET_CAPS`, `READ_ONLY_FACET_CAPS`, `isFacetCaps`, `hashFacetCaps`, `facetCapsAttenuate`, `exportHomeVaultState`, `importHomeVaultState`, `rotateVaultChangingSecret`, `rotateVaultLastingSecret`.
- Delegated agent chains: `signFacetAgentDelegation`, `verifyFacetAgentDelegationLink`. A key of such a chain is ended early with `signFacetKeyRevocation`, `verifyFacetKeyRevocation`.
- Security tiers: `'vault_prover'` (standing device holding `s_lasting`) vs `'daily_delegated'` (restricted device that receives sealed seasonal `ZkFacetCredential` envelopes and never holds `s_lasting`).

### Adding and removing a holder of the vault

The secrets of a seat (`RollSecrets`) live in a `HomeVaultState`. The package doesn't send it to anybody: the Home keeps it where only vault devices can read it.

- **Add a device:** `home.addDevice(device, true)` makes a `vault_prover`, and `home.addDevice(device)` a `daily_delegated` device. Then `home.grantDeviceFacet({ deviceId, facetId, role })`. Only a standing device gets `role: 'prover'`. For named sign-in the Roll has to list the device too (`roll.addDevice(seat, keyIdHex)`). A device keeps its tier until it is revoked and added again.
- **Remove a `daily_delegated` device:** `home.revokeDevice(deviceId)` ends its grants and drops what was sealed to it. `rotateVaultChangingSecret(vault)` and `roll.rotateChangingSecret(seat, newChangingDigest, keyIdHex)` take it off the seat, and pseudonym marks stay as they are. A credential it already holds lasts to `seasonEndMs`: `home.createZkDeviceRevocation` makes a proof that ends it earlier for a relying party, which checks it with `verifyZkDeviceRevocation` and answers `isKeyRevoked` of `verifySignInWithHome` from then on.
- **Remove a `vault_prover`:** `home.revokeDevice(deviceId)` as well. It held `s_lasting`, so rotate both: `rotateVaultLastingSecret(vault)` and `roll.rotateLastingSecret(seat, newChangingDigest, newLastingDigest, keyIdHex)`. Pseudonym marks change.

### Ending a key at a place

`verifySignInWithHome` asks `isKeyRevoked(key)` for every key that a sign-in rests on: the device, then each agent of the chain. Whoever is revoked takes all below them along. The place keeps what it is handed and answers from that:

```js
// Handed in: kept under its target, whoever it is from
if (verifyFacetKeyRevocation(revocation, place)) keep(revocation)
// Asked at each sign-in: only a key above it, or the key itself, ends one
isKeyRevoked: key => kept(key.keyIdHex).some(r => key.endedBy.includes(r.issuerKeyIdHex)) || endedByMark(key.markHex, key.keyIdHex)
```

| Who ends it | With |
|---|---|
| whoever delegated to the agent, or somebody above them | `signFacetKeyRevocation({ issuerKey, place, targetKeyIdHex })` |
| a person behind a pseudonym, from any prover | `home.createZkDeviceRevocation`, whose target may be an agent's key too. The place keeps it by `markHex` and key |
| a person by name, from another device | a sign-in of their own. The place ends keys for the same `responsibleId` |

The place keeps what it was handed: a revoked key stays revoked there, and an agent that is to go on gets a new key. A delegation lasts at most `maxAgentDelegationMs` of the challenge from `issuedAtMs` on (`DEFAULT_MAX_AGENT_DELEGATION_MS`, 31 days).

### Sign in with Home (`signin-with-home.ts`)

- `SIGNIN_PROTOCOL` (`'chronolog/home-signin/v1'`), `MAX_AGENT_DEPTH` (`8`), `DEFAULT_MAX_ROLL_AGE_MS`, `DEFAULT_MAX_SEASON_DURATION_MS`, `DEFAULT_MAX_AGENT_DELEGATION_MS`.
- Relying-origin binding: every challenge, assertion (`named`, `zk_pseudonym`, `agent`), signed payload (`['rp', rp]`), and `VerifiedHomeIdentity` carries the normalized relying-party origin `rp` (`isValidRelyingOrigin`: `https://...` or loopback `http://...`). For `http:`/`https:` URL places, `placeMatchesRelyingOrigin` requires `new URL(place).origin === rp`. `VerifySignInOptions.expectedRp` is required so verifiers always pin their own origin explicitly.
- Challenge & assertion builders: `createSignInChallenge`, `signNamedSignIn`, `signZkPseudonymSignIn`, `signAgentFacetSignIn`.
- The parent assertion behind an agent is signed for that agent alone: pass `forAgentKeyIdHex` (the key id of the first link of its chain) to `signNamedSignIn` or `signZkPseudonymSignIn`. It signs nobody in by itself, so an agent that holds it can't present it as the person.
- Verifiers: `verifySignInWithHome` (returns `VerifiedHomeIdentity` for named, ZK-pseudonym, or delegated agent sign-ins), `verifyZkFacetCredential`, `verifyZkDeviceRevocation`.

### Re-exported helpers

Re-exports `bytesToHex`, `hexToBytes` (`@chronolog/canonical`), `memberChanging`, `memberLasting` (`@chronolog/crypto`), `UnnamedSeat` (`@chronolog/authority/seats`), and `facetPurposeHash`, `facetScopeHash`, `govPurposeHash`, `installZkSeatWasm`, `loadZkSeat`, `markToUuid`, `proveSeat`, `verifySeatProof`, `GovPurposeAction`, `GovPurposeFields`, `SeatsListWitness`, `ZkSeatRuntime` (`@chronolog/zk-seat`).

## Further reading

- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
- [`@chronolog/zk-seat`](../zk-seat/README.md)
- [`@chronolog/state-tree`](../state-tree/README.md)
