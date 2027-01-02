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
- `SignedAgentPowerLink` (`chronolog/agent-power-link/v1:`): carries `@chronolog/authority` `Power[]` (`who: '@guest'`, `from: 'me'`, validated with `powerProblem(p, 'lends')`), `agentAccountId`, and append-only `rekeys`. The account is that of the key the link was signed for (`markToUuid` of its key id), so nobody names another's; only the first link under a vouched parent has the account its issuer says. Helpers: `signAgentPowerLink`, `standingParentIdHex`, `linkPowerIdHex`, `chainPowerIds`, `powerIdToUuid`, `activeKeyOfLink`, `evaluateStandingAgentChain`.
- `SignedAgentRekey` (`chronolog/agent-rekey/v1:` + `chronolog/agent-rekey-accept/v1:`): dual-signed offline self-rekey preserving `agentAccountId` while retiring the old key. `keeps` names the links that the old key signed and that go on; any other of that key ends, since a link says itself when it was signed. Consecutive rekeys hash-chain via `prevRekeyHashHex` (`agentRekeyHashHex`) so retired keys cannot rewrite earlier `keeps` behind a live key's back. Helpers: `signAgentRekey`, `verifyAgentRekey`, `appendAgentRekey`, `agentRekeyHashHex`.
- `SignedPowerRevocation` (`chronolog/power-revocation/v1:`): instant revocation of a `key` or `power` signed by an ancestor key, the target key itself, a key that replaced it, or a trusted vouch issuer. `verifyPowerRevocation` asks for the `endedBy` of the target. Helpers: `signPowerRevocation`, `verifyPowerRevocation`.

### Adding and removing a holder of the vault

The secrets of a seat (`RollSecrets`) live in a `HomeVaultState`. The package doesn't send it to anybody: the Home keeps it where only vault devices can read it.

- **Add a device:** `home.addDevice(device, true)` makes a `vault_prover`, and `home.addDevice(device)` a `daily_delegated` device. Then `home.grantDeviceFacet({ deviceId, facetId, role })`. Only a standing device gets `role: 'prover'`. For named sign-in the Roll has to list the device too (`roll.addDevice(seat, keyIdHex)`). A device keeps its tier until it is revoked and added again.
- **Remove a `daily_delegated` device:** `home.revokeDevice(deviceId)` ends its grants and drops what was sealed to it. `rotateVaultChangingSecret(vault)` and `roll.rotateChangingSecret(seat, newChangingDigest, keyIdHex)` take it off the seat, and pseudonym marks stay as they are. A credential it already holds lasts to `seasonEndMs`: `home.createZkDeviceRevocation` makes a proof that ends it earlier for a relying party, which checks it with `verifyZkDeviceRevocation` and answers `isRevoked` of `verifySignInWithHome` from then on.
- **Remove a `vault_prover`:** `home.revokeDevice(deviceId)` as well. It held `s_lasting`, so rotate both: `rotateVaultLastingSecret(vault)` and `roll.rotateLastingSecret(seat, newChangingDigest, newLastingDigest, keyIdHex)`. Pseudonym marks change.

### Ending a key or power at a relying party

`verifySignInWithHome` asks `isRevoked(query: RevocationQuery)` across the parent device key, every link's `made_by` cutoff, every link's `powerIdHex`, and every key (including superseded rekey keys). Revoking an ancestor's power ends everything below it. Revoking a key ends the chains that show it: whoever was lent to before a rekey can leave the rekey out, so to end an agent with its helpers revoke its power, or keep the rekeys (a key that was rotated out is then refused, as `role: 'agent'` says nothing else of it).

A rekey travels with the chain, so the relying party has to keep what it has seen: `role: 'superseded_rekey'` names the key, what it was rotated to (`rekeyToKeyIdHex`), and the canonical rekey hash (`rekeyDigestHex`; refuse any second successor or altered `keeps`), and any other role of that key is refused from then on. A key that was revoked is refused in every role. `issuedAtMs` is the signer's word: a `made_by` cutoff does not catch what a stolen key dates before it, so revoke that key too.

### Sign in with Home (`signin-with-home.ts`)

- `SIGNIN_PROTOCOL` (`'chronolog/home-signin/v1'`), `MAX_AGENT_DEPTH` (`8`, equal to `MAX_LOANS`), `DEFAULT_MAX_ROLL_AGE_MS`, `DEFAULT_MAX_SEASON_DURATION_MS`, `DEFAULT_MAX_AGENT_DELEGATION_MS`.
- Relying-origin binding: every challenge, assertion (`named`, `zk_pseudonym`, `agent`), signed payload (`['rp', rp]`), and `VerifiedHomeIdentity` carries the normalized relying-party origin `rp` (`isValidRelyingOrigin`: `https://...` or loopback `http://...`). For `http:`/`https:` URL places, `placeMatchesRelyingOrigin` requires `new URL(place).origin === rp`. `VerifySignInOptions.expectedRp` is required so verifiers always pin their own origin explicitly.
- Standing (`Power.until` omitted) agent chains are accepted ONLY when `challenge.maxAgentDelegationMs === null` AND `options.isRevoked` is supplied. Without `isRevoked` no chain lasts longer than `DEFAULT_MAX_AGENT_DELEGATION_MS`, whatever the challenge says.
- The agent signs the challenge with a digest of the whole chain (`chainDigestHex`), so no rekey or credential can be left out or swapped on the way.
- A vouched parent is accepted for `AUDIENCE_CURRENT_MEMBER` alone (and refuses `minRollEpoch`, `memberSinceMaxMinute`, and `secretBeforeMinute`): a vouch proves no cohort or tenure. A named parent is held to `minRollEpoch` and valid `audience`, and named sign-ins refuse unverified `memberSinceMaxMinute`/`secretBeforeMinute` requirements. A `zk_pseudonym` standing parent requires exact `credential.place === challenge.place` equality so per-place Sybil bounds and Space bars hold.
- At a URL place no right is asked: signing in says who the agent is and for whom, and `rights` says what it may do. A chain lent for one Space can so be shown to any origin.
- Challenge & assertion builders: `createSignInChallenge`, `signNamedSignIn`, `signZkPseudonymSignIn`, `signAgentSignIn`.
- Verifiers: `verifySignInWithHome` (returns `VerifiedHomeIdentity` with `authMode: 'named' | 'zk_pseudonym' | 'agent'`, `powerIdHex`, `powerUuid`, `ancestorPowerIds`, `ancestorKeyIds`, and evaluated `rights: ChainRights`, the only answer to what the identity may do; every question names its time; plain `can`/`until`/`via`/`words` count nothing narrowed, while `only(word, place, atMs, reads)` reports `OnlyLines` from `rights.wasm` for `isMeant`), `verifyZkFacetCredential`, `verifyZkDeviceRevocation`.

### Re-exported helpers

Re-exports `bytesToHex`, `hexToBytes`, `nameInKey` (`@chronolog/canonical`), `memberChanging`, `memberLasting` (`@chronolog/crypto`), `Power`, `Narrowing`, `OnlyLines`, `isKind`, `isMeant`, `conditionOrder`, `powerProblem`, `chainPowerProblem`, `readPower`, `isPlace`, `isAtOrBelow`, `wayTo`, `depthOf`, `lowestAbove`, `GUEST`, `MAX_LOANS`, `MAX_POWER_ONLY`, `MAX_ONLY_VALUES`, `MAX_ONLY_LENGTH`, `MAX_ONLY_BYTES`, `NEVER`, `NOT_HELD` (`@chronolog/authority`), `ChainRights`, `evaluatePowers`, `installRights`, `preloadRights`, `DeclaredWord`, `DeclaredWords` (`@chronolog/authority/chain-rights`), `UnnamedSeat` (`@chronolog/authority/seats`), and `facetPurposeHash`, `facetScopeHash`, `govPurposeHash`, `installZkSeatWasm`, `loadZkSeat`, `markToUuid`, `proveSeat`, `verifySeatProof`, `GovPurposeAction`, `GovPurposeFields`, `SeatsListWitness`, `ZkSeatRuntime` (`@chronolog/zk-seat`).

## Further reading

- [One authority model](../../docs/AUTHORITY_MODEL.md)
- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
- [`@chronolog/zk-seat`](../zk-seat/README.md)
- [`@chronolog/state-tree`](../state-tree/README.md)
