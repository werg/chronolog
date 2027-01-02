/**
 * Unified "Sign in with Home" Protocol (`chronolog/home-signin/v1`).
 *
 * Three assertion modes, all sharing ONE `@chronolog/authority` `Power` model and `rights.wasm` evaluator:
 *   1. `named`: Compact ~1.5 KB state-tree seat path proof (`verifyNamedRight`) + device ML-DSA-65 sig.
 *   2. `zk_pseudonym`: Keyless ZK pseudonym `M` proven by Plonky3 BLAKE3 STARK (`ZkFacetCredential`)
 *      binding Chronolog `Power[]` + live ML-DSA-65 signature by the device's derived facet key.
 *   3. `agent`: Standing `StandingAgentChain` (`named` verified live against the Roll, `zk_pseudonym`,
 *      or `vouched` issuer) + 1..8 `SignedAgentPowerLink`s with offline `SignedAgentRekey` support,
 *      evaluated directly by `evaluatePowers` (`rights.wasm`) + live agent ML-DSA-65 signature.
 */
import {
  isAtOrBelow,
  isPlace,
  MAX_LOANS,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  NEVER,
  powerProblem,
  type Place,
  type Power,
  type RowId,
} from '@chronolog/authority'
import {
  evaluatePowers,
  preloadRights,
  type ChainPowerLink,
  type ChainRights,
  type DeclaredWords,
} from '@chronolog/authority/chain-rights'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, principalIdSync } from '@chronolog/canonical'
import { preloadStateTree } from '@chronolog/state-tree'
import { preloadTreeCheck } from '@chronolog/state-tree/check'
import {
  facetPurposeHash,
  facetScopeHash,
  loadZkSeat,
  markToUuid,
  MINUTE,
  NOT_ASKED,
  verifySeatProof,
  type ZkSeatRuntime,
} from '@chronolog/zk-seat'
import {
  activeKeyOfLink,
  chainPowerIds,
  isTrustedIssuer,
  MAX_AGENT_REKEYS,
  powerIdToUuid,
  standingParentIdHex,
  verifyAgentPowerLinkSignature,
  verifyAgentRekey,
  type NamedDeviceCheck,
  type RevocationQuery,
  type StandingAgentChain,
  type VerifiedNamedDevice,
} from './agent-chain.js'
import { signBytes, verifyBytes, type MlDsaKeyPair } from './device-keys.js'
import {
  CLOCK_SKEW_MS,
  DEFAULT_FACET_POWERS,
  givenPowersProblem,
  hashPowers,
  type ZkDeviceRevocationProof,
  type ZkFacetCredential,
} from './home-facets.js'
import {
  AUDIENCE_CURRENT_MEMBER,
  audienceCohortMask,
  audienceForbiddenCohortMask,
  verifyNamedRight,
  verifyRollPoint,
  type NamedSeatProofPayload,
  type RollPoint,
} from './membership-roll.js'

export const SIGNIN_PROTOCOL = 'chronolog/home-signin/v1'
const CHALLENGE_SIGN_DOMAIN = 'chronolog/home-signin-challenge/v1:'
export const MAX_AGENT_DEPTH = MAX_LOANS
export const DEFAULT_MAX_ROLL_AGE_MS = 7 * 86_400_000
export const DEFAULT_MAX_SEASON_DURATION_MS = 31 * 86_400_000
/** How long an agent power link may last from `issuedAtMs`, unless the challenge sets `maxAgentDelegationMs: null` (with `isRevoked`). */
export const DEFAULT_MAX_AGENT_DELEGATION_MS = 31 * 86_400_000

const LOOPBACK_IPV4_RE = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u
const URL_PLACE_RE = /^https?:/iu

/**
 * Whether `rp` is a canonical normalized relying-party origin (`https://...`, or `http://` loopback only).
 * Rejects trailing slashes, paths, queries, fragments, userinfo, uppercase hosts, default ports, and non-loopback HTTP.
 */
export function isValidRelyingOrigin(rp: string): boolean {
  if (typeof rp !== 'string' || rp.length === 0 || rp !== rp.trim()) return false
  let url: URL
  try {
    url = new URL(rp)
  } catch {
    return false
  }
  if (url.origin === 'null' || url.origin !== rp) return false
  if (url.protocol === 'https:') return true
  if (url.protocol === 'http:') {
    return url.hostname === 'localhost'
      || url.hostname.endsWith('.localhost')
      || LOOPBACK_IPV4_RE.test(url.hostname)
      || url.hostname === '[::1]'
  }
  return false
}

/**
 * Whether `place` is consistent with relying origin `rp`.
 * Non-URL Chronolog `Place`s (such as `space/<uuid>`) are permitted for any valid `rp`.
 * Any `http:`/`https:` URL place MUST parse cleanly and satisfy `new URL(place).origin === rp`.
 */
export function placeMatchesRelyingOrigin(place: string, rp: string): boolean {
  if (typeof place !== 'string' || place.length === 0) return false
  const trimmed = place.trim()
  if (!URL_PLACE_RE.test(trimmed)) return isPlace(place)
  if (place !== trimmed) return false
  try {
    const url = new URL(trimmed)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
    return url.origin !== 'null' && url.origin === rp
  } catch {
    return false
  }
}

function assertValidChallengeRp(rp: string, place: string): void {
  if (!isValidRelyingOrigin(rp)) {
    throw new Error(`HOME_RP_INVALID: invalid relying origin ${JSON.stringify(rp)}`)
  }
  if (!placeMatchesRelyingOrigin(place, rp)) {
    throw new Error(`HOME_PLACE_RP_MISMATCH: URL place ${JSON.stringify(place)} does not match rp ${JSON.stringify(rp)}`)
  }
}

function tryHexToBytes(hex: unknown): Uint8Array | null {
  if (typeof hex !== 'string') return null
  try {
    return hexToBytes(hex)
  } catch {
    return null
  }
}

function isU32Minute(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= NOT_ASKED
}

export interface HomeSignInChallenge {
  readonly protocol: typeof SIGNIN_PROTOCOL
  /** Normalized relying-party origin that will verify and consume the assertion. */
  readonly rp: string
  readonly place: Place
  readonly audience: string
  readonly nonce: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly allowNamed: boolean
  readonly allowZkPseudonym: boolean
  readonly maxPseudonymsPerHuman: number
  readonly trustedRollSignerPublicKeyHex: string
  readonly rollLogId: string
  readonly minRollEpoch?: number
  readonly maxRollAgeMs?: number
  readonly maxSeasonDurationMs?: number
  /**
   * Maximum duration (ms) of an agent delegation link from `issuedAtMs`.
   * Defaults to `DEFAULT_MAX_AGENT_DELEGATION_MS` (31 days).
   * Set to `null` to accept standing (`Power.until` omitted) chains — requires `VerifySignInOptions.isRevoked`.
   */
  readonly maxAgentDelegationMs?: number | null
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
}

export interface NamedSignInAssertion {
  readonly kind: 'named'
  readonly protocol: typeof SIGNIN_PROTOCOL
  readonly rp: string
  readonly challengeNonce: string
  readonly place: Place
  readonly audience: string
  readonly accountId: string
  readonly handle: string | null
  readonly rollPoint: RollPoint
  readonly seatProof: NamedSeatProofPayload
  readonly devicePublicKeyHex: string
  readonly deviceKeyIdHex: string
  readonly powers: readonly Power[]
  readonly signatureHex: string
}

export interface ZkPseudonymSignInAssertion {
  readonly kind: 'zk_pseudonym'
  readonly protocol: typeof SIGNIN_PROTOCOL
  readonly rp: string
  readonly challengeNonce: string
  readonly displayLabel?: string
  readonly credential: ZkFacetCredential
  readonly signatureHex: string
}

export interface AgentSignInAssertion {
  readonly kind: 'agent'
  readonly protocol: typeof SIGNIN_PROTOCOL
  readonly rp: string
  readonly challengeNonce: string
  readonly chain: StandingAgentChain
  readonly agentPublicKeyHex: string
  readonly signatureHex: string
}

export type HomeSignInAssertion =
  | NamedSignInAssertion
  | ZkPseudonymSignInAssertion
  | AgentSignInAssertion

export interface VerifiedHomeIdentity {
  readonly rp: string
  readonly authMode: 'named' | 'zk_pseudonym' | 'agent'
  readonly actorKind: 'human' | 'agent'
  /** For named: human accountId; for zk_pseudonym: unlinkable UUIDv8 derived from `markHex`; for agent: stable `agentAccountId`. */
  readonly subjectId: string
  /** For human: same as subjectId; for agent: responsible human's subjectId (accountId or pseudonym UUIDv8). */
  readonly responsibleId: string
  readonly responsibleAuthMode: 'named' | 'zk_pseudonym'
  readonly handle: string | null
  readonly displayLabel: string | null
  readonly seat: number | null
  readonly markHex: string | null
  readonly facetSlot: number | null
  /** Human device keyId (for named / zk_pseudonym) or vouch issuer keyId (for vouched agent parent). */
  readonly deviceKeyIdHex: string
  /** Current active keyId of the terminal agent (after `rekeys`); null for humans. */
  readonly agentKeyIdHex: string | null
  /** 0 for humans and root agents (`links.length === 1`), `links.length - 1` (0..7) for helpers. */
  readonly spawnDepth: number
  /** Powers carried by the verified credential or terminal agent link. */
  readonly powers: readonly Power[]
  /** Terminal link's 64-hex `powerIdHex` (for agents); null for humans. */
  readonly powerIdHex: RowId | null
  /** Terminal link's deterministic UUIDv8 (`powerIdToUuid(powerIdHex)`) (for agents); null for humans. */
  readonly powerUuid: string | null
  /** Ordered link `powerIdHex` values from Link 0 to terminal (empty for humans). */
  readonly ancestorPowerIds: readonly RowId[]
  /** All keyIds along the chain (parent key + all link genesis & rekey keys; empty for humans). */
  readonly ancestorKeyIds: readonly string[]
  /** Live `ChainRights` (`rights.wasm`) evaluated for this verified identity. */
  readonly rights: ChainRights
  readonly membershipValidUntilMs: number
  readonly rollEpoch: number | null
  readonly rollRootHex: string | null
}

export interface VerifySignInOptions {
  readonly nowMs?: number
  /** Normalized relying-party origin expected by this verifier (`challenge.rp === expectedRp`). */
  readonly expectedRp: string
  /**
   * Required when verifying a `StandingAgentChain` with `parent.kind === 'named'`:
   * verifies live against the Roll that `deviceKeyIdHex` belongs to `accountId` and holds `audience` at `atMs`.
   */
  readonly verifyNamedDevice?: (check: NamedDeviceCheck) => VerifiedNamedDevice | null | Promise<VerifiedNamedDevice | null>
  /** Trusted ML-DSA-65 public keys (hex) or keyIds (64-hex) accepted for `vouched` standing parents. */
  readonly trustedVouchIssuers?: ReadonlySet<string> | readonly string[]
  /** Program words (`<ns>.<name>`) and their `lend` rules (`'once' | 'never'`), enforced by `rights.wasm`. */
  readonly declaredWords?: DeclaredWords
  /**
   * Asked for parent device key, every link's `powerIdHex`, every key (including superseded rekey keys),
   * and `made_by` cutoffs `(responsibleId, link.issuedAtMs)`.
   * Required (fail-closed) whenever an agent chain carries any standing (`until` omitted) power.
   */
  readonly isRevoked?: (query: RevocationQuery) => boolean | Promise<boolean>
  readonly isMarkBarred?: (place: Place, markHex: string) => boolean | Promise<boolean>
  readonly runtime?: ZkSeatRuntime
}

export function createSignInChallenge(params: {
  readonly rp: string
  readonly place: Place
  readonly audience?: string
  readonly rollLogId: string
  readonly trustedRollSignerPublicKeyHex: string
  readonly allowNamed?: boolean
  readonly allowZkPseudonym?: boolean
  readonly maxPseudonymsPerHuman?: number
  readonly minRollEpoch?: number
  readonly maxRollAgeMs?: number
  readonly maxSeasonDurationMs?: number
  readonly maxAgentDelegationMs?: number | null
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
  readonly ttlMs?: number
  readonly nowMs?: number
}): HomeSignInChallenge {
  assertValidChallengeRp(params.rp, params.place)
  const nowMs = params.nowMs ?? Date.now()
  const nonce = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(24)))
  return {
    protocol: SIGNIN_PROTOCOL,
    rp: params.rp,
    place: params.place,
    audience: params.audience ?? AUDIENCE_CURRENT_MEMBER,
    nonce,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + (params.ttlMs ?? 5 * 60_000),
    allowNamed: params.allowNamed ?? true,
    allowZkPseudonym: params.allowZkPseudonym ?? true,
    maxPseudonymsPerHuman: params.maxPseudonymsPerHuman ?? 1,
    trustedRollSignerPublicKeyHex: params.trustedRollSignerPublicKeyHex,
    rollLogId: params.rollLogId,
    ...(params.minRollEpoch !== undefined ? { minRollEpoch: params.minRollEpoch } : {}),
    ...(params.maxRollAgeMs !== undefined ? { maxRollAgeMs: params.maxRollAgeMs } : {}),
    ...(params.maxSeasonDurationMs !== undefined ? { maxSeasonDurationMs: params.maxSeasonDurationMs } : {}),
    ...(params.maxAgentDelegationMs !== undefined ? { maxAgentDelegationMs: params.maxAgentDelegationMs } : {}),
    ...(params.secretBeforeMinute !== undefined ? { secretBeforeMinute: params.secretBeforeMinute } : {}),
    ...(params.memberSinceMaxMinute !== undefined ? { memberSinceMaxMinute: params.memberSinceMaxMinute } : {}),
  }
}

function namedChallengeBytes(
  rp: string,
  place: Place,
  audience: string,
  nonce: string,
  accountId: string,
  handle: string | null,
  deviceKeyIdHex: string,
  powersHash: string,
): Uint8Array {
  return encodeCanonicalCbor(['named', ['rp', rp], place, audience, nonce, accountId, handle, deviceKeyIdHex, powersHash])
}

function zkChallengeBytes(
  rp: string,
  place: Place,
  audience: string,
  nonce: string,
  markHex: string,
  deviceKeyIdHex: string,
  powersHash: string,
): Uint8Array {
  return encodeCanonicalCbor(['zk_pseudonym', ['rp', rp], place, audience, nonce, markHex, deviceKeyIdHex, powersHash])
}

function agentChallengeBytes(
  rp: string,
  place: Place,
  audience: string,
  nonce: string,
  agentKeyIdHex: string,
  terminalPowerIdHex: RowId,
  lastLinkSigHex: string,
  lastRekeySigHex: string | null,
): Uint8Array {
  return encodeCanonicalCbor([
    'agent',
    ['rp', rp],
    place,
    audience,
    nonce,
    agentKeyIdHex,
    terminalPowerIdHex,
    lastLinkSigHex,
    lastRekeySigHex,
  ])
}

/** Sign a Named "Sign in with Home" assertion using a Home device key + compact ~1.5 KB seat proof. */
export function signNamedSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly accountId: string
  readonly handle: string | null
  readonly rollPoint: RollPoint
  readonly seatProof: NamedSeatProofPayload
  readonly deviceKey: MlDsaKeyPair
  readonly powers?: readonly Power[]
}): NamedSignInAssertion {
  assertValidChallengeRp(params.challenge.rp, params.challenge.place)
  const powers = params.powers ?? DEFAULT_FACET_POWERS
  const problem = givenPowersProblem(powers)
  if (problem !== null) throw new Error(`HOME_SIGNIN: ${problem}`)
  const powersHash = hashPowers(powers)
  const payload = namedChallengeBytes(
    params.challenge.rp,
    params.challenge.place,
    params.challenge.audience,
    params.challenge.nonce,
    params.accountId,
    params.handle,
    params.deviceKey.keyIdHex,
    powersHash,
  )
  const sig = signBytes(params.deviceKey, CHALLENGE_SIGN_DOMAIN, payload)
  return {
    kind: 'named',
    protocol: SIGNIN_PROTOCOL,
    rp: params.challenge.rp,
    challengeNonce: params.challenge.nonce,
    place: params.challenge.place,
    audience: params.challenge.audience,
    accountId: params.accountId,
    handle: params.handle,
    rollPoint: params.rollPoint,
    seatProof: params.seatProof,
    devicePublicKeyHex: bytesToHex(params.deviceKey.publicKey),
    deviceKeyIdHex: params.deviceKey.keyIdHex,
    powers: powers.map(p => ({
      ...p,
      may: [...p.may],
      ...(p.except !== undefined ? { except: [...p.except] } : {}),
      ...(p.laws !== undefined ? { laws: [...p.laws] } : {}),
    })),
    signatureHex: bytesToHex(sig),
  }
}

/** Sign a Keyless ZK Pseudonym "Sign in with Home" assertion using a device's derived facet key + `ZkFacetCredential`. */
export function signZkPseudonymSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly credential: ZkFacetCredential
  readonly deviceFacetKey: MlDsaKeyPair
  readonly displayLabel?: string
}): ZkPseudonymSignInAssertion {
  assertValidChallengeRp(params.challenge.rp, params.challenge.place)
  if (params.deviceFacetKey.keyIdHex !== params.credential.deviceFacetKeyIdHex) {
    throw new Error('HOME_SIGNIN: deviceFacetKey does not match credential binding')
  }
  const payload = zkChallengeBytes(
    params.challenge.rp,
    params.challenge.place,
    params.challenge.audience,
    params.challenge.nonce,
    params.credential.markHex,
    params.deviceFacetKey.keyIdHex,
    params.credential.powersHash,
  )
  const sig = signBytes(params.deviceFacetKey, CHALLENGE_SIGN_DOMAIN, payload)
  return {
    kind: 'zk_pseudonym',
    protocol: SIGNIN_PROTOCOL,
    rp: params.challenge.rp,
    challengeNonce: params.challenge.nonce,
    ...(params.displayLabel !== undefined ? { displayLabel: params.displayLabel } : {}),
    credential: params.credential,
    signatureHex: bytesToHex(sig),
  }
}

/** Sign an Agent "Sign in with Home" assertion backed by a `StandingAgentChain` (human offline). */
export function signAgentSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly chain: StandingAgentChain
  readonly agentKey: MlDsaKeyPair
}): AgentSignInAssertion {
  assertValidChallengeRp(params.challenge.rp, params.challenge.place)
  if (params.chain.version !== 1 || params.chain.links.length === 0 || params.chain.links.length > MAX_AGENT_DEPTH) {
    throw new Error(`HOME_SIGNIN: agent power chain must have version 1 and 1..${MAX_AGENT_DEPTH} links`)
  }
  const lastLink = params.chain.links[params.chain.links.length - 1]!
  const active = activeKeyOfLink(lastLink)
  if (active.keyIdHex !== params.agentKey.keyIdHex) {
    throw new Error('HOME_SIGNIN: agentKey does not match terminal link active key')
  }
  const powerIds = chainPowerIds(params.chain)
  const terminalPowerIdHex = powerIds[powerIds.length - 1]!
  const lastRekeySigHex = lastLink.rekeys.length > 0 ? lastLink.rekeys[lastLink.rekeys.length - 1]!.signatureHex : null
  const payload = agentChallengeBytes(
    params.challenge.rp,
    params.challenge.place,
    params.challenge.audience,
    params.challenge.nonce,
    params.agentKey.keyIdHex,
    terminalPowerIdHex,
    lastLink.signatureHex,
    lastRekeySigHex,
  )
  const sig = signBytes(params.agentKey, CHALLENGE_SIGN_DOMAIN, payload)
  return {
    kind: 'agent',
    protocol: SIGNIN_PROTOCOL,
    rp: params.challenge.rp,
    challengeNonce: params.challenge.nonce,
    chain: params.chain,
    agentPublicKeyHex: bytesToHex(params.agentKey.publicKey),
    signatureHex: bytesToHex(sig),
  }
}

/**
 * Whether the minute that a proof is about lies in the time that is accepted, at both ends: a statement has 32 bits for it, so a
 * minute far ahead must never stand for one long ago.
 */
function provenRecently(minute: number, nowMs: number, maxAgeMs: number): boolean {
  if (!Number.isSafeInteger(minute) || minute < 0 || minute > 0xffff_ffff) return false
  const age = nowMs - minute * MINUTE
  return age <= maxAgeMs + CLOCK_SKEW_MS && age >= -CLOCK_SKEW_MS
}

interface VerifiedRollProofWindow {
  readonly ok: true
  readonly cohortsMask: bigint
  readonly forbiddenCohortsMask: bigint
  readonly seatsRootBytes: Uint8Array
  readonly markBytes: Uint8Array
  readonly proofBytes: Uint8Array
}

function verifyRollAndProofWindow(
  proof: {
    readonly version: number
    readonly rollPoint: RollPoint
    readonly place: Place
    readonly audience: string
    readonly facetSlot: number
    readonly seasonEndMs: number
    readonly validAtMinute: number
    readonly markHex: string
    readonly proofHex: string
  },
  expected: {
    readonly rollLogId: string
    readonly trustedRollSignerPublicKeyHex: string
    readonly place: Place
    readonly audience: string
    readonly nowMs: number
    readonly maxFacetSlotExclusive: number | undefined
    readonly minRollEpoch: number | undefined
    readonly maxRollAgeMs: number | undefined
    readonly maxSeasonDurationMs: number | undefined
  },
): VerifiedRollProofWindow | { readonly ok: false; readonly reason: string } {
  if (proof.version !== 1) return { ok: false, reason: 'unsupported_version' }
  if (!isPlace(proof.place) || proof.place !== expected.place) return { ok: false, reason: 'place_mismatch' }
  if (proof.audience !== expected.audience) return { ok: false, reason: 'audience_mismatch' }
  let cohortsMask: bigint
  let forbiddenCohortsMask: bigint
  try {
    cohortsMask = audienceCohortMask(expected.audience)
    forbiddenCohortsMask = audienceForbiddenCohortMask(expected.audience)
  } catch {
    return { ok: false, reason: 'unknown_audience' }
  }
  if (proof.rollPoint.rollLogId !== expected.rollLogId) return { ok: false, reason: 'roll_mismatch' }
  if (expected.minRollEpoch !== undefined && proof.rollPoint.epoch < expected.minRollEpoch) {
    return { ok: false, reason: 'roll_epoch_too_old' }
  }
  if (
    !Number.isInteger(proof.facetSlot)
    || proof.facetSlot < 0
    || (expected.maxFacetSlotExclusive !== undefined && proof.facetSlot >= expected.maxFacetSlotExclusive)
  ) {
    return { ok: false, reason: 'facet_slot_out_of_bounds' }
  }
  if (!Number.isSafeInteger(proof.seasonEndMs) || proof.seasonEndMs <= expected.nowMs) {
    return { ok: false, reason: 'season_expired' }
  }
  const maxSeasonDurationMs = expected.maxSeasonDurationMs ?? DEFAULT_MAX_SEASON_DURATION_MS
  if (proof.seasonEndMs - expected.nowMs > maxSeasonDurationMs) {
    return { ok: false, reason: 'season_duration_exceeded' }
  }
  if (!verifyRollPoint(proof.rollPoint, expected.trustedRollSignerPublicKeyHex)) {
    return { ok: false, reason: 'invalid_roll_signature' }
  }
  const maxRollAgeMs = expected.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS
  if (!Number.isFinite(proof.rollPoint.atMs) || proof.rollPoint.atMs > expected.nowMs + CLOCK_SKEW_MS) {
    return { ok: false, reason: 'roll_point_in_future' }
  }
  if (expected.nowMs - proof.rollPoint.atMs > maxRollAgeMs) {
    return { ok: false, reason: 'roll_point_stale' }
  }
  if (!provenRecently(proof.validAtMinute, expected.nowMs, maxRollAgeMs)) {
    return { ok: false, reason: 'membership_proof_stale' }
  }
  // A proof under a fresh RollPoint must not backdate `validAtMinute` before that RollPoint to revive an expired timed cohort
  if (proof.validAtMinute < Math.floor((proof.rollPoint.atMs - CLOCK_SKEW_MS) / MINUTE)) {
    return { ok: false, reason: 'membership_proof_stale' }
  }
  const seatsRootBytes = tryHexToBytes(proof.rollPoint.seatsRootHex)
  const markBytes = tryHexToBytes(proof.markHex)
  const proofBytes = tryHexToBytes(proof.proofHex)
  if (!seatsRootBytes || seatsRootBytes.length !== 32 || !markBytes || markBytes.length !== 32 || !proofBytes) {
    return { ok: false, reason: 'malformed_hex' }
  }
  return { ok: true, cohortsMask, forbiddenCohortsMask, seatsRootBytes, markBytes, proofBytes }
}

/** Verify a standalone `ZkFacetCredential` (Plonky3 STARK proof + Roll signature + `Power[]` validation + expiry). */
export async function verifyZkFacetCredential(
  credential: ZkFacetCredential,
  expected: {
    readonly rollLogId: string
    readonly trustedRollSignerPublicKeyHex: string
    readonly place: Place
    readonly audience: string
    readonly maxPseudonymsPerHuman: number
    readonly nowMs?: number
    readonly minRollEpoch?: number
    readonly maxRollAgeMs?: number
    readonly maxSeasonDurationMs?: number
    readonly secretBeforeMinute?: number
    readonly memberSinceMaxMinute?: number
    readonly runtime?: ZkSeatRuntime
  },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  await preloadStateTree()
  if (!isRecord(credential) || !isRecord(credential.rollPoint)) return { ok: false, reason: 'malformed_credential' }
  if (!isU32Minute(credential.secretBeforeMinute) || !isU32Minute(credential.memberSinceMaxMinute)) {
    return { ok: false, reason: 'malformed_credential' }
  }
  const nowMs = expected.nowMs ?? Date.now()
  const checked = verifyRollAndProofWindow(credential, {
    rollLogId: expected.rollLogId,
    trustedRollSignerPublicKeyHex: expected.trustedRollSignerPublicKeyHex,
    place: expected.place,
    audience: expected.audience,
    nowMs,
    maxFacetSlotExclusive: expected.maxPseudonymsPerHuman,
    minRollEpoch: expected.minRollEpoch,
    maxRollAgeMs: expected.maxRollAgeMs,
    maxSeasonDurationMs: expected.maxSeasonDurationMs,
  })
  if (!checked.ok) return checked
  if (givenPowersProblem(credential.powers, credential.place) !== null) {
    return { ok: false, reason: 'invalid_power' }
  }
  if (expected.secretBeforeMinute !== undefined) {
    if (!isU32Minute(expected.secretBeforeMinute) || credential.secretBeforeMinute > expected.secretBeforeMinute) {
      return { ok: false, reason: 'secret_age_requirement_not_met' }
    }
  }
  if (expected.memberSinceMaxMinute !== undefined) {
    if (!isU32Minute(expected.memberSinceMaxMinute) || credential.memberSinceMaxMinute > expected.memberSinceMaxMinute) {
      return { ok: false, reason: 'tenure_requirement_not_met' }
    }
  }
  if (credential.powersHash !== hashPowers(credential.powers)) return { ok: false, reason: 'powers_hash_mismatch' }

  const pubBytes = tryHexToBytes(credential.deviceFacetPublicKeyHex)
  if (!pubBytes || pubBytes.length !== MLDSA65_PUBLIC_KEY_BYTES) return { ok: false, reason: 'malformed_hex' }
  if (bytesToHex(principalIdSync(pubBytes)) !== credential.deviceFacetKeyIdHex) {
    return { ok: false, reason: 'device_key_id_mismatch' }
  }
  if (markToUuid(checked.markBytes) !== credential.pseudonymUuid) {
    return { ok: false, reason: 'pseudonym_uuid_mismatch' }
  }

  const scope = facetScopeHash(expected.rollLogId, expected.place, credential.facetSlot)
  const purpose = facetPurposeHash({
    action: 'bind_device',
    place: expected.place,
    facetSlot: credential.facetSlot,
    devicePublicKeyHash: credential.deviceFacetKeyIdHex,
    capsHash: credential.powersHash,
    seasonEndMs: credential.seasonEndMs,
  })

  // Outside the `try`: a verifier that can't load its module says so, and not that the proof is bad
  const runtime = expected.runtime ?? await loadZkSeat()
  try {
    const verified = await verifySeatProof(
      {
        mode: 'lasting',
        depth: credential.rollPoint.seatsDepth,
        seatsRoot: checked.seatsRootBytes,
        mark: checked.markBytes,
        scope,
        cohortsMask: checked.cohortsMask,
        forbiddenCohortsMask: checked.forbiddenCohortsMask,
        validAtMinute: credential.validAtMinute,
        secretBeforeMinute: credential.secretBeforeMinute,
        memberSinceMaxMinute: credential.memberSinceMaxMinute,
        purpose,
      },
      checked.proofBytes,
      runtime,
    )
    return verified ? { ok: true } : { ok: false, reason: 'invalid_zk_proof' }
  } catch {
    return { ok: false, reason: 'invalid_zk_proof' }
  }
}

/** Verify an anonymous mid-season per-device revocation proof (`ZkDeviceRevocationProof`). */
export async function verifyZkDeviceRevocation(
  revocation: ZkDeviceRevocationProof,
  expected: {
    readonly rollLogId: string
    readonly trustedRollSignerPublicKeyHex: string
    readonly place: Place
    readonly audience?: string
    readonly minRollEpoch?: number
    readonly nowMs?: number
    readonly maxRollAgeMs?: number
    readonly maxSeasonDurationMs?: number
    readonly runtime?: ZkSeatRuntime
  },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  await preloadStateTree()
  if (!isRecord(revocation) || !isRecord(revocation.rollPoint)) return { ok: false, reason: 'malformed_revocation' }
  if (!isU32Minute(revocation.secretBeforeMinute) || !isU32Minute(revocation.memberSinceMaxMinute)) {
    return { ok: false, reason: 'malformed_revocation' }
  }
  const nowMs = expected.nowMs ?? Date.now()
  const audience = expected.audience ?? AUDIENCE_CURRENT_MEMBER
  const checked = verifyRollAndProofWindow(revocation, {
    rollLogId: expected.rollLogId,
    trustedRollSignerPublicKeyHex: expected.trustedRollSignerPublicKeyHex,
    place: expected.place,
    audience,
    nowMs,
    maxFacetSlotExclusive: undefined,
    minRollEpoch: expected.minRollEpoch,
    maxRollAgeMs: expected.maxRollAgeMs,
    maxSeasonDurationMs: expected.maxSeasonDurationMs,
  })
  if (!checked.ok) return checked
  const scope = facetScopeHash(expected.rollLogId, expected.place, revocation.facetSlot)
  const purpose = facetPurposeHash({
    action: 'revoke_device',
    place: expected.place,
    facetSlot: revocation.facetSlot,
    devicePublicKeyHash: revocation.targetDeviceKeyIdHex,
    capsHash: '0'.repeat(64),
    seasonEndMs: revocation.seasonEndMs,
    targetDeviceKeyHash: revocation.targetDeviceKeyIdHex,
  })
  const runtime = expected.runtime ?? await loadZkSeat()
  try {
    const verified = await verifySeatProof(
      {
        mode: 'lasting',
        depth: revocation.rollPoint.seatsDepth,
        seatsRoot: checked.seatsRootBytes,
        mark: checked.markBytes,
        scope,
        cohortsMask: checked.cohortsMask,
        forbiddenCohortsMask: checked.forbiddenCohortsMask,
        validAtMinute: revocation.validAtMinute,
        secretBeforeMinute: revocation.secretBeforeMinute,
        memberSinceMaxMinute: revocation.memberSinceMaxMinute,
        purpose,
      },
      checked.proofBytes,
      runtime,
    )
    return verified ? { ok: true } : { ok: false, reason: 'invalid_zk_revocation_proof' }
  } catch {
    return { ok: false, reason: 'invalid_zk_revocation_proof' }
  }
}

type SignInVerdict = { readonly ok: true; readonly identity: VerifiedHomeIdentity } | { readonly ok: false; readonly reason: string }

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)
const asArray = (value: unknown): readonly unknown[] | null => (Array.isArray(value) ? value as readonly unknown[] : null)

function clampPowersUntil(powers: readonly Power[], untilMs: number): Power[] {
  if (untilMs >= NEVER) return powers.map(p => ({ ...p }))
  return powers.map(p => ({
    ...p,
    until: p.until === undefined ? untilMs : Math.min(p.until, untilMs),
  }))
}

function isWellFormedParent(parent: unknown): boolean {
  if (!isRecord(parent)) return false
  switch (parent['kind']) {
    case 'named':
      return typeof parent['rollLogId'] === 'string'
        && typeof parent['accountId'] === 'string' && parent['accountId'].length > 0
        && typeof parent['devicePublicKeyHex'] === 'string'
    case 'zk_pseudonym':
      return isRecord(parent['credential'])
    case 'vouched':
      return typeof parent['issuerPublicKeyHex'] === 'string'
        && typeof parent['accountId'] === 'string' && parent['accountId'].length > 0
        && typeof parent['issuedAtMs'] === 'number'
    default:
      return false
  }
}

/** Whether what came over the wire has the parts that the checks read. Never throws on malformed input. */
function isWellFormed(assertion: unknown): boolean {
  if (!isRecord(assertion) || typeof assertion['rp'] !== 'string') return false
  switch (assertion['kind']) {
    case 'named':
      return isRecord(assertion['rollPoint'])
        && isRecord(assertion['seatProof'])
        && Array.isArray(assertion['powers'])
        && (assertion['handle'] === null || typeof assertion['handle'] === 'string')
    case 'zk_pseudonym':
      return isRecord(assertion['credential'])
    case 'agent': {
      const chain = assertion['chain']
      if (!isRecord(chain) || chain['version'] !== 1 || !isWellFormedParent(chain['parent'])) return false
      const links = asArray(chain['links'])
      if (links === null) return false
      return typeof assertion['agentPublicKeyHex'] === 'string'
        && typeof assertion['signatureHex'] === 'string'
        && links.every(link =>
          isRecord(link)
          && link['version'] === 1
          && typeof link['issuerPublicKeyHex'] === 'string'
          && typeof link['agentAccountId'] === 'string'
          && typeof link['agentPublicKeyHex'] === 'string'
          && typeof link['label'] === 'string'
          && Array.isArray(link['powers'])
          && typeof link['issuedAtMs'] === 'number'
          && Array.isArray(link['rekeys'])
          && typeof link['signatureHex'] === 'string',
        )
    }
    default:
      return false
  }
}

interface KeyWindow {
  readonly publicKeyHex: string
  readonly keyIdHex: string
  readonly validFromMs: number
  validUntilMs: number
}

/**
 * Verify a "Sign in with Home" assertion (`named`, `zk_pseudonym`, or `agent` standing chain)
 * against a challenge, Roll signer key, live `verifyNamedDevice` / `trustedVouchIssuers`,
 * `isRevoked`, and `@chronolog/authority/chain-rights` (`rights.wasm`).
 */
export async function verifySignInWithHome(
  challenge: HomeSignInChallenge,
  assertion: HomeSignInAssertion,
  options: VerifySignInOptions,
): Promise<SignInVerdict> {
  if (!isWellFormed(assertion)) return { ok: false, reason: 'malformed_assertion' }
  await Promise.all([preloadStateTree(), preloadTreeCheck(), preloadRights()])

  const nowMs = options.nowMs ?? Date.now()
  if (!isRecord(challenge) || typeof challenge.rp !== 'string' || !isValidRelyingOrigin(challenge.rp)) {
    return { ok: false, reason: 'invalid_rp' }
  }
  if (!isValidRelyingOrigin(options.expectedRp) || challenge.rp !== options.expectedRp) {
    return { ok: false, reason: 'rp_mismatch' }
  }
  if (!placeMatchesRelyingOrigin(challenge.place, challenge.rp)) {
    return { ok: false, reason: 'place_rp_mismatch' }
  }
  if (!Number.isFinite(challenge.expiresAtMs) || challenge.expiresAtMs <= nowMs) return { ok: false, reason: 'challenge_expired' }
  if (assertion.protocol !== SIGNIN_PROTOCOL) return { ok: false, reason: 'unsupported_protocol' }
  if (assertion.challengeNonce !== challenge.nonce) return { ok: false, reason: 'nonce_mismatch' }
  if (assertion.rp !== challenge.rp) return { ok: false, reason: 'rp_mismatch' }

  const checkRevoked = async (query: RevocationQuery): Promise<boolean> =>
    (await options.isRevoked?.(query)) === true

  if (assertion.kind === 'named') {
    if (!challenge.allowNamed) return { ok: false, reason: 'named_not_allowed' }
    if (assertion.place !== challenge.place || assertion.audience !== challenge.audience) {
      return { ok: false, reason: 'challenge_mismatch' }
    }
    if (givenPowersProblem(assertion.powers) !== null) return { ok: false, reason: 'invalid_power' }
    if (assertion.rollPoint.rollLogId !== challenge.rollLogId) return { ok: false, reason: 'roll_mismatch' }
    if (challenge.minRollEpoch !== undefined && assertion.rollPoint.epoch < challenge.minRollEpoch) {
      return { ok: false, reason: 'roll_epoch_too_old' }
    }
    const maxRollAgeMs = challenge.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS
    if (!Number.isFinite(assertion.rollPoint.atMs) || assertion.rollPoint.atMs > nowMs + CLOCK_SKEW_MS) {
      return { ok: false, reason: 'roll_point_in_future' }
    }
    if (nowMs - assertion.rollPoint.atMs > maxRollAgeMs) {
      return { ok: false, reason: 'roll_point_stale' }
    }
    const pub = tryHexToBytes(assertion.devicePublicKeyHex)
    const sig = tryHexToBytes(assertion.signatureHex)
    if (!pub || !sig) return { ok: false, reason: 'malformed_hex' }
    if (bytesToHex(principalIdSync(pub)) !== assertion.deviceKeyIdHex) return { ok: false, reason: 'device_key_id_mismatch' }
    if (assertion.seatProof.accountId !== assertion.accountId) {
      return { ok: false, reason: 'named_account_binding_invalid' }
    }
    const handleAttested = assertion.seatProof.handleAttested === true
    if (handleAttested && (typeof assertion.handle !== 'string' || assertion.handle.length === 0 || assertion.seatProof.handle !== assertion.handle)) {
      return { ok: false, reason: 'named_seat_proof_invalid' }
    }
    const held = verifyNamedRight(
      assertion.rollPoint,
      {
        audience: challenge.audience,
        deviceKeyIdHex: assertion.deviceKeyIdHex,
        accountId: assertion.accountId,
        ...(handleAttested ? { handle: assertion.handle } : {}),
        atMs: nowMs,
      },
      assertion.seatProof,
      challenge.trustedRollSignerPublicKeyHex,
    )
    if (!held) return { ok: false, reason: 'named_seat_proof_invalid' }
    const payload = namedChallengeBytes(
      challenge.rp,
      challenge.place,
      challenge.audience,
      challenge.nonce,
      assertion.accountId,
      assertion.handle,
      assertion.deviceKeyIdHex,
      hashPowers(assertion.powers),
    )
    if (!verifyBytes(pub, CHALLENGE_SIGN_DOMAIN, payload, sig)) {
      return { ok: false, reason: 'invalid_device_signature' }
    }
    if (await checkRevoked({
      targetKind: 'key',
      targetIdHex: assertion.deviceKeyIdHex,
      place: challenge.place,
      role: 'device',
      responsibleId: assertion.accountId,
      markHex: null,
      endedBy: [assertion.deviceKeyIdHex],
    })) {
      return { ok: false, reason: 'facet_device_revoked' }
    }
    const rights = evaluatePowers({
      rootWho: assertion.accountId,
      rootPowers: clampPowersUntil(assertion.powers, held.until),
      links: [],
      ...(options.declaredWords !== undefined ? { declaredWords: options.declaredWords } : {}),
      atMs: nowMs,
    })
    return {
      ok: true,
      identity: {
        rp: challenge.rp,
        authMode: 'named',
        actorKind: 'human',
        subjectId: assertion.accountId,
        responsibleId: assertion.accountId,
        responsibleAuthMode: 'named',
        handle: handleAttested ? assertion.handle : null,
        displayLabel: handleAttested && assertion.handle ? `@${assertion.handle}` : null,
        seat: assertion.seatProof.seat,
        markHex: null,
        facetSlot: null,
        deviceKeyIdHex: assertion.deviceKeyIdHex,
        agentKeyIdHex: null,
        spawnDepth: 0,
        powers: assertion.powers,
        powerIdHex: null,
        powerUuid: null,
        ancestorPowerIds: [],
        ancestorKeyIds: [],
        rights,
        membershipValidUntilMs: held.until,
        rollEpoch: assertion.rollPoint.epoch,
        rollRootHex: assertion.rollPoint.authorityRootHex,
      },
    }
  }

  if (assertion.kind === 'zk_pseudonym') {
    if (!challenge.allowZkPseudonym) return { ok: false, reason: 'zk_pseudonym_not_allowed' }
    const cred = assertion.credential
    const check = await verifyZkFacetCredential(cred, {
      rollLogId: challenge.rollLogId,
      trustedRollSignerPublicKeyHex: challenge.trustedRollSignerPublicKeyHex,
      place: challenge.place,
      audience: challenge.audience,
      maxPseudonymsPerHuman: challenge.maxPseudonymsPerHuman,
      nowMs,
      ...(challenge.minRollEpoch !== undefined ? { minRollEpoch: challenge.minRollEpoch } : {}),
      ...(challenge.maxRollAgeMs !== undefined ? { maxRollAgeMs: challenge.maxRollAgeMs } : {}),
      ...(challenge.maxSeasonDurationMs !== undefined ? { maxSeasonDurationMs: challenge.maxSeasonDurationMs } : {}),
      ...(challenge.secretBeforeMinute !== undefined ? { secretBeforeMinute: challenge.secretBeforeMinute } : {}),
      ...(challenge.memberSinceMaxMinute !== undefined ? { memberSinceMaxMinute: challenge.memberSinceMaxMinute } : {}),
      ...(options.runtime !== undefined ? { runtime: options.runtime } : {}),
    })
    if (!check.ok) return check

    if (options.isMarkBarred && await options.isMarkBarred(challenge.place, cred.markHex)) {
      return { ok: false, reason: 'pseudonym_barred' }
    }

    const payload = zkChallengeBytes(
      challenge.rp,
      challenge.place,
      challenge.audience,
      challenge.nonce,
      cred.markHex,
      cred.deviceFacetKeyIdHex,
      cred.powersHash,
    )
    const devicePub = tryHexToBytes(cred.deviceFacetPublicKeyHex)
    const sig = tryHexToBytes(assertion.signatureHex)
    if (!devicePub || !sig) return { ok: false, reason: 'malformed_hex' }
    if (!verifyBytes(devicePub, CHALLENGE_SIGN_DOMAIN, payload, sig)) {
      return { ok: false, reason: 'invalid_device_signature' }
    }
    if (await checkRevoked({
      targetKind: 'key',
      targetIdHex: cred.deviceFacetKeyIdHex,
      place: challenge.place,
      role: 'device',
      responsibleId: cred.pseudonymUuid,
      markHex: cred.markHex,
      endedBy: [cred.deviceFacetKeyIdHex],
    })) {
      return { ok: false, reason: 'facet_device_revoked' }
    }

    const rights = evaluatePowers({
      rootWho: cred.pseudonymUuid,
      rootPowers: clampPowersUntil(cred.powers, cred.seasonEndMs),
      links: [],
      ...(options.declaredWords !== undefined ? { declaredWords: options.declaredWords } : {}),
      atMs: nowMs,
    })

    return {
      ok: true,
      identity: {
        rp: challenge.rp,
        authMode: 'zk_pseudonym',
        actorKind: 'human',
        subjectId: cred.pseudonymUuid,
        responsibleId: cred.pseudonymUuid,
        responsibleAuthMode: 'zk_pseudonym',
        handle: null,
        displayLabel: assertion.displayLabel ?? `anon_${cred.markHex.slice(0, 8)}`,
        seat: null,
        markHex: cred.markHex,
        facetSlot: cred.facetSlot,
        deviceKeyIdHex: cred.deviceFacetKeyIdHex,
        agentKeyIdHex: null,
        spawnDepth: 0,
        powers: cred.powers,
        powerIdHex: null,
        powerUuid: null,
        ancestorPowerIds: [],
        ancestorKeyIds: [],
        rights,
        // The proof shows membership as of both its roll and its proven minute: past maxRollAgeMs from the earlier of the two it has to be proven again
        membershipValidUntilMs: Math.min(
          cred.seasonEndMs,
          Math.min(cred.rollPoint.atMs, cred.validAtMinute * MINUTE) + (challenge.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS),
        ),
        rollEpoch: cred.rollPoint.epoch,
        rollRootHex: cred.rollPoint.seatsRootHex,
      },
    }
  }

  // Agent standing chain assertion: verify standing parent + 1..MAX_AGENT_DEPTH links + rekeys + rights.wasm + live agent sig
  const { chain } = assertion
  if (chain.links.length === 0 || chain.links.length > MAX_AGENT_DEPTH) {
    return { ok: false, reason: 'invalid_agent_chain_length' }
  }

  const standingAllowed = challenge.maxAgentDelegationMs === null
  const maxDelegationMs = standingAllowed ? null : (challenge.maxAgentDelegationMs ?? DEFAULT_MAX_AGENT_DELEGATION_MS)
  if (maxDelegationMs !== null && (!Number.isSafeInteger(maxDelegationMs) || maxDelegationMs <= 0)) {
    return { ok: false, reason: 'invalid_challenge' }
  }

  // 1. Verify standing parent
  const { parent } = chain
  let responsibleId: string
  let responsibleAuthMode: 'named' | 'zk_pseudonym'
  let parentPublicKeyHex: string
  let parentKeyIdHex: string
  let rootPowers: readonly Power[]
  let parentValidUntilMs: number
  let markHex: string | null = null
  let facetSlot: number | null = null
  let seat: number | null = null
  let rollEpoch: number | null = null
  let rollRootHex: string | null = null

  if (parent.kind === 'named') {
    if (!challenge.allowNamed) return { ok: false, reason: 'named_not_allowed' }
    if (parent.rollLogId !== challenge.rollLogId) return { ok: false, reason: 'roll_mismatch' }
    const pub = tryHexToBytes(parent.devicePublicKeyHex)
    if (!pub || pub.length !== MLDSA65_PUBLIC_KEY_BYTES) return { ok: false, reason: 'malformed_hex' }
    parentPublicKeyHex = parent.devicePublicKeyHex
    parentKeyIdHex = bytesToHex(principalIdSync(pub))
    if (!options.verifyNamedDevice) return { ok: false, reason: 'named_device_verifier_required' }
    const verified = await options.verifyNamedDevice({
      rollLogId: parent.rollLogId,
      accountId: parent.accountId,
      deviceKeyIdHex: parentKeyIdHex,
      audience: challenge.audience,
      atMs: nowMs,
    })
    if (!verified) return { ok: false, reason: 'named_device_not_valid' }
    if (!Number.isSafeInteger(verified.validUntilMs) || verified.validUntilMs <= nowMs) {
      return { ok: false, reason: 'named_membership_expired' }
    }
    if (verified.powers !== undefined) {
      if (givenPowersProblem(verified.powers) !== null) return { ok: false, reason: 'invalid_power' }
      rootPowers = clampPowersUntil(verified.powers, verified.validUntilMs)
    } else {
      rootPowers = clampPowersUntil(DEFAULT_FACET_POWERS, verified.validUntilMs)
    }
    responsibleId = parent.accountId
    responsibleAuthMode = 'named'
    parentValidUntilMs = verified.validUntilMs
    seat = verified.seat ?? null
    rollEpoch = verified.rollEpoch ?? null
    rollRootHex = verified.rollRootHex ?? null
  } else if (parent.kind === 'zk_pseudonym') {
    if (!challenge.allowZkPseudonym) return { ok: false, reason: 'zk_pseudonym_not_allowed' }
    const cred = parent.credential
    if (!isPlace(cred.place) || !isPlace(challenge.place) || !isAtOrBelow(challenge.place, cred.place)) {
      return { ok: false, reason: 'place_mismatch' }
    }
    const check = await verifyZkFacetCredential(cred, {
      rollLogId: challenge.rollLogId,
      trustedRollSignerPublicKeyHex: challenge.trustedRollSignerPublicKeyHex,
      place: cred.place,
      audience: challenge.audience,
      maxPseudonymsPerHuman: challenge.maxPseudonymsPerHuman,
      nowMs,
      ...(challenge.minRollEpoch !== undefined ? { minRollEpoch: challenge.minRollEpoch } : {}),
      ...(challenge.maxRollAgeMs !== undefined ? { maxRollAgeMs: challenge.maxRollAgeMs } : {}),
      ...(challenge.maxSeasonDurationMs !== undefined ? { maxSeasonDurationMs: challenge.maxSeasonDurationMs } : {}),
      ...(challenge.secretBeforeMinute !== undefined ? { secretBeforeMinute: challenge.secretBeforeMinute } : {}),
      ...(challenge.memberSinceMaxMinute !== undefined ? { memberSinceMaxMinute: challenge.memberSinceMaxMinute } : {}),
      ...(options.runtime !== undefined ? { runtime: options.runtime } : {}),
    })
    if (!check.ok) return { ok: false, reason: `parent_${check.reason}` }
    if (options.isMarkBarred) {
      if (await options.isMarkBarred(cred.place, cred.markHex)) return { ok: false, reason: 'pseudonym_barred' }
      if (challenge.place !== cred.place && await options.isMarkBarred(challenge.place, cred.markHex)) {
        return { ok: false, reason: 'pseudonym_barred' }
      }
    }
    parentPublicKeyHex = cred.deviceFacetPublicKeyHex
    parentKeyIdHex = cred.deviceFacetKeyIdHex
    responsibleId = cred.pseudonymUuid
    responsibleAuthMode = 'zk_pseudonym'
    markHex = cred.markHex
    facetSlot = cred.facetSlot
    rollEpoch = cred.rollPoint.epoch
    rollRootHex = cred.rollPoint.seatsRootHex
    rootPowers = clampPowersUntil(cred.powers, cred.seasonEndMs)
    parentValidUntilMs = Math.min(
      cred.seasonEndMs,
      Math.min(cred.rollPoint.atMs, cred.validAtMinute * MINUTE) + (challenge.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS),
    )
  } else {
    if (!challenge.allowNamed) return { ok: false, reason: 'named_not_allowed' }
    if (!Number.isSafeInteger(parent.issuedAtMs) || parent.issuedAtMs < 0 || parent.issuedAtMs > nowMs + CLOCK_SKEW_MS) {
      return { ok: false, reason: 'vouched_parent_invalid' }
    }
    const pub = tryHexToBytes(parent.issuerPublicKeyHex)
    if (!pub || pub.length !== MLDSA65_PUBLIC_KEY_BYTES) return { ok: false, reason: 'malformed_hex' }
    parentPublicKeyHex = parent.issuerPublicKeyHex
    parentKeyIdHex = bytesToHex(principalIdSync(pub))
    if (!isTrustedIssuer(options.trustedVouchIssuers, parentPublicKeyHex, parentKeyIdHex)) {
      return { ok: false, reason: 'untrusted_vouch_issuer' }
    }
    responsibleId = parent.accountId
    responsibleAuthMode = 'named'
    rootPowers = DEFAULT_FACET_POWERS
    parentValidUntilMs = NEVER
  }

  if (await checkRevoked({
    targetKind: 'key',
    targetIdHex: parentKeyIdHex,
    place: challenge.place,
    role: 'device',
    responsibleId,
    markHex,
    endedBy: [parentKeyIdHex],
  })) {
    return { ok: false, reason: 'parent_device_revoked' }
  }

  // 2. Walk links: verify signatures, rekeys, revocations, duration limits, and `rights.wasm` attenuation
  let prevContextHex: string
  try {
    prevContextHex = standingParentIdHex(parent)
  } catch {
    return { ok: false, reason: 'malformed_assertion' }
  }

  let prevTimeline: KeyWindow[] = [{
    publicKeyHex: parentPublicKeyHex,
    keyIdHex: parentKeyIdHex,
    validFromMs: 0,
    validUntilMs: Number.POSITIVE_INFINITY,
  }]
  let prevRights: ChainRights = evaluatePowers({
    rootWho: responsibleId,
    rootPowers,
    links: [],
    ...(options.declaredWords !== undefined ? { declaredWords: options.declaredWords } : {}),
    atMs: nowMs,
  })

  const evaluatedLinks: ChainPowerLink[] = []
  const ancestorPowerIds: RowId[] = []
  const ancestorKeyIds: string[] = [parentKeyIdHex]
  const ancestorEndedBy: string[] = [parentKeyIdHex]
  let minValidUntilMs = parentValidUntilMs

  for (const link of chain.links) {
    if (link.label.length === 0 || link.label.length > 256 || link.agentAccountId.length === 0 || link.agentAccountId.length > 256) {
      return { ok: false, reason: 'malformed_assertion' }
    }
    if (link.powers.length === 0 || link.powers.length > 64 || link.rekeys.length > MAX_AGENT_REKEYS) {
      return { ok: false, reason: 'malformed_assertion' }
    }
    if (!Number.isSafeInteger(link.issuedAtMs) || link.issuedAtMs < 0 || link.issuedAtMs > nowMs + CLOCK_SKEW_MS) {
      return { ok: false, reason: 'agent_delegation_invalid' }
    }

    // Validate every power via `powerProblem(p, 'lends')` (refuses `only`, `modes`, roles, wrong `who`/`from`, etc.)
    for (const p of link.powers) {
      if (powerProblem(p, 'lends') !== null) return { ok: false, reason: 'invalid_power' }
      if (p.until !== undefined && p.until <= link.issuedAtMs) {
        return { ok: false, reason: 'agent_delegation_invalid' }
      }
      if (p.until === undefined) {
        if (!standingAllowed) return { ok: false, reason: 'agent_delegation_standing_not_allowed' }
        if (!options.isRevoked) return { ok: false, reason: 'standing_chain_requires_revocation_check' }
      } else if (maxDelegationMs !== null && p.until - link.issuedAtMs > maxDelegationMs) {
        return { ok: false, reason: 'agent_delegation_too_long' }
      }
    }

    // Issuer key must match a valid key window of the parent link at `link.issuedAtMs`
    const issuerWindow = prevTimeline.find(w => w.publicKeyHex === link.issuerPublicKeyHex)
    if (!issuerWindow) return { ok: false, reason: 'agent_chain_broken' }
    if (link.issuedAtMs < issuerWindow.validFromMs || link.issuedAtMs > issuerWindow.validUntilMs) {
      return { ok: false, reason: 'agent_issuer_key_window_invalid' }
    }

    const sigCheck = verifyAgentPowerLinkSignature(link, prevContextHex)
    if (!sigCheck.ok) return sigCheck
    const { powerIdHex, genesisKeyIdHex } = sigCheck

    // Verify rekey sequence on this link (strictly monotonic timestamps, no key reuse, dual signatures)
    const currentTimeline: KeyWindow[] = [{
      publicKeyHex: link.agentPublicKeyHex,
      keyIdHex: genesisKeyIdHex,
      validFromMs: link.issuedAtMs,
      validUntilMs: Number.POSITIVE_INFINITY,
    }]
    const seenLinkKeyIds = new Set<string>([genesisKeyIdHex])
    let prevRekeyMs = link.issuedAtMs
    for (const rekey of link.rekeys) {
      if (!isRecord(rekey) || rekey.agentAccountId !== link.agentAccountId) {
        return { ok: false, reason: 'agent_rekey_invalid' }
      }
      const prevEntry = currentTimeline[currentTimeline.length - 1]!
      if (rekey.fromPublicKeyHex !== prevEntry.publicKeyHex) {
        return { ok: false, reason: 'agent_rekey_invalid' }
      }
      if (!Number.isSafeInteger(rekey.rotatedAtMs) || rekey.rotatedAtMs < prevRekeyMs || rekey.rotatedAtMs > nowMs + CLOCK_SKEW_MS) {
        return { ok: false, reason: 'agent_rekey_invalid' }
      }
      if (!verifyAgentRekey(rekey, nowMs)) {
        return { ok: false, reason: 'agent_rekey_invalid' }
      }
      const toKeyIdHex = bytesToHex(principalIdSync(hexToBytes(rekey.toPublicKeyHex)))
      if (seenLinkKeyIds.has(toKeyIdHex)) {
        return { ok: false, reason: 'agent_rekey_key_reused' }
      }
      prevEntry.validUntilMs = rekey.rotatedAtMs
      currentTimeline.push({
        publicKeyHex: rekey.toPublicKeyHex,
        keyIdHex: toKeyIdHex,
        validFromMs: rekey.rotatedAtMs,
        validUntilMs: Number.POSITIVE_INFINITY,
      })
      seenLinkKeyIds.add(toKeyIdHex)
      prevRekeyMs = rekey.rotatedAtMs
    }

    const linkKeyIds = currentTimeline.map(w => w.keyIdHex)
    const endedByHere = [...ancestorEndedBy, ...linkKeyIds]

    // Revocation checks: `made_by`, `power`, and every key (superseded rekey keys + active key)
    if (await checkRevoked({
      targetKind: 'made_by',
      responsibleId,
      issuedAtMs: link.issuedAtMs,
      place: challenge.place,
      markHex,
    })) {
      return { ok: false, reason: 'agent_revoked' }
    }
    if (await checkRevoked({
      targetKind: 'power',
      targetIdHex: powerIdHex,
      place: challenge.place,
      responsibleId,
      markHex,
      endedBy: endedByHere,
    })) {
      return { ok: false, reason: 'agent_revoked' }
    }
    for (let k = 0; k < currentTimeline.length; k++) {
      const entry = currentTimeline[k]!
      const isActive = k === currentTimeline.length - 1
      if (await checkRevoked({
        targetKind: 'key',
        targetIdHex: entry.keyIdHex,
        place: challenge.place,
        role: isActive ? 'agent' : 'superseded_rekey',
        ...(isActive ? {} : { rekeyToKeyIdHex: currentTimeline[k + 1]!.keyIdHex }),
        responsibleId,
        markHex,
        endedBy: endedByHere,
      })) {
        return { ok: false, reason: 'agent_revoked' }
      }
    }

    // Check liveness & attenuation directly in `rights.wasm` (`ChainRights.mayLend`)
    const livePowers = link.powers.filter(p => p.until === undefined || p.until >= nowMs)
    if (livePowers.length === 0) return { ok: false, reason: 'agent_delegation_expired' }
    if (!prevRights.mayLend(livePowers, nowMs)) return { ok: false, reason: 'agent_power_escalation' }

    evaluatedLinks.push({ who: link.agentAccountId, id: powerIdHex, powers: link.powers })
    prevRights = evaluatePowers({
      rootWho: responsibleId,
      rootPowers,
      links: evaluatedLinks,
      ...(options.declaredWords !== undefined ? { declaredWords: options.declaredWords } : {}),
      atMs: nowMs,
    })

    const linkMaxUntil = link.powers.some(p => p.until === undefined)
      ? NEVER
      : Math.max(...link.powers.map(p => p.until!))
    minValidUntilMs = Math.min(minValidUntilMs, linkMaxUntil)

    ancestorPowerIds.push(powerIdHex)
    for (const keyId of linkKeyIds) {
      if (!ancestorKeyIds.includes(keyId)) ancestorKeyIds.push(keyId)
    }
    const linkActiveKeyId = currentTimeline[currentTimeline.length - 1]!.keyIdHex
    if (!ancestorEndedBy.includes(linkActiveKeyId)) ancestorEndedBy.push(linkActiveKeyId)
    prevContextHex = powerIdHex
    prevTimeline = currentTimeline
  }

  // 3. For a non-URL Chronolog place challenge, require at least one live right at `challenge.place`
  if (!URL_PLACE_RE.test(challenge.place)) {
    if (!isPlace(challenge.place) || prevRights.words(challenge.place, nowMs).length === 0) {
      return { ok: false, reason: 'agent_no_rights_at_place' }
    }
  }

  // 4. Verify live challenge signature by the terminal link's current active key
  const lastLink = chain.links[chain.links.length - 1]!
  const activeKey = prevTimeline[prevTimeline.length - 1]!
  const agentPub = tryHexToBytes(assertion.agentPublicKeyHex)
  const agentSig = tryHexToBytes(assertion.signatureHex)
  if (!agentPub || !agentSig || agentPub.length !== MLDSA65_PUBLIC_KEY_BYTES || agentSig.length !== MLDSA65_SIGNATURE_BYTES) {
    return { ok: false, reason: 'malformed_hex' }
  }
  if (assertion.agentPublicKeyHex !== activeKey.publicKeyHex) {
    return { ok: false, reason: 'agent_key_mismatch' }
  }
  const terminalPowerIdHex = ancestorPowerIds[ancestorPowerIds.length - 1]!
  const lastRekeySigHex = lastLink.rekeys.length > 0 ? lastLink.rekeys[lastLink.rekeys.length - 1]!.signatureHex : null
  const agentPayload = agentChallengeBytes(
    challenge.rp,
    challenge.place,
    challenge.audience,
    challenge.nonce,
    activeKey.keyIdHex,
    terminalPowerIdHex,
    lastLink.signatureHex,
    lastRekeySigHex,
  )
  if (!verifyBytes(agentPub, CHALLENGE_SIGN_DOMAIN, agentPayload, agentSig)) {
    return { ok: false, reason: 'invalid_agent_signature' }
  }

  return {
    ok: true,
    identity: {
      rp: challenge.rp,
      authMode: 'agent',
      actorKind: 'agent',
      subjectId: lastLink.agentAccountId,
      responsibleId,
      responsibleAuthMode,
      handle: null,
      displayLabel: lastLink.label,
      seat,
      markHex,
      facetSlot,
      deviceKeyIdHex: parentKeyIdHex,
      agentKeyIdHex: activeKey.keyIdHex,
      spawnDepth: chain.links.length - 1,
      powers: lastLink.powers,
      powerIdHex: terminalPowerIdHex,
      powerUuid: powerIdToUuid(terminalPowerIdHex),
      ancestorPowerIds,
      ancestorKeyIds,
      rights: prevRights,
      membershipValidUntilMs: minValidUntilMs,
      rollEpoch,
      rollRootHex,
    },
  }
}
