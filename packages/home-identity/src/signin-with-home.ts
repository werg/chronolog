/**
 * Unified "Sign in with Home" Protocol (`chronolog/home-signin/v1`).
 *
 * Expands Tendriller's Home system into a universal, statelessly verifiable authentication
 * protocol for Namlu Spaces, Postgres Proxy, Workers, CAS, Push, Tendriller pages, and third-party sites.
 *
 * Three assertion modes, all verified offline against Namlu's signed Chronolog Membership Roll:
 *   1. `named`: Compact ~1.5 KB state-tree seat path proof (`verifyNamedRight`) + device ML-DSA-65 sig.
 *   2. `zk_pseudonym`: Keyless ZK pseudonym `M` proven by Plonky3 BLAKE3 STARK (`ZkFacetCredential`)
 *      + live ML-DSA-65 signature by the device's unlinkable derived facet key!
 *   3. `agent`: Either a `named` or `zk_pseudonym` parent credential + attenuated ML-DSA-65 agent
 *      delegation chain (depth 0..8) + live ML-DSA-65 signature by the agent key!
 */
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
import { signBytes, verifyBytes, type MlDsaKeyPair } from './device-keys.js'
import {
  CLOCK_SKEW_MS,
  facetCapsAttenuate,
  hashFacetCaps,
  isFacetCaps,
  verifyFacetAgentDelegationLink,
  type FacetCaps,
  type SignedFacetAgentDelegation,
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
export const MAX_AGENT_DEPTH = 8
export const DEFAULT_MAX_ROLL_AGE_MS = 7 * 86_400_000
export const DEFAULT_MAX_SEASON_DURATION_MS = 31 * 86_400_000
/** How long a delegation to an agent may last from the time it was issued, where the challenge doesn't say. */
export const DEFAULT_MAX_AGENT_DELEGATION_MS = 31 * 86_400_000

const LOOPBACK_IPV4_RE = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u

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
 * Non-URL places (such as `space:<uuid>`) are permitted for any valid `rp`.
 * Any `http:`/`https:` URL place MUST parse cleanly and satisfy `new URL(place).origin === rp`.
 */
export function placeMatchesRelyingOrigin(place: string, rp: string): boolean {
  if (typeof place !== 'string' || place.length === 0) return false
  const trimmed = place.trim()
  if (!/^https?:/iu.test(trimmed)) return true
  if (place !== trimmed) return false
  try {
    const url = new URL(trimmed)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
    return url.origin !== 'null' && url.origin === rp
  } catch {
    return false
  }
}

function tryHexToBytes(hex: string): Uint8Array | null {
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
  readonly place: string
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
  readonly maxAgentDelegationMs?: number
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
}

export interface NamedSignInAssertion {
  readonly kind: 'named'
  readonly protocol: typeof SIGNIN_PROTOCOL
  readonly rp: string
  readonly challengeNonce: string
  readonly place: string
  readonly audience: string
  readonly accountId: string
  readonly handle: string | null
  readonly rollPoint: RollPoint
  readonly seatProof: NamedSeatProofPayload
  readonly devicePublicKeyHex: string
  readonly deviceKeyIdHex: string
  readonly caps: FacetCaps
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

export interface AgentFacetSignInAssertion {
  readonly kind: 'agent'
  readonly protocol: typeof SIGNIN_PROTOCOL
  readonly rp: string
  readonly challengeNonce: string
  readonly parent: NamedSignInAssertion | ZkPseudonymSignInAssertion
  readonly chain: readonly SignedFacetAgentDelegation[]
  readonly agentPublicKeyHex: string
  readonly agentKeyIdHex: string
  readonly signatureHex: string
}

export type HomeSignInAssertion =
  | NamedSignInAssertion
  | ZkPseudonymSignInAssertion
  | AgentFacetSignInAssertion

export interface VerifiedHomeIdentity {
  readonly rp: string
  readonly authMode: 'chronolog_named' | 'chronolog_zk_pseudonym' | 'chronolog_agent'
  readonly actorKind: 'human' | 'agent'
  /** For named: human accountId; for zk_pseudonym: unlinkable UUIDv8 derived from `markHex`; for agent: agent UUIDv8 from keyId. */
  readonly subjectId: string
  /** For human: same as subjectId; for agent: responsible human's subjectId (accountId or pseudonym UUIDv8!). */
  readonly responsibleId: string
  readonly responsibleAuthMode: 'chronolog_named' | 'chronolog_zk_pseudonym'
  readonly handle: string | null
  readonly handleAttested?: boolean
  readonly displayLabel: string | null
  readonly seat: number | null
  readonly markHex: string | null
  readonly facetSlot: number | null
  readonly deviceKeyIdHex: string
  readonly agentKeyIdHex: string | null
  readonly spawnDepth: number
  readonly caps: FacetCaps
  readonly membershipValidUntilMs: number
  readonly rollEpoch: number
  readonly rollRootHex: string
}

/** One key that a sign-in rests on: the person's device, or an agent of the chain. */
export interface SignInKey {
  readonly kind: 'device' | 'agent'
  readonly place: string
  readonly keyIdHex: string
  /** The person behind it: account id or pseudonym UUID (`VerifiedHomeIdentity.responsibleId`). */
  readonly responsibleId: string
  /** The person's mark, if they sign in as a pseudonym: a `ZkDeviceRevocationProof` with it ends any of their keys. */
  readonly markHex: string | null
  /** Ids of the keys whose `SignedFacetKeyRevocation` ends this one: those above it in the chain, and itself. */
  readonly endedBy: readonly string[]
}

export interface VerifySignInOptions {
  readonly nowMs?: number
  /** When supplied, verifies `challenge.rp === expectedRp` in addition to validating `challenge.rp` and signed assertion bytes. */
  readonly expectedRp?: string
  /** Asked for each key that the sign-in rests on, the device first. One that is revoked ends all below it. */
  readonly isKeyRevoked?: (key: SignInKey) => boolean | Promise<boolean>
  readonly isMarkBarred?: (place: string, markHex: string) => boolean | Promise<boolean>
  readonly runtime?: ZkSeatRuntime
}

export function createSignInChallenge(params: {
  readonly rp: string
  readonly place: string
  readonly audience?: string
  readonly rollLogId: string
  readonly trustedRollSignerPublicKeyHex: string
  readonly allowNamed?: boolean
  readonly allowZkPseudonym?: boolean
  readonly maxPseudonymsPerHuman?: number
  readonly minRollEpoch?: number
  readonly maxRollAgeMs?: number
  readonly maxSeasonDurationMs?: number
  readonly maxAgentDelegationMs?: number
  readonly secretBeforeMinute?: number
  readonly memberSinceMaxMinute?: number
  readonly ttlMs?: number
  readonly nowMs?: number
}): HomeSignInChallenge {
  if (!isValidRelyingOrigin(params.rp)) {
    throw new Error(`HOME_RP_INVALID: invalid relying origin ${JSON.stringify(params.rp)}`)
  }
  if (!placeMatchesRelyingOrigin(params.place, params.rp)) {
    throw new Error(`HOME_PLACE_RP_MISMATCH: URL place ${JSON.stringify(params.place)} does not match rp ${JSON.stringify(params.rp)}`)
  }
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
  place: string,
  audience: string,
  nonce: string,
  accountId: string,
  handle: string | null,
  deviceKeyIdHex: string,
  capsHash: string,
  forAgentKeyIdHex: string | null,
): Uint8Array {
  return encodeCanonicalCbor(['named', ['rp', rp], place, audience, nonce, accountId, handle, deviceKeyIdHex, capsHash, ...forAgent(forAgentKeyIdHex)])
}

function zkChallengeBytes(
  rp: string,
  place: string,
  audience: string,
  nonce: string,
  markHex: string,
  deviceKeyIdHex: string,
  capsHash: string,
  forAgentKeyIdHex: string | null,
): Uint8Array {
  return encodeCanonicalCbor(['zk_pseudonym', ['rp', rp], place, audience, nonce, markHex, deviceKeyIdHex, capsHash, ...forAgent(forAgentKeyIdHex)])
}

/**
 * What a parent assertion signs besides its own sign-in: the agent that it stands behind. Without it, an agent could take the
 * parent out of its own assertion and present it alone, as the person, with all of their caps.
 */
function forAgent(agentKeyIdHex: string | null): readonly (readonly [string, string])[] {
  return agentKeyIdHex === null ? [] : [['for_agent', agentKeyIdHex]]
}

function agentChallengeBytes(rp: string, place: string, audience: string, nonce: string, agentKeyIdHex: string, lastSigHex: string): Uint8Array {
  return encodeCanonicalCbor(['agent', ['rp', rp], place, audience, nonce, agentKeyIdHex, lastSigHex])
}

/** Sign a Named "Sign in with Home" assertion using a Home device key + compact ~1.5 KB seat proof. */
export function signNamedSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly accountId: string
  readonly handle: string | null
  readonly rollPoint: RollPoint
  readonly seatProof: NamedSeatProofPayload
  readonly deviceKey: MlDsaKeyPair
  readonly caps: FacetCaps
  /** Key id of the agent this only stands behind (the first link of its chain). Such an assertion signs nobody in alone. */
  readonly forAgentKeyIdHex?: string
}): NamedSignInAssertion {
  if (!isValidRelyingOrigin(params.challenge.rp)) {
    throw new Error(`HOME_RP_INVALID: invalid challenge relying origin ${JSON.stringify(params.challenge.rp)}`)
  }
  if (!placeMatchesRelyingOrigin(params.challenge.place, params.challenge.rp)) {
    throw new Error(`HOME_PLACE_RP_MISMATCH: URL place ${JSON.stringify(params.challenge.place)} does not match rp ${JSON.stringify(params.challenge.rp)}`)
  }
  const capsHash = hashFacetCaps(params.caps)
  const payload = namedChallengeBytes(
    params.challenge.rp,
    params.challenge.place,
    params.challenge.audience,
    params.challenge.nonce,
    params.accountId,
    params.handle,
    params.deviceKey.keyIdHex,
    capsHash,
    params.forAgentKeyIdHex ?? null,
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
    caps: params.caps,
    signatureHex: bytesToHex(sig),
  }
}

/** Sign a Keyless ZK Pseudonym "Sign in with Home" assertion using a device's derived facet key + ZkFacetCredential. */
export function signZkPseudonymSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly credential: ZkFacetCredential
  readonly deviceFacetKey: MlDsaKeyPair
  readonly displayLabel?: string
  /** Key id of the agent this only stands behind (the first link of its chain). Such an assertion signs nobody in alone. */
  readonly forAgentKeyIdHex?: string
}): ZkPseudonymSignInAssertion {
  if (!isValidRelyingOrigin(params.challenge.rp)) {
    throw new Error(`HOME_RP_INVALID: invalid challenge relying origin ${JSON.stringify(params.challenge.rp)}`)
  }
  if (!placeMatchesRelyingOrigin(params.challenge.place, params.challenge.rp)) {
    throw new Error(`HOME_PLACE_RP_MISMATCH: URL place ${JSON.stringify(params.challenge.place)} does not match rp ${JSON.stringify(params.challenge.rp)}`)
  }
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
    params.credential.capsHash,
    params.forAgentKeyIdHex ?? null,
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

/**
 * Sign an Agent Facet "Sign in with Home" assertion backed by a Named OR ZK Pseudonym parent credential.
 * The parent has to be signed with `forAgentKeyIdHex: chain[0].agentKeyIdHex`.
 */
export function signAgentFacetSignIn(params: {
  readonly challenge: HomeSignInChallenge
  readonly parent: NamedSignInAssertion | ZkPseudonymSignInAssertion
  readonly chain: readonly SignedFacetAgentDelegation[]
  readonly agentKey: MlDsaKeyPair
}): AgentFacetSignInAssertion {
  if (!isValidRelyingOrigin(params.challenge.rp)) {
    throw new Error(`HOME_RP_INVALID: invalid challenge relying origin ${JSON.stringify(params.challenge.rp)}`)
  }
  if (!placeMatchesRelyingOrigin(params.challenge.place, params.challenge.rp)) {
    throw new Error(`HOME_PLACE_RP_MISMATCH: URL place ${JSON.stringify(params.challenge.place)} does not match rp ${JSON.stringify(params.challenge.rp)}`)
  }
  if (params.chain.length === 0 || params.chain.length > MAX_AGENT_DEPTH) {
    throw new Error(`HOME_SIGNIN: agent delegation chain must have 1..${MAX_AGENT_DEPTH} links`)
  }
  const lastLink = params.chain[params.chain.length - 1]!
  if (lastLink.agentKeyIdHex !== params.agentKey.keyIdHex) {
    throw new Error('HOME_SIGNIN: agentKey does not match terminal delegation link')
  }
  const payload = agentChallengeBytes(
    params.challenge.rp,
    params.challenge.place,
    params.challenge.audience,
    params.challenge.nonce,
    params.agentKey.keyIdHex,
    lastLink.signatureHex,
  )
  const sig = signBytes(params.agentKey, CHALLENGE_SIGN_DOMAIN, payload)
  return {
    kind: 'agent',
    protocol: SIGNIN_PROTOCOL,
    rp: params.challenge.rp,
    challengeNonce: params.challenge.nonce,
    parent: params.parent,
    chain: params.chain,
    agentPublicKeyHex: bytesToHex(params.agentKey.publicKey),
    agentKeyIdHex: params.agentKey.keyIdHex,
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

/** Verify a standalone `ZkFacetCredential` (Plonky3 STARK proof + Roll signature + expiry). */
export async function verifyZkFacetCredential(
  credential: ZkFacetCredential,
  expected: {
    readonly rollLogId: string
    readonly trustedRollSignerPublicKeyHex: string
    readonly place: string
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
  if (!isRecord(credential) || !isRecord(credential.rollPoint) || !isFacetCaps(credential.caps)) return { ok: false, reason: 'malformed_credential' }
  if (!isU32Minute(credential.secretBeforeMinute) || !isU32Minute(credential.memberSinceMaxMinute)) {
    return { ok: false, reason: 'malformed_credential' }
  }
  const nowMs = expected.nowMs ?? Date.now()
  if (credential.version !== 1) return { ok: false, reason: 'unsupported_version' }
  if (credential.place !== expected.place) return { ok: false, reason: 'place_mismatch' }
  if (credential.audience !== expected.audience) return { ok: false, reason: 'audience_mismatch' }
  let cohortsMask: bigint
  let forbiddenCohortsMask: bigint
  try {
    cohortsMask = audienceCohortMask(expected.audience)
    forbiddenCohortsMask = audienceForbiddenCohortMask(expected.audience)
  } catch {
    return { ok: false, reason: 'unknown_audience' }
  }
  if (credential.rollPoint.rollLogId !== expected.rollLogId) return { ok: false, reason: 'roll_mismatch' }
  if (expected.minRollEpoch !== undefined && credential.rollPoint.epoch < expected.minRollEpoch) {
    return { ok: false, reason: 'roll_epoch_too_old' }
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
  if (!Number.isInteger(credential.facetSlot) || credential.facetSlot < 0 || credential.facetSlot >= expected.maxPseudonymsPerHuman) {
    return { ok: false, reason: 'facet_slot_out_of_bounds' }
  }
  if (!Number.isSafeInteger(credential.seasonEndMs) || credential.seasonEndMs <= nowMs) {
    return { ok: false, reason: 'season_expired' }
  }
  const maxSeasonDurationMs = expected.maxSeasonDurationMs ?? DEFAULT_MAX_SEASON_DURATION_MS
  if (credential.seasonEndMs - nowMs > maxSeasonDurationMs) {
    return { ok: false, reason: 'season_duration_exceeded' }
  }
  if (credential.capsHash !== hashFacetCaps(credential.caps)) return { ok: false, reason: 'caps_hash_mismatch' }
  if (!verifyRollPoint(credential.rollPoint, expected.trustedRollSignerPublicKeyHex)) {
    return { ok: false, reason: 'invalid_roll_signature' }
  }
  const maxRollAgeMs = expected.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS
  if (!Number.isFinite(credential.rollPoint.atMs) || credential.rollPoint.atMs > nowMs + CLOCK_SKEW_MS) {
    return { ok: false, reason: 'roll_point_in_future' }
  }
  if (nowMs - credential.rollPoint.atMs > maxRollAgeMs) {
    return { ok: false, reason: 'roll_point_stale' }
  }
  if (!provenRecently(credential.validAtMinute, nowMs, maxRollAgeMs)) return { ok: false, reason: 'membership_proof_stale' }
  // A proof under a fresh RollPoint must not backdate `validAtMinute` before that RollPoint to revive an expired timed cohort
  if (credential.validAtMinute < Math.floor((credential.rollPoint.atMs - CLOCK_SKEW_MS) / MINUTE)) {
    return { ok: false, reason: 'membership_proof_stale' }
  }

  const pubBytes = tryHexToBytes(credential.deviceFacetPublicKeyHex)
  if (!pubBytes) return { ok: false, reason: 'malformed_hex' }
  if (bytesToHex(principalIdSync(pubBytes)) !== credential.deviceFacetKeyIdHex) {
    return { ok: false, reason: 'device_key_id_mismatch' }
  }
  const markBytes = tryHexToBytes(credential.markHex)
  if (!markBytes || markBytes.length !== 32) return { ok: false, reason: 'malformed_hex' }
  if (markToUuid(markBytes) !== credential.pseudonymUuid) {
    return { ok: false, reason: 'pseudonym_uuid_mismatch' }
  }
  const seatsRootBytes = tryHexToBytes(credential.rollPoint.seatsRootHex)
  const proofBytes = tryHexToBytes(credential.proofHex)
  if (!seatsRootBytes || seatsRootBytes.length !== 32 || !proofBytes) {
    return { ok: false, reason: 'malformed_hex' }
  }

  const scope = facetScopeHash(expected.rollLogId, expected.place, credential.facetSlot)
  const purpose = facetPurposeHash({
    action: 'bind_device',
    place: expected.place,
    facetSlot: credential.facetSlot,
    devicePublicKeyHash: credential.deviceFacetKeyIdHex,
    capsHash: credential.capsHash,
    seasonEndMs: credential.seasonEndMs,
  })

  // Outside the `try`: a verifier that can't load its module says so, and not that the proof is bad
  const runtime = expected.runtime ?? await loadZkSeat()
  try {
    const verified = await verifySeatProof(
      {
        mode: 'lasting',
        depth: credential.rollPoint.seatsDepth,
        seatsRoot: seatsRootBytes,
        mark: markBytes,
        scope,
        cohortsMask,
        forbiddenCohortsMask,
        validAtMinute: credential.validAtMinute,
        secretBeforeMinute: credential.secretBeforeMinute,
        memberSinceMaxMinute: credential.memberSinceMaxMinute,
        purpose,
      },
      proofBytes,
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
    readonly place: string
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
  const nowMs = expected.nowMs ?? Date.now()
  const audience = expected.audience ?? AUDIENCE_CURRENT_MEMBER
  if (revocation.version !== 1) return { ok: false, reason: 'unsupported_version' }
  if (revocation.place !== expected.place) return { ok: false, reason: 'place_mismatch' }
  if (revocation.audience !== audience) return { ok: false, reason: 'audience_mismatch' }
  let cohortsMask: bigint
  let forbiddenCohortsMask: bigint
  try {
    cohortsMask = audienceCohortMask(audience)
    forbiddenCohortsMask = audienceForbiddenCohortMask(audience)
  } catch {
    return { ok: false, reason: 'unknown_audience' }
  }
  if (revocation.rollPoint.rollLogId !== expected.rollLogId) return { ok: false, reason: 'roll_mismatch' }
  if (expected.minRollEpoch !== undefined && revocation.rollPoint.epoch < expected.minRollEpoch) {
    return { ok: false, reason: 'roll_epoch_too_old' }
  }
  if (!Number.isSafeInteger(revocation.seasonEndMs) || revocation.seasonEndMs <= nowMs) {
    return { ok: false, reason: 'season_expired' }
  }
  const maxSeasonDurationMs = expected.maxSeasonDurationMs ?? DEFAULT_MAX_SEASON_DURATION_MS
  if (revocation.seasonEndMs - nowMs > maxSeasonDurationMs) {
    return { ok: false, reason: 'season_duration_exceeded' }
  }
  if (!verifyRollPoint(revocation.rollPoint, expected.trustedRollSignerPublicKeyHex)) {
    return { ok: false, reason: 'invalid_roll_signature' }
  }
  const maxRollAgeMs = expected.maxRollAgeMs ?? DEFAULT_MAX_ROLL_AGE_MS
  if (!Number.isFinite(revocation.rollPoint.atMs) || revocation.rollPoint.atMs > nowMs + CLOCK_SKEW_MS) {
    return { ok: false, reason: 'roll_point_in_future' }
  }
  if (nowMs - revocation.rollPoint.atMs > maxRollAgeMs) {
    return { ok: false, reason: 'roll_point_stale' }
  }
  if (!provenRecently(revocation.validAtMinute, nowMs, maxRollAgeMs)) return { ok: false, reason: 'membership_proof_stale' }
  if (revocation.validAtMinute < Math.floor((revocation.rollPoint.atMs - CLOCK_SKEW_MS) / MINUTE)) {
    return { ok: false, reason: 'membership_proof_stale' }
  }
  const seatsRootBytes = tryHexToBytes(revocation.rollPoint.seatsRootHex)
  const markBytes = tryHexToBytes(revocation.markHex)
  const proofBytes = tryHexToBytes(revocation.proofHex)
  if (!seatsRootBytes || seatsRootBytes.length !== 32 || !markBytes || markBytes.length !== 32 || !proofBytes) {
    return { ok: false, reason: 'malformed_hex' }
  }
  if (!Number.isInteger(revocation.facetSlot) || revocation.facetSlot < 0) {
    return { ok: false, reason: 'facet_slot_out_of_bounds' }
  }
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
        seatsRoot: seatsRootBytes,
        mark: markBytes,
        scope,
        cohortsMask,
        forbiddenCohortsMask,
        validAtMinute: revocation.validAtMinute,
        secretBeforeMinute: revocation.secretBeforeMinute,
        memberSinceMaxMinute: revocation.memberSinceMaxMinute,
        purpose,
      },
      proofBytes,
      runtime,
    )
    return verified ? { ok: true } : { ok: false, reason: 'invalid_zk_revocation_proof' }
  } catch {
    return { ok: false, reason: 'invalid_zk_revocation_proof' }
  }
}

type SignInVerdict = { readonly ok: true; readonly identity: VerifiedHomeIdentity } | { readonly ok: false; readonly reason: string }

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

/** Whether what came over the wire has the parts that the checks read. A parent is never an agent itself. */
function isWellFormed(assertion: unknown, asParent = false): boolean {
  if (!isRecord(assertion) || typeof assertion['rp'] !== 'string') return false
  switch (assertion['kind']) {
    case 'named': return isRecord(assertion['rollPoint']) && isRecord(assertion['seatProof']) && isFacetCaps(assertion['caps'])
      && (assertion['handle'] === null || typeof assertion['handle'] === 'string')
    case 'zk_pseudonym': return isRecord(assertion['credential'])
    case 'agent': return !asParent && isWellFormed(assertion['parent'], true) && Array.isArray(assertion['chain']) && assertion['chain'].every(link => isRecord(link) && typeof link['agentKeyIdHex'] === 'string' && isFacetCaps(link['caps']))
    default: return false
  }
}

/**
 * Statelessly verify a "Sign in with Home" assertion against a challenge and Namlu's Roll signer key.
 * That a challenge is used once is for the caller to see to: the same assertion verifies until the challenge expires.
 */
export async function verifySignInWithHome(
  challenge: HomeSignInChallenge,
  assertion: HomeSignInAssertion,
  options: VerifySignInOptions = {},
): Promise<SignInVerdict> {
  if (!isWellFormed(assertion)) return { ok: false, reason: 'malformed_assertion' }
  await Promise.all([preloadStateTree(), preloadTreeCheck()])
  return verifyAssertion(challenge, assertion, options, null)
}

async function verifyAssertion(
  challenge: HomeSignInChallenge,
  assertion: HomeSignInAssertion,
  options: VerifySignInOptions,
  forAgentKeyIdHex: string | null,
): Promise<SignInVerdict> {
  const nowMs = options.nowMs ?? Date.now()
  if (!isRecord(challenge) || typeof challenge.rp !== 'string' || !isValidRelyingOrigin(challenge.rp)) {
    return { ok: false, reason: 'invalid_rp' }
  }
  if (options.expectedRp !== undefined && (!isValidRelyingOrigin(options.expectedRp) || challenge.rp !== options.expectedRp)) {
    return { ok: false, reason: 'rp_mismatch' }
  }
  if (!placeMatchesRelyingOrigin(challenge.place, challenge.rp)) {
    return { ok: false, reason: 'place_rp_mismatch' }
  }
  if (!Number.isFinite(challenge.expiresAtMs) || challenge.expiresAtMs <= nowMs) return { ok: false, reason: 'challenge_expired' }
  if (assertion.protocol !== SIGNIN_PROTOCOL) return { ok: false, reason: 'unsupported_protocol' }
  if (assertion.challengeNonce !== challenge.nonce) return { ok: false, reason: 'nonce_mismatch' }
  if (assertion.rp !== challenge.rp) return { ok: false, reason: 'rp_mismatch' }
  const isRevoked = async (kind: SignInKey['kind'], keyIdHex: string, responsibleId: string, markHex: string | null, above: readonly string[]): Promise<boolean> =>
    await options.isKeyRevoked?.({ kind, place: challenge.place, keyIdHex, responsibleId, markHex, endedBy: [...above, keyIdHex] }) === true

  if (assertion.kind === 'named') {
    if (!challenge.allowNamed) return { ok: false, reason: 'named_not_allowed' }
    if (assertion.place !== challenge.place || assertion.audience !== challenge.audience) {
      return { ok: false, reason: 'challenge_mismatch' }
    }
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
      hashFacetCaps(assertion.caps),
      forAgentKeyIdHex,
    )
    if (!verifyBytes(pub, CHALLENGE_SIGN_DOMAIN, payload, sig)) {
      return { ok: false, reason: 'invalid_device_signature' }
    }
    if (await isRevoked('device', assertion.deviceKeyIdHex, assertion.accountId, null, [])) return { ok: false, reason: 'facet_device_revoked' }
    return {
      ok: true,
      identity: {
        rp: challenge.rp,
        authMode: 'chronolog_named',
        actorKind: 'human',
        subjectId: assertion.accountId,
        responsibleId: assertion.accountId,
        responsibleAuthMode: 'chronolog_named',
        handle: handleAttested ? assertion.handle : null,
        handleAttested,
        displayLabel: handleAttested && assertion.handle ? `@${assertion.handle}` : null,
        seat: assertion.seatProof.seat,
        markHex: null,
        facetSlot: null,
        deviceKeyIdHex: assertion.deviceKeyIdHex,
        agentKeyIdHex: null,
        spawnDepth: 0,
        caps: assertion.caps,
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
      cred.capsHash,
      forAgentKeyIdHex,
    )
    const devicePub = tryHexToBytes(cred.deviceFacetPublicKeyHex)
    const sig = tryHexToBytes(assertion.signatureHex)
    if (!devicePub || !sig) return { ok: false, reason: 'malformed_hex' }
    if (!verifyBytes(devicePub, CHALLENGE_SIGN_DOMAIN, payload, sig)) {
      return { ok: false, reason: 'invalid_device_signature' }
    }
    if (await isRevoked('device', cred.deviceFacetKeyIdHex, cred.pseudonymUuid, cred.markHex, [])) return { ok: false, reason: 'facet_device_revoked' }

    return {
      ok: true,
      identity: {
        rp: challenge.rp,
        authMode: 'chronolog_zk_pseudonym',
        actorKind: 'human',
        subjectId: cred.pseudonymUuid,
        responsibleId: cred.pseudonymUuid,
        responsibleAuthMode: 'chronolog_zk_pseudonym',
        handle: null,
        displayLabel: assertion.displayLabel ?? `anon_${cred.markHex.slice(0, 8)}`,
        seat: null,
        markHex: cred.markHex,
        facetSlot: cred.facetSlot,
        deviceKeyIdHex: cred.deviceFacetKeyIdHex,
        agentKeyIdHex: null,
        spawnDepth: 0,
        caps: cred.caps,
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

  // Agent facet assertion: verify parent credential + monotonically attenuated delegation chain + live agent signature
  if (assertion.chain.length === 0 || assertion.chain.length > MAX_AGENT_DEPTH) {
    return { ok: false, reason: 'invalid_agent_chain_length' }
  }
  const parentVerified = await verifyAssertion(challenge, assertion.parent, options, assertion.chain[0]!.agentKeyIdHex)
  if (!parentVerified.ok) return { ok: false, reason: `parent_${parentVerified.reason}` }

  const parentId = parentVerified.identity
  let expectedIssuerKeyId = parentId.deviceKeyIdHex
  let currentCaps = parentId.caps
  let expectedDepth = 0
  let minValidUntilMs = parentId.membershipValidUntilMs
  const above = [parentId.deviceKeyIdHex]
  const maxDelegationMs = challenge.maxAgentDelegationMs ?? DEFAULT_MAX_AGENT_DELEGATION_MS

  for (const link of assertion.chain) {
    if (!currentCaps.actFor) return { ok: false, reason: 'agent_delegation_not_permitted' }
    if (link.place !== challenge.place) return { ok: false, reason: 'agent_delegation_place_mismatch' }
    if (link.depth !== expectedDepth) return { ok: false, reason: 'agent_delegation_depth_mismatch' }
    if (expectedDepth === 0 && link.parentKind !== 'human_facet') return { ok: false, reason: 'agent_root_must_be_human' }
    if (expectedDepth > 0 && link.parentKind !== 'agent') return { ok: false, reason: 'agent_child_parent_kind_mismatch' }
    if (link.issuerKeyIdHex !== expectedIssuerKeyId) return { ok: false, reason: 'agent_chain_broken' }
    if (!verifyFacetAgentDelegationLink(link, nowMs)) return { ok: false, reason: 'agent_delegation_invalid' }
    if (link.expiresAtMs - link.issuedAtMs > maxDelegationMs) return { ok: false, reason: 'agent_delegation_too_long' }
    if (!facetCapsAttenuate(currentCaps, link.caps)) return { ok: false, reason: 'agent_caps_escalation' }
    if (await isRevoked('agent', link.agentKeyIdHex, parentId.responsibleId, parentId.markHex, above)) return { ok: false, reason: 'agent_revoked' }
    above.push(link.agentKeyIdHex)
    expectedIssuerKeyId = link.agentKeyIdHex
    currentCaps = link.caps
    minValidUntilMs = Math.min(minValidUntilMs, link.expiresAtMs)
    expectedDepth += 1
  }

  const lastLink = assertion.chain[assertion.chain.length - 1]!
  const agentPub = tryHexToBytes(assertion.agentPublicKeyHex)
  const agentSig = tryHexToBytes(assertion.signatureHex)
  const agentKeyIdBytes = tryHexToBytes(assertion.agentKeyIdHex)
  if (!agentPub || !agentSig || !agentKeyIdBytes || agentKeyIdBytes.length !== 32) {
    return { ok: false, reason: 'malformed_hex' }
  }
  if (bytesToHex(principalIdSync(agentPub)) !== assertion.agentKeyIdHex || assertion.agentKeyIdHex !== lastLink.agentKeyIdHex) {
    return { ok: false, reason: 'agent_key_mismatch' }
  }
  const agentPayload = agentChallengeBytes(
    challenge.rp,
    challenge.place,
    challenge.audience,
    challenge.nonce,
    assertion.agentKeyIdHex,
    lastLink.signatureHex,
  )
  if (!verifyBytes(agentPub, CHALLENGE_SIGN_DOMAIN, agentPayload, agentSig)) {
    return { ok: false, reason: 'invalid_agent_signature' }
  }

  return {
    ok: true,
    identity: {
      rp: challenge.rp,
      authMode: 'chronolog_agent',
      actorKind: 'agent',
      subjectId: markToUuid(agentKeyIdBytes),
      responsibleId: parentId.subjectId,
      responsibleAuthMode: parentId.responsibleAuthMode,
      handle: null,
      displayLabel: lastLink.label,
      seat: parentId.seat,
      markHex: parentId.markHex,
      facetSlot: parentId.facetSlot,
      deviceKeyIdHex: parentId.deviceKeyIdHex,
      agentKeyIdHex: assertion.agentKeyIdHex,
      spawnDepth: assertion.chain.length - 1,
      caps: currentCaps,
      membershipValidUntilMs: minValidUntilMs,
      rollEpoch: parentId.rollEpoch,
      rollRootHex: parentId.rollRootHex,
    },
  }
}
