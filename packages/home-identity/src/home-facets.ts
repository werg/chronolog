/**
 * Home Faceted Identity & Device Delegation Matrix.
 *
 * Centralizes physical device keys in the user's Chronolog Home while disaggregating
 * pseudonyms into keyless ZK Facets:
 *   - One physical device = one master seed -> enrolled once, managed once, revoked once.
 *   - One pseudonym = one deterministic 32-byte ZK Mark `M` (NOT a keypair!).
 *   - Multiple devices can jointly control the same pseudonym `M`, each using its own
 *     unlinkable derived ML-DSA-65 key `pk_{device, facet, place, season}` and its own
 *     per-(device, facet) capability limits (`FacetCaps`).
 *   - Standing `'prover'` devices hold `(s_changing, s_lasting)` and generate Plonky3 STARK proofs
 *     directly. Restricted `'delegated'` devices NEVER see `s_lasting` — instead, a prover device
 *     mints seasonal ZK Facet Delegation Proofs binding `(M, pk_{device, facet}, caps, seasonEnd)`
 *     and seals them via ML-KEM-768 HPKE exclusively to that device!
 */
import { bytesToHex, concatBytes, encodeCanonicalCbor, hexToBytes, principalIdSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { memberChanging, memberLasting, memberTag } from '@chronolog/crypto'
import {
  facetPurposeHash,
  facetScopeHash,
  markToUuid,
  MINUTE,
  NOT_ASKED,
  proveSeat,
  type SeatsListWitness,
  type ZkSeatRuntime,
} from '@chronolog/zk-seat'
import type { UnnamedSeat } from '@chronolog/authority/seats'
import {
  deriveFacetDeviceKey,
  openForDevice,
  sealForDevice,
  signBytes,
  verifyBytes,
  type DeviceIdentity,
  type MlDsaKeyPair,
  type SealedEnvelope,
} from './device-keys.js'
import {
  AUDIENCE_CURRENT_MEMBER,
  audienceCohortMask,
  audienceForbiddenCohortMask,
  openZkSeatWitnessFromPublicSeats,
  type PublicSeatsBundle,
  type RollPoint,
} from './membership-roll.js'

export type FacetKind = 'named' | 'zk_pseudonym'
export type DeviceFacetRole = 'prover' | 'delegated'

export interface FacetCaps {
  readonly read: boolean
  readonly write: boolean
  readonly share: boolean
  readonly actFor: boolean
  readonly cas: boolean
  readonly push: boolean
  readonly spendPerPaymentKu?: number
  readonly spendPerDayKu?: number
  readonly allowedTables?: readonly string[]
}

export const FULL_FACET_CAPS: FacetCaps = {
  read: true,
  write: true,
  share: true,
  actFor: true,
  cas: true,
  push: true,
}

export const READ_ONLY_FACET_CAPS: FacetCaps = {
  read: true,
  write: false,
  share: false,
  actFor: false,
  cas: false,
  push: false,
}

const FACET_RIGHTS = ['read', 'write', 'share', 'actFor', 'cas', 'push'] as const

/** Whether caps that somebody else sent are caps: a limit that isn't a whole number compares as no limit at all. */
export function isFacetCaps(value: unknown): value is FacetCaps {
  if (typeof value !== 'object' || value === null) return false
  const caps = value as Record<string, unknown>
  const limit = (n: unknown): boolean => n === undefined || (Number.isSafeInteger(n) && (n as number) >= 0)
  const tables = caps['allowedTables']
  return FACET_RIGHTS.every(right => typeof caps[right] === 'boolean')
    && limit(caps['spendPerPaymentKu']) && limit(caps['spendPerDayKu'])
    && (tables === undefined || (Array.isArray(tables) && tables.every(table => typeof table === 'string')))
}

/** Canonical digest of a FacetCaps object (bound into ZK purpose hash & agent delegations). */
export function hashFacetCaps(caps: FacetCaps): string {
  return bytesToHex(
    sha256Sync(
      concatBytes(
        utf8('chronolog/facet-caps/v1:'),
        encodeCanonicalCbor([
          caps.read,
          caps.write,
          caps.share,
          caps.actFor,
          caps.cas,
          caps.push,
          caps.spendPerPaymentKu !== undefined ? BigInt(caps.spendPerPaymentKu) : null,
          caps.spendPerDayKu !== undefined ? BigInt(caps.spendPerDayKu) : null,
          caps.allowedTables ? [...caps.allowedTables].sort() : null,
        ]),
      ),
    ),
  )
}

/** Check monotonic attenuation: child capabilities must be <= parent capabilities. */
export function facetCapsAttenuate(parent: FacetCaps, child: FacetCaps): boolean {
  if (FACET_RIGHTS.some(right => child[right] && !parent[right])) return false
  if (parent.spendPerPaymentKu !== undefined) {
    if (child.spendPerPaymentKu === undefined || child.spendPerPaymentKu > parent.spendPerPaymentKu) return false
  }
  if (parent.spendPerDayKu !== undefined) {
    if (child.spendPerDayKu === undefined || child.spendPerDayKu > parent.spendPerDayKu) return false
  }
  if (parent.allowedTables !== undefined) {
    if (child.allowedTables === undefined) return false
    const allowed = new Set(parent.allowedTables)
    if (!child.allowedTables.every(t => allowed.has(t))) return false
  }
  return true
}

export interface HomeDeviceRecord {
  readonly deviceId: string
  readonly label: string
  readonly homePublicKeyHex: string
  readonly homeKeyIdHex: string
  readonly wrapPublicKeyHex: string
  readonly standing: boolean
  readonly addedAtMs: number
  readonly revokedAtMs?: number
}

export interface HomeFacetRecord {
  readonly facetId: string
  readonly label: string
  readonly kind: FacetKind
  /** Sybil-bounded slot index `i in [0, N)` for `zk_pseudonym` facets (0 for `named`). */
  readonly slot: number
  /** Random 32-byte salt isolating derived per-facet device keys. */
  readonly saltHex: string
  readonly defaultCaps: FacetCaps
  readonly createdAtMs: number
}

export interface DeviceFacetGrantRecord {
  readonly deviceId: string
  readonly facetId: string
  readonly role: DeviceFacetRole
  readonly caps: FacetCaps
  readonly grantedAtMs: number
  readonly expiresAtMs?: number
  readonly revokedAtMs?: number
}

/**
 * Seasonal ZK Facet Credential: proves that a valid, current member controls `markHex`
 * in `place` (slot `facetSlot`) and binds `deviceFacetPublicKeyHex` + `caps` until `seasonEndMs`.
 *
 * Can be produced directly by a `'prover'` device for itself, OR minted by a `'prover'` device
 * and sealed via ML-KEM-768 HPKE to a `'delegated'` device (which NEVER sees `s_lasting`).
 */
export interface ZkFacetCredential {
  readonly version: 1
  readonly rollPoint: RollPoint
  readonly audience: string
  readonly place: string
  readonly facetSlot: number
  readonly season: string
  readonly seasonEndMs: number
  readonly markHex: string
  readonly pseudonymUuid: string
  readonly deviceFacetPublicKeyHex: string
  readonly deviceFacetKeyIdHex: string
  readonly caps: FacetCaps
  readonly capsHash: string
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly proofHex: string
}

/** What a prover seals into Home's per-facet box for a restricted `'delegated'` device. */
export interface DelegatedFacetBundle {
  readonly facetId: string
  readonly facetSaltHex: string
  readonly credential: ZkFacetCredential
}

/**
 * Anonymous mid-season per-device revocation proof for a ZK pseudonym `markHex`.
 * Generated under a NEW Roll root after `s_changing` has been rotated so the stolen device
 * cannot forge revocations or renew credentials, while surviving devices continue under `markHex`.
 * The target may be an agent's key too: so a person ends an agent whose device is lost.
 */
export interface ZkDeviceRevocationProof {
  readonly version: 1
  readonly rollPoint: RollPoint
  readonly audience: string
  readonly place: string
  readonly facetSlot: number
  readonly seasonEndMs: number
  readonly markHex: string
  readonly targetDeviceKeyIdHex: string
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly proofHex: string
}

const AGENT_DELEGATION_DOMAIN = 'chronolog/facet-agent-delegation/v1:'
const KEY_REVOCATION_DOMAIN = 'chronolog/facet-key-revocation/v1:'
/** How far another device's clock may be ahead. */
export const CLOCK_SKEW_MS = 5 * MINUTE

/** Signed delegation from a facet device (or parent agent) to an agent's ML-DSA-65 key. */
export interface SignedFacetAgentDelegation {
  readonly version: 1
  readonly place: string
  readonly parentKind: 'human_facet' | 'agent'
  readonly issuerPublicKeyHex: string
  readonly issuerKeyIdHex: string
  readonly agentPublicKeyHex: string
  readonly agentKeyIdHex: string
  readonly label: string
  readonly depth: number
  readonly caps: FacetCaps
  readonly capsHash: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly signatureHex: string
}

function agentDelegationBytes(d: Omit<SignedFacetAgentDelegation, 'signatureHex'>): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(d.version),
    d.place,
    d.parentKind,
    d.issuerPublicKeyHex,
    d.issuerKeyIdHex,
    d.agentPublicKeyHex,
    d.agentKeyIdHex,
    d.label,
    BigInt(d.depth),
    d.capsHash,
    BigInt(d.issuedAtMs),
    BigInt(d.expiresAtMs),
  ])
}

/** Sign a facet-scoped agent delegation (depth 0 from human facet device, or depth + 1 from parent agent). */
export function signFacetAgentDelegation(params: {
  readonly issuerKey: MlDsaKeyPair
  readonly parentKind: 'human_facet' | 'agent'
  readonly place: string
  readonly agentPublicKey: Uint8Array
  readonly agentKeyIdHex: string
  readonly label: string
  readonly depth: number
  readonly caps: FacetCaps
  readonly issuedAtMs?: number
  readonly expiresAtMs: number
}): SignedFacetAgentDelegation {
  const issuedAtMs = params.issuedAtMs ?? Date.now()
  if (!Number.isSafeInteger(issuedAtMs) || !Number.isSafeInteger(params.expiresAtMs) || params.expiresAtMs <= issuedAtMs) {
    throw new Error('HOME_DELEGATE: an agent delegation ends after it was issued')
  }
  const unsigned: Omit<SignedFacetAgentDelegation, 'signatureHex'> = {
    version: 1,
    place: params.place,
    parentKind: params.parentKind,
    issuerPublicKeyHex: bytesToHex(params.issuerKey.publicKey),
    issuerKeyIdHex: params.issuerKey.keyIdHex,
    agentPublicKeyHex: bytesToHex(params.agentPublicKey),
    agentKeyIdHex: params.agentKeyIdHex,
    label: params.label,
    depth: params.depth,
    caps: params.caps,
    capsHash: hashFacetCaps(params.caps),
    issuedAtMs,
    expiresAtMs: params.expiresAtMs,
  }
  const sig = signBytes(params.issuerKey, AGENT_DELEGATION_DOMAIN, agentDelegationBytes(unsigned))
  return { ...unsigned, signatureHex: bytesToHex(sig) }
}

/** Verify a single signed facet agent delegation link. How long it may last from `issuedAtMs` on is for the place to say (`maxAgentDelegationMs`). */
export function verifyFacetAgentDelegationLink(d: SignedFacetAgentDelegation, nowMs: number): boolean {
  if (d.version !== 1 || !isFacetCaps(d.caps)) return false
  if (!Number.isSafeInteger(d.expiresAtMs) || d.expiresAtMs <= nowMs) return false
  // One dated ahead would outlast the longest time that a place allows
  if (!Number.isSafeInteger(d.issuedAtMs) || d.issuedAtMs > nowMs + CLOCK_SKEW_MS) return false
  if (d.capsHash !== hashFacetCaps(d.caps)) return false
  try {
    const issuerPub = hexToBytes(d.issuerPublicKeyHex)
    if (bytesToHex(principalIdSync(issuerPub)) !== d.issuerKeyIdHex) return false
    const agentPub = hexToBytes(d.agentPublicKeyHex)
    if (bytesToHex(principalIdSync(agentPub)) !== d.agentKeyIdHex) return false
    const sig = hexToBytes(d.signatureHex)
    const { signatureHex: _, ...unsigned } = d
    return verifyBytes(issuerPub, AGENT_DELEGATION_DOMAIN, agentDelegationBytes(unsigned), sig)
  } catch {
    return false
  }
}

/**
 * Ends a key in `place` for good: that of an agent, before its delegation ends, or that of a device. It counts where one of the keys in `SignInKey.endedBy`
 * signed it, so whoever is handed one can keep it without knowing whose key it is about.
 */
export interface SignedFacetKeyRevocation {
  readonly version: 1
  readonly place: string
  readonly issuerPublicKeyHex: string
  readonly issuerKeyIdHex: string
  readonly targetKeyIdHex: string
  readonly revokedAtMs: number
  readonly signatureHex: string
}

function keyRevocationBytes(r: Omit<SignedFacetKeyRevocation, 'signatureHex'>): Uint8Array {
  return encodeCanonicalCbor([BigInt(r.version), r.place, r.issuerPublicKeyHex, r.issuerKeyIdHex, r.targetKeyIdHex, BigInt(r.revokedAtMs)])
}

/** End a key that `issuerKey` delegated to, directly or through other agents, or `issuerKey` itself. */
export function signFacetKeyRevocation(params: {
  readonly issuerKey: MlDsaKeyPair
  readonly place: string
  readonly targetKeyIdHex: string
  readonly revokedAtMs?: number
}): SignedFacetKeyRevocation {
  const unsigned: Omit<SignedFacetKeyRevocation, 'signatureHex'> = {
    version: 1,
    place: params.place,
    issuerPublicKeyHex: bytesToHex(params.issuerKey.publicKey),
    issuerKeyIdHex: params.issuerKey.keyIdHex,
    targetKeyIdHex: params.targetKeyIdHex,
    revokedAtMs: params.revokedAtMs ?? Date.now(),
  }
  return { ...unsigned, signatureHex: bytesToHex(signBytes(params.issuerKey, KEY_REVOCATION_DOMAIN, keyRevocationBytes(unsigned))) }
}

/** Whether `issuerKeyIdHex` signed this for `place`. Whether that key may end the target is what `SignInKey.endedBy` says when the target signs in. */
export function verifyFacetKeyRevocation(r: SignedFacetKeyRevocation, place: string): boolean {
  if (typeof r !== 'object' || r === null || r.version !== 1 || r.place !== place) return false
  try {
    const issuerPub = hexToBytes(r.issuerPublicKeyHex)
    if (bytesToHex(principalIdSync(issuerPub)) !== r.issuerKeyIdHex || hexToBytes(r.targetKeyIdHex).length !== 32) return false
    const { signatureHex, ...unsigned } = r
    return verifyBytes(issuerPub, KEY_REVOCATION_DOMAIN, keyRevocationBytes(unsigned), hexToBytes(signatureHex))
  } catch {
    return false
  }
}

/** Where a prover has its seat's place in the Roll from: everybody's bundle, checked against the Roll's signer, or a witness it already has. */
export interface SeatWitnessSource {
  readonly publicSeatsBundle?: PublicSeatsBundle
  readonly trustedRollSignerPublicKeyHex?: string
  readonly rollPoint?: RollPoint
  readonly unnamed?: UnnamedSeat
  readonly listWitness?: SeatsListWitness
}

function seatWitness(source: SeatWitnessSource, seat: number): { readonly point: RollPoint; readonly unnamed: UnnamedSeat; readonly listWitness: SeatsListWitness } {
  if (source.publicSeatsBundle) {
    if (!source.trustedRollSignerPublicKeyHex) throw new Error('HOME_PROVE: trustedRollSignerPublicKeyHex is required when using publicSeatsBundle')
    return openZkSeatWitnessFromPublicSeats(source.publicSeatsBundle, seat, source.trustedRollSignerPublicKeyHex)
  }
  const { rollPoint: point, unnamed, listWitness } = source
  if (!point || !unnamed || !listWitness) throw new Error('HOME_PROVE: either publicSeatsBundle or (rollPoint, unnamed, listWitness) is required')
  return { point, unnamed, listWitness }
}

export interface RollSecrets {
  readonly seat: number
  readonly changingSecret: Uint8Array
  readonly lastingSecret: Uint8Array
}

/**
 * Vault-only secret state kept strictly inside Home's encrypted `vault` group + guardian recovery.
 * Daily-driver `'delegated'` devices NEVER receive or decrypt `HomeVaultState`!
 */
export interface HomeVaultState {
  readonly version: 1
  readonly rollLogId: string
  readonly seat: number
  readonly changingSecretHex: string
  readonly lastingSecretHex: string
  readonly rotatedAtMs: number
  readonly lastingGeneration: number
}

export type DeviceSecurityTier = 'vault_prover' | 'daily_delegated' | 'revoked'

/** Serialize raw RollSecrets into a vault-group-storable HomeVaultState. */
export function exportHomeVaultState(
  rollLogId: string,
  secrets: RollSecrets,
  opts?: { readonly rotatedAtMs?: number; readonly lastingGeneration?: number },
): HomeVaultState {
  return {
    version: 1,
    rollLogId,
    seat: secrets.seat,
    changingSecretHex: bytesToHex(secrets.changingSecret),
    lastingSecretHex: bytesToHex(secrets.lastingSecret),
    rotatedAtMs: opts?.rotatedAtMs ?? Date.now(),
    lastingGeneration: opts?.lastingGeneration ?? 1,
  }
}

/** Reconstruct raw RollSecrets from a decrypted HomeVaultState (vault/prover devices only). */
export function importHomeVaultState(vault: HomeVaultState): RollSecrets {
  if (vault.version !== 1) throw new Error('HOME_VAULT: unsupported vault state version')
  return {
    seat: vault.seat,
    changingSecret: hexToBytes(vault.changingSecretHex),
    lastingSecret: hexToBytes(vault.lastingSecretHex),
  }
}

/**
 * Rotate ONLY `s_changing` (daily device lost/stolen).
 * Preserves `s_lasting` so all deterministic ZK pseudonym marks `M` continue seamlessly!
 */
export function rotateVaultChangingSecret(vault: HomeVaultState, atMs = Date.now()): {
  readonly vault: HomeVaultState
  readonly secrets: RollSecrets
  readonly newChangingDigest: Uint8Array
} {
  const nextChanging = globalThis.crypto.getRandomValues(new Uint8Array(32))
  const nextVault: HomeVaultState = {
    ...vault,
    changingSecretHex: bytesToHex(nextChanging),
    rotatedAtMs: atMs,
  }
  return {
    vault: nextVault,
    secrets: importHomeVaultState(nextVault),
    newChangingDigest: memberChanging(nextChanging),
  }
}

/**
 * Emergency vault rotation: rotate BOTH `s_changing` AND `s_lasting` (prover/vault device compromised).
 * Retires compromised `s_lasting` linkability; increments `lastingGeneration` and yields new marks `M'`.
 */
export function rotateVaultLastingSecret(vault: HomeVaultState, atMs = Date.now()): {
  readonly vault: HomeVaultState
  readonly secrets: RollSecrets
  readonly newChangingDigest: Uint8Array
  readonly newLastingDigest: Uint8Array
} {
  const nextChanging = globalThis.crypto.getRandomValues(new Uint8Array(32))
  const nextLasting = globalThis.crypto.getRandomValues(new Uint8Array(32))
  const nextVault: HomeVaultState = {
    ...vault,
    changingSecretHex: bytesToHex(nextChanging),
    lastingSecretHex: bytesToHex(nextLasting),
    rotatedAtMs: atMs,
    lastingGeneration: vault.lastingGeneration + 1,
  }
  return {
    vault: nextVault,
    secrets: importHomeVaultState(nextVault),
    newChangingDigest: memberChanging(nextChanging),
    newLastingDigest: memberLasting(nextLasting),
  }
}

export interface HomeIdentityState {
  readonly homeLogId: string
  readonly accountId: string
  readonly rollLogId: string
  readonly seat: number
  readonly handle: string | null
  readonly devices: HomeDeviceRecord[]
  readonly facets: HomeFacetRecord[]
  readonly grants: DeviceFacetGrantRecord[]
  readonly sealedDelegations: Record<string, SealedEnvelope> // key = `${deviceId}:${facetId}:${place}:${season}`
}

/**
 * In-memory / persistable Home Identity Controller.
 *
 * Represents the user's Chronolog Home authority over devices, facets, and device×facet delegations.
 */
export class HomeIdentity {
  readonly homeLogId: string
  readonly accountId: string
  readonly rollLogId: string
  readonly seat: number
  #handle: string | null
  #devices: HomeDeviceRecord[]
  #facets: HomeFacetRecord[]
  #grants: DeviceFacetGrantRecord[]
  #sealedDelegations: Map<string, SealedEnvelope>

  constructor(state: HomeIdentityState) {
    this.homeLogId = state.homeLogId
    this.accountId = state.accountId
    this.rollLogId = state.rollLogId
    this.seat = state.seat
    this.#handle = state.handle
    this.#devices = state.devices.map(d => ({ ...d }))
    this.#facets = state.facets.map(f => ({ ...f }))
    this.#grants = state.grants.map(g => ({ ...g }))
    this.#sealedDelegations = new Map(Object.entries(state.sealedDelegations))
  }

  static create(params: {
    readonly homeLogId: string
    readonly accountId: string
    readonly rollLogId: string
    readonly seat: number
    readonly handle?: string | null
    readonly primaryDevice: DeviceIdentity
    readonly atMs?: number
  }): { readonly home: HomeIdentity; readonly secrets: RollSecrets; readonly changingDigest: Uint8Array; readonly lastingDigest: Uint8Array } {
    const nowMs = params.atMs ?? Date.now()
    const changingSecret = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const lastingSecret = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const namedSalt = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const home = new HomeIdentity({
      homeLogId: params.homeLogId,
      accountId: params.accountId,
      rollLogId: params.rollLogId,
      seat: params.seat,
      handle: params.handle ?? null,
      devices: [{
        deviceId: params.primaryDevice.deviceId,
        label: params.primaryDevice.label,
        homePublicKeyHex: bytesToHex(params.primaryDevice.homeSigning.publicKey),
        homeKeyIdHex: params.primaryDevice.homeSigning.keyIdHex,
        wrapPublicKeyHex: params.primaryDevice.wrapPublicKeyHex,
        standing: true,
        addedAtMs: nowMs,
      }],
      facets: [{
        facetId: 'named',
        label: params.handle ? `@${params.handle}` : 'Named identity',
        kind: 'named',
        slot: 0,
        saltHex: bytesToHex(namedSalt),
        defaultCaps: FULL_FACET_CAPS,
        createdAtMs: nowMs,
      }],
      grants: [{
        deviceId: params.primaryDevice.deviceId,
        facetId: 'named',
        role: 'prover',
        caps: FULL_FACET_CAPS,
        grantedAtMs: nowMs,
      }],
      sealedDelegations: {},
    })
    return {
      home,
      secrets: { seat: params.seat, changingSecret, lastingSecret },
      changingDigest: memberChanging(changingSecret),
      lastingDigest: memberLasting(lastingSecret),
    }
  }

  get handle(): string | null { return this.#handle }
  setHandle(handle: string | null): void { this.#handle = handle }
  listDevices(): readonly HomeDeviceRecord[] { return this.#devices }
  listFacets(): readonly HomeFacetRecord[] { return this.#facets }
  listGrants(): readonly DeviceFacetGrantRecord[] { return this.#grants }

  exportState(): HomeIdentityState {
    return {
      homeLogId: this.homeLogId,
      accountId: this.accountId,
      rollLogId: this.rollLogId,
      seat: this.seat,
      handle: this.#handle,
      devices: this.#devices.map(d => ({ ...d })),
      facets: this.#facets.map(f => ({ ...f })),
      grants: this.#grants.map(g => ({ ...g })),
      sealedDelegations: Object.fromEntries(this.#sealedDelegations.entries()),
    }
  }

  /** Register a physical device once in Home (re-activating replaces a prior revoked record). */
  addDevice(device: DeviceIdentity, standing = false, atMs = Date.now()): HomeDeviceRecord {
    const existingIndex = this.#devices.findIndex(d => d.deviceId === device.deviceId)
    if (existingIndex >= 0 && !this.#devices[existingIndex]!.revokedAtMs) return this.#devices[existingIndex]!
    const rec: HomeDeviceRecord = {
      deviceId: device.deviceId,
      label: device.label,
      homePublicKeyHex: bytesToHex(device.homeSigning.publicKey),
      homeKeyIdHex: device.homeSigning.keyIdHex,
      wrapPublicKeyHex: device.wrapPublicKeyHex,
      standing,
      addedAtMs: atMs,
    }
    if (existingIndex >= 0) this.#devices[existingIndex] = rec
    else this.#devices.push(rec)
    return rec
  }

  /** Revoke a device across Home and all its facet grants. */
  revokeDevice(deviceId: string, atMs = Date.now()): void {
    this.#devices = this.#devices.map(d => (d.deviceId === deviceId ? { ...d, revokedAtMs: atMs } : d))
    this.#grants = this.#grants.map(g => (g.deviceId === deviceId && !g.revokedAtMs ? { ...g, revokedAtMs: atMs } : g))
    for (const key of [...this.#sealedDelegations.keys()]) {
      if (key.startsWith(`${deviceId}:`)) this.#sealedDelegations.delete(key)
    }
  }

  /** Declare a keyless ZK pseudonym facet (no keypair is created — only a facet policy & salt). */
  createZkPseudonymFacet(params: {
    readonly facetId: string
    readonly label: string
    readonly slot?: number
    readonly defaultCaps?: FacetCaps
    readonly atMs?: number
  }): HomeFacetRecord {
    if (this.#facets.some(f => f.facetId === params.facetId)) {
      throw new Error(`HOME_FACET: facet ${params.facetId} already exists`)
    }
    const slot = params.slot ?? 0
    if (!Number.isInteger(slot) || slot < 0) throw new Error('HOME_FACET: slot must be >= 0')
    const rec: HomeFacetRecord = {
      facetId: params.facetId,
      label: params.label,
      kind: 'zk_pseudonym',
      slot,
      saltHex: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      defaultCaps: params.defaultCaps ?? FULL_FACET_CAPS,
      createdAtMs: params.atMs ?? Date.now(),
    }
    this.#facets.push(rec)
    return rec
  }

  /** Grant a device access to a facet (multiple devices can jointly control the same pseudonym facet). */
  grantDeviceFacet(params: {
    readonly deviceId: string
    readonly facetId: string
    readonly role: DeviceFacetRole
    readonly caps?: FacetCaps
    readonly expiresAtMs?: number
    readonly atMs?: number
  }): DeviceFacetGrantRecord {
    const dev = this.#devices.find(d => d.deviceId === params.deviceId && !d.revokedAtMs)
    if (!dev) throw new Error(`HOME_GRANT: unknown or revoked device ${params.deviceId}`)
    if (params.role === 'prover' && !dev.standing) {
      throw new Error(`HOME_GRANT: non-standing device ${params.deviceId} cannot be granted prover role`)
    }
    const facet = this.#facets.find(f => f.facetId === params.facetId)
    if (!facet) throw new Error(`HOME_GRANT: unknown facet ${params.facetId}`)
    const caps = params.caps ?? facet.defaultCaps
    const grant: DeviceFacetGrantRecord = {
      deviceId: params.deviceId,
      facetId: params.facetId,
      role: params.role,
      caps,
      grantedAtMs: params.atMs ?? Date.now(),
      ...(params.expiresAtMs !== undefined ? { expiresAtMs: params.expiresAtMs } : {}),
    }
    // Replace any active grant for the same (device, facet)
    this.#grants = this.#grants.filter(g => !(g.deviceId === params.deviceId && g.facetId === params.facetId && !g.revokedAtMs))
    this.#grants.push(grant)
    return grant
  }

  getActiveGrant(deviceId: string, facetId: string, nowMs = Date.now()): DeviceFacetGrantRecord | undefined {
    const dev = this.#devices.find(d => d.deviceId === deviceId && !d.revokedAtMs)
    if (!dev) return undefined
    return this.#grants.find(
      g => g.deviceId === deviceId && g.facetId === facetId && !g.revokedAtMs && (g.expiresAtMs === undefined || g.expiresAtMs > nowMs),
    )
  }

  getFacet(facetId: string): HomeFacetRecord | undefined {
    return this.#facets.find(f => f.facetId === facetId)
  }

  /** Classify a device's trust boundary in the Faceted Device Delegation Matrix. */
  deviceSecurityTier(deviceId: string): DeviceSecurityTier {
    const dev = this.#devices.find(d => d.deviceId === deviceId)
    if (!dev || dev.revokedAtMs) return 'revoked'
    return dev.standing ? 'vault_prover' : 'daily_delegated'
  }

  /** Whether a device is permitted to hold `s_lasting` and prove directly for `facetId`. */
  canDeviceProveDirectly(deviceId: string, facetId: string, nowMs = Date.now()): boolean {
    if (this.deviceSecurityTier(deviceId) !== 'vault_prover') return false
    const grant = this.getActiveGrant(deviceId, facetId, nowMs)
    return grant?.role === 'prover'
  }

  /** List all active facets a device is allowed to sign in with, plus its role and caps. */
  listAuthorizedFacetsForDevice(deviceId: string, nowMs = Date.now()): Array<{
    readonly facet: HomeFacetRecord
    readonly grant: DeviceFacetGrantRecord
    readonly securityTier: DeviceSecurityTier
  }> {
    const tier = this.deviceSecurityTier(deviceId)
    if (tier === 'revoked') return []
    const out: Array<{ readonly facet: HomeFacetRecord; readonly grant: DeviceFacetGrantRecord; readonly securityTier: DeviceSecurityTier }> = []
    for (const facet of this.#facets) {
      const grant = this.getActiveGrant(deviceId, facet.facetId, nowMs)
      if (grant) out.push({ facet, grant, securityTier: tier })
    }
    return out
  }

  /** Compute the deterministic ZK pseudonym mark & UUIDv8 for a facet in a given place (prover-only). */
  computeFacetMark(facetId: string, place: string, secrets: RollSecrets): { readonly mark: Uint8Array; readonly markHex: string; readonly pseudonymUuid: string } {
    const facet = this.getFacet(facetId)
    if (!facet || facet.kind !== 'zk_pseudonym') throw new Error(`HOME_FACET: ${facetId} is not a zk_pseudonym facet`)
    const scope = facetScopeHash(this.rollLogId, place, facet.slot)
    const mark = memberTag(secrets.lastingSecret, scope, secrets.seat)
    return { mark, markHex: bytesToHex(mark), pseudonymUuid: markToUuid(mark) }
  }

  /**
   * Mint a seasonal ZK Facet Credential for ANY authorized device (either self as `'prover'`
   * or a restricted `'delegated'` device via its derived `deviceFacetPublicKey`).
   * Supports zero-leak local witness derivation directly from a verified `publicSeatsBundle`!
   */
  async mintZkFacetCredential(params: {
    readonly facetId: string
    readonly targetDevice: { readonly deviceId: string; readonly facetKeyPair: Pick<MlDsaKeyPair, 'publicKey' | 'keyIdHex'> }
    readonly place: string
    readonly season: string
    readonly seasonEndMs: number
    readonly audience?: string
    readonly secrets: RollSecrets
    readonly validAtMs?: number
    readonly secretBeforeMinute?: number
    readonly memberSinceMaxMinute?: number
    readonly runtime?: ZkSeatRuntime
  } & SeatWitnessSource): Promise<ZkFacetCredential> {
    const nowMs = params.validAtMs ?? Date.now()
    const secretBeforeMinute = params.secretBeforeMinute ?? NOT_ASKED
    const memberSinceMaxMinute = params.memberSinceMaxMinute ?? NOT_ASKED
    if (!Number.isInteger(secretBeforeMinute) || secretBeforeMinute < 0 || secretBeforeMinute > NOT_ASKED) {
      throw new Error('HOME_PROVE: secretBeforeMinute must be a valid u32 minute')
    }
    if (!Number.isInteger(memberSinceMaxMinute) || memberSinceMaxMinute < 0 || memberSinceMaxMinute > NOT_ASKED) {
      throw new Error('HOME_PROVE: memberSinceMaxMinute must be a valid u32 minute')
    }
    const facet = this.getFacet(params.facetId)
    if (!facet || facet.kind !== 'zk_pseudonym') throw new Error(`HOME_FACET: ${params.facetId} is not a zk_pseudonym facet`)
    const grant = this.getActiveGrant(params.targetDevice.deviceId, params.facetId, nowMs)
    if (!grant) throw new Error(`HOME_GRANT: device ${params.targetDevice.deviceId} is not authorized for facet ${params.facetId}`)
    const resolved = seatWitness(params, params.secrets.seat)
    // A relying party never sees the grant, so the credential ends with it
    const seasonEndMs = Math.min(params.seasonEndMs, grant.expiresAtMs ?? params.seasonEndMs)
    const audience = params.audience ?? AUDIENCE_CURRENT_MEMBER
    const scope = facetScopeHash(this.rollLogId, params.place, facet.slot)
    const capsHash = hashFacetCaps(grant.caps)
    const purpose = facetPurposeHash({
      action: 'bind_device',
      place: params.place,
      facetSlot: facet.slot,
      devicePublicKeyHash: params.targetDevice.facetKeyPair.keyIdHex,
      capsHash,
      seasonEndMs,
    })

    const validAtMinute = Math.floor(nowMs / MINUTE)
    const bundle = await proveSeat(
      {
        mode: 'lasting',
        seat: params.secrets.seat,
        unnamed: resolved.unnamed,
        listWitness: resolved.listWitness,
        changingSecret: params.secrets.changingSecret,
        lastingSecret: params.secrets.lastingSecret,
        scope,
        cohortsMask: audienceCohortMask(audience),
        forbiddenCohortsMask: audienceForbiddenCohortMask(audience),
        validAtMinute,
        secretBeforeMinute,
        memberSinceMaxMinute,
        purpose,
      },
      params.runtime,
    )

    return {
      version: 1,
      rollPoint: resolved.point,
      audience,
      place: params.place,
      facetSlot: facet.slot,
      season: params.season,
      seasonEndMs,
      markHex: bytesToHex(bundle.mark),
      pseudonymUuid: markToUuid(bundle.mark),
      deviceFacetPublicKeyHex: bytesToHex(params.targetDevice.facetKeyPair.publicKey),
      deviceFacetKeyIdHex: params.targetDevice.facetKeyPair.keyIdHex,
      caps: grant.caps,
      capsHash,
      validAtMinute,
      secretBeforeMinute,
      memberSinceMaxMinute,
      proofHex: bytesToHex(bundle.proof),
    }
  }

  /**
   * Prover device seals a seasonal ZK Facet Delegation Package to a restricted `'delegated'` device's
   * ML-KEM-768 wrap key and stores it in Home. The delegated device NEVER receives `s_lasting`!
   */
  async sealDelegationForDevice(params: {
    readonly facetId: string
    readonly targetDeviceId: string
    readonly targetDeviceFacetKey: Pick<MlDsaKeyPair, 'publicKey' | 'keyIdHex'>
    readonly place: string
    readonly season: string
    readonly seasonEndMs: number
    readonly audience?: string
    readonly secrets: RollSecrets
    readonly validAtMs?: number
    readonly secretBeforeMinute?: number
    readonly memberSinceMaxMinute?: number
    readonly runtime?: ZkSeatRuntime
  } & SeatWitnessSource): Promise<{ readonly credential: ZkFacetCredential; readonly envelope: SealedEnvelope }> {
    const dev = this.#devices.find(d => d.deviceId === params.targetDeviceId && !d.revokedAtMs)
    if (!dev) throw new Error(`HOME_DELEGATE: unknown or revoked device ${params.targetDeviceId}`)
    const facet = this.getFacet(params.facetId)
    if (!facet) throw new Error(`HOME_DELEGATE: unknown facet ${params.facetId}`)

    const { targetDeviceId, targetDeviceFacetKey, ...mint } = params
    const credential = await this.mintZkFacetCredential({ ...mint, targetDevice: { deviceId: targetDeviceId, facetKeyPair: targetDeviceFacetKey } })

    const pkg: DelegatedFacetBundle = {
      facetId: params.facetId,
      facetSaltHex: facet.saltHex,
      credential,
    }
    const aad = `facet-delegation:${this.homeLogId}:${params.targetDeviceId}:${params.facetId}:${params.place}:${params.season}`
    const envelope = await sealForDevice(hexToBytes(dev.wrapPublicKeyHex), aad, pkg)
    this.#sealedDelegations.set(`${params.targetDeviceId}:${params.facetId}:${params.place}:${params.season}`, envelope)
    return { credential, envelope }
  }

  /** Restricted `'delegated'` device unwraps its seasonal ZK Facet Delegation Package from Home. */
  async openDelegatedFacet(
    device: DeviceIdentity,
    facetId: string,
    place: string,
    season: string,
  ): Promise<{ readonly bundle: DelegatedFacetBundle; readonly facetKeyPair: MlDsaKeyPair } | null> {
    const envelope = this.#sealedDelegations.get(`${device.deviceId}:${facetId}:${place}:${season}`)
    if (!envelope) return null
    const aad = `facet-delegation:${this.homeLogId}:${device.deviceId}:${facetId}:${place}:${season}`
    const bundle = await openForDevice<DelegatedFacetBundle>(device, aad, envelope)
    const facetKeyPair = deriveFacetDeviceKey(device.masterSeed, {
      facetSalt: hexToBytes(bundle.facetSaltHex),
      place,
      season,
    })
    if (facetKeyPair.keyIdHex !== bundle.credential.deviceFacetKeyIdHex) {
      throw new Error('HOME_DELEGATE: unwrapped credential does not match this device derived facet key')
    }
    return { bundle, facetKeyPair }
  }

  /**
   * Generate an anonymous instant mid-season per-device revocation proof under a fresh Roll root
   * (after rotating `s_changing`), kicking out `revokedDeviceKeyIdHex` from pseudonym `markHex`
   * immediately while all other devices of `markHex` continue seamlessly.
   */
  async createZkDeviceRevocation(params: {
    readonly facetId: string
    readonly place: string
    readonly seasonEndMs: number
    readonly targetDeviceKeyIdHex: string
    readonly audience?: string
    readonly rotatedSecrets: RollSecrets
    readonly validAtMs?: number
    readonly runtime?: ZkSeatRuntime
  } & SeatWitnessSource): Promise<ZkDeviceRevocationProof> {
    const nowMs = params.validAtMs ?? Date.now()
    const facet = this.getFacet(params.facetId)
    if (!facet || facet.kind !== 'zk_pseudonym') throw new Error(`HOME_FACET: ${params.facetId} is not a zk_pseudonym facet`)
    const resolved = seatWitness(params, params.rotatedSecrets.seat)
    const audience = params.audience ?? AUDIENCE_CURRENT_MEMBER
    const scope = facetScopeHash(this.rollLogId, params.place, facet.slot)
    const purpose = facetPurposeHash({
      action: 'revoke_device',
      place: params.place,
      facetSlot: facet.slot,
      devicePublicKeyHash: params.targetDeviceKeyIdHex,
      capsHash: '0'.repeat(64),
      seasonEndMs: params.seasonEndMs,
      targetDeviceKeyHash: params.targetDeviceKeyIdHex,
    })
    const validAtMinute = Math.floor(nowMs / MINUTE)
    const bundle = await proveSeat(
      {
        mode: 'lasting',
        seat: params.rotatedSecrets.seat,
        unnamed: resolved.unnamed,
        listWitness: resolved.listWitness,
        changingSecret: params.rotatedSecrets.changingSecret,
        lastingSecret: params.rotatedSecrets.lastingSecret,
        scope,
        cohortsMask: audienceCohortMask(audience),
        forbiddenCohortsMask: audienceForbiddenCohortMask(audience),
        validAtMinute,
        secretBeforeMinute: NOT_ASKED,
        memberSinceMaxMinute: NOT_ASKED,
        purpose,
      },
      params.runtime,
    )
    return {
      version: 1,
      rollPoint: resolved.point,
      audience,
      place: params.place,
      facetSlot: facet.slot,
      seasonEndMs: params.seasonEndMs,
      markHex: bytesToHex(bundle.mark),
      targetDeviceKeyIdHex: params.targetDeviceKeyIdHex,
      validAtMinute,
      secretBeforeMinute: NOT_ASKED,
      memberSinceMaxMinute: NOT_ASKED,
      proofHex: bytesToHex(bundle.proof),
    }
  }
}
