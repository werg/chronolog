/**
 * Home Faceted Identity & Device Delegation Matrix.
 *
 * Centralizes physical device keys in the user's Chronolog Home while disaggregating
 * pseudonyms into keyless ZK Facets:
 *   - One physical device = one master seed -> enrolled once, managed once, revoked once.
 *   - One pseudonym = one deterministic 32-byte ZK Mark `M` (NOT a keypair!).
 *   - Multiple devices can jointly control the same pseudonym `M`, each using its own
 *     unlinkable derived ML-DSA-65 key `pk_{device, facet, place, season}` and its own
 *     per-(device, facet) Chronolog `Power[]` limits.
 *   - Standing `'prover'` devices hold `(s_changing, s_lasting)` and generate Plonky3 STARK proofs
 *     directly. Restricted `'delegated'` devices NEVER see `s_lasting` — instead, a prover device
 *     mints seasonal ZK Facet Delegation Proofs binding `(M, pk_{device, facet}, powers, seasonEnd)`
 *     and seals them via ML-KEM-768 HPKE exclusively to that device!
 */
import {
  GUEST,
  isAtOrBelow,
  isPlace,
  PAGE_WORDS,
  chainPowerProblem,
  narrowingsOf,
  roleOf,
  type Place,
  type Power,
} from '@chronolog/authority'
import type { UnnamedSeat } from '@chronolog/authority/seats'
import {
  bytesToHex,
  concatBytes,
  encodeCanonicalCbor,
  hexToBytes,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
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
import {
  deriveFacetDeviceKey,
  openForDevice,
  sealForDevice,
  type DeviceIdentity,
  type MlDsaKeyPair,
  type SealedEnvelope,
} from './device-keys.js'
import {
  AUDIENCE_CURRENT_MEMBER,
  audienceCohortMask,
  audienceForbiddenCohortMask,
  openZkSeatWitnessFromPublicSeats,
  type LogRollAnchor,
  type LogRollHead,
  type PublicSeatsBundle,
  type RollHeadTracker,
} from './membership-roll.js'

export type FacetKind = 'named' | 'zk_pseudonym'
export type DeviceFacetRole = 'prover' | 'delegated'

/** How far another device's clock may be ahead. */
export const CLOCK_SKEW_MS = 5 * MINUTE

/** Default root powers granted to a Home facet (`*` at `/`, narrowed to `place` when minting a ZK credential). */
export const DEFAULT_FACET_POWERS: readonly Power[] = Object.freeze([
  Object.freeze({ who: GUEST, may: Object.freeze(['*']), at: '/' }),
])

/** Canonical CBOR representation of one Chronolog `Power` (used by `hashPowers` and agent power links). */
export function canonicalPowerCbor(p: Power): readonly CborValue[] {
  return [
    p.who,
    [...p.may],
    p.at,
    p.until !== undefined ? BigInt(p.until) : null,
    p.except !== undefined ? [...p.except] : null,
    p.lends !== undefined ? BigInt(p.lends) : null,
    p.laws !== undefined ? [...p.laws] : null,
    p.only !== undefined ? narrowingsOf(p.only).map(n => [n.of, [...n.any]]) : null,
    p.endsWithPerson === true,
    p.from ?? null,
    p.tied === true,
  ]
}

/** Canonical digest of a Chronolog `Power[]` list (bound into ZK purpose hashes and Named challenge bytes). */
export function hashPowers(powers: readonly Power[]): string {
  return bytesToHex(
    sha256Sync(
      concatBytes(
        utf8('chronolog/powers/v1:'),
        encodeCanonicalCbor(powers.map(canonicalPowerCbor)),
      ),
    ),
  )
}

const MAX_FACET_POWERS = 64

/** Validate a non-empty list of `'gives'` powers (words only — no roles; supports `only` narrowings and rejects unknown fields such as `modes`). */
export function givenPowersProblem(powers: unknown, confinedToPlace?: Place): string | null {
  if (!Array.isArray(powers) || powers.length === 0 || powers.length > MAX_FACET_POWERS) {
    return `powers must contain 1..${MAX_FACET_POWERS} entries`
  }
  const list = powers as readonly unknown[]
  for (let i = 0; i < list.length; i++) {
    const p: unknown = list[i]
    const problem = chainPowerProblem(p, 'gives')
    if (problem !== null) return `powers[${i}]: ${problem}`
    const power = p as Power
    if (power.may.some(w => roleOf(w) !== null)) return `powers[${i}]: roles are not allowed in facet powers`
    if (confinedToPlace !== undefined && !isAtOrBelow(power.at, confinedToPlace)) {
      return `powers[${i}]: place ${JSON.stringify(power.at)} escapes ${JSON.stringify(confinedToPlace)}`
    }
  }
  return null
}

function assertValidGivenPowers(powers: readonly Power[], label: string, confinedToPlace?: Place): void {
  const problem = givenPowersProblem(powers, confinedToPlace)
  if (problem !== null) throw new Error(`${label}: ${problem}`)
}

function clonePowers(powers: readonly Power[]): Power[] {
  return powers.map(p => ({
    ...p,
    may: [...p.may],
    ...(p.except !== undefined ? { except: [...p.except] } : {}),
    ...(p.laws !== undefined ? { laws: [...p.laws] } : {}),
    ...(p.only !== undefined ? { only: narrowingsOf(p.only).map(n => ({ of: n.of, any: [...n.any] })) } : {}),
  }))
}

/** Narrow a facet grant's powers to `place` so every credential power satisfies `isAtOrBelow(p.at, place)`. */
function narrowPowersToPlace(powers: readonly Power[], place: Place): Power[] {
  const out: Power[] = []
  for (const p of powers) {
    if (isAtOrBelow(p.at, place)) {
      out.push(...clonePowers([p]))
    } else if (isAtOrBelow(place, p.at)) {
      const may = place === '/' ? [...p.may] : p.may.filter(w => !PAGE_WORDS.has(w))
      if (may.length === 0) continue
      const except = p.except === undefined
        ? undefined
        : place === '/'
          ? [...p.except]
          : p.except.filter(w => !PAGE_WORDS.has(w))
      const { except: _dropExcept, ...rest } = p
      out.push({
        ...rest,
        may,
        at: place,
        ...(except !== undefined && except.length > 0 ? { except } : {}),
        ...(p.laws !== undefined ? { laws: [...p.laws] } : {}),
        ...(p.only !== undefined ? { only: narrowingsOf(p.only).map(n => ({ of: n.of, any: [...n.any] })) } : {}),
      })
    }
  }
  return out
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
  readonly defaultPowers: readonly Power[]
  readonly createdAtMs: number
}

export interface DeviceFacetGrantRecord {
  readonly deviceId: string
  readonly facetId: string
  readonly role: DeviceFacetRole
  readonly powers: readonly Power[]
  readonly grantedAtMs: number
  readonly expiresAtMs?: number
  readonly revokedAtMs?: number
}

/**
 * Seasonal ZK Facet Credential: proves that a valid, current member controls `markHex`
 * in `place` (slot `facetSlot`) and binds `deviceFacetPublicKeyHex` + `powers` until `seasonEndMs`.
 *
 * Can be produced directly by a `'prover'` device for itself, OR minted by a `'prover'` device
 * and sealed via ML-KEM-768 HPKE to a `'delegated'` device (which NEVER sees `s_lasting`).
 */
export interface ZkFacetCredential {
  readonly version: 2
  readonly rollHead: LogRollHead
  readonly audience: string
  readonly place: Place
  readonly facetSlot: number
  readonly season: string
  readonly seasonEndMs: number
  readonly markHex: string
  readonly pseudonymUuid: string
  readonly deviceFacetPublicKeyHex: string
  readonly deviceFacetKeyIdHex: string
  readonly powers: readonly Power[]
  readonly powersHash: string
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
 * Generated under a NEW log-signed Roll head after `s_changing` has been rotated in a committed
 * batch so the stolen device cannot forge revocations or renew credentials, while surviving devices
 * continue under `markHex`. The target may be an agent's key too: so a person ends an agent whose device is lost.
 */
export interface ZkDeviceRevocationProof {
  readonly version: 2
  readonly rollHead: LogRollHead
  readonly audience: string
  readonly place: Place
  readonly facetSlot: number
  readonly seasonEndMs: number
  readonly markHex: string
  readonly targetDeviceKeyIdHex: string
  readonly validAtMinute: number
  readonly secretBeforeMinute: number
  readonly memberSinceMaxMinute: number
  readonly proofHex: string
}

/** Where a prover has its seat's place in the Roll from: everybody's bundle, checked against the Roll log anchor, or a witness it already has. */
export interface SeatWitnessSource {
  readonly publicSeatsBundle?: PublicSeatsBundle
  readonly rollAnchor?: LogRollAnchor
  readonly rollTracker?: RollHeadTracker
  readonly rollHead?: LogRollHead
  readonly unnamed?: UnnamedSeat
  readonly listWitness?: SeatsListWitness
}

function seatWitness(source: SeatWitnessSource, seat: number): { readonly head: LogRollHead; readonly unnamed: UnnamedSeat; readonly listWitness: SeatsListWitness } {
  if (source.publicSeatsBundle) {
    if (!source.rollAnchor) throw new Error('HOME_PROVE: rollAnchor is required when using publicSeatsBundle')
    const opened = openZkSeatWitnessFromPublicSeats(
      source.publicSeatsBundle,
      seat,
      source.rollAnchor,
      source.rollTracker !== undefined ? { tracker: source.rollTracker } : undefined,
    )
    return { head: opened.head, unnamed: opened.unnamed, listWitness: opened.listWitness }
  }
  const { rollHead: head, unnamed, listWitness } = source
  if (!head || !unnamed || !listWitness) throw new Error('HOME_PROVE: either publicSeatsBundle or (rollHead, unnamed, listWitness) is required')
  return { head, unnamed, listWitness }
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
    this.#facets = state.facets.map(f => ({ ...f, defaultPowers: clonePowers(f.defaultPowers) }))
    this.#grants = state.grants.map(g => ({ ...g, powers: clonePowers(g.powers) }))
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
        defaultPowers: clonePowers(DEFAULT_FACET_POWERS),
        createdAtMs: nowMs,
      }],
      grants: [{
        deviceId: params.primaryDevice.deviceId,
        facetId: 'named',
        role: 'prover',
        powers: clonePowers(DEFAULT_FACET_POWERS),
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
      facets: this.#facets.map(f => ({ ...f, defaultPowers: clonePowers(f.defaultPowers) })),
      grants: this.#grants.map(g => ({ ...g, powers: clonePowers(g.powers) })),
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
    readonly defaultPowers?: readonly Power[]
    readonly atMs?: number
  }): HomeFacetRecord {
    if (this.#facets.some(f => f.facetId === params.facetId)) {
      throw new Error(`HOME_FACET: facet ${params.facetId} already exists`)
    }
    const slot = params.slot ?? 0
    if (!Number.isInteger(slot) || slot < 0) throw new Error('HOME_FACET: slot must be >= 0')
    const defaultPowers = params.defaultPowers ?? DEFAULT_FACET_POWERS
    assertValidGivenPowers(defaultPowers, 'HOME_FACET')
    const rec: HomeFacetRecord = {
      facetId: params.facetId,
      label: params.label,
      kind: 'zk_pseudonym',
      slot,
      saltHex: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      defaultPowers: clonePowers(defaultPowers),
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
    readonly powers?: readonly Power[]
    readonly expiresAtMs?: number
    readonly atMs?: number
  }): DeviceFacetGrantRecord {
    const dev = this.#devices.find(d => d.deviceId === params.deviceId && !d.revokedAtMs)
    if (!dev) throw new Error(`HOME_GRANT: unknown or revoked device ${params.deviceId}`)
    if (params.role === 'prover' && !dev.standing) {
      throw new Error(`HOME_GRANT: non-standing device ${params.deviceId} cannot be granted prover role`)
    }
    const facet = this.getFacet(params.facetId)
    if (!facet) throw new Error(`HOME_GRANT: unknown facet ${params.facetId}`)
    const powers = params.powers ?? facet.defaultPowers
    assertValidGivenPowers(powers, 'HOME_GRANT')
    const grant: DeviceFacetGrantRecord = {
      deviceId: params.deviceId,
      facetId: params.facetId,
      role: params.role,
      powers: clonePowers(powers),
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

  /** List all active facets a device is allowed to sign in with, plus its role and powers. */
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
  computeFacetMark(facetId: string, place: Place, secrets: RollSecrets): { readonly mark: Uint8Array; readonly markHex: string; readonly pseudonymUuid: string } {
    const facet = this.getFacet(facetId)
    if (!facet || facet.kind !== 'zk_pseudonym') throw new Error(`HOME_FACET: ${facetId} is not a zk_pseudonym facet`)
    if (!isPlace(place)) throw new Error(`HOME_FACET: invalid place ${JSON.stringify(place)}`)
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
    readonly place: Place
    readonly season: string
    readonly seasonEndMs: number
    readonly powers?: readonly Power[]
    readonly audience?: string
    readonly secrets: RollSecrets
    readonly validAtMs?: number
    readonly secretBeforeMinute?: number
    readonly memberSinceMaxMinute?: number
    readonly runtime?: ZkSeatRuntime
  } & SeatWitnessSource): Promise<ZkFacetCredential> {
    if (!isPlace(params.place)) {
      throw new Error(`HOME_PROVE: invalid place ${JSON.stringify(params.place)}`)
    }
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

    let powers: Power[]
    if (params.powers !== undefined) {
      assertValidGivenPowers(params.powers, 'HOME_PROVE', params.place)
      powers = clonePowers(params.powers)
    } else {
      powers = narrowPowersToPlace(grant.powers, params.place)
      if (powers.length === 0) {
        throw new Error(`HOME_GRANT: device ${params.targetDevice.deviceId} has no powers for place ${params.place}`)
      }
      assertValidGivenPowers(powers, 'HOME_PROVE', params.place)
    }

    const resolved = seatWitness(params, params.secrets.seat)
    // A relying party never sees the grant, so the credential ends with it
    const seasonEndMs = Math.min(params.seasonEndMs, grant.expiresAtMs ?? params.seasonEndMs)
    const audience = params.audience ?? AUDIENCE_CURRENT_MEMBER
    const scope = facetScopeHash(this.rollLogId, params.place, facet.slot)
    const powersHash = hashPowers(powers)
    const purpose = facetPurposeHash({
      action: 'bind_device',
      place: params.place,
      facetSlot: facet.slot,
      devicePublicKeyHash: params.targetDevice.facetKeyPair.keyIdHex,
      capsHash: powersHash,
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
      version: 2,
      rollHead: resolved.head,
      audience,
      place: params.place,
      facetSlot: facet.slot,
      season: params.season,
      seasonEndMs,
      markHex: bytesToHex(bundle.mark),
      pseudonymUuid: markToUuid(bundle.mark),
      deviceFacetPublicKeyHex: bytesToHex(params.targetDevice.facetKeyPair.publicKey),
      deviceFacetKeyIdHex: params.targetDevice.facetKeyPair.keyIdHex,
      powers,
      powersHash,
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
    readonly place: Place
    readonly season: string
    readonly seasonEndMs: number
    readonly powers?: readonly Power[]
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
    place: Place,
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
    readonly place: Place
    readonly seasonEndMs: number
    readonly targetDeviceKeyIdHex: string
    readonly audience?: string
    readonly rotatedSecrets: RollSecrets
    readonly validAtMs?: number
    readonly runtime?: ZkSeatRuntime
  } & SeatWitnessSource): Promise<ZkDeviceRevocationProof> {
    if (!isPlace(params.place)) {
      throw new Error(`HOME_PROVE: invalid place ${JSON.stringify(params.place)}`)
    }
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
      version: 2,
      rollHead: resolved.head,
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
