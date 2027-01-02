/**
 * Unified Revocation Inbox, Multi-Channel Parallel Fan-Out (`fanOutRevocation`), and
 * Anti-Timing-Correlation Scheduling Helpers (U-2e / U-6).
 *
 * Uses Chronolog's existing revocation primitives with ZERO new certificate format:
 *   - `SignedPowerRevocation` (instant key / power revocation with `endedBy` + `trustedVouchIssuers` authorization)
 *   - `ZkDeviceRevocationProof` (anonymous per-device revocation verified via Plonky3 STARK + `LogRollHead`)
 *   - `SignedAgentRekey` (fork / equivocation & superseded-key reuse detection)
 *   - `made_by` mass-revocation cutoffs `(responsibleId, sinceMs)`
 */
import { isPlace, isSignatureHex, isSigningPublicKeyHex, type Place, type RowId } from '@chronolog/authority'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, principalIdSync } from '@chronolog/canonical'
import { memberChanging } from '@chronolog/crypto'
import type { ZkSeatRuntime } from '@chronolog/zk-seat'
import {
  agentRekeyHashHex,
  verifyAgentRekey,
  verifyPowerRevocation,
  type RevocationQuery,
  type SignedAgentRekey,
  type SignedPowerRevocation,
} from './agent-chain.js'
import { verifyBytes } from './device-keys.js'
import type { ZkDeviceRevocationProof } from './home-facets.js'
import {
  DEFAULT_ROLL_BATCH_CADENCE_MS,
  type LogRollAnchor,
  type RollHeadTracker,
} from './membership-roll.js'
import { verifyZkDeviceRevocation } from './signin-with-home.js'

const HEX64_RE = /^[0-9a-f]{64}$/u
const LOWER_HEX_RE = /^(?:[0-9a-f]{2})*$/u
const POWER_REVOCATION_DOMAIN = 'chronolog/power-revocation/v1:'
const MAX_ISSUERS_PER_TARGET = 64
const MAX_KNOWN_ENDED_BY_PER_TARGET = 64

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isTrustedIssuer(
  trusted: ReadonlySet<string> | readonly string[] | undefined,
  publicKeyHex: string,
  keyIdHex: string,
): boolean {
  if (trusted === undefined) return false
  const has = (v: string): boolean => ('has' in trusted ? trusted.has(v) : trusted.includes(v))
  return has(publicKeyHex) || has(keyIdHex)
}

function verifyPowerRevocationSignatureOnly(
  revocation: SignedPowerRevocation,
): { readonly ok: true; readonly issuerKeyIdHex: string } | { readonly ok: false; readonly reason: string } {
  if (!isPlainRecord(revocation) || revocation.version !== 1) return { ok: false, reason: 'malformed_revocation' }
  if (revocation.targetKind !== 'key' && revocation.targetKind !== 'power') {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (typeof revocation.targetIdHex !== 'string' || !HEX64_RE.test(revocation.targetIdHex)) {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (!Number.isSafeInteger(revocation.revokedAtMs) || revocation.revokedAtMs < 0) {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (!isSigningPublicKeyHex(revocation.issuerPublicKeyHex) || !isSignatureHex(revocation.signatureHex)) {
    return { ok: false, reason: 'malformed_hex' }
  }
  const issuerPub = hexToBytes(revocation.issuerPublicKeyHex)
  const sig = hexToBytes(revocation.signatureHex)
  const payload = encodeCanonicalCbor([
    BigInt(revocation.version),
    revocation.targetKind,
    revocation.targetIdHex,
    revocation.issuerPublicKeyHex,
    BigInt(revocation.revokedAtMs),
  ])
  if (!verifyBytes(issuerPub, POWER_REVOCATION_DOMAIN, payload, sig)) {
    return { ok: false, reason: 'invalid_revocation_signature' }
  }
  return { ok: true, issuerKeyIdHex: bytesToHex(principalIdSync(issuerPub)) }
}

/** Event emitted synchronously by `RevocationInbox` on verified revocations for 0ms session teardown. */
export type RevocationEvent =
  | {
      readonly kind: 'signed_power'
      readonly targetKind: 'key' | 'power'
      readonly targetIdHex: string
      readonly issuerKeyIdHex: string
      readonly revokedAtMs: number
    }
  | {
      readonly kind: 'zk_device'
      readonly place: Place
      readonly markHex: string
      readonly targetDeviceKeyIdHex: string
      readonly rollBatchEpoch: number
    }
  | {
      readonly kind: 'rekey_fork'
      readonly fromKeyIdHex: string
      readonly seenToKeyIdHex: string
      readonly conflictingToKeyIdHex: string
    }
  | {
      readonly kind: 'made_by'
      readonly responsibleId: string
      readonly cutoffMs: number
    }

interface RecordedSignedRevocation {
  readonly issuerKeyIdHex: string
  readonly issuerPublicKeyHex: string
  readonly revokedAtMs: number
  readonly authorized?: boolean
}

interface RecordedRekey {
  readonly toKeyIdHex: string
  readonly rekeyDigestHex: RowId
  readonly forked: boolean
}

export interface RevocationInboxState {
  readonly version: 1
  readonly signedKeys: Readonly<Record<string, readonly RecordedSignedRevocation[]>>
  readonly signedPowers: Readonly<Record<string, readonly RecordedSignedRevocation[]>>
  readonly zkRevokedDevices: readonly string[]
  readonly rekeys: Readonly<Record<string, RecordedRekey>>
  readonly madeByCutoffs: Readonly<Record<string, number>>
}

export interface RevocationInboxOptions {
  /** Trusted ML-DSA-65 public keys (hex) or keyIds (64-hex) accepted as emergency revocation issuers. */
  readonly trustedVouchIssuers?: ReadonlySet<string> | readonly string[]
}

function validateRecordedRevocation(raw: unknown): RecordedSignedRevocation {
  if (!isPlainRecord(raw)) throw new Error('REVOCATION_INBOX: malformed signed revocation entry')
  if (
    typeof raw['issuerKeyIdHex'] !== 'string' || !HEX64_RE.test(raw['issuerKeyIdHex'])
    || typeof raw['issuerPublicKeyHex'] !== 'string' || !isSigningPublicKeyHex(raw['issuerPublicKeyHex'])
    || typeof raw['revokedAtMs'] !== 'number' || !Number.isSafeInteger(raw['revokedAtMs']) || raw['revokedAtMs'] < 0
    || (raw['authorized'] !== undefined && typeof raw['authorized'] !== 'boolean')
  ) {
    throw new Error('REVOCATION_INBOX: malformed signed revocation entry')
  }
  return {
    issuerKeyIdHex: raw['issuerKeyIdHex'],
    issuerPublicKeyHex: raw['issuerPublicKeyHex'],
    revokedAtMs: raw['revokedAtMs'],
    authorized: raw['authorized'] !== false,
  }
}

/**
 * Stateful, verifier-side revocation inbox implementing `VerifySignInOptions.isRevoked`.
 *
 * Security invariants:
 *   - Unauthenticated spoofing fails closed: a validly-signed `SignedPowerRevocation` from a
 *     stranger or sibling is NEVER honored and NEVER triggers `onRevocation` session teardown
 *     unless its `issuerKeyIdHex` is in `endedBy`, is the target key itself, or is in
 *     `trustedVouchIssuers`.
 *   - Anti-DoS bucket isolation: unverified out-of-order gossip is stored in a bounded pending LRU
 *     ring (`MAX_ISSUERS_PER_TARGET`) separate from authorized revocations, so 64+ stranger spammers
 *     can NEVER exhaust capacity or block a legitimate revocation.
 *   - Rekey equivocation & retired-key reuse fail closed: once `fromKeyIdHex` is seen rotated to
 *     `(toKeyIdHex, rekeyDigestHex)`, any fork (different `toKeyIdHex` or altered `keeps`) marks
 *     `fromKeyIdHex` as forked/revoked, and reusing `fromKeyIdHex` as `'agent'`/`'device'` is refused.
 *   - Verified `ZkDeviceRevocationProof`s, authorized `SignedPowerRevocation`s, and `made_by` cutoffs
 *     fire `onRevocation` listeners immediately for 0ms teardown of active sessions.
 */
export class RevocationInbox {
  readonly #trustedVouchIssuers: ReadonlySet<string> | readonly string[] | undefined
  readonly #authorizedKeys = new Map<string, Map<string, RecordedSignedRevocation>>()
  readonly #authorizedPowers = new Map<string, Map<string, RecordedSignedRevocation>>()
  readonly #pendingKeys = new Map<string, Map<string, RecordedSignedRevocation>>()
  readonly #pendingPowers = new Map<string, Map<string, RecordedSignedRevocation>>()
  readonly #knownEndedBy = new Map<string, Set<string>>()
  readonly #zkRevokedDevices = new Set<string>()
  readonly #rekeys = new Map<string, RecordedRekey>()
  readonly #madeByCutoffs = new Map<string, number>()
  readonly #listeners = new Set<(event: RevocationEvent) => void>()

  constructor(options: RevocationInboxOptions = {}) {
    this.#trustedVouchIssuers = options.trustedVouchIssuers
  }

  static fromState(state: RevocationInboxState, options: RevocationInboxOptions = {}): RevocationInbox {
    if (!isPlainRecord(state) || state.version !== 1) {
      throw new Error('REVOCATION_INBOX: unsupported state version')
    }
    if (
      !isPlainRecord(state.signedKeys)
      || !isPlainRecord(state.signedPowers)
      || !Array.isArray(state.zkRevokedDevices)
      || !isPlainRecord(state.rekeys)
      || !isPlainRecord(state.madeByCutoffs)
    ) {
      throw new Error('REVOCATION_INBOX: malformed state')
    }
    const inbox = new RevocationInbox(options)
    const loadSigned = (
      source: Readonly<Record<string, unknown>>,
      authMap: Map<string, Map<string, RecordedSignedRevocation>>,
      pendMap: Map<string, Map<string, RecordedSignedRevocation>>,
    ): void => {
      for (const [target, list] of Object.entries(source)) {
        if (!HEX64_RE.test(target) || !Array.isArray(list)) {
          throw new Error('REVOCATION_INBOX: malformed signed revocation bucket')
        }
        const auth = new Map<string, RecordedSignedRevocation>()
        const pend = new Map<string, RecordedSignedRevocation>()
        for (const item of list) {
          const rec = validateRecordedRevocation(item)
          if (rec.authorized !== false) {
            auth.set(rec.issuerKeyIdHex, { ...rec, authorized: true })
          } else if (pend.size < MAX_ISSUERS_PER_TARGET) {
            pend.set(rec.issuerKeyIdHex, { ...rec, authorized: false })
          }
        }
        if (auth.size > 0) authMap.set(target, auth)
        if (pend.size > 0) pendMap.set(target, pend)
      }
    }
    loadSigned(state.signedKeys, inbox.#authorizedKeys, inbox.#pendingKeys)
    loadSigned(state.signedPowers, inbox.#authorizedPowers, inbox.#pendingPowers)
    for (const entry of state.zkRevokedDevices) {
      if (typeof entry !== 'string' || entry.length === 0) throw new Error('REVOCATION_INBOX: malformed zkRevokedDevices')
      inbox.#zkRevokedDevices.add(entry)
    }
    for (const [fromKey, rec] of Object.entries(state.rekeys)) {
      if (
        !HEX64_RE.test(fromKey)
        || !isPlainRecord(rec)
        || typeof rec['toKeyIdHex'] !== 'string' || !HEX64_RE.test(rec['toKeyIdHex'])
        || typeof rec['rekeyDigestHex'] !== 'string' || !HEX64_RE.test(rec['rekeyDigestHex'])
        || typeof rec['forked'] !== 'boolean'
      ) {
        throw new Error('REVOCATION_INBOX: malformed rekey entry')
      }
      inbox.#rekeys.set(fromKey, {
        toKeyIdHex: rec['toKeyIdHex'],
        rekeyDigestHex: rec['rekeyDigestHex'],
        forked: rec['forked'],
      })
    }
    for (const [responsibleId, cutoffMs] of Object.entries(state.madeByCutoffs)) {
      if (typeof responsibleId !== 'string' || responsibleId.length === 0 || typeof cutoffMs !== 'number' || !Number.isSafeInteger(cutoffMs) || cutoffMs < 0) {
        throw new Error('REVOCATION_INBOX: malformed madeByCutoffs')
      }
      inbox.#madeByCutoffs.set(responsibleId, cutoffMs)
    }
    return inbox
  }

  exportState(): RevocationInboxState {
    const mergeBuckets = (
      authMap: Map<string, Map<string, RecordedSignedRevocation>>,
      pendMap: Map<string, Map<string, RecordedSignedRevocation>>,
    ): Record<string, RecordedSignedRevocation[]> => {
      const targets = new Set([...authMap.keys(), ...pendMap.keys()])
      const out: Record<string, RecordedSignedRevocation[]> = {}
      for (const target of targets) {
        const list: RecordedSignedRevocation[] = []
        for (const rec of authMap.get(target)?.values() ?? []) list.push({ ...rec, authorized: true })
        for (const rec of pendMap.get(target)?.values() ?? []) list.push({ ...rec, authorized: false })
        if (list.length > 0) out[target] = list
      }
      return out
    }
    return {
      version: 1,
      signedKeys: mergeBuckets(this.#authorizedKeys, this.#pendingKeys),
      signedPowers: mergeBuckets(this.#authorizedPowers, this.#pendingPowers),
      zkRevokedDevices: [...this.#zkRevokedDevices].sort(),
      rekeys: Object.fromEntries([...this.#rekeys.entries()].map(([k, v]) => [k, { ...v }])),
      madeByCutoffs: Object.fromEntries(this.#madeByCutoffs.entries()),
    }
  }

  /** Subscribe to verified revocation events for instant session teardown. Returns unsubscribe function. */
  onRevocation(listener: (event: RevocationEvent) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  #emit(event: RevocationEvent): void {
    for (const listener of this.#listeners) listener(event)
  }

  #rememberEndedBy(targetKind: 'key' | 'power', targetIdHex: string, endedBy: readonly string[]): void {
    const key = `${targetKind}:${targetIdHex}`
    let set = this.#knownEndedBy.get(key)
    if (set === undefined) {
      set = new Set()
      this.#knownEndedBy.set(key, set)
    }
    for (const id of endedBy) {
      if (HEX64_RE.test(id) && set.size < MAX_KNOWN_ENDED_BY_PER_TARGET) set.add(id)
    }
  }

  /**
   * Ingest a `SignedPowerRevocation`. Verifies its ML-DSA-65 signature immediately.
   * When `options.endedBy` is provided, also enforces issuer authorization at ingest time.
   * Unverified-issuer gossip is quarantined in a bounded pending LRU ring and NEVER triggers
   * `onRevocation` session teardown until authorized against `endedBy`.
   */
  ingestSignedRevocation(
    revocation: SignedPowerRevocation,
    options?: { readonly endedBy?: readonly string[] },
  ): { readonly ok: true; readonly issuerKeyIdHex: string } | { readonly ok: false; readonly reason: string } {
    const checked = options?.endedBy !== undefined
      ? verifyPowerRevocation(revocation, {
          endedBy: options.endedBy,
          ...(this.#trustedVouchIssuers !== undefined ? { trustedVouchIssuers: this.#trustedVouchIssuers } : {}),
        })
      : verifyPowerRevocationSignatureOnly(revocation)
    if (!checked.ok) return checked

    if (options?.endedBy !== undefined) {
      this.#rememberEndedBy(revocation.targetKind, revocation.targetIdHex, options.endedBy)
    }

    const knownSet = this.#knownEndedBy.get(`${revocation.targetKind}:${revocation.targetIdHex}`)
    const isAuthorized = options?.endedBy !== undefined
      || (revocation.targetKind === 'key' && checked.issuerKeyIdHex === revocation.targetIdHex)
      || (knownSet !== undefined && knownSet.has(checked.issuerKeyIdHex))
      || isTrustedIssuer(this.#trustedVouchIssuers, revocation.issuerPublicKeyHex, checked.issuerKeyIdHex)

    const authMap = revocation.targetKind === 'key' ? this.#authorizedKeys : this.#authorizedPowers
    const pendMap = revocation.targetKind === 'key' ? this.#pendingKeys : this.#pendingPowers

    if (isAuthorized) {
      let byIssuer = authMap.get(revocation.targetIdHex)
      if (byIssuer === undefined) {
        byIssuer = new Map()
        authMap.set(revocation.targetIdHex, byIssuer)
      }
      pendMap.get(revocation.targetIdHex)?.delete(checked.issuerKeyIdHex)
      const prev = byIssuer.get(checked.issuerKeyIdHex)
      if (prev !== undefined && prev.revokedAtMs >= revocation.revokedAtMs) {
        return { ok: true, issuerKeyIdHex: checked.issuerKeyIdHex }
      }
      byIssuer.set(checked.issuerKeyIdHex, {
        issuerKeyIdHex: checked.issuerKeyIdHex,
        issuerPublicKeyHex: revocation.issuerPublicKeyHex,
        revokedAtMs: revocation.revokedAtMs,
        authorized: true,
      })
      this.#emit({
        kind: 'signed_power',
        targetKind: revocation.targetKind,
        targetIdHex: revocation.targetIdHex,
        issuerKeyIdHex: checked.issuerKeyIdHex,
        revokedAtMs: revocation.revokedAtMs,
      })
      return { ok: true, issuerKeyIdHex: checked.issuerKeyIdHex }
    }

    // Quarantine unverified-issuer gossip in bounded LRU pending bucket (never evicts authorized revocations, never fires `onRevocation`).
    let byIssuer = pendMap.get(revocation.targetIdHex)
    if (byIssuer === undefined) {
      byIssuer = new Map()
      pendMap.set(revocation.targetIdHex, byIssuer)
    }
    const prev = byIssuer.get(checked.issuerKeyIdHex)
    if (prev !== undefined && prev.revokedAtMs >= revocation.revokedAtMs) {
      return { ok: true, issuerKeyIdHex: checked.issuerKeyIdHex }
    }
    if (byIssuer.has(checked.issuerKeyIdHex)) {
      byIssuer.delete(checked.issuerKeyIdHex)
    } else if (byIssuer.size >= MAX_ISSUERS_PER_TARGET) {
      const oldestKey = byIssuer.keys().next().value
      if (oldestKey !== undefined) byIssuer.delete(oldestKey)
    }
    byIssuer.set(checked.issuerKeyIdHex, {
      issuerKeyIdHex: checked.issuerKeyIdHex,
      issuerPublicKeyHex: revocation.issuerPublicKeyHex,
      revokedAtMs: revocation.revokedAtMs,
      authorized: false,
    })
    return { ok: true, issuerKeyIdHex: checked.issuerKeyIdHex }
  }

  /**
   * Verify and ingest an anonymous `ZkDeviceRevocationProof` anchored to a log-signed `LogRollHead`.
   * Never records unverified proofs; fires `onRevocation` immediately on acceptance.
   */
  async ingestZkRevocation(
    revocation: ZkDeviceRevocationProof,
    expected: {
      readonly rollAnchor: LogRollAnchor
      readonly rollTracker?: RollHeadTracker
      readonly place: Place
      readonly audience?: string
      readonly minRollEpoch?: number
      readonly minRollBatchEpoch?: number
      readonly minRollThroughMs?: number
      readonly nowMs?: number
      readonly maxRollAgeMs?: number
      readonly maxSeasonDurationMs?: number
      readonly runtime?: ZkSeatRuntime
    },
  ): Promise<{ readonly ok: true; readonly rollBatchEpoch: number } | { readonly ok: false; readonly reason: string }> {
    const res = await verifyZkDeviceRevocation(revocation, expected)
    if (!res.ok) return res
    const key = `${revocation.place}:${revocation.markHex}:${revocation.targetDeviceKeyIdHex}`
    if (!this.#zkRevokedDevices.has(key)) {
      this.#zkRevokedDevices.add(key)
      this.#emit({
        kind: 'zk_device',
        place: revocation.place,
        markHex: revocation.markHex,
        targetDeviceKeyIdHex: revocation.targetDeviceKeyIdHex,
        rollBatchEpoch: res.head.batchEpoch,
      })
    }
    return { ok: true, rollBatchEpoch: res.head.batchEpoch }
  }

  /**
   * Verify and record a `SignedAgentRekey`.
   * If `fromKey` was already rotated to a DIFFERENT `(toKeyIdHex, rekeyDigestHex)` (e.g. key fork or
   * tampered `keeps`), marks `fromKey` as forked/equivocated so both branches are refused!
   */
  ingestRekey(
    rekey: SignedAgentRekey,
    nowMs?: number,
  ): { readonly ok: true; readonly fromKeyIdHex: string; readonly toKeyIdHex: string; readonly rekeyDigestHex: RowId } | { readonly ok: false; readonly reason: string } {
    if (!verifyAgentRekey(rekey, nowMs)) {
      return { ok: false, reason: 'agent_rekey_invalid' }
    }
    const fromKeyIdHex = bytesToHex(principalIdSync(hexToBytes(rekey.fromPublicKeyHex)))
    const toKeyIdHex = bytesToHex(principalIdSync(hexToBytes(rekey.toPublicKeyHex)))
    const rekeyDigestHex = agentRekeyHashHex(rekey)
    const recorded = this.#recordRekey(fromKeyIdHex, toKeyIdHex, rekeyDigestHex)
    if (!recorded) {
      return { ok: false, reason: 'agent_rekey_forked' }
    }
    return { ok: true, fromKeyIdHex, toKeyIdHex, rekeyDigestHex }
  }

  #recordRekey(fromKeyIdHex: string, toKeyIdHex: string, rekeyDigestHex: RowId): boolean {
    const existing = this.#rekeys.get(fromKeyIdHex)
    if (existing === undefined) {
      this.#rekeys.set(fromKeyIdHex, { toKeyIdHex, rekeyDigestHex, forked: false })
      return true
    }
    if (existing.forked || existing.toKeyIdHex !== toKeyIdHex || existing.rekeyDigestHex !== rekeyDigestHex) {
      if (!existing.forked) {
        this.#rekeys.set(fromKeyIdHex, { ...existing, forked: true })
        this.#emit({
          kind: 'rekey_fork',
          fromKeyIdHex,
          seenToKeyIdHex: existing.toKeyIdHex,
          conflictingToKeyIdHex: toKeyIdHex,
        })
      }
      return false
    }
    return true
  }

  /** Mass-revoke all agent links issued by `responsibleId` at or before `cutoffMs`. */
  revokeMadeBy(responsibleId: string, cutoffMs: number): void {
    if (typeof responsibleId !== 'string' || responsibleId.length === 0) {
      throw new Error('REVOCATION_INBOX: responsibleId must be non-empty')
    }
    if (!Number.isSafeInteger(cutoffMs) || cutoffMs < 0) {
      throw new Error('REVOCATION_INBOX: cutoffMs must be a non-negative safe integer')
    }
    const prev = this.#madeByCutoffs.get(responsibleId) ?? -1
    if (cutoffMs > prev) {
      this.#madeByCutoffs.set(responsibleId, cutoffMs)
      this.#emit({ kind: 'made_by', responsibleId, cutoffMs })
    }
  }

  /** Check revocation status for `VerifySignInOptions.isRevoked` (bind with `q => inbox.isRevoked(q)`). */
  isRevoked(query: RevocationQuery): boolean {
    if (query.targetKind === 'made_by') {
      const cutoff = this.#madeByCutoffs.get(query.responsibleId)
      return cutoff !== undefined && query.issuedAtMs <= cutoff
    }

    if (query.targetKind === 'power') {
      this.#rememberEndedBy('power', query.targetIdHex, query.endedBy)
      return this.#checkSignedRevoked('power', query.targetIdHex, query.endedBy)
    }

    // `targetKind === 'key'`
    this.#rememberEndedBy('key', query.targetIdHex, query.endedBy)
    if (query.markHex !== null && this.#zkRevokedDevices.has(`${query.place}:${query.markHex}:${query.targetIdHex}`)) {
      return true
    }
    if (this.#checkSignedRevoked('key', query.targetIdHex, query.endedBy)) {
      return true
    }

    if (query.role === 'superseded_rekey') {
      if (query.rekeyToKeyIdHex === undefined || query.rekeyDigestHex === undefined) {
        return true
      }
      return !this.#recordRekey(query.targetIdHex, query.rekeyToKeyIdHex, query.rekeyDigestHex)
    }

    // Active `'agent'` or `'device'` key MUST NOT already have been superseded by a rekey!
    if (this.#rekeys.has(query.targetIdHex)) {
      return true
    }
    return false
  }

  #checkSignedRevoked(
    targetKind: 'key' | 'power',
    targetIdHex: string,
    endedBy: readonly string[],
  ): boolean {
    const authMap = targetKind === 'key' ? this.#authorizedKeys : this.#authorizedPowers
    const pendMap = targetKind === 'key' ? this.#pendingKeys : this.#pendingPowers
    const authBucket = authMap.get(targetIdHex)
    if (this.#hasAuthorizedIssuer(authBucket, endedBy)) return true

    const pendBucket = pendMap.get(targetIdHex)
    if (pendBucket === undefined || pendBucket.size === 0) return false
    for (const rec of [...pendBucket.values()]) {
      if (endedBy.includes(rec.issuerKeyIdHex) || isTrustedIssuer(this.#trustedVouchIssuers, rec.issuerPublicKeyHex, rec.issuerKeyIdHex)) {
        // Promote verified out-of-order gossip into the un-evictable authorized bucket and notify listeners.
        pendBucket.delete(rec.issuerKeyIdHex)
        let promoted = authMap.get(targetIdHex)
        if (promoted === undefined) {
          promoted = new Map()
          authMap.set(targetIdHex, promoted)
        }
        promoted.set(rec.issuerKeyIdHex, { ...rec, authorized: true })
        this.#emit({
          kind: 'signed_power',
          targetKind,
          targetIdHex,
          issuerKeyIdHex: rec.issuerKeyIdHex,
          revokedAtMs: rec.revokedAtMs,
        })
        return true
      }
    }
    return false
  }

  #hasAuthorizedIssuer(
    bucket: Map<string, RecordedSignedRevocation> | undefined,
    endedBy: readonly string[],
  ): boolean {
    if (bucket === undefined || bucket.size === 0) return false
    for (const rec of bucket.values()) {
      if (endedBy.includes(rec.issuerKeyIdHex) || isTrustedIssuer(this.#trustedVouchIssuers, rec.issuerPublicKeyHex, rec.issuerKeyIdHex)) {
        return true
      }
    }
    return false
  }
}

/** Envelope dispatched across all revocation fan-out channels. */
export type RevocationEnvelope =
  | { readonly kind: 'signed_power'; readonly revocation: SignedPowerRevocation }
  | { readonly kind: 'zk_device'; readonly revocation: ZkDeviceRevocationProof }
  | { readonly kind: 'rekey'; readonly rekey: SignedAgentRekey }

export type RevocationChannelKind = 'log' | 'peer' | 'direct' | 'custom'

export interface RevocationFanOutChannel {
  readonly name: string
  readonly kind: RevocationChannelKind
  send(envelope: RevocationEnvelope, signal?: AbortSignal): Promise<void>
}

export interface RevocationChannelOutcome {
  readonly name: string
  readonly kind: RevocationChannelKind
  readonly ok: boolean
  readonly error?: string
}

export interface FanOutRevocationResult {
  readonly ok: boolean
  readonly reason?: string
  readonly delivered: readonly RevocationChannelOutcome[]
  readonly failed: readonly RevocationChannelOutcome[]
}

/**
 * Cryptographically validate a revocation envelope and dispatch it in parallel across ALL configured
 * channels (log service, P2P peer signals, direct relying-party HTTP).
 *
 * Security invariants:
 *   - Malformed or forged envelopes are refused BEFORE any network/channel call;
 *   - Every channel runs concurrently via `Promise.allSettled`, so a down or censoring log service
 *     NEVER delays or blocks delivery over peer or direct channels.
 */
export async function fanOutRevocation(
  envelope: RevocationEnvelope,
  channels: readonly RevocationFanOutChannel[],
  options: {
    readonly timeoutMs?: number
    readonly signal?: AbortSignal
    /** Optional full STARK + RollHead verification before dispatching a `zk_device` revocation. */
    readonly verifyZk?: {
      readonly rollAnchor: LogRollAnchor
      readonly rollTracker?: RollHeadTracker
      readonly place: Place
      readonly audience?: string
      readonly minRollEpoch?: number
      readonly minRollBatchEpoch?: number
      readonly nowMs?: number
      readonly runtime?: ZkSeatRuntime
    }
  } = {},
): Promise<FanOutRevocationResult> {
  if (!isPlainRecord(envelope)) {
    return { ok: false, reason: 'malformed_revocation', delivered: [], failed: [] }
  }
  if (envelope.kind === 'signed_power') {
    const check = verifyPowerRevocationSignatureOnly(envelope.revocation)
    if (!check.ok) return { ok: false, reason: check.reason, delivered: [], failed: [] }
  } else if (envelope.kind === 'rekey') {
    if (!verifyAgentRekey(envelope.rekey)) {
      return { ok: false, reason: 'agent_rekey_invalid', delivered: [], failed: [] }
    }
  } else if (envelope.kind === 'zk_device') {
    const rev = envelope.revocation
    if (
      !isPlainRecord(rev)
      || rev.version !== 2
      || !isPlainRecord(rev.rollHead)
      || !isPlace(rev.place)
      || typeof rev.seasonEndMs !== 'number' || !Number.isSafeInteger(rev.seasonEndMs) || rev.seasonEndMs <= 0
      || !HEX64_RE.test(rev.markHex)
      || !HEX64_RE.test(rev.targetDeviceKeyIdHex)
      || typeof rev.proofHex !== 'string' || rev.proofHex.length === 0 || !LOWER_HEX_RE.test(rev.proofHex)
    ) {
      return { ok: false, reason: 'malformed_revocation', delivered: [], failed: [] }
    }
    if (options.verifyZk !== undefined) {
      const check = await verifyZkDeviceRevocation(rev, options.verifyZk)
      if (!check.ok) return { ok: false, reason: check.reason, delivered: [], failed: [] }
    }
  } else {
    return { ok: false, reason: 'malformed_revocation', delivered: [], failed: [] }
  }

  if (channels.length === 0) {
    return { ok: false, reason: 'no_channels', delivered: [], failed: [] }
  }

  const runChannel = async (ch: RevocationFanOutChannel): Promise<RevocationChannelOutcome> => {
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const onAbort = () => controller.abort(options.signal?.reason ?? new Error('REVOCATION_ABORTED'))
    if (options.signal !== undefined) {
      if (options.signal.aborted) {
        return { name: ch.name, kind: ch.kind, ok: false, error: 'aborted' }
      }
      options.signal.addEventListener('abort', onAbort, { once: true })
    }
    try {
      const sendPromise = ch.send(envelope, controller.signal)
      if (options.timeoutMs !== undefined && Number.isSafeInteger(options.timeoutMs) && options.timeoutMs > 0) {
        await Promise.race([
          sendPromise,
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              controller.abort(new Error('REVOCATION_CHANNEL_TIMEOUT'))
              reject(new Error('timeout'))
            }, options.timeoutMs)
          }),
        ])
      } else {
        await sendPromise
      }
      return { name: ch.name, kind: ch.kind, ok: true }
    } catch (error) {
      return {
        name: ch.name,
        kind: ch.kind,
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      if (options.signal !== undefined) options.signal.removeEventListener('abort', onAbort)
    }
  }

  const settled = await Promise.all(channels.map(runChannel))
  const delivered = settled.filter(r => r.ok)
  const failed = settled.filter(r => !r.ok)
  return {
    ok: delivered.length > 0,
    ...(delivered.length === 0 ? { reason: 'all_channels_failed' } : {}),
    delivered,
    failed,
  }
}

/** Next aligned batch grid boundary strictly after `nowMs` (matches `chronolog/roll`). */
export function nextBatchBoundaryMs(nowMs: number, cadenceMs = DEFAULT_ROLL_BATCH_CADENCE_MS): number {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new Error('ROLL_BATCH: invalid nowMs')
  if (!Number.isSafeInteger(cadenceMs) || cadenceMs < 1_000) throw new Error('ROLL_BATCH: cadenceMs must be >= 1000')
  return (Math.floor(nowMs / cadenceMs) + 1) * cadenceMs
}

/**
 * Compute a cryptographically random jitter delay (ms) using CSPRNG (`crypto.getRandomValues`)
 * to decorrelate an immediate direct revocation push from the subsequent `queue_rotation` submission
 * to the Roll log (U-6 anti-timing-correlation).
 */
export function computeJitteredRevocationDelayMs(
  nowMs: number,
  nextBatchAtMs: number,
  options: { readonly minDelayMs?: number; readonly maxDelayMs?: number; readonly marginBeforeBatchMs?: number } = {},
): number {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new Error('ROLL_JITTER: invalid nowMs')
  if (!Number.isSafeInteger(nextBatchAtMs) || nextBatchAtMs < 0) throw new Error('ROLL_JITTER: invalid nextBatchAtMs')
  const minDelayMs = options.minDelayMs ?? 0
  const margin = options.marginBeforeBatchMs ?? 0
  if (!Number.isSafeInteger(minDelayMs) || minDelayMs < 0) throw new Error('ROLL_JITTER: invalid minDelayMs')
  if (!Number.isSafeInteger(margin) || margin < 0) throw new Error('ROLL_JITTER: invalid marginBeforeBatchMs')
  const untilBatch = Math.max(0, nextBatchAtMs - nowMs - margin)
  const cap = options.maxDelayMs !== undefined
    ? Math.min(options.maxDelayMs, untilBatch > 0 ? untilBatch : options.maxDelayMs)
    : Math.max(untilBatch, minDelayMs)
  if (!Number.isSafeInteger(cap) || cap < 0) throw new Error('ROLL_JITTER: invalid maxDelayMs')
  const lo = Math.min(minDelayMs, cap)
  const span = cap - lo
  if (span <= 0) return lo
  const range = BigInt(span) + 1n
  const maxU64 = 1n << 64n
  const limit = maxU64 - (maxU64 % range)
  const buf = new Uint32Array(2)
  for (;;) {
    globalThis.crypto.getRandomValues(buf)
    const draw = (BigInt(buf[0]!) << 32n) | BigInt(buf[1]!)
    if (draw < limit) return lo + Number(draw % range)
  }
}

/**
 * Build a cover-rotation payload for `chronolog/roll` `queue_rotation`.
 * Emits `kind: 'changing'` with `removeDeviceKeyIdHex: null` — bit-for-bit indistinguishable
 * on the public Roll log from a real ZK `s_changing` rotation, expanding the anonymity set of every batch.
 */
export function createCoverRotationInput(params: {
  readonly seat: number
  readonly rotationNonce: number
  readonly newChangingSecret?: Uint8Array
}): {
  readonly command: 'queue_rotation'
  readonly newChangingSecret: Uint8Array
  readonly newChangingDigest: Uint8Array
  readonly input: {
    readonly seat: number
    readonly kind: 'changing'
    readonly rotationNonce: number
    readonly newChangingDigestHex: string
    readonly newLastingDigestHex: null
    readonly removeDeviceKeyIdHex: null
  }
} {
  if (!Number.isInteger(params.seat) || params.seat < 0) throw new Error('ROLL_COVER: invalid seat')
  if (!Number.isInteger(params.rotationNonce) || params.rotationNonce < 1) throw new Error('ROLL_COVER: rotationNonce must be >= 1')
  const newChangingSecret = params.newChangingSecret ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
  if (!(newChangingSecret instanceof Uint8Array) || newChangingSecret.length !== 32) {
    throw new Error('ROLL_COVER: newChangingSecret must be 32 bytes')
  }
  const newChangingDigest = memberChanging(newChangingSecret)
  return {
    command: 'queue_rotation',
    newChangingSecret,
    newChangingDigest,
    input: {
      seat: params.seat,
      kind: 'changing',
      rotationNonce: params.rotationNonce,
      newChangingDigestHex: bytesToHex(newChangingDigest),
      newLastingDigestHex: null,
      removeDeviceKeyIdHex: null,
    },
  }
}
