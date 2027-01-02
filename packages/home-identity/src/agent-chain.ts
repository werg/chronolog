/**
 * Standing Agent Power Chains over `@chronolog/authority` (`Power`, `chainPowerProblem`, `ChainRights` / `rights.wasm`).
 *
 * One delegation model shared with Chronolog logs:
 *   - `StandingParent`: `named` (verified live against the Roll — human may be offline), `zk_pseudonym`
 *     (keyless STARK `ZkFacetCredential`), or `vouched` (trusted ML-DSA-65 vouch issuer).
 *   - `SignedAgentPowerLink`: domain-separated (`chronolog/agent-power-link/v1:`) loan link carrying
 *     Chronolog `Power[]` (`who: '@guest'`, `from: 'me'`, validated with `chainPowerProblem(p, 'lends')`),
 *     plus append-only offline self-rotations (`rekeys`).
 *   - `SignedAgentRekey`: dual-signed self-rekey (`chronolog/agent-rekey/v1:` + `chronolog/agent-rekey-accept/v1:`)
 *     preserving `agentAccountId` while retiring the old key. It names the helpers of the old key that go on (`keeps`):
 *     a link says itself when it was signed, so no date tells one that was made before the rotation from one made after it.
 *
 * An agent's account is that of the key its link was signed for (`markToUuid` of its key id): nobody names another's. Only the
 * first link under a vouched parent has the account that its trusted issuer says.
 *   - `SignedPowerRevocation`: domain-separated (`chronolog/power-revocation/v1:`) instant revocation of a
 *     key or power by an ancestor key, the target key itself, or a trusted vouch issuer.
 *
 * Zero mirrored attenuation engine: all power attenuation, `lends`, `MAX_LOANS = 8`, `until`, `except`,
 * `laws`, `only` narrowings, `tied`, place narrowing, and `DeclaredWord.lend` (`'never' | 'once'`)
 * are evaluated directly by `evaluatePowers` (`@chronolog/authority/chain-rights` -> `rights.wasm`).
 */
import {
  isSignatureHex,
  isSigningPublicKeyHex,
  MAX_LOANS,
  MLDSA65_PUBLIC_KEY_BYTES,
  chainPowerProblem,
  narrowingsOf,
  type Place,
  type Power,
  type RowId,
} from '@chronolog/authority'
import {
  evaluatePowers,
  type ChainPowerLink,
  type ChainRights,
  type DeclaredWords,
} from '@chronolog/authority/chain-rights'
import {
  bytesToHex,
  concatBytes,
  encodeCanonicalCbor,
  hexToBytes,
  principalIdSync,
  sha256Sync,
  utf8,
  type StepName,
} from '@chronolog/canonical'
import { markToUuid } from '@chronolog/zk-seat'
import { signBytes, verifyBytes, type MlDsaKeyPair } from './device-keys.js'
import {
  canonicalPowerCbor,
  CLOCK_SKEW_MS,
  type ZkFacetCredential,
} from './home-facets.js'

const STANDING_PARENT_DOMAIN = 'chronolog/standing-parent/v1:'
const AGENT_POWER_LINK_DOMAIN = 'chronolog/agent-power-link/v1:'
const AGENT_REKEY_DOMAIN = 'chronolog/agent-rekey/v1:'
const AGENT_REKEY_ACCEPT_DOMAIN = 'chronolog/agent-rekey-accept/v1:'
const POWER_REVOCATION_DOMAIN = 'chronolog/power-revocation/v1:'
const AGENT_CHAIN_DOMAIN = 'chronolog/agent-chain/v1:'
const HEX64 = /^[0-9a-f]{64}$/u

/** Maximum number of self-rekeys allowed on a single link (bounds verification work). */
export const MAX_AGENT_REKEYS = 64
/** Maximum number of helper links that one rekey keeps. */
export const MAX_KEPT_HELPERS = 1024
const MAX_LINK_POWERS = 64

/** Human standing parent whose device is verified live against the Membership Roll (human may be offline). */
export interface NamedStandingParent {
  readonly kind: 'named'
  readonly rollLogId: string
  readonly accountId: string
  readonly devicePublicKeyHex: string
}

/** Keyless ZK pseudonym standing parent backed by a verified Plonky3 STARK `ZkFacetCredential`. */
export interface ZkPseudonymStandingParent {
  readonly kind: 'zk_pseudonym'
  readonly credential: ZkFacetCredential
}

/** Vouched standing parent issued by a trusted ML-DSA-65 vouch key (e.g. browser approval or server worker). */
export interface VouchedStandingParent {
  readonly kind: 'vouched'
  readonly issuerPublicKeyHex: string
  readonly accountId: string
  readonly issuedAtMs: number
}

export type StandingParent =
  | NamedStandingParent
  | ZkPseudonymStandingParent
  | VouchedStandingParent

/** Strictly self-rekey: both old and new agent keys sign, preserving `agentAccountId`. */
export interface SignedAgentRekey {
  readonly version: 1
  readonly agentAccountId: string
  readonly fromPublicKeyHex: string
  readonly toPublicKeyHex: string
  readonly rotatedAtMs: number
  /** `powerIdHex` of each link that `fromPublicKeyHex` signed and that goes on, ascending. Any other of that key ends with it. */
  readonly keeps: readonly RowId[]
  /** Hash (`agentRekeyHashHex`) of the immediately preceding rekey on this link (omitted on the first rekey). */
  readonly prevRekeyHashHex?: RowId
  readonly signatureHex: string
  readonly acceptSignatureHex: string
}

/** One signed power-loan link in a `StandingAgentChain` (depth 0 from parent, or depth 1..7 from parent agent). */
export interface SignedAgentPowerLink {
  readonly version: 1
  readonly issuerPublicKeyHex: string
  readonly agentAccountId: string
  readonly agentPublicKeyHex: string
  readonly label: string
  readonly powers: readonly Power[]
  readonly issuedAtMs: number
  readonly rekeys: readonly SignedAgentRekey[]
  readonly signatureHex: string
}

/** Standing sign-in chain presented by an agent or helper (human offline after signing Link 0). */
export interface StandingAgentChain {
  readonly version: 1
  readonly parent: StandingParent
  readonly links: readonly SignedAgentPowerLink[]
}

/** Signed instant revocation of a key or power (valid when issuer is in `endedBy` or `trustedVouchIssuers`). */
export interface SignedPowerRevocation {
  readonly version: 1
  readonly targetKind: 'key' | 'power'
  readonly targetIdHex: string
  readonly issuerPublicKeyHex: string
  readonly revokedAtMs: number
  readonly signatureHex: string
}

/** Live Roll verification query for a `NamedStandingParent`. */
export interface NamedDeviceCheck {
  readonly rollLogId: string
  readonly accountId: string
  readonly deviceKeyIdHex: string
  readonly audience: string
  readonly atMs: number
}

/** Live Roll verification result for a `NamedStandingParent`. */
export interface VerifiedNamedDevice {
  /** Membership expiry in ms (must be > `atMs`). */
  readonly validUntilMs: number
  readonly seat?: number | null
  readonly rollEpoch?: number
  readonly rollBatchEpoch?: number
  readonly rollThroughMs?: number
  readonly rollStep?: StepName
  readonly rollRootHex?: string
  /** Optional ceiling powers for this device (defaults to `[{ who: '@guest', may: ['*'], at: '/' }]`). */
  readonly powers?: readonly Power[]
}

/** Revocation query passed to `VerifySignInOptions.isRevoked` across devices, links, keys, rekeys, and `made_by`. */
export type RevocationQuery =
  | {
      readonly targetKind: 'key'
      readonly targetIdHex: string
      readonly place: Place
      readonly role: 'device' | 'agent' | 'superseded_rekey'
      /** For `role: 'superseded_rekey'`: the next key id that replaced `targetIdHex` in `link.rekeys`. */
      readonly rekeyToKeyIdHex?: string
      /** For `role: 'superseded_rekey'`: canonical hash (`agentRekeyHashHex`) of that rekey. */
      readonly rekeyDigestHex?: RowId
      readonly responsibleId: string
      readonly markHex: string | null
      readonly endedBy: readonly string[]
    }
  | {
      readonly targetKind: 'power'
      readonly targetIdHex: string
      readonly place: Place
      readonly responsibleId: string
      readonly markHex: string | null
      readonly endedBy: readonly string[]
    }
  | {
      readonly targetKind: 'made_by'
      readonly responsibleId: string
      readonly issuedAtMs: number
      readonly place: Place
      readonly markHex: string | null
    }

const isArray = (v: unknown): boolean => Array.isArray(v)

function isRecord(value: unknown): value is Record<string, unknown> {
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

function requireValidPublicKeyBytes(hex: string, label: string): Uint8Array {
  if (!isSigningPublicKeyHex(hex)) {
    throw new Error(`${label}: invalid ML-DSA-65 public key`)
  }
  return hexToBytes(hex)
}

function parentPublicKeyHex(parent: StandingParent): string {
  switch (parent.kind) {
    case 'named': return parent.devicePublicKeyHex
    case 'zk_pseudonym': return parent.credential.deviceFacetPublicKeyHex
    case 'vouched': return parent.issuerPublicKeyHex
  }
}

/** Deterministic 64-hex digest binding Link 0 to its exact `StandingParent`. */
export function standingParentIdHex(parent: StandingParent): string {
  switch (parent.kind) {
    case 'named': {
      if (
        typeof parent.rollLogId !== 'string' || !parent.rollLogId.isWellFormed()
        || typeof parent.accountId !== 'string' || parent.accountId.length === 0 || !parent.accountId.isWellFormed()
      ) {
        throw new Error('AGENT_CHAIN: invalid named standing parent')
      }
      const keyIdHex = bytesToHex(principalIdSync(requireValidPublicKeyBytes(parent.devicePublicKeyHex, 'AGENT_CHAIN')))
      return bytesToHex(
        sha256Sync(
          concatBytes(
            utf8(STANDING_PARENT_DOMAIN),
            encodeCanonicalCbor(['named', parent.rollLogId, parent.accountId, keyIdHex]),
          ),
        ),
      )
    }
    case 'zk_pseudonym': {
      const cred = parent.credential
      if (
        !isRecord(cred.rollHead)
        || typeof cred.rollHead.rollLogId !== 'string' || !cred.rollHead.rollLogId.isWellFormed()
        || typeof cred.rollHead.domain !== 'string' || !cred.rollHead.domain.isWellFormed()
        || typeof cred.rollHead.topic !== 'string' || !cred.rollHead.topic.isWellFormed()
        || typeof cred.place !== 'string' || !cred.place.isWellFormed()
        || typeof cred.audience !== 'string' || !cred.audience.isWellFormed()
        || !Number.isSafeInteger(cred.facetSlot) || cred.facetSlot < 0
        || !Number.isSafeInteger(cred.seasonEndMs) || cred.seasonEndMs < 0
        || typeof cred.markHex !== 'string' || !HEX64.test(cred.markHex)
        || typeof cred.deviceFacetKeyIdHex !== 'string' || !HEX64.test(cred.deviceFacetKeyIdHex)
        || typeof cred.powersHash !== 'string' || !HEX64.test(cred.powersHash)
      ) {
        throw new Error('AGENT_CHAIN: invalid zk_pseudonym standing parent')
      }
      return bytesToHex(
        sha256Sync(
          concatBytes(
            utf8(STANDING_PARENT_DOMAIN),
            encodeCanonicalCbor([
              'zk_pseudonym',
              cred.rollHead.rollLogId,
              cred.rollHead.domain,
              cred.rollHead.topic,
              cred.place,
              cred.audience,
              BigInt(cred.facetSlot),
              cred.markHex,
              cred.deviceFacetKeyIdHex,
              cred.powersHash,
              BigInt(cred.seasonEndMs),
            ]),
          ),
        ),
      )
    }
    case 'vouched': {
      if (
        typeof parent.accountId !== 'string' || parent.accountId.length === 0 || !parent.accountId.isWellFormed()
        || !Number.isSafeInteger(parent.issuedAtMs) || parent.issuedAtMs < 0
      ) {
        throw new Error('AGENT_CHAIN: invalid vouched standing parent')
      }
      const keyIdHex = bytesToHex(principalIdSync(requireValidPublicKeyBytes(parent.issuerPublicKeyHex, 'AGENT_CHAIN')))
      return bytesToHex(
        sha256Sync(
          concatBytes(
            utf8(STANDING_PARENT_DOMAIN),
            encodeCanonicalCbor(['vouched', keyIdHex, parent.accountId, BigInt(parent.issuedAtMs)]),
          ),
        ),
      )
    }
  }
}

/** Canonical unsigned CBOR payload signed by `link.issuerPublicKeyHex` (excludes mutable `rekeys` and `signatureHex`). */
export function agentPowerLinkUnsignedBytes(
  link: Omit<SignedAgentPowerLink, 'rekeys' | 'signatureHex'>,
  parentContextHex: string,
): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(link.version),
    parentContextHex,
    link.issuerPublicKeyHex,
    link.agentAccountId,
    link.agentPublicKeyHex,
    link.label,
    link.powers.map(canonicalPowerCbor),
    BigInt(link.issuedAtMs),
  ])
}

/** Content-addressed 64-hex `powerIdHex` of a link (stable across `SignedAgentRekey` appends). */
export function linkPowerIdHex(
  link: Omit<SignedAgentPowerLink, 'rekeys' | 'signatureHex'>,
  parent: StandingParent | string,
): RowId {
  const parentContextHex = typeof parent === 'string' ? parent : standingParentIdHex(parent)
  if (!HEX64.test(parentContextHex)) throw new Error('AGENT_CHAIN: parentContextHex must be 64 lowercase hex')
  return bytesToHex(
    sha256Sync(concatBytes(utf8(AGENT_POWER_LINK_DOMAIN), agentPowerLinkUnsignedBytes(link, parentContextHex))),
  )
}

/** Deterministic RFC 9562 UUIDv8 for a 64-hex `powerIdHex`. */
export function powerIdToUuid(powerIdHex: RowId): string {
  if (!HEX64.test(powerIdHex)) throw new Error('AGENT_CHAIN: powerIdHex must be 64 lowercase hex')
  return markToUuid(hexToBytes(powerIdHex))
}

/** All `powerIdHex` values along `chain.links` from Link 0 to the terminal link. */
export function chainPowerIds(chain: StandingAgentChain): readonly RowId[] {
  const out: RowId[] = []
  let prevContextHex = standingParentIdHex(chain.parent)
  for (const link of chain.links) {
    const id = linkPowerIdHex(link, prevContextHex)
    out.push(id)
    prevContextHex = id
  }
  return out
}

/**
 * Digest of all that a chain is presented with, which the agent signs with each challenge: the parent, and the signature of every
 * link and rekey (a credential's by its proof). So nothing can be taken out or put in the place of another on the way.
 */
export function chainDigestHex(chain: StandingAgentChain): string {
  const credential = chain.parent.kind === 'zk_pseudonym' ? chain.parent.credential : null
  return bytesToHex(
    sha256Sync(
      concatBytes(
        utf8(AGENT_CHAIN_DOMAIN),
        encodeCanonicalCbor([
          standingParentIdHex(chain.parent),
          credential === null
            ? null
            : [credential.powersHash, credential.season, credential.rollHead.shownHex, credential.rollHead.seatsRootHex, credential.proofHex],
          chain.links.map(link => [link.signatureHex, link.rekeys.map(r => [r.signatureHex, r.acceptSignatureHex])]),
        ]),
      ),
    ),
  )
}

/** Current active ML-DSA-65 public key & keyId of `link` (after applying `link.rekeys`). */
export function activeKeyOfLink(link: SignedAgentPowerLink): { readonly publicKeyHex: string; readonly keyIdHex: string } {
  const publicKeyHex = link.rekeys.length > 0
    ? link.rekeys[link.rekeys.length - 1]!.toPublicKeyHex
    : link.agentPublicKeyHex
  const pub = requireValidPublicKeyBytes(publicKeyHex, 'AGENT_CHAIN')
  return { publicKeyHex, keyIdHex: bytesToHex(principalIdSync(pub)) }
}

function agentRekeyUnsignedBytes(r: Omit<SignedAgentRekey, 'signatureHex' | 'acceptSignatureHex'>): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(r.version),
    r.agentAccountId,
    r.fromPublicKeyHex,
    r.toPublicKeyHex,
    BigInt(r.rotatedAtMs),
    [...r.keeps],
    r.prevRekeyHashHex ?? null,
  ])
}

/** Canonical 64-hex hash of a `SignedAgentRekey` (hash-chains consecutive rekeys and pins `keeps` against equivocation). */
export function agentRekeyHashHex(rekey: Omit<SignedAgentRekey, 'signatureHex' | 'acceptSignatureHex'>): RowId {
  return bytesToHex(
    sha256Sync(concatBytes(utf8(AGENT_REKEY_DOMAIN), agentRekeyUnsignedBytes(rekey))),
  )
}

/** Ascending `powerIdHex` values, each once. */
function isKeptList(keeps: unknown): keeps is readonly RowId[] {
  return Array.isArray(keeps)
    && keeps.length <= MAX_KEPT_HELPERS
    && (keeps as unknown[]).every((id, i, all) => typeof id === 'string' && HEX64.test(id) && (i === 0 || (all[i - 1] as string) < id))
}

/** Sign a dual-signed self-rekey rotating an agent's key from `fromKey` to `toKey` without changing `agentAccountId`. */
export function signAgentRekey(params: {
  readonly agentAccountId: string
  readonly fromKey: MlDsaKeyPair
  readonly toKey: MlDsaKeyPair
  /** The links that `fromKey` signed and that shall go on (`linkPowerIdHex`). */
  readonly keeps: readonly RowId[]
  /** Hash (`agentRekeyHashHex`) of the immediately preceding rekey on this link (omit on the first rekey). */
  readonly prevRekeyHashHex?: RowId
  readonly rotatedAtMs?: number
}): SignedAgentRekey {
  if (
    typeof params.agentAccountId !== 'string'
    || params.agentAccountId.length === 0
    || params.agentAccountId.length > 256
    || !params.agentAccountId.isWellFormed()
  ) {
    throw new Error('AGENT_REKEY: agentAccountId must be 1..256 chars')
  }
  if (params.fromKey.keyIdHex === params.toKey.keyIdHex) {
    throw new Error('AGENT_REKEY: toKey must differ from fromKey')
  }
  const rotatedAtMs = params.rotatedAtMs ?? Date.now()
  if (!Number.isSafeInteger(rotatedAtMs) || rotatedAtMs < 0) {
    throw new Error('AGENT_REKEY: rotatedAtMs must be a non-negative safe integer')
  }
  const keeps = [...new Set(params.keeps)].sort()
  if (!isKeptList(keeps)) {
    throw new Error(`AGENT_REKEY: keeps must be up to ${MAX_KEPT_HELPERS} ids of links`)
  }
  if (params.prevRekeyHashHex !== undefined && (typeof params.prevRekeyHashHex !== 'string' || !HEX64.test(params.prevRekeyHashHex))) {
    throw new Error('AGENT_REKEY: prevRekeyHashHex must be 64 lowercase hex')
  }
  const unsigned: Omit<SignedAgentRekey, 'signatureHex' | 'acceptSignatureHex'> = {
    version: 1,
    agentAccountId: params.agentAccountId,
    fromPublicKeyHex: bytesToHex(params.fromKey.publicKey),
    toPublicKeyHex: bytesToHex(params.toKey.publicKey),
    rotatedAtMs,
    keeps,
    ...(params.prevRekeyHashHex !== undefined ? { prevRekeyHashHex: params.prevRekeyHashHex } : {}),
  }
  const payload = agentRekeyUnsignedBytes(unsigned)
  return {
    ...unsigned,
    signatureHex: bytesToHex(signBytes(params.fromKey, AGENT_REKEY_DOMAIN, payload)),
    acceptSignatureHex: bytesToHex(signBytes(params.toKey, AGENT_REKEY_ACCEPT_DOMAIN, payload)),
  }
}

/** Verify a standalone `SignedAgentRekey` (both old-key and new-key domain-separated ML-DSA-65 signatures). */
export function verifyAgentRekey(rekey: SignedAgentRekey, nowMs?: number): boolean {
  if (!isRecord(rekey) || rekey.version !== 1) return false
  if (
    typeof rekey.agentAccountId !== 'string'
    || rekey.agentAccountId.length === 0
    || rekey.agentAccountId.length > 256
    || !rekey.agentAccountId.isWellFormed()
  ) {
    return false
  }
  if (!Number.isSafeInteger(rekey.rotatedAtMs) || rekey.rotatedAtMs < 0) return false
  if (!isKeptList(rekey.keeps)) return false
  if (rekey.prevRekeyHashHex !== undefined && (typeof rekey.prevRekeyHashHex !== 'string' || !HEX64.test(rekey.prevRekeyHashHex))) {
    return false
  }
  if (nowMs !== undefined && (!Number.isSafeInteger(nowMs) || rekey.rotatedAtMs > nowMs + CLOCK_SKEW_MS)) return false
  if (
    !isSigningPublicKeyHex(rekey.fromPublicKeyHex)
    || !isSigningPublicKeyHex(rekey.toPublicKeyHex)
    || !isSignatureHex(rekey.signatureHex)
    || !isSignatureHex(rekey.acceptSignatureHex)
  ) {
    return false
  }
  const fromPub = hexToBytes(rekey.fromPublicKeyHex)
  const toPub = hexToBytes(rekey.toPublicKeyHex)
  const sig = hexToBytes(rekey.signatureHex)
  const acceptSig = hexToBytes(rekey.acceptSignatureHex)
  if (bytesToHex(principalIdSync(fromPub)) === bytesToHex(principalIdSync(toPub))) return false
  const payload = agentRekeyUnsignedBytes({
    version: rekey.version,
    agentAccountId: rekey.agentAccountId,
    fromPublicKeyHex: rekey.fromPublicKeyHex,
    toPublicKeyHex: rekey.toPublicKeyHex,
    rotatedAtMs: rekey.rotatedAtMs,
    keeps: rekey.keeps,
    ...(rekey.prevRekeyHashHex !== undefined ? { prevRekeyHashHex: rekey.prevRekeyHashHex } : {}),
  })
  return verifyBytes(fromPub, AGENT_REKEY_DOMAIN, payload, sig)
    && verifyBytes(toPub, AGENT_REKEY_ACCEPT_DOMAIN, payload, acceptSig)
}

/**
 * Sign one link of a `StandingAgentChain` (Link 0 from a `StandingParent`, or Link 1..7 from `{ powerIdHex }`).
 * Every power is validated with `chainPowerProblem(p, 'lends')` (`who: '@guest'`, `from: 'me'`, supports `only` narrowings, no `modes`, no roles).
 */
export function signAgentPowerLink(params: {
  readonly issuerKey: MlDsaKeyPair
  readonly parent: StandingParent | { readonly powerIdHex: RowId }
  /** Only under a vouched parent: any other link's account is that of `agentPublicKey`. */
  readonly agentAccountId?: string
  readonly agentPublicKey: Uint8Array
  readonly label: string
  readonly powers: readonly Power[]
  readonly issuedAtMs?: number
}): SignedAgentPowerLink {
  const issuedAtMs = params.issuedAtMs ?? Date.now()
  if (!Number.isSafeInteger(issuedAtMs) || issuedAtMs < 0) {
    throw new Error('AGENT_LINK: issuedAtMs must be a non-negative safe integer')
  }
  if (typeof params.label !== 'string' || params.label.length === 0 || params.label.length > 256 || !params.label.isWellFormed()) {
    throw new Error('AGENT_LINK: label must be 1..256 chars')
  }
  if (!(params.agentPublicKey instanceof Uint8Array) || params.agentPublicKey.length !== MLDSA65_PUBLIC_KEY_BYTES) {
    throw new Error('AGENT_LINK: agentPublicKey must be a valid ML-DSA-65 public key')
  }
  if (!isArray(params.powers) || params.powers.length === 0 || params.powers.length > MAX_LINK_POWERS) {
    throw new Error(`AGENT_LINK: powers must contain 1..${MAX_LINK_POWERS} entries`)
  }
  for (let i = 0; i < params.powers.length; i++) {
    const p = params.powers[i]!
    const problem = chainPowerProblem(p, 'lends')
    if (problem !== null) throw new Error(`AGENT_LINK: powers[${i}]: ${problem}`)
    if (p.until !== undefined && p.until <= issuedAtMs) {
      throw new Error(`AGENT_LINK: powers[${i}].until must be after issuedAtMs`)
    }
  }

  const issuerPublicKeyHex = bytesToHex(params.issuerKey.publicKey)
  let parentContextHex: string
  let responsibleId: string | null = null
  if ('kind' in params.parent) {
    const expectedPubHex = parentPublicKeyHex(params.parent)
    if (expectedPubHex !== issuerPublicKeyHex) {
      throw new Error('AGENT_LINK: issuerKey does not match StandingParent public key')
    }
    if (params.parent.kind === 'vouched' && issuedAtMs < params.parent.issuedAtMs) {
      throw new Error('AGENT_LINK: issuedAtMs cannot precede vouched parent issuedAtMs')
    }
    parentContextHex = standingParentIdHex(params.parent)
    responsibleId = params.parent.kind === 'zk_pseudonym'
      ? params.parent.credential.pseudonymUuid
      : params.parent.accountId
  } else {
    if (!HEX64.test(params.parent.powerIdHex)) {
      throw new Error('AGENT_LINK: parent.powerIdHex must be 64 lowercase hex')
    }
    parentContextHex = params.parent.powerIdHex
  }

  const ownAccountId = markToUuid(principalIdSync(params.agentPublicKey))
  const agentAccountId = params.agentAccountId ?? ownAccountId
  if (typeof agentAccountId !== 'string' || agentAccountId.length === 0 || agentAccountId.length > 256 || !agentAccountId.isWellFormed()) {
    throw new Error('AGENT_LINK: agentAccountId must be 1..256 chars')
  }
  if (agentAccountId !== ownAccountId && !('kind' in params.parent && params.parent.kind === 'vouched')) {
    throw new Error('AGENT_LINK: only a vouched parent names an account other than that of agentPublicKey')
  }
  if (responsibleId !== null && agentAccountId === responsibleId) {
    throw new Error('AGENT_LINK: agentAccountId cannot equal responsible accountId')
  }

  const unsigned: Omit<SignedAgentPowerLink, 'rekeys' | 'signatureHex'> = {
    version: 1,
    issuerPublicKeyHex,
    agentAccountId,
    agentPublicKeyHex: bytesToHex(params.agentPublicKey),
    label: params.label,
    powers: params.powers.map(p => ({
      ...p,
      may: [...p.may],
      ...(p.except !== undefined ? { except: [...p.except] } : {}),
      ...(p.laws !== undefined ? { laws: [...p.laws] } : {}),
      ...(p.only !== undefined ? { only: narrowingsOf(p.only).map(n => ({ of: n.of, any: [...n.any] })) } : {}),
    })),
    issuedAtMs,
  }
  const sig = signBytes(params.issuerKey, AGENT_POWER_LINK_DOMAIN, agentPowerLinkUnsignedBytes(unsigned, parentContextHex))
  return { ...unsigned, rekeys: [], signatureHex: bytesToHex(sig) }
}

/** Append a verified `SignedAgentRekey` to `chain.links[linkIndex]` (default: terminal link) without mutating `chain`. */
export function appendAgentRekey(
  chain: StandingAgentChain,
  rekey: SignedAgentRekey,
  linkIndex = chain.links.length - 1,
): StandingAgentChain {
  if (!Number.isInteger(linkIndex) || linkIndex < 0 || linkIndex >= chain.links.length) {
    throw new Error(`AGENT_REKEY: invalid linkIndex ${linkIndex}`)
  }
  const link = chain.links[linkIndex]!
  if (link.rekeys.length >= MAX_AGENT_REKEYS) {
    throw new Error(`AGENT_REKEY: link exceeds ${MAX_AGENT_REKEYS} rekeys`)
  }
  if (rekey.agentAccountId !== link.agentAccountId) {
    throw new Error('AGENT_REKEY: agentAccountId does not match target link')
  }
  const active = activeKeyOfLink(link)
  if (rekey.fromPublicKeyHex !== active.publicKeyHex) {
    throw new Error('AGENT_REKEY: fromPublicKeyHex does not match current active key')
  }
  const prevAtMs = link.rekeys.length > 0 ? link.rekeys[link.rekeys.length - 1]!.rotatedAtMs : link.issuedAtMs
  if (rekey.rotatedAtMs < prevAtMs) {
    throw new Error('AGENT_REKEY: rotatedAtMs must be monotonic')
  }
  if (!verifyAgentRekey(rekey)) {
    throw new Error('AGENT_REKEY: invalid rekey signature')
  }
  const toKeyIdHex = bytesToHex(principalIdSync(hexToBytes(rekey.toPublicKeyHex)))
  const seen = new Set<string>([
    bytesToHex(principalIdSync(requireValidPublicKeyBytes(parentPublicKeyHex(chain.parent), 'AGENT_REKEY'))),
  ])
  for (const l of chain.links) {
    seen.add(bytesToHex(principalIdSync(requireValidPublicKeyBytes(l.agentPublicKeyHex, 'AGENT_REKEY'))))
    for (const prev of l.rekeys) {
      seen.add(bytesToHex(principalIdSync(requireValidPublicKeyBytes(prev.toPublicKeyHex, 'AGENT_REKEY'))))
    }
  }
  if (seen.has(toKeyIdHex)) {
    throw new Error('AGENT_REKEY: cannot reuse a prior key')
  }
  if (link.rekeys.length === 0) {
    if (rekey.prevRekeyHashHex !== undefined) {
      throw new Error('AGENT_REKEY: first rekey must not set prevRekeyHashHex')
    }
  } else {
    const expectedPrevHash = agentRekeyHashHex(link.rekeys[link.rekeys.length - 1]!)
    if (rekey.prevRekeyHashHex !== expectedPrevHash) {
      throw new Error('AGENT_REKEY: prevRekeyHashHex does not match previous rekey')
    }
  }
  return {
    ...chain,
    links: chain.links.map((l, idx) => (idx === linkIndex ? { ...l, rekeys: [...l.rekeys, rekey] } : l)),
  }
}

/** Verify one link's signature against `parentContextHex` without throwing. */
export function verifyAgentPowerLinkSignature(
  link: SignedAgentPowerLink,
  parentContextHex: string,
): { readonly ok: true; readonly powerIdHex: RowId; readonly issuerKeyIdHex: string; readonly genesisKeyIdHex: string } | { readonly ok: false; readonly reason: string } {
  if (!isRecord(link) || link.version !== 1 || !HEX64.test(parentContextHex)) {
    return { ok: false, reason: 'agent_delegation_invalid' }
  }
  if (
    typeof link.agentAccountId !== 'string'
    || link.agentAccountId.length === 0
    || link.agentAccountId.length > 256
    || !link.agentAccountId.isWellFormed()
    || typeof link.label !== 'string'
    || link.label.length === 0
    || link.label.length > 256
    || !link.label.isWellFormed()
    || !Number.isSafeInteger(link.issuedAtMs)
    || link.issuedAtMs < 0
    || !isArray(link.powers)
    || link.powers.length === 0
    || link.powers.length > MAX_LINK_POWERS
  ) {
    return { ok: false, reason: 'agent_delegation_invalid' }
  }
  for (const p of link.powers) {
    if (chainPowerProblem(p, 'lends') !== null) return { ok: false, reason: 'invalid_power' }
  }
  if (
    !isSigningPublicKeyHex(link.issuerPublicKeyHex)
    || !isSigningPublicKeyHex(link.agentPublicKeyHex)
    || !isSignatureHex(link.signatureHex)
  ) {
    return { ok: false, reason: 'malformed_hex' }
  }
  const issuerPub = hexToBytes(link.issuerPublicKeyHex)
  const agentPub = hexToBytes(link.agentPublicKeyHex)
  const sig = hexToBytes(link.signatureHex)
  const unsignedBytes = agentPowerLinkUnsignedBytes(link, parentContextHex)
  if (!verifyBytes(issuerPub, AGENT_POWER_LINK_DOMAIN, unsignedBytes, sig)) {
    return { ok: false, reason: 'agent_delegation_invalid' }
  }
  const powerIdHex = bytesToHex(sha256Sync(concatBytes(utf8(AGENT_POWER_LINK_DOMAIN), unsignedBytes)))
  return {
    ok: true,
    powerIdHex,
    issuerKeyIdHex: bytesToHex(principalIdSync(issuerPub)),
    genesisKeyIdHex: bytesToHex(principalIdSync(agentPub)),
  }
}

function powerRevocationUnsignedBytes(r: Omit<SignedPowerRevocation, 'signatureHex'>): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(r.version),
    r.targetKind,
    r.targetIdHex,
    r.issuerPublicKeyHex,
    BigInt(r.revokedAtMs),
  ])
}

/** Sign an instant revocation of a key (`targetKind: 'key'`) or a power link (`targetKind: 'power'`). */
export function signPowerRevocation(params: {
  readonly issuerKey: MlDsaKeyPair
  readonly targetKind: 'key' | 'power'
  readonly targetIdHex: string
  readonly revokedAtMs?: number
}): SignedPowerRevocation {
  if (params.targetKind !== 'key' && params.targetKind !== 'power') {
    throw new Error('POWER_REVOCATION: targetKind must be key or power')
  }
  if (!HEX64.test(params.targetIdHex)) {
    throw new Error('POWER_REVOCATION: targetIdHex must be 64 lowercase hex')
  }
  const revokedAtMs = params.revokedAtMs ?? Date.now()
  if (!Number.isSafeInteger(revokedAtMs) || revokedAtMs < 0) {
    throw new Error('POWER_REVOCATION: revokedAtMs must be a non-negative safe integer')
  }
  const unsigned: Omit<SignedPowerRevocation, 'signatureHex'> = {
    version: 1,
    targetKind: params.targetKind,
    targetIdHex: params.targetIdHex,
    issuerPublicKeyHex: bytesToHex(params.issuerKey.publicKey),
    revokedAtMs,
  }
  const sig = signBytes(params.issuerKey, POWER_REVOCATION_DOMAIN, powerRevocationUnsignedBytes(unsigned))
  return { ...unsigned, signatureHex: bytesToHex(sig) }
}

/**
 * Verify a `SignedPowerRevocation`: its signature, and that the signer may end the target (`endedBy` of the `RevocationQuery`, or a
 * trusted vouch issuer). Never throws on malformed inputs.
 */
export function verifyPowerRevocation(
  revocation: SignedPowerRevocation,
  options: {
    readonly endedBy: readonly string[]
    readonly trustedVouchIssuers?: ReadonlySet<string> | readonly string[]
  },
): { readonly ok: true; readonly issuerKeyIdHex: string } | { readonly ok: false; readonly reason: string } {
  if (!isRecord(revocation) || revocation.version !== 1) return { ok: false, reason: 'malformed_revocation' }
  if (revocation.targetKind !== 'key' && revocation.targetKind !== 'power') {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (typeof revocation.targetIdHex !== 'string' || !HEX64.test(revocation.targetIdHex)) {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (!Number.isSafeInteger(revocation.revokedAtMs) || revocation.revokedAtMs < 0) {
    return { ok: false, reason: 'malformed_revocation' }
  }
  if (!isRecord(options) || !Array.isArray(options.endedBy)) {
    return { ok: false, reason: 'unauthorized_revocation_issuer' }
  }
  if (
    !isSigningPublicKeyHex(revocation.issuerPublicKeyHex)
    || !isSignatureHex(revocation.signatureHex)
  ) {
    return { ok: false, reason: 'malformed_hex' }
  }
  const issuerPub = hexToBytes(revocation.issuerPublicKeyHex)
  const sig = hexToBytes(revocation.signatureHex)
  const payload = powerRevocationUnsignedBytes({
    version: revocation.version,
    targetKind: revocation.targetKind,
    targetIdHex: revocation.targetIdHex,
    issuerPublicKeyHex: revocation.issuerPublicKeyHex,
    revokedAtMs: revocation.revokedAtMs,
  })
  if (!verifyBytes(issuerPub, POWER_REVOCATION_DOMAIN, payload, sig)) {
    return { ok: false, reason: 'invalid_revocation_signature' }
  }
  const issuerKeyIdHex = bytesToHex(principalIdSync(issuerPub))
  if (!options.endedBy.includes(issuerKeyIdHex) && !isTrustedIssuer(options.trustedVouchIssuers, revocation.issuerPublicKeyHex, issuerKeyIdHex)) {
    return { ok: false, reason: 'unauthorized_revocation_issuer' }
  }
  return { ok: true, issuerKeyIdHex }
}

/**
 * The rights of a chain that `verifySignInWithHome` has accepted, evaluated anew through `@chronolog/authority/chain-rights`
 * (`rights.wasm`), such as to ask again after a revocation. It verifies nothing. `rootPowers`: what the parent has now. Callers must
 * ensure `preloadRights()` or `installRights()` has run when using a lazy WASM bundle.
 */
export function evaluateStandingAgentChain(
  chain: StandingAgentChain,
  options: {
    readonly rootPowers: readonly Power[]
    readonly declaredWords?: DeclaredWords
    readonly revokedPowers?: ReadonlySet<RowId>
    readonly revokedParties?: ReadonlySet<string>
  },
): ChainRights {
  if (chain.version !== 1 || chain.links.length === 0 || chain.links.length > MAX_LOANS) {
    throw new Error(`AGENT_CHAIN: chain must have version 1 and 1..${MAX_LOANS} links`)
  }
  const rootWho = chain.parent.kind === 'zk_pseudonym'
    ? chain.parent.credential.pseudonymUuid
    : chain.parent.accountId
  // The ids encode the powers, so their shapes are checked first
  for (const [i, link] of chain.links.entries()) {
    for (const [j, p] of link.powers.entries()) {
      const problem = chainPowerProblem(p, 'lends')
      if (problem !== null) throw new Error(`CHAIN_POWER_INVALID: links[${i}].powers[${j}]: ${problem}`)
    }
  }
  const powerIds = chainPowerIds(chain)
  const links: ChainPowerLink[] = chain.links.map((link, i) => ({
    who: link.agentAccountId,
    id: powerIds[i]!,
    powers: link.powers,
  }))
  return evaluatePowers({ rootWho, links, ...options })
}

export { isTrustedIssuer }
