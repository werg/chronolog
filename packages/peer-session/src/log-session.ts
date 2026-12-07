import {
  bytesToHex,
  equalBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import {
  decryptEpochPayload,
  encryptEpochPayload,
  epochKeyCommitment,
  generateMlKemKeyPair,
  hmacSha256Sync,
  KEY_BOX_SUITE_MLKEM,
  mldsa65PublicKeyFromSeedSync,
  mlkemOpenBase,
  mlkemSealBase,
  signMLDSA65Sync,
  verifyMLDSA65Sync,
} from '@chronolog/crypto'
import {
  evaluateProgram,
  FUEL_AND_NOTIFICATIONS_RULES,
  vInt,
  vString,
} from '@chronolog/datalog'
import type { ReferenceResult } from '@chronolog/datalog'
import {
  CheckpointLadder,
  computeCleanForkDerivationHash,
  reconstructCleanForkDb,
  signClaim,
  verifyClaimSignature,
} from '@chronolog/derivations'
import type {
  ClaimAssertion,
  CleanForkReconstructionResult,
  LadderCheckpoint,
} from '@chronolog/derivations'
import {
  computeDerivationHash,
  computeFactId,
  computeStatementHash,
  decodeKernelCbor,
  decodeSignedFact,
  DomainFoldEngine,
  DomainSettlementTracker,
  encodeEnvelopeOuterPayload,
  encodeKernelCbor,
  verifyEnvelopeOuter,
  verifyStatementSignature,
  encodeSignedFact,
  flowRulePermitsRead,
  NegentropyReconciler,
  signFact,
  signOuterNoticeHeader,
  signStatement,
  verifyOuterNoticeHeader,
  verifySignedFact,
} from '@chronolog/kernel'
import type {
  AuthorityOracle,
  CommandOutcomeRecord,
  CommittedDependencyLinks,
  CrossLogLink,
  DerivationRecord,
  DomainOrderMode,
  DomainProgram,
  EncryptedFactEnvelope,
  FactLabel,
  FactTarget,
  ForeignImportCutRef,
  ForkBaseCut,
  ForkDescriptor,
  ForkLifetime,
  ForkScope,
  NegentropyItem,
  NegentropyMessage,
  OuterNoticeHeader,
  SettlementContract,
  DomainSettlementStatement,
  SettlementStatementBody,
  SignedFact,
} from '@chronolog/kernel'
import type { SqliteBuiltinDriver } from '@chronolog/materializer'
import {
  buildProllyTree,
  createEmptyProllyTree,
  proveProllyLookup,
  verifyProllyProof,
} from '@chronolog/prolly'
import type { ProllyKeyMode, ProllyProof } from '@chronolog/prolly'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { BytesStore } from '@chronolog/records'
import {
  applyAuthorityFact,
  AUTHORITY_DOMAIN,
  AuthorityRegisters,
  createAuthorityFact,
  evaluateAuthority,
  signHostRequest,
  signJoinAttestation,
  verifyHostRequestSignature,
  genesisLogId,
  verifyImportCut,
} from './datalog-authority.js'
import type {
  SourceGenesis,
  AuthorityAssertion,
  AuthorityGenesis,
  AuthorityRejection,
  AuthorityRole,
  HostRequestAction,
  SignedHostRequest,
} from './datalog-authority.js'

// ---------------------------------------------------------------------------
// 1. Identities, PQ Lockboxes, Encryption & Notification Views
// ---------------------------------------------------------------------------

export interface LogPrincipalIdentity {
  readonly publicKey: Uint8Array
  readonly publicKeyHex: string
  readonly signingSeed: Uint8Array
  readonly wrapPublicKey: Uint8Array
  readonly wrapSecretKey: Uint8Array
  readonly accountId?: string
}

export function createLogIdentity(options?: {
  readonly signingSeed?: Uint8Array
  readonly wrapSeed?: Uint8Array
  readonly accountId?: string
}): LogPrincipalIdentity {
  const signingSeed = options?.signingSeed
    ? Uint8Array.from(options.signingSeed)
    : globalThis.crypto.getRandomValues(new Uint8Array(32))
  const publicKey = mldsa65PublicKeyFromSeedSync(signingSeed)
  const kem = generateMlKemKeyPair(options?.wrapSeed)
  return {
    publicKey,
    publicKeyHex: bytesToHex(publicKey),
    signingSeed,
    wrapPublicKey: kem.publicKey,
    wrapSecretKey: kem.secretKey,
    ...(options?.accountId !== undefined ? { accountId: options.accountId } : {}),
  }
}

export interface BootAuthProof {
  readonly principal: Uint8Array
  readonly nonce: string
  readonly issuedAtMs: number
  readonly signature: Uint8Array
}

const BOOT_AUTH_DOMAIN = utf8('chronolog/boot-auth/v3')

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

export function createBootAuthProof(
  identity: LogPrincipalIdentity,
  logId: string,
  nonce: string,
  issuedAtMs: number,
): BootAuthProof {
  const body = encodeKernelCbor({
    logId,
    principal: identity.publicKey,
    nonce,
    issuedAtMs,
  })
  const signature = signMLDSA65Sync(identity.signingSeed, concatBytes(BOOT_AUTH_DOMAIN, body))
  return {
    principal: identity.publicKey,
    nonce,
    issuedAtMs,
    signature,
  }
}

export function verifyBootAuthProof(logId: string, proof: BootAuthProof): boolean {
  try {
    const body = encodeKernelCbor({
      logId,
      principal: proof.principal,
      nonce: proof.nonce,
      issuedAtMs: proof.issuedAtMs,
    })
    return verifyMLDSA65Sync(proof.principal, concatBytes(BOOT_AUTH_DOMAIN, body), proof.signature)
  } catch {
    return false
  }
}

export function generateEpochKey(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(32))
}

export interface GroupLockbox {
  readonly suite: typeof KEY_BOX_SUITE_MLKEM
  readonly group: string
  readonly epoch: number
  readonly recipientHex: string
  readonly keyCommitment: string
  readonly encapsulatedKey: Uint8Array
  readonly ciphertext: Uint8Array
}

export async function sealGroupLockbox(params: {
  readonly logId: string
  readonly group: string
  readonly epoch: number
  readonly epochKey: Uint8Array
  readonly recipientPublicKeyHex: string
  readonly recipientWrapPublicKey: Uint8Array
  /** The recipient's hidden-sender pseudonym seed for this epoch (`createPseudonym().seed`). */
  readonly pseudonymSeed?: Uint8Array
}): Promise<GroupLockbox> {
  const commitment = epochKeyCommitment(params.epochKey)
  if (params.pseudonymSeed !== undefined && params.pseudonymSeed.length !== 32) throw new Error('PSEUDONYM_SEED_INVALID')
  const info = utf8(`chronolog/lockbox/v3:${params.logId}:${params.group}:${params.epoch}`)
  const aad = encodeKernelCbor({
    logId: params.logId,
    group: params.group,
    epoch: params.epoch,
    recipientHex: params.recipientPublicKeyHex,
    keyCommitment: commitment,
  })
  const plaintext =
    params.pseudonymSeed === undefined ? params.epochKey : concatBytes(params.epochKey, params.pseudonymSeed)
  const sealed = await mlkemSealBase(params.recipientWrapPublicKey, plaintext, info, aad)
  return {
    suite: KEY_BOX_SUITE_MLKEM,
    group: params.group,
    epoch: params.epoch,
    recipientHex: params.recipientPublicKeyHex,
    keyCommitment: commitment,
    encapsulatedKey: sealed.encapsulatedKey,
    ciphertext: sealed.ciphertext,
  }
}

/** Open a lockbox: the epoch key, and the recipient's pseudonym seed if one was sealed with it. */
export async function openGroupLockbox(params: {
  readonly logId: string
  readonly lockbox: GroupLockbox
  readonly identity: LogPrincipalIdentity
}): Promise<{ readonly epochKey: Uint8Array; readonly pseudonymSeed?: Uint8Array }> {
  if (params.lockbox.recipientHex !== params.identity.publicKeyHex) {
    throw new Error('LOCKBOX_RECIPIENT_MISMATCH')
  }
  const info = utf8(`chronolog/lockbox/v3:${params.logId}:${params.lockbox.group}:${params.lockbox.epoch}`)
  const aad = encodeKernelCbor({
    logId: params.logId,
    group: params.lockbox.group,
    epoch: params.lockbox.epoch,
    recipientHex: params.lockbox.recipientHex,
    keyCommitment: params.lockbox.keyCommitment,
  })
  const opened = await mlkemOpenBase(
    params.identity.wrapSecretKey,
    params.lockbox.encapsulatedKey,
    params.lockbox.ciphertext,
    info,
    aad,
  )
  if (opened.length !== 32 && opened.length !== 64) throw new Error('LOCKBOX_COMMITMENT_MISMATCH')
  const epochKey = opened.slice(0, 32)
  if (epochKeyCommitment(epochKey) !== params.lockbox.keyCommitment) throw new Error('LOCKBOX_COMMITMENT_MISMATCH')
  return opened.length === 64 ? { epochKey, pseudonymSeed: opened.slice(32) } : { epochKey }
}

/** A hidden-sender pseudonym for one group epoch: its signing seed, public key, and the hash the log lists. */
export function createPseudonym(seed: Uint8Array = globalThis.crypto.getRandomValues(new Uint8Array(32))): {
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
  readonly hash: string
} {
  const publicKey = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, publicKey, hash: pseudonymHash(publicKey) }
}

/** The hash under which a log lists a pseudonym public key. */
export function pseudonymHash(publicKey: Uint8Array): string {
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/pseudonym/v3:'), publicKey)))
}

export function deriveNotifyKey(epochKey: Uint8Array, group: string, epoch: number): Uint8Array {
  return hmacSha256Sync(epochKey, utf8(`chronolog/notify-key/v1:${group}:${epoch}`))
}

export function computeOpaqueNoticeTag(notifyKey: Uint8Array, selector: string): string {
  return bytesToHex(hmacSha256Sync(notifyKey, utf8(selector)))
}

export interface NotificationViewSpec {
  readonly viewHash: string
  readonly version: string
  extractSelectors(fact: SignedFact): readonly string[]
}

export function createNotificationView(
  version: string,
  extractSelectors: (fact: SignedFact) => readonly string[],
): NotificationViewSpec {
  const viewHash = bytesToHex(sha256Sync(utf8(`chronolog/notify-view/v1:${version}`)))
  return { viewHash, version, extractSelectors }
}

export function buildSignedOuterNoticeHeader(params: {
  readonly fact: SignedFact
  readonly group: string
  readonly epoch: number
  readonly epochKey: Uint8Array
  readonly view: NotificationViewSpec
  readonly signer: LogPrincipalIdentity
  readonly overrideTags?: readonly string[]
}): OuterNoticeHeader {
  const factHash = computeFactId(params.fact)
  const tags = params.overrideTags
    ? [...params.overrideTags]
    : (() => {
        const notifyKey = deriveNotifyKey(params.epochKey, params.group, params.epoch)
        const selectors = params.view.extractSelectors(params.fact)
        return [...new Set(selectors.map(s => computeOpaqueNoticeTag(notifyKey, s)))].sort()
      })()
  return signOuterNoticeHeader(
    {
      v: 1,
      factHash,
      group: params.group,
      epoch: params.epoch,
      viewHash: params.view.viewHash,
      tags,
      signer: params.signer.publicKey,
    },
    params.signer.signingSeed,
  )
}

export async function encryptFactForGroup(params: {
  readonly fact: SignedFact
  /** The author's signing seed, for the outer signature of a named-author envelope. */
  readonly authorSigningSeed?: Uint8Array
  readonly groupKey: Uint8Array
  readonly epoch: number
  readonly hideMetadata?: boolean
  /** The sender's pseudonym seed for this epoch; signs a hidden-author envelope. */
  readonly pseudonymSeed?: Uint8Array
  readonly paddingBucketBytes?: number
  readonly outerNoticeHeader?: OuterNoticeHeader
}): Promise<EncryptedFactEnvelope> {
  const plaintext = encodeSignedFact(params.fact)
  const aad = encodeKernelCbor({
    target: params.fact.target,
    label: params.fact.label,
    epoch: params.epoch,
  })
  const enc = await encryptEpochPayload(
    params.groupKey,
    BigInt(params.epoch),
    plaintext,
    aad,
    undefined,
    params.paddingBucketBytes !== undefined ? { paddingBucketBytes: params.paddingBucketBytes } : {},
  )
  const packedCiphertext = encodeKernelCbor({
    nonce: enc.nonce,
    ciphertext: enc.ciphertext,
  })
  const hide = params.hideMetadata === true
  const unsigned: EncryptedFactEnvelope = {
    v: 1,
    format: 'chronolog-enc-fact/v1',
    target: params.fact.target,
    label: params.fact.label,
    epoch: params.epoch,
    author: hide ? null : params.fact.author,
    authorTime: hide ? null : params.fact.authorTime,
    ciphertext: packedCiphertext,
    ...(!hide && params.outerNoticeHeader !== undefined ? { outerNoticeHeader: params.outerNoticeHeader } : {}),
  }
  const outer = encodeEnvelopeOuterPayload(unsigned)
  if (hide) {
    if (params.pseudonymSeed === undefined) {
      throw new Error('ENVELOPE_PSEUDONYM_REQUIRED: a hidden-author envelope is signed by the sender pseudonym')
    }
    return {
      ...unsigned,
      mailboxKey: mldsa65PublicKeyFromSeedSync(params.pseudonymSeed),
      mailboxTag: signMLDSA65Sync(params.pseudonymSeed, outer),
    }
  }
  if (params.authorSigningSeed === undefined) {
    throw new Error('ENVELOPE_AUTHOR_SEED_REQUIRED: a named-author envelope carries the author signature')
  }
  return { ...unsigned, authorSignature: signMLDSA65Sync(params.authorSigningSeed, outer) }
}

export async function decryptFactFromGroup(
  envelope: EncryptedFactEnvelope,
  groupKey: Uint8Array,
): Promise<SignedFact> {
  const decoded = decodeKernelCbor(envelope.ciphertext) as Record<string, unknown>
  const nonce = decoded['nonce']
  const ciphertext = decoded['ciphertext']
  if (!(nonce instanceof Uint8Array) || !(ciphertext instanceof Uint8Array)) {
    throw new Error('ENCRYPTED_ENVELOPE_CORRUPT')
  }
  const aad = encodeKernelCbor({
    target: envelope.target,
    label: envelope.label,
    epoch: envelope.epoch,
  })
  const plaintext = await decryptEpochPayload(
    groupKey,
    { epoch: BigInt(envelope.epoch), nonce, ciphertext },
    aad,
  )
  const fact = decodeSignedFact(plaintext)
  if (!verifySignedFact(fact)) {
    throw new Error('DECRYPTED_FACT_INVALID_SIGNATURE')
  }
  if (fact.label !== envelope.label) {
    throw new Error('DECRYPTED_FACT_LABEL_MISMATCH')
  }
  if (envelope.author !== null && !equalBytes(fact.author, envelope.author)) {
    throw new Error('DECRYPTED_FACT_AUTHOR_MISMATCH')
  }
  if (!equalBytes(encodeKernelCbor(fact.target), encodeKernelCbor(envelope.target))) {
    throw new Error('DECRYPTED_FACT_TARGET_MISMATCH')
  }
  return fact
}

// ---------------------------------------------------------------------------
// 2. Continuous Token-Bucket Quotas Program (`chronolog/quotas` parity, §5.1)
// ---------------------------------------------------------------------------

export interface TokenBucketQuotaState {
  readonly buckets: Readonly<Record<string, { readonly tokens: number; readonly lastMs: number }>>
  readonly usage: Readonly<Record<string, number>>
}

/**
 * Exact `chronolog/quotas` continuous token-bucket fold reducer for `DomainFoldEngine`.
 * Preserves continuous refill, burst rejection (`quota:rate_limited`), variable costs,
 * and bounded bucket retention alongside Datalog tumbling ingress rate windows (§5.1).
 */
export function createTokenBucketQuotaProgram(config?: {
  readonly capacity?: number
  readonly refillPerSec?: number
  readonly maxBuckets?: number
}): DomainProgram {
  const capacity = config?.capacity ?? 60
  const refillPerSec = config?.refillPerSec ?? 1
  const maxBuckets = config?.maxBuckets ?? 2048
  const hash = bytesToHex(
    sha256Sync(utf8(`chronolog/quotas/v1:${capacity}:${refillPerSec}:${maxBuckets}`)),
  )

  return {
    hash,
    reduce(state, command, input, ctx) {
      const cur: TokenBucketQuotaState =
        state !== null && typeof state === 'object' && 'buckets' in (state as Record<string, unknown>)
          ? (state as TokenBucketQuotaState)
          : { buckets: {}, usage: {} }

      if (command !== 'consume') {
        throw new Error(`quota:unknown_action:${command}`)
      }
      const rec = (input !== null && typeof input === 'object' ? input : {}) as Record<string, unknown>
      const cost = rec['cost'] === undefined ? 1 : Number(rec['cost'])
      if (!Number.isFinite(cost) || cost <= 0) {
        throw new Error('quota:invalid_cost')
      }

      const actor = ctx.authorHex
      const nowMs = ctx.effectiveTimeMs
      const prev = cur.buckets[actor] ?? { tokens: capacity, lastMs: nowMs }
      const elapsedSec = Math.max(0, (nowMs - prev.lastMs) / 1000)
      const replenished = Math.min(capacity, prev.tokens + elapsedSec * refillPerSec)

      if (replenished < cost) {
        const retryAfterMs = Math.ceil(((cost - replenished) / Math.max(refillPerSec, 0.0001)) * 1000)
        throw new Error(`quota:rate_limited:retryAfterMs=${retryAfterMs}`)
      }

      const nextTokens = replenished - cost
      const nextBuckets: Record<string, { readonly tokens: number; readonly lastMs: number }> = {
        ...cur.buckets,
        [actor]: { tokens: nextTokens, lastMs: nowMs },
      }
      const keys = Object.keys(nextBuckets)
      if (keys.length > maxBuckets) {
        keys.sort((a, b) => (nextBuckets[a]!.lastMs - nextBuckets[b]!.lastMs) || (a < b ? -1 : a > b ? 1 : 0))
        const drop = keys.length - maxBuckets
        for (let i = 0; i < drop; i++) {
          const k = keys[i]!
          if (k !== actor) delete nextBuckets[k]
        }
      }

      const prevUsage = cur.usage[actor] ?? 0
      const nextUsage: Record<string, number> = {
        ...cur.usage,
        [actor]: prevUsage + cost,
      }
      return {
        state: { buckets: nextBuckets, usage: nextUsage },
      }
    },
  }
}

// ---------------------------------------------------------------------------
// 3. LogService (Log Service: sequence, index, store, deliver)
//    Zero `blindHostMode` — simply a zero-key participant running the flow rule!
// ---------------------------------------------------------------------------

export interface TrustAxesConfig {
  readonly admission: 'default' | 'intermediate' | 'hardened'
  readonly dataPath: 'default' | 'hardened'
  readonly metadata: 'default' | 'hardened'
}

export interface DomainSpec {
  readonly domain: string
  readonly label: FactLabel
  readonly isDefaultDomain: boolean
  readonly topics: readonly string[]
  readonly order: DomainOrderMode
  readonly watermarkLagMs?: number
}

export interface ForkOriginMetadata {
  readonly parentLogId: string
  readonly parentHeight: number
  readonly bootstrapDerivationHash: string
  readonly forkMode: 'full-history' | 'clean-fork'
  readonly inheritedGroups?: readonly string[]
}

export interface DomainLogGenesis {
  readonly v: 1
  /** Hash of every other genesis field (`computeGenesisLogId`): the log id commits to them all. */
  readonly logId: string
  readonly nonce: string
  /** Sequencer of the authority domain's first contract; its statements carry the can root. */
  readonly sequencerPublicKeyHex: string
  readonly creatorPublicKeyHex: string
  readonly createdAtMs: number
  readonly admissionPreset: 'attestedAdmission' | 'openAdmission'
  readonly trustAxes: TrustAxesConfig
  readonly domains: readonly DomainSpec[]
  readonly badNoticeThreshold: number
  readonly trustedIssuers: readonly string[]
  readonly creatorAccountId?: string
  readonly defaultSelfAdmitRole: AuthorityRole
  readonly openRoles: readonly AuthorityRole[]
  readonly maxAttestationSkewMs: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
}

export interface CreateDomainLogOptions {
  readonly creator: LogPrincipalIdentity
  readonly createdAtMs?: number
  readonly admissionPreset?: 'attestedAdmission' | 'openAdmission'
  readonly trustAxes?: Partial<TrustAxesConfig>
  readonly domains?: readonly DomainSpec[]
  readonly badNoticeThreshold?: number
  readonly trustedIssuers?: readonly string[]
  readonly defaultSelfAdmitRole?: AuthorityRole
  readonly openRoles?: readonly AuthorityRole[]
  readonly maxAttestationSkewMs?: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
  /** Key groups the creator starts, each at its first epoch (`groupEpoch`). */
  readonly initialGroups?: readonly GroupEpochSpec[]
  readonly initialLockboxes?: readonly GroupLockbox[]
}

export interface StoredLogEntry {
  readonly position: number
  readonly domain: string
  readonly label: FactLabel
  readonly factId: string
  /** Content-intrinsic authorTime (or 0 when hidden under Hardened Metadata). */
  readonly authorTime: number
  readonly statementHeight: number
  readonly publicFact?: SignedFact
  readonly encryptedEnvelope?: EncryptedFactEnvelope
}

export interface BootRequest {
  readonly logId: string
  readonly authProof?: BootAuthProof
  readonly trustedClaimers?: ReadonlySet<string>
  readonly knownPositions?: Readonly<Record<string, number>>
}

export interface BootResponse {
  readonly authenticated: boolean
  readonly principalHex: string | null
  readonly genesis: DomainLogGenesis
  readonly authorityStatement: DomainSettlementStatement
  readonly authorityRoot: string
  readonly authorityClaim: ClaimAssertion
  readonly principalProof: ProllyProof | null
  readonly domainStatements: Readonly<Record<string, DomainSettlementStatement>>
  readonly bestCheckpoints: Readonly<Record<string, LadderCheckpoint | null>>
  readonly deltaEntries: Readonly<Record<string, readonly StoredLogEntry[]>>
  readonly groupEpochs: Readonly<Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }>>
  readonly lockboxes: readonly GroupLockbox[]
}

export interface NoticeSubscription {
  readonly subscriptionId: string
  readonly logId: string
  readonly subscriberHex: string
  readonly group: string
  readonly opaqueTags: readonly string[]
  readonly layer1Wakeups: boolean
}

export type DeliveredNotice =
  | {
      readonly layer: 1
      readonly kind: 'position' | 'epoch_rotation'
      readonly logId: string
      readonly group: string
      readonly position: number
      readonly newEpoch?: number
    }
  | {
      readonly layer: 2
      readonly kind: 'opaque_tag'
      readonly logId: string
      readonly group: string
      readonly epoch: number
      readonly factHash: string
      readonly viewHash: string
      readonly senderHex: string
      readonly matchedTags: readonly string[]
      readonly position: number
    }

export interface PublishedExportView {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly keyMode: ProllyKeyMode
  readonly claim: ClaimAssertion
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
}

export interface ExportedViewLookupBundle {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly claim: ClaimAssertion
  readonly proof: ProllyProof
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
}

export type SubmitEntryResult =
  | {
      readonly ok: true
      readonly entry: StoredLogEntry
      readonly statement: DomainSettlementStatement
    }
  | {
      readonly ok: false
      readonly code: 'EPOCH_ROTATION_REQUIRED'
      readonly group: string
      readonly minWriteEpoch: number
      readonly receivedEpoch: number
    }
  | {
      readonly ok: false
      readonly code: 'INGRESS_RATE_LIMITED'
      readonly principalHex: string
      readonly bucket: bigint
      readonly expiredTuples: number
    }
  | {
      readonly ok: false
      readonly code: 'UNAUTHORIZED' | 'INVALID_SIGNATURE' | 'UNKNOWN_DOMAIN' | 'UNKNOWN_LOG'
      readonly reason: string
    }

interface HostDomainRuntime {
  readonly spec: DomainSpec
  readonly tracker: DomainSettlementTracker
  readonly ladder: CheckpointLadder
  readonly entries: StoredLogEntry[]
  readonly entriesByFactId: Map<string, StoredLogEntry>
  readonly statements: DomainSettlementStatement[]
  nextPosition: number
}

/** What the service holds for a key group; its epochs and their keys live in the authority registers. */
interface HostGroupState {
  readonly lockboxes: Map<string, GroupLockbox> // `${epoch}:${recipientHex}` -> lockbox
}

interface HostLogState {
  readonly genesis: DomainLogGenesis
  readonly domains: Map<string, HostDomainRuntime>
  readonly groups: Map<string, HostGroupState>
  readonly authorityRootByHeight: Map<number, string>
  readonly authorityClaimByHeight: Map<number, ClaimAssertion>
  readonly exportedViews: Map<string, Map<number, PublishedExportView>> // viewName -> height -> PublishedExportView
  /** Authority registers after the latest authority statement, and their evaluation. */
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  readonly ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  readonly subscriptions: Map<string, NoticeSubscription>
  clockMs: number
  deleted: boolean
}

/** The ingress rate window when a log names none. */
export const DEFAULT_INGRESS_WINDOW_MS = 60_000

/** Most roots a fork may retain when it opens. */
export const MAX_FORK_RETAINED_ROOTS = 1024

/** How far a signed service request's `issuedAtMs` may be from the service clock. */
export const REQUEST_FRESHNESS_MS = 5 * 60_000

/** One epoch of a key group as its `group_epoch` fact names it: public values derived from the epoch key. */
export interface GroupEpochSpec {
  readonly group: string
  readonly epoch: number
  readonly keyCommitment: string
  /** Sorted pseudonym hashes (`pseudonymHash`) of the epoch's hidden senders. */
  readonly pseudonyms: readonly string[]
}

/** The authority-tree key of a group epoch's on-log entry: its key commitment and pseudonyms. */
export function groupEpochLookupKey(group: string, epoch: number): Uint8Array {
  return utf8(`group_epoch:${group}:${epoch}`)
}

/**
 * The on-log spec of `group`'s epoch `epoch` under `epochKey`, for `createLog` or a rotation.
 * `pseudonyms` are the public keys of the epoch's hidden senders (one per member, plus any spares
 * for members admitted later); each member's seed goes in its lockbox. The spec lists only their
 * sorted hashes, so the service cannot tell whose is whose.
 */
export function groupEpoch(
  group: string,
  epochKey: Uint8Array,
  epoch = 1,
  pseudonyms: readonly Uint8Array[] = [],
): GroupEpochSpec {
  return {
    group,
    epoch,
    keyCommitment: epochKeyCommitment(epochKey),
    pseudonyms: [...new Set(pseudonyms.map(pseudonymHash))].sort(),
  }
}

/** A log's id: the hash of its whole genesis, so no field can be swapped under the same id. */
export function computeGenesisLogId(genesis: Omit<DomainLogGenesis, 'logId'> | DomainLogGenesis): string {
  return genesisLogId(genesis as unknown as { readonly [field: string]: unknown })
}

/**
 * Check a service's proof of a group epoch (`proveGroupEpoch`) as a thin client: the root is bound
 * to the log by a statement its sequencer signed, and the epoch's key commitment and pseudonyms are
 * in the tree under it. Returns what the log lists for the epoch; throws if any step fails.
 */
export function verifyGroupEpochProof(
  genesis: DomainLogGenesis,
  group: string,
  epoch: number,
  bundle: { readonly authorityStatement: DomainSettlementStatement; readonly authorityRoot: string; readonly proof: ProllyProof },
): { readonly keyCommitment: string; readonly pseudonyms: readonly string[] } {
  const { authorityStatement, authorityRoot, proof } = bundle
  if (!verifyAuthorityBinding(genesis, authorityStatement, authorityRoot)) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
  const lookupKey = groupEpochLookupKey(group, epoch)
  const verified = verifyProllyProof(authorityRoot, proof, { expectedKey: lookupKey, expectedDomain: 'authority:can' })
  if (!verified.valid || proof.kind !== 'inclusion') throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
  const onLog = decodeKernelCbor(proof.value) as { keyCommitment?: unknown; pseudonyms?: unknown }
  if (typeof onLog.keyCommitment !== 'string' || !Array.isArray(onLog.pseudonyms)) {
    throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
  }
  return { keyCommitment: onLog.keyCommitment, pseudonyms: onLog.pseudonyms.filter((h): h is string => typeof h === 'string') }
}

/**
 * Check that `authorityRoot` is the can-index root named by a statement of this log's authority
 * domain, signed by the genesis sequencer. A thin client checks this before trusting any proof
 * against the root.
 */
export function verifyAuthorityBinding(
  genesis: DomainLogGenesis,
  statement: DomainSettlementStatement,
  authorityRoot: string,
): boolean {
  if (computeGenesisLogId(genesis) !== genesis.logId) return false
  if (statement.log !== genesis.logId || statement.domain !== 'authority') return false
  if (statement.context?.['authorityRoot'] !== authorityRoot) return false
  return statement.signatures.some(
    sig => bytesToHex(sig.signer) === genesis.sequencerPublicKeyHex && verifyStatementSignature(statement, sig),
  )
}

/** The derivation a checkpoint claim of `domain` at `statement` names. */
export function checkpointDerivation(logId: string, domain: string, statement: DomainSettlementStatement): DerivationRecord {
  return {
    v: 1,
    format: 'chronolog-drv/v1',
    kind: 'checkpoint',
    fnHash: bytesToHex(sha256Sync(utf8('chronolog/checkpoint/v3'))),
    inputs: { logId, domain, statementHash: computeStatementHash(statement) },
    params: { height: statement.height },
    limits: { maxFuel: 5_000_000 },
  }
}

/** Sign a checkpoint claim for a domain statement (a writer's claim for `publishCheckpoint`). */
export function signCheckpointClaim(params: {
  readonly logId: string
  readonly domain: string
  readonly statement: DomainSettlementStatement
  readonly stateRoot: string
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
}): ClaimAssertion {
  return signClaim({
    derivation: checkpointDerivation(params.logId, params.domain, params.statement),
    outputRoot: params.stateRoot,
    height: params.statement.height,
    signerPublicKey: params.signer.publicKey,
    signingSeed: params.signer.signingSeed,
  })
}

function foreignImportLinks(log: HostLogState): Record<string, ForeignImportCutRef> {
  const out: Record<string, ForeignImportCutRef> = {}
  for (const [alias, imp] of log.authority.imports) {
    out[alias] = { height: imp.height, statementHash: imp.statementHash, root: imp.root }
  }
  return out
}

function authorityGenesisOf(genesis: DomainLogGenesis): AuthorityGenesis {
  return {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    admissionPreset: genesis.admissionPreset,
    trustedIssuers: genesis.trustedIssuers,
    defaultSelfAdmitRole: genesis.defaultSelfAdmitRole,
    openRoles: genesis.openRoles,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
  }
}

function makeContractId(logId: string, domain: string): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/contract/v3:${logId}:${domain}`)))
}

function findStatementByHeight(
  statements: readonly DomainSettlementStatement[],
  height: number,
): DomainSettlementStatement | undefined {
  const direct = statements[height]
  if (direct !== undefined && direct.height === height) return direct
  let lo = 0
  let hi = statements.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const h = statements[mid]!.height
    if (h === height) return statements[mid]
    if (h < height) lo = mid + 1
    else hi = mid - 1
  }
  return undefined
}

function sliceEntriesAfter(
  entries: readonly StoredLogEntry[],
  afterPosition: number,
  limit?: number,
): StoredLogEntry[] {
  let lo = 0
  let hi = entries.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (entries[mid]!.position <= afterPosition) lo = mid + 1
    else hi = mid
  }
  if (lo >= entries.length) return []
  const end = limit !== undefined ? Math.min(entries.length, lo + limit) : entries.length
  return entries.slice(lo, end)
}

function makeSequencerContract(
  logId: string,
  domain: string,
  sequencerHex: string,
  order: DomainOrderMode,
  watermarkLagMs = 0,
): SettlementContract {
  return {
    contractId: makeContractId(logId, domain),
    domain,
    epoch: 1,
    kind: 'sequencer',
    committee: new Set([sequencerHex]),
    threshold: 1,
    order,
    latePolicy: 'clamp',
    authorityMode: 'linked',
    maxLinkLagMs: 600_000,
    watermarkLagMs,
    closedEnvironment: false,
    faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
  }
}

export class LogService {
  /** Zero `blindHostMode`: the service is simply a participant holding only `'public'`! */
  readonly heldLabels: ReadonlySet<FactLabel> = new Set<FactLabel>(['public'])
  readonly capabilities = Object.freeze({
    sequence: true,
    index: true,
    store: true,
    deliver: true,
  })
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly cas: ContentAddressedStore

  readonly #logs = new Map<string, HostLogState>()
  readonly #noticesBySubscriber = new Map<string, DeliveredNotice[]>()
  /** Per-root reference counting across logs (`rootHash -> Set<logId>`), §8.4. */
  readonly #rootRefs = new Map<string, Set<string>>()
  readonly #logRetainedRoots = new Map<string, Set<string>>()
  #subSeq = 0

  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly #now: () => number

  constructor(options?: {
    readonly identity?: LogPrincipalIdentity
    readonly store?: BytesStore
    readonly now?: () => number
  }) {
    this.#now = options?.now ?? Date.now
    this.identity = options?.identity ?? createLogIdentity({ accountId: 'log-service' })
    this.store = options?.store ?? new MemoryBytesStore()
    this.cas = new ContentAddressedStore({ store: this.store })
  }

  /** Same flow rule as every other participant — no `blindHostMode` flag anywhere. */
  canReadLabel(label: FactLabel): boolean {
    return flowRulePermitsRead('public', label) && this.heldLabels.has(label)
  }

  /** The service's sequencer key and clock: what a client needs to build a genesis (`createLog`). */
  info(): LogServiceInfo {
    return { sequencerPublicKeyHex: this.identity.publicKeyHex, nowMs: this.#now() }
  }

  /**
   * Open a log from a genesis the creator built (`createLog`): its id must hash the genesis, its
   * sequencer must be this service, and it must be fresh. The creator's signed authority facts and
   * their lockboxes settle with it, or the log is not opened. A fork may retain up to
   * `MAX_FORK_RETAINED_ROOTS` roots (its parent's state, or a clean fork's rebuilt state), so they
   * outlive the parent; naming a root that is not stored keeps nothing.
   */
  async openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    const { genesis } = params
    if (genesis.v !== 1 || computeGenesisLogId(genesis) !== genesis.logId) {
      throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
    }
    if (genesis.sequencerPublicKeyHex !== this.identity.publicKeyHex) {
      throw new Error('GENESIS_SEQUENCER_MISMATCH: the genesis names another sequencer')
    }
    if (Math.abs(genesis.createdAtMs - this.#now()) > REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_STALE: the genesis was not created within the freshness window')
    }
    if (this.#logs.has(genesis.logId)) throw new Error('LOG_EXISTS: a log with this genesis is already open')
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = genesis.domains.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID: domain names must be distinct and not "authority"')
    }
    const retain = params.retain ?? []
    if (retain.length > 0 && genesis.origin === undefined) {
      throw new Error('RETAIN_NOT_A_FORK: only a fork retains roots when it opens')
    }
    if (retain.length > MAX_FORK_RETAINED_ROOTS || retain.some(h => !/^[0-9a-f]{64}$/u.test(h))) {
      throw new Error(`RETAIN_INVALID: at most ${MAX_FORK_RETAINED_ROOTS} root hashes`)
    }
    const logId = genesis.logId
    const createdAtMs = genesis.createdAtMs
    const domains = genesis.domains

    const domainMap = new Map<string, HostDomainRuntime>()
    // Authority domain always exists with arrival order
    const authSpec: DomainSpec = {
      domain: 'authority',
      label: 'public',
      isDefaultDomain: true,
      topics: ['authority'],
      order: 'arrival',
    }
    domainMap.set('authority', {
      spec: authSpec,
      tracker: new DomainSettlementTracker(
        makeSequencerContract(logId, 'authority', this.identity.publicKeyHex, 'arrival'),
      ),
      ladder: new CheckpointLadder(),
      entries: [],
      entriesByFactId: new Map(),
      statements: [],
      nextPosition: 1,
    })

    const groups = new Map<string, HostGroupState>()
    for (const spec of domains) {
      domainMap.set(spec.domain, {
        spec,
        tracker: new DomainSettlementTracker(
          makeSequencerContract(logId, spec.domain, this.identity.publicKeyHex, spec.order, spec.watermarkLagMs ?? 0),
        ),
        ladder: new CheckpointLadder(),
        entries: [],
        entriesByFactId: new Map(),
        statements: [],
        nextPosition: 1,
      })
    }

    const state: HostLogState = {
      genesis,
      domains: domainMap,
      groups,
      authorityRootByHeight: new Map(),
      authorityClaimByHeight: new Map(),
      exportedViews: new Map(),
      authority: AuthorityRegisters.initial(authorityGenesisOf(genesis)),
      authorityEval: evaluateAuthority(
        authorityGenesisOf(genesis),
        AuthorityRegisters.initial(authorityGenesisOf(genesis)),
        createdAtMs,
      ),
      ingressEvents: [],
      subscriptions: new Map(),
      clockMs: createdAtMs,
      deleted: false,
    }
    this.#logs.set(logId, state)

    // Settle initial height 0 for authority and every domain + commit initial Prolly authorityRoot
    await this.#commitAuthorityHeight(state, createdAtMs, [])
    const authStmt0 = state.domains.get('authority')!.statements[0]!
    const authStmtHash0 = computeStatementHash(authStmt0)
    for (const [dName, dom] of state.domains.entries()) {
      if (dName === 'authority') continue
      const emptyDelta = await createEmptyProllyTree(this.cas, { keyMode: 'hash-keyed', domain: `delta:${dName}` })
      this.retainRoot(logId, emptyDelta)
      const body: SettlementStatementBody = {
        v: 1,
        log: logId,
        domain: dName,
        contract: dom.tracker.contract.contractId,
        epoch: dom.tracker.contract.epoch,
        height: 0,
        predecessor: null,
        from: 0,
        to: 0,
        throughMs: createdAtMs,
        delta: emptyDelta,
        time: createdAtMs,
        links: {
          authorityHeight: 0,
          authorityStatementHash: authStmtHash0,
        },
        recoveryFence: 0,
      }
      const sig = signStatement(body, this.identity.publicKey, this.identity.signingSeed)
      const stmt: DomainSettlementStatement = { ...body, signatures: [sig] }
      const step = dom.tracker.applyStatement(stmt, { linkedAuthorityTimeMs: createdAtMs })
      if (step.status !== 'accepted') throw new Error(`INIT_STATEMENT_FAILED:${step.status}`)
      dom.statements.push(stmt)
    }

    // The creator's facts (say, starting its key groups) settle with the log, or it is not opened
    const facts = params.facts ?? []
    for (let i = 0; i < facts.length; i++) {
      const last = i === facts.length - 1
      const res = await this.submitAuthorityFact(logId, facts[i]!, last && params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) {
        this.#logs.delete(logId)
        throw new Error(`${res.code}: ${res.reason}`)
      }
    }
    if (facts.length === 0 && params.lockboxes !== undefined && params.lockboxes.length > 0) {
      this.#logs.delete(logId)
      throw new Error('LOCKBOX_EPOCH_UNKNOWN: lockboxes need the facts that start their epochs')
    }
    if (retain.length > 0) this.retainRoot(logId, retain[0]!, retain.slice(1))
    return genesis
  }

  /** Epoch state of a key group, from the authority registers. */
  #groupEpochs(log: HostLogState, group: string): { readonly currentEpoch: number; readonly minWriteEpoch: number } {
    const g = log.authority.groups.get(group)
    return g ? { currentEpoch: g.currentEpoch, minWriteEpoch: g.minWriteEpoch } : { currentEpoch: 0, minWriteEpoch: 1 }
  }

  #hostGroup(log: HostLogState, group: string): HostGroupState {
    let g = log.groups.get(group)
    if (!g) {
      g = { lockboxes: new Map() }
      log.groups.set(group, g)
    }
    return g
  }

  /**
   * Keep lockboxes whose key matches the epoch's on-log commitment. A lockbox for an epoch and
   * recipient is kept once; all or none of a batch is accepted.
   */
  #checkLockboxes(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
  ): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    for (const lb of lockboxes) {
      const commitment = registers.groups.get(lb.group)?.commitments.get(lb.epoch)
      if (commitment === undefined) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
      if (commitment !== lb.keyCommitment) return { ok: false, reason: `LOCKBOX_COMMITMENT_MISMATCH:${lb.group}@${lb.epoch}` }
      const existing = log.groups.get(lb.group)?.lockboxes.get(`${lb.epoch}:${lb.recipientHex}`)
      if (existing !== undefined && !equalBytes(encodeKernelCbor(existing), encodeKernelCbor(lb))) {
        return { ok: false, reason: `LOCKBOX_ALREADY_STORED:${lb.group}@${lb.epoch}` }
      }
    }
    return { ok: true }
  }

  #acceptLockboxes(log: HostLogState, lockboxes: readonly GroupLockbox[]): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    const checked = this.#checkLockboxes(log, log.authority, lockboxes)
    if (!checked.ok) return checked
    for (const lb of lockboxes) {
      this.#hostGroup(log, lb.group).lockboxes.set(`${lb.epoch}:${lb.recipientHex}`, lb)
    }
    return { ok: true }
  }

  /** Nonces of fresh requests already served, each with the time its request goes stale. */
  readonly #seenRequestNonces = new Map<string, number>()

  /**
   * Check a signed service request: signature, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, a nonce not seen before, and the signer's capability (`need === null` skips
   * the capability check). A nonce is kept until its request is stale, so no replay outlives it.
   */
  #checkRequest(
    log: HostLogState,
    req: SignedHostRequest,
    action: HostRequestAction,
    need: string | null,
  ): { readonly ok: true; readonly signerHex: string } | { readonly ok: false; readonly reason: string } {
    if (req.action !== action || req.logId !== log.genesis.logId) return { ok: false, reason: 'REQUEST_MISMATCH' }
    if (!verifyHostRequestSignature(req)) return { ok: false, reason: 'REQUEST_SIGNATURE_INVALID' }
    const fresh = this.#checkFresh(`request:${req.nonce}`, req.issuedAtMs)
    if (fresh !== null) return { ok: false, reason: `REQUEST_${fresh}` }
    const signerHex = bytesToHex(req.signer)
    if (need !== null && !this.#authorityAt(log).queryCan(vString(signerHex), vString(need), vString(log.genesis.logId)).allowed) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    this.#useNonce(`request:${req.nonce}`, req.issuedAtMs)
    return { ok: true, signerHex }
  }

  /** `'STALE'` or `'REPLAYED'` if a signed proof issued at `issuedAtMs` with this nonce key is not fresh. */
  #checkFresh(nonceKey: string, issuedAtMs: number): 'STALE' | 'REPLAYED' | null {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return 'STALE'
    for (const [nonce, staleAt] of this.#seenRequestNonces) {
      if (staleAt >= now) break
      this.#seenRequestNonces.delete(nonce)
    }
    return this.#seenRequestNonces.has(nonceKey) ? 'REPLAYED' : null
  }

  #useNonce(nonceKey: string, issuedAtMs: number): void {
    this.#seenRequestNonces.set(nonceKey, issuedAtMs + REQUEST_FRESHNESS_MS)
  }

  #getLog(logId: string): HostLogState {
    const log = this.#logs.get(logId)
    if (!log || log.deleted) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  /** The sequencing time of the next settlement: the service clock, never earlier than the last one. */
  #tick(log: HostLogState): number {
    log.clockMs = Math.max(log.clockMs, this.#now())
    return log.clockMs
  }

  /**
   * Store lockboxes uploaded by a reader of the log (signed `store_lockboxes` request). Each must
   * carry its epoch's on-log key commitment; pre-sealed boxes for future devices are allowed.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    const log = this.#getLog(logId)
    const checked = this.#checkRequest(log, request, 'store_lockboxes', 'read')
    if (!checked.ok) return checked
    return this.#acceptLockboxes(log, request.body.lockboxes)
  }

  fetchLockbox(logId: string, group: string, epoch: number, recipientHex: string): GroupLockbox | null {
    const log = this.#getLog(logId)
    const g = log.groups.get(group)
    if (!g) return null
    return g.lockboxes.get(`${epoch}:${recipientHex}`) ?? null
  }

  getGroupEpochInfo(logId: string, group: string): { readonly currentEpoch: number; readonly minWriteEpoch: number } {
    const log = this.#getLog(logId)
    return this.#groupEpochs(log, group)
  }

  /**
   * The authority evaluation as of the latest authority statement. Authority answers are read
   * from this cached evaluation, never recomputed per request (§1.1: decisions are lookups).
   */
  #authorityAt(log: HostLogState): ReferenceResult {
    return log.authorityEval
  }

  /** Evaluate Datalog `FUEL_AND_NOTIFICATIONS_RULES` for tumbling ingress rate windows & bad_notice revocation. */
  #evaluateNotificationsAndRateDatalog(
    log: HostLogState,
    group: string,
    nowMs: number,
    /** Rate this principal alone (a hidden sender's pseudonym, which never holds the label). */
    ratedAlone?: string,
  ): ReferenceResult {
    const activePrincipals = new Set<string>()
    for (const pk of [...log.authority.roles.keys(), ...log.authority.settledJoins.keys(), ...log.authority.openJoins.keys()]) {
      if (log.authority.revoked.has(pk)) continue
      if (log.authorityEval.queryCan(vString(pk), vString('read'), vString(log.genesis.logId)).allowed) {
        activePrincipals.add(pk)
      }
    }
    const rated = ratedAlone !== undefined ? [ratedAlone] : [...activePrincipals]

    const rateLimit = log.genesis.ingressRateLimit?.maxPerWindow ?? 10_000
    const windowMs = log.genesis.ingressRateLimit?.windowMs ?? DEFAULT_INGRESS_WINDOW_MS

    return evaluateProgram(FUEL_AND_NOTIFICATIONS_RULES, {
      facts: {
        config: [
          [vString('clock_time'), vInt(nowMs)],
          [vString('ingress_rate_limit'), vInt(rateLimit)],
          [vString('ingress_window_ms'), vInt(windowMs)],
          [vString('bad_notice_threshold'), vInt(log.genesis.badNoticeThreshold)],
        ],
        principal_active: rated.map(p => [vString(p)]),
        label_holder: [...activePrincipals].map(p => [vString(group), vString(p)]),
        ingress_event: log.ingressEvents.map(e => [vString(e.principal), vString(e.eventId), vInt(e.time)]),
        bad_notice: [...log.authority.badNotices.values()].map(b => [
          vString(b.group),
          vString(b.sender),
          vString(b.factHash),
          vString(b.by),
        ]),
        bad_notice_confirm: [...log.authority.badNoticeConfirms.values()].map(b => [
          vString(b.group),
          vString(b.sender),
          vString(b.factHash),
          vString(b.by),
        ]),
      },
      windowOverrides: {
        ingress_event: { timeColumnIndex: 2, windowMs: BigInt(windowMs), retainBuckets: 0n },
      },
      currentTime: BigInt(nowMs),
    })
  }

  /**
   * Settle one authority height holding `entries` (already applied to `log.authority`). The
   * statement's delta names the authority facts, so any holder of the domain can replay them; its
   * signed context names the resulting `can` index root, which boot proofs are checked against.
   */
  async #commitAuthorityHeight(
    log: HostLogState,
    nowMs: number,
    entries: readonly StoredLogEntry[],
  ): Promise<{ height: number; authorityRoot: string; statement: DomainSettlementStatement; claim: ClaimAssertion }> {
    const authDom = log.domains.get('authority')!
    const canTuples = log.authorityEval.query('can')
    const prollyEntries = canTuples.map(t => {
      const p = t[0]?.kind === 'string' ? t[0].value : ''
      const a = t[1]?.kind === 'string' ? t[1].value : ''
      const r = t[2]?.kind === 'string' ? t[2].value : ''
      return {
        key: utf8(`can:${p}:${a}:${r}`),
        value: encodeKernelCbor({ allowed: true, principal: p, action: a, resource: r }),
      }
    })
    // Each group epoch's on-log keys, so a member can prove what it opened against a signed root
    for (const [group, g] of log.authority.groups) {
      for (const [epoch, keyCommitment] of g.commitments) {
        prollyEntries.push({
          key: groupEpochLookupKey(group, epoch),
          value: encodeKernelCbor({ group, epoch, keyCommitment, pseudonyms: [...(g.pseudonyms.get(epoch) ?? [])].sort() }),
        })
      }
    }
    const authorityRoot = await buildProllyTree(this.cas, prollyEntries, {
      keyMode: 'hash-keyed',
      domain: 'authority:can',
    })
    this.retainRoot(log.genesis.logId, authorityRoot)

    const prevStmt = authDom.statements[authDom.statements.length - 1] ?? null
    const height = prevStmt ? prevStmt.height + 1 : 0
    const predecessor = prevStmt ? computeStatementHash(prevStmt) : null
    const deltaRoot = await buildProllyTree(
      this.cas,
      entries.map(e => ({
        key: utf8(e.factId),
        value: encodeKernelCbor({ position: e.position, factId: e.factId, label: e.label, authorTime: e.authorTime }),
      })),
      { keyMode: 'hash-keyed', domain: `delta:${AUTHORITY_DOMAIN}` },
    )
    this.retainRoot(log.genesis.logId, deltaRoot)
    const lastTo = prevStmt?.to ?? 0

    const body: SettlementStatementBody = {
      v: 1,
      log: log.genesis.logId,
      domain: AUTHORITY_DOMAIN,
      contract: authDom.tracker.contract.contractId,
      epoch: authDom.tracker.contract.epoch,
      height,
      predecessor,
      from: entries.length > 0 ? entries[0]!.position : lastTo,
      to: entries.length > 0 ? entries[entries.length - 1]!.position : lastTo,
      throughMs: nowMs,
      delta: deltaRoot,
      time: nowMs,
      context: { authorityRoot },
      links: {
        // The authority domain links to its own previous height (genesis links to itself at 0).
        authorityHeight: prevStmt ? prevStmt.height : 0,
        authorityStatementHash: predecessor ?? log.genesis.logId,
        ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
      },
      recoveryFence: authDom.tracker.recoveryFence,
    }
    const sig = signStatement(body, this.identity.publicKey, this.identity.signingSeed)
    const stmt: DomainSettlementStatement = { ...body, signatures: [sig] }
    const step = authDom.tracker.applyStatement(stmt)
    if (step.status !== 'accepted') {
      throw new Error(`AUTHORITY_STATEMENT_FAILED:${step.status}`)
    }
    authDom.statements.push(stmt)

    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'index',
      fnHash: bytesToHex(sha256Sync(utf8('chronolog/datalog/authority-index/v3'))),
      inputs: { logId: log.genesis.logId, statementHash: computeStatementHash(stmt) },
      params: { height },
      limits: { maxFuel: 5_000_000 },
    }
    const claim = signClaim({
      derivation: drv,
      outputRoot: authorityRoot,
      height,
      signerPublicKey: this.identity.publicKey,
      signingSeed: this.identity.signingSeed,
    })

    log.authorityRootByHeight.set(height, authorityRoot)
    log.authorityClaimByHeight.set(height, claim)
    return { height, authorityRoot, statement: stmt, claim }
  }

  /**
   * Sequence one signed authority fact: check it against the authority state before it, settle it
   * on the authority domain, and refresh the cached evaluation.
   */
  async submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: {
      /** Lockboxes of epochs the fact starts or lists; kept only if the fact settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<AuthorityFactResult> {
    const log = this.#getLog(logId)
    const authDom = log.domains.get(AUTHORITY_DOMAIN)!
    const factId = computeFactId(fact)
    if (authDom.entriesByFactId.has(factId)) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this authority fact is already settled' }
    }
    const nowMs = this.#tick(log)
    const genesis = authorityGenesisOf(log.genesis)
    // Time-dependent rules (attestation freshness, grant windows) read the authority clock now.
    const current = evaluateAuthority(genesis, log.authority, nowMs)
    const res = applyAuthorityFact(genesis, log.authority, current, fact, nowMs)
    if (!res.ok) return res
    const lockboxes = options?.lockboxes ?? []
    const checked = this.#checkLockboxes(log, res.registers, lockboxes)
    if (!checked.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: checked.reason }
    const before = log.authority
    log.authority = res.registers
    log.authorityEval = res.evaluation
    // A removed device loses its notice subscriptions
    for (const [subId, sub] of [...log.subscriptions.entries()]) {
      if (res.registers.revoked.has(sub.subscriberHex) && !before.revoked.has(sub.subscriberHex)) {
        log.subscriptions.delete(subId)
      }
    }

    const prevStmt = authDom.statements[authDom.statements.length - 1]!
    const entry: StoredLogEntry = {
      position: authDom.nextPosition++,
      domain: AUTHORITY_DOMAIN,
      label: 'public',
      factId,
      authorTime: fact.authorTime ?? 0,
      statementHeight: prevStmt.height + 1,
      publicFact: fact,
    }
    authDom.entries.push(entry)
    authDom.entriesByFactId.set(factId, entry)
    for (const lb of lockboxes) this.#hostGroup(log, lb.group).lockboxes.set(`${lb.epoch}:${lb.recipientHex}`, lb)
    const committed = await this.#commitAuthorityHeight(log, nowMs, [entry])
    // Wake subscribers of every group that moved to a new epoch, so sleeping clients fetch the
    // new lockbox before their next write (§9.2).
    let wakeups = 0
    for (const [group, g] of log.authority.groups) {
      const prior = before.groups.get(group)?.currentEpoch ?? 0
      if (g.currentEpoch > prior && prior > 0) wakeups += this.#emitEpochRotation(log, group, g.currentEpoch)
    }
    return {
      ok: true,
      authorityHeight: committed.height,
      authorityRoot: committed.authorityRoot,
      authorityStatement: committed.statement,
      factId,
      epochWakeups: wakeups,
    }
  }

  #emitEpochRotation(log: HostLogState, group: string, newEpoch: number): number {
    let emitted = 0
    const latestAuthHeight = log.domains.get(AUTHORITY_DOMAIN)!.tracker.tipHeight
    for (const sub of log.subscriptions.values()) {
      if (sub.group !== group) continue
      this.#enqueueNotice(sub.subscriberHex, {
        layer: 1,
        kind: 'epoch_rotation',
        logId: log.genesis.logId,
        group,
        position: latestAuthHeight,
        newEpoch,
      })
      emitted += 1
    }
    return emitted
  }

  /**
   * The host's sign-in attestation service: after OAuth sign-in (or a passkey keyring check) it
   * signs that `deviceHex` acts for `accountId` on `logId`. It is trusted only when the log names
   * this host among its `trustedIssuers`, and the log's rules still check freshness and removal.
   */
  issueJoinAttestation(
    logId: string,
    params: { readonly deviceHex: string; readonly accountId: string; readonly issuedAtMs: number; readonly ttlMs?: number },
  ): { readonly issuerHex: string; readonly issuedAtMs: number; readonly expiresAtMs: number; readonly signatureHex: string } {
    const expiresAtMs = params.issuedAtMs + (params.ttlMs ?? 600_000)
    const signatureHex = signJoinAttestation(this.identity.signingSeed, {
      logId,
      deviceHex: params.deviceHex,
      accountId: params.accountId,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs,
    })
    return { issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join` fact, carrying an issuer attestation,
   * is checked by `ATTESTED_ADMISSION_RULES` at the authority clock (§1.1, §11.2). The account's
   * role comes from the log (`account_role`, else the log's default), never from the device.
   */
  async selfAdmit(
    logId: string,
    params: {
      readonly joinFact: SignedFact
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<
    | {
        readonly ok: true
        readonly authorityHeight: number
        readonly authorityRoot: string
        readonly authorityStatement: DomainSettlementStatement
        readonly principalProof: ProllyProof
        readonly lockboxes: readonly GroupLockbox[]
      }
    | { readonly ok: false; readonly reason: string }
  > {
    const log = this.#getLog(logId)
    const deviceHex = bytesToHex(params.joinFact.author)
    const res = await this.submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
    if (!res.ok) return { ok: false, reason: res.code }
    const principalProof = await proveProllyLookup(
      this.cas,
      res.authorityRoot,
      utf8(`can:${deviceHex}:read:${logId}`),
    )
    const deviceLockboxes = this.#collectLockboxesForPrincipal(log, deviceHex)
    const authStatements = log.domains.get(AUTHORITY_DOMAIN)!.statements
    return {
      ok: true,
      authorityHeight: res.authorityHeight,
      authorityRoot: res.authorityRoot,
      authorityStatement: authStatements[authStatements.length - 1]!,
      principalProof,
      lockboxes: deviceLockboxes,
    }
  }

  /**
   * 1-RTT Boot (§11.2):
   * - Unauthenticated brand-new device: returns genesis, latest public authority statement/root,
   *   and best public checkpoint in RTT #1 (ready to self-admit in RTT #2).
   * - Returning authenticated principal (with verifiable ML-DSA-65 proof): returns genesis,
   *   authority + readable domain statements, verifiable Prolly `principalProof`, best acceptable
   *   checkpoints, delta entries after checkpoint, and group lockboxes in RTT #1.
   */
  async boot(request: BootRequest): Promise<BootResponse> {
    const log = this.#getLog(request.logId)
    const authDom = log.domains.get('authority')!
    const authStmt = authDom.statements[authDom.statements.length - 1]!
    const authorityRoot = log.authorityRootByHeight.get(authStmt.height)!
    const authorityClaim = log.authorityClaimByHeight.get(authStmt.height)!

    const groupEpochs: Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }> = {}
    for (const [gName, gState] of log.authority.groups.entries()) {
      groupEpochs[gName] = { currentEpoch: gState.currentEpoch, minWriteEpoch: gState.minWriteEpoch }
    }

    let authenticated = false
    let principalHex: string | null = null
    let principalProof: ProllyProof | null = null

    if (request.authProof !== undefined) {
      if (!verifyBootAuthProof(request.logId, request.authProof)) {
        throw new Error('BOOT_AUTH_PROOF_INVALID')
      }
      // A boot proof is single-use and fresh: a captured one cannot be replayed
      const nonceKey = `boot:${request.logId}:${bytesToHex(request.authProof.principal)}:${request.authProof.nonce}`
      const fresh = this.#checkFresh(nonceKey, request.authProof.issuedAtMs)
      if (fresh !== null) throw new Error(`BOOT_AUTH_PROOF_${fresh}`)
      this.#useNonce(nonceKey, request.authProof.issuedAtMs)
      const candidateHex = bytesToHex(request.authProof.principal)
      const canRead = this.#authorityAt(log).queryCan(vString(candidateHex), vString('read'), vString(request.logId))
      if (canRead.allowed) {
        authenticated = true
        principalHex = candidateHex
        principalProof = await proveProllyLookup(
          this.cas,
          authorityRoot,
          utf8(`can:${candidateHex}:read:${request.logId}`),
        )
      }
    }

    const domainStatements: Record<string, DomainSettlementStatement> = {
      authority: authStmt,
    }
    const bestCheckpoints: Record<string, LadderCheckpoint | null> = {}
    const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}

    for (const [dName, dom] of log.domains.entries()) {
      if (dName === 'authority') continue
      const isPublic = dom.spec.label === 'public'
      if (!isPublic && !authenticated) continue

      const latestStmt = dom.statements[dom.statements.length - 1]!
      domainStatements[dName] = latestStmt

      // Choose newest acceptable checkpoint matching client's trustedClaimers rule
      const allCps = dom.ladder.list()
      let bestCp: LadderCheckpoint | null = null
      for (let i = allCps.length - 1; i >= 0; i--) {
        const cp = allCps[i]!
        if (!verifyClaimSignature(cp.claim)) continue
        if (request.trustedClaimers && !request.trustedClaimers.has(bytesToHex(cp.claim.signer))) continue
        bestCp = cp
        break
      }
      bestCheckpoints[dName] = bestCp

      const knownPos = request.knownPositions?.[dName] ?? 0
      const cpStmt = bestCp !== null ? findStatementByHeight(dom.statements, bestCp.height) : undefined
      const afterPos = Math.max(knownPos, cpStmt?.to ?? 0)
      deltaEntries[dName] = sliceEntriesAfter(dom.entries, afterPos)
    }

    const lockboxes = authenticated && principalHex !== null
      ? this.#collectLockboxesForPrincipal(log, principalHex)
      : []

    return {
      authenticated,
      principalHex,
      genesis: log.genesis,
      authorityStatement: authStmt,
      authorityRoot,
      authorityClaim,
      principalProof,
      domainStatements,
      bestCheckpoints,
      deltaEntries,
      groupEpochs,
      lockboxes,
    }
  }

  #collectLockboxesForPrincipal(log: HostLogState, principalHex: string): GroupLockbox[] {
    const out: GroupLockbox[] = []
    for (const gState of log.groups.values()) {
      for (const lb of gState.lockboxes.values()) {
        if (lb.recipientHex === principalHex) out.push(lb)
      }
    }
    return out
  }

  /**
   * Sequence a public fact or encrypted fact envelope into a domain.
   * Enforces:
   *  - minWriteEpoch ingress gating (`EPOCH_ROTATION_REQUIRED`),
   *  - Datalog tumbling ingress rate windows (`INGRESS_RATE_LIMITED`),
   *  - ML-DSA-65 signature / OuterNoticeHeader verification,
   *  - canonical Prolly delta commitment & signed DomainSettlementStatement,
   *  - Layer-1 & Layer-2 notice delivery (respecting Hardened Metadata & bad_notice revocations).
   */
  async submitEntry(
    logId: string,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
  ): Promise<SubmitEntryResult> {
    const log = this.#logs.get(logId)
    if (!log || log.deleted) return { ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }
    const dom = log.domains.get(params.domain)
    if (!dom) return { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${params.domain} not found` }

    const nowMs = this.#tick(log)

    let factId: string
    let authorTime: number
    let senderHex: string
    let label: FactLabel
    let outerNoticeHeader: OuterNoticeHeader | undefined
    let hiddenPseudonym: string | null = null

    if (params.publicFact !== undefined) {
      if (!verifySignedFact(params.publicFact)) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: 'SignedFact ML-DSA-65 verification failed' }
      }
      label = params.publicFact.label
      factId = computeFactId(params.publicFact)
      authorTime = params.publicFact.authorTime ?? 0
      senderHex = bytesToHex(params.publicFact.author)
      outerNoticeHeader = params.publicFact.outerNoticeHeader
    } else if (params.encryptedEnvelope !== undefined) {
      const env = params.encryptedEnvelope
      label = env.label
      const epochs = log.authority.groups.get(env.label)
      if (epochs === undefined || !epochs.commitments.has(env.epoch)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: `Group ${env.label} has no epoch ${env.epoch} on the log` }
      }
      const minWriteEpoch = epochs.minWriteEpoch
      // Min-write-epoch ingress gating: reject writes encrypted under exposed pre-rotation epochs!
      if (env.epoch < minWriteEpoch) {
        return {
          ok: false,
          code: 'EPOCH_ROTATION_REQUIRED',
          group: env.label,
          minWriteEpoch,
          receivedEpoch: env.epoch,
        }
      }
      // The sender is whoever signed the outer payload: a named author, or one of the epoch's listed
      // pseudonyms (a member who chose to hide). Claimed authors are never trusted.
      const listed = epochs.pseudonyms.get(env.epoch)
      const outer = verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true)
      if (!outer.ok) {
        return { ok: false, code: 'INVALID_SIGNATURE', reason: outer.reason }
      }
      if (outer.author === null) hiddenPseudonym = pseudonymHash(env.mailboxKey!)
      if (env.outerNoticeHeader !== undefined) {
        if (!verifyOuterNoticeHeader(env.outerNoticeHeader)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader signature invalid' }
        }
        if (outer.author === null || !equalBytes(env.outerNoticeHeader.signer, outer.author)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader is not signed by the envelope author' }
        }
        outerNoticeHeader = env.outerNoticeHeader
        factId = env.outerNoticeHeader.factHash
      } else {
        factId = bytesToHex(sha256Sync(encodeKernelCbor(env)))
      }
      authorTime = env.authorTime ?? 0
      senderHex = outer.author !== null ? bytesToHex(outer.author) : 'anonymous'
    } else {
      return { ok: false, code: 'INVALID_SIGNATURE', reason: 'Must provide publicFact or encryptedEnvelope' }
    }
    if (label !== dom.spec.label) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `Domain ${params.domain} holds label ${dom.spec.label}, not ${label}` }
    }

    // Named senders need write; a hidden sender proved key-holding with the epoch mailbox tag.
    if (senderHex !== 'anonymous') {
      const authEval = this.#authorityAt(log)
      const canWrite = authEval.queryCan(vString(senderHex), vString('write'), vString(logId))
      if (!canWrite.allowed) {
        return { ok: false, code: 'UNAUTHORIZED', reason: `Principal ${senderHex.slice(0, 12)} lacks write capability` }
      }
    }

    // Datalog tumbling ingress rate window (`FUEL_AND_NOTIFICATIONS_RULES`, §5.1). A hidden sender is
    // rated as its epoch pseudonym, under the same per-member limit, without the service learning who it is.
    if (log.genesis.ingressRateLimit !== undefined) {
      const rated = hiddenPseudonym !== null ? `pseudonym:${hiddenPseudonym}` : senderHex
      const rateEval = this.#evaluateNotificationsAndRateDatalog(log, label, nowMs, hiddenPseudonym !== null ? rated : undefined)
      const bucket = BigInt(nowMs) / BigInt(log.genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS)
      if (!rateEval.contains('rate_allowed', [vString(rated), vInt(bucket)])) {
        return {
          ok: false,
          code: 'INGRESS_RATE_LIMITED',
          principalHex: rated,
          bucket,
          expiredTuples: rateEval.gcStats.expiredTuples,
        }
      }
      log.ingressEvents.push({ principal: rated, eventId: factId, time: nowMs })
    }

    // Deduplicate by factId if already sequenced
    const existing = dom.entriesByFactId.get(factId)
    if (existing !== undefined) {
      const stmt = dom.statements.find(s => s.height === existing.statementHeight)!
      return { ok: true, entry: existing, statement: stmt }
    }

    const position = dom.nextPosition++
    const prevStmt = dom.statements[dom.statements.length - 1]!
    const nextHeight = prevStmt.height + 1

    const entry: StoredLogEntry = {
      position,
      domain: params.domain,
      label,
      factId,
      authorTime,
      statementHeight: nextHeight,
      ...(params.publicFact !== undefined ? { publicFact: params.publicFact } : {}),
      ...(params.encryptedEnvelope !== undefined ? { encryptedEnvelope: params.encryptedEnvelope } : {}),
    }

    const deltaRoot = await buildProllyTree(
      this.cas,
      [{ key: utf8(factId), value: encodeKernelCbor({ position, factId, label, authorTime }) }],
      { keyMode: 'hash-keyed', domain: `delta:${params.domain}` },
    )
    this.retainRoot(logId, deltaRoot)

    const authDom = log.domains.get('authority')!
    const authStmt = authDom.statements[authDom.statements.length - 1]!
    const links: CommittedDependencyLinks = {
      authorityHeight: authStmt.height,
      authorityStatementHash: computeStatementHash(authStmt),
      ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
    }

    const watermarkLag = dom.spec.watermarkLagMs ?? 0
    const body: SettlementStatementBody = {
      v: 1,
      log: logId,
      domain: params.domain,
      contract: dom.tracker.contract.contractId,
      epoch: dom.tracker.contract.epoch,
      height: nextHeight,
      predecessor: computeStatementHash(prevStmt),
      from: position,
      to: position,
      throughMs: Math.max(0, nowMs - watermarkLag),
      delta: deltaRoot,
      time: nowMs,
      links,
      recoveryFence: dom.tracker.recoveryFence,
    }
    const sig = signStatement(body, this.identity.publicKey, this.identity.signingSeed)
    const stmt: DomainSettlementStatement = { ...body, signatures: [sig] }
    const step = dom.tracker.applyStatement(stmt, { linkedAuthorityTimeMs: authStmt.time })
    if (step.status !== 'accepted') {
      throw new Error(`DOMAIN_STATEMENT_FAILED:${step.status}`)
    }

    dom.entries.push(entry)
    dom.entriesByFactId.set(factId, entry)
    dom.statements.push(stmt)

    // Deliver Layer-1 position wakeups & Layer-2 opaque tag notices (§9.2)
    this.#dispatchNoticesForEntry(log, entry, outerNoticeHeader, senderHex, nowMs)

    return { ok: true, entry, statement: stmt }
  }

  getLatestCheckpoint(logId: string, domain: string): LadderCheckpoint | null {
    const log = this.#getLog(logId)
    const dom = log.domains.get(domain)
    if (!dom) return null
    const list = dom.ladder.list()
    return list.length > 0 ? list[list.length - 1]! : null
  }

  /**
   * Add a checkpoint claim to the domain's ladder. The service may claim its own checkpoints;
   * anyone else's claim must be signed by a writer and name this domain's statement at `height`.
   * Readers still choose whose claims they accept (`trustedClaimers`).
   */
  async publishCheckpoint(
    logId: string,
    params: {
      readonly domain: string
      readonly height: number
      readonly stateRoot: string
      /** The claim, signed by a principal that can write the domain (`signCheckpointClaim`). */
      readonly claim: ClaimAssertion
    },
  ): Promise<LadderCheckpoint> {
    const log = this.#getLog(logId)
    const dom = log.domains.get(params.domain)
    if (!dom) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
    const stmt = dom.statements.find(s => s.height === params.height)
    if (!stmt) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)

    const drv = checkpointDerivation(logId, params.domain, stmt)
    const claim = params.claim
    if (!verifyClaimSignature(claim)) throw new Error('CHECKPOINT_CLAIM_SIGNATURE_INVALID')
    if (
      claim.derivationHash !== computeDerivationHash(drv) ||
      claim.outputRoot !== params.stateRoot ||
      claim.height !== params.height
    ) {
      throw new Error('CHECKPOINT_CLAIM_MISMATCH')
    }
    const signerHex = bytesToHex(claim.signer)
    if (!this.#authorityAt(log).queryCan(vString(signerHex), vString('write'), vString(logId)).allowed) {
      throw new Error('CHECKPOINT_CLAIM_UNAUTHORIZED')
    }
    const cp: LadderCheckpoint = { height: params.height, stateRoot: params.stateRoot, claim }
    dom.ladder.add(cp)
    this.retainRoot(logId, params.stateRoot)
    return cp
  }

  /** Sequenced catch-up: O(new facts) cursor pagination with settlement statements & delta roots (§11.1). */
  pullAfter(
    logId: string,
    domain: string,
    afterPosition: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
      readonly limit?: number
    },
  ): {
    readonly entries: readonly StoredLogEntry[]
    readonly nextPosition: number
    readonly statements: readonly DomainSettlementStatement[]
    readonly deltaRoots: readonly string[]
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
  } {
    const log = this.#getLog(logId)
    const dom = log.domains.get(domain)
    if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)

    if (dom.spec.label !== 'public') {
      if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
      const checked = this.#checkRequest(log, options.reader, 'pull', 'read')
      if (!checked.ok) throw new Error('PULL_UNAUTHORIZED', { cause: checked.reason })
    }

    const entries = sliceEntriesAfter(dom.entries, afterPosition, options?.limit)
    const nextPosition = entries.length > 0 ? entries[entries.length - 1]!.position : afterPosition
    const seenHeights = new Set<number>()
    const statements: DomainSettlementStatement[] = []
    for (let i = 0; i < entries.length; i++) {
      const h = entries[i]!.statementHeight
      if (!seenHeights.has(h)) {
        seenHeights.add(h)
        const s = findStatementByHeight(dom.statements, h)
        if (s !== undefined) statements.push(s)
      }
    }
    const deltaRoots = statements.map(s => s.delta)
    const authDom = log.domains.get('authority')!
    const authorityStatement = authDom.statements[authDom.statements.length - 1]!
    const authorityRoot = log.authorityRootByHeight.get(authorityStatement.height)!

    return {
      entries,
      nextPosition,
      statements,
      deltaRoots,
      authorityStatement,
      authorityRoot,
    }
  }

  /**
   * Content-Intrinsic Negentropy reconciliation (§11.1):
   * Keyed STRICTLY by `(authorTime, factId)` (or `(0, factId)` when hidden under Hardened Metadata) —
   * NEVER by sequencer-assigned positions!
   */
  reconcileUnsequenced(
    logId: string,
    domain: string,
    incoming: NegentropyMessage,
  ): {
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  } {
    const log = this.#getLog(logId)
    const dom = log.domains.get(domain)
    if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    const items: NegentropyItem[] = dom.entries.map(e => ({
      timestamp: e.authorTime,
      id: e.factId,
    }))
    const reconciler = new NegentropyReconciler(items)
    return reconciler.reconcile(incoming)
  }

  getEntriesByFactIds(logId: string, domain: string, factIds: readonly string[]): readonly StoredLogEntry[] {
    const log = this.#getLog(logId)
    const dom = log.domains.get(domain)
    if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
    const out: StoredLogEntry[] = []
    for (const id of factIds) {
      const e = dom.entriesByFactId.get(id)
      if (e !== undefined) out.push(e)
    }
    return out
  }

  // --- Notifications & Subscriptions (§9) ---

  /**
   * Subscribe the request's signer to notices of one group. A reader of the log may subscribe to
   * its groups; anyone may follow a published export (`export:<view>`), which is public.
   */
  registerSubscription(
    request: SignedHostRequest<{
      readonly group: string
      readonly opaqueTags: readonly string[]
      readonly layer1Wakeups?: boolean
    }>,
  ): NoticeSubscription {
    const log = this.#getLog(request.logId)
    const isExport = request.body.group.startsWith('export:')
    const checked = this.#checkRequest(log, request, 'subscribe', isExport ? null : 'read')
    if (!checked.ok) throw new Error(checked.reason)
    const params = { logId: request.logId, subscriberHex: checked.signerHex, ...request.body }
    const subscriptionId = `sub-${++this.#subSeq}`
    const hardened = log.genesis.trustAxes.metadata === 'hardened'
    const sub: NoticeSubscription = {
      subscriptionId,
      logId: params.logId,
      subscriberHex: params.subscriberHex,
      group: params.group,
      opaqueTags: hardened ? [] : [...new Set(params.opaqueTags)].sort(),
      layer1Wakeups: params.layer1Wakeups ?? true,
    }
    log.subscriptions.set(subscriptionId, sub)
    return sub
  }

  /** Replace a subscription's tags; only its subscriber may. */
  updateSubscriptionTags(
    request: SignedHostRequest<{ readonly subscriptionId: string; readonly opaqueTags: readonly string[] }>,
  ): void {
    const log = this.#getLog(request.logId)
    const checked = this.#checkRequest(log, request, 'update_subscription', null)
    if (!checked.ok) throw new Error(checked.reason)
    const { subscriptionId, opaqueTags } = request.body
    const existing = log.subscriptions.get(subscriptionId)
    if (!existing) throw new Error(`SUBSCRIPTION_NOT_FOUND:${subscriptionId}`)
    if (existing.subscriberHex !== checked.signerHex) throw new Error('SUBSCRIPTION_NOT_YOURS')
    const hardened = log.genesis.trustAxes.metadata === 'hardened'
    log.subscriptions.set(subscriptionId, {
      ...existing,
      opaqueTags: hardened ? [] : [...new Set(opaqueTags)].sort(),
    })
  }

  #enqueueNotice(subscriberHex: string, notice: DeliveredNotice): void {
    let queue = this.#noticesBySubscriber.get(subscriberHex)
    if (!queue) {
      queue = []
      this.#noticesBySubscriber.set(subscriberHex, queue)
    }
    queue.push(notice)
  }

  #dispatchNoticesForEntry(
    log: HostLogState,
    entry: StoredLogEntry,
    outerNoticeHeader: OuterNoticeHeader | undefined,
    senderHex: string,
    nowMs: number,
  ): void {
    const hardened = log.genesis.trustAxes.metadata === 'hardened'
    const notifyAllowed =
      !hardened &&
      outerNoticeHeader !== undefined &&
      this.#canNotifyAt(log, entry.label, senderHex, nowMs)

    const headerTagSet = notifyAllowed && outerNoticeHeader !== undefined ? new Set(outerNoticeHeader.tags) : null

    for (const sub of log.subscriptions.values()) {
      if (sub.group !== entry.label) continue
      if (sub.subscriberHex === senderHex) continue

      let deliveredLayer2 = false
      if (headerTagSet !== null && outerNoticeHeader !== undefined && sub.opaqueTags.length > 0) {
        const matched = sub.opaqueTags.filter(t => headerTagSet.has(t))
        if (matched.length > 0) {
          this.#enqueueNotice(sub.subscriberHex, {
            layer: 2,
            kind: 'opaque_tag',
            logId: log.genesis.logId,
            group: entry.label,
            epoch: outerNoticeHeader.epoch,
            factHash: outerNoticeHeader.factHash,
            viewHash: outerNoticeHeader.viewHash,
            senderHex: bytesToHex(outerNoticeHeader.signer),
            matchedTags: matched,
            position: entry.position,
          })
          deliveredLayer2 = true
        }
      }

      if (sub.layer1Wakeups && (!deliveredLayer2 || hardened)) {
        this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'position',
          logId: log.genesis.logId,
          group: entry.label,
          position: entry.position,
        })
      }
    }
  }

  /** Hand the request's signer the notices queued for it from one log (and drop them, by default). */
  deliverNotices(request: SignedHostRequest<{ readonly consume?: boolean }>): readonly DeliveredNotice[] {
    const log = this.#getLog(request.logId)
    const checked = this.#checkRequest(log, request, 'deliver_notices', null)
    if (!checked.ok) throw new Error(checked.reason)
    const subscriberHex = checked.signerHex
    const queue = this.#noticesBySubscriber.get(subscriberHex) ?? []
    const matched = queue.filter(n => n.logId === request.logId)
    if (request.body.consume !== false) {
      this.#noticesBySubscriber.set(
        subscriberHex,
        queue.filter(n => n.logId !== request.logId),
      )
    }
    return matched
  }

  canNotify(logId: string, group: string, senderHex: string): boolean {
    const log = this.#getLog(logId)
    return this.#canNotifyAt(log, group, senderHex, Math.max(log.clockMs, this.#now()))
  }

  #canNotifyAt(log: HostLogState, group: string, senderHex: string, nowMs: number): boolean {
    const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, nowMs)
    return evalRes.queryCan(vString(senderHex), vString('notify'), vString(group)).allowed
  }

  /**
   * Report a notice whose tags do not match its pinned notification view, as a signed authority
   * fact by `reporter` (signed on the caller's side). K confirmed reports revoke the sender's
   * `notify` (§9.2).
   */
  /** How many members confirmed a bad notice from `senderHex` in `group`, and whether its notices are revoked. */
  badNoticeStatus(logId: string, group: string, senderHex: string): { readonly confirmedCount: number; readonly notifyRevoked: boolean } {
    return this.#inspectBadNoticeStatus(this.#getLog(logId), group, senderHex)
  }

  #inspectBadNoticeStatus(
    log: HostLogState,
    group: string,
    senderHex: string,
  ): { readonly confirmedCount: number; readonly notifyRevoked: boolean } {
    const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, log.clockMs)
    const confirmed = evalRes
      .query('confirmed_bad_notice')
      .filter(
        t =>
          t[0]?.kind === 'string' &&
          t[0].value === group &&
          t[1]?.kind === 'string' &&
          t[1].value === senderHex,
      )
    const revoked = evalRes.contains('notify_revoked', [vString(group), vString(senderHex)])
    return { confirmedCount: confirmed.length, notifyRevoked: revoked }
  }

  // --- Cross-Log Exported Lookup Views & Push Delivery (§8.2) ---

  /**
   * Publish an exported lookup view of a domain (signed `publish_export` request by a principal
   * holding `bind`; the source log's index principals in the default trust of §8.2).
   */
  async publishExportedView(
    logId: string,
    request: SignedHostRequest<{
      readonly domain: string
      readonly viewName: string
      readonly entries: readonly (readonly [string, Uint8Array])[]
      readonly keyMode?: ProllyKeyMode
    }>,
  ): Promise<PublishedExportView> {
    const log = this.#getLog(logId)
    const checked = this.#checkRequest(log, request, 'publish_export', 'bind')
    if (!checked.ok) throw new Error(checked.reason)
    const params = { ...request.body, entries: new Map(request.body.entries) }
    const dom = log.domains.get(params.domain)
    if (!dom) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
    const nowMs = this.#tick(log)
    const keyMode: ProllyKeyMode = params.keyMode ?? 'hash-keyed'

    const prollyEntries = [...params.entries.entries()].map(([k, v]) => ({
      key: utf8(k),
      value: v,
    }))
    const viewRoot = await buildProllyTree(this.cas, prollyEntries, {
      keyMode,
      domain: `export:${params.viewName}`,
    })
    this.retainRoot(logId, viewRoot)

    // Advance domain statement to anchor this settled exported cut
    const prevStmt = dom.statements[dom.statements.length - 1]!
    const nextHeight = prevStmt.height + 1
    const authDom = log.domains.get('authority')!
    const authStmt = authDom.statements[authDom.statements.length - 1]!
    const body: SettlementStatementBody = {
      v: 1,
      log: logId,
      domain: params.domain,
      contract: dom.tracker.contract.contractId,
      epoch: dom.tracker.contract.epoch,
      height: nextHeight,
      predecessor: computeStatementHash(prevStmt),
      from: dom.nextPosition,
      to: dom.nextPosition,
      throughMs: nowMs,
      delta: viewRoot,
      time: nowMs,
      links: {
        authorityHeight: authStmt.height,
        authorityStatementHash: computeStatementHash(authStmt),
        localViews: { [params.viewName]: { height: nextHeight, viewRoot } },
      },
      recoveryFence: dom.tracker.recoveryFence,
    }
    const sig = signStatement(body, this.identity.publicKey, this.identity.signingSeed)
    const stmt: DomainSettlementStatement = { ...body, signatures: [sig] }
    const step = dom.tracker.applyStatement(stmt, { linkedAuthorityTimeMs: authStmt.time })
    if (step.status !== 'accepted') throw new Error(`EXPORT_STATEMENT_FAILED:${step.status}`)
    dom.statements.push(stmt)

    const statementHash = computeStatementHash(stmt)
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'view',
      fnHash: bytesToHex(sha256Sync(utf8(`chronolog/export-view/v3:${params.viewName}`))),
      inputs: { logId, domain: params.domain, statementHash },
      params: { viewName: params.viewName, height: nextHeight },
      limits: { maxFuel: 5_000_000 },
    }
    const claim = signClaim({
      derivation: drv,
      outputRoot: viewRoot,
      height: nextHeight,
      signerPublicKey: this.identity.publicKey,
      signingSeed: this.identity.signingSeed,
    })

    const published: PublishedExportView = {
      logId,
      domain: params.domain,
      viewName: params.viewName,
      height: nextHeight,
      statementHash,
      viewRoot,
      keyMode,
      claim,
      statement: stmt,
    }
    let byHeight = log.exportedViews.get(params.viewName)
    if (!byHeight) {
      byHeight = new Map()
      log.exportedViews.set(params.viewName, byHeight)
    }
    byHeight.set(nextHeight, published)

    // Push-deliver notice to all target subscribers listening on `export:<viewName>`
    const exportGroup = `export:${params.viewName}`
    for (const sub of log.subscriptions.values()) {
      if (sub.group === exportGroup) {
        this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'position',
          logId,
          group: exportGroup,
          position: nextHeight,
        })
      }
    }

    return published
  }

  async proveExportedViewLookup(
    logId: string,
    viewName: string,
    key: Uint8Array,
    atHeight?: number,
  ): Promise<ExportedViewLookupBundle> {
    const log = this.#getLog(logId)
    const byHeight = log.exportedViews.get(viewName)
    if (!byHeight || byHeight.size === 0) {
      throw new Error(`EXPORT_VIEW_NOT_FOUND:${viewName}`)
    }
    const targetHeight = atHeight ?? Math.max(...byHeight.keys())
    const view = byHeight.get(targetHeight)
    if (!view) throw new Error(`EXPORT_VIEW_HEIGHT_NOT_FOUND:${viewName}@${targetHeight}`)

    const proof = await proveProllyLookup(this.cas, view.viewRoot, key)
    return {
      logId,
      domain: view.domain,
      viewName,
      height: view.height,
      statementHash: view.statementHash,
      viewRoot: view.viewRoot,
      claim: view.claim,
      proof,
      statement: view.statement,
    }
  }

  /**
   * List pseudonyms for members added to a started epoch, with a signed `group_pseudonyms` fact
   * (needs `admit`). The service sees them arrive with the admission; spares listed when the epoch
   * started keep that link hidden.
   */
  /** Prove a group epoch's on-log keys against the latest authority root. */
  async proveGroupEpoch(
    logId: string,
    group: string,
    epoch: number,
  ): Promise<{ readonly authorityStatement: DomainSettlementStatement; readonly authorityRoot: string; readonly proof: ProllyProof }> {
    const log = this.#getLog(logId)
    const statements = log.domains.get(AUTHORITY_DOMAIN)!.statements
    const authorityStatement = statements[statements.length - 1]!
    const authorityRoot = log.authorityRootByHeight.get(authorityStatement.height)!
    const proof = await proveProllyLookup(this.cas, authorityRoot, groupEpochLookupKey(group, epoch))
    return { authorityStatement, authorityRoot, proof }
  }

  /** A log's genesis: anyone checks it against the log id with `computeGenesisLogId`. */
  genesisOf(logId: string): DomainLogGenesis {
    return this.#getLog(logId).genesis
  }

  /**
   * Commit an ordered activation of a foreign import cut into a target log's authority statement
   * `links.foreignImports` (§4.4, §8.2) with a signed `import` fact. The fact carries the source's
   * signed statement, so every replica checks the cut itself.
   */
  // --- Per-Log Reference-Counted CAS Retention (§8.4) ---

  retainRoot(logId: string, rootHash: string, extraClosureHashes?: readonly string[]): void {
    const hashes = [rootHash, ...(extraClosureHashes ?? [])]
    let perLog = this.#logRetainedRoots.get(logId)
    if (!perLog) {
      perLog = new Set()
      this.#logRetainedRoots.set(logId, perLog)
    }
    for (const h of hashes) {
      perLog.add(h)
      let holders = this.#rootRefs.get(h)
      if (!holders) {
        holders = new Set()
        this.#rootRefs.set(h, holders)
      }
      holders.add(logId)
    }
  }

  getRootRefCount(rootHash: string): number {
    return this.#rootRefs.get(rootHash)?.size ?? 0
  }

  releaseLogRetention(logId: string): {
    readonly releasedRoots: readonly string[]
    readonly stillReferencedRoots: readonly string[]
  } {
    const perLog = this.#logRetainedRoots.get(logId)
    if (!perLog) return { releasedRoots: [], stillReferencedRoots: [] }
    const releasedRoots: string[] = []
    const stillReferencedRoots: string[] = []

    for (const root of perLog) {
      const holders = this.#rootRefs.get(root)
      if (holders) {
        holders.delete(logId)
        if (holders.size === 0) {
          this.#rootRefs.delete(root)
          releasedRoots.push(root)
        } else {
          stillReferencedRoots.push(root)
        }
      }
    }
    this.#logRetainedRoots.delete(logId)
    return { releasedRoots, stillReferencedRoots }
  }

  async #collectReachableCasHashes(roots: Iterable<string>): Promise<Set<string>> {
    const visited = new Set<string>()
    const stack = [...roots]
    while (stack.length > 0) {
      const hash = stack.pop()!
      if (visited.has(hash)) continue
      visited.add(hash)
      const node = await this.cas.get(hash, 'any')
      if (node !== null) {
        for (const link of node.links) {
          if (!visited.has(link)) stack.push(link)
        }
      }
    }
    return visited
  }

  async sweepUnretainedRoots(): Promise<{ readonly sweptNodes: number; readonly retainedNodes: number }> {
    const liveRoots = [...this.#rootRefs.keys()]
    const reachable = await this.#collectReachableCasHashes(liveRoots)
    const keys = this.store.keys ? await this.store.keys('cas/') : []
    const toDelete: string[] = []
    let retainedNodes = 0
    for (const key of keys) {
      const hash = key.slice(key.lastIndexOf('/') + 1)
      if (reachable.has(hash)) {
        retainedNodes += 1
      } else {
        toDelete.push(key)
      }
    }
    if (toDelete.length > 0 && this.store.deleteMany) {
      await this.store.deleteMany(toDelete)
    } else if (this.store.delete) {
      for (const k of toDelete) await this.store.delete(k)
    }
    return { sweptNodes: toDelete.length, retainedNodes }
  }

  /**
   * Delete a log and drop ONLY its own retention references.
   * Shared CAS roots retained by a persistent child fork under its own `childLogId` quota
   * stay completely intact and readable (§8.4)!
   */
  /** Delete a log and release its retention (signed `delete_log` request by an owner). */
  async deleteLog(request: SignedHostRequest<Record<string, never>>): Promise<{
    readonly deletedLogId: string
    readonly releasedRoots: readonly string[]
    readonly preservedSharedRoots: readonly string[]
    readonly sweptNodes: number
  }> {
    const logId = request.logId
    const log = this.#getLog(logId)
    const checked = this.#checkRequest(log, request, 'delete_log', 'admin')
    if (!checked.ok) throw new Error(checked.reason)
    log.deleted = true
    const { releasedRoots, stillReferencedRoots } = this.releaseLogRetention(logId)
    const { sweptNodes } = await this.sweepUnretainedRoots()
    return {
      deletedLogId: logId,
      releasedRoots,
      preservedSharedRoots: stillReferencedRoots,
      sweptNodes,
    }
  }

  async hasCasNode(hash: string): Promise<boolean> {
    const rawPub = await this.store.get(`cas/pub/${hash}`)
    if (rawPub !== null) return true
    const rawPriv = await this.store.get(`cas/priv/${hash}`)
    return rawPriv !== null
  }
}

/** What a client needs from a service to build a genesis: its sequencer key and its clock. */
export interface LogServiceInfo {
  readonly sequencerPublicKeyHex: string
  readonly nowMs: number
}

/** A genesis the creator built (`createLog`), with the signed authority facts that settle with it. */
export interface OpenLogParams {
  readonly genesis: DomainLogGenesis
  /** The creator's authority facts (say, `group_epoch` for its first key groups), settled in order. */
  readonly facts?: readonly SignedFact[]
  /** Lockboxes of the epochs those facts start; kept with the last fact. */
  readonly lockboxes?: readonly GroupLockbox[]
  /** Roots a fork keeps so they outlive its parent log (at most `MAX_FORK_RETAINED_ROOTS`). */
  readonly retain?: readonly string[]
}

export type AuthorityFactResult =
  | {
      readonly ok: true
      readonly authorityHeight: number
      readonly authorityRoot: string
      /** The authority statement that settled the fact. */
      readonly authorityStatement: DomainSettlementStatement
      readonly factId: string
      /** Layer-1 `epoch_rotation` wakeups sent to subscribers of groups the fact rotated. */
      readonly epochWakeups: number
    }
  | { readonly ok: false; readonly code: AuthorityRejection | 'DUPLICATE_FACT' | 'LOCKBOX_REJECTED'; readonly reason: string }

/**
 * The service methods a remote caller may use: each takes only public data and the caller's own
 * signed facts and requests. Service-internal methods (join attestations, retention, sweeping) are
 * left out; a host exposes them only to its own operator.
 */
export const LOG_SERVICE_METHODS = [
  'info',
  'openLog',
  'boot',
  'submitAuthorityFact',
  'selfAdmit',
  'storeLockboxes',
  'fetchLockbox',
  'getGroupEpochInfo',
  'submitEntry',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'pullAfter',
  'reconcileUnsequenced',
  'getEntriesByFactIds',
  'registerSubscription',
  'updateSubscriptionTags',
  'deliverNotices',
  'canNotify',
  'badNoticeStatus',
  'publishExportedView',
  'proveExportedViewLookup',
  'proveGroupEpoch',
  'genesisOf',
  'deleteLog',
  'hasCasNode',
] as const satisfies readonly (keyof LogService)[]

export type LogServiceMethod = (typeof LOG_SERVICE_METHODS)[number]

type AnyFunction = (...args: never[]) => unknown

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in LogServiceMethod]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
}

async function authorTimeOf(service: LogServiceApi, authorTimeMs: number | undefined): Promise<number> {
  return authorTimeMs ?? (await service.info()).nowMs
}

async function settleAuthorityFact(
  service: LogServiceApi,
  logId: string,
  fact: SignedFact,
  lockboxes?: readonly GroupLockbox[],
): Promise<AuthorityFactResult & { readonly ok: true }> {
  const res = await service.submitAuthorityFact(logId, fact, lockboxes !== undefined ? { lockboxes } : undefined)
  if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
  return res
}

/**
 * Create a log on `service`: build its genesis here (the service's sequencer key, a fresh nonce,
 * the log id hashing it all), sign the creator's facts for its first key groups, and open it.
 */
export async function createLog(
  service: LogServiceApi,
  options: CreateDomainLogOptions & {
    /** For a fork: roots of the parent log the child keeps (`OpenLogParams.retain`). */
    readonly retain?: readonly string[]
  },
): Promise<DomainLogGenesis> {
  const info = await service.info()
  const createdAtMs = options.createdAtMs ?? info.nowMs
  const body: Omit<DomainLogGenesis, 'logId'> = {
    v: 1,
    nonce: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    sequencerPublicKeyHex: info.sequencerPublicKeyHex,
    creatorPublicKeyHex: options.creator.publicKeyHex,
    createdAtMs,
    admissionPreset: options.admissionPreset ?? 'attestedAdmission',
    trustAxes: {
      admission: options.trustAxes?.admission ?? 'default',
      dataPath: options.trustAxes?.dataPath ?? 'default',
      metadata: options.trustAxes?.metadata ?? 'default',
    },
    domains: options.domains ?? [
      { domain: 'public', label: 'public', isDefaultDomain: true, topics: ['app'], order: 'authored' },
    ],
    badNoticeThreshold: options.badNoticeThreshold ?? 2,
    trustedIssuers: options.trustedIssuers ? [...options.trustedIssuers] : [info.sequencerPublicKeyHex],
    ...(options.creator.accountId !== undefined ? { creatorAccountId: options.creator.accountId } : {}),
    defaultSelfAdmitRole: options.defaultSelfAdmitRole ?? 'writer',
    openRoles: options.openRoles ? [...options.openRoles] : ['writer', 'reader'],
    maxAttestationSkewMs: options.maxAttestationSkewMs ?? 300_000,
    ...(options.ingressRateLimit !== undefined ? { ingressRateLimit: options.ingressRateLimit } : {}),
    ...(options.origin !== undefined ? { origin: options.origin } : {}),
  }
  const genesis: DomainLogGenesis = { ...body, logId: computeGenesisLogId(body) }
  const facts =
    options.initialGroups !== undefined && options.initialGroups.length > 0
      ? [
          createAuthorityFact({
            logId: genesis.logId,
            author: options.creator,
            authorTimeMs: createdAtMs,
            assertions: options.initialGroups.map(g => ({ relation: 'group_epoch' as const, ...g })),
          }),
        ]
      : []
  return service.openLog({
    genesis,
    facts,
    ...(options.initialLockboxes !== undefined ? { lockboxes: options.initialLockboxes } : {}),
    ...(options.retain !== undefined && options.retain.length > 0 ? { retain: options.retain } : {}),
  })
}

/**
 * Claim that `stateRoot` is a domain's state at statement `height`, signed by `signer` (a writer of
 * the log), and publish it as a checkpoint readers may choose to trust.
 */
export async function publishCheckpointClaim(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly domain: string
    readonly height: number
    readonly stateRoot: string
    readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
  },
): Promise<LadderCheckpoint> {
  const genesis = await service.genesisOf(logId)
  const spec = genesis.domains.find(d => d.domain === params.domain)
  if (spec === undefined) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
  const reader =
    spec.label === 'public'
      ? undefined
      : signHostRequest({
          action: 'pull',
          logId,
          body: { domain: params.domain },
          issuedAtMs: (await service.info()).nowMs,
          signer: params.signer,
        })
  const pulled = await service.pullAfter(logId, params.domain, 0, reader !== undefined ? { reader } : undefined)
  const statement = pulled.statements.find(st => st.height === params.height)
  if (statement === undefined) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)
  const claim = signCheckpointClaim({ logId, domain: params.domain, statement, stateRoot: params.stateRoot, signer: params.signer })
  return service.publishCheckpoint(logId, { domain: params.domain, height: params.height, stateRoot: params.stateRoot, claim })
}

/** `admitter` signs an `admit` fact for `principalHex`; the service sequences it with any lockboxes. */
export async function admitPrincipal(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly principalHex: string
    readonly role: AuthorityRole
    readonly accountId?: string
    readonly lockboxes?: readonly GroupLockbox[]
    /** The admitter's author time; defaults to the service clock. */
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number; readonly authorityRoot: string }> {
  const fact = createAuthorityFact({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'admit',
        principalHex: params.principalHex,
        role: params.role,
        ...(params.accountId !== undefined ? { accountId: params.accountId } : {}),
      },
    ],
  })
  const res = await settleAuthorityFact(service, logId, fact, params.lockboxes)
  return { authorityHeight: res.authorityHeight, authorityRoot: res.authorityRoot }
}

async function rotate(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly removedPrincipalHex?: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  const { next } = params
  const lockboxes = params.newLockboxes.filter(lb => lb.group === next.group && lb.epoch === next.epoch)
  if (lockboxes.length === 0 || lockboxes.length !== params.newLockboxes.length) {
    throw new Error('ROTATION_LOCKBOXES_MISMATCH: every lockbox must be of the epoch being started')
  }
  const assertions: AuthorityAssertion[] = [
    ...(params.removedPrincipalHex !== undefined
      ? [{ relation: 'revoke_device' as const, principalHex: params.removedPrincipalHex }]
      : []),
    { relation: 'group_epoch', ...next },
  ]
  const fact = createAuthorityFact({
    logId,
    author: params.signer,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions,
  })
  const res = await settleAuthorityFact(service, logId, fact, lockboxes)
  const epochs = await service.getGroupEpochInfo(logId, next.group)
  return { authorityHeight: res.authorityHeight, minWriteEpoch: epochs.minWriteEpoch, layer1WakeupsEmitted: res.epochWakeups }
}

/** Start a group's next epoch with a signed `group_epoch` fact (needs `admit`), storing its lockboxes with it. */
export async function rotateGroupEpoch(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly rotator: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    /** The epoch to start (`groupEpoch(group, newKey, epoch, pseudonyms)`). */
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  return rotate(service, logId, {
    signer: params.rotator,
    next: params.next,
    newLockboxes: params.newLockboxes,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

/**
 * Remove a device and start the group's next epoch in one signed authority fact, so the removal
 * and the rotation settle together. Writes under earlier epochs stop (`minWriteEpoch`), and
 * subscribers of the group get a Layer-1 `epoch_rotation` wakeup (§9.2).
 */
export async function removeMemberAndRotateGroup(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly remover: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly removedPrincipalHex: string
    readonly next: GroupEpochSpec
    readonly newLockboxes: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number; readonly minWriteEpoch: number; readonly layer1WakeupsEmitted: number }> {
  return rotate(service, logId, {
    signer: params.remover,
    next: params.next,
    newLockboxes: params.newLockboxes,
    removedPrincipalHex: params.removedPrincipalHex,
    ...(params.authorTimeMs !== undefined ? { authorTimeMs: params.authorTimeMs } : {}),
  })
}

async function badNoticeFact(
  service: LogServiceApi,
  logId: string,
  signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array },
  authorTimeMs: number | undefined,
  assertion: AuthorityAssertion & { readonly relation: 'bad_notice' | 'bad_notice_confirm' },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  const fact = createAuthorityFact({
    logId,
    author: signer,
    authorTimeMs: await authorTimeOf(service, authorTimeMs),
    assertions: [assertion],
  })
  const res = await service.submitAuthorityFact(logId, fact)
  if (!res.ok && res.code !== 'DUPLICATE_FACT') throw new Error(`${res.code}: ${res.reason}`)
  return service.badNoticeStatus(logId, assertion.group, assertion.senderHex)
}

/** Report a notice that does not match its fact, as a signed `bad_notice` authority fact. */
export async function reportBadNotice(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly reporter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly senderHex: string
    readonly factHash: string
    readonly viewHash: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  return badNoticeFact(service, logId, params.reporter, params.authorTimeMs, {
    relation: 'bad_notice',
    group: params.group,
    senderHex: params.senderHex,
    factHash: params.factHash,
    viewHash: params.viewHash,
  })
}

/** Confirm a reported bad notice after recomputing it, as a signed authority fact. */
export async function confirmBadNotice(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly confirmer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly senderHex: string
    readonly factHash: string
    readonly authorTimeMs?: number
  },
): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
  return badNoticeFact(service, logId, params.confirmer, params.authorTimeMs, {
    relation: 'bad_notice_confirm',
    group: params.group,
    senderHex: params.senderHex,
    factHash: params.factHash,
  })
}

/** List more pseudonyms for a group epoch (members admitted mid-epoch), as a signed fact (needs `admit`). */
export async function addGroupPseudonyms(
  service: LogServiceApi,
  logId: string,
  params: {
    readonly admitter: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly group: string
    readonly epoch: number
    readonly pseudonyms: readonly Uint8Array[]
    readonly lockboxes?: readonly GroupLockbox[]
    readonly authorTimeMs?: number
  },
): Promise<{ readonly authorityHeight: number }> {
  const fact = createAuthorityFact({
    logId,
    author: params.admitter,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'group_pseudonyms',
        group: params.group,
        epoch: params.epoch,
        pseudonyms: [...new Set(params.pseudonyms.map(pseudonymHash))].sort(),
      },
    ],
  })
  const res = await settleAuthorityFact(service, logId, fact, params.lockboxes)
  return { authorityHeight: res.authorityHeight }
}

/**
 * Import view `viewName` of `sourceLogId` under `alias` (declaring needs `bind` and the source
 * genesis), or move the import to a later cut (needs `read`), as a signed `import` fact.
 */
export async function activateForeignImport(
  service: LogServiceApi,
  targetLogId: string,
  params: {
    readonly activator: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
    readonly alias: string
    readonly sourceLogId: string
    readonly viewName: string
    /** The source log's genesis (`genesisOf(sourceLogId)`); required to declare the import. */
    readonly sourceGenesis?: DomainLogGenesis
    /** The source statement settling the cut (`PublishedExportView.statement`). */
    readonly statement: DomainSettlementStatement
    readonly authorTimeMs?: number
  },
): Promise<DomainSettlementStatement> {
  const fact = createAuthorityFact({
    logId: targetLogId,
    author: params.activator,
    authorTimeMs: await authorTimeOf(service, params.authorTimeMs),
    assertions: [
      {
        relation: 'import',
        alias: params.alias,
        sourceLogId: params.sourceLogId,
        viewName: params.viewName,
        ...(params.sourceGenesis !== undefined ? { sourceGenesis: params.sourceGenesis as unknown as SourceGenesis } : {}),
        statement: params.statement,
      },
    ],
  })
  return (await settleAuthorityFact(service, targetLogId, fact)).authorityStatement
}

// ---------------------------------------------------------------------------
// 4. LogSession (Client / Agent Session over LogService & P2P)
// ---------------------------------------------------------------------------

export interface LogSessionOptions {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly host?: LogServiceApi
  readonly domains: readonly DomainSpec[]
  readonly programs?: readonly DomainProgram[]
  readonly initialBindings?: readonly { readonly domain: string; readonly topic: string; readonly programHash: string; readonly initialState?: unknown }[]
  readonly trustAxes?: Partial<TrustAxesConfig>
  readonly hideMetadata?: boolean
  /** This device's wall clock (author times, request and boot-proof issue times); defaults to `Date.now`. */
  readonly now?: () => number
}

export interface SessionSyncResult {
  readonly pulledCount: number
  readonly pushedCount: number
  readonly rewrappedCount: number
  readonly rejected: readonly { readonly factId: string; readonly code: string; readonly reason?: string }[]
}

export interface ProcessedNoticeReport {
  readonly epochRotationsHandled: number
  readonly acceptedNotices: readonly { readonly factHash: string; readonly viewHash: string; readonly matchedTags: readonly string[] }[]
  readonly flaggedBadNotices: readonly { readonly factHash: string; readonly senderHex: string; readonly viewHash: string }[]
  readonly layer1Positions: readonly number[]
}

export interface ForeignExportSubscription {
  readonly sourceHost: LogServiceApi
  readonly sourceLogId: string
  readonly sourceDomain: string
  readonly viewName: string
  readonly localAlias: string
  readonly trustedClaimers?: ReadonlySet<string>
  readonly subscriptionId: string
  /** The source genesis, checked against the source log id; its sequencer signs every cut. */
  readonly sourceGenesis: DomainLogGenesis
}

export interface ForeignImportActivationResult {
  readonly localAlias: string
  readonly sourceHeight: number
  readonly sourceViewRoot: string
  readonly keyIncluded: boolean
  readonly targetAuthorityHeight: number
  readonly targetStatementHash: string
}

export interface SessionForkOptions {
  readonly scope: ForkScope
  readonly lifetime: ForkLifetime
  readonly baseCut: ForkBaseCut
  readonly following: 'none' | 'all' | { readonly domain: string }
  /** Only for `baseCut: 'settled'`: O(1) full-history inherited-epoch fork vs. disclosure-scoped clean-fork reconstruction. */
  readonly forkMode?: 'full-history' | 'clean-fork'
  /** Domain to fork (defaults to the first domain). */
  readonly domain?: string
  /** Optional SQLite-CAS inputs for `forkMode: 'clean-fork'` disclosure-scoped reconstruction via `@chronolog/derivations`. */
  readonly cleanForkSql?: {
    readonly driver: SqliteBuiltinDriver
    readonly cas: ContentAddressedStore
    readonly sourceDbRoot: string
    readonly permittedTables?: ReadonlySet<string>
    readonly permittedContentRefs?: ReadonlySet<string>
  }
}

export interface SessionForkResult {
  readonly descriptor: ForkDescriptor
  readonly engine: DomainFoldEngine
  readonly childLogId?: string
  readonly childGenesis?: DomainLogGenesis
  readonly inheritedGroupKeys?: ReadonlyMap<string, ReadonlyMap<number, Uint8Array>>
  /** This member's pseudonym seeds for the inherited epochs, by `${group}@${epoch}` (pass to `setGroupKey`). */
  readonly inheritedPseudonymSeeds?: ReadonlyMap<string, Uint8Array>
  readonly cleanForkResult?: CleanForkReconstructionResult
}

interface PendingOutboxItem {
  readonly domain: string
  readonly fact: SignedFact
  readonly factId: string
  /** Optional explicit epoch override (used to simulate offline authoring before a rotation). */
  readonly authoredEpoch?: number
  /** Optional explicit notice view used at authoring time (preserves older viewHash offline!). */
  readonly authoredView?: NotificationViewSpec
  /** Optional override tags (for testing forged/bad notice detection). */
  readonly overrideNoticeTags?: readonly string[]
}

interface SettledCommandRecord {
  readonly height: number
  readonly factId: string
  readonly fact: SignedFact
  readonly statementTimeMs: number
  readonly links: CommittedDependencyLinks
}

function compareFactOrder(a: SignedFact, b: SignedFact): number {
  const ta = a.authorTime ?? 0
  const tb = b.authorTime ?? 0
  if (ta !== tb) return ta - tb
  const aa = bytesToHex(a.author)
  const ab = bytesToHex(b.author)
  if (aa !== ab) return aa < ab ? -1 : 1
  const ia = computeFactId(a)
  const ib = computeFactId(b)
  return ia < ib ? -1 : ia > ib ? 1 : 0
}

export class LogSession {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly host: LogServiceApi | null
  readonly #now: () => number
  readonly trustAxes: TrustAxesConfig

  readonly #domainSpecs = new Map<string, DomainSpec>()
  readonly #engines = new Map<string, DomainFoldEngine>()
  readonly #initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }> = []
  readonly #programs = new Map<string, DomainProgram>()
  readonly #groupKeys = new Map<string, Map<number, Uint8Array>>() // group -> epoch -> key
  readonly #pseudonymSeeds = new Map<string, Uint8Array>() // `${group}@${epoch}` -> this member's pseudonym seed
  readonly #cursors = new Map<string, number>() // domain -> last sequenced position
  readonly #knownFacts = new Map<string, Map<string, SignedFact>>() // domain -> factId -> SignedFact
  readonly #settledHistory = new Map<string, SettledCommandRecord[]>() // domain -> ordered settled commands with exact links
  readonly #settledFactIds = new Map<string, Set<string>>() // domain -> O(1) settled factId set
  readonly #pendingOutbox: PendingOutboxItem[] = []
  readonly #notificationViews = new Map<string, NotificationViewSpec>()
  #activeNotificationView: NotificationViewSpec | null = null
  readonly #subscriptionsByGroup = new Map<string, { subscriptionId: string; selectors: readonly string[]; layer1Wakeups: boolean }>()
  readonly #foreignSubscriptions = new Map<string, ForeignExportSubscription>()
  /** Verified foreign lookup results indexed by `${alias}@${sourceHeight}:${keyHex}` -> boolean. */
  readonly #verifiedForeignLookups = new Map<string, boolean>()
  readonly #latestForeignCut = new Map<string, ForeignImportCutRef>()
  #rewrappedTotal = 0
  #online = true
  #lastBootResponse: BootResponse | null = null
  #authorityChecker: ((principalHex: string, action: string, resource: string, foreignImports?: Readonly<Record<string, ForeignImportCutRef>>) => boolean) | null = null

  constructor(options: LogSessionOptions) {
    this.logId = options.logId
    this.identity = options.identity
    this.host = options.host ?? null
    this.#now = options.now ?? Date.now
    this.trustAxes = {
      admission: options.trustAxes?.admission ?? 'default',
      dataPath: options.trustAxes?.dataPath ?? 'default',
      metadata: options.hideMetadata ? 'hardened' : (options.trustAxes?.metadata ?? 'default'),
    }

    for (const spec of options.domains) {
      this.#domainSpecs.set(spec.domain, spec)
      const engine = new DomainFoldEngine({
        domain: spec.domain,
        label: spec.label,
        isDefaultDomain: spec.isDefaultDomain,
        topics: spec.topics,
      })
      for (const prog of options.programs ?? []) {
        this.#programs.set(prog.hash, prog)
        engine.registerProgram(prog)
      }
      this.#engines.set(spec.domain, engine)
      this.#cursors.set(spec.domain, 0)
      this.#knownFacts.set(spec.domain, new Map())
      this.#settledHistory.set(spec.domain, [])
      this.#settledFactIds.set(spec.domain, new Set())
    }

    for (const b of options.initialBindings ?? []) {
      const eng = this.#engines.get(b.domain)
      if (eng) {
        eng.bindInitial(b.topic, b.programHash, b.initialState ?? {})
        this.#initialBindings.push({
          domain: b.domain,
          topic: b.topic,
          programHash: b.programHash,
          initialState: structuredClone(b.initialState ?? {}),
        })
      }
    }
  }

  setOnline(online: boolean): void {
    this.#online = online
  }

  get online(): boolean {
    return this.#online
  }

  get rewrappedTotal(): number {
    return this.#rewrappedTotal
  }

  get lastBootResponse(): BootResponse | null {
    return this.#lastBootResponse
  }

  /** Optional custom authority predicate (e.g., gating commands on imported foreign cuts at exact committed height). */
  setAuthorityChecker(
    checker: (
      principalHex: string,
      action: string,
      resource: string,
      foreignImports?: Readonly<Record<string, ForeignImportCutRef>>,
    ) => boolean,
  ): void {
    this.#authorityChecker = checker
  }

  getEngine(domain: string): DomainFoldEngine {
    const eng = this.#engines.get(domain)
    if (!eng) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return eng
  }

  /** A group epoch's on-log entry, proven against an authority root the log's sequencer signed. */
  async #onLogGroupEpoch(group: string, epoch: number): Promise<{ readonly keyCommitment: string; readonly pseudonyms: readonly string[] }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const genesis = await this.host.genesisOf(this.logId)
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
    return verifyGroupEpochProof(genesis, group, epoch, await this.host.proveGroupEpoch(this.logId, group, epoch))
  }

  /**
   * Open a lockbox for `group`'s epoch `epoch` and keep what it holds only if the log named it for
   * that epoch: the key must match the on-log commitment, and a pseudonym must be on the epoch's list.
   */
  async #openLockbox(lb: GroupLockbox, group: string, epoch: number): Promise<Uint8Array> {
    if (lb.group !== group || lb.epoch !== epoch) throw new Error(`LOCKBOX_MISMATCH:${group}@${epoch}`)
    const { epochKey, pseudonymSeed } = await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: this.identity })
    const onLog = await this.#onLogGroupEpoch(group, epoch)
    if (onLog.keyCommitment !== epochKeyCommitment(epochKey)) throw new Error(`GROUP_KEY_NOT_ON_LOG:${group}@${epoch}`)
    if (pseudonymSeed !== undefined) {
      if (!onLog.pseudonyms.includes(createPseudonym(pseudonymSeed).hash)) {
        throw new Error(`GROUP_PSEUDONYM_NOT_ON_LOG:${group}@${epoch}`)
      }
      this.#pseudonymSeeds.set(`${group}@${epoch}`, pseudonymSeed)
    }
    this.setGroupKey(group, epoch, epochKey)
    return epochKey
  }

  /** Hold `key` for `group`'s epoch `epoch` (unchecked: for keys obtained outside a lockbox), with this member's pseudonym seed if it has one. */
  setGroupKey(group: string, epoch: number, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    if (pseudonymSeed !== undefined) this.#pseudonymSeeds.set(`${group}@${epoch}`, Uint8Array.from(pseudonymSeed))
    let byEpoch = this.#groupKeys.get(group)
    if (!byEpoch) {
      byEpoch = new Map()
      this.#groupKeys.set(group, byEpoch)
    }
    byEpoch.set(epoch, Uint8Array.from(key))
  }

  getGroupKey(group: string, epoch?: number): { readonly epoch: number; readonly key: Uint8Array } | null {
    const byEpoch = this.#groupKeys.get(group)
    if (!byEpoch || byEpoch.size === 0) return null
    if (epoch !== undefined) {
      const k = byEpoch.get(epoch)
      return k ? { epoch, key: k } : null
    }
    const maxEpoch = Math.max(...byEpoch.keys())
    return { epoch: maxEpoch, key: byEpoch.get(maxEpoch)! }
  }

  registerNotificationView(view: NotificationViewSpec, options?: { readonly active?: boolean }): void {
    this.#notificationViews.set(view.viewHash, view)
    if (options?.active === true || this.#activeNotificationView === null) {
      this.#activeNotificationView = view
    }
  }

  /** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
  async bootFromHost(options?: {
    readonly authenticated?: boolean
    readonly trustedClaimers?: ReadonlySet<string>
  }): Promise<{
    readonly response: BootResponse
    readonly principalProofVerified: boolean
    readonly unwrappedLockboxCount: number
  }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const wantAuth = options?.authenticated ?? true
    const authProof = wantAuth
      ? createBootAuthProof(
          this.identity,
          this.logId,
          bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))),
          this.#now(),
        )
      : undefined

    const knownPositions: Record<string, number> = {}
    for (const [d, pos] of this.#cursors.entries()) knownPositions[d] = pos

    const response = await this.host.boot({
      logId: this.logId,
      ...(authProof !== undefined ? { authProof } : {}),
      ...(options?.trustedClaimers !== undefined ? { trustedClaimers: options.trustedClaimers } : {}),
      knownPositions,
    })
    this.#lastBootResponse = response

    let principalProofVerified = false
    const rootBound =
      response.genesis.logId === this.logId &&
      verifyAuthorityBinding(response.genesis, response.authorityStatement, response.authorityRoot)
    if (rootBound && response.authenticated && response.principalProof !== null) {
      const verified = verifyProllyProof(response.authorityRoot, response.principalProof, {
        expectedKey: utf8(`can:${this.identity.publicKeyHex}:read:${this.logId}`),
        expectedKeyMode: 'hash-keyed',
        expectedDomain: 'authority:can',
      })
      principalProofVerified = verified.valid && verified.kind === 'inclusion'
    }

    let unwrappedLockboxCount = 0
    for (const lb of response.lockboxes) {
      try {
        await this.#openLockbox(lb, lb.group, lb.epoch)
        unwrappedLockboxCount += 1
      } catch {
        // Ignore lockboxes not meant for us
      }
    }

    // Ingest delta entries returned directly in RTT #1, rebuilding each domain engine ONCE!
    for (const [dName, entries] of Object.entries(response.deltaEntries)) {
      if (!this.#domainSpecs.has(dName)) continue
      if (entries.length === 0) continue
      const stmt = response.domainStatements[dName]
      let ingestedAny = false
      for (const entry of entries) {
        if (await this.#ingestStoredEntry(dName, entry, stmt, true)) {
          ingestedAny = true
        }
      }
      if (ingestedAny || stmt !== undefined) {
        this.#rebuildDomainEngine(dName)
      }
    }

    return { response, principalProofVerified, unwrappedLockboxCount }
  }

  /**
   * RTT #2 self-admission for a brand-new device after unauthenticated RTT #1 boot: the device
   * signs a `join` fact carrying the issuer's attestation; the log decides its role.
   */
  async selfAdmit(params: {
    readonly accountId: string
    readonly attestation: {
      readonly issuerHex: string
      readonly issuedAtMs: number
      readonly expiresAtMs: number
      readonly signatureHex: string
    }
    readonly lockboxes?: readonly GroupLockbox[]
  }): Promise<{
    readonly ok: boolean
    readonly principalProofVerified: boolean
    readonly unwrappedLockboxCount: number
    readonly reason?: string
  }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const joinFact = createAuthorityFact({
      logId: this.logId,
      author: this.identity,
      authorTimeMs: this.#now(),
      assertions: [
        {
          relation: 'join',
          accountId: params.accountId,
          issuerHex: params.attestation.issuerHex,
          issuedAtMs: params.attestation.issuedAtMs,
          expiresAtMs: params.attestation.expiresAtMs,
          signatureHex: params.attestation.signatureHex,
        },
      ],
    })
    const res = await this.host.selfAdmit(this.logId, {
      joinFact,
      ...(params.lockboxes !== undefined ? { lockboxes: params.lockboxes } : {}),
    })
    if (!res.ok) {
      return { ok: false, principalProofVerified: false, unwrappedLockboxCount: 0, reason: res.reason }
    }
    // The root counts only when a statement signed by the genesis sequencer names it.
    const genesis = this.#lastBootResponse?.genesis
    const rootBound =
      genesis !== undefined &&
      genesis.logId === this.logId &&
      verifyAuthorityBinding(genesis, res.authorityStatement, res.authorityRoot)
    const verified = verifyProllyProof(res.authorityRoot, res.principalProof, {
      expectedKey: utf8(`can:${this.identity.publicKeyHex}:read:${this.logId}`),
    })
    let unwrapped = 0
    for (const lb of res.lockboxes) {
      await this.#openLockbox(lb, lb.group, lb.epoch)
      unwrapped += 1
    }
    return {
      ok: true,
      principalProofVerified: rootBound && verified.valid && verified.kind === 'inclusion',
      unwrappedLockboxCount: unwrapped,
    }
  }

  /** Sign a service request as this session's principal. */
  #request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B> {
    return signHostRequest({ action, logId, body, issuedAtMs: this.#now(), signer: this.identity })
  }

  #makeAuthorityOracle(foreignImports?: Readonly<Record<string, ForeignImportCutRef>>): AuthorityOracle {
    return {
      can: (principalHex, action, resource) => {
        if (this.#authorityChecker) {
          return this.#authorityChecker(principalHex, action, resource, foreignImports)
        }
        return true
      },
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
    }
  }

  /**
   * Offline-first authoring (§1.1, §4.8):
   * Signs an ML-DSA-65 fact immediately with zero network I/O, evaluates locally in
   * `DomainFoldEngine` (provisional), and queues for sync on reconnect.
   */
  authorCommand(params: {
    readonly domain: string
    readonly topic: string
    readonly command: string
    readonly input: unknown
    readonly authorTimeMs?: number
    readonly gasLimit?: number
    readonly maxFeePerGas?: number
    readonly target?: FactTarget
    readonly crossLinks?: readonly CrossLogLink[]
    readonly authoredEpoch?: number
    readonly authoredView?: NotificationViewSpec
    readonly overrideNoticeTags?: readonly string[]
  }): { readonly fact: SignedFact; readonly factId: string; readonly provisionalOutcome: CommandOutcomeRecord | undefined } {
    const spec = this.#domainSpecs.get(params.domain)
    if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${params.domain}`)

    const nowMs = params.authorTimeMs ?? this.#now()
    const currentEpoch =
      spec.label === 'public'
        ? undefined
        : (params.authoredEpoch ?? this.getGroupKey(spec.label)?.epoch ?? 1)

    const fact = signFact(
      {
        v: 1,
        author: this.identity.publicKey,
        authorTime: nowMs,
        target: params.target ?? { kind: 'log', logId: this.logId },
        label: spec.label,
        ...(currentEpoch !== undefined ? { epoch: currentEpoch } : {}),
        parts: [
          {
            kind: 'command',
            topic: params.topic,
            command: params.command,
            input: params.input,
            ...(params.gasLimit !== undefined ? { gasLimit: params.gasLimit } : {}),
            ...(params.maxFeePerGas !== undefined ? { maxFeePerGas: params.maxFeePerGas } : {}),
          },
        ],
        ...(params.crossLinks !== undefined ? { crossLinks: params.crossLinks } : {}),
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
      },
      this.identity.signingSeed,
    )
    const factId = computeFactId(fact)

    this.#knownFacts.get(params.domain)!.set(factId, fact)
    const engine = this.#engines.get(params.domain)!
    const foreignSnapshot = Object.fromEntries(this.#latestForeignCut.entries())
    const { outcomes } = engine.applyBatch({
      facts: [fact],
      authorityPosition: 0,
      authority: this.#makeAuthorityOracle(foreignSnapshot),
      statementTimeMs: nowMs,
      isSettled: false,
    })

    const viewToUse = params.authoredView ?? this.#activeNotificationView ?? undefined
    this.#pendingOutbox.push({
      domain: params.domain,
      fact,
      factId,
      ...(currentEpoch !== undefined ? { authoredEpoch: currentEpoch } : {}),
      ...(viewToUse !== undefined ? { authoredView: viewToUse } : {}),
      ...(params.overrideNoticeTags !== undefined ? { overrideNoticeTags: params.overrideNoticeTags } : {}),
    })

    return { fact, factId, provisionalOutcome: outcomes[0] }
  }

  /**
   * Synchronize with host:
   *  1. Flush pending offline outbox (with automatic honest-offline-writer rewrap retry on
   *     `EPOCH_ROTATION_REQUIRED`!).
   *  2. Pull sequenced catch-up entries via `pullAfter`, decrypt, and converge local fold state.
   */
  async syncWithHost(): Promise<SessionSyncResult> {
    if (!this.host || !this.#online) {
      return { pulledCount: 0, pushedCount: 0, rewrappedCount: 0, rejected: [] }
    }

    let pushedCount = 0
    let rewrappedCount = 0
    const rejected: Array<{ factId: string; code: string; reason?: string }> = []

    // 1. Flush offline outbox first so offline writes trigger rewrap retry if epoch rotated while offline
    const remaining: PendingOutboxItem[] = []
    while (this.#pendingOutbox.length > 0) {
      const item = this.#pendingOutbox.shift()!
      const spec = this.#domainSpecs.get(item.domain)!

      if (spec.label === 'public') {
        const res = await this.host.submitEntry(this.logId, {
          domain: item.domain,
          publicFact: item.fact,
        })
        if (res.ok) {
          pushedCount += 1
          this.#recordSettledCommand(item.domain, item.fact, res.statement)
        } else {
          rejected.push({
            factId: item.factId,
            code: res.code,
            ...('reason' in res ? { reason: res.reason } : {}),
          })
        }
        continue
      }

      // Encrypted group label
      const initialEpoch = item.authoredEpoch ?? this.getGroupKey(spec.label)?.epoch ?? 1
      const initialKey = this.getGroupKey(spec.label, initialEpoch)?.key
      if (!initialKey) {
        rejected.push({ factId: item.factId, code: 'MISSING_GROUP_KEY', reason: `No key for ${spec.label}@${initialEpoch}` })
        continue
      }

      const envelope = await this.#wrapFactForEpoch(item, spec.label, initialEpoch, initialKey)
      const firstRes = await this.host.submitEntry(this.logId, {
        domain: item.domain,
        encryptedEnvelope: envelope,
      })

      if (firstRes.ok) {
        pushedCount += 1
        this.#recordSettledCommand(item.domain, item.fact, firstRes.statement)
        continue
      }

      if (firstRes.code === 'EPOCH_ROTATION_REQUIRED') {
        // Honest offline-writer automatic rewrap retry!
        // Fetch lockbox for `firstRes.minWriteEpoch`, open new key, rewrap SAME signed fact, re-submit!
        const lb = await this.host.fetchLockbox(this.logId, spec.label, firstRes.minWriteEpoch, this.identity.publicKeyHex)
        if (!lb) {
          rejected.push({
            factId: item.factId,
            code: 'MEMBER_REMOVED_NO_KEY',
            reason: `No lockbox for epoch ${firstRes.minWriteEpoch}`,
          })
          continue
        }
        const newKey = await this.#openLockbox(lb, spec.label, firstRes.minWriteEpoch)

        const rewrappedEnvelope = await this.#wrapFactForEpoch(item, spec.label, firstRes.minWriteEpoch, newKey)
        const retryRes = await this.host.submitEntry(this.logId, {
          domain: item.domain,
          encryptedEnvelope: rewrappedEnvelope,
        })
        if (retryRes.ok) {
          pushedCount += 1
          rewrappedCount += 1
          this.#rewrappedTotal += 1
          this.#recordSettledCommand(item.domain, item.fact, retryRes.statement)
        } else {
          remaining.push(item)
          rejected.push({ factId: item.factId, code: retryRes.code })
        }
      } else {
        rejected.push({
          factId: item.factId,
          code: firstRes.code,
          ...('reason' in firstRes ? { reason: firstRes.reason } : {}),
        })
      }
    }
    this.#pendingOutbox.push(...remaining)

    // 2. Sequenced catch-up via pullAfter for every domain
    let pulledCount = 0
    for (const [dName] of this.#domainSpecs.entries()) {
      const cursor = this.#cursors.get(dName) ?? 0
      try {
        const pulled = await this.host.pullAfter(this.logId, dName, cursor, {
          reader: this.#request('pull', this.logId, { domain: dName }),
        })
        const stmtByHeight = new Map(pulled.statements.map(s => [s.height, s]))
        let domainTouched = false
        for (const entry of pulled.entries) {
          const ingested = await this.#ingestStoredEntry(
            dName,
            entry,
            stmtByHeight.get(entry.statementHeight),
            true,
          )
          if (ingested) pulledCount += 1
          domainTouched = true
        }
        if (domainTouched) {
          this.#rebuildDomainEngine(dName)
        }
        this.#cursors.set(dName, pulled.nextPosition)
      } catch (err) {
        if (err instanceof Error && err.message === 'PULL_UNAUTHORIZED') {
          rejected.push({ factId: `domain:${dName}`, code: 'PULL_UNAUTHORIZED', reason: err.message })
        } else {
          throw err
        }
      }
    }

    return { pulledCount, pushedCount, rewrappedCount, rejected }
  }

  async #wrapFactForEpoch(
    item: PendingOutboxItem,
    group: string,
    epoch: number,
    epochKey: Uint8Array,
  ): Promise<EncryptedFactEnvelope> {
    const hideMetadata = this.trustAxes.metadata === 'hardened'
    const header =
      !hideMetadata && item.authoredView !== undefined
        ? buildSignedOuterNoticeHeader({
            fact: item.fact,
            group,
            epoch,
            epochKey,
            view: item.authoredView,
            signer: this.identity,
            ...(item.overrideNoticeTags !== undefined ? { overrideTags: item.overrideNoticeTags } : {}),
          })
        : undefined
    return encryptFactForGroup({
      fact: item.fact,
      authorSigningSeed: this.identity.signingSeed,
      groupKey: epochKey,
      epoch,
      hideMetadata,
      ...(hideMetadata ? { pseudonymSeed: this.#pseudonymFor(group, epoch) } : {}),
      ...(header !== undefined ? { outerNoticeHeader: header } : {}),
    })
  }

  #pseudonymFor(group: string, epoch: number): Uint8Array {
    const seed = this.#pseudonymSeeds.get(`${group}@${epoch}`)
    if (seed === undefined) throw new Error(`HIDDEN_WRITE_NEEDS_PSEUDONYM:${group}@${epoch}`)
    return seed
  }

  async #ingestStoredEntry(
    domain: string,
    entry: StoredLogEntry,
    statement?: DomainSettlementStatement,
    deferRebuild = false,
  ): Promise<boolean> {
    const known = this.#knownFacts.get(domain)!
    let fact: SignedFact | null = null
    if (entry.publicFact !== undefined) {
      fact = entry.publicFact
    } else if (entry.encryptedEnvelope !== undefined) {
      const env = entry.encryptedEnvelope
      let keyInfo = this.getGroupKey(env.label, env.epoch)
      if (!keyInfo && this.host) {
        const lb = await this.host.fetchLockbox(this.logId, env.label, env.epoch, this.identity.publicKeyHex)
        if (lb) {
          const opened = await this.#openLockbox(lb, env.label, env.epoch)
          keyInfo = { epoch: env.epoch, key: opened }
        }
      }
      if (!keyInfo) return false
      fact = await decryptFactFromGroup(env, keyInfo.key)
    }
    if (!fact) return false
    const factId = entry.publicFact !== undefined && entry.factId ? entry.factId : computeFactId(fact)
    const isNew = !known.has(factId)
    known.set(factId, fact)
    if (statement !== undefined) {
      this.#recordSettledCommand(domain, fact, statement, factId)
    }
    if (!deferRebuild) {
      this.#rebuildDomainEngine(domain)
    }
    return isNew
  }

  #recordSettledCommand(
    domain: string,
    fact: SignedFact,
    statement: DomainSettlementStatement,
    knownFactId?: string,
  ): void {
    const history = this.#settledHistory.get(domain)!
    const idSet = this.#settledFactIds.get(domain)!
    const factId = knownFactId ?? computeFactId(fact)
    if (idSet.has(factId)) return
    idSet.add(factId)
    const needsSort = history.length > 0 && history[history.length - 1]!.height > statement.height
    history.push({
      height: statement.height,
      factId,
      fact,
      statementTimeMs: statement.time,
      links: statement.links,
    })
    if (needsSort) {
      history.sort((a, b) => a.height - b.height)
    }
  }

  #rebuildDomainEngine(domain: string): void {
    const spec = this.#domainSpecs.get(domain)!
    const engine = new DomainFoldEngine({
      domain: spec.domain,
      label: spec.label,
      isDefaultDomain: spec.isDefaultDomain,
      topics: spec.topics,
    })
    for (const prog of this.#programs.values()) engine.registerProgram(prog)
    for (const b of this.#initialBindings) {
      if (b.domain === domain) {
        engine.bindInitial(b.topic, b.programHash, b.initialState)
      }
    }

    const settled = this.#settledHistory.get(domain) ?? []
    const settledIds = this.#settledFactIds.get(domain) ?? new Set<string>()
    for (let i = 0; i < settled.length; i++) {
      const rec = settled[i]!
      // Replay each settled command strictly against its exact committed `links.foreignImports` cut!
      engine.applyBatch({
        facts: [rec.fact],
        authorityPosition: rec.links.authorityHeight,
        authority: this.#makeAuthorityOracle(rec.links.foreignImports),
        statementTimeMs: rec.statementTimeMs,
        isSettled: true,
        height: rec.height,
      })
    }

    // Apply any remaining provisional (unsequenced / P2P) facts in canonical authored order
    const known = this.#knownFacts.get(domain)!
    const provisional: SignedFact[] = []
    for (const [id, f] of known.entries()) {
      if (!settledIds.has(id)) provisional.push(f)
    }
    if (provisional.length > 0) {
      provisional.sort(compareFactOrder)
      const latestForeign = Object.fromEntries(this.#latestForeignCut.entries())
      engine.applyBatch({
        facts: provisional,
        authorityPosition: 0,
        authority: this.#makeAuthorityOracle(latestForeign),
        statementTimeMs: provisional[provisional.length - 1]!.authorTime ?? 0,
        isSettled: false,
      })
    }
    this.#engines.set(domain, engine)
  }

  // --- Content-Intrinsic P2P Negentropy Reconciliation (§11.1) ---

  exportNegentropyItems(domain: string): readonly NegentropyItem[] {
    const known = this.#knownFacts.get(domain)
    if (!known) return []
    const hideTime = this.trustAxes.metadata === 'hardened'
    return [...known.entries()].map(([factId, fact]) => ({
      timestamp: hideTime ? 0 : (fact.authorTime ?? 0),
      id: factId,
    }))
  }

  getKnownFactsByIds(domain: string, factIds: readonly string[]): readonly SignedFact[] {
    const known = this.#knownFacts.get(domain)
    if (!known) return []
    const out: SignedFact[] = []
    for (const id of factIds) {
      const f = known.get(id)
      if (f) out.push(f)
    }
    return out
  }

  ingestPeerFacts(domain: string, facts: readonly SignedFact[]): number {
    const known = this.#knownFacts.get(domain)
    if (!known) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    let added = 0
    for (const f of facts) {
      if (!verifySignedFact(f)) continue
      const id = computeFactId(f)
      if (!known.has(id)) {
        known.set(id, f)
        added += 1
      }
    }
    if (added > 0) this.#rebuildDomainEngine(domain)
    return added
  }

  /** Multi-round content-intrinsic Negentropy reconciliation directly between two peers (§11.1). */
  async reconcileWithPeer(
    peer: LogSession,
    domain: string,
  ): Promise<{ readonly rounds: number; readonly sentToPeer: number; readonly receivedFromPeer: number }> {
    const localRec = new NegentropyReconciler(this.exportNegentropyItems(domain))
    const peerRec = new NegentropyReconciler(peer.exportNegentropyItems(domain))

    const localNeeds = new Set<string>()
    const peerNeeds = new Set<string>()
    let msg: NegentropyMessage | null = localRec.initiate()
    let rounds = 0
    let turn: 'peer' | 'local' = 'peer'

    while (msg !== null && rounds < 32) {
      rounds += 1
      if (turn === 'peer') {
        const res = peerRec.reconcile(msg)
        for (const id of res.haveIds) localNeeds.add(id)
        for (const id of res.needIds) peerNeeds.add(id)
        msg = res.nextMessage
        turn = 'local'
      } else {
        const res = localRec.reconcile(msg)
        for (const id of res.haveIds) peerNeeds.add(id)
        for (const id of res.needIds) localNeeds.add(id)
        msg = res.nextMessage
        turn = 'peer'
      }
    }

    const toSend = this.getKnownFactsByIds(domain, [...peerNeeds])
    const toReceive = peer.getKnownFactsByIds(domain, [...localNeeds])
    const sentToPeer = peer.ingestPeerFacts(domain, toSend)
    const receivedFromPeer = this.ingestPeerFacts(domain, toReceive)
    return { rounds, sentToPeer, receivedFromPeer }
  }

  /** Reconcile unsequenced set with `LogService.reconcileUnsequenced` using content-intrinsic keys. */
  async reconcileWithHost(
    domain: string,
  ): Promise<{ readonly rounds: number; readonly downloaded: number; readonly hostMissingIds: readonly string[] }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const localRec = new NegentropyReconciler(this.exportNegentropyItems(domain))
    let msg: NegentropyMessage | null = localRec.initiate()
    const needFromHost = new Set<string>()
    const hostNeeds = new Set<string>()
    let rounds = 0

    while (msg !== null && rounds < 32) {
      rounds += 1
      const hostRes = await this.host.reconcileUnsequenced(this.logId, domain, msg)
      for (const id of hostRes.haveIds) needFromHost.add(id)
      for (const id of hostRes.needIds) hostNeeds.add(id)
      if (hostRes.nextMessage === null) break
      const localRes = localRec.reconcile(hostRes.nextMessage)
      for (const id of localRes.needIds) needFromHost.add(id)
      for (const id of localRes.haveIds) hostNeeds.add(id)
      msg = localRes.nextMessage
    }

    const missingEntries = await this.host.getEntriesByFactIds(this.logId, domain, [...needFromHost])
    let downloaded = 0
    for (const entry of missingEntries) {
      if (await this.#ingestStoredEntry(domain, entry, undefined, true)) downloaded += 1
    }
    if (downloaded > 0) {
      this.#rebuildDomainEngine(domain)
    }
    return { rounds, downloaded, hostMissingIds: [...hostNeeds] }
  }

  // --- Notifications: Subscribe, Epoch-Rotation Re-Register, View-Pinned Verification (§9) ---

  async subscribeNotices(params: {
    readonly group: string
    readonly selectors: readonly string[]
    readonly layer1Wakeups?: boolean
  }): Promise<NoticeSubscription> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const keyInfo = this.getGroupKey(params.group)
    const opaqueTags =
      keyInfo !== null && this.trustAxes.metadata !== 'hardened'
        ? params.selectors.map(s => computeOpaqueNoticeTag(deriveNotifyKey(keyInfo.key, params.group, keyInfo.epoch), s))
        : []
    const existing = this.#subscriptionsByGroup.get(params.group)
    if (existing !== undefined) {
      await this.host.updateSubscriptionTags(
        this.#request('update_subscription', this.logId, { subscriptionId: existing.subscriptionId, opaqueTags }),
      )
      this.#subscriptionsByGroup.set(params.group, {
        subscriptionId: existing.subscriptionId,
        selectors: [...params.selectors],
        layer1Wakeups: params.layer1Wakeups ?? existing.layer1Wakeups,
      })
      return {
        subscriptionId: existing.subscriptionId,
        logId: this.logId,
        subscriberHex: this.identity.publicKeyHex,
        group: params.group,
        opaqueTags: this.trustAxes.metadata === 'hardened' ? [] : [...new Set(opaqueTags)].sort(),
        layer1Wakeups: params.layer1Wakeups ?? existing.layer1Wakeups,
      }
    }
    const sub = await this.host.registerSubscription(
      this.#request('subscribe', this.logId, {
        group: params.group,
        opaqueTags,
        ...(params.layer1Wakeups !== undefined ? { layer1Wakeups: params.layer1Wakeups } : {}),
      }),
    )
    this.#subscriptionsByGroup.set(params.group, {
      subscriptionId: sub.subscriptionId,
      selectors: [...params.selectors],
      layer1Wakeups: sub.layer1Wakeups,
    })
    return sub
  }

  /**
   * Poll pending notices from the host:
   *  - On Layer-1 `epoch_rotation` wakeup: fetches the new epoch key lockbox and automatically
   *    re-registers Layer-2 opaque tags derived from the new epoch key!
   *  - On Layer-2 `opaque_tag` notice: decrypts the fact and verifies tags against the EXACT
   *    pinned `viewHash` named in the outer notice header (so honest offline senders using an
   *    older notification view version before an upgrade are NEVER falsely flagged, while forged
   *    tags are flagged via `reportBadNotice` / `confirmBadNotice`!).
   */
  async pollAndVerifyNotices(options?: { readonly domain?: string; readonly confirmExisting?: boolean }): Promise<ProcessedNoticeReport> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const notices = await this.host.deliverNotices(this.#request('deliver_notices', this.logId, { consume: true }))
    const targetDomain = options?.domain ?? [...this.#domainSpecs.keys()][0]!

    let epochRotationsHandled = 0
    const acceptedNotices: Array<{ factHash: string; viewHash: string; matchedTags: readonly string[] }> = []
    const flaggedBadNotices: Array<{ factHash: string; senderHex: string; viewHash: string }> = []
    const layer1Positions: number[] = []

    for (const notice of notices) {
      if (notice.layer === 1) {
        if (notice.kind === 'epoch_rotation' && notice.newEpoch !== undefined) {
          // Wake up, sync new epoch key, and re-register opaque tags for the new epoch!
          const lb = await this.host.fetchLockbox(this.logId, notice.group, notice.newEpoch, this.identity.publicKeyHex)
          if (lb) {
            const newKey = await this.#openLockbox(lb, notice.group, notice.newEpoch)
            const subMeta = this.#subscriptionsByGroup.get(notice.group)
            if (subMeta && this.trustAxes.metadata !== 'hardened') {
              const notifyKey = deriveNotifyKey(newKey, notice.group, notice.newEpoch)
              const refreshedTags = subMeta.selectors.map(s => computeOpaqueNoticeTag(notifyKey, s))
              await this.host.updateSubscriptionTags(
                this.#request('update_subscription', this.logId, {
                  subscriptionId: subMeta.subscriptionId,
                  opaqueTags: refreshedTags,
                }),
              )
            }
            epochRotationsHandled += 1
          }
        } else {
          layer1Positions.push(notice.position)
        }
        continue
      }

      // Layer-2 opaque_tag verification against pinned `notice.viewHash`!
      const entries = await this.host.getEntriesByFactIds(this.logId, targetDomain, [notice.factHash])
      const entry = entries[0]
      if (!entry) continue

      let fact: SignedFact | null = null
      let header: OuterNoticeHeader | undefined
      if (entry.encryptedEnvelope !== undefined) {
        header = entry.encryptedEnvelope.outerNoticeHeader
        let keyInfo = this.getGroupKey(notice.group, notice.epoch)
        if (!keyInfo) {
          const lb = await this.host.fetchLockbox(this.logId, notice.group, notice.epoch, this.identity.publicKeyHex)
          if (lb) {
            const k = await this.#openLockbox(lb, notice.group, notice.epoch)
            keyInfo = { epoch: notice.epoch, key: k }
          }
        }
        if (keyInfo) {
          fact = await decryptFactFromGroup(entry.encryptedEnvelope, keyInfo.key)
        }
      } else if (entry.publicFact !== undefined) {
        fact = entry.publicFact
        header = entry.publicFact.outerNoticeHeader
      }

      if (!fact || !header) continue
      const pinnedView = this.#notificationViews.get(header.viewHash)
      const keyInfo = this.getGroupKey(notice.group, header.epoch)
      if (!pinnedView || !keyInfo) continue

      const notifyKey = deriveNotifyKey(keyInfo.key, notice.group, header.epoch)
      const expectedTags = [
        ...new Set(pinnedView.extractSelectors(fact).map(s => computeOpaqueNoticeTag(notifyKey, s))),
      ].sort()
      const actualTags = [...header.tags].sort()
      const matches =
        expectedTags.length === actualTags.length &&
        expectedTags.every((t, idx) => t === actualTags[idx])

      if (matches) {
        acceptedNotices.push({
          factHash: notice.factHash,
          viewHash: header.viewHash,
          matchedTags: notice.matchedTags,
        })
      } else {
        flaggedBadNotices.push({
          factHash: notice.factHash,
          senderHex: notice.senderHex,
          viewHash: header.viewHash,
        })
        if (options?.confirmExisting) {
          await confirmBadNotice(this.host, this.logId, {
            group: notice.group,
            senderHex: notice.senderHex,
            factHash: notice.factHash,
            confirmer: this.identity,
          })
        } else {
          await reportBadNotice(this.host, this.logId, {
            group: notice.group,
            senderHex: notice.senderHex,
            factHash: notice.factHash,
            reporter: this.identity,
            viewHash: header.viewHash,
          })
        }
      }
    }

    return {
      epochRotationsHandled,
      acceptedNotices,
      flaggedBadNotices,
      layer1Positions,
    }
  }

  // --- Cross-Log Export/Import Push Delivery with Exact Committed Dependency Cuts (§8.2) ---

  async subscribeToForeignExport(params: {
    readonly sourceHost: LogServiceApi
    readonly sourceLogId: string
    readonly sourceDomain: string
    readonly viewName: string
    readonly localAlias: string
    readonly trustedClaimers?: ReadonlySet<string>
  }): Promise<ForeignExportSubscription> {
    const sourceGenesis = await params.sourceHost.genesisOf(params.sourceLogId)
    if (sourceGenesis.logId !== params.sourceLogId || computeGenesisLogId(sourceGenesis) !== params.sourceLogId) {
      throw new Error('FOREIGN_SOURCE_GENESIS_MISMATCH')
    }
    const sub = await params.sourceHost.registerSubscription(
      this.#request('subscribe', params.sourceLogId, {
        group: `export:${params.viewName}`,
        opaqueTags: [],
        layer1Wakeups: true,
      }),
    )
    const record: ForeignExportSubscription = {
      sourceHost: params.sourceHost,
      sourceLogId: params.sourceLogId,
      sourceDomain: params.sourceDomain,
      viewName: params.viewName,
      localAlias: params.localAlias,
      ...(params.trustedClaimers !== undefined ? { trustedClaimers: params.trustedClaimers } : {}),
      subscriptionId: sub.subscriptionId,
      sourceGenesis,
    }
    this.#foreignSubscriptions.set(params.localAlias, record)
    return record
  }

  /**
   * Process a push wakeup from a subscribed source log export:
   *  - Consumes push wakeup from `sourceHost` (or reads latest settled cut),
   *  - Fetches selective-disclosure `ProllyProof` for `lookupKey`,
   *  - Verifies claim signature + pure-JS `verifyProllyProof`,
   *  - Commits ordered activation into target log's `links.foreignImports[localAlias]`.
   */
  async processForeignExportPush(
    localAlias: string,
    lookupKey: Uint8Array,
    options?: { readonly expectedValue?: Uint8Array },
  ): Promise<ForeignImportActivationResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const sub = this.#foreignSubscriptions.get(localAlias)
    if (!sub) throw new Error(`FOREIGN_SUBSCRIPTION_NOT_FOUND:${localAlias}`)

    const wakeups = await sub.sourceHost.deliverNotices(this.#request('deliver_notices', sub.sourceLogId, { consume: true }))
    const latestPos = wakeups.length > 0 ? wakeups[wakeups.length - 1]!.position : undefined

    const bundle = await sub.sourceHost.proveExportedViewLookup(
      sub.sourceLogId,
      sub.viewName,
      lookupKey,
      latestPos,
    )

    if (!verifyClaimSignature(bundle.claim)) {
      throw new Error('FOREIGN_IMPORT_CLAIM_SIGNATURE_INVALID')
    }
    if (sub.trustedClaimers && !sub.trustedClaimers.has(bytesToHex(bundle.claim.signer))) {
      throw new Error('FOREIGN_IMPORT_UNTRUSTED_CLAIMER')
    }
    // The cut must be one the source sequencer signed; the proof is then checked against its root
    const cut = verifyImportCut({
      sourceLogId: sub.sourceLogId,
      viewName: sub.viewName,
      sequencerHex: sub.sourceGenesis.sequencerPublicKeyHex,
      statement: bundle.statement,
    })
    if (!cut.ok) throw new Error(`FOREIGN_IMPORT_CUT_INVALID:${cut.reason}`)
    if (cut.root !== bundle.viewRoot || cut.height !== bundle.height || cut.statementHash !== bundle.statementHash) {
      throw new Error('FOREIGN_IMPORT_CUT_MISMATCH')
    }
    const verified = verifyProllyProof(bundle.viewRoot, bundle.proof, {
      expectedKey: lookupKey,
      expectedDomain: `export:${sub.viewName}`,
    })
    if (!verified.valid) {
      throw new Error(`FOREIGN_IMPORT_PROOF_INVALID:${verified.reason ?? 'unknown'}`)
    }

    const keyIncluded =
      bundle.proof.kind === 'inclusion' &&
      (options?.expectedValue === undefined || equalBytes(bundle.proof.value, options.expectedValue))

    const keyHex = bytesToHex(lookupKey)
    this.#verifiedForeignLookups.set(`${localAlias}@${bundle.height}:${keyHex}`, keyIncluded)
    this.#latestForeignCut.set(localAlias, {
      height: bundle.height,
      statementHash: bundle.statementHash,
      root: bundle.viewRoot,
    })

    const targetStmt = await activateForeignImport(this.host, this.logId, {
      activator: this.identity,
      alias: localAlias,
      sourceLogId: sub.sourceLogId,
      viewName: sub.viewName,
      sourceGenesis: sub.sourceGenesis,
      statement: bundle.statement,
    })

    return {
      localAlias,
      sourceHeight: bundle.height,
      sourceViewRoot: bundle.viewRoot,
      keyIncluded,
      targetAuthorityHeight: targetStmt.height,
      targetStatementHash: computeStatementHash(targetStmt),
    }
  }

  /** Query whether `lookupKey` was verified included at a specific committed foreign cut! */
  isForeignKeyIncludedAtCut(
    localAlias: string,
    foreignImports: Readonly<Record<string, ForeignImportCutRef>> | undefined,
    lookupKey: Uint8Array,
  ): boolean {
    const cut = foreignImports?.[localAlias]
    if (!cut) return false
    return this.#verifiedForeignLookups.get(`${localAlias}@${cut.height}:${bytesToHex(lookupKey)}`) === true
  }

  /**
   * Replay the settled prefix up to `maxHeight` strictly against each settled height's
   * exact committed `links.foreignImports` cut (§4.4, §8.2).
   * Guarantees a later source revocation NEVER retroactively rewrites an earlier settled prefix!
   */
  replaySettledPrefix(
    domain: string,
    maxHeight?: number,
  ): {
    readonly outcomes: readonly CommandOutcomeRecord[]
    readonly stateRoot: string
    readonly topicStates: Readonly<Record<string, unknown>>
  } {
    const spec = this.#domainSpecs.get(domain)!
    const engine = new DomainFoldEngine({
      domain: spec.domain,
      label: spec.label,
      isDefaultDomain: spec.isDefaultDomain,
      topics: spec.topics,
    })
    for (const prog of this.#programs.values()) engine.registerProgram(prog)
    for (const b of this.#initialBindings) {
      if (b.domain === domain) engine.bindInitial(b.topic, b.programHash, b.initialState)
    }

    const allOutcomes: CommandOutcomeRecord[] = []
    const settled = this.#settledHistory.get(domain) ?? []
    for (const rec of settled) {
      if (maxHeight !== undefined && rec.height > maxHeight) break
      const { outcomes } = engine.applyBatch({
        facts: [rec.fact],
        authorityPosition: rec.links.authorityHeight,
        authority: this.#makeAuthorityOracle(rec.links.foreignImports),
        statementTimeMs: rec.statementTimeMs,
        isSettled: true,
        height: rec.height,
      })
      allOutcomes.push(...outcomes)
    }

    const topicStates: Record<string, unknown> = {}
    for (const t of spec.topics) {
      topicStates[t] = engine.getTopicState(t)
    }
    return {
      outcomes: allOutcomes,
      stateRoot: engine.computeStateRoot(),
      topicStates,
    }
  }

  // --- Unified Fork Primitive (§8.4): `local` provisional cut AND `settled` full-history / clean-fork ---

  async fork(options: SessionForkOptions): Promise<SessionForkResult> {
    const domainName = options.domain ?? [...this.#domainSpecs.keys()][0]!
    const spec = this.#domainSpecs.get(domainName)
    if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domainName}`)

    // 1. Exact local provisional cut (offline `simulate` / `forkSql`, works with zero host or no contract!)
    if (options.baseCut === 'local') {
      const currentEngine = this.#engines.get(domainName)!
      const { engine, descriptor } = currentEngine.fork({
        parentLogId: this.logId,
        scope: options.scope,
        lifetime: options.lifetime,
        baseCut: 'local',
        following: options.following,
      })
      return { engine, descriptor }
    }

    // 2. Settled cut fork (`full-history` O(1) inherited-epoch OR `clean-fork` disclosure-scoped reconstruction)
    const forkMode = options.forkMode ?? 'full-history'
    const settledPrefix = this.replaySettledPrefix(domainName)
    const settledRecords = this.#settledHistory.get(domainName) ?? []
    const parentHeight = settledRecords.length > 0 ? settledRecords[settledRecords.length - 1]!.height : 0

    // Rebuild an isolated settled engine for the fork
    const settledEngine = new DomainFoldEngine({
      domain: spec.domain,
      label: spec.label,
      isDefaultDomain: spec.isDefaultDomain,
      topics: spec.topics,
    })
    for (const prog of this.#programs.values()) settledEngine.registerProgram(prog)
    for (const b of this.#initialBindings) {
      if (b.domain === domainName) settledEngine.bindInitial(b.topic, b.programHash, settledPrefix.topicStates[b.topic])
    }

    let cleanForkResult: CleanForkReconstructionResult | undefined
    let bootstrapDerivationHash: string
    // O(1) full-history forks reuse the parent's published checkpoint CAS root directly (zero state copy!)
    const latestParentCp = this.host ? await this.host.getLatestCheckpoint(this.logId, domainName) : null
    let sharedStateRoot = latestParentCp !== null ? latestParentCp.stateRoot : settledPrefix.stateRoot

    if (forkMode === 'clean-fork' && options.cleanForkSql !== undefined) {
      cleanForkResult = reconstructCleanForkDb({
        driver: options.cleanForkSql.driver,
        cas: options.cleanForkSql.cas,
        sourceDbRoot: options.cleanForkSql.sourceDbRoot,
        ...(options.cleanForkSql.permittedTables !== undefined
          ? { permittedTables: options.cleanForkSql.permittedTables }
          : {}),
        ...(options.cleanForkSql.permittedContentRefs !== undefined
          ? { permittedContentRefs: options.cleanForkSql.permittedContentRefs }
          : {}),
      })
      sharedStateRoot = cleanForkResult.cleanDbRoot
      bootstrapDerivationHash = computeCleanForkDerivationHash(
        options.cleanForkSql.sourceDbRoot,
        cleanForkResult.tablesReconstructed,
      )
    } else {
      const drv: DerivationRecord = {
        v: 1,
        format: 'chronolog-drv/v1',
        kind: 'fork-bootstrap',
        fnHash: bytesToHex(sha256Sync(utf8('chronolog/fork-bootstrap/v3'))),
        inputs: { parentLogId: this.logId, parentStateRoot: sharedStateRoot },
        params: { parentHeight, forkMode },
        limits: { maxFuel: 5_000_000 },
      }
      bootstrapDerivationHash = computeDerivationHash(drv)
    }

    // Inherit parent epoch keys for O(1) full-history private forks (never for clean forks!)
    const inheritedGroupKeys = new Map<string, Map<number, Uint8Array>>()
    if (forkMode === 'full-history') {
      for (const [g, byEpoch] of this.#groupKeys.entries()) {
        const copy = new Map<number, Uint8Array>()
        for (const [ep, key] of byEpoch.entries()) copy.set(ep, Uint8Array.from(key))
        inheritedGroupKeys.set(g, copy)
      }
    }
    // A full-history fork continues each inherited group at its parent's latest epoch, keeping the
    // parent's pseudonym list so members can still write hidden with the seeds they hold
    const inheritedGroupSpecs: GroupEpochSpec[] = []
    const inheritedPseudonymSeeds = new Map<string, Uint8Array>()
    for (const [group, byEpoch] of inheritedGroupKeys) {
      const epoch = Math.max(...byEpoch.keys())
      const onLog = await this.#onLogGroupEpoch(group, epoch)
      inheritedGroupSpecs.push({ ...groupEpoch(group, byEpoch.get(epoch)!, epoch), pseudonyms: [...onLog.pseudonyms].sort() })
      const seed = this.#pseudonymSeeds.get(`${group}@${epoch}`)
      if (seed !== undefined) inheritedPseudonymSeeds.set(`${group}@${epoch}`, Uint8Array.from(seed))
    }

    let childGenesis: DomainLogGenesis | undefined
    if (this.host && (options.lifetime === 'persistent' || options.lifetime === 'ephemeral')) {
      childGenesis = await createLog(this.host, {
        creator: this.identity,
        domains: [...this.#domainSpecs.values()],
        origin: {
          parentLogId: this.logId,
          parentHeight,
          bootstrapDerivationHash,
          forkMode,
          ...(forkMode === 'full-history' ? { inheritedGroups: [...inheritedGroupKeys.keys()] } : {}),
        },
        ...(inheritedGroupSpecs.length > 0 ? { initialGroups: inheritedGroupSpecs } : {}),
        // Retention follows references, not logs (§8.4): the child retains the shared root too
        retain: [sharedStateRoot, ...(cleanForkResult ? cleanForkResult.permittedClosureRoots : [])],
      })
    }

    const descriptor: ForkDescriptor = {
      scope: options.scope,
      lifetime: options.lifetime,
      baseCut: 'settled',
      parentLogId: this.logId,
      parentHeight,
      provisional: false,
      following: options.following,
      stateRoot: sharedStateRoot,
    }

    return {
      descriptor,
      engine: settledEngine,
      ...(childGenesis !== undefined ? { childLogId: childGenesis.logId, childGenesis } : {}),
      ...(forkMode === 'full-history' ? { inheritedGroupKeys, inheritedPseudonymSeeds } : {}),
      ...(cleanForkResult !== undefined ? { cleanForkResult } : {}),
    }
  }
}
