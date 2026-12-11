import {
  bytesToHex,
  compareBytes,
  equalBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import {
  decryptEpochPayload,
  encryptEpochPayload,
  epochKeyCommitment,
  generateMlKemKeyPair,
  hkdfSha256,
  hmacSha256Sync,
  KEY_BOX_SUITE_MLKEM,
  mldsa65PublicKeyFromSeedSync,
  mlkemOpenBase,
  mlkemSealBase,
  signMLDSA65Sync,
  verifyMLDSA65Sync,
} from '@chronolog/crypto'
import {
  vInt,
  vString,
} from '@chronolog/datalog'
import type { IncrementalDatalogViews, ReferenceResult, RelationDeltaListener } from '@chronolog/datalog'
import {
  CheckpointLadder,
  computeCleanForkDerivationHash,
  extractClaimAssertions,
  reconstructCleanForkDb,
  signClaimFact,
} from '@chronolog/derivations'
import type {
  CleanForkReconstructionResult,
  LadderCheckpoint,
} from '@chronolog/derivations'
import {
  computeDerivationHash,
  computeFactId,
  computeIntentId,
  computeStatementHash,
  decodeKernelCbor,
  decodeSignedFact,
  DomainFoldEngine,
  DomainSettlementTracker,
  FoldInterruptedError,
  ProgramRejectedError,
  encodeEnvelopeOuterPayload,
  encodeKernelCbor,
  verifyEnvelopeOuter,
  validateDeclaredContent,
  MAX_FACT_CONTENT,
  isEvidenceAssertionPart,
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
  ApplyBatchParams,
  ApplyBatchResult,
  AuthorityOracle,
  CommandOutcomeRecord,
  CommittedDependencyLinks,
  CrossLogLink,
  DerivationRecord,
  DomainOrderMode,
  DomainProgram,
  EncryptedFactEnvelope,
  FactAssumption,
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
  SettlementTrackerSnapshot,
  DomainSettlementStatement,
  DomainFoldState,
  DomainFoldHeads,
  SettlementStatementBody,
  SignedFact,
  FoldInterruption,
} from '@chronolog/kernel'
import type { SqliteBuiltinDriver } from '@chronolog/materializer'
import {
  buildProllyTree,
  createEmptyProllyTree,
  diffProllyTreeHashes,
  mutateProllyTree,
  proveProllyLookup,
  rangeProllyEntries,
  verifyProllyProof,
} from '@chronolog/prolly'
import type { ProllyKeyMode, ProllyProof } from '@chronolog/prolly'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, ContentAddressedStore, MemoryBytesStore, contentResourceHashes, decodeCasNode, plainCasTransferBody } from '@chronolog/records'
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import {
  applyAuthorityFact,
  AUTHORITY_DOMAIN,
  bindingProgramHash,
  type BindRegister,
  AuthorityRegisters,
  createAuthorityFact,
  evaluateAuthority,
  signHostRequest,
  signJoinAttestation,
  canonicalOrgGroups,
  validOrgGroups,
  MAX_ATTESTED_GROUPS,
  type JoinAttestation,
  verifyHostRequestSignature,
  genesisLogId,
  verifyImportCut,
  domainTipsOf,
  sequencerChainOf,
  sequencerKeyHash,
  statementInChain,
  takeoverClauseOf,
  delegationViewEntries,
  effectiveRole,
  type AuthorityRegistersRecord,
  isBindConfig,
  guestStanding,
  guestContentStanding,
  guestLimitsOf,
  canDecideDerivation,
  historyRetentionOf,
  credentialOf,
  credentialPart,
  guestNamePart,
} from './datalog-authority.js'
import {
  AUTHORITY_INDEX_FUNCTION,
  RegisterRowOrder,
  canLookupKey,
  commitAuthorityIndex,
  groupEpochLookupKey,
  registerRowAt,
  registerRowChanges,
  registerRowPath,
  registersFromRows,
  type AuthorityIndexState,
} from './authority-index.js'
import { readDelegationImport } from './delegation-import.js'
import { evaluateNotificationRules } from './notification-rules.js'
import { LogAuthorityView, authorityAllows, authorityGenesisAtEpoch, authorityViewEntries } from './log-authority-view.js'
import { bindingDerivations, declaredContent, isDeterministicSandboxCode, ModulePrograms, sealedPartContent, type ModuleProgram } from './log-programs.js'
import { LogSessionStore } from './log-session-store.js'
import type { ReducerSandbox } from '@chronolog/materializer'
import type { DerivationClaimIndex, DerivationTable, DerivationAnswer, DerivationTableOptions, DerivePolicy } from '@chronolog/materializer/derivation-table'
import { captureLogDeriveOptions } from './log-derive-options.js'
import type { LogBranchExportCasOptions, LogBranchExportedCasNode, SessionBranchEngine } from './log-branch.js'
import type * as DerivationTableModule from '@chronolog/materializer/derivation-table'

/**
 * `chronolog:derive` and the machine behind it load with the first binding that may derive: a
 * passive entry that imports this module never loads the machine bridge.
 */
type DerivationModule = typeof DerivationTableModule
let derivationModule: Promise<DerivationModule> | null = null
const loadDerivationModule = (): Promise<DerivationModule> => {
  derivationModule ??= import('@chronolog/materializer/derivation-table')
  derivationModule.catch(() => { derivationModule = null })
  return derivationModule
}
import { buildClaimPart } from '@chronolog/derivations'
import type { FactPart, UnsignedFact } from '@chronolog/kernel'
import type {
  DelegationGrant,
  DelegationViewChanges,
  SequencerChain,
  SequencerTakeover,
  SequencerTakeoverClause,
  SourceGenesis,
  AuthorityAssertion,
  AuthorityGenesis,
  AuthorityRejection,
  AuthorityRole,
  HostRequestAction,
  SignedHostRequest,
} from './datalog-authority.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { NegentropyIndex } from './negentropy-index.js'
import { fetchBoundedContent, type ContentFetchLimits } from './content-fetch.js'
export type { ContentFetchLimits } from './content-fetch.js'

// ---------------------------------------------------------------------------
// 1. Identities, PQ Lockboxes, Encryption & Notification Views
// ---------------------------------------------------------------------------

/** One settled authority fact, as `LogService.authorityListener` sees it. */
export interface AuthorityChange {
  readonly before: AuthorityRegisters
  readonly after: AuthorityRegisters
  readonly factId: string
  readonly height: number
}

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

/**
 * A principal whose keys all derive from one secret of at least 32 bytes (a keyring: a passkey's
 * PRF output, a recovery secret): `seed = HKDF-SHA256(secret, salt, info)`, then its ML-DSA-65
 * signing seed `HKDF(seed, '', info + '/ML-DSA-65')` and its 64-byte ML-KEM-768 seed
 * `HKDF(seed, '', info + '/ML-KEM-768')`. Whoever holds the secret derives the same principal;
 * another `info` or `salt` (a log id, say) gives an unrelated one. The caller zeroes `secret`.
 */
export function deriveLogPrincipal(
  secret: Uint8Array,
  info: string,
  options: { readonly salt?: Uint8Array; readonly accountId?: string } = {},
): LogPrincipalIdentity {
  if (!(secret instanceof Uint8Array) || secret.byteLength < 32) throw new Error('PRINCIPAL_SECRET_INVALID: a principal secret has at least 32 bytes')
  if (info.length === 0) throw new Error('PRINCIPAL_INFO_INVALID: name what the principal is for')
  const seed = hkdfSha256(secret, options.salt ?? new Uint8Array(0), utf8(info), 32)
  const signingSeed = hkdfSha256(seed, new Uint8Array(0), utf8(`${info}/ML-DSA-65`), 32)
  const wrapSeed = hkdfSha256(seed, new Uint8Array(0), utf8(`${info}/ML-KEM-768`), 64)
  try {
    return createLogIdentity({ signingSeed, wrapSeed, ...(options.accountId !== undefined ? { accountId: options.accountId } : {}) })
  } finally {
    seed.fill(0)
    signingSeed.fill(0)
    wrapSeed.fill(0)
  }
}

export interface BootAuthProof {
  readonly principal: Uint8Array
  readonly nonce: string
  readonly issuedAtMs: number
  readonly signature: Uint8Array
}

const BOOT_AUTH_DOMAIN = utf8('chronolog/boot-auth/v3')

/** A fold's heads at this point: the engine's live maps change as later facts commit. */
function copyFoldHeads(heads: DomainFoldHeads): DomainFoldHeads {
  return { topics: new Map(heads.topics), authors: new Map(heads.authors), known: heads.known }
}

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
    // What the sealed fact declares, in clear: the service holds it before it settles the envelope
    ...(params.fact.content !== undefined ? { content: params.fact.content } : {}),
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

/**
 * The fork family a log belongs to (REDESIGN §8.5): the root log a copy descends from, or the log
 * itself when it is no copy. A `family`-targeted command fact is valid in every log of the family.
 */
export function familyRootOf(genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): string {
  return genesis.origin?.familyRootLogId ?? genesis.origin?.parentLogId ?? genesis.logId
}

/**
 * Whether a fact's target admits it to this log: its own log, its lineage (this log or the log it
 * was copied from) or its family. Authority facts are always `log`-targeted (`authorityFactTargetOk`).
 */
function targetMatchesLog(target: FactTarget, genesis: Pick<DomainLogGenesis, 'logId' | 'origin'>): boolean {
  if (target.kind === 'log') return target.logId === genesis.logId
  if (target.kind === 'lineage') return target.logId === genesis.logId || target.logId === genesis.origin?.parentLogId
  return target.rootLogId === familyRootOf(genesis)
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
  // The service checked the envelope's declarations: the fold reads the fact's, so they are one list
  if (!equalBytes(encodeKernelCbor(fact.content ?? null), encodeKernelCbor(envelope.content ?? null))) {
    throw new Error('DECRYPTED_FACT_CONTENT_MISMATCH')
  }
  if (envelope.outerNoticeHeader !== undefined) {
    if (envelope.outerNoticeHeader.group !== envelope.label) {
      throw new Error('DECRYPTED_FACT_NOTICE_GROUP_MISMATCH')
    }
    if (envelope.outerNoticeHeader.factHash !== computeFactId(fact)) {
      throw new Error('DECRYPTED_FACT_NOTICE_HASH_MISMATCH')
    }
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
        throw new ProgramRejectedError(`quota:unknown_action:${command}`)
      }
      const rec = (input !== null && typeof input === 'object' ? input : {}) as Record<string, unknown>
      const cost = rec['cost'] === undefined ? 1 : Number(rec['cost'])
      if (!Number.isFinite(cost) || cost <= 0) {
        throw new ProgramRejectedError('quota:invalid_cost')
      }

      const actor = ctx.authorHex
      const nowMs = ctx.effectiveTimeMs
      const prev = cur.buckets[actor] ?? { tokens: capacity, lastMs: nowMs }
      const elapsedSec = Math.max(0, (nowMs - prev.lastMs) / 1000)
      const replenished = Math.min(capacity, prev.tokens + elapsedSec * refillPerSec)

      if (replenished < cost) {
        const retryAfterMs = Math.ceil(((cost - replenished) / Math.max(refillPerSec, 0.0001)) * 1000)
        throw new ProgramRejectedError(`quota:rate_limited:retryAfterMs=${retryAfterMs}`)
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
  /** The root of the fork family (`familyRootOf` of the parent); absent when the parent is the root. */
  readonly familyRootLogId?: string
  readonly parentHeight: number
  readonly bootstrapDerivationHash: string
  readonly forkMode: 'full-history' | 'clean-fork'
  readonly inheritedGroups?: readonly string[]
}

/** Where a session's change came from: its own work (writes, sync), or another session's store writes. */
export type LogChangeSource = 'local' | 'store'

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
  /** Who may hand the log to another sequencer (`createTakeover`); without one, no one can. */
  readonly takeover?: SequencerTakeoverClause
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
  /** Roles anyone may join with: none on an attested log, writer and reader on an open one, unless named. */
  readonly openRoles?: readonly AuthorityRole[]
  readonly maxAttestationSkewMs?: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
  /** Who may hand the log to another sequencer (`createTakeover`); without one, no one can. */
  readonly takeover?: SequencerTakeoverClause
  /** Key groups the creator starts, each at its first epoch (`groupEpoch`). */
  readonly initialGroups?: readonly GroupEpochSpec[]
  readonly initialLockboxes?: readonly GroupLockbox[]
  /**
   * Authority assertions the creator states in its first fact, before its group epochs: who holds
   * each key group (`group_policy`), say, so no group is ever without its policy.
   */
  readonly initialAuthority?: readonly AuthorityAssertion[]
}

export interface StoredLogEntry {
  readonly position: number
  readonly domain: string
  readonly label: FactLabel
  readonly factId: string
  /** Content-intrinsic authorTime (or 0 when hidden under Hardened Metadata). */
  readonly authorTime: number
  readonly statementHeight: number
  /**
   * The fact, public or sealed. Neither: the log withdrew it (`withdraw`) and the service dropped
   * its body; its position, id, label and author time stay, so its statement's delta still verifies.
   */
  readonly publicFact?: SignedFact
  readonly encryptedEnvelope?: EncryptedFactEnvelope
}

export interface BootRequest {
  readonly logId: string
  readonly authProof?: BootAuthProof
  readonly trustedClaimers?: ReadonlySet<string>
  readonly knownPositions?: Readonly<Record<string, number>>
  /** `false`: the reader replays from the genesis, so the answer offers no checkpoints (and its delta starts where the reader stands). */
  readonly checkpoints?: boolean
}

export interface BootResponse {
  readonly authenticated: boolean
  readonly principalHex: string | null
  readonly genesis: DomainLogGenesis
  /** The log's sequencer takeovers: with the genesis, who signs each epoch's statements. */
  readonly takeovers: readonly SequencerTakeover[]
  readonly authorityStatement: DomainSettlementStatement
  readonly authorityRoot: string
  readonly authorityClaim: SignedFact
  readonly principalProof: ProllyProof | null
  readonly domainStatements: Readonly<Record<string, DomainSettlementStatement>>
  readonly bestCheckpoints: Readonly<Record<string, LadderCheckpoint | null>>
  readonly deltaEntries: Readonly<Record<string, readonly StoredLogEntry[]>>
  /** The statements that settle each domain's `deltaEntries`. */
  readonly deltaStatements: Readonly<Record<string, readonly DomainSettlementStatement[]>>
  /** The position each domain's `deltaEntries` follow (a checkpoint's end, or the caller's known position). */
  readonly deltaAfter: Readonly<Record<string, number>>
  /** The service's clock when it answered, so a device with a wrong clock signs requests it accepts. */
  readonly nowMs: number
  readonly groupEpochs: Readonly<Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }>>
  readonly lockboxes: readonly GroupLockbox[]
  /**
   * Heavy builtins the hosting service expects this log's page to use (`chronolog:sqlite`,
   * `chronolog:machine`): the client prefetches their code at low priority (`BuiltinRuntime`).
   * A hint, never a grant: what programs may use is what their bindings say.
   */
  readonly prefetch?: readonly string[]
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
      /** Set on delivery: acknowledge it by this (`LogService.ackNotices`). */
      readonly id?: string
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
      /** Set on delivery: acknowledge it by this (`LogService.ackNotices`). */
      readonly id?: string
    }

export interface PublishedExportView {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly keyMode: ProllyKeyMode
  readonly claim: SignedFact
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
}

/**
 * A page of an `order-keyed` exported view at a cut (`LogService.readExportedView`): its entries,
 * or with `since` the entries that changed since the cut at that height (`value` null: removed).
 */
export interface ExportedViewPage extends PublishedExportView {
  /** In key order, after the page's `after` key. */
  readonly entries: readonly { readonly key: Uint8Array; readonly value: Uint8Array | null }[]
  /** The key the next page starts after (pass it as `after`, with `atHeight` this cut's height); null on the last page. */
  readonly next: Uint8Array | null
  /** The source log's sequencer takeovers, for checking who signed `statement`. */
  readonly takeovers: readonly SequencerTakeover[]
}

/** The view name a log publishes its delegation view as, unless told otherwise. */
export const DEFAULT_DELEGATION_VIEW = 'delegation'

const isGrantList = (g: readonly DelegationGrant[] | Pick<DelegationViewChanges, 'set' | 'removed'>): g is readonly DelegationGrant[] => Array.isArray(g)

/** `lockboxes` in runs of at most `maxBytes` on the wire (each run holds at least one). */
function lockboxChunks(lockboxes: readonly GroupLockbox[], maxBytes: number): GroupLockbox[][] {
  const out: GroupLockbox[][] = []
  let run: GroupLockbox[] = []
  let bytes = 0
  for (const lb of lockboxes) {
    const size = encodeLogWire(lb).length + 1
    if (run.length > 0 && bytes + size > maxBytes) {
      out.push(run)
      run = []
      bytes = 0
    }
    run.push(lb)
    bytes += size
  }
  if (run.length > 0) out.push(run)
  return out
}

/** Recipients one `lockboxPresence` request asks about at most. */
export const MAX_LOCKBOX_PRESENCE = 4096

/** How `lockboxPresence` names a recipient: the SHA-256 of its device key's hex, in hex. */
export function lockboxRecipientDigest(recipientHex: string): string {
  return bytesToHex(sha256Sync(utf8(recipientHex)))
}

/** Entries one `readExportedView` page holds at most. */
export const MAX_EXPORTED_VIEW_READ = 4096
/** Bytes of keys and values one `readExportedView` page holds at most (beyond its first entry). */
export const EXPORTED_VIEW_PAGE_BYTES = 1024 * 1024

export interface ExportedViewLookupBundle {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly claim: SignedFact
  readonly proof: ProllyProof
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
  /** The source log's sequencer takeovers, for checking who signed `statement`. */
  readonly takeovers: readonly SequencerTakeover[]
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
      readonly code: 'UNAUTHORIZED' | 'PRINCIPAL_SUSPENDED' | 'INVALID_SIGNATURE' | 'UNKNOWN_DOMAIN' | 'UNKNOWN_LOG' | 'CONTENT_UNAVAILABLE'
      readonly reason: string
    }

interface HostDomainRuntime {
  readonly spec: DomainSpec
  tracker: DomainSettlementTracker
  readonly ladder: CheckpointLadder
  nextPosition: number
  /** The domain's latest statement (`null` only while the log is opening). */
  tip: DomainSettlementStatement | null
  /** The last position whose body the retention policy considered (`#pruneHistory`); 0: none. */
  prunedThrough: number
}

/**
 * A log as the service keeps it in memory: the head records of its store (`LogStoreKeys`), loaded
 * when the log is first used. Entries, statements, lockboxes, views and notices stay in the store
 * and are read by key, so loading a log costs its state, never its history.
 */
interface HostLogState {
  readonly genesis: DomainLogGenesis
  takeovers: readonly SequencerTakeover[]
  chain: SequencerChain
  readonly domains: Map<string, HostDomainRuntime>
  /** Authority registers after the latest authority statement, and their evaluation. */
  authority: AuthorityRegisters
  authorityEval: ReferenceResult
  /** The can-index root and the service's claim for it, at the latest authority statement. */
  authorityRoot: string
  authorityClaim: SignedFact | null
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  readonly subscriptions: Map<string, NoticeSubscription>
  clockMs: number
  deleted: boolean
  /** Set while a handover export reads the log (`exportLog`): no writes until `until`. */
  frozen: { readonly anchorHash: string; readonly until: number; readonly since?: number } | null
}

/** Where a log service keeps each record in its `BytesStore`. */
const seg = (part: string): string => encodeURIComponent(part)
const pad = (n: number): string => String(n).padStart(15, '0')
/** A `submitEntries` call waiting in its domain's queue. */
interface SubmitWaiter {
  readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

/** Most entries one checkpoint's retention pass drops the bodies of (`#pruneHistory`). */
const PRUNE_BATCH_ENTRIES = 2_000

const LogStoreKeys = {
  log: (logId: string) => `log/${logId}/`,
  /** A domain's persistent Negentropy index (`NegentropyIndex`); rebuilt, never transferred. */
  negentropy: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}/n/`,
  meta: (logId: string) => `log/${logId}/meta`,
  clock: (logId: string) => `log/${logId}/clock`,
  auth: (logId: string) => `log/${logId}/auth`,
  /** One row of the authority registers (`registerRowPath`): a fact rewrites only the rows it changed. */
  authorityRow: (logId: string, path: string) => `log/${logId}/ar/${path}`,
  authorityRows: (logId: string) => `log/${logId}/ar/`,
  ingress: (logId: string) => `log/${logId}/ingress`,
  domain: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}`,
  statement: (logId: string, domain: string, height: number) => `log/${logId}/d/${seg(domain)}/s/${pad(height)}`,
  entry: (logId: string, domain: string, position: number) => `log/${logId}/d/${seg(domain)}/e/${pad(position)}`,
  factIndex: (logId: string, domain: string) => `log/${logId}/d/${seg(domain)}/f/`,
  fact: (logId: string, domain: string, factId: string) => `log/${logId}/d/${seg(domain)}/f/${factId}`,
  lockbox: (logId: string, group: string, epoch: number, recipientHex: string) =>
    `log/${logId}/lb/${seg(group)}/${pad(epoch)}/${recipientHex}`,
  recipientLockboxes: (logId: string, recipientHex: string) => `log/${logId}/lbr/${recipientHex}/`,
  recipientLockbox: (logId: string, recipientHex: string, group: string, epoch: number) =>
    `log/${logId}/lbr/${recipientHex}/${seg(group)}/${pad(epoch)}`,
  view: (logId: string, viewName: string, height: number) => `log/${logId}/xv/${seg(viewName)}/${pad(height)}`,
  latestView: (logId: string, viewName: string) => `log/${logId}/xvl/${seg(viewName)}`,
  subscriptions: (logId: string) => `log/${logId}/sub/`,
  subscription: (logId: string, subscriptionId: string) => `log/${logId}/sub/${seg(subscriptionId)}`,
  notices: (subscriberHex: string, logId: string) => `notice/${subscriberHex}/${logId}/`,
  notice: (subscriberHex: string, logId: string, seq: number) => `notice/${subscriberHex}/${logId}/${pad(seq)}`,
  nonce: (key: string) => `nonce/${seg(key)}`,
  nonceExpiry: (staleAt: number, key: string) => `nonce-expiry/${pad(staleAt)}/${seg(key)}`,
  rootHolder: (root: string, logId: string) => `retain/root/${root}/${logId}`,
  rootHolders: (root: string) => `retain/root/${root}/`,
  logRoot: (logId: string, root: string) => `retain/log/${logId}/${root}`,
  logRoots: (logId: string) => `retain/log/${logId}/`,
  /** Public content a participant put for the log (`putContent`): served to anyone who reads it. */
  content: (logId: string, hash: string) => `log/${logId}/c/${hash}`,
  /** A content root whose every node the log holds (checked once, when a fact first declares it). */
  contentComplete: (logId: string, root: string) => `log/${logId}/cc/${root}`,
  /** A log being adopted from another sequencer (`beginAdoption`), until `completeAdoption`. */
  staging: (logId: string) => `log/${logId}/staging`,
  /** A log being restored from a replica's history (`beginRestore`), until `completeRestore`. */
  restoring: (logId: string) => `log/${logId}/restoring`,
  /** Restored entries without a body (withdrawn facts'), checked against the authority at `completeRestore`. */
  restoredWithdrawn: (logId: string, factId: string) => `log/${logId}/rw/${factId}`,
  restoredWithdrawns: (logId: string) => `log/${logId}/rw/`,
  seq: 'service/seq',
} as const

interface StoredAdoption {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** Who began it (`adopt_log` requests): a principal of the takeover clause, or this service. */
  readonly driverHex?: string
}

/** The step of a handover an `adopt_log` request authorizes (so one step's request cannot run another). */
export type AdoptionStep = 'begin' | 'records' | 'cas' | 'complete' | 'abort'

interface StoredRestore {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /**
   * The authority evaluation the latest staged authority root was built from: the genesis epoch and
   * the time it was evaluated at (an empty authority height commits the root of the evaluation the
   * service held then, which a restart takes at its tip's time).
   */
  readonly evalEpoch: number
  readonly evalTimeMs: number
}

/** The step of a restore a `restore_log` request authorizes (so one step's request cannot run another). */
export type RestoreStep = 'begin' | 'records' | 'complete' | 'abort'

/**
 * How far a restore has staged each domain (the authority's under `authority`): the height of its
 * last staged statement (-1 before any) and the last position that statement settled.
 */
export type RestoreProgress = Readonly<Record<string, { readonly height: number; readonly to: number }>>

/**
 * One page of a domain's history for `LogService.restoreRecords`: consecutive statements going on
 * from the staged ones, and every entry they settle, exactly as `pullAfter` served them.
 */
export interface RestorePage {
  readonly domain: string
  readonly statements: readonly DomainSettlementStatement[]
  readonly entries: readonly StoredLogEntry[]
}

/** Statements one restore page carries at most. */
export const RESTORE_PAGE_STATEMENTS = 1024
/** Entries one restore page carries at most (a page also stays within `LOG_BATCH_BYTES` plus a statement). */
export const RESTORE_PAGE_ENTRIES = 1024

/** The parts of a log's store a successor adopts (`LogService.adoptLog`); keys are relative to the log. */
const TRANSFERRED_RECORDS = /^(?:auth|ar\/(?:[vg]\/[^/]+|e\/[^/]+\/[0-9]+|[ms]\/[^/]+\/[^/]+)|clock|ingress|d\/[^/]+(?:\/(?:s|e|f)\/[^/]+)?|lb\/[^/]+\/[0-9]+\/[0-9a-f]+|lbr\/[0-9a-f]+\/[^/]+\/[0-9]+|xv\/[^/]+\/[0-9]+|xvl\/[^/]+|sub\/[^/]+)$/u

/**
 * One page of a log being handed to a successor (`LogService.exportLog`). Every page names the
 * same anchor: the first page freezes the log there, so the pages together are the log as of it.
 */
export interface LogExportPage {
  readonly genesis: DomainLogGenesis
  /** Takeovers the log has been through so far. */
  readonly takeovers: readonly SequencerTakeover[]
  /** The outgoing sequencer's latest authority statement, which a new takeover goes on from. */
  readonly anchor: DomainSettlementStatement
  /** Each domain's latest statement, which a new takeover names (`context.domainTips`). */
  readonly domainTips: Readonly<Record<string, { readonly height: number; readonly statementHash: string }>>
  /** Roots the log retains: the successor fetches the CAS nodes under them (`exportCasNodes`). */
  readonly roots: readonly string[]
  /** This page's records, keyed relative to the log, in key order. */
  readonly records: readonly BytesStoreEntry[]
  /** The key to ask for the next page after, or `null` on the last page. */
  readonly next: string | null
  /** On the last page: notices queued for subscribers and not yet delivered, oldest first. */
  readonly notices: readonly { readonly subscriberHex: string; readonly notice: DeliveredNotice }[]
}

/** A CAS node in transit between services. */
export interface TransferredCasNode {
  readonly hash: string
  readonly encoded: Uint8Array
  readonly partition: 'public' | 'private'
}

/** How long a handover export keeps a log frozen after its latest page. */
export const HANDOVER_FREEZE_MS = 10 * 60_000
/** The longest one handover keeps a log frozen, however many pages it reads: writes resume then. */
export const HANDOVER_MAX_FREEZE_MS = 60 * 60_000
/** Record bytes in one export page and node bytes in one CAS batch: well within one request body. */
export const HANDOVER_PAGE_BYTES = 1024 * 1024

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()
const encodeRecord = (value: unknown): Uint8Array => textEncoder.encode(encodeLogWire(value))
const decodeRecord = <T>(bytes: Uint8Array): T => decodeLogWire(textDecoder.decode(bytes)) as T

interface StoredDomainHead {
  readonly nextPosition: number
  readonly tip: DomainSettlementStatement | null
  readonly tracker: SettlementTrackerSnapshot
  readonly ladder: readonly LadderCheckpoint[]
  readonly prunedThrough?: number
}

/** The authority's committed root and claim; its registers are stored row by row (`LogStoreKeys.authorityRow`). */
interface StoredAuthority {
  readonly root: string
  readonly claim: SignedFact | null
}

/** A stored register row (`RegisterRowOrder`): its value, and its place among its field's keys. */
interface StoredRegisterRecord {
  readonly o?: number
  readonly v: unknown
}

/** Registers as a service stored them, with the order their rows keep. */
interface StoredRegisters {
  readonly registers: AuthorityRegisters
  readonly order: RegisterRowOrder
}

interface StoredLogMeta {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  readonly deleted: boolean
  readonly frozen?: { readonly anchorHash: string; readonly until: number; readonly since?: number } | null
}

/** The ingress rate window when a log names none. */
export const DEFAULT_INGRESS_WINDOW_MS = 60_000

/** Most roots a fork may retain when it opens. */
export const MAX_FORK_RETAINED_ROOTS = 1024

/** How far a signed service request's `issuedAtMs` may be from the service clock. */
export const REQUEST_FRESHNESS_MS = 5 * 60_000
/** Entries one `pullAfter` page carries at most: a reader pages through a long domain. */
export const PULL_PAGE_ENTRIES = 1024
/** Entries per domain a boot carries at most; the session pulls the rest page by page. */
export const BOOT_DELTA_ENTRIES = 256
/** Statements settling no entry (exports, link-lag authority heights) a page carries for its chain at most. */
const PAGE_CHAIN_STATEMENTS = 256
/** Facts one `submitEntries` call sequences at most, under one statement. */
export const SUBMIT_BATCH_ENTRIES = 256
/**
 * Wire bytes a session puts in one `submitEntries` call (half a hosted service's request body
 * limit), and a page of entries carries before it finishes its last statement (so a page is at
 * most twice this, plus one entry).
 */
export const LOG_BATCH_BYTES = 2 * 1024 * 1024
/** True when a caller's options or request body list `deflate-raw` among the node encodings it reads. */
function acceptsDeflate(options: unknown): boolean {
  const encodings = options !== null && typeof options === 'object' ? (options as { encodings?: unknown }).encodings : undefined
  return Array.isArray(encodings) && encodings.includes('deflate-raw')
}

/** Target for a multi-node upload or download. A single larger CAS node travels alone. */
export const LOG_SERVICE_CONTENT_BATCH_BYTES = 2 * 1024 * 1024
/**
 * Most plain (inflated) bytes in one `putContent` call or `getContent` answer whose node bodies
 * are compressed: `LOG_SERVICE_CONTENT_BATCH_BYTES` bounds the bytes sent, this the bytes they
 * stand for, so a batch of compressed 4 KiB pages carries up to 4096 of them.
 */
export const LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES = 8 * LOG_SERVICE_CONTENT_BATCH_BYTES

/** A fact admitted to a batch, waiting for its position and the batch's statement. */
interface PendingEntry {
  readonly pendingIndex: number
  readonly factId: string
  readonly label: FactLabel
  readonly authorTime: number
  readonly senderHex: string
  readonly outerNoticeHeader: OuterNoticeHeader | undefined
  readonly publicFact?: SignedFact
  readonly encryptedEnvelope?: EncryptedFactEnvelope
}

/**
 * The id a stored entry is sequenced under, derived from its content: a public fact's own id; an
 * envelope's notice header fact hash (checked against the fact once decrypted), else the hash of
 * the envelope. A reader takes no id from the service.
 */
function entryFactId(e: Pick<StoredLogEntry, 'publicFact' | 'encryptedEnvelope'>): string | null {
  if (e.publicFact !== undefined) return computeFactId(e.publicFact)
  const env = e.encryptedEnvelope
  if (env === undefined) return null
  return env.outerNoticeHeader !== undefined ? env.outerNoticeHeader.factHash : bytesToHex(sha256Sync(encodeKernelCbor(env)))
}

/**
 * Why an entry of a settled statement is not one the service could have sequenced at `position`
 * (`null` when it is): its domain, label and id must be those its content gives, a public fact
 * must verify and a named-author envelope must carry its author's signature, as when it was first
 * submitted. A hidden-author envelope's pseudonym is checked against the authority by whoever holds it.
 */
function historyEntryProblem(genesis: DomainLogGenesis, spec: DomainSpec, e: StoredLogEntry, position: number): string | null {
  if (e.position !== position) return 'position'
  if (e.domain !== spec.domain || e.label !== spec.label) return 'domain'
  if (e.publicFact !== undefined && e.encryptedEnvelope !== undefined) return 'body'
  // A withdrawn fact's entry, its body dropped: whoever takes it checks the log withdrew it
  if (e.publicFact === undefined && e.encryptedEnvelope === undefined) return spec.domain === AUTHORITY_DOMAIN ? 'body' : null
  if (e.factId !== entryFactId(e)) return 'fact_id'
  if (e.publicFact !== undefined) {
    const f = e.publicFact
    if (f.label !== spec.label || !targetMatchesLog(f.target, genesis) || !verifySignedFact(f)) return 'fact'
    if (e.authorTime !== (f.authorTime ?? 0)) return 'author_time'
  } else {
    const env = e.encryptedEnvelope!
    if (env.label !== spec.label || !targetMatchesLog(env.target, genesis)) return 'envelope'
    if (e.authorTime !== (env.authorTime ?? 0)) return 'author_time'
    if (env.author !== null && !verifyEnvelopeOuter(env).ok) return 'envelope_signature'
  }
  return null
}

/** Where a domain's chain stands before a statement: its height, hash and last settled position. */
interface HistoryChainPlace {
  readonly height: number
  readonly hash: string | null
  readonly to: number
}

/** The place before a domain's height-0 statement. */
const HISTORY_CHAIN_START: HistoryChainPlace = { height: -1, hash: null, to: 0 }

/** What is wrong with a settled statement and its entries (`checkHistoryStatement`). */
type HistoryStatementProblem =
  | { readonly problem: 'out_of_order' | 'unsigned' | 'predecessor' | 'positions' | 'entries' | 'delta' | 'link' }
  | { readonly problem: 'entry'; readonly position: number; readonly why: string }

/**
 * Check one statement of a domain's chain with the entries it settles, as the service sequenced
 * them: of this log and domain, signed in the sequencer chain, naming the statement before it
 * (`prev`, `HISTORY_CHAIN_START` before height 0) and settling the positions that follow on from
 * it, or none; each entry valid (`historyEntryProblem`) and together committing to its delta root
 * (an exported view's statement commits its view root instead). An authority statement links its
 * own predecessor. Without `prev` (a statement checked on its own) only what the statement itself
 * shows is checked: the entries given then decide whether it settles any. `entries` are the
 * statement's, in position order. Gives the delta root it rebuilt in `cas` (`null`: a view root).
 */
async function checkHistoryStatement(params: {
  readonly genesis: DomainLogGenesis
  readonly chain: SequencerChain
  readonly spec: DomainSpec
  readonly prev: HistoryChainPlace | null
  readonly statement: DomainSettlementStatement
  readonly entries: readonly StoredLogEntry[]
  readonly cas: ContentAddressedStore
}): Promise<HistoryStatementProblem | { readonly delta: string | null }> {
  const { genesis, chain, spec, prev, statement: st, entries, cas } = params
  const domain = spec.domain
  const isAuthority = domain === AUTHORITY_DOMAIN
  if (st.log !== genesis.logId || st.domain !== domain || !Number.isSafeInteger(st.height) || st.height < 0) return { problem: 'out_of_order' }
  if (prev !== null && st.height !== prev.height + 1) return { problem: 'out_of_order' }
  if (!statementInChain(chain, st)) return { problem: 'unsigned' }
  if (prev !== null ? st.predecessor !== prev.hash : (st.height === 0) !== (st.predecessor === null)) return { problem: 'predecessor' }
  let carries: boolean
  if (prev !== null) {
    carries = st.from === prev.to + 1 && st.to >= st.from
    if (!carries && !(st.from === prev.to && st.to === prev.to)) return { problem: 'positions' }
  } else {
    carries = entries.length > 0
    if (!carries && st.from !== st.to) return { problem: 'entries' }
  }
  if (entries.length !== (carries ? st.to - st.from + 1 : 0)) return { problem: 'entries' }
  for (const [i, e] of entries.entries()) {
    if (e.statementHeight !== st.height) return { problem: 'entries' }
    const why = historyEntryProblem(genesis, spec, e, st.from + i)
    if (why !== null) return { problem: 'entry', position: e.position, why }
  }
  // The delta root: rebuilt from the entries; an exported view's statement commits the view root instead
  let delta: string | null
  const views: readonly { readonly height: number; readonly viewRoot: string }[] = Object.values(st.links?.localViews ?? {})
  if (carries) {
    delta = await buildProllyTree(cas, entries.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    if (delta !== st.delta) return { problem: 'delta' }
  } else if (!isAuthority && views.length > 0) {
    if (!views.some(v => v.viewRoot === st.delta && v.height === st.height)) return { problem: 'delta' }
    delta = null
  } else {
    delta = await buildProllyTree(cas, [], { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    if (delta !== st.delta) return { problem: 'delta' }
  }
  // The authority's statement links its own predecessor
  if (isAuthority && (st.links.authorityHeight !== Math.max(0, st.height - 1) || st.links.authorityStatementHash !== (st.predecessor ?? genesis.logId))) {
    return { problem: 'link' }
  }
  return { delta }
}

/** An entry's leaf in its statement's delta tree: anyone holding the entries recomputes the root. */
function deltaEntryOf(e: Pick<StoredLogEntry, 'position' | 'factId' | 'label' | 'authorTime'>): { key: Uint8Array; value: Uint8Array } {
  return { key: utf8(e.factId), value: encodeKernelCbor({ position: e.position, factId: e.factId, label: e.label, authorTime: e.authorTime }) }
}

/** One epoch of a key group as its `group_epoch` fact names it: public values derived from the epoch key. */
export interface GroupEpochSpec {
  readonly group: string
  readonly epoch: number
  readonly keyCommitment: string
  /** Sorted pseudonym hashes (`pseudonymHash`) of the epoch's hidden senders. */
  readonly pseudonyms: readonly string[]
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
  bundle: {
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    readonly proof: ProllyProof
    readonly takeovers?: readonly SequencerTakeover[]
  },
): { readonly keyCommitment: string; readonly pseudonyms: readonly string[] } {
  const { authorityStatement, authorityRoot, proof } = bundle
  if (!verifyAuthorityBinding(genesis, authorityStatement, authorityRoot, bundle.takeovers)) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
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
 * domain, signed by the sequencer of its epoch: the genesis sequencer, or one its `takeovers` hand
 * the log to. A thin client checks this before trusting any proof against the root.
 */
export function verifyAuthorityBinding(
  genesis: DomainLogGenesis,
  statement: DomainSettlementStatement,
  authorityRoot: string,
  takeovers: readonly SequencerTakeover[] = [],
): boolean {
  if (computeGenesisLogId(genesis) !== genesis.logId) return false
  if (statement.log !== genesis.logId || statement.domain !== AUTHORITY_DOMAIN) return false
  if (statement.context?.['authorityRoot'] !== authorityRoot) return false
  try {
    return statementInChain(sequencerChainOf(genesis, takeovers, { nowMs: Date.now() }), statement)
  } catch {
    return false
  }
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

/**
 * The format of a checkpoint bundle's header (`LogSession.exportCheckpoint`) and of the base a
 * device stores from it. A bundle or stored base of any other format is unreadable: a reader
 * refuses the bundle, and a device drops the base and folds the domain again from the start.
 */
export const LOG_CHECKPOINT_FORMAT = 'chronolog-checkpoint/v2'

/**
 * What a checkpoint states: a domain's settled fold at one of its statements, with the authority
 * registers at the height that statement links, and the content nodes the state references.
 */
export interface LogCheckpointHeader {
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly logId: string
  readonly domain: string
  /** The domain statement the state stands at, its last position and its hash. */
  readonly height: number
  readonly position: number
  readonly statementHash: string
  readonly authority: { readonly height: number; readonly registers: AuthorityRegistersRecord }
  readonly state: DomainFoldState
  /** Hashes of the content nodes the bundle carries (the state's `cas:` references and their links). */
  readonly nodes: readonly string[]
  /**
   * How many facts the log had withdrawn (`withdraw`) when this state was folded without them: a
   * reader whose log withdrew more since takes a later checkpoint. Absent: none.
   */
  readonly withdrawn?: number
}

/** A checkpoint ready to publish: the header, its root (what a claim signs) and the content it names. */
export interface LogCheckpointBundle {
  readonly header: LogCheckpointHeader
  readonly stateRoot: string
  readonly nodes: readonly TransferredCasNode[]
}

/** Where a domain's settled fold starts when it booted from a checkpoint. */
export interface LogCheckpointBase {
  /** The checkpoint's format (`LOG_CHECKPOINT_FORMAT`). */
  readonly format: typeof LOG_CHECKPOINT_FORMAT
  readonly height: number
  readonly position: number
  readonly authorityHeight: number
  readonly state: DomainFoldState
  /** The header's `withdrawn`: how many withdrawn facts the state leaves out. */
  readonly withdrawn?: number
}

/**
 * A checkpoint header's encoding: the log service's wire JSON, which keeps the registers' maps
 * and sets as the service stores them. The root is the hash of exactly these bytes.
 */
export function encodeCheckpointHeader(header: LogCheckpointHeader): string {
  return encodeLogWire(header)
}

/** The root a checkpoint claim signs: the hash of its encoded header (which names its content by hash). */
export function checkpointStateRoot(header: LogCheckpointHeader | string): string {
  return bytesToHex(sha256Sync(utf8(typeof header === 'string' ? header : encodeCheckpointHeader(header))))
}

/** A checkpoint bundle's bytes (what is stored as content and fetched by readers). */
export function encodeCheckpointBundle(bundle: LogCheckpointBundle): Uint8Array {
  return encodeKernelCbor({ header: encodeCheckpointHeader(bundle.header), nodes: bundle.nodes })
}

/** A checkpoint bundle's header (as sent, and decoded) and content nodes. */
export function decodeCheckpointBundle(bytes: Uint8Array): { readonly headerText: string; readonly header: LogCheckpointHeader; readonly nodes: readonly TransferredCasNode[] } {
  const decoded = decodeKernelCbor(bytes) as { header?: unknown; nodes?: unknown }
  if (typeof decoded?.header !== 'string' || !Array.isArray(decoded.nodes)) throw new Error('CHECKPOINT_BUNDLE_MALFORMED')
  return { headerText: decoded.header, header: decodeLogWire(decoded.header) as LogCheckpointHeader, nodes: decoded.nodes as TransferredCasNode[] }
}

/** Sign a checkpoint claim for a domain statement as a single-signed `SignedFact` (`publishCheckpoint`). */
export function signCheckpointClaim(params: {
  readonly logId: string
  readonly domain: string
  readonly statement: DomainSettlementStatement
  readonly stateRoot: string
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
}): SignedFact {
  const derivationHash = computeDerivationHash(checkpointDerivation(params.logId, params.domain, params.statement))
  return signClaimFact({
    target: { kind: 'log', logId: params.logId },
    label: 'public',
    authorPublicKey: params.signer.publicKey,
    signingSeed: params.signer.signingSeed,
    claim: {
      kind: 'checkpoint',
      derivationHash,
      outputRoot: params.stateRoot,
      height: params.statement.height,
    },
  })
}

function foreignImportLinks(log: HostLogState): Record<string, ForeignImportCutRef> {
  const out: Record<string, ForeignImportCutRef> = {}
  for (const [alias, imp] of log.authority.imports) {
    out[alias] = { height: imp.height, statementHash: imp.statementHash, root: imp.root }
  }
  return out
}

/**
 * The authority rules' view of a log. A sequencer the log trusts to attest sign-ins hands that role
 * to its successor at a takeover: the new sequencer attests, and the replaced one (which may have
 * been replaced for being compromised) no longer does.
 */
function authorityGenesisOf(genesis: DomainLogGenesis, chain?: SequencerChain): AuthorityGenesis {
  const issuers = new Set(genesis.trustedIssuers)
  for (let epoch = 1; chain !== undefined && epoch < chain.epoch; epoch++) {
    const outgoing = chain.sequencers.get(epoch)
    const successor = chain.sequencers.get(epoch + 1)
    if (outgoing !== undefined && successor !== undefined && issuers.delete(outgoing)) issuers.add(successor)
  }
  return {
    logId: genesis.logId,
    creatorPublicKeyHex: genesis.creatorPublicKeyHex,
    ...(genesis.creatorAccountId !== undefined ? { creatorAccountId: genesis.creatorAccountId } : {}),
    admissionPreset: genesis.admissionPreset,
    trustedIssuers: [...issuers],
    defaultSelfAdmitRole: genesis.defaultSelfAdmitRole,
    openRoles: genesis.openRoles,
    maxAttestationSkewMs: genesis.maxAttestationSkewMs,
  }
}

function makeContractId(logId: string, domain: string): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/contract/v3:${logId}:${domain}`)))
}

function makeSequencerContract(
  logId: string,
  domain: string,
  sequencerHex: string,
  order: DomainOrderMode,
  watermarkLagMs = 0,
  epoch = 1,
  clause: SequencerTakeoverClause | null = null,
): SettlementContract {
  return {
    contractId: makeContractId(logId, domain),
    domain,
    epoch,
    kind: 'sequencer',
    committee: new Set([sequencerHex]),
    threshold: 1,
    order,
    authorityMode: 'linked',
    maxLinkLagMs: 600_000,
    watermarkLagMs,
    closedEnvironment: false,
    faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
    ...(clause !== null
      ? {
          takeoverClause: {
            governedSigners: new Set(clause.governedSigners),
            governedThreshold: clause.governedThreshold,
            ...(clause.timedStandbys !== undefined ? { timedStandbys: new Set(clause.timedStandbys) } : {}),
            ...(clause.timedDelayMs !== undefined ? { timedDelayMs: clause.timedDelayMs } : {}),
            protectCertifiedPrefix: false,
          },
        }
      : {}),
  }
}

const AUTHORITY_SPEC: DomainSpec = {
  domain: AUTHORITY_DOMAIN,
  label: 'public',
  isDefaultDomain: true,
  topics: ['authority'],
  order: 'arrival',
}

/**
 * The log service: sequences signed facts, settles them in signed statements, keeps lockboxes,
 * views and notices, and answers thin clients with proofs. It takes only public data and callers'
 * signed facts and requests, and keeps everything in its `BytesStore`: each call runs alone and
 * commits its writes at once, and a service opened over the same store (a Durable Object woken
 * from storage, a restarted process) goes on where the last one stopped, loading each log's head
 * records when the log is first used.
 */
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

  /** Logs loaded from the store, by id. */
  readonly #logs = new Map<string, HostLogState>()
  /** Per log being exported: the CAS nodes a successor may be sent (its roots, and links of nodes sent). */
  readonly #exportableNodes = new Map<string, Set<string>>()
  /** Logs whose exportable set holds the whole closure of their roots. */
  readonly #exportableComplete = new Set<string>()
  /** The writes of the call in progress, committed together when it returns. */
  #tx: Map<string, Uint8Array | null> | null = null
  #queue: Promise<unknown> = Promise.resolve()
  #seq: number | null = null

  /** Wall clock that signed requests are checked against (not a log's logical clock). */
  readonly #now: () => number
  readonly #batchWindowMs: number
  /** Submits waiting to share a statement, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()
  /** When each log and domain last settled a statement from submits (wall clock). */
  readonly #lastBatchAt = new Map<string, number>()
  readonly #suspendedAccount: ((logId: string, accountId: string) => boolean) | null
  readonly #prefetch: ((logId: string) => readonly string[] | undefined) | null

  constructor(options?: {
    readonly identity?: LogPrincipalIdentity
    readonly store?: BytesStore
    readonly now?: () => number
    /**
     * Accounts this service no longer serves on a log (say, an agent whose grant was revoked):
     * requests signed by their devices and writes they author are refused at once
     * (`PRINCIPAL_SUSPENDED`), before an administrator removes them on the log itself.
     */
    readonly suspendedAccount?: (logId: string, accountId: string) => boolean
    /**
     * Statements per domain at most one per this many milliseconds under load (0, the default:
     * none held back). A write after a quiet spell is settled at once; writes arriving within the
     * window of the last statement wait for it to pass and share the next statement, so a busy
     * log costs the service one statement and one signature a window, not one a write.
     */
    readonly batchWindowMs?: number
    /**
     * The heavy builtins a log's page uses, as the hosting service knows it (a SQL page, a VM page):
     * sent in the boot answer (`BootResponse.prefetch`) so clients start loading them with the boot.
     */
    readonly prefetch?: (logId: string) => readonly string[] | undefined
  }) {
    this.#now = options?.now ?? Date.now
    this.#prefetch = options?.prefetch ?? null
    this.#batchWindowMs = Math.max(0, Math.min(10_000, Math.floor(options?.batchWindowMs ?? 0)))
    this.#suspendedAccount = options?.suspendedAccount ?? null
    this.identity = options?.identity ?? createLogIdentity({ accountId: 'log-service' })
    this.store = options?.store ?? new MemoryBytesStore()
    this.cas = new ContentAddressedStore({ store: this.store })
  }

  // --- Store and calls ---

  /**
   * Run one call alone and commit its writes together. A call that throws writes nothing, and the
   * logs it touched are loaded again from the store.
   */
  /** Logs the current run read or changed. */
  readonly #touched = new Set<string>()
  /** Guests' writes in the current window, by log (`#countGuestWrite`). */
  readonly #guestWindows = new Map<string, { bucket: number; windowMs: number; counts: Map<string, number> }>()

  #run<T>(fn: () => Promise<T> | T): Promise<T> {
    const next = this.#queue.then(async () => {
      this.#tx = new Map()
      try {
        const out = await fn()
        const tx = this.#tx
        this.#tx = null
        await this.#commit(tx)
        this.#noticeAppended()
        return out
      } catch (err) {
        // What this run changed in memory is not stored: drop the logs it read, so they load
        // again from the store. Every other log stays cached.
        this.#tx = null
        for (const logId of this.#touched) this.#logs.delete(logId)
        this.#seq = null
        this.#appended.clear()
        throw err
      } finally {
        this.#touched.clear()
      }
    })
    this.#queue = next.catch(() => undefined)
    return next
  }

  async #commit(tx: Map<string, Uint8Array | null>): Promise<void> {
    if (tx.size === 0) return
    const puts: BytesStoreEntry[] = []
    const dels: string[] = []
    for (const [key, value] of tx) {
      if (value === null) dels.push(key)
      else puts.push({ key, value })
    }
    if (puts.length > 0 && dels.length > 0 && this.store.conditionalBatch && tx.size <= BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      // Single-transaction atomic commit across mixed puts and deletes (e.g. deliverNotices, nonce GC)
      const sentinelKey = '__log_service_tx_sentinel__'
      const expected = await this.store.get(sentinelKey)
      const changes = [...tx.entries()].map(([key, value]) => ({ key, value }))
      const committed = await this.store.conditionalBatch({ key: sentinelKey, expected }, changes)
      if (!committed) throw new Error('LOG_SERVICE_TX_CONFLICT')
      return
    }
    // A call larger than one store batch (deleting or restoring a log) goes in batches, puts before
    // deletes: a log is marked deleted before its records go, and new records land before old ones leave
    for (let i = 0; i < puts.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = puts.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (this.store.putMany) await this.store.putMany(chunk)
      else for (const e of chunk) await this.store.put(e.key, e.value)
    }
    for (let i = 0; i < dels.length; i += BYTES_STORE_CONDITIONAL_BATCH_LIMIT) {
      const chunk = dels.slice(i, i + BYTES_STORE_CONDITIONAL_BATCH_LIMIT)
      if (this.store.deleteMany) await this.store.deleteMany(chunk)
      else if (this.store.delete) for (const k of chunk) await this.store.delete(k)
    }
  }

  #tx_(): Map<string, Uint8Array | null> {
    if (this.#tx === null) throw new Error('LOG_SERVICE_NO_CALL: a write outside a service call')
    return this.#tx
  }

  #put(key: string, value: unknown): void {
    this.#tx_().set(key, encodeRecord(value))
  }

  #del(key: string): void {
    this.#tx_().set(key, null)
  }

  async #getBytes(key: string): Promise<Uint8Array | null> {
    const pending = this.#tx?.get(key)
    if (pending !== undefined) return pending
    return this.store.get(key)
  }

  async #get<T>(key: string): Promise<T | null> {
    const bytes = await this.#getBytes(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }

  async #getMany<T>(keys: readonly string[]): Promise<(T | null)[]> {
    const fromStore = keys.filter(k => !this.#tx?.has(k))
    const stored = fromStore.length === 0
      ? []
      : this.store.getMany
        ? await this.store.getMany(fromStore)
        : await Promise.all(fromStore.map(k => this.store.get(k)))
    const byKey = new Map(fromStore.map((k, i) => [k, stored[i] ?? null]))
    return keys.map(k => {
      const bytes = this.#tx?.has(k) ? this.#tx.get(k)! : byKey.get(k)!
      return bytes === null ? null : decodeRecord<T>(bytes)
    })
  }

  /** The records under `prefix`, in key order, with the call's own writes applied. */
  async #scan(prefix: string): Promise<BytesStoreEntry[]> {
    const out = new Map<string, Uint8Array>()
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const e of this.store.iteratePrefix(prefix)) out.set(e.key, e.value)
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, value]) => ({ key, value }))
  }

  async #nextSeq(): Promise<number> {
    if (this.#seq === null) this.#seq = (await this.#get<number>(LogStoreKeys.seq)) ?? 0
    this.#seq += 1
    this.#put(LogStoreKeys.seq, this.#seq)
    return this.#seq
  }

  #saveMeta(log: HostLogState): void {
    const meta: StoredLogMeta = { genesis: log.genesis, takeovers: log.takeovers, deleted: log.deleted, frozen: log.frozen }
    this.#put(LogStoreKeys.meta(log.genesis.logId), meta)
  }

  #saveAuthority(log: HostLogState): void {
    const auth: StoredAuthority = { root: log.authorityRoot, claim: log.authorityClaim }
    this.#put(LogStoreKeys.auth(log.genesis.logId), auth)
    this.#storedRegisters.set(log, this.#putRegisterRows(log.genesis.logId, this.#storedRegisters.get(log) ?? null, log.authority))
  }

  /** Registers each cached log's store rows hold (a log stored before this call writes only rows that changed). */
  readonly #storedRegisters = new WeakMap<HostLogState, StoredRegisters>()
  /** The authority index each cached log's root was built from, to build the next root from. */
  readonly #authorityIndexes = new WeakMap<HostLogState, AuthorityIndexState>()

  /** Store the register rows `registers` changed since `stored` (null: every row). */
  #putRegisterRows(logId: string, stored: StoredRegisters | null, registers: AuthorityRegisters): StoredRegisters {
    const order = stored?.order ?? new RegisterRowOrder()
    for (const { row, ordinal } of order.place(registers, registerRowChanges(stored?.registers ?? null, registers))) {
      const key = LogStoreKeys.authorityRow(logId, registerRowPath(row))
      if (row.value === undefined) this.#del(key)
      else this.#put(key, (ordinal === undefined ? { v: row.value } : { o: ordinal, v: row.value }) satisfies StoredRegisterRecord)
    }
    return { registers, order }
  }

  /** The registers a log's store rows hold. */
  async #readRegisterRows(logId: string): Promise<StoredRegisters> {
    const prefix = LogStoreKeys.authorityRows(logId)
    const rows = (await this.#scan(prefix)).map(e => {
      const rec = decodeRecord<StoredRegisterRecord>(e.value)
      return { row: registerRowAt(e.key.slice(prefix.length), rec.v), ...(rec.o !== undefined ? { ordinal: rec.o } : {}) }
    })
    return { registers: registersFromRows(rows), order: RegisterRowOrder.of(rows) }
  }

  #saveDomain(log: HostLogState, name: string): void {
    const dom = log.domains.get(name)!
    const head: StoredDomainHead = {
      nextPosition: dom.nextPosition,
      tip: dom.tip,
      tracker: dom.tracker.snapshot(),
      ladder: dom.ladder.list(),
      ...(dom.prunedThrough > 0 ? { prunedThrough: dom.prunedThrough } : {}),
    }
    this.#put(LogStoreKeys.domain(log.genesis.logId, name), head)
  }

  /** Settle `stmt` as the domain's next statement: the tracker checks it, the store keeps it. */
  #appendStatement(log: HostLogState, name: string, stmt: DomainSettlementStatement, options?: Parameters<DomainSettlementTracker['applyStatement']>[1]): void {
    const dom = log.domains.get(name)!
    const step = dom.tracker.applyStatement(stmt, options)
    if (step.status !== 'accepted') {
      throw new Error(`STATEMENT_FAILED:${name}:${step.status}${'reason' in step ? `:${step.reason}` : ''}`)
    }
    dom.tip = stmt
    this.#put(LogStoreKeys.statement(log.genesis.logId, name, stmt.height), stmt)
    this.#saveDomain(log, name)
    this.#appended.add(log.genesis.logId)
  }

  /** Logs a statement settled in during the current run: their listeners hear of it once it commits. */
  readonly #appended = new Set<string>()

  /**
   * Tell a host's pushed listeners (`signalListener`) that these logs settled new facts (or hold
   * new key lockboxes): a `$log`
   * signal from the service, which no participant can send (their topics start with a letter or
   * digit). It is not kept in the ring, so it never displaces participants' signals; a listener
   * that misses one syncs when its stream reconnects. It carries the log's settlement mark
   * (`logSettlementMark`): the ring's cursor does not move for it, so a public pull names the mark
   * to get a page made after the notice from a cache in front of the service.
   */
  #noticeAppended(): void {
    if (this.#appended.size === 0) return
    const logs = [...this.#appended]
    this.#appended.clear()
    if (this.signalListener === null) return
    for (const logId of logs) {
      const ring = this.#ring(logId)
      const log = this.#logs.get(logId)
      const payload = log === undefined ? null : { mark: logSettlementMark(log) }
      try {
        this.signalListener(logId, { seq: ring.seq, from: this.identity.publicKeyHex, to: null, topic: LOG_CHANGED_SIGNAL, payload, sentAtMs: this.#now() })
      } catch {
        // A host's push failure is its own
      }
    }
  }

  #sign(body: SettlementStatementBody): DomainSettlementStatement {
    return { ...body, signatures: [signStatement(body, this.identity.publicKey, this.identity.signingSeed)] }
  }

  /** A log, loaded from the store on first use. */
  async #getLog(logId: string): Promise<HostLogState> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (log === null || log.deleted) throw new Error(`LOG_NOT_FOUND:${logId}`)
    return log
  }

  async #load(logId: string): Promise<HostLogState | null> {
    const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
    // A deleted log keeps only its meta record: it is not found until restored (`beginRestore`)
    if (meta === null || meta.deleted) return null
    const [auth, clockMs, ingress] = await Promise.all([
      this.#get<StoredAuthority>(LogStoreKeys.auth(logId)),
      this.#get<number>(LogStoreKeys.clock(logId)),
      this.#get<HostLogState['ingressEvents']>(LogStoreKeys.ingress(logId)),
    ])
    if (auth === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}`)
    const stored = await this.#readRegisterRows(logId)
    const genesis = meta.genesis
    const domains = new Map<string, HostDomainRuntime>()
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, spec.domain))
      if (head === null) throw new Error(`LOG_STORE_INCOMPLETE:${logId}:${spec.domain}`)
      const ladder = new CheckpointLadder()
      for (const cp of head.ladder) ladder.add(cp)
      domains.set(spec.domain, {
        spec,
        tracker: DomainSettlementTracker.restore(head.tracker),
        ladder,
        nextPosition: head.nextPosition,
        tip: head.tip,
        prunedThrough: head.prunedThrough ?? 0,
      })
    }
    const subscriptions = new Map<string, NoticeSubscription>()
    for (const e of await this.#scan(LogStoreKeys.subscriptions(logId))) {
      const sub = decodeRecord<NoticeSubscription>(e.value)
      subscriptions.set(sub.subscriptionId, sub)
    }
    const authority = stored.registers
    const authTip = domains.get(AUTHORITY_DOMAIN)!.tip
    const chain = sequencerChainOf(genesis, meta.takeovers, { nowMs: this.#now() })
    const log: HostLogState = {
      genesis,
      takeovers: meta.takeovers,
      chain,
      domains,
      authority,
      // The evaluation the latest authority statement settled, at its time
      authorityEval: evaluateAuthority(authorityGenesisOf(genesis, chain), authority, authTip?.time ?? genesis.createdAtMs),
      authorityRoot: auth.root,
      authorityClaim: auth.claim,
      ingressEvents: ingress ?? [],
      subscriptions,
      clockMs: clockMs ?? genesis.createdAtMs,
      deleted: meta.deleted,
      frozen: meta.frozen ?? null,
    }
    this.#storedRegisters.set(log, stored)
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    return log
  }

  async #statementAt(log: HostLogState, domain: string, height: number): Promise<DomainSettlementStatement | null> {
    return this.#get<DomainSettlementStatement>(LogStoreKeys.statement(log.genesis.logId, domain, height))
  }

  /**
   * The statements a reader needs to check a page's chain: each height from the statement holding
   * position `after` (height 0 when the page starts the domain) through the page's last, at most
   * `PAGE_CHAIN_STATEMENTS` of those that settle no entry (a reader fetches any others by height).
   */
  async #pageStatements(log: HostLogState, domain: string, after: number, entries: readonly StoredLogEntry[]): Promise<DomainSettlementStatement[]> {
    const last = entries.at(-1)
    if (last === undefined) return []
    const logId = log.genesis.logId
    const holder = after > 0 ? await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, after)) : null
    const lo = after > 0 ? (holder?.statementHeight ?? entries[0]!.statementHeight) : 0
    const heights = new Set(entries.map(e => e.statementHeight))
    for (let h = lo, extra = 0; h <= last.statementHeight && extra < PAGE_CHAIN_STATEMENTS; h++) {
      if (!heights.has(h)) extra += 1
      heights.add(h)
    }
    const sorted = [...heights].sort((a, b) => a - b)
    return (await this.#getMany<DomainSettlementStatement>(sorted.map(h => LogStoreKeys.statement(logId, domain, h))))
      .filter((s): s is DomainSettlementStatement => s !== null)
  }

  /** Entries after `afterPosition`, up to `limit`, read by key (positions are dense). */
  async #entriesAfter(log: HostLogState, domain: string, afterPosition: number, limit?: number): Promise<StoredLogEntry[]> {
    const dom = log.domains.get(domain)!
    const first = Math.max(1, Math.floor(afterPosition) + 1)
    const last = Math.min(dom.nextPosition - 1, limit !== undefined ? first + Math.max(0, limit) - 1 : dom.nextPosition - 1)
    if (last < first) return []
    const keys: string[] = []
    for (let p = first; p <= last; p++) keys.push(LogStoreKeys.entry(log.genesis.logId, domain, p))
    const out: StoredLogEntry[] = []
    for (const e of await this.#getMany<StoredLogEntry>(keys)) if (e !== null) out.push(e)
    return out
  }

  /**
   * Entries after `afterPosition` in whole statements: from the start of the statement holding the
   * next position, up to `limit` and on to the end of the last statement reached, so a reader holds
   * every entry of each statement it gets and can recompute its delta root. Returns where they start.
   */
  async #statementEntriesAfter(
    log: HostLogState,
    domain: string,
    afterPosition: number,
    limit: number,
  ): Promise<{ readonly after: number; readonly entries: StoredLogEntry[] }> {
    const logId = log.genesis.logId
    let after = Math.max(0, Math.floor(afterPosition))
    const next = await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, after + 1))
    if (next !== null) {
      const holder = await this.#statementAt(log, domain, next.statementHeight)
      if (holder !== null) after = Math.min(after, holder.from - 1)
    }
    const entries: StoredLogEntry[] = []
    let bytes = 0
    for (let from = after; entries.length < limit && bytes < LOG_BATCH_BYTES; ) {
      const chunk = await this.#entriesAfter(log, domain, from, Math.min(64, limit - entries.length))
      if (chunk.length === 0) break
      for (const e of chunk) {
        if (entries.length > 0 && bytes >= LOG_BATCH_BYTES) break
        entries.push(e)
        bytes += encodeLogWire(e).length
      }
      from = entries[entries.length - 1]!.position
    }
    const last = entries.at(-1)
    if (last !== undefined) {
      const holder = await this.#statementAt(log, domain, last.statementHeight)
      if (holder !== null && holder.to > last.position) entries.push(...(await this.#entriesAfter(log, domain, last.position, holder.to - last.position)))
    }
    return { after, entries }
  }

  async #entryByFactId(log: HostLogState, domain: string, factId: string): Promise<StoredLogEntry | null> {
    const idx = await this.#get<{ readonly position: number }>(LogStoreKeys.fact(log.genesis.logId, domain, factId))
    if (idx === null) return null
    return this.#get<StoredLogEntry>(LogStoreKeys.entry(log.genesis.logId, domain, idx.position))
  }

  /**
   * Drop the bodies of settled facts the log's retention lets go (`history_retention`, by default
   * `auto`): behind the domain's second-newest checkpoint, older than its `minAgeMs`, in a domain
   * past `minEntries`; a batch per checkpoint, never the authority's, never a family fact (what
   * following forks import), never on a Paranoid log. The entry stays, without its body, so its
   * statement still verifies; a reader behind it starts again from a checkpoint (`HISTORY_PRUNED`).
   */
  async #pruneHistory(log: HostLogState, domain: string): Promise<void> {
    if (domain === AUTHORITY_DOMAIN) return
    const retention = historyRetentionOf(log.authority)
    if (retention.keep === 'all') return
    const dom = log.domains.get(domain)!
    if (dom.nextPosition - 1 < retention.minEntries) return
    const ladder = dom.ladder.list()
    if (ladder.length < 2) return
    const cut = await this.#statementAt(log, domain, ladder[ladder.length - 2]!.height)
    if (cut === null) return
    const before = this.#now() - retention.minAgeMs
    const logId = log.genesis.logId
    const last = Math.min(cut.to, dom.prunedThrough + PRUNE_BATCH_ENTRIES)
    const times = new Map<number, number>()
    let through = dom.prunedThrough
    for (let p = dom.prunedThrough + 1; p <= last; p++) {
      const entry = await this.#get<StoredLogEntry>(LogStoreKeys.entry(logId, domain, p))
      if (entry === null) break
      let time = times.get(entry.statementHeight)
      if (time === undefined) {
        time = (await this.#statementAt(log, domain, entry.statementHeight))?.time ?? Number.MAX_SAFE_INTEGER
        times.set(entry.statementHeight, time)
      }
      if (time > before) break
      const target = entry.publicFact?.target ?? entry.encryptedEnvelope?.target
      if (target !== undefined && target.kind !== 'family') {
        const { publicFact: _f, encryptedEnvelope: _e, ...kept } = entry
        this.#put(LogStoreKeys.entry(logId, domain, p), kept)
      }
      through = p
    }
    dom.prunedThrough = through
  }

  /** Drop a withdrawn fact's body wherever the log settled it (garbage collection of `withdraw`). */
  async #dropWithdrawnBody(log: HostLogState, factId: string): Promise<void> {
    for (const domain of log.domains.keys()) {
      if (domain === AUTHORITY_DOMAIN) continue
      const entry = await this.#entryByFactId(log, domain, factId)
      if (entry === null || (entry.publicFact === undefined && entry.encryptedEnvelope === undefined)) continue
      const { publicFact: _f, encryptedEnvelope: _e, ...kept } = entry
      this.#put(LogStoreKeys.entry(log.genesis.logId, domain, entry.position), kept)
    }
  }

  async #appendEntry(logId: string, entry: StoredLogEntry): Promise<void> {
    this.#put(LogStoreKeys.entry(logId, entry.domain, entry.position), entry)
    this.#put(LogStoreKeys.fact(logId, entry.domain, entry.factId), { position: entry.position, authorTime: entry.authorTime })
    await this.#negentropy(logId, entry.domain).insert({ timestamp: entry.authorTime, id: entry.factId })
  }

  /** A domain's Negentropy index, read and written within the call in progress. */
  #negentropy(logId: string, domain: string): NegentropyIndex {
    return new NegentropyIndex({ get: key => this.#get(key), put: (key, value) => this.#put(key, value) }, LogStoreKeys.negentropy(logId, domain))
  }

  #putLockbox(log: HostLogState, lb: GroupLockbox): void {
    const logId = log.genesis.logId
    this.#put(LogStoreKeys.lockbox(logId, lb.group, lb.epoch, lb.recipientHex), lb)
    this.#put(LogStoreKeys.recipientLockbox(logId, lb.recipientHex, lb.group, lb.epoch), lb)
  }

  // --- Opening a log ---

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
   * sequencer must be this service, and it must not be dated ahead of the service clock. The creator's signed authority facts and
   * their lockboxes settle with it, or the log is not opened. A fork may retain up to
   * `MAX_FORK_RETAINED_ROOTS` roots (its parent's state, or a clean fork's rebuilt state), so they
   * outlive the parent; naming a root that is not stored keeps nothing.
   */
  openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    return this.#run(() => this.#openLog(params))
  }

  async #openLog(params: OpenLogParams): Promise<DomainLogGenesis> {
    const { genesis } = params
    if (genesis.v !== 1 || computeGenesisLogId(genesis) !== genesis.logId) {
      throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
    }
    if (genesis.sequencerPublicKeyHex !== this.identity.publicKeyHex) {
      throw new Error('GENESIS_SEQUENCER_MISMATCH: the genesis names another sequencer')
    }
    // A genesis may be built long before it is opened (offline, or a retried upload): its age
    // grants nothing, since the creator's facts are judged at the service's time when they settle.
    // Only a genesis dated ahead of this clock is refused, so the log's clock never starts there.
    if (!Number.isSafeInteger(genesis.createdAtMs) || genesis.createdAtMs < 0 || genesis.createdAtMs > this.#now() + REQUEST_FRESHNESS_MS) {
      throw new Error('GENESIS_FROM_FUTURE: the genesis is dated ahead of the service clock')
    }
    if (
      this.#logs.has(genesis.logId) ||
      (await this.#getBytes(LogStoreKeys.meta(genesis.logId))) !== null ||
      (await this.#getBytes(LogStoreKeys.staging(genesis.logId))) !== null ||
      (await this.#getBytes(LogStoreKeys.restoring(genesis.logId))) !== null
    ) {
      throw new Error('LOG_EXISTS: a log with this genesis is already open, being adopted or being restored')
    }
    const window = genesis.ingressRateLimit?.windowMs
    if (window !== undefined && (!Number.isSafeInteger(window) || window <= 0)) {
      throw new Error('INGRESS_WINDOW_INVALID: windowMs must be a positive integer')
    }
    const names = genesis.domains.map(d => d.domain)
    if (new Set(names).size !== names.length || names.includes(AUTHORITY_DOMAIN)) {
      throw new Error('GENESIS_DOMAINS_INVALID: domain names must be distinct and not "authority"')
    }
    const clause = takeoverClauseOf(genesis)
    const retain = params.retain ?? []
    if (retain.length > 0 && genesis.origin === undefined) {
      throw new Error('RETAIN_NOT_A_FORK: only a fork retains roots when it opens')
    }
    if (retain.length > MAX_FORK_RETAINED_ROOTS || retain.some(h => !/^[0-9a-f]{64}$/u.test(h))) {
      throw new Error(`RETAIN_INVALID: at most ${MAX_FORK_RETAINED_ROOTS} root hashes`)
    }
    const logId = genesis.logId
    const createdAtMs = genesis.createdAtMs

    const domains = new Map<string, HostDomainRuntime>()
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      domains.set(spec.domain, {
        spec,
        tracker: new DomainSettlementTracker(
          makeSequencerContract(logId, spec.domain, this.identity.publicKeyHex, spec.order, spec.watermarkLagMs ?? 0, 1, clause),
        ),
        ladder: new CheckpointLadder(),
        nextPosition: 1,
        prunedThrough: 0,
        tip: null,
      })
    }
    const registers = AuthorityRegisters.initial(authorityGenesisOf(genesis))
    const log: HostLogState = {
      genesis,
      takeovers: [],
      chain: sequencerChainOf(genesis, []),
      domains,
      authority: registers,
      authorityEval: evaluateAuthority(authorityGenesisOf(genesis), registers, createdAtMs),
      authorityRoot: '',
      authorityClaim: null,
      ingressEvents: [],
      subscriptions: new Map(),
      clockMs: createdAtMs,
      deleted: false,
      frozen: null,
    }
    this.#touched.add(logId)
    this.#logs.set(logId, log)
    this.#saveMeta(log)
    this.#put(LogStoreKeys.clock(logId), createdAtMs)

    // Settle height 0 of the authority domain (with the first can root) and of every other domain
    await this.#commitAuthorityHeight(log, createdAtMs, [])
    const authStmt0 = domains.get(AUTHORITY_DOMAIN)!.tip!
    const authStmtHash0 = computeStatementHash(authStmt0)
    for (const [name, dom] of domains) {
      if (name === AUTHORITY_DOMAIN) continue
      const emptyDelta = await createEmptyProllyTree(this.cas, { keyMode: 'hash-keyed', domain: `delta:${name}` })
      await this.#retain(logId, [emptyDelta])
      this.#appendStatement(log, name, this.#sign({
        v: 1,
        log: logId,
        domain: name,
        contract: dom.tracker.contract.contractId,
        epoch: dom.tracker.contract.epoch,
        height: 0,
        predecessor: null,
        from: 0,
        to: 0,
        throughMs: createdAtMs,
        delta: emptyDelta,
        time: createdAtMs,
        links: { authorityHeight: 0, authorityStatementHash: authStmtHash0 },
        recoveryFence: 0,
      }), { linkedAuthorityTimeMs: createdAtMs })
    }

    // The creator's facts (say, starting its key groups) settle with the log, or it is not opened
    const facts = params.facts ?? []
    for (let i = 0; i < facts.length; i++) {
      const last = i === facts.length - 1
      const res = await this.#submitAuthorityFact(logId, facts[i]!, last && params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
    }
    if (facts.length === 0 && params.lockboxes !== undefined && params.lockboxes.length > 0) {
      throw new Error('LOCKBOX_EPOCH_UNKNOWN: lockboxes need the facts that start their epochs')
    }
    if (retain.length > 0) await this.#retain(logId, retain)
    return genesis
  }

  // --- Groups and lockboxes ---

  /** Epoch state of a key group, from the authority registers. */
  #groupEpochs(log: HostLogState, group: string): { readonly currentEpoch: number; readonly minWriteEpoch: number } {
    const g = log.authority.groups.get(group)
    return g ? { currentEpoch: g.currentEpoch, minWriteEpoch: g.minWriteEpoch } : { currentEpoch: 0, minWriteEpoch: 1 }
  }

  /**
   * Check lockboxes against their epochs' on-log key commitments: one that names an unknown epoch
   * or another key fails the whole batch. A slot (group, epoch, recipient) is written once: a
   * lockbox for a slot already filled, or filled earlier in the same batch, is answered as present
   * and the box already kept stays (two devices delivering the same key at once both succeed).
   * `fresh` are the lockboxes to keep; `present` the batch indexes of slots already filled.
   */
  async #checkLockboxes(
    log: HostLogState,
    registers: AuthorityRegisters,
    lockboxes: readonly GroupLockbox[],
  ): Promise<
    | { readonly ok: true; readonly fresh: readonly GroupLockbox[]; readonly present: readonly number[] }
    | { readonly ok: false; readonly reason: string }
  > {
    const fresh: GroupLockbox[] = []
    const present: number[] = []
    const slots = new Set<string>()
    for (const [i, lb] of lockboxes.entries()) {
      const commitment = registers.groups.get(lb.group)?.commitments.get(lb.epoch)
      if (commitment === undefined) return { ok: false, reason: `LOCKBOX_EPOCH_UNKNOWN:${lb.group}@${lb.epoch}` }
      if (commitment !== lb.keyCommitment) return { ok: false, reason: `LOCKBOX_COMMITMENT_MISMATCH:${lb.group}@${lb.epoch}` }
      const slot = LogStoreKeys.lockbox(log.genesis.logId, lb.group, lb.epoch, lb.recipientHex)
      if (slots.has(slot) || (await this.#get<GroupLockbox>(slot)) !== null) {
        present.push(i)
        continue
      }
      slots.add(slot)
      fresh.push(lb)
    }
    return { ok: true, fresh, present }
  }

  /**
   * Check a signed service request: signature, log, action, issued within `REQUEST_FRESHNESS_MS` of
   * the service clock, a nonce not seen before, and the signer's capability (`need === null` skips
   * the capability check). A nonce is kept until its request is stale, so no replay outlives it.
   */
  async #checkRequest(
    log: HostLogState,
    req: SignedHostRequest,
    action: HostRequestAction,
    need: string | null,
  ): Promise<{ readonly ok: true; readonly signerHex: string } | { readonly ok: false; readonly reason: string }> {
    if (req.action !== action || req.logId !== log.genesis.logId) return { ok: false, reason: 'REQUEST_MISMATCH' }
    if (!verifyHostRequestSignature(req)) return { ok: false, reason: 'REQUEST_SIGNATURE_INVALID' }
    const signerHex = bytesToHex(req.signer)
    if (this.#isSuspended(log, signerHex)) return { ok: false, reason: 'PRINCIPAL_SUSPENDED' }
    const nonceKey = `request:${log.genesis.logId}:${signerHex}:${req.nonce}`
    const fresh = await this.#checkFresh(nonceKey, req.issuedAtMs)
    if (fresh !== null) return { ok: false, reason: `REQUEST_${fresh}` }
    if (need !== null && !authorityAllows(log.authorityEval, signerHex, need, log.genesis.logId)) {
      return { ok: false, reason: `REQUEST_UNAUTHORIZED:${need}` }
    }
    this.#useNonce(nonceKey, req.issuedAtMs)
    return { ok: true, signerHex }
  }

  /** Whether the host suspended the account `principalHex` acts for on this log. */
  #isSuspended(log: HostLogState, principalHex: string): boolean {
    if (this.#suspendedAccount === null) return false
    const account = log.authority.accounts.get(principalHex) ?? log.authority.settledJoins.get(principalHex)
    return account !== undefined && this.#suspendedAccount(log.genesis.logId, account)
  }

  /** `'STALE'` or `'REPLAYED'` if a signed proof issued at `issuedAtMs` with this nonce key is not fresh. */
  async #checkFresh(nonceKey: string, issuedAtMs: number): Promise<'STALE' | 'REPLAYED' | null> {
    const now = this.#now()
    if (!Number.isFinite(issuedAtMs) || Math.abs(now - issuedAtMs) > REQUEST_FRESHNESS_MS) return 'STALE'
    // Forget nonces whose requests have gone stale (they can no longer be replayed): the expiry
    // index is in time order, so this reads only the stale ones and the first fresh one
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const e of this.store.iteratePrefix('nonce-expiry/')) {
      const staleAt = Number(e.key.slice('nonce-expiry/'.length, 'nonce-expiry/'.length + 15))
      if (staleAt >= now) break
      this.#del(e.key)
      this.#del(`nonce/${e.key.slice('nonce-expiry/'.length + 16)}`)
    }
    const staleAt = await this.#get<number>(LogStoreKeys.nonce(nonceKey))
    return staleAt !== null && staleAt >= now ? 'REPLAYED' : null
  }

  #useNonce(nonceKey: string, issuedAtMs: number): void {
    const staleAt = issuedAtMs + REQUEST_FRESHNESS_MS
    this.#put(LogStoreKeys.nonce(nonceKey), staleAt)
    this.#put(LogStoreKeys.nonceExpiry(staleAt, nonceKey), 1)
  }

  /** The sequencing time of the next settlement: the service clock, never earlier than the last one. */
  #tick(log: HostLogState): number {
    log.clockMs = Math.max(log.clockMs, this.#now())
    this.#put(LogStoreKeys.clock(log.genesis.logId), log.clockMs)
    return log.clockMs
  }

  /** This service sequences the log now: it is the sequencer of the chain's current epoch. */
  #assertSequencer(log: HostLogState): void {
    if (log.chain.sequencerHex !== this.identity.publicKeyHex) {
      throw new Error(`LOG_HANDED_OVER: epoch ${log.chain.epoch} of this log is sequenced by another service`)
    }
    if (log.frozen !== null && log.frozen.until > this.#now()) {
      throw new Error('LOG_FROZEN_FOR_HANDOVER: the log is being exported to a successor sequencer; retry later')
    }
  }

  /**
   * Store lockboxes uploaded by a reader of the log (signed `store_lockboxes` request). Each must
   * carry its epoch's on-log key commitment; pre-sealed boxes for future devices are allowed. A
   * slot is written once: `present` lists the indexes of lockboxes whose slot was already filled,
   * which keeps its first box. That is success, not a conflict: the recipient holds the epoch's key.
   */
  storeLockboxes(
    logId: string,
    request: SignedHostRequest<{ readonly lockboxes: readonly GroupLockbox[] }>,
  ): Promise<{ readonly ok: true; readonly present: readonly number[] } | { readonly ok: false; readonly reason: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (log.chain.sequencerHex !== this.identity.publicKeyHex) return { ok: false, reason: 'LOG_HANDED_OVER' }
      if (log.frozen !== null && log.frozen.until > this.#now()) return { ok: false, reason: 'LOG_FROZEN_FOR_HANDOVER' }
      const checked = await this.#checkRequest(log, request, 'store_lockboxes', 'read')
      if (!checked.ok) return checked
      const lockboxes = request.body.lockboxes
      const canDistribute =
        authorityAllows(log.authorityEval, checked.signerHex, 'admit', logId) ||
        authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId) ||
        authorityAllows(log.authorityEval, checked.signerHex, 'admin', logId)
      for (const lb of lockboxes) {
        if (typeof lb?.recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(lb.recipientHex)) {
          return { ok: false, reason: 'LOCKBOX_RECIPIENT_INVALID' }
        }
        if (!canDistribute && lb.recipientHex !== checked.signerHex) {
          return { ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' }
        }
      }
      const boxes = await this.#checkLockboxes(log, log.authority, lockboxes)
      if (!boxes.ok) return boxes
      for (const lb of boxes.fresh) this.#putLockbox(log, lb)
      // A member waiting for its key hears of it as of a new fact (it has no timer while pushed)
      if (boxes.fresh.length > 0) this.#appended.add(logId)
      return { ok: true as const, present: boxes.present }
    })
  }

  /**
   * A recipient's sealed lockbox for a group epoch. A lockbox opens only for its recipient, but
   * whether one exists says who is in a group: a log that hides metadata (`trustAxes.metadata:
   * 'hardened'`) answers only a request signed by the recipient or by a key courier (`deliver_keys`).
   */
  fetchLockbox(
    logId: string,
    group: string,
    epoch: number,
    recipientHex: string,
    options?: { readonly reader?: SignedHostRequest<{ readonly group: string; readonly epoch: number; readonly recipientHex: string }> },
  ): Promise<GroupLockbox | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (log.genesis.trustAxes.metadata === 'hardened') {
        const reader = options?.reader
        if (reader === undefined) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: this log answers signed lockbox requests only')
        const body = reader.body as { group?: unknown; epoch?: unknown; recipientHex?: unknown } | null
        if (body?.group !== group || body.epoch !== epoch || body.recipientHex !== recipientHex) throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: REQUEST_MISMATCH')
        const checked = await this.#checkRequest(log, reader, 'fetch_lockbox', null)
        if (!checked.ok) throw new Error(checked.reason)
        if (checked.signerHex !== recipientHex && !authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId)) {
          throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
        }
      }
      return this.#get<GroupLockbox>(LogStoreKeys.lockbox(logId, group, epoch, recipientHex))
    })
  }

  /**
   * Every lockbox sealed to `recipientHex` (one request, however many groups and epochs), asked by
   * the recipient (or a device holding its private keys, as a keyring) or a key courier.
   */
  listLockboxes(logId: string, request: SignedHostRequest<{ readonly recipientHex: string }>): Promise<readonly GroupLockbox[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'list_lockboxes', null)
      if (!checked.ok) throw new Error(checked.reason)
      const recipientHex = request.body?.recipientHex
      if (typeof recipientHex !== 'string' || !/^[0-9a-f]{3904}$/u.test(recipientHex)) throw new Error('LOCKBOX_RECIPIENT_INVALID')
      if (checked.signerHex !== recipientHex && !authorityAllows(log.authorityEval, checked.signerHex, 'deliver_keys', logId)) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only the recipient or a key courier')
      }
      return this.#lockboxesFor(log, recipientHex)
    })
  }

  /**
   * Which recipients already hold a lockbox for each group epoch asked about: what a device that
   * delivers keys (`admit`, `deliver_keys`) checks before sealing, in one request for up to
   * `MAX_LOCKBOX_PRESENCE` recipients (named by `lockboxRecipientDigest`, not by their keys).
   * Returns, for each epoch asked about, the digests that hold one.
   */
  lockboxPresence(
    logId: string,
    request: SignedHostRequest<{ readonly epochs: readonly { readonly group: string; readonly epoch: number; readonly recipients: readonly string[] }[] }>,
  ): Promise<readonly (readonly string[])[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'lockbox_presence', null)
      if (!checked.ok) throw new Error(checked.reason)
      if (!['admit', 'deliver_keys', 'admin'].some(a => authorityAllows(log.authorityEval, checked.signerHex, a, logId))) {
        throw new Error('LOCKBOX_FETCH_UNAUTHORIZED: only a device that delivers keys')
      }
      const epochs: readonly unknown[] = Array.isArray(request.body?.epochs) ? request.body.epochs : []
      const asked = epochs.map(e => {
        const { group, epoch, recipients } = (e ?? {}) as { group?: unknown; epoch?: unknown; recipients?: unknown }
        if (typeof group !== 'string' || typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || !Array.isArray(recipients)) {
          throw new Error('LOCKBOX_PRESENCE_INVALID')
        }
        return { group, epoch, recipients: recipients as readonly unknown[] }
      })
      if (asked.reduce((n, e) => n + e.recipients.length, 0) > MAX_LOCKBOX_PRESENCE) {
        throw new Error(`LOCKBOX_PRESENCE_INVALID: at most ${MAX_LOCKBOX_PRESENCE} recipients`)
      }
      const held: string[][] = []
      for (const { group, epoch, recipients } of asked) {
        // One scan of the epoch's lockboxes, whatever the number of recipients asked about
        const prefix = LogStoreKeys.lockbox(logId, group, epoch, '')
        const present = new Set((await this.#scan(prefix)).map(e => lockboxRecipientDigest(e.key.slice(prefix.length))))
        held.push(recipients.filter((r): r is string => typeof r === 'string' && present.has(r)))
      }
      return held
    })
  }

  getGroupEpochInfo(logId: string, group: string): Promise<{ readonly currentEpoch: number; readonly minWriteEpoch: number }> {
    return this.#run(async () => this.#groupEpochs(await this.#getLog(logId), group))
  }

  /**
   * Evaluate Datalog `FUEL_AND_NOTIFICATIONS_RULES` (tumbling ingress rate windows, bad_notice
   * revocation) for `subject` alone (`evaluateNotificationRules`): O(its events and reports).
   */
  #evaluateNotificationsAndRateDatalog(
    log: HostLogState,
    group: string,
    nowMs: number,
    subject: string,
    /** Rate `subject` whether or not it holds the label (a hidden sender's pseudonym, which never does). */
    rateAlone = false,
  ): ReferenceResult {
    const logId = log.genesis.logId
    return evaluateNotificationRules({
      group,
      nowMs,
      rateLimit: log.genesis.ingressRateLimit?.maxPerWindow ?? 10_000,
      windowMs: log.genesis.ingressRateLimit?.windowMs ?? DEFAULT_INGRESS_WINDOW_MS,
      badNoticeThreshold: log.genesis.badNoticeThreshold,
      isActive: p => !log.authority.revoked.has(p) && authorityAllows(log.authorityEval, p, 'read', logId),
      events: log.ingressEvents,
      badNotices: log.authority.badNotices.values(),
      badNoticeConfirms: log.authority.badNoticeConfirms.values(),
    }, subject, { rateAlone })
  }

  // --- Authority ---

  /**
   * The authority index root of `registers` and `evaluation` (`commitAuthorityIndex`): built from
   * `log`'s previous index by the entries that changed, or whole when there is none.
   */
  async #indexAuthority(log: HostLogState | null, evaluation: ReferenceResult, registers: AuthorityRegisters): Promise<string> {
    const base = log === null ? null : this.#authorityIndexes.get(log) ?? null
    const next = await commitAuthorityIndex(this.cas, base, registers, evaluation)
    if (log !== null) this.#authorityIndexes.set(log, next)
    return next.root
  }

  #authorityClaim(log: HostLogState, stmt: DomainSettlementStatement, authorityRoot: string): SignedFact {
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'index',
      fnHash: bytesToHex(sha256Sync(utf8(AUTHORITY_INDEX_FUNCTION))),
      inputs: { logId: log.genesis.logId, statementHash: computeStatementHash(stmt) },
      params: { height: stmt.height },
      limits: { maxFuel: 5_000_000 },
    }
    return signClaimFact({
      target: { kind: 'log', logId: log.genesis.logId },
      label: 'public',
      authorPublicKey: this.identity.publicKey,
      signingSeed: this.identity.signingSeed,
      claim: {
        kind: 'control',
        derivationHash: computeDerivationHash(drv),
        outputRoot: authorityRoot,
        height: stmt.height,
      },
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
  ): Promise<{ height: number; authorityRoot: string; statement: DomainSettlementStatement }> {
    const logId = log.genesis.logId
    const authDom = log.domains.get(AUTHORITY_DOMAIN)!
    const authorityRoot = await this.#indexAuthority(log, log.authorityEval, log.authority)
    const prevStmt = authDom.tip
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
    await this.#retain(logId, [authorityRoot, deltaRoot])
    const lastTo = prevStmt?.to ?? 0
    const stmt = this.#sign({
      v: 1,
      log: logId,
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
        authorityStatementHash: predecessor ?? logId,
        ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
      },
      recoveryFence: authDom.tracker.recoveryFence,
    })
    this.#appendStatement(log, AUTHORITY_DOMAIN, stmt)
    log.authorityRoot = authorityRoot
    log.authorityClaim = this.#authorityClaim(log, stmt, authorityRoot)
    this.#saveAuthority(log)
    return { height, authorityRoot, statement: stmt }
  }

  /**
   * Sequence one signed authority fact: check it against the authority state before it, settle it
   * on the authority domain, and refresh the cached evaluation.
   */
  submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: {
      /** Lockboxes of epochs the fact starts or lists; kept only if the fact settles, and it settles only if they are all kept. */
      readonly lockboxes?: readonly GroupLockbox[]
    },
  ): Promise<AuthorityFactResult> {
    return this.#run(() => this.#submitAuthorityFact(logId, fact, options))
  }

  async #submitAuthorityFact(
    logId: string,
    fact: SignedFact,
    options?: { readonly lockboxes?: readonly GroupLockbox[] },
  ): Promise<AuthorityFactResult> {
    const log = await this.#getLog(logId)
    this.#assertSequencer(log)
    const authDom = log.domains.get(AUTHORITY_DOMAIN)!
    const factId = computeFactId(fact)
    if ((await this.#entryByFactId(log, AUTHORITY_DOMAIN, factId)) !== null) {
      return { ok: false, code: 'DUPLICATE_FACT', reason: 'this authority fact is already settled' }
    }
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#absentContent(logId, declaredContent(fact))
    if (absent !== null) {
      return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
    }
    const nowMs = this.#tick(log)
    const genesis = authorityGenesisOf(log.genesis, log.chain)
    // Time-dependent rules (attestation freshness, grant windows) read the authority clock now.
    const current = evaluateAuthority(genesis, log.authority, nowMs)
    const res = applyAuthorityFact(genesis, log.authority, current, fact, nowMs)
    if (!res.ok) return res
    const lockboxes = options?.lockboxes ?? []
    const checked = await this.#checkLockboxes(log, res.registers, lockboxes)
    if (!checked.ok) return { ok: false, code: 'LOCKBOX_REJECTED', reason: checked.reason }
    const before = log.authority
    log.authority = res.registers
    log.authorityEval = res.evaluation
    // Withdrawn facts never happened: their bodies go, their entries stay for the statements' proofs
    if (res.registers.withdrawn.size > before.withdrawn.size) {
      for (const factId of res.registers.withdrawn) if (!before.withdrawn.has(factId)) await this.#dropWithdrawnBody(log, factId)
    }
    // A removed device loses its notice subscriptions
    for (const [subId, sub] of [...log.subscriptions.entries()]) {
      if (res.registers.revoked.has(sub.subscriberHex) && !before.revoked.has(sub.subscriberHex)) {
        log.subscriptions.delete(subId)
        this.#del(LogStoreKeys.subscription(logId, subId))
      }
    }

    const entry: StoredLogEntry = {
      position: authDom.nextPosition++,
      domain: AUTHORITY_DOMAIN,
      label: 'public',
      factId,
      authorTime: fact.authorTime ?? 0,
      statementHeight: authDom.tip!.height + 1,
      publicFact: fact,
    }
    await this.#appendEntry(logId, entry)
    for (const lb of checked.fresh) this.#putLockbox(log, lb)
    const committed = await this.#commitAuthorityHeight(log, nowMs, [entry])
    // Wake subscribers of every group that moved to a new epoch, so sleeping clients fetch the
    // new lockbox before their next write (§9.2).
    let wakeups = 0
    for (const [group, g] of log.authority.groups) {
      const prior = before.groups.get(group)?.currentEpoch ?? 0
      if (g.currentEpoch > prior && prior > 0) wakeups += await this.#emitEpochRotation(log, group, g.currentEpoch)
    }
    try {
      this.authorityListener?.(logId, { before, after: log.authority, factId, height: committed.height })
    } catch {
      // The operator's listener never undoes a settled fact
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

  async #emitEpochRotation(log: HostLogState, group: string, newEpoch: number): Promise<number> {
    let emitted = 0
    const latestAuthHeight = log.domains.get(AUTHORITY_DOMAIN)!.tip!.height
    for (const sub of log.subscriptions.values()) {
      if (sub.group !== group) continue
      await this.#enqueueNotice(sub.subscriberHex, {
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
    params: {
      readonly deviceHex: string
      readonly accountId: string
      readonly issuedAtMs: number
      readonly ttlMs?: number
      /** Organization groups the host verified the account belongs to (the log's `org_group_role` rules read them). */
      readonly groups?: readonly string[]
    },
  ): JoinAttestation {
    const expiresAtMs = params.issuedAtMs + (params.ttlMs ?? 600_000)
    const groups = canonicalOrgGroups(params.groups ?? [])
    if (!validOrgGroups(groups)) throw new Error(`JOIN_ATTESTATION_GROUPS: at most ${MAX_ATTESTED_GROUPS} groups named <kind>:<name>`)
    const signatureHex = signJoinAttestation(this.identity.signingSeed, {
      logId,
      deviceHex: params.deviceHex,
      accountId: params.accountId,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs,
      groups,
    })
    return { issuerHex: this.identity.publicKeyHex, issuedAtMs: params.issuedAtMs, expiresAtMs, signatureHex, ...(groups.length > 0 ? { groups } : {}) }
  }

  /**
   * RTT #2 for brand-new devices: the device's signed `join` fact, carrying an issuer attestation,
   * is checked by `ATTESTED_ADMISSION_RULES` at the authority clock (§1.1, §11.2). The account's
   * role comes from the log (`account_role`, else the log's default), never from the device.
   */
  selfAdmit(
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
        readonly takeovers: readonly SequencerTakeover[]
        readonly principalProof: ProllyProof
        readonly lockboxes: readonly GroupLockbox[]
      }
    | { readonly ok: false; readonly reason: string }
  > {
    return this.#run(async () => {
      const deviceHex = bytesToHex(params.joinFact.author)
      const res = await this.#submitAuthorityFact(logId, params.joinFact, params.lockboxes ? { lockboxes: params.lockboxes } : undefined)
      if (!res.ok) return { ok: false as const, reason: res.code }
      const log = await this.#getLog(logId)
      const principalProof = await proveProllyLookup(this.cas, res.authorityRoot, canLookupKey(deviceHex, 'read', logId))
      return {
        ok: true as const,
        authorityHeight: res.authorityHeight,
        authorityRoot: res.authorityRoot,
        authorityStatement: res.authorityStatement,
        takeovers: log.takeovers,
        principalProof,
        lockboxes: await this.#lockboxesFor(log, deviceHex),
      }
    })
  }

  /**
   * 1-RTT Boot (§11.2):
   * - Unauthenticated brand-new device: returns genesis, latest public authority statement/root,
   *   and best public checkpoint in RTT #1 (ready to self-admit in RTT #2).
   * - Returning authenticated principal (with verifiable ML-DSA-65 proof): returns genesis,
   *   authority + readable domain statements, verifiable Prolly `principalProof`, best acceptable
   *   checkpoints, delta entries after checkpoint, and group lockboxes in RTT #1.
   */
  boot(request: BootRequest): Promise<BootResponse> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      const authorityRoot = log.authorityRoot
      const authorityClaim = log.authorityClaim!
      const prefetch = this.#prefetch?.(request.logId)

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
        const fresh = await this.#checkFresh(nonceKey, request.authProof.issuedAtMs)
        if (fresh !== null) throw new Error(`BOOT_AUTH_PROOF_${fresh}`)
        this.#useNonce(nonceKey, request.authProof.issuedAtMs)
        const candidateHex = bytesToHex(request.authProof.principal)
        if (authorityAllows(log.authorityEval, candidateHex, 'read', request.logId)) {
          authenticated = true
          principalHex = candidateHex
          principalProof = await proveProllyLookup(this.cas, authorityRoot, canLookupKey(candidateHex, 'read', request.logId))
        }
      }

      const domainStatements: Record<string, DomainSettlementStatement> = { authority: authStmt }
      const bestCheckpoints: Record<string, LadderCheckpoint | null> = {}
      const deltaEntries: Record<string, readonly StoredLogEntry[]> = {}
      const deltaAfter: Record<string, number> = {}
      const deltaStatements: Record<string, readonly DomainSettlementStatement[]> = {}

      for (const [dName, dom] of log.domains.entries()) {
        if (dName === AUTHORITY_DOMAIN) continue
        if (dom.spec.label !== 'public' && !authenticated) continue
        domainStatements[dName] = dom.tip!

        // The newest checkpoint the reader accepts: none for a reader that replays, and none on a log
        // whose every join needs approval (Paranoid: its readers compute the state themselves)
        const allCps = request.checkpoints === false || log.authority.approvalScope === 'every' ? [] : dom.ladder.list()
        let bestCp: LadderCheckpoint | null = null
        for (let i = allCps.length - 1; i >= 0; i--) {
          const cp = allCps[i]!
          const claims = extractClaimAssertions(cp.claim)
          if (claims.length === 0) continue
          if (request.trustedClaimers && !request.trustedClaimers.has(claims[0]!.signerHex)) continue
          bestCp = cp
          break
        }
        bestCheckpoints[dName] = bestCp

        const knownPos = request.knownPositions?.[dName] ?? 0
        const cpStmt = bestCp !== null ? await this.#statementAt(log, dName, bestCp.height) : null
        const delta = await this.#statementEntriesAfter(log, dName, Math.max(knownPos, cpStmt?.to ?? 0), BOOT_DELTA_ENTRIES)
        deltaAfter[dName] = delta.after
        deltaEntries[dName] = delta.entries
        deltaStatements[dName] = await this.#pageStatements(log, dName, delta.after, delta.entries)
      }

      return {
        authenticated,
        principalHex,
        genesis: log.genesis,
        takeovers: log.takeovers,
        authorityStatement: authStmt,
        authorityRoot,
        authorityClaim,
        principalProof,
        domainStatements,
        bestCheckpoints,
        deltaEntries,
        deltaAfter,
        deltaStatements,
        nowMs: this.#now(),
        groupEpochs,
        lockboxes: authenticated && principalHex !== null ? await this.#lockboxesFor(log, principalHex) : [],
        ...(prefetch !== undefined && prefetch.length > 0 ? { prefetch: [...prefetch] } : {}),
      }
    })
  }

  async #lockboxesFor(log: HostLogState, principalHex: string): Promise<GroupLockbox[]> {
    return (await this.#scan(LogStoreKeys.recipientLockboxes(log.genesis.logId, principalHex))).map(e => decodeRecord<GroupLockbox>(e.value))
  }

  // --- Entries ---

  /**
   * Sequence a public fact or encrypted fact envelope into a domain.
   * Enforces:
   *  - minWriteEpoch ingress gating (`EPOCH_ROTATION_REQUIRED`),
   *  - Datalog tumbling ingress rate windows (`INGRESS_RATE_LIMITED`),
   *  - ML-DSA-65 signature / OuterNoticeHeader verification,
   *  - canonical Prolly delta commitment & signed DomainSettlementStatement,
   *  - Layer-1 & Layer-2 notice delivery (respecting Hardened Metadata & bad_notice revocations).
   */
  submitEntry(
    logId: string,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
  ): Promise<SubmitEntryResult> {
    return this.submitEntries(logId, { domain: params.domain, items: [params] }).then(r => r[0]!)
  }

  /** Sequence up to `SUBMIT_BATCH_ENTRIES` facts of one domain under one statement; a result per item. */
  submitEntries(
    logId: string,
    params: {
      readonly domain: string
      readonly items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[]
    },
  ): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    // Submits that wait together share one statement (group commit): calls arriving while
    // another commit runs, or within the batch window of the last statement
    const key = `${logId}\0${params.domain}`
    return new Promise<readonly SubmitEntryResult[]>((resolve, reject) => {
      let q = this.#submitQueues.get(key)
      if (q === undefined) this.#submitQueues.set(key, (q = { waiters: [], scheduled: false }))
      q.waiters.push({ items: params.items, resolve, reject })
      if (!q.scheduled) this.#scheduleSubmits(key, logId, params.domain)
    })
  }

  #scheduleSubmits(key: string, logId: string, domain: string): void {
    const q = this.#submitQueues.get(key)!
    q.scheduled = true
    const wait = this.#batchWindowMs === 0 ? 0 : Math.max(0, (this.#lastBatchAt.get(key) ?? -Infinity) + this.#batchWindowMs - this.#now())
    const flush = () => { void this.#run(() => this.#flushSubmits(key, logId, domain)).catch(() => undefined) }
    if (wait > 0) setTimeout(flush, wait)
    else flush()
  }

  /** Settle the waiting submits of one log and domain under one statement, up to a batch's worth. */
  async #flushSubmits(key: string, logId: string, domain: string): Promise<void> {
    const q = this.#submitQueues.get(key)
    if (q === undefined) return
    const taken: SubmitWaiter[] = []
    let count = 0
    while (q.waiters.length > 0 && count + q.waiters[0]!.items.length <= SUBMIT_BATCH_ENTRIES) {
      const w = q.waiters.shift()!
      taken.push(w)
      count += w.items.length
    }
    if (q.waiters.length === 0) this.#submitQueues.delete(key)
    else {
      // The rest go in the next statement, at once
      q.scheduled = false
      this.#lastBatchAt.delete(key)
      this.#scheduleSubmits(key, logId, domain)
    }
    try {
      const results = await this.#submitEntries(logId, domain, taken.flatMap(w => w.items))
      if (this.#batchWindowMs > 0) this.#lastBatchAt.set(key, this.#now())
      let at = 0
      for (const w of taken) {
        w.resolve(results.slice(at, at + w.items.length))
        at += w.items.length
      }
    } catch (err) {
      for (const w of taken) w.reject(err)
      throw err
    }
  }

  /**
   * Sequence a batch of one domain's facts under one statement: each item is checked on its own
   * (an item refused leaves the others), and the accepted ones share one delta tree and one
   * signed statement, so a client pushing its outbox costs the service one signature, not one per fact.
   */
  async #submitEntries(
    logId: string,
    domain: string,
    items: readonly { readonly publicFact?: SignedFact; readonly encryptedEnvelope?: EncryptedFactEnvelope }[],
  ): Promise<SubmitEntryResult[]> {
    this.#touched.add(logId)
    const log = this.#logs.get(logId) ?? (await this.#load(logId))
    if (!log || log.deleted) return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const dom = log.domains.get(domain)
    if (!dom || domain === AUTHORITY_DOMAIN) return items.map(() => ({ ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${domain} not found` }))
    this.#assertSequencer(log)
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const item of items) admitted.push(await this.#admitEntry(log, logId, dom, { domain, ...item }, batch))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    const { entries, statement } = await this.#commitEntries(log, logId, dom, domain, pending)
    return admitted.map(a => ('pendingIndex' in a ? { ok: true as const, entry: entries[a.pendingIndex]!, statement } : a))
  }

  /**
   * A fact's guest standing (`guestStanding`) under the latest authority: every command part's
   * topic open to guests, and nothing else in it (no upgrade, no authority assertion but its credential).
   */
  async #guestOf(log: HostLogState, domain: string, fact: SignedFact): Promise<{ readonly account: string | null } | undefined> {
    if (log.authority.guestWrites === null) return undefined
    const genesis = authorityGenesisOf(log.genesis, log.chain)
    let standing: { readonly account: string | null } | undefined
    const claimIntentIds: (string | null)[] = []
    for (const part of fact.parts) {
      if (part.kind === 'assertion') {
        const isExecutionClaim = part.relation === 'claim' && Array.isArray(part.tuple) && part.tuple[0] === 'execution'
        if (isExecutionClaim) {
          claimIntentIds.push(typeof part.tuple[5] === 'string' && /^[0-9a-f]{64}$/u.test(part.tuple[5]) ? part.tuple[5] : null)
        }
        if (part.relation !== 'credential' && part.relation !== 'guest_name' && !isExecutionClaim) return undefined
        continue
      }
      if (part.kind !== 'command') return undefined
      standing = guestStanding(genesis, log.authority, fact, part.topic, this.#tick(log))
      if (standing === undefined) return undefined
    }
    if (claimIntentIds.length > 0 && !canDecideDerivation(genesis, log.authority, bytesToHex(fact.author), { fact, timeMs: this.#tick(log) })) {
      return undefined
    }
    if (standing === undefined && claimIntentIds.length > 0 && claimIntentIds.every((id): id is string => id !== null)) {
      // Deferred execution-claim-only fact from a guest writer (`attest: 'deferred'`):
      // ONLY accepted when EVERY claim names a settled command fact authored by THIS SAME guest!
      const senderHex = bytesToHex(fact.author)
      for (const intentId of claimIntentIds) {
        const prior = await this.#entryByFactId(log, domain, intentId)
        if (prior?.publicFact === undefined || bytesToHex(prior.publicFact.author) !== senderHex) return undefined
      }
      const c = credentialOf(fact)
      standing = guestContentStanding(genesis, log.authority, senderHex, c, this.#tick(log))
    }
    return standing
  }

  /**
   * Count a guest's write against the log's guest limits (`guest_writes.limits`): its size, and how
   * many facts its key, its account and all guests together sent in this window. Kept in memory: a
   * restarted service starts the window over.
   */
  #countGuestWrite(log: HostLogState, fact: SignedFact, keyHex: string, guest: { readonly account: string | null }, nowMs: number): SubmitEntryResult | null {
    const limits = guestLimitsOf(log.authority.guestWrites!)
    if (encodeSignedFact(fact).byteLength > limits.maxFactBytes) {
      return { ok: false, code: 'UNAUTHORIZED', reason: `GUEST_FACT_TOO_LARGE: a guest's fact is at most ${limits.maxFactBytes} bytes` }
    }
    return this.#countGuestRequest(log, keyHex, guest, nowMs)
  }

  /**
   * Count one guest request (a fact, or a `putContent` batch) in this window against the log's
   * guest limits: its key's, its account's and all guests' together.
   */
  #countGuestRequest(log: HostLogState, keyHex: string, guest: { readonly account: string | null }, nowMs: number): SubmitEntryResult | null {
    const limits = guestLimitsOf(log.authority.guestWrites!)
    const bucket = Math.floor(nowMs / limits.windowMs)
    let w = this.#guestWindows.get(log.genesis.logId)
    if (w === undefined || w.bucket !== bucket || w.windowMs !== limits.windowMs) {
      w = { bucket, windowMs: limits.windowMs, counts: new Map() }
      this.#guestWindows.set(log.genesis.logId, w)
    }
    const counted: [string, number][] = [['log', limits.perLog], [`key:${keyHex}`, limits.perKey]]
    if (guest.account !== null) counted.push([`account:${guest.account}`, limits.perAccount])
    for (const [who, max] of counted) {
      if ((w.counts.get(who) ?? 0) >= max) {
        return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: who === 'log' ? 'guests' : who, bucket: BigInt(bucket), expiredTuples: 0 }
      }
    }
    for (const [who] of counted) w.counts.set(who, (w.counts.get(who) ?? 0) + 1)
    return null
  }

  /** Check one fact for a batch: a refusal, an entry already sequenced, or one to sequence now. */
  async #admitEntry(
    log: HostLogState,
    logId: string,
    dom: HostDomainRuntime,
    params: {
      readonly domain: string
      readonly publicFact?: SignedFact
      readonly encryptedEnvelope?: EncryptedFactEnvelope
    },
    batch: Map<string, PendingEntry>,
  ): Promise<SubmitEntryResult | PendingEntry> {

    let factId: string
    let authorTime: number
    let senderHex: string
    let label: FactLabel
    let outerNoticeHeader: OuterNoticeHeader | undefined
    let hiddenPseudonym: string | null = null

    if (params.publicFact !== undefined) {
      if (!targetMatchesLog(params.publicFact.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'SignedFact target does not match this log' }
      }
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
      if (!targetMatchesLog(env.target, log.genesis)) {
        return { ok: false, code: 'UNAUTHORIZED', reason: 'EncryptedFactEnvelope target does not match this log' }
      }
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
      if (env.content !== undefined) {
        try { validateDeclaredContent(env.content) } catch {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'ENVELOPE_CONTENT_INVALID: content ids are 1 to MAX_FACT_CONTENT ascending 64-hex digests' }
        }
      }
      if (env.outerNoticeHeader !== undefined) {
        if (!verifyOuterNoticeHeader(env.outerNoticeHeader)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader signature invalid' }
        }
        if (outer.author === null || !equalBytes(env.outerNoticeHeader.signer, outer.author)) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader is not signed by the envelope author' }
        }
        if (env.outerNoticeHeader.epoch !== env.epoch) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader epoch does not match envelope epoch' }
        }
        if (env.outerNoticeHeader.group !== env.label) {
          return { ok: false, code: 'INVALID_SIGNATURE', reason: 'OuterNoticeHeader group does not match envelope label' }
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

    // A withdrawn fact is never sequenced again
    if (log.authority.withdrawn.size > 0 && log.authority.withdrawn.has(factId)) {
      return { ok: false, code: 'UNAUTHORIZED', reason: 'FACT_WITHDRAWN: a moderator withdrew this fact' }
    }

    // Named senders need write; a hidden sender proved key-holding with the epoch mailbox tag. A
    // sender without write may write as a guest (`guest_writes`): replicas decide that from the fact
    // itself, the service checks first and counts guests against the log's guest limits.
    let guest: { readonly account: string | null } | undefined
    if (senderHex !== 'anonymous') {
      if (this.#isSuspended(log, senderHex)) return { ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${senderHex.slice(0, 12)} is suspended on this service` }
      if (!authorityAllows(log.authorityEval, senderHex, 'write', logId)) {
        guest = params.publicFact !== undefined ? await this.#guestOf(log, params.domain, params.publicFact) : undefined
        if (guest === undefined) return { ok: false, code: 'UNAUTHORIZED', reason: `Principal ${senderHex.slice(0, 12)} lacks write capability` }
      }
    }

    // Deduplicate idempotent retries BEFORE charging the ingress rate limit!
    const inBatch = batch.get(factId)
    if (inBatch !== undefined) return inBatch
    const existing = await this.#entryByFactId(log, params.domain, factId)
    if (existing !== null) {
      return { ok: true, entry: existing, statement: (await this.#statementAt(log, params.domain, existing.statementHeight))! }
    }

    // A fold may read the content a fact declares, and every reader fetches it from here: so a fact
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed fact's declarations ride in clear on its envelope)
    {
      const declared = params.publicFact !== undefined ? declaredContent(params.publicFact) : (params.encryptedEnvelope?.content ?? [])
      const absent = await this.#absentContent(logId, declared)
      if (absent !== null) {
        return { ok: false, code: 'CONTENT_UNAVAILABLE', reason: `CONTENT_UNAVAILABLE: the fact declares content ${absent} the log does not hold; put it first (putContent)` }
      }
    }

    const nowMs = this.#tick(log)

    if (guest !== undefined) {
      const refused = this.#countGuestWrite(log, params.publicFact!, senderHex, guest, nowMs)
      if (refused !== null) return refused
    }

    // Datalog tumbling ingress rate window (`FUEL_AND_NOTIFICATIONS_RULES`, §5.1). A hidden sender is
    // rated as its epoch pseudonym, under the same per-member limit, without the service learning who it is.
    if (log.genesis.ingressRateLimit !== undefined) {
      const windowMs = log.genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS
      const bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const rated = hiddenPseudonym !== null ? `pseudonym:${hiddenPseudonym}` : senderHex
      const rateEval = this.#evaluateNotificationsAndRateDatalog(log, label, nowMs, rated, hiddenPseudonym !== null)
      if (!rateEval.contains('rate_allowed', [vString(rated), vInt(BigInt(bucket))])) {
        this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
        return {
          ok: false,
          code: 'INGRESS_RATE_LIMITED',
          principalHex: rated,
          bucket: BigInt(bucket),
          expiredTuples: rateEval.gcStats.expiredTuples,
        }
      }
      log.ingressEvents.push({ principal: rated, eventId: factId, time: nowMs })
      this.#put(LogStoreKeys.ingress(logId), log.ingressEvents)
    }

    const pendingEntry: PendingEntry = {
      pendingIndex: batch.size,
      factId,
      label,
      authorTime,
      senderHex,
      outerNoticeHeader,
      ...(params.publicFact !== undefined ? { publicFact: params.publicFact } : {}),
      ...(params.encryptedEnvelope !== undefined ? { encryptedEnvelope: params.encryptedEnvelope } : {}),
    }
    batch.set(factId, pendingEntry)
    return pendingEntry
  }

  async #commitEntries(
    log: HostLogState,
    logId: string,
    dom: HostDomainRuntime,
    domain: string,
    pending: readonly PendingEntry[],
  ): Promise<{ readonly entries: readonly StoredLogEntry[]; readonly statement: DomainSettlementStatement }> {
    const nowMs = this.#tick(log)
    const first = dom.nextPosition
    dom.nextPosition += pending.length
    const prevStmt = dom.tip!
    const nextHeight = prevStmt.height + 1
    const entries: StoredLogEntry[] = pending.map((p, i) => ({
      position: first + i,
      domain,
      label: p.label,
      factId: p.factId,
      authorTime: p.authorTime,
      statementHeight: nextHeight,
      ...(p.publicFact !== undefined ? { publicFact: p.publicFact } : {}),
      ...(p.encryptedEnvelope !== undefined ? { encryptedEnvelope: p.encryptedEnvelope } : {}),
    }))
    const deltaRoot = await buildProllyTree(this.cas, entries.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    await this.#retain(logId, [deltaRoot])
    let authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
    if (nowMs - authStmt.time > dom.tracker.contract.maxLinkLagMs) {
      authStmt = (await this.#commitAuthorityHeight(log, nowMs, [])).statement
    }
    const links: CommittedDependencyLinks = {
      authorityHeight: authStmt.height,
      authorityStatementHash: computeStatementHash(authStmt),
      ...(log.authority.imports.size > 0 ? { foreignImports: foreignImportLinks(log) } : {}),
    }

    const watermarkLag = dom.spec.watermarkLagMs ?? 0
    const stmt = this.#sign({
      v: 1,
      log: logId,
      domain,
      contract: dom.tracker.contract.contractId,
      epoch: dom.tracker.contract.epoch,
      height: nextHeight,
      predecessor: computeStatementHash(prevStmt),
      from: first,
      to: first + entries.length - 1,
      throughMs: Math.max(0, nowMs - watermarkLag),
      delta: deltaRoot,
      time: nowMs,
      links,
      recoveryFence: dom.tracker.recoveryFence,
    })
    for (const entry of entries) await this.#appendEntry(logId, entry)
    this.#appendStatement(log, domain, stmt, { linkedAuthorityTimeMs: authStmt.time })

    // Deliver Layer-1 position wakeups & Layer-2 opaque tag notices (§9.2)
    for (const [i, entry] of entries.entries()) {
      await this.#dispatchNoticesForEntry(log, entry, pending[i]!.outerNoticeHeader, pending[i]!.senderHex, nowMs)
    }
    return { entries, statement: stmt }
  }

  getLatestCheckpoint(logId: string, domain: string): Promise<LadderCheckpoint | null> {
    return this.#run(async () => {
      const dom = (await this.#getLog(logId)).domains.get(domain)
      if (!dom) return null
      const list = dom.ladder.list()
      return list.length > 0 ? list[list.length - 1]! : null
    })
  }

  /**
   * Add a checkpoint claim to the domain's ladder. The claim must be signed by a writer and name
   * this domain's statement at `height`. Readers still choose whose claims they accept
   * (`trustedClaimers`).
   */
  publishCheckpoint(
    logId: string,
    params: {
      readonly domain: string
      readonly height: number
      readonly stateRoot: string
      /** The single-signed `SignedFact` claim by an owner or admin of the log (`signCheckpointClaim`). */
      readonly claim: SignedFact
      /** The bundle's parts as content on the log (`putContent` first): readers fetch the state from them. */
      readonly bundle?: { readonly roots: readonly string[]; readonly refs: readonly unknown[] }
    },
  ): Promise<LadderCheckpoint> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      this.#assertSequencer(log)
      const dom = log.domains.get(params.domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${params.domain}`)
      const stmt = await this.#statementAt(log, params.domain, params.height)
      if (!stmt) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)

      const drv = checkpointDerivation(logId, params.domain, stmt)
      const claim = params.claim
      const parsedClaims = extractClaimAssertions(claim)
      if (parsedClaims.length === 0) throw new Error('CHECKPOINT_CLAIM_SIGNATURE_INVALID')
      const expectedDrvHash = computeDerivationHash(drv)
      const matched = parsedClaims.find(
        c => c.derivationHash === expectedDrvHash && c.outputRoot === params.stateRoot && c.height === params.height,
      )
      if (!matched) {
        throw new Error('CHECKPOINT_CLAIM_MISMATCH')
      }
      const signerHex = matched.signerHex
      // A checkpoint stands in for the history before it: only the log's owners and admins claim one
      // (a reader checks the role again in the registers the checkpoint carries)
      const role = effectiveRole(log.authority.toRecord(), authorityGenesisOf(log.genesis, log.chain), signerHex)
      if (role !== 'owner' && role !== 'admin') throw new Error('CHECKPOINT_CLAIM_UNAUTHORIZED')
      const bundle = params.bundle
      if (bundle !== undefined) {
        const roots: unknown = bundle.roots
        const refs: unknown = bundle.refs
        if (!Array.isArray(roots) || !Array.isArray(refs) || roots.length === 0 || roots.length > 256 || refs.length !== roots.length
          || roots.some(r => typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) || JSON.stringify(refs).length > 256 * 1024) {
          throw new Error('CHECKPOINT_BUNDLE_INVALID')
        }
        for (const r of roots as string[]) {
          if ((await this.#get<number>(LogStoreKeys.content(logId, r))) === null) throw new Error('CHECKPOINT_BUNDLE_UNKNOWN: put the bundle as content first')
        }
      }
      const cp: LadderCheckpoint = { height: params.height, stateRoot: params.stateRoot, claim, ...(bundle !== undefined ? { bundle: { roots: [...bundle.roots], refs: [...bundle.refs] } } : {}) }
      const before = dom.ladder.list()
      dom.ladder.add(cp)
      await this.#retain(logId, [params.stateRoot, ...(bundle?.roots ?? [])])
      // Checkpoints the ladder thinned out: their content goes, unless a kept one names it too
      const kept = dom.ladder.list()
      const keptRoots = new Set(kept.flatMap(k => [k.stateRoot, ...(k.bundle?.roots ?? [])]))
      for (const gone of before) {
        if (kept.some(k => k.height === gone.height && k.stateRoot === gone.stateRoot)) continue
        for (const r of [gone.stateRoot, ...(gone.bundle?.roots ?? [])]) {
          if (keptRoots.has(r)) continue
          this.#del(LogStoreKeys.logRoot(logId, r))
          this.#del(LogStoreKeys.rootHolder(r, logId))
          this.#del(LogStoreKeys.content(logId, r))
          this.#del(LogStoreKeys.contentComplete(logId, r))
        }
      }
      await this.#pruneHistory(log, params.domain)
      this.#saveDomain(log, params.domain)
      return cp
    })
  }

  /** A domain's settlement statement at `height`, read by key (a checkpoint claim signs over it). */
  getStatement(
    logId: string,
    domain: string,
    height: number,
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<DomainSettlementStatement | null> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      return this.#statementAt(log, domain, height)
    })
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
  ): Promise<{
    readonly entries: readonly StoredLogEntry[]
    readonly nextPosition: number
    /** Entries remain past `nextPosition`: pull again from there. */
    readonly more: boolean
    /** The log's takeovers, so a reader checks statements of every sequencer it has had. */
    readonly takeovers: readonly SequencerTakeover[]
    readonly statements: readonly DomainSettlementStatement[]
    readonly deltaRoots: readonly string[]
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    /**
     * The height of the domain's latest statement: a reader fetches statements past its tip that
     * settle no entry (an exported view, an authority link height) by height (`getStatement`).
     */
    readonly tipHeight: number
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)

      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }

      const limit = Math.max(1, Math.min(PULL_PAGE_ENTRIES, Math.floor(options?.limit ?? PULL_PAGE_ENTRIES)))
      const { after, entries } = await this.#statementEntriesAfter(log, domain, afterPosition, limit)
      const nextPosition = entries.length > 0 ? Math.max(afterPosition, entries[entries.length - 1]!.position) : afterPosition
      // With the statements between, so a reader checks the chain from the one it verified last
      const statements = await this.#pageStatements(log, domain, after, entries)
      return {
        entries,
        nextPosition,
        more: nextPosition < dom.nextPosition - 1,
        takeovers: log.takeovers,
        statements,
        deltaRoots: statements.map(s => s.delta),
        authorityStatement: log.domains.get(AUTHORITY_DOMAIN)!.tip!,
        authorityRoot: log.authorityRoot,
        tipHeight: dom.tip!.height,
      }
    })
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
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<{
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      return this.#negentropy(logId, domain).reconcile(incoming)
    })
  }

  getEntriesByFactIds(
    logId: string,
    domain: string,
    factIds: readonly string[],
    options?: {
      /** Required for a non-public domain: a signed `pull` request by a reader of the log. */
      readonly reader?: SignedHostRequest<{ readonly domain: string }>
    },
  ): Promise<readonly StoredLogEntry[]> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const dom = log.domains.get(domain)
      if (!dom) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      if (dom.spec.label !== 'public') {
        if (options?.reader === undefined || options.reader.body.domain !== domain) throw new Error('PULL_UNAUTHORIZED')
        const checked = await this.#checkRequest(log, options.reader, 'pull', 'read')
        if (!checked.ok) throw new Error(`PULL_UNAUTHORIZED:${checked.reason}`)
      }
      const out: StoredLogEntry[] = []
      for (const id of factIds) {
        const e = await this.#entryByFactId(log, domain, id)
        if (e !== null) out.push(e)
      }
      return out
    })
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
  ): Promise<NoticeSubscription> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const isExport = request.body.group.startsWith('export:')
      if (isExport) {
        const viewName = request.body.group.slice('export:'.length)
        if (viewName.length === 0 || viewName.length > 128 || !/^[a-zA-Z0-9._:-]+$/u.test(viewName)) {
          throw new Error('SUBSCRIPTION_EXPORT_INVALID')
        }
      }
      const checked = await this.#checkRequest(log, request, 'subscribe', isExport ? null : 'read')
      if (!checked.ok) throw new Error(checked.reason)
      let existingForSubscriber = 0
      for (const s of log.subscriptions.values()) {
        if (s.subscriberHex === checked.signerHex) existingForSubscriber += 1
      }
      if (existingForSubscriber >= 64) {
        throw new Error('SUBSCRIPTION_LIMIT_EXCEEDED')
      }
      const hardened = log.genesis.trustAxes.metadata === 'hardened'
      const sub: NoticeSubscription = {
        // From the single-use request, so it stays unique when the log moves to another service
        subscriptionId: `sub-${bytesToHex(sha256Sync(utf8(`${checked.signerHex}:${request.nonce}`))).slice(0, 32)}`,
        logId: request.logId,
        subscriberHex: checked.signerHex,
        group: request.body.group,
        opaqueTags: hardened || isExport ? [] : [...new Set(request.body.opaqueTags)].sort(),
        layer1Wakeups: request.body.layer1Wakeups ?? true,
      }
      log.subscriptions.set(sub.subscriptionId, sub)
      this.#put(LogStoreKeys.subscription(request.logId, sub.subscriptionId), sub)
      return sub
    })
  }

  /** Replace a subscription's tags; only its subscriber may. */
  updateSubscriptionTags(
    request: SignedHostRequest<{ readonly subscriptionId: string; readonly opaqueTags: readonly string[] }>,
  ): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'update_subscription', null)
      if (!checked.ok) throw new Error(checked.reason)
      const { subscriptionId, opaqueTags } = request.body
      const existing = log.subscriptions.get(subscriptionId)
      if (!existing) throw new Error(`SUBSCRIPTION_NOT_FOUND:${subscriptionId}`)
      if (existing.subscriberHex !== checked.signerHex) throw new Error('SUBSCRIPTION_NOT_YOURS')
      const hardened = log.genesis.trustAxes.metadata === 'hardened'
      const updated = { ...existing, opaqueTags: hardened ? [] : [...new Set(opaqueTags)].sort() }
      log.subscriptions.set(subscriptionId, updated)
      this.#put(LogStoreKeys.subscription(request.logId, subscriptionId), updated)
    })
  }

  async #enqueueNotice(subscriberHex: string, notice: DeliveredNotice): Promise<void> {
    this.#put(LogStoreKeys.notice(subscriberHex, notice.logId, await this.#nextSeq()), notice)
  }

  async #dispatchNoticesForEntry(
    log: HostLogState,
    entry: StoredLogEntry,
    outerNoticeHeader: OuterNoticeHeader | undefined,
    senderHex: string,
    nowMs: number,
  ): Promise<void> {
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
          await this.#enqueueNotice(sub.subscriberHex, {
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
        await this.#enqueueNotice(sub.subscriberHex, {
          layer: 1,
          kind: 'position',
          logId: log.genesis.logId,
          group: entry.label,
          position: entry.position,
        })
      }
    }
  }

  /**
   * Hand the request's signer the notices queued for it from one log, each with its `id`. With
   * `consume: false` they stay queued until the signer acknowledges them (`ackNotices`), so a
   * reader that fails part-way loses none; by default they are dropped as they are read.
   */
  deliverNotices(request: SignedHostRequest<{ readonly consume?: boolean }>): Promise<readonly DeliveredNotice[]> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      // An acknowledgement is not a read: it never drains the queue
      if (typeof request.body !== 'object' || request.body === null || 'ids' in request.body) throw new Error('REQUEST_MISMATCH')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const prefix = LogStoreKeys.notices(checked.signerHex, request.logId)
      const queued = await this.#scan(prefix)
      if (request.body.consume !== false) for (const e of queued) this.#del(e.key)
      return queued.map(e => ({ ...decodeRecord<DeliveredNotice>(e.value), id: e.key.slice(prefix.length) }))
    })
  }

  /** Drop the signer's queued notices of one log with these ids (from `deliverNotices`); returns how many it dropped. */
  ackNotices(request: SignedHostRequest<{ readonly ids: readonly string[] }>): Promise<number> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const ids = (request.body as { ids?: unknown } | null)?.ids
      if (!Array.isArray(ids) || ids.length > 4096 || ids.some(id => typeof id !== 'string' || !/^\d{15}$/u.test(id))) throw new Error('NOTICE_ACK_MALFORMED')
      const checked = await this.#checkRequest(log, request, 'deliver_notices', null)
      if (!checked.ok) throw new Error(checked.reason)
      const keys = (ids as string[]).map(id => `${LogStoreKeys.notices(checked.signerHex, request.logId)}${id}`)
      let dropped = 0
      for (const [i, held] of (await this.#getMany<unknown>(keys)).entries()) {
        if (held === null) continue
        this.#del(keys[i]!)
        dropped += 1
      }
      return dropped
    })
  }

  canNotify(logId: string, group: string, senderHex: string): Promise<boolean> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      return this.#canNotifyAt(log, group, senderHex, Math.max(log.clockMs, this.#now()))
    })
  }

  #canNotifyAt(log: HostLogState, group: string, senderHex: string, nowMs: number): boolean {
    const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, nowMs, senderHex)
    return authorityAllows(evalRes, senderHex, 'notify', group)
  }

  /** How many members confirmed a bad notice from `senderHex` in `group`, and whether its notices are revoked. */
  badNoticeStatus(logId: string, group: string, senderHex: string): Promise<{ readonly confirmedCount: number; readonly notifyRevoked: boolean }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const evalRes = this.#evaluateNotificationsAndRateDatalog(log, group, log.clockMs, senderHex)
      const confirmed = evalRes
        .query('confirmed_bad_notice')
        .filter(t => t[0]?.kind === 'string' && t[0].value === group && t[1]?.kind === 'string' && t[1].value === senderHex)
      return { confirmedCount: confirmed.length, notifyRevoked: evalRes.contains('notify_revoked', [vString(group), vString(senderHex)]) }
    })
  }

  // --- Cross-Log Exported Lookup Views & Push Delivery (§8.2) ---

  /**
   * Publish an exported lookup view of a domain (signed `publish_export` request by a principal
   * holding `bind`; the source log's index principals in the default trust of §8.2).
   */
  publishExportedView(
    logId: string,
    request: SignedHostRequest<{
      readonly domain: string
      readonly viewName: string
      /** The whole view; or `changes` to the view's latest cut (O(changed) for the service). */
      readonly entries?: readonly (readonly [string, Uint8Array])[]
      readonly changes?: { readonly set: readonly (readonly [string, Uint8Array])[]; readonly removed: readonly string[] }
      readonly keyMode?: ProllyKeyMode
    }>,
  ): Promise<PublishedExportView> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      this.#assertSequencer(log)
      const checked = await this.#checkRequest(log, request, 'publish_export', 'bind')
      if (!checked.ok) throw new Error(checked.reason)
      const { domain, viewName } = request.body
      const dom = log.domains.get(domain)
      if (!dom || domain === AUTHORITY_DOMAIN) throw new Error(`UNKNOWN_DOMAIN:${domain}`)
      const nowMs = this.#tick(log)
      const keyMode: ProllyKeyMode = request.body.keyMode ?? 'hash-keyed'

      const { entries, changes } = request.body
      if ((entries === undefined) === (changes === undefined)) throw new Error('EXPORT_VIEW_BODY: publish entries or changes')
      let viewRoot: string
      if (entries !== undefined) {
        const prollyEntries = [...new Map(entries).entries()].map(([k, v]) => ({ key: utf8(k), value: v }))
        viewRoot = await buildProllyTree(this.cas, prollyEntries, { keyMode, domain: `export:${viewName}` })
      } else {
        const latest = await this.#get<number>(LogStoreKeys.latestView(logId, viewName))
        const base = latest === null ? null : await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, latest))
        if (!base || base.domain !== domain || base.keyMode !== keyMode) throw new Error(`EXPORT_VIEW_NO_BASE:${viewName} has no ${keyMode} cut in ${domain} to change`)
        viewRoot = await mutateProllyTree(this.cas, base.viewRoot, [
          ...changes!.removed.map(k => ({ type: 'delete' as const, key: utf8(k) })),
          ...changes!.set.map(([k, v]) => ({ type: 'set' as const, key: utf8(k), value: v })),
        ])
      }
      await this.#retain(logId, [viewRoot])

      // Advance the domain statement to anchor this settled exported cut
      const prevStmt = dom.tip!
      const nextHeight = prevStmt.height + 1
      let authStmt = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      if (nowMs - authStmt.time > dom.tracker.contract.maxLinkLagMs) {
        authStmt = (await this.#commitAuthorityHeight(log, nowMs, [])).statement
      }
      const stmt = this.#sign({
        v: 1,
        log: logId,
        domain,
        contract: dom.tracker.contract.contractId,
        epoch: dom.tracker.contract.epoch,
        height: nextHeight,
        predecessor: computeStatementHash(prevStmt),
        from: prevStmt.to,
        to: prevStmt.to,
        throughMs: nowMs,
        delta: viewRoot,
        time: nowMs,
        links: {
          authorityHeight: authStmt.height,
          authorityStatementHash: computeStatementHash(authStmt),
          localViews: { [viewName]: { height: nextHeight, viewRoot } },
        },
        recoveryFence: dom.tracker.recoveryFence,
      })
      this.#appendStatement(log, domain, stmt, { linkedAuthorityTimeMs: authStmt.time })

      const statementHash = computeStatementHash(stmt)
      const drv: DerivationRecord = {
        v: 1,
        format: 'chronolog-drv/v1',
        kind: 'view',
        fnHash: bytesToHex(sha256Sync(utf8(`chronolog/export-view/v3:${viewName}`))),
        inputs: { logId, domain, statementHash },
        params: { viewName, height: nextHeight },
        limits: { maxFuel: 5_000_000 },
      }
      const claim = signClaimFact({
        target: { kind: 'log', logId },
        label: 'public',
        authorPublicKey: this.identity.publicKey,
        signingSeed: this.identity.signingSeed,
        claim: {
          kind: 'state',
          derivationHash: computeDerivationHash(drv),
          outputRoot: viewRoot,
          height: nextHeight,
        },
      })
      const published: PublishedExportView = {
        logId,
        domain,
        viewName,
        height: nextHeight,
        statementHash,
        viewRoot,
        keyMode,
        claim,
        statement: stmt,
      }
      this.#put(LogStoreKeys.view(logId, viewName, nextHeight), published)
      this.#put(LogStoreKeys.latestView(logId, viewName), nextHeight)

      // Push-deliver notice to all target subscribers listening on `export:<viewName>`
      const exportGroup = `export:${viewName}`
      for (const sub of log.subscriptions.values()) {
        if (sub.group === exportGroup) {
          await this.#enqueueNotice(sub.subscriberHex, { layer: 1, kind: 'position', logId, group: exportGroup, position: nextHeight })
        }
      }
      return published
    })
  }

  proveExportedViewLookup(
    logId: string,
    viewName: string,
    key: Uint8Array,
    atHeight?: number,
  ): Promise<ExportedViewLookupBundle> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, atHeight)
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
        takeovers: log.takeovers,
      }
    })
  }

  /**
   * A page of an `order-keyed` exported view at a cut (the latest by default, or `atHeight`), with
   * the statement settling it: its entries in key order after `after`, or with `since` only those
   * that changed since the cut at that height (O(changed) to find). What a target needs to import a
   * delegation view, and to follow it. Public, as lookups of the view are.
   */
  readExportedView(
    logId: string,
    viewName: string,
    options: { readonly atHeight?: number; readonly since?: number; readonly after?: Uint8Array; readonly limit?: number } = {},
  ): Promise<ExportedViewPage> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const view = await this.#exportedView(logId, viewName, options.atHeight)
      if (view.keyMode !== 'order-keyed') throw new Error(`EXPORT_VIEW_NOT_ENUMERABLE:${viewName} is hash-keyed`)
      const limit = Math.max(1, Math.min(options.limit ?? MAX_EXPORTED_VIEW_READ, MAX_EXPORTED_VIEW_READ))
      const after = options.after
      let found: { readonly key: Uint8Array; readonly value: Uint8Array | null }[]
      if (options.since === undefined) {
        const range = await rangeProllyEntries(this.cas, view.viewRoot, { ...(after !== undefined ? { start: after, startInclusive: false } : {}), limit })
        found = range.map(e => ({ key: e.key, value: e.value }))
      } else {
        const from = await this.#exportedView(logId, viewName, options.since)
        const diff = await diffProllyTreeHashes(this.cas, from.viewRoot, view.viewRoot)
        const keys = [...diff.added, ...diff.changed.map(c => ({ key: c.key, valueHash: c.newValueHash })), ...diff.removed.map(r => ({ key: r.key, valueHash: null }))]
          .filter(e => after === undefined || compareBytes(e.key, after) > 0)
          .sort((a, b) => compareBytes(a.key, b.key))
          .slice(0, limit)
        found = []
        for (const e of keys) found.push({ key: e.key, value: e.valueHash === null ? null : (await this.cas.get(e.valueHash))!.bytes })
      }
      // Within a page of bytes (at least one entry); the next page goes on after the last
      const entries: { readonly key: Uint8Array; readonly value: Uint8Array | null }[] = []
      let bytes = 0
      for (const e of found) {
        const size = e.key.byteLength + (e.value?.byteLength ?? 0)
        if (entries.length > 0 && bytes + size > EXPORTED_VIEW_PAGE_BYTES) break
        entries.push(e)
        bytes += size
      }
      const more = entries.length < found.length || found.length === limit
      return { ...view, entries, next: more && entries.length > 0 ? entries[entries.length - 1]!.key : null, takeovers: log.takeovers }
    })
  }

  async #exportedView(logId: string, viewName: string, atHeight: number | undefined): Promise<PublishedExportView> {
    const height = atHeight ?? (await this.#get<number>(LogStoreKeys.latestView(logId, viewName)))
    if (height === null) throw new Error(`EXPORT_VIEW_NOT_FOUND:${viewName}`)
    const view = await this.#get<PublishedExportView>(LogStoreKeys.view(logId, viewName, height))
    if (!view) throw new Error(`EXPORT_VIEW_HEIGHT_NOT_FOUND:${viewName}@${height}`)
    return view
  }

  /** Prove a group epoch's on-log keys against the latest authority root. */
  proveGroupEpoch(
    logId: string,
    group: string,
    epoch: number,
  ): Promise<{
    readonly authorityStatement: DomainSettlementStatement
    readonly authorityRoot: string
    readonly takeovers: readonly SequencerTakeover[]
    readonly proof: ProllyProof
  }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const proof = await proveProllyLookup(this.cas, log.authorityRoot, groupEpochLookupKey(group, epoch))
      return { authorityStatement: log.domains.get(AUTHORITY_DOMAIN)!.tip!, authorityRoot: log.authorityRoot, takeovers: log.takeovers, proof }
    })
  }

  /** A log's genesis: anyone checks it against the log id with `computeGenesisLogId`. */
  genesisOf(logId: string): Promise<DomainLogGenesis> {
    return this.#run(async () => (await this.#getLog(logId)).genesis)
  }

  /** A log's sequencer takeovers, oldest first: with its genesis, who sequences each epoch (`sequencerChainOf`). */
  takeoversOf(logId: string): Promise<readonly SequencerTakeover[]> {
    return this.#run(async () => (await this.#getLog(logId)).takeovers)
  }

  /**
   * Learn of takeovers past the ones this service holds for a log: anyone may hand them over, since
   * each is signed under the genesis takeover clause. A service the chain moves past stops
   * sequencing the log (`LOG_HANDED_OVER`) and serves the chain to its readers, who follow it to
   * the new sequencer. Returns who sequences the log now.
   */
  noteTakeovers(logId: string, takeovers: readonly SequencerTakeover[]): Promise<{ readonly epoch: number; readonly sequencerHex: string }> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      const held = log.takeovers.map(t => computeStatementHash(t.statement))
      if (takeovers.length < held.length || held.some((h, i) => computeStatementHash(takeovers[i]!.statement) !== h)) {
        throw new Error('TAKEOVERS_DIVERGE: the chain does not extend the takeovers this service holds')
      }
      if (takeovers.length > held.length) {
        log.chain = sequencerChainOf(log.genesis, takeovers, { nowMs: this.#now() })
        log.takeovers = takeovers
        this.#saveMeta(log)
        // Pulls now answer the new takeovers: listeners hear it (the settlement mark counts takeovers)
        this.#appended.add(logId)
      }
      return { epoch: log.chain.epoch, sequencerHex: log.chain.sequencerHex }
    })
  }

  // --- Sequencer takeover ---

  /**
   * Who may export a log for a handover: a signer of its takeover clause. An export freezes the
   * log's writes, and only those principals can complete a handover, so nobody else (an admin
   * included) may start one.
   */
  async #authorizeExport(log: HostLogState, request: SignedHostRequest): Promise<void> {
    const checked = await this.#checkRequest(log, request, 'export_log', null)
    if (!checked.ok) throw new Error(checked.reason)
    const clause = takeoverClauseOf(log.genesis)
    if (clause === null) throw new Error('EXPORT_NO_TAKEOVER_CLAUSE: the genesis names no takeover clause, so no handover can complete')
    if (!clause.governedSigners.includes(checked.signerHex) && !(clause.timedStandbys ?? []).includes(checked.signerHex)) {
      throw new Error('REQUEST_UNAUTHORIZED:export')
    }
  }

  /** Keep `log` frozen for a handover from now, within the handover's overall cap. */
  #freezeForHandover(log: HostLogState, anchorHash: string): void {
    const now = this.#now()
    const ongoing = log.frozen !== null && log.frozen.anchorHash === anchorHash && log.frozen.until > now
    const since = ongoing ? (log.frozen!.since ?? now) : now
    const until = Math.min(now + HANDOVER_FREEZE_MS, since + HANDOVER_MAX_FREEZE_MS)
    if (until <= now) throw new Error('EXPORT_FREEZE_EXHAUSTED: this handover held the log frozen as long as one may')
    log.frozen = { anchorHash, until, since }
    this.#saveMeta(log)
  }

  /**
   * One page of a log for a successor (`beginAdoption`, `adoptRecords`; `transferLog` drives the
   * whole handover). The first page (no `after`) freezes the log at its latest authority statement,
   * the anchor a takeover goes on from: writes are refused for `HANDOVER_FREEZE_MS` after each page,
   * so every page reads the log as of that anchor; a later page must name the anchor (`anchorHash`).
   * A service opened over a copy of a failed service's store can export it too: nothing here needs
   * the outgoing sequencer's key. The request is signed by someone who may take the log over (a
   * governed signer or timed standby of its takeover clause) or by an admin of the log.
   */
  exportLog(request: SignedHostRequest<{ readonly after?: string; readonly anchorHash?: string }>): Promise<LogExportPage> {
    return this.#run(async () => {
      const logId = request.logId
      const log = await this.#getLog(logId)
      if (request.body !== null && typeof request.body === 'object' && ('hashes' in request.body || 'abort' in request.body)) {
        throw new Error('EXPORT_LOG_INVALID: exportCasNodes or abort requests cannot be replayed to exportLog')
      }
      await this.#authorizeExport(log, request)
      const anchor = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      const anchorHash = computeStatementHash(anchor)
      const after = request.body.after
      if (after !== undefined) {
        const frozen = log.frozen !== null && log.frozen.anchorHash === anchorHash
        if (request.body.anchorHash !== anchorHash || !frozen) {
          throw new Error('EXPORT_STALE: the log moved past the anchor of this export; start again')
        }
      }
      this.#freezeForHandover(log, anchorHash)
      if (after === undefined) {
        // A new export: its roots are read afresh when the successor starts on the state
        this.#exportableNodes.delete(logId)
        this.#exportableComplete.delete(logId)
      }

      // Records in key order from `after`, up to a page of bytes (at least one record)
      const prefix = LogStoreKeys.log(logId)
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      const records: BytesStoreEntry[] = []
      let bytes = 0
      let next: string | null = null
      const start = after === undefined ? undefined : `${prefix}${after}`
      for await (const e of this.store.iteratePrefix(prefix, start === undefined ? undefined : { after: start })) {
        if (start !== undefined && e.key <= start) continue
        const key = e.key.slice(prefix.length)
        if (!TRANSFERRED_RECORDS.test(key)) continue
        if (records.length > 0 && bytes + e.value.byteLength > HANDOVER_PAGE_BYTES) {
          next = records[records.length - 1]!.key
          break
        }
        records.push({ key, value: e.value })
        bytes += e.value.byteLength
      }
      const domainTips: Record<string, { height: number; statementHash: string }> = {}
      for (const [name, dom] of log.domains) {
        if (name !== AUTHORITY_DOMAIN) domainTips[name] = { height: dom.tip!.height, statementHash: computeStatementHash(dom.tip!) }
      }
      const notices: { subscriberHex: string; notice: DeliveredNotice }[] = []
      if (next === null) {
        for (const sub of new Set([...log.subscriptions.values()].map(x => x.subscriberHex))) {
          for (const e of await this.#scan(LogStoreKeys.notices(sub, logId))) {
            notices.push({ subscriberHex: sub, notice: decodeRecord<DeliveredNotice>(e.value) })
          }
        }
      }
      const roots = (await this.#scan(LogStoreKeys.logRoots(logId))).map(e => e.key.slice(LogStoreKeys.logRoots(logId).length))
      return { genesis: log.genesis, takeovers: log.takeovers, anchor, domainTips, roots, records, next, notices }
    })
  }

  /** End a handover export early: the log takes writes again (`transferLog` calls it when it fails). */
  abortExport(request: SignedHostRequest<{ readonly abort: true }>): Promise<void> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      if (request.body?.abort !== true) throw new Error('EXPORT_ABORT_INVALID')
      await this.#authorizeExport(log, request)
      if (log.frozen === null) return
      log.frozen = null
      this.#saveMeta(log)
    })
  }

  /**
   * CAS nodes a successor asks for by hash while adopting a log (`adoptCasNodes` names them), up to
   * a batch of bytes. A log may retain roots this service never held (a checkpoint whose state
   * lives in another mirror): those come back in `absent`, for the successor to stop asking.
   */
  exportCasNodes(
    request: SignedHostRequest<{ readonly hashes: readonly string[]; readonly encodings?: readonly string[] }>,
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      await this.#authorizeExport(log, request)
      const hashes: unknown = request.body.hashes
      if (!Array.isArray(hashes) || hashes.length > 4096 || !hashes.every((h): h is string => typeof h === 'string')) {
        throw new Error('EXPORT_CAS_INVALID')
      }
      // The walk of a large state can outlast a freeze: each batch keeps the export's freeze on
      if (log.frozen !== null && log.frozen.until > this.#now()) this.#freezeForHandover(log, log.frozen.anchorHash)
      // Only nodes of this log's state go out. A successor walks down from the retained roots, so
      // what it asks for is a root or a link of a node it was sent: the set grows as nodes go out,
      // O(1) a hash. Only a service restarted mid-walk computes the whole closure, once.
      let allowedHashes = this.#exportableNodes.get(request.logId)
      if (allowedHashes === undefined) {
        const retainedRoots = (await this.#scan(LogStoreKeys.logRoots(request.logId)))
          .map(e => e.key.slice(LogStoreKeys.logRoots(request.logId).length))
        allowedHashes = new Set(retainedRoots)
        this.#exportableNodes.set(request.logId, allowedHashes)
      }
      if (hashes.some(h => !allowedHashes.has(h)) && !this.#exportableComplete.has(request.logId)) {
        const retainedRoots = (await this.#scan(LogStoreKeys.logRoots(request.logId)))
          .map(e => e.key.slice(LogStoreKeys.logRoots(request.logId).length))
        for (const h of await this.cas.reachable(retainedRoots)) allowedHashes.add(h)
        this.#exportableComplete.add(request.logId)
      }
      const out: TransferredCasNode[] = []
      const absent: string[] = []
      let bytes = 0
      for (const hash of hashes) {
        if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('EXPORT_CAS_INVALID')
        if (!allowedHashes.has(hash)) {
          absent.push(hash)
          continue
        }
        const encoded = await this.cas.getRaw(hash)
        if (encoded === null) {
          absent.push(hash)
          continue
        }
        if (out.length > 0 && bytes + encoded.byteLength > HANDOVER_PAGE_BYTES) break
        const partition = (await this.store.get(`cas/pub/${hash}`)) !== null ? 'public' : 'private'
        for (const link of decodeCasNode(encoded).links) allowedHashes.add(link)
        // A public node stored compressed may leave as it is stored; a private one goes plain.
        const body = partition === 'public' && acceptsDeflate(request.body) ? (await this.cas.getTransferBody(hash))?.body ?? encoded : encoded
        out.push({ hash, encoded: body, partition })
        bytes += encoded.byteLength
      }
      return { nodes: out, absent }
    })
  }

  async #staging(logId: string, request: SignedHostRequest<{ readonly step: AdoptionStep }>, step: AdoptionStep): Promise<StoredAdoption> {
    const staging = await this.#get<StoredAdoption>(LogStoreKeys.staging(logId))
    if (staging === null) throw new Error('ADOPTION_NOT_BEGUN: call beginAdoption first')
    await this.#checkAdoptionRequest(staging.genesis, request, step)
    return staging
  }

  /**
   * A handover step must be asked for by someone the log trusts with its sequencer: a principal its
   * takeover clause names (governed signer or timed standby), or this service itself. Anyone else
   * could otherwise wipe a staged handover, fill the store, or plant records in it.
   */
  async #checkAdoptionRequest(
    genesis: DomainLogGenesis,
    request: SignedHostRequest<{ readonly step: AdoptionStep }> | undefined,
    step: AdoptionStep,
  ): Promise<string> {
    const logId = genesis.logId
    if (request === undefined) throw new Error('ADOPT_UNAUTHORIZED: a signed adopt_log request is required')
    if (request.action !== 'adopt_log' || request.logId !== logId || request.body?.step !== step) {
      throw new Error('ADOPT_UNAUTHORIZED: REQUEST_MISMATCH')
    }
    if (!verifyHostRequestSignature(request)) throw new Error('ADOPT_UNAUTHORIZED: REQUEST_SIGNATURE_INVALID')
    const signerHex = bytesToHex(request.signer)
    const clause = takeoverClauseOf(genesis)
    const trusted = new Set([this.identity.publicKeyHex, ...(clause?.governedSigners ?? []), ...(clause?.timedStandbys ?? [])])
    if (!trusted.has(signerHex)) throw new Error('ADOPT_UNAUTHORIZED: not a takeover principal of this log')
    const nonceKey = `adopt:${logId}:${signerHex}:${request.nonce}`
    const fresh = await this.#checkFresh(nonceKey, request.issuedAtMs)
    if (fresh !== null) throw new Error(`ADOPT_UNAUTHORIZED: REQUEST_${fresh}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return signerHex
  }

  /**
   * Begin carrying on a log as its new sequencer, after a takeover (`createTakeover`) names this
   * service. Pages of the log (`adoptRecords`) and its CAS nodes (`adoptCasNodes`) follow, then
   * `completeAdoption` checks them against the takeover before the log opens here. Beginning again
   * with the same takeovers resumes; other takeovers need `abortAdoption` first.
   */
  beginAdoption(params: {
    readonly genesis: DomainLogGenesis
    readonly takeovers: readonly SequencerTakeover[]
    readonly request: SignedHostRequest<{ readonly step: AdoptionStep }>
  }): Promise<{ readonly logId: string }> {
    return this.#run(async () => {
      const { genesis, takeovers } = params
      const logId = genesis.logId
      if (genesis.v !== 1 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      if (
        this.#logs.has(logId) ||
        (await this.#getBytes(LogStoreKeys.meta(logId))) !== null ||
        (await this.#getBytes(LogStoreKeys.restoring(logId))) !== null
      ) {
        throw new Error('LOG_EXISTS: this service already holds the log')
      }
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      if (takeovers.length === 0 || chain.sequencerHex !== this.identity.publicKeyHex) {
        throw new Error('ADOPT_NOT_SUCCESSOR: the takeovers do not hand the log to this service')
      }
      const driverHex = await this.#checkAdoptionRequest(genesis, params.request, 'begin')
      const last = computeStatementHash(takeovers[takeovers.length - 1]!.statement)
      const existing = await this.#get<StoredAdoption>(LogStoreKeys.staging(logId))
      if (existing !== null && computeStatementHash(existing.takeovers[existing.takeovers.length - 1]!.statement) !== last) {
        throw new Error('ADOPTION_IN_PROGRESS: another adoption of this log is staged; abortAdoption first')
      }
      if (existing === null) this.#put(LogStoreKeys.staging(logId), { genesis, takeovers, driverHex } satisfies StoredAdoption)
      return { logId }
    })
  }

  /** Stage a page of the log's records (`exportLog`), indexing its facts as they arrive. */
  adoptRecords(logId: string, records: readonly BytesStoreEntry[], request: SignedHostRequest<{ readonly step: AdoptionStep }>): Promise<void> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'records')
      if (records.length > 100_000) throw new Error('ADOPT_PAGE_TOO_LARGE')
      for (const rec of records) {
        if (!TRANSFERRED_RECORDS.test(rec.key)) throw new Error(`ADOPT_RECORD_INVALID:${rec.key}`)
        // This service keeps its own clock and ingress windows: an outgoing service's (or anyone's)
        // would otherwise set its clock, which only moves forward, or its rate state
        if (rec.key === 'clock' || rec.key === 'ingress') continue
        this.#tx_().set(`${LogStoreKeys.log(logId)}${rec.key}`, Uint8Array.from(rec.value))
        const fact = /^d\/([^/]+)\/f\/([0-9a-f]+)$/u.exec(rec.key)
        if (fact !== null) {
          const domain = decodeURIComponent(fact[1]!)
          await this.#negentropy(logId, domain).insert({ timestamp: decodeRecord<{ readonly authorTime: number }>(rec.value).authorTime, id: fact[2]! })
        }
      }
    })
  }

  /**
   * Stage CAS nodes of the log (each checked against its hash) and answer which of their links,
   * and of `want`, this service still lacks: the successor asks the outgoing service for those
   * (`exportCasNodes`) until nothing is missing.
   */
  adoptCasNodes(
    logId: string,
    nodes: readonly TransferredCasNode[],
    want: readonly string[],
    request: SignedHostRequest<{ readonly step: AdoptionStep }>,
  ): Promise<{ readonly missing: readonly string[] }> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'cas')
      if (nodes.length > 4096 || want.length > 4096) throw new Error('ADOPT_PAGE_TOO_LARGE')
      const candidates = new Set<string>(want)
      const inflate = { inflated: 0 }
      for (const n of nodes) {
        const encoded = plainCasTransferBody(n.hash, n.encoded, this.cas.maxChunkBytes + 65_536, inflate)
        await this.cas.putRaw(n.hash, encoded, n.partition === 'public' ? 'public' : 'private')
        for (const link of decodeCasNode(encoded).links) candidates.add(link)
      }
      const missing: string[] = []
      for (const hash of candidates) if ((await this.cas.getRaw(hash)) === null) missing.push(hash)
      return { missing }
    })
  }

  /**
   * Open the staged log here. Its records must be the log as of the takeover's anchor: the authority
   * tip is the anchor, the registers rebuild the anchor's authority root, the domain tips are the
   * ones the takeover names, each signed by the outgoing chain, and every root it retains is held.
   */
  completeAdoption(
    logId: string,
    params: { readonly roots: readonly string[]; readonly notices: LogExportPage['notices'] },
    request: SignedHostRequest<{ readonly step: AdoptionStep }>,
  ): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const { genesis, takeovers } = await this.#staging(logId, request, 'complete')
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      const takeover = takeovers[takeovers.length - 1]!
      const prior = sequencerChainOf(genesis, takeovers.slice(0, -1), { nowMs: this.#now() })
      const tips = domainTipsOf(takeover.statement)!

      const meta: StoredLogMeta = { genesis, takeovers: takeovers.slice(0, -1), deleted: false, frozen: null }
      this.#put(LogStoreKeys.meta(logId), meta)
      const log = await this.#load(logId)
      if (log === null) throw new Error('ADOPT_INCOMPLETE')

      const authDom = log.domains.get(AUTHORITY_DOMAIN)!
      if (authDom.tip === null || computeStatementHash(authDom.tip) !== computeStatementHash(takeover.anchor)) {
        throw new Error('ADOPT_ANCHOR_MISMATCH: the staged log is not the log as of the takeover anchor')
      }
      if ((await this.#indexAuthority(log, log.authorityEval, log.authority)) !== log.authorityRoot || log.authorityRoot !== takeover.anchor.context?.['authorityRoot']) {
        throw new Error('ADOPT_AUTHORITY_MISMATCH: the registers do not rebuild the anchor authority root')
      }
      if (tips.size !== genesis.domains.length) throw new Error('ADOPT_TIPS_MISMATCH: the takeover must name every domain tip')
      for (const [name, dom] of log.domains) {
        if (name === AUTHORITY_DOMAIN) continue
        const tip = tips.get(name)
        if (tip === undefined || dom.tip === null || dom.tip.height !== tip.height || computeStatementHash(dom.tip) !== tip.statementHash) {
          throw new Error(`ADOPT_TIPS_MISMATCH:${name}`)
        }
        if (!statementInChain(prior, dom.tip)) throw new Error(`ADOPT_TIP_UNSIGNED:${name}`)
      }
      for (const root of params.roots) {
        if ((await this.cas.getRaw(root)) === null) throw new Error(`ADOPT_CAS_INCOMPLETE:${root}`)
      }

      // Settle the takeover on the authority domain, then sequence every domain in the new epoch
      const clause = takeoverClauseOf(genesis)
      const self = this.identity.publicKeyHex
      authDom.tracker = DomainSettlementTracker.restore(
        authDom.tracker.snapshot(),
        makeSequencerContract(logId, AUTHORITY_DOMAIN, prior.sequencerHex, 'arrival', 0, prior.epoch, clause),
      )
      this.#appendStatement(log, AUTHORITY_DOMAIN, takeover.statement, {
        successorContract: makeSequencerContract(logId, AUTHORITY_DOMAIN, self, 'arrival', 0, chain.epoch, clause),
        // A timed takeover's delay is measured on this service's clock, never the standby's
        nowMs: this.#now(),
      })
      for (const [name, dom] of log.domains) {
        if (name === AUTHORITY_DOMAIN) continue
        dom.tracker = DomainSettlementTracker.restore(
          dom.tracker.snapshot(),
          makeSequencerContract(logId, name, self, dom.spec.order, dom.spec.watermarkLagMs ?? 0, chain.epoch, clause),
        )
        this.#saveDomain(log, name)
      }
      for (const n of params.notices) {
        if (n.notice.logId !== logId || ![...log.subscriptions.values()].some(x => x.subscriberHex === n.subscriberHex)) {
          throw new Error('ADOPT_NOTICE_INVALID')
        }
        await this.#enqueueNotice(n.subscriberHex, n.notice)
      }
      log.takeovers = takeovers
      log.chain = chain
      log.authorityClaim = this.#authorityClaim(log, takeover.statement, log.authorityRoot)
      this.#saveAuthority(log)
      this.#saveMeta(log)
      // Its listeners pull the log from this sequencer now
      this.#appended.add(logId)
      this.#del(LogStoreKeys.staging(logId))
      await this.#retain(logId, params.roots)
      this.#tick(log)
      return genesis
    })
  }

  /** Drop a staged adoption, a batch of records per call: call again until it answers `done`. */
  abortAdoption(logId: string, request: SignedHostRequest<{ readonly step: AdoptionStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      await this.#staging(logId, request, 'abort')
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      let removed = 0
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key === LogStoreKeys.staging(logId)) continue
        this.#del(e.key)
        if (++removed >= 5_000) return { done: false }
      }
      this.#del(LogStoreKeys.staging(logId))
      return { done: true }
    })
  }

  // --- Restoring a log from a replica ---

  /**
   * A restore step must be a fresh signed `restore_log` request for this step. Anyone may stage
   * history (it is checked statement by statement against this service's own signatures, so only
   * the log's real history can be staged); opening it needs an admin (`completeRestore`).
   */
  async #checkRestoreRequest(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }> | undefined, step: RestoreStep): Promise<string> {
    if (request === undefined) throw new Error('RESTORE_UNAUTHORIZED: a signed restore_log request is required')
    if (request.action !== 'restore_log' || request.logId !== logId || request.body?.step !== step) {
      throw new Error('RESTORE_UNAUTHORIZED: REQUEST_MISMATCH')
    }
    if (!verifyHostRequestSignature(request)) throw new Error('RESTORE_UNAUTHORIZED: REQUEST_SIGNATURE_INVALID')
    const signerHex = bytesToHex(request.signer)
    const nonceKey = `restore:${logId}:${signerHex}:${request.nonce}`
    const fresh = await this.#checkFresh(nonceKey, request.issuedAtMs)
    if (fresh !== null) throw new Error(`RESTORE_UNAUTHORIZED: REQUEST_${fresh}`)
    this.#useNonce(nonceKey, request.issuedAtMs)
    return signerHex
  }

  async #restoreProgress(genesis: DomainLogGenesis): Promise<RestoreProgress> {
    const out: Record<string, { height: number; to: number }> = {}
    for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(genesis.logId, spec.domain))
      out[spec.domain] = { height: head?.tip?.height ?? -1, to: head?.tip?.to ?? 0 }
    }
    return out
  }

  /**
   * Begin restoring a log this service sequenced and no longer holds (its store was lost or the log
   * deleted, `deleteLog`), from a replica that holds its whole history (`LogSession.restoreHost`,
   * driven by `restoreLog`). The genesis must hash to the log id and its sequencer chain (with
   * `takeovers`) must end at this service. Pages of history follow (`restoreRecords`), checked as
   * they arrive; `completeRestore` opens the log. Beginning again with the same takeovers resumes
   * and answers how far the staged history goes. Refused while the log is open, adopted or holds
   * any record but a deleted log's meta.
   */
  beginRestore(params: {
    readonly genesis: DomainLogGenesis
    readonly takeovers: readonly SequencerTakeover[]
    readonly request: SignedHostRequest<{ readonly step: RestoreStep }>
  }): Promise<RestoreProgress> {
    return this.#run(async () => {
      const { genesis, takeovers } = params
      const logId = genesis.logId
      if (genesis.v !== 1 || computeGenesisLogId(genesis) !== logId) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      if (chain.sequencerHex !== this.identity.publicKeyHex) {
        throw new Error('RESTORE_NOT_SEQUENCER: the log\'s sequencer chain does not end at this service')
      }
      await this.#checkRestoreRequest(logId, params.request, 'begin')
      const existing = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (existing !== null) {
        const hashes = (list: readonly SequencerTakeover[]) => list.map(t => computeStatementHash(t.statement)).join(',')
        if (hashes(existing.takeovers) !== hashes(takeovers)) {
          throw new Error('RESTORE_IN_PROGRESS: a restore of this log with other takeovers is staged; abortRestore first')
        }
        return this.#restoreProgress(existing.genesis)
      }
      const meta = await this.#get<StoredLogMeta>(LogStoreKeys.meta(logId))
      const cached = this.#logs.get(logId)
      if ((meta !== null && !meta.deleted) || (cached !== undefined && !cached.deleted)) {
        throw new Error('LOG_EXISTS: this service holds the log')
      }
      if ((await this.#getBytes(LogStoreKeys.staging(logId))) !== null) throw new Error('LOG_EXISTS: the log is being adopted')
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key !== LogStoreKeys.meta(logId)) throw new Error('RESTORE_STORE_NOT_EMPTY: records of the log remain here')
      }
      this.#put(LogStoreKeys.restoring(logId), { genesis, takeovers, evalEpoch: 1, evalTimeMs: genesis.createdAtMs } satisfies StoredRestore)
      this.#put(LogStoreKeys.auth(logId), { root: '', claim: null } satisfies StoredAuthority)
      this.#putRegisterRows(logId, null, AuthorityRegisters.initial(authorityGenesisOf(genesis)))
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Stage a page of one domain's history (the authority's first: every statement of a domain links
   * an authority height, which must be staged). Each statement must be the next of its domain:
   * signed in the log's sequencer chain (this service's key, or a predecessor's the takeovers hand
   * the log on from), naming its predecessor's hash, settling the positions that follow on (or
   * none), with the entries it settles on the page and its delta root recomputed from them, and
   * linking a staged authority statement. Authority facts are replayed as the service applied them,
   * and every authority statement's committed root must be rebuilt. Nothing is signed or changed:
   * the statements and entries are kept as given. A page already staged (a retry) is skipped.
   */
  restoreRecords(logId: string, page: RestorePage, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<RestoreProgress> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      await this.#checkRestoreRequest(logId, request, 'records')
      const { genesis, takeovers } = staged
      const raw = page as { readonly domain?: unknown; readonly statements?: unknown; readonly entries?: unknown } | null
      const domain = raw?.domain
      if (
        typeof domain !== 'string' ||
        !Array.isArray(raw?.statements) ||
        !Array.isArray(raw.entries) ||
        raw.statements.length > RESTORE_PAGE_STATEMENTS ||
        raw.entries.length > RESTORE_PAGE_ENTRIES
      ) {
        throw new Error('RESTORE_PAGE_INVALID')
      }
      const pageStatements: readonly DomainSettlementStatement[] = page.statements
      const pageEntries: readonly StoredLogEntry[] = page.entries
      const spec = domain === AUTHORITY_DOMAIN ? AUTHORITY_SPEC : genesis.domains.find(d => d.domain === domain)
      if (spec === undefined) throw new Error(`RESTORE_UNKNOWN_DOMAIN:${domain}`)
      const isAuthority = domain === AUTHORITY_DOMAIN
      const chain = sequencerChainOf(genesis, takeovers, { nowMs: this.#now() })
      const clause = takeoverClauseOf(genesis)
      const contractAt = (epoch: number): SettlementContract => {
        const sequencerHex = chain.sequencers.get(epoch)
        if (sequencerHex === undefined) throw new Error(`RESTORE_STATEMENT_UNSIGNED:${domain}: no sequencer for epoch ${epoch}`)
        return makeSequencerContract(logId, domain, sequencerHex, spec.order, spec.watermarkLagMs ?? 0, epoch, clause)
      }
      const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, domain))
      let tracker = head !== null ? DomainSettlementTracker.restore(head.tracker) : new DomainSettlementTracker(contractAt(1))
      let tip = head?.tip ?? null
      const auth = isAuthority ? await this.#get<StoredAuthority>(LogStoreKeys.auth(logId)) : null
      if (isAuthority && auth === null) throw new Error('RESTORE_NOT_BEGUN: the staged authority is missing')
      const stored = auth !== null ? await this.#readRegisterRows(logId) : null
      let registers = stored?.registers ?? null
      let root = auth?.root ?? ''
      // Each height's root is built from the previous one's index (the page's first, whole)
      let index: AuthorityIndexState | null = null
      let { evalEpoch, evalTimeMs } = staged
      const genesisAt = (epoch: number) => authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, epoch)

      const byHeight = new Map<number, StoredLogEntry[]>()
      for (const e of pageEntries) {
        if (e === null || typeof e !== 'object' || !Number.isSafeInteger(e.statementHeight)) throw new Error('RESTORE_PAGE_INVALID')
        const list = byHeight.get(e.statementHeight) ?? []
        list.push(e)
        byHeight.set(e.statementHeight, list)
      }
      let taken = 0
      for (const st of pageStatements) {
        if (st === null || typeof st !== 'object' || !Number.isSafeInteger(st.height)) throw new Error('RESTORE_PAGE_INVALID')
        const at = `${domain}@${st.height}`
        const covered = (byHeight.get(st.height) ?? []).sort((a, b) => a.position - b.position)
        byHeight.delete(st.height)
        taken += covered.length
        if (tip !== null && st.height <= tip.height) {
          // A page sent again: it must be the history already staged
          const held = await this.#get<DomainSettlementStatement>(LogStoreKeys.statement(logId, domain, st.height))
          if (held === null || computeStatementHash(held) !== computeStatementHash(st)) throw new Error(`RESTORE_CONFLICT:${at}`)
          continue
        }
        const checked = await checkHistoryStatement({
          genesis,
          chain,
          spec,
          prev: tip === null ? HISTORY_CHAIN_START : { height: tip.height, hash: computeStatementHash(tip), to: tip.to },
          statement: st,
          entries: covered,
          cas: this.cas,
        })
        if ('problem' in checked) {
          switch (checked.problem) {
            case 'out_of_order': throw new Error(`RESTORE_STATEMENT_OUT_OF_ORDER:${at}`)
            case 'unsigned': throw new Error(`RESTORE_STATEMENT_UNSIGNED:${at}`)
            case 'predecessor': throw new Error(`RESTORE_PREDECESSOR_MISMATCH:${at}`)
            case 'positions': throw new Error(`RESTORE_POSITIONS_MISMATCH:${at}`)
            case 'entries': throw new Error(`RESTORE_ENTRIES_MISSING:${at}`)
            case 'entry': throw new Error(`RESTORE_ENTRY_INVALID:${at}:${checked.position}:${checked.why}`)
            case 'delta': throw new Error(`RESTORE_DELTA_MISMATCH:${at}`)
            case 'link': throw new Error(`RESTORE_LINK_MISMATCH:${at}`)
          }
        }
        if (checked.delta !== null) await this.#retain(logId, [checked.delta])
        const entries: StoredLogEntry[] = []
        for (const e of covered) {
          if (e.publicFact === undefined && e.encryptedEnvelope === undefined) this.#put(LogStoreKeys.restoredWithdrawn(logId, e.factId), 1)
          entries.push({
            position: e.position,
            domain,
            label: e.label,
            factId: e.factId,
            authorTime: e.authorTime,
            statementHeight: e.statementHeight,
            ...(e.publicFact !== undefined ? { publicFact: e.publicFact } : {}),
            ...(e.encryptedEnvelope !== undefined ? { encryptedEnvelope: e.encryptedEnvelope } : {}),
          })
        }
        // The authority statement it links: staged, by its hash (the authority's links its own predecessor)
        let linkedTimeMs: number | undefined
        if (!isAuthority) {
          const linked = await this.#get<DomainSettlementStatement>(LogStoreKeys.statement(logId, AUTHORITY_DOMAIN, st.links.authorityHeight))
          if (linked === null) throw new Error(`RESTORE_AUTHORITY_FIRST:${at}: authority height ${st.links.authorityHeight} is not staged`)
          if (computeStatementHash(linked) !== st.links.authorityStatementHash) throw new Error(`RESTORE_LINK_MISMATCH:${at}`)
          linkedTimeMs = linked.time
        }
        // The domain's settlement tracker takes it as the service's did (a takeover moves the epoch on)
        let options: Parameters<DomainSettlementTracker['applyStatement']>[1]
        if (st.takeover !== undefined) {
          options = { successorContract: contractAt(st.epoch), nowMs: this.#now() }
        } else {
          if (!isAuthority && st.epoch > tracker.contract.epoch) tracker = DomainSettlementTracker.restore(tracker.snapshot(), contractAt(st.epoch))
          options = linkedTimeMs !== undefined ? { linkedAuthorityTimeMs: linkedTimeMs } : undefined
        }
        const step = tracker.applyStatement(st, options)
        if (step.status !== 'accepted') throw new Error(`RESTORE_STATEMENT_REJECTED:${at}:${step.status}${'reason' in step ? `:${step.reason}` : ''}`)

        if (isAuthority) {
          // Replay its facts as the service applied them (at the statement's time, under its epoch's
          // genesis) and rebuild the root it committed
          const committed = st.context?.['authorityRoot']
          if (typeof committed !== 'string') throw new Error(`RESTORE_AUTHORITY_ROOT_MISSING:${at}`)
          if (entries.length > 0) {
            const g = genesisAt(st.epoch)
            let evaluation: ReferenceResult | null = null
            for (const e of entries) {
              const res = applyAuthorityFact(g, registers!, evaluateAuthority(g, registers!, st.time), e.publicFact!, st.time)
              if (!res.ok) throw new Error(`RESTORE_AUTHORITY_REJECTED:${at}:${res.code}`)
              registers = res.registers
              evaluation = res.evaluation
            }
            evalEpoch = st.epoch
            evalTimeMs = st.time
            index = await commitAuthorityIndex(this.cas, index, registers!, evaluation!)
            root = index.root
            if (root !== committed) throw new Error(`RESTORE_AUTHORITY_MISMATCH:${at}`)
          } else if (committed !== root) {
            // An empty height commits the evaluation the service held: the last fact's, or (after a
            // restart) the one it loaded at its tip's time
            const candidates: [number, number][] = [[evalEpoch, evalTimeMs], [st.epoch, tip?.time ?? evalTimeMs], [evalEpoch, tip?.time ?? evalTimeMs], [st.epoch, evalTimeMs]]
            let matched = false
            // The current evaluation built `root` (none built before height 0)
            const tried = new Set<string>(root === '' ? [] : [`${evalEpoch}:${evalTimeMs}`])
            for (const [epoch, time] of candidates) {
              if (tried.has(`${epoch}:${time}`)) continue
              tried.add(`${epoch}:${time}`)
              const g = genesisAt(epoch)
              const candidate = await commitAuthorityIndex(this.cas, index, registers!, evaluateAuthority(g, registers!, time))
              if (candidate.root !== committed) continue
              index = candidate
              evalEpoch = epoch
              evalTimeMs = time
              root = committed
              matched = true
              break
            }
            if (!matched) throw new Error(`RESTORE_AUTHORITY_MISMATCH:${at}`)
          }
          await this.#retain(logId, [root])
        }

        for (const e of entries) await this.#appendEntry(logId, e)
        this.#put(LogStoreKeys.statement(logId, domain, st.height), st)
        tip = st
      }
      if (taken !== pageEntries.length || byHeight.size > 0) throw new Error('RESTORE_ENTRY_UNSETTLED: the page carries entries none of its statements settles')
      if (tip !== null) {
        const stored: StoredDomainHead = { nextPosition: tip.to + 1, tip, tracker: tracker.snapshot(), ladder: [] }
        this.#put(LogStoreKeys.domain(logId, domain), stored)
      }
      if (isAuthority) {
        this.#put(LogStoreKeys.auth(logId), { root, claim: null } satisfies StoredAuthority)
        this.#putRegisterRows(logId, stored, registers!)
        this.#put(LogStoreKeys.restoring(logId), { ...staged, evalEpoch, evalTimeMs } satisfies StoredRestore)
      }
      return this.#restoreProgress(genesis)
    })
  }

  /**
   * Open the restored log. Every domain must be staged (from height 0), and the request must be
   * signed by an admin of the log as its restored authority says. The log then goes on from the
   * restored tips: reads, boots and writes work as before, and new statements chain onto them.
   * What a replica does not hold is not restored: lockboxes (members store them again,
   * `storeLockboxes`), notice subscriptions and queued notices, exported views, checkpoint claims,
   * content and other retained CAS roots, and the ingress rate window.
   */
  completeRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<DomainLogGenesis> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: call beginRestore first')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'complete')
      const { genesis, takeovers } = staged
      let clockMs = genesis.createdAtMs
      for (const [domain, at] of Object.entries(await this.#restoreProgress(genesis))) {
        if (at.height < 0) throw new Error(`RESTORE_INCOMPLETE:${domain}`)
      }
      for (const spec of [AUTHORITY_SPEC, ...genesis.domains]) {
        const head = await this.#get<StoredDomainHead>(LogStoreKeys.domain(logId, spec.domain))
        clockMs = Math.max(clockMs, head!.tip!.time)
      }
      this.#put(LogStoreKeys.meta(logId), { genesis, takeovers, deleted: false, frozen: null } satisfies StoredLogMeta)
      this.#put(LogStoreKeys.clock(logId), clockMs)
      this.#logs.delete(logId)
      const log = await this.#load(logId)
      if (log === null) throw new Error('RESTORE_INCOMPLETE')
      const authTip = log.domains.get(AUTHORITY_DOMAIN)!.tip!
      if (log.authorityRoot !== authTip.context?.['authorityRoot']) throw new Error('RESTORE_AUTHORITY_MISMATCH: the registers do not rebuild the latest authority root')
      // An entry restored without its body is one the log withdrew, and none other
      for (const e of await this.#scan(LogStoreKeys.restoredWithdrawns(logId))) {
        const factId = e.key.slice(LogStoreKeys.restoredWithdrawns(logId).length)
        if (!log.authority.withdrawn.has(factId)) throw new Error(`RESTORE_ENTRY_INVALID: ${factId} has no body and the log did not withdraw it`)
        this.#del(e.key)
      }
      // A replica's history may still hold a withdrawn fact's body: the restored service does not
      for (const factId of log.authority.withdrawn) await this.#dropWithdrawnBody(log, factId)
      if (!authorityAllows(log.authorityEval, signerHex, 'admin', logId)) {
        throw new Error('RESTORE_UNAUTHORIZED: only an admin of the restored log opens it')
      }
      log.authorityClaim = this.#authorityClaim(log, authTip, log.authorityRoot)
      this.#saveAuthority(log)
      this.#del(LogStoreKeys.restoring(logId))
      this.#tick(log)
      this.#appended.add(logId)
      return genesis
    })
  }

  /**
   * Drop a staged restore, a batch of records per call: call again until it answers `done`. Asked
   * by this service or by an admin as the staged authority says.
   */
  abortRestore(logId: string, request: SignedHostRequest<{ readonly step: RestoreStep }>): Promise<{ readonly done: boolean }> {
    return this.#run(async () => {
      const staged = await this.#get<StoredRestore>(LogStoreKeys.restoring(logId))
      if (staged === null) throw new Error('RESTORE_NOT_BEGUN: no restore of this log is staged')
      const signerHex = await this.#checkRestoreRequest(logId, request, 'abort')
      if (signerHex !== this.identity.publicKeyHex) {
        const auth = await this.#get<StoredAuthority>(LogStoreKeys.auth(logId))
        const registers = auth === null ? null : (await this.#readRegisterRows(logId)).registers
        const chain = sequencerChainOf(staged.genesis, staged.takeovers, { nowMs: this.#now() })
        const g = authorityGenesisAtEpoch(authorityGenesisOf(staged.genesis), chain, staged.evalEpoch)
        if (registers === null || !authorityAllows(evaluateAuthority(g, registers, staged.evalTimeMs), signerHex, 'admin', logId)) {
          throw new Error('RESTORE_UNAUTHORIZED: only an admin of the staged log, or this service, drops it')
        }
      }
      if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
      let removed = 0
      for await (const e of this.store.iteratePrefix(LogStoreKeys.log(logId))) {
        if (e.key === LogStoreKeys.restoring(logId) || e.key === LogStoreKeys.meta(logId)) continue
        this.#del(e.key)
        if (++removed >= 5_000) return { done: false }
      }
      await this.#releaseLogRetention(logId)
      this.#del(LogStoreKeys.restoring(logId))
      return { done: true }
    })
  }

  // --- Per-Log Reference-Counted CAS Retention (§8.4) ---

  async #retain(logId: string, roots: readonly string[]): Promise<void> {
    for (const h of roots) {
      this.#put(LogStoreKeys.logRoot(logId, h), 1)
      this.#put(LogStoreKeys.rootHolder(h, logId), 1)
    }
  }

  retainRoot(logId: string, rootHash: string, extraClosureHashes?: readonly string[]): Promise<void> {
    return this.#run(() => this.#retain(logId, [rootHash, ...(extraClosureHashes ?? [])]))
  }

  getRootRefCount(rootHash: string): Promise<number> {
    return this.#run(async () => (await this.#scan(LogStoreKeys.rootHolders(rootHash))).length)
  }

  async #releaseLogRetention(logId: string): Promise<{ readonly releasedRoots: readonly string[]; readonly stillReferencedRoots: readonly string[] }> {
    const releasedRoots: string[] = []
    const stillReferencedRoots: string[] = []
    const prefix = LogStoreKeys.logRoots(logId)
    for (const e of await this.#scan(prefix)) {
      const root = e.key.slice(prefix.length)
      this.#del(e.key)
      this.#del(LogStoreKeys.rootHolder(root, logId))
      if ((await this.#scan(LogStoreKeys.rootHolders(root))).length === 0) releasedRoots.push(root)
      else stillReferencedRoots.push(root)
    }
    return { releasedRoots, stillReferencedRoots }
  }

  releaseLogRetention(logId: string): Promise<{ readonly releasedRoots: readonly string[]; readonly stillReferencedRoots: readonly string[] }> {
    return this.#run(() => this.#releaseLogRetention(logId))
  }

  /** Delete every CAS node no log retains (`retainRoot`); the call's own writes count. */
  async #sweepUnretainedRoots(): Promise<{ readonly sweptNodes: number; readonly retainedNodes: number }> {
    const liveRoots = new Set<string>()
    for (const e of await this.#scan('retain/root/')) liveRoots.add(e.key.slice('retain/root/'.length).split('/')[0]!)
    const reachable = await this.cas.reachable(liveRoots)
    const toDelete: string[] = []
    let retainedNodes = 0
    if (!this.store.iteratePrefix) throw new Error('LOG_SERVICE_STORE: the store must iterate prefixes')
    for await (const { key } of this.store.iteratePrefix('cas/')) {
      const hash = key.slice(key.lastIndexOf('/') + 1)
      if (reachable.has(hash)) retainedNodes += 1
      else toDelete.push(key)
    }
    for (const k of toDelete) this.#del(k)
    return { sweptNodes: toDelete.length, retainedNodes }
  }

  sweepUnretainedRoots(): Promise<{ readonly sweptNodes: number; readonly retainedNodes: number }> {
    return this.#run(() => this.#sweepUnretainedRoots())
  }

  /**
   * Delete a log (signed `delete_log` request by an admin): drop its records and only its own
   * retention, so roots a fork retains under its own id stay readable (§8.4). Its id stays taken.
   */
  deleteLog(request: SignedHostRequest<Record<string, never>>): Promise<{
    readonly deletedLogId: string
    readonly releasedRoots: readonly string[]
    readonly preservedSharedRoots: readonly string[]
    readonly sweptNodes: number
  }> {
    return this.#run(async () => {
      const logId = request.logId
      const log = await this.#getLog(logId)
      const checked = await this.#checkRequest(log, request, 'delete_log', 'admin')
      if (!checked.ok) throw new Error(checked.reason)
      for (const e of await this.#scan(LogStoreKeys.log(logId))) this.#del(e.key)
      log.deleted = true
      this.#saveMeta(log)
      for (const e of await this.#scan('notice/')) {
        if (e.key.split('/')[2] === logId) this.#del(e.key)
      }
      const { releasedRoots, stillReferencedRoots } = await this.#releaseLogRetention(logId)
      const { sweptNodes } = await this.#sweepUnretainedRoots()
      return { deletedLogId: logId, releasedRoots, preservedSharedRoots: stillReferencedRoots, sweptNodes }
    })
  }

  /**
   * Store public content for a log (program modules, packages, public assets): CAS nodes whose
   * hashes are checked, retained for the log, and served by `getContent`. Needs `write`. Private
   * content never comes here in plaintext; it travels sealed.
   */
  putContent(
    request: SignedHostRequest<{
      readonly nodes: readonly TransferredCasNode[]
      readonly roots: readonly string[]
      readonly credential?: { readonly accountId: string } & JoinAttestation
    }>,
  ): Promise<{ readonly stored: number }> {
    return this.#run(async () => {
      const log = await this.#getLog(request.logId)
      const checked = await this.#checkRequest(log, request, 'put_content', null)
      if (!checked.ok) throw new Error(`CONTENT_UNAUTHORIZED:${checked.reason}`)
      const body: unknown = request.body
      const rawCredential: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['credential'] : undefined
      let guest: { readonly account: string | null } | undefined
      let guestNowMs = 0
      if (!authorityAllows(log.authorityEval, checked.signerHex, 'write', log.genesis.logId)) {
        guestNowMs = this.#tick(log)
        guest = guestContentStanding(authorityGenesisOf(log.genesis, log.chain), log.authority, checked.signerHex, rawCredential, guestNowMs)
        if (guest === undefined) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write')
      }
      const rawNodes: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['nodes'] : undefined
      const rawRoots: unknown = body !== null && typeof body === 'object' ? (body as Record<string, unknown>)['roots'] : undefined
      if (!Array.isArray(rawNodes) || !Array.isArray(rawRoots) || rawRoots.length > 4096) throw new Error('CONTENT_INVALID')
      const nodes: TransferredCasNode[] = []
      let bytes = 0
      // A compressed node body (`encodeCasBody`) is inflated and hash-checked like a plain one.
      // The batch limit counts the bytes sent; what they inflate to has its own, larger bound.
      const inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
      for (const raw of rawNodes as unknown[]) {
        const n = raw as Partial<TransferredCasNode> | null
        if (n === null || typeof n !== 'object' || typeof n.hash !== 'string' || !/^[0-9a-f]{64}$/u.test(n.hash) || !(n.encoded instanceof Uint8Array)) {
          throw new Error('CONTENT_INVALID')
        }
        if (n.partition !== 'public') throw new Error('CONTENT_NOT_PUBLIC: private content travels sealed')
        let encoded: Uint8Array
        try { encoded = plainCasTransferBody(n.hash, n.encoded, this.cas.maxChunkBytes + 65_536, inflate) } catch { throw new Error('CONTENT_BATCH_TOO_LARGE') }
        bytes += n.encoded.byteLength
        nodes.push({ hash: n.hash, encoded, partition: 'public' })
      }
      const roots = rawRoots as unknown[]
      // Match publishContent and getContent: a valid node cannot be split across batches.
      const limit = nodes.length === 1 ? this.cas.maxChunkBytes + 65_536 : LOG_SERVICE_CONTENT_BATCH_BYTES
      if (bytes > limit) throw new Error('CONTENT_BATCH_TOO_LARGE')
      const known = new Set(nodes.map(n => n.hash))
      const rootHashes: string[] = []
      for (const r of roots) {
        if (typeof r !== 'string' || !/^[0-9a-f]{64}$/u.test(r)) throw new Error('CONTENT_INVALID')
        if (!known.has(r) && (await this.#get<number>(LogStoreKeys.content(request.logId, r))) === null) throw new Error('CONTENT_ROOT_UNKNOWN')
        rootHashes.push(r)
      }
      // A guest's upload counts against the log's guest limits like a guest's fact: without it,
      // anyone a log lets write as a guest could store and retain content without bound
      if (guest !== undefined && (nodes.length > 0 || rootHashes.length > 0)) {
        const refused = this.#countGuestRequest(log, checked.signerHex, guest, guestNowMs)
        if (refused !== null && !refused.ok) throw new Error(`CONTENT_RATE_LIMITED:${refused.code}`)
      }
      if (nodes.length > 0) await this.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
      for (const n of nodes) this.#put(LogStoreKeys.content(request.logId, n.hash), 1)
      await this.#retain(request.logId, rootHashes)
      return { stored: nodes.length }
    })
  }

  /**
   * The first node under `roots` the log does not hold as content (`putContent`), or null when it
   * holds them all. A root found whole is remembered (`contentComplete`): content is immutable and
   * retained for the log, so each root is walked once.
   */
  async #absentContent(logId: string, roots: readonly string[]): Promise<string | null> {
    for (const root of roots) {
      if ((await this.#get<number>(LogStoreKeys.contentComplete(logId, root))) !== null) continue
      const seen = new Set<string>([root])
      const todo = [root]
      while (todo.length > 0) {
        const hash = todo.pop()!
        const encoded = (await this.#get<number>(LogStoreKeys.content(logId, hash))) === null ? null : await this.cas.getRaw(hash, 'public')
        if (encoded === null) return hash
        for (const link of decodeCasNode(encoded).links) if (!seen.has(link)) { seen.add(link); todo.push(link) }
      }
      this.#put(LogStoreKeys.contentComplete(logId, root), 1)
    }
    return null
  }

  /**
   * Public content of a log by hash: the nodes held, and the hashes it does not hold. With
   * `encodings: ['deflate-raw']` a node stored compressed comes back as its compressed body
   * (`encodeCasBody`), which the caller inflates and hash-checks; the answer's byte budget counts
   * plain bytes either way.
   */
  getContent(
    logId: string,
    hashes: readonly string[],
    options?: { readonly encodings?: readonly string[] },
  ): Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly absent: readonly string[] }> {
    return this.#run(async () => {
      await this.#getLog(logId)
      if (!Array.isArray(hashes) || hashes.length > 4096) throw new Error('CONTENT_INVALID')
      const compression = acceptsDeflate(options) ? 'deflate-raw' : 'none'
      const nodes: TransferredCasNode[] = []
      const absent: string[] = []
      let bytes = 0, plainBytes = 0
      for (const hash of hashes) {
        if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CONTENT_INVALID')
        const got = (await this.#get<number>(LogStoreKeys.content(logId, hash))) === null ? null : await this.cas.getTransferBody(hash, compression)
        if (got === null) {
          absent.push(hash)
          continue
        }
        if (nodes.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
          plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES)) break
        nodes.push({ hash, encoded: got.body, partition: 'public' })
        bytes += got.body.byteLength
        plainBytes += got.plainByteLength
      }
      return { nodes, absent }
    })
  }

  hasCasNode(hash: string): Promise<boolean> {
    return this.#run(async () => (await this.store.get(`cas/pub/${hash}`)) !== null || (await this.store.get(`cas/priv/${hash}`)) !== null)
  }

  // ── Live signals: ephemeral messages between a log's readers, relayed and never stored ──

  readonly #signalRings = new Map<string, SignalRing>()
  /**
   * Called with every signal relayed, so a host can push it to listeners it holds (hibernating
   * WebSockets, say) instead of their polling.
   */
  signalListener: ((logId: string, signal: RelayedSignal) => void) | null = null
  /**
   * Called after each authority fact settles, with the registers before and after it: an operator
   * serves what they name (a page host serves each branch's `releases`).
   */
  authorityListener: ((logId: string, change: AuthorityChange) => void) | null = null
  /** A log's current authority registers (an operator reads releases and routes from them). */
  async authorityRegisters(logId: string): Promise<AuthorityRegisters> {
    return (await this.#getLog(logId)).authority
  }

  #ring(logId: string): SignalRing {
    let ring = this.#signalRings.get(logId)
    if (ring === undefined) {
      ring = { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8))), seq: 0, items: [], waiters: new Set(), nonces: new Map() }
      this.#signalRings.set(logId, ring)
    }
    const cutoff = this.#now() - SIGNAL_TTL_MS
    while (ring.items.length > 0 && (ring.items.length > SIGNAL_RING_SIZE || ring.items[0]!.sentAtMs < cutoff)) ring.items.shift()
    for (const [nonce, at] of ring.nonces) if (at < this.#now() - REQUEST_FRESHNESS_MS) ring.nonces.delete(nonce)
    return ring
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may read. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal' | 'signal_poll'): Promise<{ readonly signerHex: string; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#getLog(request.logId)
    if (request.logId !== log.genesis.logId || !verifyHostRequestSignature(request)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error('SIGNAL_REQUEST_STALE')
    const signerHex = bytesToHex(request.signer)
    if (!authorityAllows(log.authorityEval, signerHex, 'read', log.genesis.logId)) throw new Error('SIGNAL_UNAUTHORIZED')
    const ring = this.#ring(request.logId)
    const nonceKey = `${signerHex}:${request.nonce}`
    if (ring.nonces.has(nonceKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
    ring.nonces.set(nonceKey, request.issuedAtMs)
    return { signerHex, ring }
  }

  /**
   * Relay a signal to the log's other readers (or to one of them, `to`). Signals are ephemeral: kept
   * in memory for at most `SIGNAL_TTL_MS`, never stored, lost on restart. A private log's
   * participants send them sealed under a key group (the service sees only ciphertext).
   */
  async sendSignal(
    request: SignedHostRequest<{ readonly topic: string; readonly payload: unknown; readonly to?: string | null }>,
  ): Promise<{ readonly ring: string; readonly seq: number }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal'))
    const body = request.body as { topic?: unknown; payload?: unknown; to?: unknown } | null
    const topic = body?.topic
    const to = body?.to ?? null
    if (typeof topic !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$/u.test(topic)) throw new Error('SIGNAL_TOPIC_INVALID')
    if (to !== null && (typeof to !== 'string' || !/^[0-9a-f]{64,4000}$/u.test(to))) throw new Error('SIGNAL_RECIPIENT_INVALID')
    if (encodeKernelCbor(body?.payload ?? null).byteLength > SIGNAL_MAX_BYTES) throw new Error('SIGNAL_TOO_LARGE')
    ring.seq += 1
    ring.items.push({ seq: ring.seq, from: signerHex, to: to, topic, payload: body?.payload ?? null, sentAtMs: this.#now() })
    if (ring.items.length > SIGNAL_RING_SIZE) ring.items.shift()
    for (const wake of ring.waiters) wake()
    try {
      this.signalListener?.(request.logId, ring.items[ring.items.length - 1]!)
    } catch {
      // A host's push failure is its own
    }
    return { ring: ring.id, seq: ring.seq }
  }

  /**
   * Operator: check a listener's signed `signal_poll` request (the first frame of a signal socket)
   * and answer the signals it has not seen. The host then pushes it the signals `signalListener`
   * reports that are addressed to it.
   */
  async authorizeSignalWatch(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
  ): Promise<{ readonly signerHex: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const signals = ring.items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    return { signerHex, ring: ring.id, cursor: ring.seq, signals }
  }

  /** Operator: whether `principalHex` may still read `logId` (a host re-checks pushed listeners). */
  async canReadLog(logId: string, principalHex: string): Promise<boolean> {
    return this.#run(async () => {
      const log = await this.#getLog(logId)
      if (this.#isSuspended(log, principalHex)) return false
      return authorityAllows(log.authorityEval, principalHex, 'read', log.genesis.logId)
    })
  }

  /**
   * Signals after `after` in ring `ring` (a different or absent ring: everything held), addressed
   * to everyone or to the caller, not sent by it. With `waitMs`, waits up to that long (at most
   * `SIGNAL_MAX_WAIT_MS`) for one to arrive.
   */
  async pollSignals(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number; readonly waitMs?: number }>,
  ): Promise<{ readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#run(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown; waitMs?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const waitMs = typeof body.waitMs === 'number' && body.waitMs > 0 ? Math.min(body.waitMs, SIGNAL_MAX_WAIT_MS) : 0
    const pick = () => this.#ring(request.logId).items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    let got = pick()
    if (got.length === 0 && waitMs > 0) {
      await new Promise<void>(resolve => {
        const done = () => {
          clearTimeout(timer)
          ring.waiters.delete(done)
          resolve()
        }
        const timer = setTimeout(done, waitMs)
        ring.waiters.add(done)
      })
      got = pick()
    }
    return { ring: ring.id, cursor: Math.max(after, ring.seq), signals: got.map(({ seq, from, to, topic, payload, sentAtMs }) => ({ seq, from, to, topic, payload, sentAtMs })) }
  }
}

/** A relayed signal as a reader receives it. */
export interface RelayedSignal {
  readonly seq: number
  /** The sender's device key (hex): the signer of its send request. */
  readonly from: string
  readonly to: string | null
  readonly topic: string
  readonly payload: unknown
  readonly sentAtMs: number
}

interface SignalRing {
  readonly id: string
  seq: number
  readonly items: RelayedSignal[]
  readonly waiters: Set<() => void>
  readonly nonces: Map<string, number>
}

/** Signals a log's relay holds at most, and for how long. */
export const SIGNAL_RING_SIZE = 512
export const SIGNAL_TTL_MS = 120_000
/** Most bytes in one signal's payload (CBOR). */
export const SIGNAL_MAX_BYTES = 64 * 1024
/** The longest a poll waits for a signal. */
export const SIGNAL_MAX_WAIT_MS = 25_000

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
  | { readonly ok: false; readonly code: AuthorityRejection | 'DUPLICATE_FACT' | 'LOCKBOX_REJECTED' | 'CONTENT_UNAVAILABLE'; readonly reason: string }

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
  'listLockboxes',
  'lockboxPresence',
  'getGroupEpochInfo',
  'submitEntry',
  'getLatestCheckpoint',
  'publishCheckpoint',
  'pullAfter',
  'getStatement',
  'submitEntries',
  'reconcileUnsequenced',
  'getEntriesByFactIds',
  'registerSubscription',
  'updateSubscriptionTags',
  'deliverNotices',
  'ackNotices',
  'canNotify',
  'badNoticeStatus',
  'publishExportedView',
  'proveExportedViewLookup',
  'readExportedView',
  'proveGroupEpoch',
  'genesisOf',
  'takeoversOf',
  'noteTakeovers',
  'exportLog',
  'exportCasNodes',
  'abortExport',
  'beginAdoption',
  'adoptRecords',
  'adoptCasNodes',
  'completeAdoption',
  'abortAdoption',
  'beginRestore',
  'restoreRecords',
  'completeRestore',
  'abortRestore',
  'deleteLog',
  'hasCasNode',
  'putContent',
  'getContent',
  'sendSignal',
  'pollSignals',
] as const satisfies readonly (keyof LogService)[]

export type LogServiceMethod = (typeof LOG_SERVICE_METHODS)[number]

type AnyFunction = (...args: never[]) => unknown

/** A log service in process (`LogService`) or across a network (`connectLogService`). */
export type LogServiceApi = {
  readonly [K in LogServiceMethod]: LogService[K] extends AnyFunction
    ? (...args: Parameters<LogService[K]>) => ReturnType<LogService[K]> | Promise<Awaited<ReturnType<LogService[K]>>>
    : never
} & {
  /**
   * A pushed signal stream (a WebSocket to the service), when the connection offers one: sends the
   * signed `signal_poll` request, then calls `onSignals` for each batch until `signal` aborts or the
   * stream ends (resolving) or fails (rejecting). Without it, sessions long-poll `pollSignals`.
   */
  readonly watchSignals?: (
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ) => Promise<void>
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
    // Only an open-admission log starts open to anyone; an attested log opens roles explicitly (`open_roles`)
    openRoles: options.openRoles ? [...options.openRoles] : (options.admissionPreset ?? 'attestedAdmission') === 'openAdmission' ? ['writer', 'reader'] : [],
    maxAttestationSkewMs: options.maxAttestationSkewMs ?? 300_000,
    ...(options.ingressRateLimit !== undefined ? { ingressRateLimit: options.ingressRateLimit } : {}),
    ...(options.origin !== undefined ? { origin: options.origin } : {}),
    ...(options.takeover !== undefined ? { takeover: options.takeover } : {}),
  }
  const genesis: DomainLogGenesis = { ...body, logId: computeGenesisLogId(body) }
  const initial: AuthorityAssertion[] = [
    ...(options.initialAuthority ?? []),
    ...(options.initialGroups ?? []).map(g => ({ relation: 'group_epoch' as const, ...g })),
  ]
  const facts = initial.length > 0
    ? [createAuthorityFact({ logId: genesis.logId, author: options.creator, authorTimeMs: createdAtMs, assertions: initial })]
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
    /** Where readers fetch the state (`LogSession.exportCheckpoint`'s bundle, put as content in parts). */
    readonly bundle?: { readonly roots: readonly string[]; readonly refs: readonly unknown[] }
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
  const statement = await service.getStatement(logId, params.domain, params.height, reader !== undefined ? { reader } : undefined)
  if (statement === null) throw new Error(`UNKNOWN_HEIGHT:${params.height}`)
  const claim = signCheckpointClaim({ logId, domain: params.domain, statement, stateRoot: params.stateRoot, signer: params.signer })
  return service.publishCheckpoint(logId, { domain: params.domain, height: params.height, stateRoot: params.stateRoot, claim, ...(params.bundle !== undefined ? { bundle: params.bundle } : {}) })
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
    /** The source log's takeovers since the sequencer the import follows (`takeoversOf(sourceLogId)`). */
    readonly takeovers?: readonly SequencerTakeover[]
    /** A delegation view's changes since the cut the import holds (`readDelegationImport`); a delegated import needs them. */
    readonly grants?: DelegationViewChanges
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
        ...(params.takeovers !== undefined && params.takeovers.length > 0 ? { takeovers: params.takeovers } : {}),
        ...(params.grants !== undefined ? { grants: params.grants } : {}),
      },
    ],
  })
  return (await settleAuthorityFact(service, targetLogId, fact)).authorityStatement
}

/**
 * Where `restoreLog` reads a log's history from: a full replica (`LogSession.restoreHost` builds one
 * from its device store). Every domain (the authority's under `authority`) is held from height 0.
 */
export interface LogHistorySource {
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** The height of the last statement held of `domain`. */
  tipHeight(domain: string): number
  /** The statements of `domain` from `fromHeight` through `toHeight`, in height order. */
  statements(domain: string, fromHeight: number, toHeight: number): Promise<readonly DomainSettlementStatement[]>
  /** The entries of `domain` at positions `fromPosition` through `toPosition`, in position order, as `pullAfter` served them. */
  entries(domain: string, fromPosition: number, toPosition: number): Promise<readonly StoredLogEntry[]>
}

/**
 * Give a log's history back to its sequencer after the service lost the log (its store, or a
 * `deleteLog`) but kept its identity: begin, send each domain's statements and entries page by page
 * (the authority's first), then open it (`LogService.beginRestore`, `restoreRecords`,
 * `completeRestore`). `signer` must be an admin of the log. A restore that stopped part way resumes
 * from what the service staged; a service already holding more of the history keeps it.
 */
export async function restoreLog(params: {
  readonly service: LogServiceApi
  readonly history: LogHistorySource
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
  /** The service's time, which requests are signed in (defaults to this clock). */
  readonly now?: () => number
}): Promise<{ readonly statements: number; readonly entries: number }> {
  const { service, history, signer } = params
  const { genesis } = history
  const logId = genesis.logId
  const now = params.now ?? Date.now
  const request = (step: RestoreStep) => signHostRequest({ action: 'restore_log', logId, body: { step }, issuedAtMs: now(), signer })
  let progress = await service.beginRestore({ genesis, takeovers: history.takeovers, request: request('begin') })
  let statements = 0
  let entries = 0
  for (const domain of [AUTHORITY_DOMAIN, ...genesis.domains.map(d => d.domain)]) {
    const tipHeight = history.tipHeight(domain)
    let page: { statements: DomainSettlementStatement[]; entries: StoredLogEntry[]; bytes: number } = { statements: [], entries: [], bytes: 0 }
    const send = async () => {
      if (page.statements.length === 0) return
      progress = await service.restoreRecords(logId, { domain, statements: page.statements, entries: page.entries }, request('records'))
      statements += page.statements.length
      entries += page.entries.length
      page = { statements: [], entries: [], bytes: 0 }
    }
    let lastTo = progress[domain]?.to ?? 0
    for (let next = (progress[domain]?.height ?? -1) + 1; next <= tipHeight; ) {
      const batch = await history.statements(domain, next, Math.min(tipHeight, next + 63))
      if (batch.length === 0) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${next}`)
      for (const st of batch) {
        if (st.height !== next) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${next}`)
        const settled = st.from === lastTo + 1 && st.to >= st.from ? await history.entries(domain, st.from, st.to) : []
        const bytes = encodeLogWire(st).length + settled.reduce((n, e) => n + encodeLogWire(e).length, 0)
        const full =
          page.statements.length >= RESTORE_PAGE_STATEMENTS ||
          page.entries.length + settled.length > RESTORE_PAGE_ENTRIES ||
          page.bytes + bytes > LOG_BATCH_BYTES
        if (full) await send()
        page.statements.push(st)
        page.entries.push(...settled)
        page.bytes += bytes
        lastTo = st.to
        next += 1
      }
    }
    await send()
  }
  await service.completeRestore(logId, request('complete'))
  return { statements, entries }
}

// ---------------------------------------------------------------------------
// Exported history: a log's signed facts with the statements that settled them
// ---------------------------------------------------------------------------

export const LOG_HISTORY_FORMAT = 'chronolog-log-history/v1' as const
/** Most statements an export carries of a requested domain range or set of facts (the authority's chain aside). */
export const LOG_HISTORY_MAX_STATEMENTS = 256
/** Most fact ids one export names. */
export const LOG_HISTORY_MAX_FACTS = 64

/** What `LogSession.exportHistory` exports: a domain's statements by height, or facts by id. */
export type LogHistoryRequest =
  | { readonly domain: string; readonly fromHeight?: number; readonly toHeight?: number }
  | { readonly factIds: readonly string[] }

/** Statements of one domain in height order, with every entry they settle in position order, as `pullAfter` served them. */
export interface LogHistoryRun {
  readonly domain: string
  readonly statements: readonly DomainSettlementStatement[]
  readonly entries: readonly StoredLogEntry[]
}

/**
 * A fact a `factIds` export names, signed by its author: a public fact, or the plaintext of a sealed
 * one as the exporting device reads it. `settled` names the entry of the export that settles it
 * (`null`: none yet, a write still on its way or not yet pulled here).
 */
export interface LogHistoryFact {
  readonly domain: string
  readonly fact: SignedFact
  readonly settled: { readonly height: number; readonly position: number } | null
}

/** A log's history as a device verified and kept it, for anyone to check again (`verifyLogHistory`). */
export interface LogHistoryExport {
  readonly format: typeof LOG_HISTORY_FORMAT
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** One run per domain (the authority's under `authority`). */
  readonly runs: readonly LogHistoryRun[]
  readonly facts: readonly LogHistoryFact[]
}

/** An entry of a verified export: settled by a statement the log's sequencer signed. */
export interface VerifiedLogEntry {
  readonly domain: string
  readonly height: number
  readonly position: number
  /** The sequencer epoch and time of the statement that settled it. */
  readonly epoch: number
  readonly statementTimeMs: number
  /** The id the statement's delta commits to: a public fact's id, a sealed one's notice-header fact hash or envelope hash. */
  readonly entryId: string
  /** `withdrawn`: the log withdrew it (`withdraw`) and the service dropped its body. */
  readonly body: 'public' | 'encrypted' | 'withdrawn'
  /** Who signed it: the fact's author or a named envelope's (`null`: a hidden author not opened, or no body). */
  readonly author: string | null
  readonly authorTimeMs: number | null
  /** The signed fact: a public one, or a sealed one opened with a key the verifier holds. */
  readonly fact: SignedFact | null
  readonly factId: string | null
  /** The author's capabilities (`LOG_CAPABILITIES`) at the authority height its statement links, when the export's authority replay reaches it. */
  readonly capabilities: readonly string[] | null
}

/** A fact an export names, verified, with the entry that settles it. */
export interface VerifiedLogFact {
  readonly factId: string
  readonly domain: string
  readonly fact: SignedFact
  readonly author: string
  readonly authorTimeMs: number | null
  /** The request it carries: its command id, else its fact id. */
  readonly operationId: string
  /**
   * Where a statement settled it (`null`: the export names none). `binding` is `fact` when the
   * entry commits to this very fact (its id, its notice header, or opened with a key), `envelope`
   * when it is a sealed envelope its author signed for the same log, label, epoch and author time
   * that the verifier holds no key to open.
   */
  readonly settlement: (VerifiedLogEntry & { readonly binding: 'fact' | 'envelope' }) | null
}

/** What `verifyLogHistory` established. */
export interface VerifiedLogHistory {
  readonly logId: string
  readonly genesis: DomainLogGenesis
  /** Per domain, the height ranges whose statements link into one chain, in height order. */
  readonly chains: Readonly<Record<string, readonly { readonly fromHeight: number; readonly toHeight: number }[]>>
  readonly entries: readonly VerifiedLogEntry[]
  readonly facts: readonly VerifiedLogFact[]
  /** The authority replayed from height 0 through `height`, and who held which capabilities there (`null`: the export carries no authority chain from height 0). */
  readonly authority: { readonly height: number; readonly grants: Readonly<Record<string, readonly string[]>> } | null
}

/** The codes `exportHistory` and `verifyLogHistory` fail with (`error.code`). */
const LOG_HISTORY_FAILURES = {
  format: { code: 'LOG_HISTORY_FORMAT' },
  genesis: { code: 'LOG_HISTORY_GENESIS' },
  unsigned: { code: 'LOG_HISTORY_UNSIGNED' },
  chain: { code: 'LOG_HISTORY_CHAIN' },
  entries: { code: 'LOG_HISTORY_ENTRIES' },
  fact: { code: 'LOG_HISTORY_FACT' },
  authority: { code: 'LOG_HISTORY_AUTHORITY' },
  notHeld: { code: 'LOG_HISTORY_NOT_HELD' },
  request: { code: 'LOG_HISTORY_REQUEST_INVALID' },
} as const

function historyFailure(kind: keyof typeof LOG_HISTORY_FAILURES, detail: string): Error {
  const { code } = LOG_HISTORY_FAILURES[kind]
  return Object.assign(new Error(`${code}: ${detail}`), { code })
}

const HISTORY_FACT_ID = /^[0-9a-f]{64}$/u

/** An array, keeping its element type (`Array.isArray` widens a readonly one to `any[]`). */
function isList<T>(value: readonly T[] | undefined): value is readonly T[] {
  return Array.isArray(value)
}

/**
 * Check an exported history (`LogSession.exportHistory`) against the log it names, without any
 * session, service or store: the genesis must hash to `logId` (the log the caller pinned), every
 * statement must be signed in its sequencer chain (with the takeovers the export carries), and
 * statements of a domain at following heights must link into one chain (each naming its
 * predecessor and settling the positions that follow on), each statement's entries rebuilding the
 * delta root it signed, every public fact and named envelope carrying its author's signature.
 * Statements not at following heights are checked each on its own (`chains` says which ranges
 * link). When the export carries the authority's chain from height 0 it is replayed, as a session
 * folds it, so each entry's author is given the capabilities it held at the authority height its
 * statement links, a withdrawn entry is checked to be withdrawn, and a hidden author's pseudonym
 * to be listed. `groupKey` opens sealed entries the caller may read, whose facts must then verify.
 * Facts the export names must verify and be the entries they say settle them. Fails with
 * `LOG_HISTORY_*` codes: an export verifies exactly when nothing in it was changed.
 */
export async function verifyLogHistory(
  history: LogHistoryExport,
  options: {
    /** The log the caller expects: the id of the genesis it pinned. */
    readonly logId: string
    /** The verifier's clock, for timed takeovers (default `Date.now()`). */
    readonly nowMs?: number
    /** The epoch key of a key group the caller reads (`null`: not held). */
    readonly groupKey?: (group: string, epoch: number) => Uint8Array | null | undefined
  },
): Promise<VerifiedLogHistory> {
  const h = history as Partial<LogHistoryExport> | null
  if (h === null || typeof h !== 'object' || h.format !== LOG_HISTORY_FORMAT || !isList(h.runs) || !isList(h.facts) || !isList(h.takeovers) || h.genesis === null || typeof h.genesis !== 'object') {
    throw historyFailure('format', `not a ${LOG_HISTORY_FORMAT} export`)
  }
  const genesis = h.genesis
  let logId: string
  try {
    logId = computeGenesisLogId(genesis)
  } catch {
    throw historyFailure('genesis', 'the genesis does not encode')
  }
  if (logId !== genesis.logId || logId !== options.logId) throw historyFailure('genesis', `the genesis is not that of log ${options.logId}`)
  let chain: SequencerChain
  try {
    chain = sequencerChainOf(genesis, h.takeovers, { nowMs: options.nowMs ?? Date.now() })
  } catch (err) {
    throw historyFailure('unsigned', `the takeovers do not follow from the genesis: ${errorMessage(err)}`)
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // Every run's statements: linked where heights follow on, each on its own otherwise
  const runs = new Map<string, { readonly spec: DomainSpec; readonly statements: Map<number, DomainSettlementStatement>; readonly entries: StoredLogEntry[] }>()
  const chains: Record<string, { fromHeight: number; toHeight: number }[]> = {}
  for (const run of h.runs) {
    const r = run as Partial<LogHistoryRun> | null
    const domain = r?.domain
    const runStatements = r?.statements
    const runEntries = r?.entries
    if (typeof domain !== 'string' || !isList(runStatements) || !isList(runEntries)) {
      throw historyFailure('format', 'a run is not a domain with statements and entries')
    }
    if (runs.has(domain)) throw historyFailure('format', `two runs of ${domain}`)
    const spec = domain === AUTHORITY_DOMAIN ? AUTHORITY_SPEC : genesis.domains.find(d => d.domain === domain)
    if (spec === undefined) throw historyFailure('format', `the log has no domain ${domain}`)
    const byHeight = new Map<number, StoredLogEntry[]>()
    for (const e of runEntries) {
      if (e === null || typeof e !== 'object' || !Number.isSafeInteger(e.statementHeight) || !Number.isSafeInteger(e.position)) throw historyFailure('format', `an entry of ${domain} has no place`)
      const list = byHeight.get(e.statementHeight) ?? []
      list.push(e)
      byHeight.set(e.statementHeight, list)
    }
    const statements = new Map<number, DomainSettlementStatement>()
    const entries: StoredLogEntry[] = []
    const ranges: { fromHeight: number; toHeight: number }[] = []
    let prev: HistoryChainPlace | null = null
    for (const st of runStatements) {
      if (st === null || typeof st !== 'object' || !Number.isSafeInteger(st.height)) throw historyFailure('format', `a statement of ${domain} has no height`)
      const at = `${domain}@${st.height}`
      if (prev !== null && st.height <= prev.height) throw historyFailure('chain', `${at} is not above the statement before it`)
      const linked = prev !== null && st.height === prev.height + 1
      const covered = (byHeight.get(st.height) ?? []).sort((a, b) => a.position - b.position)
      byHeight.delete(st.height)
      const checked = await checkHistoryStatement({
        genesis,
        chain,
        spec,
        prev: linked ? prev : st.height === 0 ? HISTORY_CHAIN_START : null,
        statement: st,
        entries: covered,
        cas,
      })
      if ('problem' in checked) {
        switch (checked.problem) {
          case 'unsigned': throw historyFailure('unsigned', `${at} is not signed by the log's sequencer`)
          case 'out_of_order': throw historyFailure('chain', `${at} is not a statement of this log and domain at that height`)
          case 'predecessor': throw historyFailure('chain', `${at} does not name the statement before it`)
          case 'positions': throw historyFailure('chain', `${at} does not settle the positions that follow on`)
          case 'link': throw historyFailure('chain', `${at} does not link its authority predecessor`)
          case 'entries': throw historyFailure('entries', `${at}: the entries it settles are not all there`)
          case 'entry': throw historyFailure('entries', `${at}: entry ${checked.position} is not valid (${checked.why})`)
          case 'delta': throw historyFailure('entries', `${at}: the entries do not rebuild its delta root`)
        }
      }
      statements.set(st.height, st)
      entries.push(...covered)
      if (linked) ranges.at(-1)!.toHeight = st.height
      else ranges.push({ fromHeight: st.height, toHeight: st.height })
      prev = { height: st.height, hash: computeStatementHash(st), to: st.to }
    }
    if (byHeight.size > 0) throw historyFailure('entries', `${domain}: entries no statement of the export settles`)
    runs.set(domain, { spec, statements, entries })
    chains[domain] = ranges
  }

  // The authority, replayed from height 0 as a session folds it
  const auth = runs.get(AUTHORITY_DOMAIN)
  let view: LogAuthorityView | null = null
  let authorityTop = -1
  const authorityFromZero = chains[AUTHORITY_DOMAIN]?.[0]
  if (auth !== undefined && authorityFromZero?.fromHeight === 0) {
    authorityTop = authorityFromZero.toHeight
    view = new LogAuthorityView({ logId, genesisAt: epoch => authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, epoch) })
    view.ingest(authorityViewEntries(auth.entries.filter(e => e.statementHeight <= authorityTop), auth.statements, computeFactId))
    view.at(authorityTop)
    const refused = view.diverged[0]
    if (refused !== undefined) throw historyFailure('authority', `the replayed authority refuses fact ${refused.factId} settled at height ${refused.height} (${refused.code})`)
  }

  const verified: VerifiedLogEntry[] = []
  const entryAt = new Map<string, VerifiedLogEntry>()
  for (const [domain, run] of runs) {
    for (const e of run.entries) {
      const st = run.statements.get(e.statementHeight)!
      const at = `${domain}@${st.height}:${e.position}`
      // A statement of a domain links the authority statement it was settled under
      const linkHeight = domain === AUTHORITY_DOMAIN ? Math.max(0, st.height - 1) : st.links.authorityHeight
      const linkedAuthority = auth?.statements.get(linkHeight)
      if (domain !== AUTHORITY_DOMAIN && linkedAuthority !== undefined && computeStatementHash(linkedAuthority) !== st.links.authorityStatementHash) {
        throw historyFailure('chain', `${domain}@${st.height} does not link authority height ${linkHeight}`)
      }
      const reaches = view !== null && linkHeight <= authorityTop
      let body: VerifiedLogEntry['body']
      let author: string | null = null
      let authorTimeMs: number | null = null
      let fact: SignedFact | null = null
      if (e.publicFact !== undefined) {
        body = 'public'
        fact = e.publicFact
      } else if (e.encryptedEnvelope !== undefined) {
        body = 'encrypted'
        const env = e.encryptedEnvelope
        author = env.author === null ? null : bytesToHex(env.author)
        authorTimeMs = env.authorTime
        if (env.author === null && reaches) {
          const listed = view!.at(linkHeight).registers.groups.get(env.label)?.pseudonyms.get(env.epoch)
          if (!verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true).ok) throw historyFailure('entries', `${at}: the hidden author is not a listed pseudonym`)
        }
        const key = options.groupKey?.(env.label, env.epoch)
        if (key !== null && key !== undefined) {
          try {
            fact = await decryptFactFromGroup(env, key)
          } catch (err) {
            throw historyFailure('entries', `${at}: the sealed entry does not open to its author's fact (${errorMessage(err)})`)
          }
          if (!targetMatchesLog(fact.target, genesis)) throw historyFailure('entries', `${at}: the sealed fact is not for this log`)
        }
      } else {
        body = 'withdrawn'
        if (view === null || !view.withdrawn(e.factId, authorityTop)) throw historyFailure('entries', `${at} has no body, and the export's authority does not show it withdrawn`)
      }
      if (fact !== null) {
        author = bytesToHex(fact.author)
        authorTimeMs = fact.authorTime ?? null
      }
      const out: VerifiedLogEntry = {
        domain,
        height: st.height,
        position: e.position,
        epoch: st.epoch,
        statementTimeMs: st.time,
        entryId: e.factId,
        body,
        author,
        authorTimeMs,
        fact,
        factId: fact === null ? null : computeFactId(fact),
        capabilities: reaches && author !== null ? (view!.grants(linkHeight)[author] ?? []) : null,
      }
      verified.push(out)
      entryAt.set(`${domain}@${st.height}:${e.position}`, out)
    }
  }

  // The facts it names, each with the entry it says settles it
  const facts: VerifiedLogFact[] = []
  for (const item of h.facts) {
    const f = item as Partial<LogHistoryFact> | null
    if (f === null || typeof f !== 'object' || typeof f.domain !== 'string' || f.fact === null || typeof f.fact !== 'object' || f.settled === undefined) {
      throw historyFailure('format', 'a named fact is not a domain, a fact and its settlement')
    }
    const spec = genesis.domains.find(d => d.domain === f.domain)
    const fact = f.fact
    let factId: string
    try {
      factId = computeFactId(fact)
      if (spec === undefined || fact.label !== spec.label || !targetMatchesLog(fact.target, genesis) || !verifySignedFact(fact)) throw new Error('invalid')
    } catch {
      throw historyFailure('fact', `a named fact of ${f.domain} is not one its author signed for this log`)
    }
    let settlement: VerifiedLogFact['settlement'] = null
    if (f.settled !== null) {
      const entry = entryAt.get(`${f.domain}@${f.settled.height}:${f.settled.position}`)
      if (entry === undefined) throw historyFailure('fact', `fact ${factId}: the export holds no entry ${f.domain}@${f.settled.height}:${f.settled.position}`)
      let binding: 'fact' | 'envelope' | null = null
      if (entry.factId === factId || entry.entryId === factId) binding = 'fact'
      else if (entry.fact === null && entry.body === 'encrypted') {
        const env = runs.get(f.domain)!.entries.find(e => e.position === entry.position)!.encryptedEnvelope!
        const same =
          env.author !== null &&
          equalBytes(env.author, fact.author) &&
          env.authorTime === fact.authorTime &&
          env.epoch === fact.epoch &&
          env.label === fact.label &&
          equalBytes(encodeKernelCbor(env.target), encodeKernelCbor(fact.target))
        if (same) binding = 'envelope'
      }
      if (binding === null) throw historyFailure('fact', `fact ${factId} is not the entry ${f.domain}@${f.settled.height}:${f.settled.position}`)
      settlement = { ...entry, binding }
    }
    facts.push({
      factId,
      domain: f.domain,
      fact,
      author: bytesToHex(fact.author),
      authorTimeMs: fact.authorTime ?? null,
      operationId: fact.commandId ?? factId,
      settlement,
    })
  }

  return {
    logId,
    genesis,
    chains,
    entries: verified,
    facts,
    authority: view === null ? null : { height: authorityTop, grants: view.grants(authorityTop) },
  }
}

/**
 * Hand a log from one service to another, page by page, however long it is: export the first page
 * (which freezes the log at its anchor), make the takeover from it (`takeover`, say
 * `createTakeover` signed by the governed signers), stage every page and every CAS node at the
 * successor, open it there (`completeAdoption`), and tell the outgoing service (`noteTakeovers`),
 * which may be gone (`notified: false`). `exporter` signs the export requests: a governed signer,
 * timed standby or admin of the log; it also signs every step at the successor, which accepts
 * only a principal of the log's takeover clause (or the successor service itself). Run it again
 * after a failure: the successor resumes.
 */
export async function transferLog(params: {
  readonly from: LogServiceApi
  readonly to: LogServiceApi
  readonly logId: string
  readonly exporter: LogPrincipalIdentity
  readonly takeover: (from: {
    readonly anchor: DomainSettlementStatement
    readonly domainTips: LogExportPage['domainTips']
    readonly takeovers: readonly SequencerTakeover[]
    readonly successorHex: string
  }) => Promise<SequencerTakeover> | SequencerTakeover
  readonly onProgress?: (progress: { readonly records: number; readonly casNodes: number }) => void
}): Promise<{ readonly genesis: DomainLogGenesis; readonly takeovers: readonly SequencerTakeover[]; readonly notified: boolean }> {
  const { from, to, logId, exporter } = params
  // Sign against the outgoing service's clock, which checks each request's freshness
  const skew = (await from.info()).nowMs - Date.now()
  const request = <B>(action: 'export_log', body: B) => signHostRequest({ action, logId, body, issuedAtMs: Date.now() + skew, signer: exporter })

  // Until the successor completes, a failure ends the export, so the log takes writes again
  let page: LogExportPage
  let genesis: DomainLogGenesis
  let takeovers: SequencerTakeover[]
  try {
    page = await from.exportLog(request('export_log', {}))
    const anchorHash = computeStatementHash(page.anchor)
    const successorInfo = await to.info()
    const successorHex = successorInfo.sequencerPublicKeyHex
    // Each handover step at the successor is signed against its clock
    const toSkew = successorInfo.nowMs - Date.now()
    const adopt = (step: AdoptionStep) => signHostRequest({ action: 'adopt_log', logId, body: { step }, issuedAtMs: Date.now() + toSkew, signer: exporter })
    takeovers = [...page.takeovers, await params.takeover({ anchor: page.anchor, domainTips: page.domainTips, takeovers: page.takeovers, successorHex })]
    await to.beginAdoption({ genesis: page.genesis, takeovers, request: adopt('begin') })

    let records = 0
    for (;;) {
      await to.adoptRecords(logId, page.records, adopt('records'))
      records += page.records.length
      params.onProgress?.({ records, casNodes: 0 })
      if (page.next === null) break
      page = await from.exportLog(request('export_log', { after: page.next, anchorHash }))
    }

    // Walk the CAS DAG down from the roots, fetching what the successor lacks a batch at a time; what
    // the outgoing service never held is skipped, and a root it never held is not retained
    let casNodes = 0
    const absent = new Set<string>()
    let want = [...(await to.adoptCasNodes(logId, [], page.roots, adopt('cas'))).missing]
    while (want.length > 0) {
      const batch = await from.exportCasNodes(request('export_log', { hashes: want.slice(0, 1024), encodings: ['deflate-raw'] }))
      for (const h of batch.absent) absent.add(h)
      if (batch.nodes.length === 0 && batch.absent.length === 0) throw new Error('TRANSFER_CAS_STALLED')
      const res = batch.nodes.length > 0 ? await to.adoptCasNodes(logId, batch.nodes, [], adopt('cas')) : { missing: [] }
      casNodes += batch.nodes.length
      params.onProgress?.({ records, casNodes })
      const done = new Set([...batch.nodes.map(n => n.hash), ...batch.absent])
      want = [...new Set([...want.filter(h => !done.has(h)), ...res.missing.filter(h => !absent.has(h))])]
    }

    genesis = await to.completeAdoption(logId, { roots: page.roots.filter(r => !absent.has(r)), notices: page.notices }, adopt('complete'))
  } catch (err) {
    await Promise.resolve(from.abortExport(request('export_log', { abort: true as const }))).catch(() => undefined)
    throw err
  }
  let notified = true
  try {
    await from.noteTakeovers(logId, takeovers)
  } catch {
    notified = false
  }
  return { genesis, takeovers, notified }
}

/**
 * Hand a log to `successorHex` as its next sequencer: an authority statement one epoch on from the
 * transfer's anchor (`LogService.exportLog`), carrying on its authority root and naming each
 * domain's tip, signed by `signers`: enough of the genesis's governed signers (`kind: 'governed'`),
 * or the standby that takes over (`'timed'`). More signers can add theirs (`signTakeover`). Give
 * it with the transfer to the successor's `adoptLog`; readers follow it with `sequencerChainOf`.
 */
export async function createTakeover(params: {
  readonly transfer: Pick<LogExportPage, 'anchor' | 'domainTips'>
  readonly successorHex: string
  readonly kind?: 'governed' | 'timed'
  readonly signers: readonly { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }[]
  /** When the takeover is signed; defaults to now. A timed one must be its delay after the anchor. */
  readonly timeMs?: number
  readonly reason?: string
  /** Where readers reach the successor (its log service URL): sessions with `resolveService` follow it. */
  readonly successorEndpoint?: string
}): Promise<SequencerTakeover> {
  const anchor = params.transfer.anchor
  const anchorHash = computeStatementHash(anchor)
  // The takeover settles no facts: its delta is the empty tree
  const emptyDelta = await createEmptyProllyTree(new ContentAddressedStore({ store: new MemoryBytesStore() }), {
    keyMode: 'hash-keyed',
    domain: `delta:${AUTHORITY_DOMAIN}`,
  })
  const timeMs = params.timeMs ?? Date.now()
  const body: SettlementStatementBody = {
    v: 1,
    log: anchor.log,
    domain: AUTHORITY_DOMAIN,
    contract: anchor.contract,
    epoch: anchor.epoch + 1,
    height: anchor.height + 1,
    predecessor: anchorHash,
    from: anchor.to,
    to: anchor.to,
    throughMs: timeMs,
    delta: emptyDelta,
    time: timeMs,
    context: {
      authorityRoot: anchor.context?.['authorityRoot'],
      domainTips: params.transfer.domainTips,
      successorKey: params.successorHex,
      ...(params.successorEndpoint !== undefined ? { successorEndpoint: params.successorEndpoint } : {}),
    },
    links: { authorityHeight: anchor.height, authorityStatementHash: anchorHash },
    recoveryFence: anchor.recoveryFence,
    takeover: {
      kind: params.kind ?? 'governed',
      anchorHeight: anchor.height,
      preTakeoverEpoch: anchor.epoch,
      ...(params.reason !== undefined ? { reason: params.reason } : {}),
    },
    successor: sequencerKeyHash(params.successorHex),
  }
  return { anchor, statement: { ...body, signatures: params.signers.map(s => signStatement(body, s.publicKey, s.signingSeed)) } }
}

/** Add `signer`'s signature to a takeover (`createTakeover`), for signers who sign one at a time. */
export function signTakeover(
  takeover: SequencerTakeover,
  signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array },
): SequencerTakeover {
  const { signatures, ...body } = takeover.statement
  return { anchor: takeover.anchor, statement: { ...body, signatures: [...signatures, signStatement(body, signer.publicKey, signer.signingSeed)] } }
}

// ---------------------------------------------------------------------------
// 4. LogSession (Client / Agent Session over LogService & P2P)
// ---------------------------------------------------------------------------

export interface LogSessionSnapshot {
  readonly pinId: number
  readonly stateRoot: string
  readonly authorityRoot: string | null
  readonly bindingsRoot: string
  readonly importedViewRoots: Readonly<Record<string, string>>
  readonly pendingCount: number
  readonly topicToDomain: ReadonlyMap<string, string>
  readonly domains: ReadonlyMap<string, {
    readonly label: string
    readonly stateRoot: string
    readonly states: ReadonlyMap<string, unknown>
    readonly programs: ReadonlyMap<string, ModuleProgram | undefined>
    /** Each written topic's last accepted write (fact id), as `UnsignedFact.assumes` names it. */
    readonly lastOps: ReadonlyMap<string, string>
    /** The fold's topic and author heads at the capture, as programs read them. */
    readonly foldHeads: DomainFoldHeads
    /** The commands this state folded, in fold order (`LogSession.foldedCommands`). */
    readonly folded: FoldedCut
  }>
  readonly authorityGrants: Readonly<Record<string, readonly string[]>> | undefined
}

/** What one domain's captured state folded: immutable references, read lazily. */
export interface FoldedCut {
  /** The settled records; the state folded the first `settledCount`. */
  readonly settled: readonly SettledCommandRecord[]
  readonly settledCount: number
  /** The provisional facts folded after them, in fold order. */
  readonly provisional: readonly SignedFact[]
  /** The engine holding their outcomes (outcomes of folded facts never change in it). */
  readonly engine: DomainFoldEngine
}

/** A domain state an isolated candidate reads (`LogSession.openCandidate`). */
export interface CandidateState {
  topicState(topic: string): unknown
  /** The fact id of `topic`'s last accepted write; `null` while none changed it. */
  topicLastOp(topic: string): string | null
  /** The topic's `query(state, input, ctx)` against this state. */
  query(topic: string, input: unknown): Promise<unknown>
}

/** A program a candidate runs a topic under instead of its binding's (`LogSession.openCandidate`). */
export type CandidateProgram = Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config'>

interface CandidateSimulationOptions {
  readonly authorTimeMs?: number
  readonly commandId?: string
  readonly target?: FactTarget
  readonly assumes?: readonly FactAssumption[]
}

/** An isolated candidate of one domain (`LogSession.openCandidate`): its base state, and what writes do to it. */
export interface DomainCandidate extends CandidateState {
  readonly domain: string
  /** Fold `parts` as one write signed here onto a fresh copy of the base: the outcome and the state after it. */
  simulate(
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options?: CandidateSimulationOptions,
  ): Promise<CandidateState & { readonly factId: string; readonly outcomes: readonly CommandOutcomeRecord[] }>
}

/** A command a state folded (`LogSession.foldedCommands`): settled, or provisional (no `settlement`). */
export interface FoldedCommand {
  readonly domain: string
  readonly factId: string
  readonly authorHex: string
  readonly authorTimeMs: number | null
  /** The request it carries: the fact's signed command id, else its fact id. */
  readonly operationId: string
  /** Where the service settled it; absent while provisional. */
  readonly settlement?: { readonly height: number; readonly position: number; readonly statementTimeMs: number }
  readonly parts: SettledCommand['parts']
}

/** Claims a session found contradicted (`LogSession.derivationEvidence`). */
export type DerivationEvidence =
  | { readonly kind: 'dispute'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly outputs: readonly { readonly outputRoot: string; readonly readsRoot: string; readonly signers: readonly string[] }[] }
  | { readonly kind: 'equivocation'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly signerHex: string; readonly readsRoot: string }
  | { readonly kind: 'overturn'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly claimedOutputRoot: string; readonly executedOutputRoot: string; readonly claimers: readonly string[] }

export interface LogSessionOptions {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly host?: LogServiceApi
  /**
   * Connect to a service by the endpoint a takeover names (say, `url => connectLogService(url)`).
   * With it the session follows a handed-over log to its new sequencer by itself; without it, the
   * session keeps reading from the old service, which serves the chain but takes no writes.
   */
  readonly resolveService?: (endpoint: string) => LogServiceApi
  readonly domains: readonly DomainSpec[]
  readonly programs?: readonly DomainProgram[]
  readonly initialBindings?: readonly { readonly domain: string; readonly topic: string; readonly programHash: string; readonly initialState?: unknown }[]
  readonly trustAxes?: Partial<TrustAxesConfig>
  readonly hideMetadata?: boolean
  /** This device's wall clock (author times, request and boot-proof issue times); defaults to `Date.now`. */
  readonly now?: () => number
  /**
   * Run topics bound on-log (`bind` assertions) to pinned modules: the content store holding (and
   * receiving) their code, and the reducer sandbox that runs it. Without them, only `programs`
   * given here run.
   */
  readonly modules?: {
    readonly cas: ContentAddressedStore
    readonly sandbox: ReducerSandbox
    readonly maxMemoryBytes?: number
    /**
     * Whom this replica believes about derivation outputs (`chronolog:derive`, granted to a binding
     * whose config names the descriptors it may run as `derive: { descriptors: [...] }`). Without
     * it every derivation runs here.
     */
    readonly derive?: {
      readonly policy: DerivePolicy
      /** Locally installed implementations keyed by exact public continuation descriptor. */
      readonly continuationRunners?: NonNullable<DerivationTableOptions['continuationRunners']>
      /** Locally reexecute at most this many missing continuation predecessors per request (0–255, default 0). */
      readonly maxContinuationReplaySteps?: number
      /**
       * Attest what this device runs for others:
       * - `true`: attach inline execution claims on authored facts (blocking preflight) AND publish
       *   claims for any derivations executed while folding (`publishAttestations`).
       * - `'deferred'`: fast path for shared machines — enqueue authored command intents immediately
       *   without waiting for local execution, then publish execution claims asynchronously via
       *   `publishAttestations()` once settled and folded in global order.
       */
      readonly attest?: boolean | 'deferred'
    }
  }
  /**
   * The log's bindings changed (`bindings()`): called after the authority is pulled or a checkpoint
   * installed, before the domains fold under the new bindings.
   */
  readonly onBindings?: () => void
  /**
   * The device's local store: the session keeps its facts, settlements, cursors, outbox, authority
   * and keys there, and `LogSession.open` restores them, so it authors offline and survives reloads.
   */
  readonly store?: BytesStore
}

export interface SessionSyncResult {
  readonly pulledCount: number
  readonly pushedCount: number
  readonly rewrappedCount: number
  readonly rejected: readonly { readonly factId: string; readonly code: string; readonly reason?: string }[]
}

/**
 * A domain's settlement chain as a session checked it: the last statement it linked (each
 * statement names its predecessor's hash, and positions follow on without a gap).
 */
export interface ChainTip {
  readonly height: number
  readonly hash: string
  /** The last position the statement (or one before it) settled. */
  readonly to: number
  readonly statement: DomainSettlementStatement
}

/**
 * Evidence that the log's sequencer signed two histories of one domain: a statement that conflicts
 * with one this session verified. Only signed statements in the log's sequencer chain count, so a
 * missing or garbled answer never makes one.
 */
export interface StatementDivergence {
  readonly domain: string
  readonly height: number
  /**
   * `conflict`: two statements at one height; `predecessor`: the next statement names another
   * predecessor; `positions`: it settles positions that do not follow on; `orphaned`: a takeover
   * voided the statement this session verified last.
   */
  readonly kind: 'conflict' | 'predecessor' | 'positions' | 'orphaned'
  /** The hash of the statement this session verified at (or just below) `height`. */
  readonly verifiedHash: string
  /** The hash of the conflicting statement (the voided one's own for `orphaned`). */
  readonly conflictingHash: string
}

/** What `LogSession.divergence` reports: signed statement conflicts, and authority facts this session's replay refused. */
export interface LogDivergence {
  readonly statements: readonly StatementDivergence[]
  readonly authority: readonly { readonly factId: string; readonly height: number; readonly code: string }[]
}

/** How a page's statements extend a domain's verified chain. */
interface ChainWalk {
  /** Statements that extend the chain, in height order. */
  readonly linked: readonly DomainSettlementStatement[]
  /** Those among them that settle entries of the page, by height. */
  readonly settling: ReadonlyMap<number, DomainSettlementStatement>
  /** Why the walk stopped before the page's last entry, if it did. */
  readonly stop: null | { readonly kind: 'gap' | 'invalid' | 'diverged'; readonly reason: string }
}

/** Statements settling no entry a session fetches by height in one walk at most (the next walk goes on). */
const MAX_CHAIN_FILL = 512

export interface ProcessedNoticeReport {
  readonly epochRotationsHandled: number
  readonly acceptedNotices: readonly { readonly factHash: string; readonly viewHash: string; readonly matchedTags: readonly string[] }[]
  readonly flaggedBadNotices: readonly { readonly factHash: string; readonly senderHex: string; readonly viewHash: string }[]
  readonly layer1Positions: readonly number[]
  /** Notices whose processing failed: they stay queued on the service and come again next poll. */
  readonly failedNotices: readonly { readonly id: string | null; readonly reason: string }[]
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

/** Refusals a later sync may get past: the item stays in the outbox. */
const RETRYABLE_SUBMIT_CODES: ReadonlySet<string> = new Set(['RATE_LIMITED', 'INGRESS_RATE_LIMITED', 'LOG_FROZEN_FOR_HANDOVER', 'LOG_HANDED_OVER', 'EPOCH_ROTATION_REQUIRED'])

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
  /** Its key in the session's store, when it has one. */
  readonly seq?: number
}

/** A settled command as `LogSession.settledCommands` reads it. */
/** The topic of the service's notice that a log settled new facts (see `LogService.signalListener`). */
export const LOG_CHANGED_SIGNAL = '$log'

/**
 * A log's settlement mark: its sequencer epoch count and the sum of its domains' statement heights.
 * Every settled statement raises it, it survives a restart (both are stored), and every listener
 * of one notice hears the same mark.
 */
function logSettlementMark(log: HostLogState): string {
  let heights = 0
  for (const dom of log.domains.values()) heights += dom.tip?.height ?? 0
  return `${log.takeovers.length}-${heights}`
}

export interface SettledCommand {
  readonly domain: string
  readonly height: number
  readonly position: number
  readonly factId: string
  readonly authorHex: string
  readonly authorTimeMs: number | null
  readonly statementTimeMs: number
  /**
   * The account a guest write's sign-in credential names, as the fact carries it (whether it held is
   * the fold's call: see the parts' outcomes). Absent on a fact without one.
   */
  readonly credentialAccount?: string
  /** The log withdrew it (`withdraw`): it never happened, and no part folds. */
  readonly withdrawn?: true
  readonly parts: readonly {
    readonly kind: string
    readonly topic: string
    readonly command?: string
    readonly input?: unknown
    /** Its outcome in the settled fold; absent until the fold reached it. */
    readonly outcome?: 'accepted' | 'rejected' | 'fuel_exhausted'
    readonly reason?: string
  }[]
}

/** A domain's final prefix (`LogSession.queryFinal`): its last folded entry, or the checkpoint the fold started from (no time). */
export interface FinalCut {
  readonly height: number
  readonly position: number
  readonly statementTimeMs: number | null
}

interface SettledCommandRecord {
  readonly height: number
  /** The entry's position: a statement settles a batch, in position order. */
  readonly position: number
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

/** A settled entry a session skipped because it could not be read (bad ciphertext, forged inner fact). */
export interface InvalidLogEntry {
  readonly domain: string
  readonly position: number
  readonly statementHeight: number
  readonly reason: string
}

const MAX_INVALID_ENTRY_DIAGNOSTICS = 64

/** Rounds one reconciliation runs at most; a result with `complete: false` is continued by the next. */
const MAX_NEGENTROPY_ROUNDS = 64

/** The code of a failed service request (`CODE:detail` messages), for the sync result. */
function submitErrorCode(err: unknown): string {
  const message = errorMessage(err)
  const code = /^[A-Z][A-Z0-9_]+/.exec(message)?.[0]
  return code ?? 'SUBMIT_FAILED'
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

export class LogSession {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  /** The service this session syncs with; after a handover, the successor it followed. */
  get host(): LogServiceApi | null {
    return this.#host
  }

  #host: LogServiceApi | null
  readonly #resolveService: ((endpoint: string) => LogServiceApi) | null
  readonly #now: () => number
  /**
   * The trust axes this session acts under: each is the stronger of what the log's genesis sets
   * (learned at boot) and what this session was opened with. A device never weakens a log's choice.
   */
  get trustAxes(): TrustAxesConfig {
    const g = this.#genesisAxes
    if (g === null) return this.#localAxes
    const rank = (v: string) => ['default', 'intermediate', 'hardened'].indexOf(v)
    const harder = <T extends string>(a: T, b: T): T => (rank(b) > rank(a) ? b : a)
    return {
      admission: harder(this.#localAxes.admission, g.admission),
      dataPath: harder(this.#localAxes.dataPath, g.dataPath),
      metadata: harder(this.#localAxes.metadata, g.metadata),
    }
  }

  readonly #localAxes: TrustAxesConfig
  #genesisAxes: TrustAxesConfig | null = null

  readonly #domainSpecs = new Map<string, DomainSpec>()
  readonly #engines = new Map<string, DomainFoldEngine>()
  readonly #viewEngines = new Map<string, IncrementalDatalogViews>()
  readonly #pinnedSnapshots = new Map<number, { readonly stateRoot: string; readonly importedViewRoots: Readonly<Record<string, string>> }>()
  #nextSnapshotPinId = 1
  /** Each domain's settled prefix, applied once: a sync applies only the records it added. */
  readonly #settledEngines = new Map<string, { readonly engine: DomainFoldEngine; applied: number }>()
  readonly #initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }> = []
  readonly #programs = new Map<string, DomainProgram>()
  readonly #groupKeys = new Map<string, Map<number, Uint8Array>>() // group -> epoch -> key
  readonly #pseudonymSeeds = new Map<string, Uint8Array>() // `${group}@${epoch}` -> this member's pseudonym seed
  readonly #cursors = new Map<string, number>() // domain -> last sequenced position
  /** Per domain (the authority under `AUTHORITY_DOMAIN`), the last statement whose chain this session checked. */
  readonly #chainTips = new Map<string, ChainTip>()
  /** Signed conflicts with a verified chain: the domains they name stop advancing. */
  readonly #divergence = new Map<string, StatementDivergence>()
  readonly #knownFacts = new Map<string, Map<string, SignedFact>>() // domain -> factId -> SignedFact
  /** Execution claims in the facts this session knows, by derivation (`chronolog:derive`). */
  #derivationClaims: DerivationClaimIndex | null = null
  /** Claim-carrying facts indexed by factId so replica claim filtering can verify guest credentials and withdrawals. */
  readonly #claimFacts = new Map<string, { readonly fact: SignedFact; readonly timeMs: number }>()
  /** Facts seen before the derivation module loaded (`#ensureDerivations` indexes them then). */
  #claimBacklog: SignedFact[] | null = null
  #derivations: DerivationModule | null = null

  /** Index a fact's execution claims (kept until the derivation module loads). */
  #ingestClaims(fact: SignedFact, timeMs?: number): void {
    if (fact.parts.some(p => p.kind === 'assertion' && p.relation === 'claim')) {
      this.#claimFacts.set(computeFactId(fact), { fact, timeMs: timeMs ?? fact.authorTime ?? this.#now() })
    }
    if (this.#derivationClaims !== null) this.#derivationClaims.ingest(fact)
    else this.#claimBacklog?.push(fact)
  }

  /** Whether an indexed claim is authorized by the log's per-log `derivation_deciders` policy. */
  #claimAllowed(claim: { readonly signerHex: string; readonly factId: string }): boolean {
    if (this.#authorityView === null) return true
    if (this.#authorityView.withdrawn(claim.factId, Number.MAX_SAFE_INTEGER)) return false
    const meta = this.#claimFacts.get(claim.factId)
    return this.#authorityView.canDecideDerivation(
      claim.signerHex,
      Number.MAX_SAFE_INTEGER,
      meta !== undefined ? { fact: meta.fact, timeMs: meta.timeMs } : undefined,
    )
  }

  /** Whether this session's signer is permitted by the log's `derivation_deciders` policy to publish execution claims. */
  #canIAttest(fact: Pick<SignedFact, 'author' | 'parts' | 'target'>, timeMs: number): boolean {
    if (this.#authorityView === null) return true
    return this.#authorityView.canDecideDerivation(bytesToHex(this.identity.publicKey), Number.MAX_SAFE_INTEGER, { fact, timeMs })
  }

  /** Load `chronolog:derive` (once), and index the claims seen so far. */
  async #ensureDerivations(): Promise<void> {
    if (this.#derivations !== null || this.#claimBacklog === null) return
    const module = await loadDerivationModule()
    if (this.#derivations !== null) return
    this.#derivations = module
    const index = new module.DerivationClaimIndex()
    for (const fact of this.#claimBacklog) index.ingest(fact)
    this.#claimBacklog = null
    this.#derivationClaims = index
  }
  /** Derivation answers this session's folds learned, by execution key: how each is known (executed or claimed). */
  readonly #derivationAnswers = new Map<string, DerivationAnswer>()
  /** Only the exact preflight fact may contribute evidence. Simulations share the binding and its table. */
  readonly #derivationUses = new Map<string, { factId: string; answers: Map<string, DerivationAnswer> }>()
  readonly #overturnedDomains = new Set<string>()
  /** Executed answers an attesting session has yet to publish claims for (`publishAttestations`). */
  readonly #pendingAttestations = new Map<string, { readonly domain: string; readonly answer: DerivationAnswer; readonly intentId?: string }>()
  /** Fact ids authored with `attest: 'deferred'` whose executed answers should be published when folded. */
  readonly #deferredAttestFacts = new Set<string>()
  /** Non-zero while folding an unpublished local branch (cache answers, never queue parent attestations). */
  #suppressPendingAttestations = 0
  /** Each domain's derivation tables (one per granted binding). */
  readonly #derivationTables = new Map<string, Set<DerivationTable>>()
  /** What claims this session saw contradicted: disputes, equivocations, overturned answers. */
  readonly #derivationEvidence: DerivationEvidence[] = []

  /** Claims this session found contradicted (the evidence a challenge carries), oldest first. */
  get derivationEvidence(): readonly DerivationEvidence[] {
    return [...this.#derivationEvidence]
  }
  readonly #invalidEntries: InvalidLogEntry[] = []
  readonly #settledHistory = new Map<string, SettledCommandRecord[]>() // domain -> ordered settled commands with exact links
  readonly #settledFactIds = new Map<string, Set<string>>() // domain -> O(1) settled factId set
  /**
   * Per domain, what the live engine folded: the first `settledCount` records of `settled`, then
   * `provisional` in fold order. Never changed in place (a snapshot keeps it): a settled record
   * inserted inside that prefix copies the history array first.
   */
  readonly #liveFold = new Map<string, Omit<FoldedCut, 'engine'>>()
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
  /** This session's own fold of the log's authority domain (from the host), once it has the genesis. */
  #authorityView: LogAuthorityView | null = null
  #takeovers: readonly SequencerTakeover[] = []
  readonly #modulePrograms: ModulePrograms | null
  readonly #deriveOptions: NonNullable<LogSessionOptions['modules']>['derive']
  readonly #store: LogSessionStore | null
  readonly #onBindings: (() => void) | undefined

  constructor(options: LogSessionOptions) {
    this.logId = options.logId
    this.identity = options.identity
    this.#host = options.host ?? null
    this.#resolveService = options.resolveService ?? null
    this.#onBindings = options.onBindings
    this.#now = options.now ?? Date.now
    this.#store = options.store === undefined ? null : new LogSessionStore(options.store, options.logId)
    const modules = options.modules === undefined ? undefined : { ...options.modules }
    const derive = this.#deriveOptions = captureLogDeriveOptions(modules?.derive)
    if (modules !== undefined) this.#claimBacklog = []
    this.#modulePrograms = modules === undefined ? null : new ModulePrograms({
      logId: options.logId,
      cas: modules.cas,
      sandbox: modules.sandbox,
      ...(modules.maxMemoryBytes !== undefined ? { maxMemoryBytes: modules.maxMemoryBytes } : {}),
      deriveHost: binding => {
        const descriptors = bindingDerivations(binding)
        if (descriptors === null) return undefined
        const claims = this.#derivationClaims!
        const evidence = (e: DerivationEvidence) => { this.#derivationEvidence.push(e) }
        const table = new this.#derivations!.DerivationTable({
          cas: modules.cas,
          // Outputs, read sets and checkpoints are stored and published as plain content: a private
          // domain's would leak, so its derivations are refused until they are sealed
          ...(this.#domainSpecs.get(binding.domain)?.label !== 'public' ? { refuse: "DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: derivations aren't available in private domains yet" } : {}),
          sandbox: modules.sandbox,
          allowed: new Set(descriptors),
          policy: derive?.policy ?? { mode: 'execute' },
          ...(derive?.continuationRunners === undefined ? {} : { continuationRunners: derive.continuationRunners }),
          ...(derive?.maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps: derive.maxContinuationReplaySteps }),
          claims: drvHash => claims.claims(drvHash).filter(c => this.#claimAllowed(c)),
          fetchClaimNodes: async hashes => { await this.fetchContent(hashes, undefined, { links: false }) },
          logId: this.logId,
          isDeterministicCode: isDeterministicSandboxCode,
          onAnswer: a => {
            this.#derivationAnswers.set(a.keys.execKey, a)
            // Queue executions even if a later part interrupts preflight. Publication deduplicates
            // against the signed fact once authoring completes.
            if ((derive?.attest === true || derive?.attest === 'deferred') && a.basis === 'executed' && this.#suppressPendingAttestations === 0) {
              this.#pendingAttestations.set(JSON.stringify([binding.domain, a.keys.execKey]), { domain: binding.domain, answer: a })
            }
          },
          onUse: (a, factId) => {
            const collector = this.#derivationUses.get(binding.domain)
            if (collector !== undefined && collector.factId === factId) collector.answers.set(a.keys.execKey, a)
            if (a.basis === 'executed' && this.#suppressPendingAttestations === 0 && factId !== undefined) {
              const key = JSON.stringify([binding.domain, a.keys.execKey])
              const shouldQueue = derive?.attest === true || derive?.attest === 'deferred' || this.#deferredAttestFacts.has(factId)
              if (shouldQueue) {
                this.#pendingAttestations.set(key, { domain: binding.domain, answer: a, intentId: factId })
                this.#deferredAttestFacts.delete(factId)
              }
            }
          },
          onDispute: d => evidence({ kind: 'dispute', domain: binding.domain, topic: binding.topic, drvHash: d.drvHash, outputs: d.outputs }),
          onEquivocation: (signerHex, drvHash, readsRoot) => evidence({ kind: 'equivocation', domain: binding.domain, topic: binding.topic, drvHash, signerHex, readsRoot }),
          onOverturn: o => {
            // Verification can stop on the next answer. Invalidate now, before that await.
            this.#settledEngines.delete(binding.domain)
            this.#overturnedDomains.add(binding.domain)
            evidence({ kind: 'overturn', domain: binding.domain, topic: binding.topic, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, executedOutputRoot: o.executedOutputRoot, claimers: o.claimers })
          },
        })
        let tables = this.#derivationTables.get(binding.domain)
        if (tables === undefined) this.#derivationTables.set(binding.domain, tables = new Set())
        tables.add(table)
        return table
      },
    })
    this.#localAxes = {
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

  /** A session that first restores what its store holds (facts, outbox, authority, keys). */
  static async open(options: LogSessionOptions): Promise<LogSession> {
    const session = new LogSession(options)
    await session.#restore()
    return session
  }

  async #restore(): Promise<void> {
    const loaded = await this.#store?.load()
    if (loaded === undefined || loaded === null) return
    const genesis = loaded.genesis as DomainLogGenesis
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
    this.#genesis = genesis
    this.#takeovers = loaded.takeovers
    for (const k of loaded.groupKeys) {
      if (k.pseudonymSeed !== undefined) this.#pseudonymSeeds.set(`${k.group}@${k.epoch}`, k.pseudonymSeed)
      let byEpoch = this.#groupKeys.get(k.group)
      if (!byEpoch) this.#groupKeys.set(k.group, (byEpoch = new Map<number, Uint8Array>()))
      byEpoch.set(k.epoch, k.key)
    }
    if (loaded.authorityBase !== null) {
      // A checkpoint's authority, verified when it was installed: the view goes on from it
      const b = loaded.authorityBase
      const chain = sequencerChainOf(genesis, this.#takeovers, { nowMs: this.#now() })
      const registers = AuthorityRegisters.fromRecord(decodeLogWire(b.registers) as AuthorityRegistersRecord)
      const evaluation = evaluateAuthority(authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, b.epoch), registers, b.timeMs)
      this.#authorityView = this.#newAuthorityView(genesis, { height: b.height, registers, evaluation })
    }
    // A base of another format is unreadable: the domain is pulled and folded again from the start
    const refolded = new Set<string>()
    for (const [domain, base] of loaded.domainBases) {
      if (!this.#domainSpecs.has(domain)) continue
      if ((base.format as string | undefined) === LOG_CHECKPOINT_FORMAT) this.#checkpointBases.set(domain, base)
      else {
        refolded.add(domain)
        this.#store?.dropDomainFold(domain)
      }
    }
    if (loaded.authority.length > 0 || loaded.authorityCursor > 0) {
      this.#ensureAuthorityView(genesis).ingest(loaded.authority)
      this.#authorityCursor = loaded.authorityCursor
    }
    const withdrawnNow = this.#authorityView?.latest().registers.withdrawn.size ?? 0
    for (const [domain, base] of this.#checkpointBases) if ((base.withdrawn ?? 0) < withdrawnNow) this.#checkpointStale.add(domain)
    for (const [domain, facts] of loaded.facts) {
      const known = this.#knownFacts.get(domain)
      if (known === undefined) continue
      const settled = loaded.settlements.get(domain)
      const history = this.#settledHistory.get(domain)!
      const ids = this.#settledFactIds.get(domain)!
      for (const [factId, fact] of facts) {
        known.set(factId, fact)
        const st = refolded.has(domain) ? undefined : settled?.get(factId)
        this.#ingestClaims(fact, st?.statementTimeMs)
        if (st === undefined) continue
        ids.add(factId)
        const cp = this.#checkpointBases.get(domain)
        if (cp !== undefined && st.height <= cp.height) continue
        history.push({ height: st.height, position: st.position, factId, fact, statementTimeMs: st.statementTimeMs, links: st.links })
      }
      history.sort((a, b) => a.height - b.height || a.position - b.position)
    }
    for (const [domain, position] of loaded.cursors) if (this.#cursors.has(domain) && !refolded.has(domain)) this.#cursors.set(domain, position)
    for (const [domain, tip] of loaded.chainTips) {
      if (domain === AUTHORITY_DOMAIN || (this.#cursors.has(domain) && !refolded.has(domain))) this.#chainTips.set(domain, tip)
    }
    for (const domain of loaded.historyComplete) if (!refolded.has(domain)) this.#historyComplete.add(domain)
    for (const item of loaded.outbox) {
      this.#pendingOutbox.push({
        domain: item.domain,
        fact: item.fact,
        factId: item.factId,
        seq: item.seq,
        ...(item.authoredEpoch !== undefined ? { authoredEpoch: item.authoredEpoch } : {}),
      })
    }
    for (const domain of this.#domainSpecs.keys()) await this.#rebuildDomainEngine(domain)
  }

  readonly #changeListeners = new Set<(domains: readonly string[], source: LogChangeSource) => void>()
  #changeSource: LogChangeSource = 'local'

  /**
   * Call `listener` with the domains whose state changed and where the change came from (`store`:
   * taken from the device store another session wrote); returns the unsubscribe.
   */
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void {
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  #notifyChange(domains: readonly string[]): void {
    const source = this.#changeSource
    for (const l of this.#changeListeners) {
      try {
        l(domains, source)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  /** The domain a topic folds in: its on-log binding's, else the domain that lists it. */
  domainOfTopic(topic: string): string | undefined {
    const bound = this.#authorityView?.latest().registers.bindings.get(topic)
    if (bound !== undefined && this.#domainSpecs.has(bound.domain)) return bound.domain
    for (const [name, spec] of this.#domainSpecs) if (spec.topics.includes(topic)) return name
    for (const [name, engine] of this.#engines) if (engine.topics.has(topic)) return name
    return undefined
  }

  /** Domains of this session, with their labels. */
  get domains(): readonly DomainSpec[] {
    return [...this.#domainSpecs.values()]
  }

  /** Facts authored here and not yet settled by the host. */
  get pendingCount(): number {
    return this.#pendingOutbox.length
  }

  /**
   * A domain's settled commands in settled order, after `after` (a `(height, position)` place),
   * at most `limit`: who wrote each, when, its command parts (decrypted, for a private domain this
   * session holds the key of) and each part's outcome in the settled fold (absent until folded).
   */
  settledCommands(
    domain: string,
    { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): readonly SettledCommand[] {
    const history = this.#settledHistory.get(domain)
    if (history === undefined) return []
    const out: SettledCommand[] = []
    for (let i = 0; i < history.length && out.length < limit; i++) {
      const rec = history[i]!
      if (after !== undefined && (rec.height < after.height || (rec.height === after.height && rec.position <= after.position))) continue
      out.push(this.#describeSettled(domain, history, i))
    }
    return out
  }

  /**
   * The settled command facts of a public domain that target this log's fork family (REDESIGN §8.5),
   * in settled order and exactly as their authors signed them: what another log of the family imports
   * (`importFamilyFacts`) to follow this log or to merge from it. Facts this device verified on pull.
   */
  familyFacts(
    domain: string,
    { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): readonly { readonly height: number; readonly position: number; readonly factId: string; readonly fact: SignedFact }[] {
    const spec = this.#domainSpecs.get(domain)
    if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (spec.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const history = this.#settledHistory.get(domain) ?? []
    const out: { height: number; position: number; factId: string; fact: SignedFact }[] = []
    for (const rec of history) {
      if (out.length >= limit) break
      if (after !== undefined && (rec.height < after.height || (rec.height === after.height && rec.position <= after.position))) continue
      if (rec.fact.target.kind !== 'family') continue
      out.push({ height: rec.height, position: rec.position, factId: rec.factId, fact: rec.fact })
    }
    return out
  }

  /**
   * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
   * settled facts the checkpoint stands in for are fetched from the service (a page at a time),
   * each in a statement the sequencer signed that commits to it, each fact's signature checked. They
   * are returned, not folded or kept. After the checkpoint, the local history answers.
   */
  async fetchFamilyFacts(
    domain: string,
    { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): Promise<readonly { readonly height: number; readonly position: number; readonly factId: string; readonly fact: SignedFact }[]> {
    const base = this.#checkpointBases.get(domain)
    const from = after?.position ?? 0
    if (base === undefined || from >= base.position || !this.host) return this.familyFacts(domain, { ...(after !== undefined ? { after } : {}), limit })
    const spec = this.#domainSpecs.get(domain)
    if (spec?.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const out: { height: number; position: number; factId: string; fact: SignedFact }[] = []
    let cursor = from
    while (out.length < limit && cursor < base.position) {
      const pulled = await this.#withHostClock(() => this.host!.pullAfter(this.logId, domain, cursor))
      const settling = await this.#settlingStatements(domain, pulled.entries, pulled.statements, pulled.takeovers)
      let reached = cursor
      for (const e of [...pulled.entries].sort((a, b) => a.position - b.position)) {
        if (e.position <= reached) continue
        // In order, each in a statement that verified; anything else ends the page (never skipped)
        if (e.position !== reached + 1 || !settling.has(e.statementHeight)) break
        reached = e.position
        if (e.position > base.position) break
        const fact = e.publicFact
        if (fact === undefined || !targetMatchesLog(fact.target, this.#genesis ?? { logId: this.logId }) || !verifySignedFact(fact)) continue
        if (fact.target.kind !== 'family') continue
        out.push({ height: e.statementHeight, position: e.position, factId: e.factId, fact })
        if (out.length >= limit) break
      }
      if (reached === cursor) throw new Error(`FAMILY_HISTORY_UNAVAILABLE:${domain}@${cursor}`)
      cursor = reached
    }
    if (out.length < limit) {
      const last = out[out.length - 1]
      const rest = this.familyFacts(domain, { after: last !== undefined ? { height: last.height, position: last.position } : { height: base.height, position: base.position }, limit: limit - out.length })
      out.push(...rest)
    }
    return out
  }

  /**
   * Admit command facts of another log of this log's fork family, with their original signatures
   * (a union merge, REDESIGN §8.5): following a parent, or merging from a copy. The facts keep their
   * authors and author times; this log's rules alone decide each one, as for a write of its own, so
   * an author this log does not let write is refused. Only `family`-targeted public command facts
   * of this family qualify. A fact this log already holds is admitted once (`known`).
   */
  async importFamilyFacts(
    domain: string,
    facts: readonly SignedFact[],
  ): Promise<readonly ({ readonly factId: string; readonly ok: true; readonly known: boolean } | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string })[]> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const spec = this.#domainSpecs.get(domain)
    if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (spec.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const root = familyRootOf(await this.#logGenesis())
    const known = this.#knownFacts.get(domain)
    const results: ({ factId: string; ok: true; known: boolean } | { factId: string; ok: false; code: string; reason: string })[] = []
    const submit: { index: number; fact: SignedFact }[] = []
    for (const fact of facts) {
      const factId = computeFactId(fact)
      const refuse = (code: string, reason: string) => results.push({ factId, ok: false, code, reason })
      if (fact.target.kind !== 'family' || fact.target.rootLogId !== root) refuse('FAMILY_IMPORT_TARGET', 'the fact does not target this log\'s fork family')
      else if (fact.label !== 'public') refuse('FAMILY_IMPORT_LABEL', 'only public facts are imported')
      else if (fact.parts.some(part => part.kind !== 'command')) refuse('FAMILY_IMPORT_PARTS', 'only command facts are imported')
      else if (!verifySignedFact(fact)) refuse('INVALID_SIGNATURE', 'the fact\'s signature does not verify')
      else if (known?.has(factId)) results.push({ factId, ok: true, known: true })
      else { submit.push({ index: results.length, fact }); results.push({ factId, ok: true, known: false }) }
    }
    if (submit.length > 0) {
      const settled = await this.host.submitEntries(this.logId, { domain, items: submit.map(s => ({ publicFact: s.fact })) })
      settled.forEach((res, i) => {
        if (res.ok) return
        const at = submit[i]!.index
        results[at] = { factId: results[at]!.factId, ok: false, code: res.code, reason: 'reason' in res ? res.reason : res.code }
      })
      await this.syncWithHost()
    }
    return results
  }

  #describeSettled(domain: string, history: readonly SettledCommandRecord[], i: number): SettledCommand {
    const rec = history[i]!
    const engine = this.#settledEngines.get(domain)
    const folded = engine === undefined ? 0 : engine.applied
    const credential = credentialOf(rec.fact)
    return {
      domain,
      height: rec.height,
      position: rec.position,
      factId: rec.factId,
      authorHex: bytesToHex(rec.fact.author),
      authorTimeMs: rec.fact.authorTime,
      statementTimeMs: rec.statementTimeMs,
      ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
      ...(this.#authorityView?.withdrawn(rec.factId, Number.MAX_SAFE_INTEGER) === true ? { withdrawn: true as const } : {}),
      // Evidence (a guest's credential) is no part of what the fact asks
      parts: rec.fact.parts.flatMap((part, partIndex) => {
        if (isEvidenceAssertionPart(part)) return []
        const outcome = i < folded ? engine!.engine.getOutcome(rec.factId, partIndex) : undefined
        const settled = outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}) }
        return [part.kind === 'command'
          ? { kind: 'command' as const, topic: part.topic, command: part.command, input: part.input, ...settled }
          : { kind: part.kind, topic: (part as { topic?: string }).topic ?? '', ...settled }]
      }),
    }
  }

  /** One settled fact as `settledCommands` describes it, or undefined if it is not settled here. */
  settledCommand(domain: string, factId: string): SettledCommand | undefined {
    const history = this.#settledHistory.get(domain)
    if (history === undefined || this.#settledFactIds.get(domain)?.has(factId) !== true) return undefined
    const index = history.findIndex(rec => rec.factId === factId)
    return index < 0 ? undefined : this.#describeSettled(domain, history, index)
  }

  /**
   * The commands a snapshot's domain state folded, in fold order: its settled prefix (from the
   * domain's checkpoint, when it started from one), then the provisional facts on top. Each part
   * carries its outcome in that state. Facts this device cannot read are not folded, so not listed.
   */
  foldedCommands(snapshot: LogSessionSnapshot, domain: string): readonly FoldedCommand[] {
    const captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const { settled, settledCount, provisional, engine } = captured.folded
    const describe = (factId: string, fact: SignedFact, settlement?: FoldedCommand['settlement']): FoldedCommand => ({
      domain,
      factId,
      authorHex: bytesToHex(fact.author),
      authorTimeMs: fact.authorTime,
      operationId: fact.commandId ?? factId,
      ...(settlement !== undefined ? { settlement } : {}),
      parts: fact.parts.map((part, partIndex) => {
        const outcome = engine.getOutcome(factId, partIndex)
        const folded = outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}) }
        return part.kind === 'command'
          ? { kind: 'command' as const, topic: part.topic, command: part.command, input: part.input, ...folded }
          : { kind: part.kind, topic: (part as { topic?: string }).topic ?? '', ...folded }
      }),
    })
    const out: FoldedCommand[] = []
    for (let i = 0; i < settledCount; i++) {
      const rec = settled[i]!
      out.push(describe(rec.factId, rec.fact, { height: rec.height, position: rec.position, statementTimeMs: rec.statementTimeMs }))
    }
    for (const fact of provisional) out.push(describe(computeFactId(fact), fact))
    return out
  }

  /** Whether a fact is settled (sequenced by the host and verified here). */
  isSettled(domain: string, factId: string): boolean {
    return this.#settledFactIds.get(domain)?.has(factId) ?? false
  }

  /**
   * Whether a fact's settled outcome is final: it is settled, every fact the service settled before
   * it has been pulled (its position is inside the contiguous prefix the domain's cursor covers), and
   * the settled fold has applied it. A fact can be settled before that (its own settlement arrives
   * with the submit response while an earlier peer write has not been pulled yet); its outcome in the
   * settled fold can then still change when the earlier write lands and the fold re-sorts.
   */
  isFinal(domain: string, factId: string): boolean {
    if (!this.isSettled(domain, factId)) return false
    const cursor = this.#cursors.get(domain) ?? 0
    const history = this.#settledHistory.get(domain) ?? []
    const applied = this.#settledEngines.get(domain)?.applied ?? 0
    // Recent writes sit at the end of the settled history: search backwards
    for (let i = Math.min(applied, history.length) - 1; i >= 0; i--) {
      const rec = history[i]!
      if (rec.factId === factId) return rec.position <= cursor
    }
    return false
  }

  /** Under the domain lock, independently execute every claim before releasing a result.
   * A corrected prefix can reach new requests, so check the rebuilt fold as well. */
  async #verifyForRelease(domain: string): Promise<boolean> {
    for (;;) {
      for (const table of this.#derivationTables.get(domain) ?? []) {
        if (!table.hasClaimed) continue
        if (!table.executes) return false
        await table.verifyClaimed()
      }
      if (!this.#overturnedDomains.has(domain)) return true
      await this.#rebuildDomainEngineNow(domain)
      this.#overturnedDomains.delete(domain)
    }
  }

  /**
   * Ask a topic's program against the domain's final state: the settled fold, when every fact it
   * folded is final (`isFinal`), so every replica holding that prefix answers alike and no later
   * fact can change the answer's cut. `cut` is the last folded entry (else the checkpoint the fold
   * started from); `binding` is the program that answered. `pending` while the fold holds a fact
   * past the pulled prefix, or the topic has no program there.
   */
  async queryFinal(domain: string, topic: string, input: unknown): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly binding: BindRegister; readonly cut: FinalCut }
    | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'topic-not-bound' | 'unverified-claims' }
  > {
    return this.#withDomainLock(domain, async () => {
      // A final read is what leaves the replica (effects are released from it): nothing in it may
      // rest on a claim this replica has not run. Run them; a contradicted one is folded again.
      if (!await this.#verifyForRelease(domain)) return { kind: 'pending', reason: 'unverified-claims' } as const
      let base = this.#settledEngines.get(domain)
      if (base === undefined) {
        if (!this.#domainSpecs.has(domain) || (this.#settledHistory.get(domain)?.length ?? 0) > 0) return { kind: 'pending', reason: 'not-folded' } as const
        // A domain with no settled fact yet: its final prefix is empty (or its checkpoint)
        base = { engine: await this.#baseEngine(domain), applied: 0 }
        this.#settledEngines.set(domain, base)
      }
      const last = base.applied > 0 ? this.#settledHistory.get(domain)![base.applied - 1]! : undefined
      if (last !== undefined && last.position > (this.#cursors.get(domain) ?? 0)) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      const hash = base.engine.getBinding(topic)
      // A topic bound since the fold's last fact has no fact of its program yet: its initial state
      const latest = this.#authorityView?.latest().registers.bindings.get(topic)
      const program = hash !== undefined ? this.#modulePrograms?.get(hash, domain)
        : latest !== undefined && latest.domain === domain && this.#modulePrograms !== null ? await this.#programFor(latest) : undefined
      if (program === undefined) return { kind: 'pending', reason: 'topic-not-bound' } as const
      const read = this.#programReadContext(base.engine)
      const state = hash !== undefined ? base.engine.getTopicState(topic) : structuredClone(latest!.initialState)
      if (hash === undefined) {
        read.topics[topic] = state
        read.topicPrograms.set(topic, program.hash)
      }
      const value = await program.query(state, input, read)
      const cp = this.#checkpointBases.get(domain)
      const cut: FinalCut = last !== undefined
        ? { height: last.height, position: last.position, statementTimeMs: last.statementTimeMs }
        : { height: cp?.height ?? 0, position: cp?.position ?? 0, statementTimeMs: null }
      return { kind: 'final', value, binding: program.binding, cut } as const
    })
  }

  /** Resolve once the session's local writes are durable. */
  async flush(): Promise<void> {
    await this.#store?.flush()
  }

  /** Move a domain's cursor (the authority's included) and the chain tip it reached, together. */
  #setCursor(domain: string, position: number, tip: ChainTip | null = this.#chainTips.get(domain) ?? null): void {
    // Both only move on: a pull that ran alongside a later one never takes either back
    const current = domain === AUTHORITY_DOMAIN ? this.#authorityCursor : (this.#cursors.get(domain) ?? 0)
    if (position < current) return
    const held = this.#chainTips.get(domain) ?? null
    if (held !== null && (tip === null || tip.height < held.height)) tip = held
    if (tip !== null) this.#chainTips.set(domain, tip)
    if (domain === AUTHORITY_DOMAIN) {
      this.#authorityCursor = position
      this.#store?.putAuthorityCursor(position, tip)
      return
    }
    this.#cursors.set(domain, position)
    this.#store?.putCursor(domain, position, tip)
  }

  /**
   * Where this session's reading of the log stands against the sequencer's word: signed statements
   * that conflict with ones it verified (those domains stop advancing), and settled authority facts
   * its own replay refused. Empty while the log is consistent; a missing or late answer never adds
   * to it (a gap is re-pulled, and reported in a sync's `rejected` while it lasts).
   */
  get divergence(): LogDivergence {
    return {
      statements: [...this.#divergence.values()],
      authority: this.#authorityView === null ? [] : [...this.#authorityView.diverged],
    }
  }

  /** The last statement of a domain's chain this session verified (`authority` for the authority domain). */
  chainTipOf(domain: string): ChainTip | undefined {
    return this.#chainTips.get(domain)
  }

  #noteDivergence(d: StatementDivergence): void {
    if (this.#divergence.has(d.domain)) return
    this.#divergence.set(d.domain, d)
    this.#notifyChange(d.domain === AUTHORITY_DOMAIN ? [...this.#domainSpecs.keys()] : [d.domain])
  }

  #divergedRejection(domain: string): { factId: string; code: string; reason: string } {
    const d = this.#divergence.get(domain)!
    return { factId: `domain:${domain}`, code: 'DOMAIN_DIVERGED', reason: `${d.kind} at height ${d.height}: ${d.verifiedHash} vs ${d.conflictingHash}` }
  }

  /**
   * Check a page's statements against `domain`'s verified chain: from the last statement verified,
   * each next height must name its predecessor's hash and settle the positions that follow on (or
   * none). Statements the page leaves out between are fetched by height (with `fill`). Entries of a
   * statement that does not link are not taken; a signed conflict marks the domain diverged.
   */
  async #walkChain(
    domain: string,
    cursor: number,
    entries: readonly StoredLogEntry[],
    statements: readonly DomainSettlementStatement[],
    takeovers: readonly SequencerTakeover[],
    fill: boolean,
  ): Promise<ChainWalk> {
    const settling = new Map<number, DomainSettlementStatement>()
    const linked: DomainSettlementStatement[] = []
    if (this.#divergence.has(domain)) return { linked, settling, stop: { kind: 'diverged', reason: 'diverged' } }
    const chain = sequencerChainOf(await this.#logGenesis(), takeovers, { nowMs: this.#now() })
    const verified = await this.#settlingStatements(domain, entries, statements, takeovers)
    const tip = this.#chainTips.get(domain) ?? null
    const diverged = (d: Omit<StatementDivergence, 'domain'>): ChainWalk => {
      this.#noteDivergence({ domain, ...d })
      return { linked, settling, stop: { kind: 'diverged', reason: d.kind } }
    }
    if (tip !== null && !statementInChain(chain, tip.statement)) {
      // Void only when a takeover the session can check ended its epoch below it; a service that
      // just leaves takeovers out cannot vouch for the tip, which is a gap, not a divergence
      const held = chain.lastHeights.get(tip.statement.epoch)?.get(domain)
      if (chain.sequencers.has(tip.statement.epoch) && held !== undefined && held < tip.height) {
        return diverged({ height: tip.height, kind: 'orphaned', verifiedHash: tip.hash, conflictingHash: tip.hash })
      }
      return { linked, settling, stop: { kind: 'invalid', reason: `chain tip ${tip.height} not in the sequencer chain this service gave` } }
    }
    const byHeight = new Map<number, DomainSettlementStatement>()
    const hashOf = new Map<DomainSettlementStatement, string>()
    const admit = (st: DomainSettlementStatement): string | null => {
      // Statements not signed in the chain are the service's noise, never evidence
      if (st.domain !== domain || st.log !== this.logId || !statementInChain(chain, st)) return null
      const hash = computeStatementHash(st)
      hashOf.set(st, hash)
      const other = byHeight.get(st.height)
      if (other !== undefined && hashOf.get(other) !== hash) return hash
      byHeight.set(st.height, st)
      return null
    }
    for (const st of statements) {
      const clash = admit(st)
      if (clash !== null) return diverged({ height: st.height, kind: 'conflict', verifiedHash: hashOf.get(byHeight.get(st.height)!)!, conflictingHash: clash })
    }
    if (tip !== null) {
      const same = byHeight.get(tip.height)
      if (same !== undefined && hashOf.get(same) !== tip.hash) {
        return diverged({ height: tip.height, kind: 'conflict', verifiedHash: tip.hash, conflictingHash: hashOf.get(same)! })
      }
    }
    let last = cursor
    for (const e of entries) if (e.position > last) last = e.position
    if (last <= cursor) return { linked, settling, stop: null }

    // Where the chain stands: the verified tip; before any, the domain's genesis statement (height
    // 0, no predecessor); a store from before chain tips anchors at the first statement going on
    // from its cursor
    let cur: { height: number; hash: string | null; to: number } | null = tip ?? (cursor === 0 ? { height: -1, hash: null, to: 0 } : null)
    if (cur === null) {
      const anchor = [...byHeight.values()].sort((a, b) => a.height - b.height).find(st => st.from === cursor + 1 && verified.get(st.height) === st)
      if (anchor === undefined) return { linked, settling, stop: { kind: 'gap', reason: `no statement settles position ${cursor + 1}` } }
      cur = { height: anchor.height - 1, hash: anchor.predecessor, to: cursor }
    }
    const maxPageHeight = Math.max(-1, ...byHeight.keys())
    let filled = 0
    while (cur.to < last) {
      const h: number = cur.height + 1
      let st = byHeight.get(h)
      if (st === undefined && fill && this.host && filled < MAX_CHAIN_FILL && h <= maxPageHeight) {
        // The page left out heights between: fetch them (a batch at a time)
        let upTo = h
        while (upTo < maxPageHeight && !byHeight.has(upTo + 1) && upTo - h < 15) upTo += 1
        const signed = this.#domainSpecs.get(domain)?.label !== undefined && this.#domainSpecs.get(domain)!.label !== 'public'
        const host = this.host
        const got = await Promise.all(
          Array.from({ length: upTo - h + 1 }, (_, i) =>
            Promise.resolve(host.getStatement(this.logId, domain, h + i, signed ? { reader: this.#request('pull', this.logId, { domain }) } : undefined))
              // A failed fetch leaves a gap to pull again, never evidence
              .catch(() => null),
          ),
        )
        filled += got.length
        for (const g of got) {
          if (g === null) continue
          const clash = admit(g)
          if (clash !== null) return diverged({ height: g.height, kind: 'conflict', verifiedHash: hashOf.get(byHeight.get(g.height)!)!, conflictingHash: clash })
        }
        st = byHeight.get(h)
      }
      if (st === undefined) return { linked, settling, stop: { kind: 'gap', reason: `statement ${domain}@${h} missing` } }
      const hash = hashOf.get(st)!
      if (cur.hash === null) {
        // The domain's genesis statement (signed in the chain, so a conflict, but with nothing verified to set against it)
        if (st.predecessor !== null) return { linked, settling, stop: { kind: 'invalid', reason: `statement ${domain}@0 names a predecessor` } }
      } else if (st.predecessor !== cur.hash) {
        return diverged({ height: h, kind: 'predecessor', verifiedHash: cur.hash, conflictingHash: hash })
      }
      const carries = st.from === cur.to + 1 && st.to >= st.from
      const empty = st.from === cur.to && st.to === cur.to
      if (!carries && !empty) {
        return diverged({ height: h, kind: 'positions', verifiedHash: cur.hash ?? '', conflictingHash: hash })
      }
      if (carries) {
        // Its entries must all be on the page, with the delta root they commit to
        const settles = verified.get(h)
        if (settles === undefined || computeStatementHash(settles) !== hash) return { linked, settling, stop: { kind: 'gap', reason: `entries ${st.from}..${st.to} of ${domain}@${h} withheld or invalid` } }
        settling.set(h, st)
      }
      linked.push(st)
      cur = { height: h, hash, to: st.to }
    }
    return { linked, settling, stop: null }
  }

  /**
   * Take a page's entries past `cursor` that the walk settled, in position order and without a
   * gap, up to the first one this device holds no key for yet; then move the cursor, and the chain
   * tip with it, to where it got. Entries past the verified chain wait for the next pull.
   */
  async #ingestChainedPage(
    domain: string,
    cursor: number,
    entries: readonly StoredLogEntry[],
    walk: ChainWalk,
  ): Promise<{ readonly reached: number; readonly lockedAt?: number; readonly newCount: number; readonly touched: boolean }> {
    let reached = cursor
    let lockedAt: number | undefined
    let newCount = 0
    let touched = false
    const kept: { entry: StoredLogEntry; byReference: boolean }[] = []
    for (const entry of [...entries].sort((a, b) => a.position - b.position)) {
      if (entry.position <= reached) continue
      const statement = walk.settling.get(entry.statementHeight)
      if (entry.position !== reached + 1 || statement === undefined) break
      const ingested = await this.#ingestStoredEntry(domain, entry, statement, true)
      if (ingested === 'locked') {
        lockedAt = entry.position
        const env = entry.encryptedEnvelope
        if (env !== undefined) this.#locked.set(domain, { group: env.label, epoch: env.epoch })
        break
      }
      if (ingested === 'new') newCount += 1
      // The history keeps a public fact by reference to the fact kept; an envelope whole
      // A withdrawn fact's entry is kept as it came, without a body: a restore needs its place
      if (entry.encryptedEnvelope !== undefined || ingested === 'withdrawn') kept.push({ entry, byReference: false })
      else if (ingested !== 'invalid') kept.push({ entry, byReference: true })
      touched = true
      reached = entry.position
    }
    const tip = this.#tipAt(domain, walk.linked, reached)
    const current = domain === AUTHORITY_DOMAIN ? this.#authorityCursor : (this.#cursors.get(domain) ?? 0)
    if (reached >= current && (reached !== current || tip?.hash !== this.#chainTips.get(domain)?.hash)) {
      this.#keepHistory(domain, walk.linked, reached, kept)
      this.#setCursor(domain, reached, tip)
    }
    return { reached, ...(lockedAt !== undefined ? { lockedAt } : {}), newCount, touched }
  }

  /** Domains (`authority` included) whose kept history starts at height 0 (`LogSessionStore`). */
  readonly #historyComplete = new Set<string>()

  /**
   * Keep the verified history a cursor move takes in: the linked statements up to `reached` past
   * the current tip, and the entries taken. Call before the tip moves.
   */
  #keepHistory(
    domain: string,
    linked: readonly DomainSettlementStatement[],
    reached: number,
    entries: readonly { readonly entry: StoredLogEntry; readonly byReference: boolean }[],
  ): void {
    const store = this.#store
    if (store === null) return
    for (const { entry, byReference } of entries) store.putHistoryEntry(domain, entry, byReference)
    const from = this.#chainTips.get(domain)?.height ?? -1
    for (const st of linked) {
      if (st.to > reached) break
      if (st.height <= from) continue
      store.putHistoryStatement(domain, st)
      if (st.height === 0 && !this.#historyComplete.has(domain)) {
        this.#historyComplete.add(domain)
        store.markHistoryComplete(domain)
      }
    }
  }

  /**
   * Link statements past a domain's verified tip that settle no entry (a domain's height 0 before
   * its first write, an exported view, an authority link height), up to `tipHeight`: fetched by
   * height, each in the sequencer chain, naming its predecessor and settling nothing. A pull never
   * carries them (it pages entries), and a replica that restores its service needs them.
   */
  async #linkEmptyTail(domain: string, tipHeight: number, takeovers: readonly SequencerTakeover[]): Promise<void> {
    const host = this.host
    if (host === null || this.#divergence.has(domain)) return
    const tip = this.#chainTips.get(domain) ?? null
    const cursor = domain === AUTHORITY_DOMAIN ? this.#authorityCursor : (this.#cursors.get(domain) ?? 0)
    let cur: { height: number; hash: string | null; to: number } | null = tip ?? (cursor === 0 ? { height: -1, hash: null, to: 0 } : null)
    if (cur === null || !Number.isSafeInteger(tipHeight) || tipHeight <= cur.height) return
    const chain = sequencerChainOf(await this.#logGenesis(), takeovers, { nowMs: this.#now() })
    const signed = domain !== AUTHORITY_DOMAIN && this.#domainSpecs.get(domain)?.label !== 'public'
    const linked: DomainSettlementStatement[] = []
    let newTip: ChainTip | null = null
    for (let h = cur.height + 1; h <= tipHeight && linked.length < MAX_CHAIN_FILL; ) {
      const upTo = Math.min(tipHeight, h + 15)
      const got = await Promise.all(
        Array.from({ length: upTo - h + 1 }, (_, i) =>
          Promise.resolve(host.getStatement(this.logId, domain, h + i, signed ? { reader: this.#request('pull', this.logId, { domain }) } : undefined)).catch(() => null),
        ),
      )
      for (const st of got) {
        const ok =
          st !== null &&
          st.log === this.logId &&
          st.domain === domain &&
          st.height === h &&
          statementInChain(chain, st) &&
          st.predecessor === cur.hash &&
          st.from === cur.to &&
          st.to === cur.to
        if (!ok) break
        const hash = computeStatementHash(st)
        linked.push(st)
        newTip = { height: st.height, hash, to: st.to, statement: st }
        cur = { height: st.height, hash, to: st.to }
        h += 1
      }
      if (h <= upTo) break
    }
    if (newTip === null) return
    this.#keepHistory(domain, linked, cursor, [])
    this.#setCursor(domain, cursor, newTip)
  }

  /** The chain tip a cursor at `reached` stands on: the last linked statement that settles nothing past it. */
  #tipAt(domain: string, linked: readonly DomainSettlementStatement[], reached: number): ChainTip | null {
    let tip = this.#chainTips.get(domain) ?? null
    for (const st of linked) {
      if (st.to > reached) break
      tip = { height: st.height, hash: computeStatementHash(st), to: st.to, statement: st }
    }
    return tip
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
    // Settled commands were decided by the old checker: replay them under the new one
    this.#settledEngines.clear()
  }

  getEngine(domain: string): DomainFoldEngine {
    const eng = this.#engines.get(domain)
    if (!eng) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return eng
  }
  /** The log's authority as this session folded it from the host (null before the first sync). */
  get authority(): LogAuthorityView | null {
    return this.#authorityView
  }

  /**
   * The authority height this device has verified: its verified chain tip, which counts heights
   * that settled no fact (a write after a quiet spell links a fresh one), so never below the view's
   * last fact. A domain fact linking a height at or below it folds settled.
   */
  #authorityReached(): number {
    return Math.max(this.#authorityView?.height ?? 0, this.#chainTips.get(AUTHORITY_DOMAIN)?.height ?? 0)
  }

  #authorityCursor = 0
  #chainFor: { readonly takeovers: readonly SequencerTakeover[]; readonly chain: SequencerChain } | null = null

  #ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView {
    if (this.#authorityView === null) {
      this.#authorityView = this.#newAuthorityView(genesis)
      // Folds made without the log's authority are redone under it
      this.#settledEngines.clear()
    }
    return this.#authorityView
  }

  /** An authority view of this log: from the genesis, or from a verified `base` (a checkpoint's). */
  #newAuthorityView(
    genesis: DomainLogGenesis,
    base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult },
  ): LogAuthorityView {
    const authorityGenesis = authorityGenesisOf(genesis)
    return new LogAuthorityView({
      logId: this.logId,
      genesisAt: epoch => {
        if (this.#chainFor?.takeovers !== this.#takeovers) {
          this.#chainFor = { takeovers: this.#takeovers, chain: sequencerChainOf(genesis, this.#takeovers, { nowMs: this.#now() }) }
        }
        return authorityGenesisAtEpoch(authorityGenesis, this.#chainFor.chain, epoch)
      },
      ...(base !== undefined ? { base } : {}),
    })
  }

  /** Pull the authority domain's new facts and fold them; returns how many were new. One pull at a time. */
  #pullAuthority(): Promise<number> {
    const run = this.#authorityPull.then(() => this.#pullAuthorityNow())
    this.#authorityPull = run.then(() => undefined, () => undefined)
    return run
  }

  #authorityPull: Promise<void> = Promise.resolve()

  async #pullAuthorityNow(): Promise<number> {
    if (!this.host) return 0
    const view = this.#ensureAuthorityView(await this.#logGenesis())
    const withdrawnBefore = view.latest().registers.withdrawn.size
    let added = 0
    let retried = false
    // Along the authority's verified statement chain, as every domain's (`#walkChain`)
    while (!this.#divergence.has(AUTHORITY_DOMAIN)) {
      const cursor = this.#authorityCursor
      const tipBefore = this.#chainTips.get(AUTHORITY_DOMAIN)?.hash
      const pulled = await this.host.pullAfter(this.logId, AUTHORITY_DOMAIN, cursor)
      if (pulled.takeovers.length !== this.#takeovers.length) this.#store?.putTakeovers(pulled.takeovers)
      this.#takeovers = pulled.takeovers
      const walk = await this.#walkChain(AUTHORITY_DOMAIN, cursor, pulled.entries, pulled.statements, pulled.takeovers, true)
      // The entries that go on from the cursor without a gap, each settled by a linked statement
      const taken: StoredLogEntry[] = []
      let reached = cursor
      for (const e of [...pulled.entries].sort((a, b) => a.position - b.position)) {
        if (e.position <= reached) continue
        if (e.position !== reached + 1 || !walk.settling.has(e.statementHeight)) break
        taken.push(e)
        reached = e.position
      }
      const entries = authorityViewEntries(taken, walk.settling, computeFactId)
      for (const e of entries) if (!view.has(e.factId)) this.#store?.putAuthorityEntry(e)
      added += view.ingest(entries)
      const tip = this.#tipAt(AUTHORITY_DOMAIN, walk.linked, reached)
      if (reached !== cursor || tip?.hash !== tipBefore) {
        this.#keepHistory(AUTHORITY_DOMAIN, walk.linked, reached, taken.map(entry => ({ entry, byReference: true })))
        this.#setCursor(AUTHORITY_DOMAIN, reached, tip)
      }
      if (walk.stop !== null) {
        if (walk.stop.kind === 'diverged') break
        // Pull again from the last verified position; a gap that persists fails the pull
        const progressed = reached > cursor || tip?.hash !== tipBefore
        if (!progressed && retried) {
          throw new Error(`${walk.stop.kind === 'gap' ? 'PULL_GAP' : 'PULL_STATEMENT_INVALID'}:${AUTHORITY_DOMAIN}: ${walk.stop.reason}`)
        }
        retried = !progressed
        continue
      }
      if (pulled.more !== true || reached === cursor) {
        if (pulled.more !== true) await this.#linkEmptyTail(AUTHORITY_DOMAIN, pulled.tipHeight, pulled.takeovers)
        break
      }
    }
    if (added > 0) {
      // Before the domains fold under them: a heavy builtin their programs use starts loading now
      this.#onBindings?.()
      await this.#applyNewBindings()
    }
    if (view.latest().registers.withdrawn.size > withdrawnBefore) await this.#foldWithoutWithdrawn()
    return added
  }

  /**
   * The log withdrew more facts: a withdrawn fact folds as if it was never sent, wherever it stands
   * in history. A domain whose history this device holds is folded again from its base without them;
   * one whose checkpoint base predates the withdrawal (`withdrawn` in its header) waits for an
   * administrator's checkpoint that leaves them out (`checkpointStale`).
   */
  async #foldWithoutWithdrawn(): Promise<void> {
    const withdrawn = this.#authorityView!.latest().registers.withdrawn
    for (const domain of this.#domainSpecs.keys()) {
      const settled = this.#settledHistory.get(domain) ?? []
      const known = this.#knownFacts.get(domain)
      const touched = settled.some(r => withdrawn.has(r.factId)) || [...(known?.keys() ?? [])].some(id => withdrawn.has(id))
      const base = this.#checkpointBases.get(domain)
      if (base !== undefined && (base.withdrawn ?? 0) < withdrawn.size) this.#checkpointStale.add(domain)
      if (!touched) continue
      this.#settledEngines.delete(domain)
      await this.#rebuildDomainEngine(domain)
    }
  }

  /** Domains whose unread history the service dropped (`HISTORY_PRUNED`): they start again from a checkpoint. */
  readonly #prunedBehind = new Set<string>()

  /** Domains this device fell behind the service's kept history on: install a newer checkpoint with `rebase`. */
  prunedBehind(): readonly string[] {
    return [...this.#prunedBehind]
  }

  /** Domains whose checkpoint base was made before the log's latest withdrawal (`#foldWithoutWithdrawn`). */
  readonly #checkpointStale = new Set<string>()

  /** Whether `domain` started from a checkpoint that still holds facts the log withdrew since. */
  checkpointStale(domain: string): boolean {
    return this.#checkpointStale.has(domain)
  }

  /** Bind topics the authority bound since: their programs and initial states are readable at once. */
  async #applyNewBindings(): Promise<void> {
    if (this.#authorityView === null || this.#modulePrograms === null) return
    const changed: string[] = []
    for (const [domain, engine] of this.#engines) {
      const before = new Map([...engine.topics].map(t => [t, engine.getBinding(t)]))
      await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
      if ([...engine.topics].some(t => engine.getBinding(t) !== before.get(t))) changed.push(domain)
    }
    if (changed.length > 0) this.#notifyChange(changed)
  }

  /**
   * Bring an engine's bindings to the log's on-log bindings at authority height `height`: each
   * topic bound in this domain runs its pinned module (fetched from the host when absent).
   */
  async #syncBindings(engine: DomainFoldEngine, domain: string, height: number): Promise<void> {
    if (this.#authorityView === null || this.#modulePrograms === null) return
    for (const b of this.#authorityView.bindings(height).values()) {
      if (b.domain !== domain || engine.getBinding(b.topic) === b.programHash) continue
      const program = await this.#programFor(b)
      if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      engine.rebind(b.topic, program.hash, b.initialState)
    }
  }

  async #programFor(b: BindRegister): Promise<ModuleProgram> {
    const programs = this.#modulePrograms!
    if (bindingDerivations(b) !== null) await this.#ensureDerivations()
    const missing = await programs.missing(b)
    if (missing.length > 0) await this.fetchContent(missing)
    return programs.forBinding(b)
  }

  /** The log's on-log bindings as this session's authority view holds them now (empty before it has one). */
  bindings(): readonly BindRegister[] {
    return this.#authorityView === null ? [] : [...this.#authorityView.bindings(Number.MAX_SAFE_INTEGER).values()]
  }

  /** The program a topic of a domain runs now, when it is bound on-log to a module. */
  programOf(domain: string, topic: string): ModuleProgram | undefined {
    const hash = this.#engines.get(domain)?.getBinding(topic)
    return hash === undefined ? undefined : this.#modulePrograms?.get(hash, domain)
  }

  /** Register an incremental Datalog/Prolly view engine for `domain` (readable by ephemeral topics via `ctx.importLocalView`, never by durable reducers). */
  registerViewEngine(domain: string, views: IncrementalDatalogViews): void {
    this.#viewEngines.set(domain, views)
  }

  getViewEngine(domain: string): IncrementalDatalogViews | undefined {
    return this.#viewEngines.get(domain)
  }

  subscribeView(domain: string, relation: string, listener: RelationDeltaListener): () => void {
    const views = this.#viewEngines.get(domain)
    if (views === undefined) throw new Error(`SESSION_UNKNOWN_VIEW_DOMAIN:${domain}`)
    return views.subscribe(relation, listener)
  }

  #computeCommitmentParts(): {
    readonly rootEntries: readonly (readonly [string, string])[]
    readonly bindingEntries: readonly (readonly [string, string, string])[]
    readonly authorityRoot: string | null
    readonly bindingsRoot: string
    readonly importedViewRoots: Readonly<Record<string, string>>
    readonly stateRoot: string
  } {
    const rootEntries: Array<[string, string]> = []
    const bindingEntries: Array<[string, string, string]> = []
    for (const [domain, engine] of [...this.#engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      rootEntries.push([domain, engine.computeStateRoot()])
      for (const topic of [...engine.topics].sort()) {
        const hash = engine.getBinding(topic)
        if (hash !== undefined) bindingEntries.push([domain, topic, hash])
      }
    }
    const bindingsRoot = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v1', bindingEntries])))
    const rawGrants = this.#authorityView !== null ? this.#authorityView.grants(Number.MAX_SAFE_INTEGER) : undefined
    const authorityRoot = rawGrants === undefined
      ? null
      : bytesToHex(sha256Sync(encodeKernelCbor([
          'chronolog/authority-cut/v1',
          Object.entries(rawGrants)
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([p, caps]) => [p, [...caps].sort()]),
        ])))
    const viewRootEntries: Array<[string, string]> = []
    const importedViewRoots: Record<string, string> = {}
    for (const [domain, views] of [...this.#viewEngines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      for (const rel of [...views.analyzed.relations.keys()].sort()) {
        const r = views.rootOf(rel)
        if (r !== null) {
          const k = `${domain}:${rel}`
          importedViewRoots[k] = r
          viewRootEntries.push([k, r])
        }
      }
    }
    const stateRoot = bytesToHex(sha256Sync(encodeKernelCbor([
      'chronolog/session-state/v2',
      rootEntries,
      authorityRoot,
      bindingsRoot,
      viewRootEntries,
    ])))
    return {
      rootEntries,
      bindingEntries,
      authorityRoot,
      bindingsRoot,
      importedViewRoots: Object.freeze(importedViewRoots),
      stateRoot,
    }
  }

  // ── Checkpoints: a domain's settled state as data, so a reader starts from it, not from height 0 ──

  /** Domains whose settled fold starts from a checkpoint instead of the genesis (`installCheckpoints`). */
  readonly #checkpointBases = new Map<string, LogCheckpointBase>()

  /** Where a domain's settled fold starts: its checkpoint, if it booted from one. */
  checkpointBaseOf(domain: string): { readonly height: number; readonly position: number; readonly withdrawn: number } | undefined {
    const b = this.#checkpointBases.get(domain)
    return b === undefined ? undefined : { height: b.height, position: b.position, withdrawn: b.withdrawn ?? 0 }
  }

  /**
   * The domain's settled state at its verified chain tip, as a checkpoint bundle: the state, the
   * content it references (SQLite pages and the like), and the authority registers at the height
   * the tip links, so a reader needs no history before it. `null` while settled facts wait to be
   * folded or the tip is not yet reached. `stateRoot` is what a claim signs.
   */
  async exportCheckpoint(domain: string): Promise<LogCheckpointBundle | null> {
    if (!this.#domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (this.#authorityView === null) return null
    await this.#rebuildDomainEngine(domain)
    return this.#withDomainLock(domain, async () => {
      if (!await this.#verifyForRelease(domain)) return null
      const base = this.#settledEngines.get(domain)
      const settled = this.#settledHistory.get(domain) ?? []
      const tip = this.#chainTips.get(domain)
      if (base === undefined || tip === undefined || base.applied !== settled.length) return null
      if ((this.#cursors.get(domain) ?? 0) !== tip.to) return null
      const authorityHeight = tip.statement.links.authorityHeight
      if (this.#authorityReached() < authorityHeight || this.#authorityView!.baseHeight > authorityHeight) return null
      // A state still holding facts withdrawn since its own base is not one to hand on
      if (this.#checkpointStale.has(domain)) return null
      const withdrawn = this.#authorityView!.latest().registers.withdrawn.size
      const authority = this.#authorityView!.at(authorityHeight)
      const state = base.engine.exportState()
      const nodes = await this.#contentClosure(state)
      const header: LogCheckpointHeader = {
        format: LOG_CHECKPOINT_FORMAT,
        logId: this.logId,
        domain,
        height: tip.height,
        position: tip.to,
        statementHash: tip.hash,
        // The height the statement links (one that settled no fact has the registers of the one before)
        authority: { height: authorityHeight, registers: authority.registers.toRecord() },
        state,
        nodes: nodes.map(n => n.hash),
        ...(withdrawn > 0 ? { withdrawn } : {}),
      }
      return { header, stateRoot: checkpointStateRoot(header), nodes }
    })
  }

  /** Every content node the state references (`cas:sha256-…` values) and everything they link. */
  async #contentClosure(state: DomainFoldState): Promise<TransferredCasNode[]> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) return []
    const roots = new Set<string>()
    const scan = (v: unknown): void => {
      if (typeof v === 'string') {
        const m = /^cas:sha256-([0-9a-f]{64})$/u.exec(v)
        if (m !== null) roots.add(m[1]!)
      } else if (Array.isArray(v)) for (const x of v) scan(x)
      else if (v !== null && typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) scan(x)
    }
    for (const [, , value] of state.topics) scan(value)
    const out: TransferredCasNode[] = []
    const seen = new Set<string>()
    const todo = [...roots]
    while (todo.length > 0) {
      const hash = todo.pop()!
      if (seen.has(hash)) continue
      seen.add(hash)
      let partition: 'public' | 'private' = 'public'
      let encoded = await cas.getRaw(hash, 'public')
      if (encoded === null) {
        encoded = await cas.getRaw(hash, 'private')
        partition = 'private'
      }
      if (encoded === null) throw new Error(`CHECKPOINT_CONTENT_MISSING:${hash}`)
      out.push({ hash, encoded, partition })
      for (const link of decodeCasNode(encoded).links) if (!seen.has(link)) todo.push(link)
    }
    out.sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))
    return out
  }

  /**
   * Start empty domains from checkpoints instead of their history. Each bundle must hash to its
   * claim's output root, the claim must name the domain's statement the bundle stands at, that
   * statement and the authority statement it links must be signed in the sequencer chain, and the
   * bundle's authority registers must rebuild the authority root that statement signs: so the
   * reader takes only the sequencer's word (as it does for order) plus the claimer's for the fold.
   * `trust` decides whose claims count; the default takes a claimer that held one of
   * `trustedRoles` (owner or admin) in those verified registers. The authority starts from the
   * lowest checkpoint's height, so every domain's later facts fold under heights it can answer.
   * Returns the domains installed and why others were not (they replay from the genesis instead).
   */
  async installCheckpoints(
    candidates: readonly { readonly checkpoint: LadderCheckpoint; readonly bundle: Uint8Array }[],
    options?: {
      readonly trustedRoles?: readonly AuthorityRole[]
      /**
       * Domains to start again from the checkpoint though they hold history: ones the service's
       * kept history moved past (`prunedBehind`). The checkpoint must reach past the domain's cursor;
       * the history before it is left behind (and this device no longer restores the service).
       */
      readonly rebase?: ReadonlySet<string>
    },
  ): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    const trustedRoles = new Set<AuthorityRole>(options?.trustedRoles ?? ['owner', 'admin'])
    const rebase = options?.rebase ?? new Set<string>()
    const refused: { domain: string; reason: string }[] = []
    const installed: string[] = []
    if (!this.host) return { installed, refused: candidates.map(() => ({ domain: '?', reason: 'SESSION_NO_HOST' })) }
    const genesis = await this.#logGenesis()
    const chain = sequencerChainOf(genesis, this.#takeovers, { nowMs: this.#now() })
    const authorityGenesis = authorityGenesisOf(genesis)
    const accepted: { header: LogCheckpointHeader; nodes: readonly TransferredCasNode[]; statement: DomainSettlementStatement; authority: { statement: DomainSettlementStatement; registers: AuthorityRegisters; evaluation: ReferenceResult } }[] = []
    for (const { checkpoint, bundle } of candidates) {
      let domain = '?'
      try {
        const decoded = decodeCheckpointBundle(bundle)
        const header = decoded.header
        domain = String(header?.domain)
        const spec = this.#domainSpecs.get(domain)
        if (header?.format !== LOG_CHECKPOINT_FORMAT || header.logId !== this.logId || spec === undefined) throw new Error('CHECKPOINT_NOT_THIS_LOG')
        if (checkpointStateRoot(decoded.headerText) !== checkpoint.stateRoot || header.height !== checkpoint.height) throw new Error('CHECKPOINT_ROOT_MISMATCH')
        if (rebase.has(domain)) {
          if (header.position <= (this.#cursors.get(domain) ?? 0)) throw new Error('CHECKPOINT_BEHIND_CURSOR')
        } else if ((this.#cursors.get(domain) ?? 0) > 0 || (this.#settledHistory.get(domain)?.length ?? 0) > 0) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        const signed = spec.label !== 'public'
        const statement = await this.host.getStatement(this.logId, domain, header.height, signed ? { reader: this.#request('pull', this.logId, { domain }) } : undefined)
        if (statement === null || statement.domain !== domain || statement.log !== this.logId || !statementInChain(chain, statement)) throw new Error('CHECKPOINT_STATEMENT_UNSIGNED')
        if (computeStatementHash(statement) !== header.statementHash || statement.to !== header.position) throw new Error('CHECKPOINT_STATEMENT_MISMATCH')
        if (statement.links.authorityHeight !== header.authority.height) throw new Error('CHECKPOINT_AUTHORITY_HEIGHT_MISMATCH')
        // The claim: signed, by a principal this reader trusts, over this statement's checkpoint derivation
        const expectedDrv = computeDerivationHash(checkpointDerivation(this.logId, domain, statement))
        const claim = extractClaimAssertions(checkpoint.claim).find(c => c.derivationHash === expectedDrv && c.outputRoot === checkpoint.stateRoot && c.height === header.height)
        if (claim === undefined) throw new Error('CHECKPOINT_CLAIM_INVALID')
        const authority = await this.#verifiedAuthorityAt(chain, authorityGenesis, header.authority.height, header.authority.registers)
        const role = effectiveRole(authority.registers.toRecord(), authorityGenesis, claim.signerHex)
        if (role === null || !trustedRoles.has(role)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
        // A Paranoid log (every join approved): its readers compute the state themselves
        if (authority.registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
        // The content: every node the header names, each hashing to its name
        const byHash = new Map(decoded.nodes.map(n => [n.hash, n]))
        if (header.nodes.some(h => !byHash.has(h)) || decoded.nodes.length !== header.nodes.length) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
        accepted.push({ header, nodes: decoded.nodes, statement, authority: { statement: authority.statement, registers: authority.registers, evaluation: authority.evaluation } })
      } catch (err) {
        refused.push({ domain, reason: err instanceof Error ? err.message : String(err) })
      }
    }
    if (accepted.length === 0) return { installed, refused }
    // The authority starts at the lowest checkpoint's height (only on a session that has none yet)
    const lowest = accepted.reduce((a, b) => (a.header.authority.height <= b.header.authority.height ? a : b))
    if (this.#authorityView === null && this.#authorityCursor === 0) {
      const st = lowest.authority.statement
      this.#authorityView = this.#newAuthorityView(genesis, { height: st.height, registers: lowest.authority.registers, evaluation: lowest.authority.evaluation })
      this.#onBindings?.()
      const tip: ChainTip = { height: st.height, hash: computeStatementHash(st), to: st.to, statement: st }
      this.#store?.putAuthorityBase({ height: st.height, epoch: st.epoch, timeMs: st.time, registers: encodeLogWire(lowest.header.authority.registers) })
      this.#setCursor(AUTHORITY_DOMAIN, st.to, tip)
    }
    const view = this.#authorityView
    for (const a of accepted) {
      const { header } = a
      if (view === null || view.baseHeight > header.authority.height) {
        refused.push({ domain: header.domain, reason: 'CHECKPOINT_AUTHORITY_AHEAD' })
        continue
      }
      const cas = this.#modulePrograms?.options.cas
      if (cas !== undefined && a.nodes.length > 0) await cas.putManyVerified(a.nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
      const base: LogCheckpointBase = { format: LOG_CHECKPOINT_FORMAT, height: header.height, position: header.position, authorityHeight: header.authority.height, state: header.state, ...(header.withdrawn !== undefined ? { withdrawn: header.withdrawn } : {}) }
      // Made before the log's latest withdrawals: usable, until an administrator's later one
      if ((header.withdrawn ?? 0) < (this.#authorityView?.latest().registers.withdrawn.size ?? 0)) this.#checkpointStale.add(header.domain)
      else this.#checkpointStale.delete(header.domain)
      this.#checkpointBases.set(header.domain, base)
      this.#store?.putDomainBase(header.domain, base)
      this.#settledEngines.delete(header.domain)
      if (rebase.has(header.domain)) {
        // The settled history so far is in the checkpoint's state; its facts stay known as settled
        this.#settledHistory.set(header.domain, [])
        this.#historyComplete.delete(header.domain)
        this.#store?.markHistoryIncomplete(header.domain)
        this.#prunedBehind.delete(header.domain)
      }
      const tip: ChainTip = { height: a.statement.height, hash: header.statementHash, to: header.position, statement: a.statement }
      this.#setCursor(header.domain, header.position, tip)
      installed.push(header.domain)
    }
    for (const d of installed) await this.#rebuildDomainEngine(d)
    if (installed.length > 0) this.#notifyChange(installed)
    return { installed, refused }
  }

  /**
   * The authority registers at `height`, checked against the authority statement the sequencer
   * signed there: they must rebuild its `authorityRoot` (the index covers every register row and
   * every derived `can` tuple, so equal roots mean equal authority).
   */
  async #verifiedAuthorityAt(
    chain: SequencerChain,
    authorityGenesis: AuthorityGenesis,
    height: number,
    record: AuthorityRegistersRecord,
  ): Promise<{ statement: DomainSettlementStatement; registers: AuthorityRegisters; evaluation: ReferenceResult }> {
    const statement = await this.host!.getStatement(this.logId, AUTHORITY_DOMAIN, height)
    if (statement === null || statement.domain !== AUTHORITY_DOMAIN || statement.log !== this.logId || !statementInChain(chain, statement)) {
      throw new Error('CHECKPOINT_AUTHORITY_STATEMENT_UNSIGNED')
    }
    const registers = AuthorityRegisters.fromRecord(record)
    const genesisAt = authorityGenesisAtEpoch(authorityGenesis, chain, statement.epoch)
    const evaluation = evaluateAuthority(genesisAt, registers, statement.time)
    const scratch = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { root } = await commitAuthorityIndex(scratch, null, registers, evaluation)
    if (root !== statement.context?.['authorityRoot']) throw new Error('CHECKPOINT_AUTHORITY_ROOT_MISMATCH')
    return { statement, registers, evaluation }
  }

  /** Number of currently pinned immutable snapshots (prevents premature CAS GC while handles are open). */
  get pinnedSnapshotCount(): number {
    return this.#pinnedSnapshots.size
  }

  /** Release a pinned snapshot handle once the caller is done reading from it. */
  releaseSnapshot(pinId: number): boolean {
    return this.#pinnedSnapshots.delete(pinId)
  }

  /** Canonical SHA-256 state commitment across all domains, authority cut, bindings, and local Prolly views. */
  computeStateRoot(): string {
    return this.#computeCommitmentParts().stateRoot
  }

  /**
   * Capture an immutable, GC-pinned point-in-time snapshot of all active domains, dynamic + genesis topics,
   * topic bindings, authority grants, and registered local Prolly view roots.
   */
  captureSnapshot(): LogSessionSnapshot {
    const domains = new Map<string, LogSessionSnapshot['domains'] extends ReadonlyMap<string, infer D> ? D : never>()
    const topicToDomain = new Map<string, string>()
    for (const [domain, engine] of [...this.#engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const states = new Map<string, unknown>()
      const programs = new Map<string, ModuleProgram | undefined>()
      for (const [topic, value] of engine.topicStates()) {
        states.set(topic, value === undefined ? undefined : structuredClone(value))
        programs.set(topic, this.programOf(domain, topic))
        topicToDomain.set(topic, domain)
      }
      const lastOps = new Map<string, string>()
      for (const topic of states.keys()) {
        const lastOp = engine.getTopicLastOp(topic)
        if (lastOp !== null) lastOps.set(topic, lastOp)
      }
      const domainRoot = engine.computeStateRoot()
      // What this state folded: references to records never changed in place
      const folded: FoldedCut = { ...(this.#liveFold.get(domain) ?? { settled: [], settledCount: 0, provisional: [] }), engine }
      domains.set(domain, { label: engine.label, stateRoot: domainRoot, states, programs, lastOps, foldHeads: copyFoldHeads(engine.foldHeads()), folded })
    }
    const rawGrants = this.#authorityView !== null ? this.#authorityView.grants(Number.MAX_SAFE_INTEGER) : undefined
    const authorityGrants = rawGrants === undefined
      ? undefined
      : Object.freeze(Object.fromEntries(Object.entries(rawGrants).map(([k, v]) => [k, Object.freeze([...v])])))
    const parts = this.#computeCommitmentParts()
    const pinId = this.#nextSnapshotPinId++
    this.#pinnedSnapshots.set(pinId, { stateRoot: parts.stateRoot, importedViewRoots: parts.importedViewRoots })
    return {
      pinId,
      stateRoot: parts.stateRoot,
      authorityRoot: parts.authorityRoot,
      bindingsRoot: parts.bindingsRoot,
      importedViewRoots: parts.importedViewRoots,
      pendingCount: this.pendingCount,
      topicToDomain,
      domains,
      authorityGrants,
    }
  }

  /** Execute a topic's `query(state, input, ctx)` strictly against a captured `LogSessionSnapshot`. */
  async queryAtSnapshot(snapshot: LogSessionSnapshot, domain: string, topic: string, input: unknown): Promise<unknown> {
    const captured = snapshot.domains.get(domain)
    if (!captured) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const program = captured.programs.get(topic)
    if (program === undefined) throw new Error(`SESSION_TOPIC_NOT_QUERYABLE:${topic}`)
    const topics: Record<string, unknown> = {}
    for (const [t, v] of captured.states) topics[t] = v === undefined ? undefined : structuredClone(v)
    // The programs the snapshot captured, so nested reads run the programs bound at the capture
    const topicPrograms = new Map<string, string>()
    for (const [t, p] of captured.programs) if (p !== undefined) topicPrograms.set(t, p.hash)
    const state = captured.states.get(topic)
    return program.query(state === undefined ? undefined : structuredClone(state), input, {
      topics,
      topicPrograms,
      label: captured.label,
      authorityGrants: snapshot.authorityGrants,
      foldHeads: captured.foldHeads,
    })
  }

  /** Read a topic through its program's `query(state, input, ctx)`. */
  async query(domain: string, topic: string, input: unknown): Promise<unknown> {
    const engine = this.#engines.get(domain)
    if (!engine) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#queryEngine(engine, topic, input)
  }

  /**
   * Fetch public content of the log (and everything it links) into the module store. Throws
   * `CONTENT_MISSING` when the host does not hold a node. With explicit limits, validates the
   * entire reachable graph, including cached roots with missing descendants, and checks each
   * fetched batch before storing or following it. Limits do not establish retention ownership.
   */
  async fetchContent(hashes: readonly string[], limits?: ContentFetchLimits, progress?: {
    /** Bytes of the nodes each answer brought (a prefetch's progress). */
    readonly onBytes?: (bytes: number) => void
    /** Stop between local reads and host requests when a prefetch is cancelled. */
    readonly signal?: AbortSignal
    /** `false`: fetch the named nodes alone, not what they link (pages of a working set). */
    readonly links?: false
  }): Promise<number> {
    const cas = this.#modulePrograms?.options.cas
    if (limits !== undefined) {
      if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
      const host = this.host
      return fetchBoundedContent(cas, hashes, limits, host === null ? undefined : requested => host.getContent(this.logId, requested, { encodings: ['deflate-raw'] }))
    }
    return cas === undefined ? 0 : this.#fetchContentInto(cas, hashes, progress)
  }

  async #fetchContentInto(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
  }): Promise<number> {
    const host = this.host
    if (host === null) return 0
    const want = [...new Set(hashes)]
    const seen = new Set<string>()
    let fetched = 0
    while (want.length > 0) {
      progress?.signal?.throwIfAborted()
      const todo: string[] = []
      for (const h of want.splice(0, 4096)) {
        if (seen.has(h)) continue
        seen.add(h)
        const node = await cas.get(h, 'public')
        progress?.signal?.throwIfAborted()
        if (node === null) todo.push(h)
        else if (progress?.links !== false) for (const link of node.links) if (!seen.has(link)) want.push(link)
      }
      if (todo.length === 0) continue
      const got = await host.getContent(this.logId, todo, { encodings: ['deflate-raw'] })
      if (got.absent.length > 0) throw new Error(`CONTENT_MISSING:${got.absent[0]}`)
      // Compressed bodies inflate to the plain bytes `putManyVerified` checks, and links are read from those.
      const inflate = { inflated: 0 }
      const nodes = got.nodes.map(n => ({ hash: n.hash, bytes: plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate), partition: 'public' as const }))
      if (nodes.length > 0) {
        await cas.putManyVerified(nodes)
        // Plain bytes, as a builtin's expected size counts them
        progress?.onBytes?.(nodes.reduce((n, node) => n + node.bytes.byteLength, 0))
      }
      fetched += nodes.length
      const answered = new Set(nodes.map(n => n.hash))
      if (progress?.links !== false) for (const n of nodes) for (const link of decodeCasNode(n.bytes).links) if (!seen.has(link)) want.push(link)
      // An answer stops at its byte budget: ask again for the rest
      for (const h of todo) if (!answered.has(h)) { seen.delete(h); want.push(h) }
    }
    return fetched
  }

  /** Put public content (each root and everything it links) on the host for the log. */
  async publishContent(roots: readonly string[]): Promise<number> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    if (!this.host) throw new Error('SESSION_NO_HOST')
    // Only what the host does not hold yet: a machine's next state shares all but a few pages
    // with the one it already took, so the walk stops at every subtree it took before
    const hashes = [...(await cas.reachableExcept(roots, this.#hostHolds))]
    let batch: TransferredCasNode[] = []
    let bytes = 0, plainBytes = 0
    let sent = 0
    const guestCred = !this.#authorityAllowsMe('write') && this.#guestCredential !== null
      ? { accountId: this.#guestCredential.accountId, ...this.#guestCredential.attestation }
      : undefined
    const flush = async (last: boolean) => {
      if (batch.length === 0 && !last) return
      await this.#withHostClock(() => this.host!.putContent(this.#request('put_content', this.logId, {
        nodes: batch,
        roots: last ? [...roots] : [],
        ...(guestCred !== undefined ? { credential: guestCred } : {}),
      })))
      sent += batch.length
      batch = []
      bytes = 0; plainBytes = 0
    }
    for (const hash of hashes) {
      // A node stored compressed goes as its compressed body: a batch is bounded by the bytes
      // sent and, more loosely, by the plain bytes they stand for (as the service checks).
      const got = await cas.getTransferBody(hash)
      if (got === null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
      if (batch.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
        plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES || batch.length >= 4096)) await flush(false)
      batch.push({ hash, encoded: got.body, partition: 'public' })
      bytes += got.body.byteLength
      plainBytes += got.plainByteLength
    }
    await flush(true)
    // Closed under links: each node sent links only to nodes sent with it or held before
    for (const hash of hashes) this.#hostHolds.add(hash)
    return sent
  }

  /**
   * Bind a topic to a pinned module on-log: puts the module and its imports on the host, then
   * settles a `bind` authority fact (needs `bind`).
   */
  async bindTopic(params: {
    readonly domain: string
    readonly topic: string
    readonly module: string
    readonly exportName?: string
    readonly imports?: Readonly<Record<string, string>>
    readonly builtins?: Readonly<Record<string, string>>
    readonly initialState?: unknown
    /** The program's `ctx.config`: a JSON value signed into the binding and part of its program hash. */
    readonly config?: unknown
  }): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    if (params.config !== undefined && params.config !== null && !isBindConfig(params.config)) {
      throw Object.assign(new Error('BIND_CONFIG_INVALID'), { code: 'BIND_CONFIG_INVALID' })
    }
    const imports = params.imports ?? {}
    // The binding declares what it names: the service settles it only once it holds all of it
    await this.publishContent(contentResourceHashes([params.module, imports, params.config ?? null, params.initialState ?? null]))
    return this.submitAuthority([{
      relation: 'bind',
      topic: params.topic,
      domain: params.domain,
      module: params.module,
      exportName: params.exportName ?? 'default',
      imports,
      builtins: params.builtins ?? {},
      initialState: params.initialState ?? null,
      ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
    }])
  }

  /** Fetch and open this device's lockbox for each key group's current epoch it lacks; returns how many opened. */
  /** Relay a live signal through the log service to the log's other readers (or one, `to`). */
  async sendSignal(topic: string, payload: unknown, options: { readonly to?: string | null } = {}): Promise<{ readonly ring: string; readonly seq: number }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    return this.#withHostClock(() => this.host!.sendSignal(this.#request('signal', this.logId, { topic, payload, to: options.to ?? null })))
  }

  /** A pushed signal stream when the service connection has one (see `LogServiceApi.watchSignals`). */
  get canWatchSignals(): boolean {
    return typeof this.host?.watchSignals === 'function'
  }

  watchSignals(
    params: { readonly ring?: string | null; readonly after?: number },
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (this.host?.watchSignals === undefined) return Promise.reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
    return this.#withHostClock(() => this.host!.watchSignals!(this.#request('signal_poll', this.logId, { ring: params.ring ?? null, after: params.after ?? 0 }), onSignals, signal))
  }

  /** Signals relayed since `after` in `ring` (waiting up to `waitMs` for one). */
  async pollSignals(params: { readonly ring?: string | null; readonly after?: number; readonly waitMs?: number } = {}) {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    return this.#withHostClock(() => this.host!.pollSignals(this.#request('signal_poll', this.logId, { ring: params.ring ?? null, after: params.after ?? 0, waitMs: params.waitMs ?? 0 })))
  }

  async fetchGroupKeys(): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let opened = 0
    for (const [group, g] of at.registers.groups) {
      if (this.getGroupKey(group, g.currentEpoch)?.epoch === g.currentEpoch) continue
      if ((await this.#obtainGroupKey(group, g.currentEpoch)) !== null) opened += 1
    }
    return opened
  }

  /**
   * Take the group keys sealed to another principal whose private keys this device holds (a
   * passkey keyring): open each of that principal's lockboxes, keep only keys the log names for
   * their epoch, and store copies sealed to this device. Returns how many epoch keys it gained.
   */
  async adoptGroupKeys(from: LogPrincipalIdentity): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let gained = 0
    const mine: GroupLockbox[] = []
    // Every lockbox of `from` in one request, rather than one per group epoch
    const held = new Map((await this.listLockboxes(from.publicKeyHex, from)).map(lb => [`${lb.group}@${lb.epoch}`, lb]))
    for (const [group, g] of at.registers.groups) {
      for (let epoch = 1; epoch <= g.currentEpoch; epoch++) {
        if (this.getGroupKey(group, epoch) !== null) continue
        const lb = held.get(`${group}@${epoch}`)
        if (lb === undefined || lb.recipientHex !== from.publicKeyHex) continue
        let epochKey: Uint8Array
        try {
          epochKey = (await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: from })).epochKey
        } catch {
          continue
        }
        if ((await this.#onLogGroupEpoch(group, epoch)).keyCommitment !== epochKeyCommitment(epochKey)) continue
        this.setGroupKey(group, epoch, epochKey)
        mine.push(await sealGroupLockbox({
          logId: this.logId, group, epoch, epochKey,
          recipientPublicKeyHex: this.identity.publicKeyHex, recipientWrapPublicKey: this.identity.wrapPublicKey,
        }))
        gained += 1
      }
    }
    // Copies for this device, so it reopens them from the host like any member (best effort: the keys are held)
    await this.storeLockboxes(mine).catch(() => {})
    return gained
  }

  /** Settle authority assertions signed by another principal whose keys this device holds (a keyring publishing its wrap key). */
  async submitAuthorityAs(author: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const fact = createAuthorityFact({ logId: this.logId, author, authorTimeMs: this.#hostNow(), assertions })
    const res = await this.host.submitAuthorityFact(this.logId, fact)
    if (res.ok) await this.#pullAuthority()
    return res
  }

  /** Store lockboxes of started epochs on the host (members sealing keys for other members). */
  async storeLockboxes(lockboxes: readonly GroupLockbox[]): Promise<void> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    // In requests of at most LOG_BATCH_BYTES: a rotation at 1,000 members seals megabytes of them
    for (const chunk of lockboxChunks(lockboxes, LOG_BATCH_BYTES)) await this.#storeLockboxChunk(chunk)
  }

  async #storeLockboxChunk(lockboxes: readonly GroupLockbox[]): Promise<void> {
    const res = await this.#withHostClock(() => this.host!.storeLockboxes(this.logId, this.#request('store_lockboxes', this.logId, { lockboxes })))
    if (!res.ok) throw new Error(`LOCKBOXES_REJECTED:${res.reason}`)
  }

  /**
   * Whether this device holds the log's whole verified history (every domain's chain from height
   * 0, the authority's included, none diverged or waiting for a key), so it can give a service that
   * lost the log its history back (`restoreHost`). Needs a device store, which keeps the history.
   */
  get canRestoreHost(): boolean {
    return this.#unrestorable() === null
  }

  #unrestorable(): string | null {
    if (this.#store === null) return 'no device store keeps the history'
    if (this.#genesis === null) return 'the genesis is not held'
    for (const domain of [AUTHORITY_DOMAIN, ...this.#domainSpecs.keys()]) {
      if (!this.#historyComplete.has(domain) || !this.#chainTips.has(domain)) return `${domain}: the history is not held from height 0`
      if (this.#divergence.has(domain)) return `${domain}: diverged`
      if (this.#locked.has(domain)) return `${domain}: waiting for a key`
    }
    return null
  }

  /**
   * The history this device verified and keeps (`LogSessionStore`), for anyone to check against
   * the log's sequencer without it (`verifyLogHistory`). `{ domain, fromHeight, toHeight }`: the
   * domain's statements in that range (from height 0, at most `LOG_HISTORY_MAX_STATEMENTS`) with
   * every entry they settle; `{ factIds }`: those facts (at most `LOG_HISTORY_MAX_FACTS`), each
   * signed by its author (the plaintext of a sealed one, as this device reads it: the export
   * discloses it), with the statement that settles it and that statement's entries once this
   * device holds it, or none while the write is on its way. The authority's chain from height 0
   * through the height those statements link (through its tip when an entry's body was withdrawn)
   * comes with them when this device holds it from height 0, so a verifier replays who held which
   * role. Fails with `LOG_HISTORY_NOT_HELD` for history this device does not keep.
   */
  async exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    const store = this.#store
    if (store === null) throw historyFailure('notHeld', 'no device store keeps this log\'s history')
    // The genesis, checked against the log id, once this device took it (from its service if not yet)
    let genesis = this.#genesis
    if (genesis === null && this.host !== null) genesis = await this.#logGenesis().catch(() => null)
    if (genesis === null) throw historyFailure('notHeld', 'this device holds no genesis of the log yet: sync with its service first')
    await store.flush()
    const r = request as Partial<{ domain: unknown; fromHeight: unknown; toHeight: unknown; factIds: unknown }> | null
    const heights = new Map<string, Set<number>>()
    const want = (domain: string, height: number) => {
      const set = heights.get(domain) ?? new Set<number>()
      set.add(height)
      heights.set(domain, set)
    }
    const facts: LogHistoryFact[] = []
    if (r !== null && typeof r === 'object' && 'factIds' in r) {
      const ids = r.factIds
      if (!Array.isArray(ids) || ids.length === 0 || ids.length > LOG_HISTORY_MAX_FACTS || ids.some(id => typeof id !== 'string' || !HISTORY_FACT_ID.test(id))) {
        throw historyFailure('request', `name 1 to ${LOG_HISTORY_MAX_FACTS} fact ids (64 lowercase hex)`)
      }
      for (const id of new Set(ids as string[])) {
        let held: { domain: string; fact: SignedFact; settled: { height: number; position: number } | null } | null = null
        for (const domain of this.#domainSpecs.keys()) {
          const rec = this.#settledHistory.get(domain)?.find(s => s.factId === id)
          const fact = rec?.fact ?? this.#knownFacts.get(domain)?.get(id)
          if (fact === undefined) continue
          // Settled where this device keeps the statement; otherwise still on its way here
          const kept = rec !== undefined && (this.#chainTips.get(domain)?.height ?? -1) >= rec.height
          held = { domain, fact, settled: kept ? { height: rec.height, position: rec.position } : null }
          break
        }
        if (held === null) throw historyFailure('notHeld', `this device holds no fact ${id}`)
        if (held.settled !== null) want(held.domain, held.settled.height)
        facts.push(held)
      }
      if ([...heights.values()].reduce((n, s) => n + s.size, 0) > LOG_HISTORY_MAX_STATEMENTS) throw historyFailure('request', `the facts span more than ${LOG_HISTORY_MAX_STATEMENTS} statements`)
    } else {
      const domain = r?.domain
      if (typeof domain !== 'string' || (domain !== AUTHORITY_DOMAIN && !this.#domainSpecs.has(domain))) throw historyFailure('request', 'name a domain of the log, or fact ids')
      const tip = this.#chainTips.get(domain)?.height
      const from = r!.fromHeight ?? 0
      const to = r!.toHeight ?? (tip === undefined ? from : Math.min(tip, (from as number) + LOG_HISTORY_MAX_STATEMENTS - 1))
      if (typeof from !== 'number' || typeof to !== 'number' || !Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 0 || to < from || to - from >= LOG_HISTORY_MAX_STATEMENTS) {
        throw historyFailure('request', `name heights 0 <= fromHeight <= toHeight, at most ${LOG_HISTORY_MAX_STATEMENTS} statements`)
      }
      if (tip === undefined || to > tip) throw historyFailure('notHeld', `${domain}@${to} is past the chain this device verified`)
      for (let h = from; h <= to; h++) want(domain, h)
    }

    const statementAt = new Map<string, DomainSettlementStatement>()
    const statement = async (domain: string, height: number): Promise<DomainSettlementStatement> => {
      const key = `${domain}@${height}`
      let st = statementAt.get(key)
      if (st === undefined) {
        const [got] = await store.historyStatements(domain, height, height)
        if (got === null || got === undefined) throw historyFailure('notHeld', `this device keeps no statement ${key}`)
        st = got
        statementAt.set(key, st)
      }
      return st
    }
    const readRun = async (domain: string, wanted: ReadonlySet<number>): Promise<LogHistoryRun> => {
      const statements: DomainSettlementStatement[] = []
      const entries: StoredLogEntry[] = []
      for (const height of [...wanted].sort((a, b) => a - b)) {
        const st = await statement(domain, height)
        const lastTo = height === 0 ? 0 : (await statement(domain, height - 1)).to
        statements.push(st)
        if (st.from === lastTo + 1 && st.to >= st.from) {
          try {
            entries.push(...(await store.historyEntries(domain, st.from, st.to)))
          } catch (err) {
            throw historyFailure('notHeld', `this device keeps not every entry of ${domain}@${height} (${errorMessage(err)})`)
          }
        }
      }
      return { domain, statements, entries }
    }
    const runs: LogHistoryRun[] = []
    let authorityTop = -1
    for (const { domain } of genesis.domains) {
      const wanted = heights.get(domain)
      if (wanted === undefined) continue
      const run = await readRun(domain, wanted)
      for (const st of run.statements) authorityTop = Math.max(authorityTop, st.links.authorityHeight)
      // A withdrawn entry is shown withdrawn by the authority's latest state
      if (run.entries.some(e => e.publicFact === undefined && e.encryptedEnvelope === undefined)) authorityTop = Math.max(authorityTop, this.#chainTips.get(AUTHORITY_DOMAIN)?.height ?? -1)
      runs.push(run)
    }
    // The authority's chain from height 0, so a verifier replays who held which role
    if (authorityTop >= 0 && this.#historyComplete.has(AUTHORITY_DOMAIN) && (this.#chainTips.get(AUTHORITY_DOMAIN)?.height ?? -1) >= authorityTop) {
      for (let h = 0; h <= authorityTop; h++) want(AUTHORITY_DOMAIN, h)
    }
    const authority = heights.get(AUTHORITY_DOMAIN)
    if (authority !== undefined) runs.unshift(await readRun(AUTHORITY_DOMAIN, authority))
    return { format: LOG_HISTORY_FORMAT, genesis, takeovers: this.#takeovers, runs, facts }
  }

  /**
   * Give the log back to its service when the service lost it (answers `LOG_NOT_FOUND`: its store
   * was lost or the log deleted) but kept its sequencer identity: push the history this device
   * verified (`restoreLog`; this device must hold it whole, `canRestoreHost`, and be an admin of
   * the log), then store this device's own lockboxes again (for every group epoch key it holds).
   * The service does not get back what the history does not carry: other members' lockboxes (an
   * admitter seals them again), subscriptions, exported views, checkpoint claims and content.
   * Statements the service signed after this device's last sync are lost with it, so restore from
   * the replica that synced last. A service that holds the log answers `restored: false`.
   */
  async restoreHost(): Promise<{ readonly restored: boolean; readonly statements: number; readonly entries: number; readonly lockboxes: number }> {
    const host = this.host
    if (host === null) throw new Error('SESSION_NO_HOST')
    try {
      await host.genesisOf(this.logId)
      return { restored: false, statements: 0, entries: 0, lockboxes: 0 }
    } catch (err) {
      if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) throw err
    }
    const why = this.#unrestorable()
    if (why !== null) throw new Error(`RESTORE_HISTORY_INCOMPLETE: ${why}`)
    const store = this.#store!
    await store.flush()
    const tips = new Map([...this.#chainTips].map(([domain, tip]) => [domain, tip.height]))
    const history: LogHistorySource = {
      genesis: this.#genesis!,
      takeovers: this.#takeovers,
      tipHeight: domain => tips.get(domain) ?? -1,
      statements: async (domain, fromHeight, toHeight) => {
        const got = await store.historyStatements(domain, fromHeight, toHeight)
        const missing = got.indexOf(null)
        if (missing >= 0) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${fromHeight + missing}`)
        return got as DomainSettlementStatement[]
      },
      entries: (domain, fromPosition, toPosition) => store.historyEntries(domain, fromPosition, toPosition),
    }
    await this.#syncClock()
    const res = await this.#withHostClock(() => restoreLog({ service: host, history, signer: this.identity, now: () => this.#hostNow() }))
    // This device's own lockboxes, for every epoch key it holds that the log lists
    const registers = this.#authorityView?.latest().registers
    const lockboxes: GroupLockbox[] = []
    for (const [group, byEpoch] of this.#groupKeys) {
      const commitments = registers?.groups.get(group)?.commitments
      for (const [epoch, key] of byEpoch) {
        if (commitments?.get(epoch) !== epochKeyCommitment(key)) continue
        const pseudonymSeed = this.#pseudonymSeeds.get(`${group}@${epoch}`)
        lockboxes.push(await sealGroupLockbox({
          logId: this.logId,
          group,
          epoch,
          epochKey: key,
          recipientPublicKeyHex: this.identity.publicKeyHex,
          recipientWrapPublicKey: this.identity.wrapPublicKey,
          ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
        }))
      }
    }
    for (let i = 0; i < lockboxes.length; i += 64) await this.storeLockboxes(lockboxes.slice(i, i + 64))
    return { restored: true, statements: res.statements, entries: res.entries, lockboxes: lockboxes.length }
  }

  /** Settle authority assertions signed by this session's identity, then fold them in. */
  async submitAuthority(assertions: readonly AuthorityAssertion[], options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const fact = createAuthorityFact({ logId: this.logId, author: this.identity, authorTimeMs: this.#hostNow(), assertions })
    // A request stays within LOG_BATCH_BYTES: the fact takes the lockboxes that fit, the rest follow it
    const [first = [], ...rest] = lockboxChunks(options?.lockboxes ?? [], LOG_BATCH_BYTES - encodeLogWire(fact).length)
    const res = await this.host.submitAuthorityFact(this.logId, fact, first.length > 0 ? { lockboxes: first } : undefined)
    if (res.ok) {
      for (const chunk of rest) await this.#storeLockboxChunk(chunk)
      await this.#pullAuthority()
    }
    return res
  }


  /** A group epoch's on-log entry, proven against an authority root the log's sequencer signed. */
  async #onLogGroupEpoch(group: string, epoch: number): Promise<{ readonly keyCommitment: string; readonly pseudonyms: readonly string[] }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const genesis = await this.host.genesisOf(this.logId)
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
    return verifyGroupEpochProof(genesis, group, epoch, await this.host.proveGroupEpoch(this.logId, group, epoch))
  }

  /**
   * The key of `group`'s epoch `epoch`: the one held, else this device's lockbox from the host,
   * opened and checked against the log. `null` when there is none this device can open (a missing
   * or stale lockbox is not an error: a member that holds the key seals a new one).
   */
  async #obtainGroupKey(group: string, epoch: number): Promise<Uint8Array | null> {
    const held = this.getGroupKey(group, epoch)
    if (held !== null) return held.key
    if (!this.host) return null
    const lb = await this.fetchLockbox(group, epoch, this.identity.publicKeyHex)
    if (lb === null) return null
    try {
      return await this.#openLockbox(lb, group, epoch)
    } catch (err) {
      this.#lockboxFailures.set(`${group}@${epoch}`, errorMessage(err))
      return null
    }
  }

  /** Lockboxes this device found but could not open, by `group@epoch`, with why. */
  get lockboxFailures(): ReadonlyMap<string, string> {
    return this.#lockboxFailures
  }

  readonly #lockboxFailures = new Map<string, string>()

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
    this.#store?.putGroupKey(group, epoch, key, this.#pseudonymSeeds.get(`${group}@${epoch}`))
  }

  readonly #locked = new Map<string, { readonly group: string; readonly epoch: number }>()

  readonly #interrupted = new Map<string, FoldInterruption>()

  /**
   * Domains whose fold stopped before a fact on a fault of this device rather than of the log
   * (`FoldInterruptedError`): a content node the fact's program reads that could not be fetched
   * (`reason: 'missing-content'`, `missing` names it), or a host fault (a crashed sandbox, a failed
   * fetch). The fact has no outcome here and nothing after it is folded; the domain shows what came
   * before it, and every sync (and the next open) tries again. Never a refusal of the fact: a
   * device that lacks something never decides a fact differently from one that does not.
   */
  get interruptedFolds(): ReadonlyMap<string, FoldInterruption> {
    return this.#interrupted
  }

  #setInterruption(domain: string, err: FoldInterruptedError | null): void {
    if (err === null) {
      this.#interrupted.delete(domain)
      return
    }
    this.#interrupted.set(domain, {
      reason: err.reason,
      missing: err.missing,
      ...(err.factId !== undefined ? { factId: err.factId } : {}),
      message: err.message,
    })
  }

  /**
   * `engine.applyBatch`, fetching from the log's content what a fact's program needs as the fold
   * asks for it (an interruption naming `missing` content) and going on from that fact. Rejects
   * with the interruption (`folded` counting from the first fact of `params`) on a host fault, or
   * when the content cannot be fetched: a hash in `tried` (already fetched for in this pass) is not
   * asked for again.
   */
  async #fold(engine: DomainFoldEngine, params: ApplyBatchParams, tried = new Set<string>(), fetchMissing = (hashes: readonly string[]) => this.fetchContent(hashes)): Promise<ApplyBatchResult> {
    const outcomes: CommandOutcomeRecord[] = []
    let done = 0
    let fuel = params.statementFuelUsed ?? 0
    for (;;) {
      try {
        const res = await engine.applyBatch({ ...params, facts: params.facts.slice(done), statementFuelUsed: fuel })
        return { outcomes: [...outcomes, ...res.outcomes], statementFuelUsed: res.statementFuelUsed }
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        const folded = err.folded ?? { facts: 0, outcomes: [], statementFuelUsed: fuel }
        outcomes.push(...folded.outcomes)
        done += folded.facts
        fuel = folded.statementFuelUsed
        const fresh = err.reason === 'missing-content' ? err.missing.filter(h => !tried.has(h)) : []
        if (fresh.length > 0) {
          for (const h of fresh) tried.add(h)
          if (await fetchMissing(fresh).then(() => true, () => false)) continue
        }
        throw new FoldInterruptedError({
          reason: err.reason,
          missing: err.missing,
          ...(err.factId !== undefined ? { factId: err.factId } : {}),
          ...(err.detail !== undefined ? { detail: err.detail } : {}),
          folded: { facts: done, outcomes, statementFuelUsed: fuel },
          cause: err,
        })
      }
    }
  }

  /**
   * Domains whose reading stopped at a fact this device holds no key for yet, with the key it
   * waits for. A member that holds the key seals it to this device; until then the domain shows
   * what came before that fact.
   */
  get awaitingKeys(): ReadonlyMap<string, { readonly group: string; readonly epoch: number }> {
    return this.#locked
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
    /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
    readonly checkpoints?: boolean
    /**
     * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
     * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
     * neither the authority nor the domains are replayed from the genesis.
     */
    readonly beforeCatchUp?: (response: BootResponse) => Promise<void>
  }): Promise<{
    readonly response: BootResponse
    readonly principalProofVerified: boolean
    readonly unwrappedLockboxCount: number
  }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const wantAuth = options?.authenticated ?? true
    const knownPositions: Record<string, number> = {}
    for (const [d, pos] of this.#cursors.entries()) knownPositions[d] = pos

    const bootOnce = (): Promise<BootResponse> => {
      const authProof = wantAuth
        ? createBootAuthProof(
            this.identity,
            this.logId,
            bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))),
            this.#hostNow(),
          )
        : undefined
      return this.host!.boot({
        logId: this.logId,
        ...(authProof !== undefined ? { authProof } : {}),
        ...(options?.trustedClaimers !== undefined ? { trustedClaimers: options.trustedClaimers } : {}),
        ...(options?.checkpoints === false ? { checkpoints: false } : {}),
        knownPositions,
      })
    }
    const response = await this.#withHostClock(bootOnce)
    this.#lastBootResponse = response
    if (response.genesis.logId === this.logId && computeGenesisLogId(response.genesis) === this.logId) this.#genesisAxes = response.genesis.trustAxes
    if (Number.isFinite(response.nowMs)) this.#skewMs = response.nowMs - this.#now()

    let principalProofVerified = false
    const rootBound =
      response.genesis.logId === this.logId &&
      verifyAuthorityBinding(response.genesis, response.authorityStatement, response.authorityRoot, response.takeovers)
    if (rootBound && response.authenticated && response.principalProof !== null) {
      const verified = verifyProllyProof(response.authorityRoot, response.principalProof, {
        expectedKey: canLookupKey(this.identity.publicKeyHex, 'read', this.logId),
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

    if (options?.beforeCatchUp !== undefined) await options.beforeCatchUp(response)

    // The log's authority (public) comes first: domain commands fold under the heights they link
    await this.#pullAuthority()

    // Ingest delta entries returned directly in RTT #1, rebuilding each domain engine ONCE!
    for (const [dName, entries] of Object.entries(response.deltaEntries)) {
      if (!this.#domainSpecs.has(dName)) continue
      if (entries.length === 0) continue
      // Only entries that go on from this session's verified chain are taken (a delta after a
      // checkpoint, or one leaving statements out, waits for the sync); each moves the cursor on
      const cursor = this.#cursors.get(dName) ?? 0
      const walk = await this.#walkChain(dName, cursor, entries, response.deltaStatements?.[dName] ?? [], response.takeovers, false)
      const page = await this.#ingestChainedPage(dName, cursor, entries, walk)
      if (page.touched) await this.#rebuildDomainEngine(dName)
    }

    return { response, principalProofVerified, unwrappedLockboxCount }
  }

  /**
   * RTT #2 self-admission for a brand-new device after unauthenticated RTT #1 boot: the device
   * signs a `join` fact carrying the issuer's attestation; the log decides its role.
   */
  async selfAdmit(params: (
    | {
        readonly accountId: string
        readonly attestation: {
          readonly issuerHex: string
          readonly issuedAtMs: number
          readonly expiresAtMs: number
          readonly signatureHex: string
        }
      }
    /**
     * Join with an invitation: the invite key's signature over this log, the invite and this device.
     * An invite bound to an account also needs that account's attested join, sent in the same fact.
     */
    | {
        readonly invite: { readonly inviteId: string; readonly signatureHex: string }
        readonly accountId?: string
        readonly attestation?: JoinAttestation
      }
    /** Join an open log with one of its open roles. */
    | { readonly openRole: AuthorityRole }
  ) & {
    readonly lockboxes?: readonly GroupLockbox[]
    /** The name the device's person confirmed (`validDisplayName`): it rides with the join (`display_name`). */
    readonly displayName?: string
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
      assertions: (() => {
        const join = (accountId: string, attestation: JoinAttestation): AuthorityAssertion => ({
          relation: 'join',
          accountId,
          issuerHex: attestation.issuerHex,
          issuedAtMs: attestation.issuedAtMs,
          expiresAtMs: attestation.expiresAtMs,
          signatureHex: attestation.signatureHex,
          ...(attestation.groups !== undefined && attestation.groups.length > 0 ? { groups: attestation.groups } : {}),
        })
        // The join carries this device's wrap key: an admitter's next sync (or an approval) seals it
        // the group keys without waiting for this device to come back and publish it
        // and, last, the name its person confirmed, so the others know it by name from its first fact
        const tail: AuthorityAssertion[] = [
          { relation: 'wrap_key', wrapKeyHex: bytesToHex(this.identity.wrapPublicKey) },
          ...(params.displayName !== undefined ? [{ relation: 'display_name' as const, displayName: params.displayName }] : []),
        ]
        if ('invite' in params) {
          const redeem: AuthorityAssertion = { relation: 'redeem', inviteId: params.invite.inviteId, signatureHex: params.invite.signatureHex }
          return params.accountId !== undefined && params.attestation !== undefined ? [join(params.accountId, params.attestation), redeem, ...tail] : [redeem, ...tail]
        }
        if ('openRole' in params) return [{ relation: 'open_join', role: params.openRole }, ...tail]
        return [join(params.accountId, params.attestation), ...tail]
      })(),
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
      verifyAuthorityBinding(genesis, res.authorityStatement, res.authorityRoot, res.takeovers)
    const verified = verifyProllyProof(res.authorityRoot, res.principalProof, {
      expectedKey: canLookupKey(this.identity.publicKeyHex, 'read', this.logId),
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

  /** For a copy of this log: the family root, when this log is itself a copy (else the copy's parent is the root). */
  async #familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }> {
    const root = familyRootOf(await this.#logGenesis())
    return root === this.logId ? {} : { familyRootLogId: root }
  }

  /** The fork family this log belongs to (`familyRootOf` its genesis). */
  async familyRootLogId(): Promise<string> {
    return familyRootOf(await this.#logGenesis())
  }

  /** Sign a service request as this session's principal. */
  #genesis: DomainLogGenesis | null = null

  /** The log's genesis, checked against its id (from the boot, else read once from the service). */
  async #logGenesis(): Promise<DomainLogGenesis> {
    if (this.#genesis !== null) return this.#genesis
    const genesis = this.#lastBootResponse?.genesis ?? (await this.host!.genesisOf(this.logId))
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('SESSION_GENESIS_MISMATCH')
    this.#genesis = genesis
    this.#store?.putGenesis(genesis)
    return genesis
  }

  /**
   * The statements of a page that settle its entries: each signed by the sequencer of its epoch
   * (following the log's takeovers), and its delta root recomputed from the page's entries in its
   * range. Entries without such a statement are not taken as settled.
   */
  async #settlingStatements(
    domain: string,
    entries: readonly StoredLogEntry[],
    statements: readonly DomainSettlementStatement[],
    takeovers: readonly SequencerTakeover[],
  ): Promise<Map<number, DomainSettlementStatement>> {
    const chain = sequencerChainOf(await this.#logGenesis(), takeovers, { nowMs: this.#now() })
    const byHeight = new Map<number, StoredLogEntry[]>()
    for (const e of entries) {
      const list = byHeight.get(e.statementHeight) ?? []
      list.push(e)
      byHeight.set(e.statementHeight, list)
    }
    const out = new Map<number, DomainSettlementStatement>()
    const scratch = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const st of statements) {
      const covered = byHeight.get(st.height)
      if (covered === undefined || st.domain !== domain || !statementInChain(chain, st)) continue
      if (covered.length !== st.to - st.from + 1 || covered.some(e => e.position < st.from || e.position > st.to || e.domain !== domain)) continue
      // Every id the statement commits to must be the one this device derives from the entry; an
      // entry without its body only for a fact the log withdrew (its id is all the delta needs)
      const withdrawnBody = (e: StoredLogEntry) => e.publicFact === undefined && e.encryptedEnvelope === undefined
        && domain !== AUTHORITY_DOMAIN && this.#authorityView?.withdrawn(e.factId, Number.MAX_SAFE_INTEGER) === true
      if (covered.some(e => e.factId !== entryFactId(e) && !withdrawnBody(e))) continue
      const root = await buildProllyTree(scratch, covered.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
      if (root === st.delta) out.set(st.height, st)
    }
    return out
  }

  /** How far the service's clock is ahead of this device's: requests are signed in its time. */
  #skewMs = 0

  #hostNow(): number {
    return this.#now() + this.#skewMs
  }

  /** This device's clock corrected to the service's (learned at boot and on stale requests). */
  serviceNowMs(): number {
    return this.#hostNow()
  }

  /**
   * Run a call that signs requests in the service's time. A device whose clock is off signs
   * requests the service finds stale: then take the service's time once and run it again (it signs
   * anew, with a fresh nonce). Every signed request to this session's service goes through here.
   */
  async #withHostClock<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call()
    } catch (err) {
      if (!(err instanceof Error) || !/\b(?:REQUEST_STALE|SIGNAL_REQUEST_STALE|BOOT_AUTH_PROOF_STALE)\b/u.test(err.message) || !this.host) throw err
      await this.#syncClock()
      return call()
    }
  }

  /**
   * `recipientHex`'s lockbox for a group epoch, asked as `signer` (this device by default): the
   * request is signed, so logs that hide metadata answer it for the recipient or a key courier.
   */
  fetchLockbox(group: string, epoch: number, recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<GroupLockbox | null> {
    if (!this.host) return Promise.resolve(null)
    return this.#withHostClock(() => this.host!.fetchLockbox(this.logId, group, epoch, recipientHex, {
      reader: signHostRequest({ action: 'fetch_lockbox', logId: this.logId, body: { group, epoch, recipientHex }, issuedAtMs: this.#hostNow(), signer }),
    }))
  }

  /** Every lockbox sealed to `recipientHex`, asked as `signer` (this device by default). */
  listLockboxes(recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<readonly GroupLockbox[]> {
    if (!this.host) return Promise.resolve([])
    return this.#withHostClock(() => this.host!.listLockboxes(this.logId, signHostRequest({
      action: 'list_lockboxes', logId: this.logId, body: { recipientHex }, issuedAtMs: this.#hostNow(), signer,
    })))
  }

  /**
   * Of `wanted` (group epochs and their recipients' device keys), the `group@epoch:recipientHex`
   * that already hold a lockbox, asked in as few requests as `MAX_LOCKBOX_PRESENCE` allows.
   */
  async lockboxPresence(wanted: readonly { readonly group: string; readonly epoch: number; readonly recipientHex: string }[]): Promise<Set<string>> {
    const held = new Set<string>()
    if (!this.host) return held
    for (let i = 0; i < wanted.length; i += MAX_LOCKBOX_PRESENCE) {
      const epochs = new Map<string, { group: string; epoch: number; recipients: string[]; readonly keys: Map<string, string> }>()
      for (const w of wanted.slice(i, i + MAX_LOCKBOX_PRESENCE)) {
        const id = `${w.group}@${w.epoch}`
        let e = epochs.get(id)
        if (e === undefined) epochs.set(id, (e = { group: w.group, epoch: w.epoch, recipients: [], keys: new Map() }))
        const digest = lockboxRecipientDigest(w.recipientHex)
        e.recipients.push(digest)
        e.keys.set(digest, w.recipientHex)
      }
      const asked = [...epochs.values()]
      const body = { epochs: asked.map(({ group, epoch, recipients }) => ({ group, epoch, recipients })) }
      const present = await this.#withHostClock(() => this.host!.lockboxPresence(this.logId, signHostRequest({
        action: 'lockbox_presence', logId: this.logId, body, issuedAtMs: this.#hostNow(), signer: this.identity,
      })))
      for (const [j, e] of asked.entries()) {
        for (const d of present[j] ?? []) {
          const recipientHex = e.keys.get(d)
          if (recipientHex !== undefined) held.add(`${e.group}@${e.epoch}:${recipientHex}`)
        }
      }
    }
    return held
  }

  /** Learn the service's clock (after a request was refused as stale). */
  async #syncClock(): Promise<void> {
    if (!this.host) return
    const sentAt = this.#now()
    const info = await this.host.info()
    this.#skewMs = info.nowMs - Math.round((sentAt + this.#now()) / 2)
  }

  #request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B> {
    return signHostRequest({ action, logId, body, issuedAtMs: this.#hostNow(), signer: this.identity })
  }

  /** Whether the log's latest authority lets this device `action` on the log. */
  #authorityAllowsMe(action: string): boolean {
    return this.#authorityView?.can(this.identity.publicKeyHex, action, this.logId, Number.MAX_SAFE_INTEGER) ?? false
  }

  #guestCredential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null

  /** Credential/name assertions attached when this device writes as a guest (`guest_writes`). */
  #guestCredentialParts(spec: DomainSpec): readonly FactPart[] {
    const asGuest = spec.label === 'public' && this.#authorityView !== null && !this.#authorityAllowsMe('write') &&
      this.#authorityView.latest().registers.guestWrites !== null
    return asGuest && this.#guestCredential !== null ? [
      credentialPart(this.#guestCredential.accountId, this.#guestCredential.attestation),
      // The name it writes under, unless it stays anonymous
      ...(this.#guestCredential.displayName !== undefined ? [guestNamePart(this.#guestCredential.displayName)] : []),
    ] : []
  }

  /**
   * Write as a guest under this sign-in (`guest_writes` of `signed-in`): facts this device writes
   * while it holds no write carry the credential (`credentialPart`), and the name the guest writes
   * under when it keeps one (`guestNamePart`). `null` writes as anyone.
   */
  setGuestCredential(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    this.#guestCredential = credential
  }

  #makeAuthorityOracle(foreignImports?: Readonly<Record<string, ForeignImportCutRef>>): AuthorityOracle {
    return {
      can: (principalHex, action, resource, position) => {
        if (this.#authorityChecker) {
          return this.#authorityChecker(principalHex, action, resource, foreignImports)
        }
        // The log's own authority at the statement's linked height. A session that has not read
        // the authority yet (simulation, offline peers reconciling directly) decides nothing: what
        // it folds then is provisional, and is folded again under the authority once it syncs
        // (settled facts always fold under the authority their statements link)
        if (this.#authorityView === null) return true
        return this.#authorityView.can(principalHex, action, resource, position)
      },
      isSealed: (capability, resource, position) =>
        this.#authorityView !== null && this.#authorityView.isSealed(capability, resource, position),
      ...(this.#authorityView !== null ? {
        grants: (position: number) => this.#authorityView!.grants(position),
        guest: (fact: SignedFact, topic: string, position: number, timeMs: number) => this.#authorityView!.guest(fact, topic, position, timeMs),
        account: (principalHex: string, position: number) => this.#authorityView!.account(principalHex, position),
        // A withdrawn fact never happened: the latest withdrawals apply wherever it stands
        withdrawn: (factId: string) => this.#authorityView!.withdrawn(factId, Number.MAX_SAFE_INTEGER),
      } : {}),
      fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
    }
  }

  /**
   * Offline-first authoring (§1.1, §4.8):
   * Signs an ML-DSA-65 fact immediately with zero network I/O, evaluates locally in
   * `DomainFoldEngine` (provisional), and queues for sync on reconnect.
   */
  async authorCommand(params: {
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
    /** More commands of the same domain in the same fact (one atomic write). */
    readonly more?: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    /** The request's command id (`COMMAND_ID_RE`), signed into the fact: a retry of it keeps it. */
    readonly commandId?: string
    /** Topics' last writes the fact assumes (`UnsignedFact.assumes`): refused whole once one moved. */
    readonly assumes?: readonly FactAssumption[]
    /**
     * Content ids the write declares beyond what its parts name (`UnsignedFact.content`). A sealed
     * write declares the private content references its parts carry by itself (`#declarations`).
     */
    readonly content?: readonly string[]
    /**
     * Attest the write's derivations (`chronolog:derive`):
     * - `true`: fold it once before signing, run every derivation it asks for, and carry a signed
     *   execution claim for each in the fact itself.
     * - `'deferred'`: shared-machine fast path — sign and enqueue the intent to the sequencer
     *   immediately without blocking on local computation; once settled in global order, execute
     *   once against settled state (or adopt a faster peer's claim) and publish the claim
     *   asynchronously via `publishAttestations()`. Falls back to normal local fold when offline.
     */
    readonly attest?: boolean | 'deferred'
  }): Promise<{
    readonly fact: SignedFact
    readonly factId: string
    readonly provisionalOutcome: CommandOutcomeRecord | undefined
    /** Every part's outcome, in order. */
    readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  }> {
    const spec = this.#domainSpecs.get(params.domain)
    if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${params.domain}`)

    const nowMs = params.authorTimeMs ?? this.#now()
    const currentEpoch =
      spec.label === 'public'
        ? undefined
        : (params.authoredEpoch ?? this.getGroupKey(spec.label)?.epoch ?? 1)

    // A device that holds no write here writes as a guest (`guest_writes`): to this log only, with
    // its sign-in credential when it has one (`writeAsGuest`)
    const asGuest = spec.label === 'public' && this.#authorityView !== null && !this.#authorityAllowsMe('write') &&
      this.#authorityView.latest().registers.guestWrites !== null
    const credential = this.#guestCredentialParts(spec)
    const unsigned: UnsignedFact = {
        v: 1,
        author: this.identity.publicKey,
        authorTime: nowMs,
        target: asGuest ? { kind: 'log', logId: this.logId } : (params.target ?? { kind: 'log', logId: this.logId }),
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
          // Further commands in the same domain commit with the first, or not at all
          ...(params.more ?? []).map(m => ({ kind: 'command' as const, topic: m.topic, command: m.command, input: m.input })),
          ...credential,
        ],
        ...(params.crossLinks !== undefined ? { crossLinks: params.crossLinks } : {}),
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
        ...(params.commandId !== undefined ? { commandId: params.commandId } : {}),
        ...(params.assumes !== undefined && params.assumes.length > 0 ? { assumes: params.assumes } : {}),
    }
    return this.#commitAuthored(params.domain, unsigned, {
      nowMs,
      attest: params.attest ?? false,
      ...(currentEpoch !== undefined ? { currentEpoch } : {}),
      ...(params.authoredView !== undefined ? { authoredView: params.authoredView } : {}),
      ...(params.overrideNoticeTags !== undefined ? { overrideNoticeTags: params.overrideNoticeTags } : {}),
      ...(params.content !== undefined ? { content: params.content } : {}),
    })
  }

  // Keep the nonce of an explicit, exact simulation so a matching authoring preflight asks
  // the existing derivation tables for the same intent. Never reserve or consume a command id.
  readonly #simulatedNonces = new Map<string, Uint8Array>()

  /** Sign, fold, store and queue one authored fact (`authorCommand`, `publishAttestations`). */
  async #commitAuthored(domain: string, unsigned: UnsignedFact, options: {
    readonly nowMs: number
    readonly attest: boolean | 'deferred'
    readonly currentEpoch?: number
    readonly authoredView?: NotificationViewSpec
    readonly overrideNoticeTags?: readonly string[]
    /** Content ids declared beyond what the parts carry (`#declarations`). */
    readonly content?: readonly string[]
  }): Promise<{
    readonly fact: SignedFact
    readonly factId: string
    readonly provisionalOutcome: CommandOutcomeRecord | undefined
    readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  }> {
    const additionalContent = options.content === undefined ? undefined : [...options.content]
    const declare = (u: UnsignedFact): UnsignedFact => {
      const content = this.#declarations(u, additionalContent)
      return content.length > 0 ? { ...u, content } : u
    }
    const deferExecution = options.attest === 'deferred' && this.#host !== null && this.#online
    // The preflight and final fold see the same canonical key order. Otherwise a reducer
    // deriving from JSON.stringify(input) could attest a different run than readers request.
    const authored = declare(unsigned)
    let candidate = authored
    if (authored.commandId !== undefined) {
      const { nonce: _nonce, ...core } = authored
      const key = computeIntentId(core)
      const simulated = this.#simulatedNonces.get(key)
      if (simulated !== undefined) {
        this.#simulatedNonces.delete(key)
        candidate = { ...authored, nonce: simulated }
      }
    }
    let fact = decodeSignedFact(encodeSignedFact(signFact(candidate, this.identity.signingSeed)))
    const { outcomes, factId, separateClaims } = await this.#withDomainLock(domain, async () => {
      let separateClaims: FactPart[] | null = null
      if (options.attest === true && this.#canIAttest(fact, options.nowMs)) {
        const executions = await this.#attestDerivations(domain, fact, options.nowMs)
        if (executions.size > 0) {
          const intentId = computeIntentId(fact)
          const claims = [...executions.values()].map(a => buildClaimPart({
            kind: 'execution', derivationHash: a.keys.drvHash, outputRoot: a.outputRoot,
            runtime: a.profile, intentId, context: { reads: a.readsRoot },
          }))
          if (fact.target.kind === 'log') {
            fact = decodeSignedFact(encodeSignedFact(signFact(declare({ ...fact, parts: [...fact.parts, ...claims] }), this.identity.signingSeed)))
            // tx.factId changes when evidence is signed. Recheck the exact fact before admitting
            // it to the index, live fold or outbox. Stable requests reuse their executed answers.
            const confirmed = await this.#attestDerivations(domain, fact, options.nowMs)
            if (executions.size !== confirmed.size || [...executions].some(([key, a]) => {
              const b = confirmed.get(key)
              return b?.outputRoot !== a.outputRoot || b.readsRoot !== a.readsRoot
            })) throw new Error('ATTESTATION_REQUEST_CHANGED')
          } else {
            // Authority assertions (including execution claims) must be strictly log-targeted
            // (`CODEC_ASSERTION_NON_LOG_TARGET`), while family/lineage-targeted commands follow
            // across forks. Keep `fact` cleanly targeted and emit its claims as a companion
            // log-targeted assertion fact right after storing and queuing `fact`.
            separateClaims = claims
          }
        }
      }
      // Fold the fact as every other replica will: decoded from its canonical bytes (an input's keys
      // in canonical order), never the caller's objects
      fact = decodeSignedFact(encodeSignedFact(fact))
      const factId = computeFactId(fact)
      // A fact rides in one request body: refuse it here, before it is stored or acknowledged, rather
      // than leave a write in the outbox that every sync fails to deliver
      const wireBytes = encodeLogWire(fact).length
      if (wireBytes > LOG_BATCH_BYTES) {
        throw new Error(`FACT_TOO_LARGE:${wireBytes}>${LOG_BATCH_BYTES} (put large data in content and reference it)`)
      }

      this.#knownFacts.get(domain)!.set(factId, fact)
      this.#ingestClaims(fact)
      if (deferExecution) {
        // Shared-machine fast path: enqueue the signed intent immediately without blocking on local
        // VM/Wasm execution or holding the domain lock. Once sequenced, the settled fold executes it
        // once against true settled state (or adopts a faster peer's claim) and publishes the claim.
        this.#deferredAttestFacts.add(factId)
        return { outcomes: [] as CommandOutcomeRecord[], statementFuelUsed: 0, factId, separateClaims }
      }
      const engine = this.#engines.get(domain)!
      const foreignSnapshot = Object.fromEntries(this.#latestForeignCut.entries())
      await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
      // A domain stopped before an earlier fact folds nothing after it: the write waits too, and has
      // no outcome until the fold gets to it (a write the fold is interrupted at waits the same way)
      let applied: ApplyBatchResult = { outcomes: [], statementFuelUsed: 0 }
      if (!this.#interrupted.has(domain)) {
        try {
          applied = await this.#fold(engine, {
            facts: [fact],
            authorityPosition: Number.MAX_SAFE_INTEGER,
            authority: this.#makeAuthorityOracle(foreignSnapshot),
            statementTimeMs: options.nowMs,
            isSettled: false,
          })
        } catch (err) {
          if (!(err instanceof FoldInterruptedError)) throw err
          if (this.#engines.get(domain) === engine) this.#setInterruption(domain, err)
        }
      }
      const live = this.#liveFold.get(domain) ?? { settled: [], settledCount: 0, provisional: [] }
      if (this.#engines.get(domain) === engine) this.#liveFold.set(domain, { ...live, provisional: [...live.provisional, fact] })
      return { ...applied, factId, separateClaims }
    })

    const viewToUse = options.authoredView ?? this.#activeNotificationView ?? undefined
    this.#store?.putFact(domain, factId, fact)
    const seq = this.#store?.putOutbox({
      domain: domain,
      factId,
      fact,
      ...(options.currentEpoch !== undefined ? { authoredEpoch: options.currentEpoch } : {}),
    })
    // The write is durable before it is acknowledged; a write that could not be stored is undone
    try {
      await this.#store?.flush()
    } catch (err) {
      this.#knownFacts.get(domain)!.delete(factId)
      await this.#rebuildDomainEngine(domain)
      throw err
    }
    this.#pendingOutbox.push({
      ...(seq !== undefined ? { seq } : {}),
      domain: domain,
      fact,
      factId,
      ...(options.currentEpoch !== undefined ? { authoredEpoch: options.currentEpoch } : {}),
      ...(viewToUse !== undefined ? { authoredView: viewToUse } : {}),
      ...(options.overrideNoticeTags !== undefined ? { overrideNoticeTags: options.overrideNoticeTags } : {}),
    })

    if (separateClaims !== null && separateClaims.length > 0) {
      const spec = this.#domainSpecs.get(domain)
      if (spec !== undefined) {
        const claimTarget = { kind: 'log' as const, logId: this.logId }
        const credential = this.#guestCredentialParts(spec)
        const allParts = credential.length > 0 ? [...separateClaims, ...credential] : separateClaims
        if (this.#canIAttest({ author: this.identity.publicKey, parts: allParts, target: claimTarget }, options.nowMs)) {
          await this.#commitAuthored(domain, {
            v: 1,
            author: this.identity.publicKey,
            authorTime: options.nowMs,
            target: claimTarget,
            label: spec.label,
            ...(options.currentEpoch !== undefined ? { epoch: options.currentEpoch } : {}),
            parts: allParts,
            nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
          }, {
            nowMs: options.nowMs,
            attest: false,
            ...(options.currentEpoch !== undefined ? { currentEpoch: options.currentEpoch } : {}),
          })
        }
      }
    }

    this.#notifyChange([domain])
    return { fact, factId, provisionalOutcome: outcomes[0], provisionalOutcomes: outcomes }
  }

  /**
   * Under the caller's domain lock, fold `fact` on a copy of live state, recording only
   * requests actually executed here. An answer taken from another writer is theirs.
   */
  async #attestDerivations(domain: string, fact: SignedFact, nowMs: number): Promise<Map<string, DerivationAnswer>> {
    const used = new Map<string, DerivationAnswer>()
    const live = this.#engines.get(domain)!
    await this.#syncBindings(live, domain, Number.MAX_SAFE_INTEGER)
    const engine = live.clone()
    this.#derivationUses.set(domain, { factId: computeFactId(fact), answers: used })
    try {
      // The isolated preflight demand-pages the same content as ordinary folding. A cold
      // author may know a descriptor before its code; unavailable content still interrupts
      // before any fact is authored, and advisory prefetch never determines correctness.
      await this.#fold(engine, {
        facts: [fact],
        authorityPosition: Number.MAX_SAFE_INTEGER,
        authority: this.#makeAuthorityOracle(Object.fromEntries(this.#latestForeignCut.entries())),
        statementTimeMs: nowMs,
        isSettled: false,
      })
    } finally {
      this.#derivationUses.delete(domain)
    }
    for (const [key, answer] of used) if (answer.basis !== 'executed') used.delete(key)
    return used
  }

  /**
   * What a write would do, without making it: the fact is signed as `authorCommand` signs it and
   * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
   * stored, sent or shown to the live engine. Returns each part's outcome and the touched topics'
   * state after it.
   */
  async simulateCommand(params: CandidateSimulationOptions & {
    readonly domain: string
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  }): Promise<{ readonly outcomes: readonly CommandOutcomeRecord[]; readonly topicStates: Readonly<Record<string, unknown>> }> {
    const { domain, parts, ...options } = params
    const candidate = await this.openCandidate(domain)
    const run = await candidate.simulate(parts, options)
    const topicStates: Record<string, unknown> = {}
    for (const topic of new Set(params.parts.map(p => p.topic))) topicStates[topic] = run.topicState(topic)
    return { outcomes: run.outcomes, topicStates }
  }

  /**
   * An isolated candidate of a domain: a copy of this device's local cut (settled facts, then
   * pending ones) that writes fold onto apart from the live state. Each `simulate` signs its parts
   * as `authorCommand` would and folds them onto a fresh copy of the candidate's base, through the
   * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
   * base stays as it was when the candidate opened, whatever the log does meanwhile.
   */
  async openCandidate(domain: string, options: { readonly programs?: Readonly<Record<string, CandidateProgram>> } = {}): Promise<DomainCandidate> {
    const spec = this.#domainSpecs.get(domain)
    if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    // The candidate starts from the live engine with the log's current bindings
    await this.#syncBindings(this.#engines.get(domain)!, domain, Number.MAX_SAFE_INTEGER)
    const base = this.#engines.get(domain)!.clone()
    // Topics the caller runs under another program in this candidate only (their state as it is)
    const overrides = Object.entries(options.programs ?? {})
    for (const [topic, p] of overrides) {
      if (this.domainOfTopic(topic) !== domain) throw new Error(`UNKNOWN_TOPIC:${topic}`)
      if (this.#modulePrograms === null) throw new Error('SESSION_NO_MODULE_PROGRAMS')
      const binding: BindRegister = {
        topic, domain, module: p.module, exportName: p.exportName, imports: p.imports, builtins: p.builtins, initialState: null,
        ...(p.config !== undefined ? { config: p.config } : {}), programHash: bindingProgramHash(p),
      }
      const program = await this.#programFor(binding)
      if (!base.hasProgram(program.hash)) base.registerProgram(program)
      base.rebind(topic, program.hash)
    }
    const view = (engine: DomainFoldEngine): CandidateState => ({
      topicState: topic => engine.getTopicState(topic),
      topicLastOp: topic => engine.getTopicLastOp(topic),
      query: (topic, input) => this.#queryEngine(engine, topic, input),
    })
    return {
      domain,
      ...view(base),
      simulate: async (parts, options = {}) => {
        if (parts.length === 0) throw new Error('SIMULATE_EMPTY')
        const nowMs = options.authorTimeMs ?? this.#now()
        const epoch = spec.label === 'public' ? undefined : (this.getGroupKey(spec.label)?.epoch ?? 1)
        const unsigned: UnsignedFact = {
          v: 1,
          author: this.identity.publicKey,
          authorTime: nowMs,
          target: spec.label === 'public' && !this.#authorityAllowsMe('write') && this.#authorityView?.latest().registers.guestWrites != null
            ? { kind: 'log', logId: this.logId } : (options.target ?? { kind: 'log', logId: this.logId }),
          label: spec.label,
          ...(epoch !== undefined ? { epoch } : {}),
          parts: [
            ...parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: p.input })),
            ...this.#guestCredentialParts(spec),
          ],
          ...(options.commandId !== undefined ? { commandId: options.commandId } : {}),
          ...(options.assumes !== undefined && options.assumes.length > 0 ? { assumes: options.assumes } : {}),
        }
        // Declared as the write would be, so the candidate reads what the write would read
        const content = this.#declarations(unsigned)
        const core = content.length > 0 ? { ...unsigned, content } : unsigned
        const cacheKey = options.commandId === undefined || options.authorTimeMs === undefined || overrides.length > 0
          ? null : computeIntentId(core)
        const nonce = (cacheKey === null ? undefined : this.#simulatedNonces.get(cacheKey)) ?? globalThis.crypto.getRandomValues(new Uint8Array(12))
        const fact = decodeSignedFact(encodeSignedFact(signFact({ ...core, nonce }, this.identity.signingSeed)))
        const engine = base.clone()
        this.#suppressPendingAttestations++
        let outcomes: readonly CommandOutcomeRecord[]
        try {
          ;({ outcomes } = await this.#fold(engine, {
            facts: [fact],
            authorityPosition: Number.MAX_SAFE_INTEGER,
            authority: this.#makeAuthorityOracle(Object.fromEntries(this.#latestForeignCut.entries())),
            statementTimeMs: nowMs,
            isSettled: false,
          }))
        } finally {
          this.#suppressPendingAttestations--
        }
        if (cacheKey !== null && outcomes.length > 0) {
          this.#simulatedNonces.set(cacheKey, nonce)
          if (this.#simulatedNonces.size > 64) this.#simulatedNonces.delete(this.#simulatedNonces.keys().next().value!)
        }
        return { ...view(engine), factId: computeFactId(fact), outcomes }
      },
    }
  }

  /**
   * Open a stateful local in-memory branch over `domain`'s real `DomainFoldEngine`.
   * Runs real bindings, derivations (`chronolog:derive`), and `applyFrom` without mutating or
   * publishing to the parent log, and can reset/rebase onto the parent log's latest state.
   */
  async openBranch(domain: string, options: { readonly scratchpad?: boolean } = {}): Promise<SessionBranchEngine> {
    const spec = this.#domainSpecs.get(domain)
    if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    let scratchPrograms: ModulePrograms | null = null
    const abort = new AbortController()
    if (options.scratchpad === true) {
      const parent = this.#modulePrograms?.options
      if (parent === undefined) throw new Error('SESSION_NO_MODULE_PROGRAMS')
      if (spec.label !== 'public' && this.getGroupKey(spec.label) === null) throw new Error('BRANCH_DOMAIN_LOCKED')
      await this.#ensureDerivations()
      const cas = parent.cas.createOverlay({ readThrough: true })
      const derive = this.#deriveOptions
      scratchPrograms = new ModulePrograms({
        ...parent, cas,
        deriveHost: binding => {
          const descriptors = bindingDerivations(binding)
          if (descriptors === null) return undefined
          return new this.#derivations!.DerivationTable({
            cas, sandbox: parent.sandbox, logId: this.logId, allowed: new Set(descriptors), policy: { mode: 'execute' },
            ...(spec.label !== 'public' ? { refuse: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED' } : {}),
            ...(derive?.continuationRunners === undefined ? {} : { continuationRunners: derive.continuationRunners }),
            ...(derive?.maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps: derive.maxContinuationReplaySteps }),
            isDeterministicCode: isDeterministicSandboxCode,
          })
        },
      })
    }
    const fetchScratch = async (hashes: readonly string[]): Promise<number> => {
      abort.signal.throwIfAborted()
      return this.#fetchContentInto(scratchPrograms!.options.cas, hashes, { signal: abort.signal })
    }
    const cloneParent = async (): Promise<DomainFoldEngine> => {
      abort.signal.throwIfAborted()
      const live = this.#engines.get(domain)!
      if (scratchPrograms === null) {
        await this.#syncBindings(live, domain, Number.MAX_SAFE_INTEGER)
        return live.clone()
      }
      const clone = live.clone()
      for (const binding of this.#authorityView?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []) {
        if (binding.domain !== domain) continue
        clone.registerProgram(scratchPrograms.forBinding(binding))
        if (clone.getBinding(binding.topic) !== binding.programHash) clone.rebind(binding.topic, binding.programHash, binding.initialState)
      }
      for (const hash of clone.topicPrograms().values()) {
        const binding = this.#modulePrograms?.get(hash, domain)?.binding
        if (scratchPrograms.get(hash, domain) !== undefined) continue
        if (binding === undefined) throw new Error('BRANCH_SCRATCHPAD_UNSUPPORTED_PROGRAM')
        clone.registerProgram(scratchPrograms.forBinding(binding))
      }
      return clone
    }
    let current: DomainFoldEngine | null = await cloneParent()
    const active = (): DomainFoldEngine => {
      if (current === null) throw new Error('BRANCH_CLOSED')
      return current
    }
    const buildFact = (
      parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
      options: { readonly authorTimeMs?: number; readonly assumes?: readonly FactAssumption[] } = {},
    ): { readonly fact: SignedFact; readonly nowMs: number } => {
      if (parts.length === 0) throw new Error('BRANCH_EMPTY')
      const nowMs = options.authorTimeMs ?? this.#now()
      const epoch = spec.label === 'public' ? undefined : (this.getGroupKey(spec.label)?.epoch ?? 1)
      const unsigned: UnsignedFact = {
        v: 1,
        author: this.identity.publicKey,
        authorTime: nowMs,
        target: { kind: 'log', logId: this.logId },
        label: spec.label,
        ...(epoch !== undefined ? { epoch } : {}),
        parts: [
          ...parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: p.input })),
          ...this.#guestCredentialParts(spec),
        ],
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
        ...(options.assumes !== undefined && options.assumes.length > 0 ? { assumes: options.assumes } : {}),
      }
      const content = this.#declarations(unsigned)
      return { fact: signFact(content.length > 0 ? { ...unsigned, content } : unsigned, this.identity.signingSeed), nowMs }
    }
    const snapshotStates = (engine: DomainFoldEngine): Record<string, unknown> => {
      const states: Record<string, unknown> = {}
      for (const t of engine.topics) states[t] = engine.getTopicState(t)
      return states
    }
    const foldOn = async (
      engine: DomainFoldEngine,
      parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
      options?: { readonly authorTimeMs?: number; readonly assumes?: readonly FactAssumption[] },
    ) => {
      const { fact, nowMs } = buildFact(parts, options)
      const base = this.#makeAuthorityOracle(Object.fromEntries(this.#latestForeignCut.entries()))
      const authority: AuthorityOracle = scratchPrograms === null ? base : {
        ...base,
        // Local writes are admitted as guests without granting any ctx.can capability. Existing
        // membership and role checks, path seals and program policy still apply.
        guest: (request, topic, position, timeMs) => base.guest?.(request, topic, position, timeMs) ??
          (engine.getBinding(topic) === undefined ? undefined : { account: base.account?.(this.identity.publicKeyHex, position) ?? null }),
      }
      const scratchpad = scratchPrograms !== null
      if (!scratchpad) this.#suppressPendingAttestations++
      try {
        const { outcomes } = await this.#fold(engine, {
          facts: [fact],
          authorityPosition: Number.MAX_SAFE_INTEGER,
          authority,
          statementTimeMs: nowMs,
          isSettled: false,
        }, undefined, scratchpad ? fetchScratch : undefined)
        return { factId: computeFactId(fact), outcomes }
      } finally {
        if (!scratchpad) this.#suppressPendingAttestations--
      }
    }
    return {
      domain,
      topicState: topic => active().getTopicState(topic),
      query: async (topic, input) => {
        const engine = active()
        const programs = scratchPrograms
        const tried = new Set<string>()
        for (;;) {
          try {
            const value = await this.#queryEngine(engine, topic, input, programs ?? undefined)
            abort.signal.throwIfAborted()
            return value
          } catch (err) {
            if (programs === null || !(err instanceof Error) || !('code' in err) || err.code !== 'MISSING_DEPENDENCY' ||
                !('hash' in err) || typeof err.hash !== 'string' || tried.has(err.hash)) throw err
            tried.add(err.hash)
            if (await fetchScratch([err.hash]) === 0) throw err
          }
        }
      },
      apply: async (parts, options) => {
        const next = active().clone()
        const { factId, outcomes } = await foldOn(next, parts, options)
        const accepted = outcomes.length > 0 && outcomes.every(o => o.status === 'accepted')
        abort.signal.throwIfAborted()
        if (accepted) current = next
        return { factId, accepted, outcomes, topicStates: snapshotStates(active()) }
      },
      simulate: async (parts, options) => {
        const probe = active().clone()
        const { factId, outcomes } = await foldOn(probe, parts, options)
        abort.signal.throwIfAborted()
        return { factId, outcomes, topicStates: snapshotStates(probe) }
      },
      resetToParent: async () => {
        const parent = await cloneParent()
        abort.signal.throwIfAborted()
        current = parent
      },
      exportCas: async (roots: readonly string[], exportOptions: LogBranchExportCasOptions = {}): Promise<readonly LogBranchExportedCasNode[]> => {
        active()
        abort.signal.throwIfAborted()
        if (spec.label !== 'public') throw new Error('BRANCH_EXPORT_PRIVATE_DOMAIN_UNSUPPORTED')
        const cas = scratchPrograms?.options.cas ?? this.#modulePrograms?.options.cas
        if (cas === undefined) throw new Error('SESSION_NO_MODULE_PROGRAMS')
        const maxNodes = exportOptions.maxNodes ?? 4096
        const maxBytes = exportOptions.maxBytes ?? (32 * 1024 * 1024)
        if (!Number.isSafeInteger(maxNodes) || maxNodes < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
          throw new Error('BRANCH_EXPORT_INVALID_BOUNDS')
        }
        const queue: string[] = []
        for (const raw of roots) {
          if (typeof raw !== 'string') throw new Error('BRANCH_EXPORT_INVALID_ROOT')
          const m = /^(?:cas:sha256-)?([0-9a-f]{64})$/iu.exec(raw)
          if (!m) throw new Error('BRANCH_EXPORT_INVALID_ROOT')
          queue.push(m[1]!.toLowerCase())
        }
        const seen = new Set<string>()
        const out: LogBranchExportedCasNode[] = []
        let totalBytes = 0
        while (queue.length > 0) {
          abort.signal.throwIfAborted()
          const hash = queue.shift()!
          if (seen.has(hash)) continue
          seen.add(hash)
          if (seen.size > maxNodes) throw new Error('BRANCH_EXPORT_LIMIT_EXCEEDED')
          let node = await cas.get(hash, 'public')
          if (node === null && scratchPrograms !== null) {
            await fetchScratch([hash])
            abort.signal.throwIfAborted()
            node = await cas.get(hash, 'public')
          }
          if (node === null) throw new Error(`BRANCH_EXPORT_MISSING:${hash}`)
          const raw = await cas.getRaw(hash, 'public')
          if (raw === null) throw new Error(`BRANCH_EXPORT_MISSING:${hash}`)
          totalBytes += raw.byteLength
          if (totalBytes > maxBytes) throw new Error('BRANCH_EXPORT_LIMIT_EXCEEDED')
          out.push({ hash, bytes: new Uint8Array(raw), partition: 'public' })
          for (const link of node.links) {
            if (!seen.has(link)) queue.push(link)
          }
        }
        return out
      },
      close: () => {
        abort.abort(new Error('BRANCH_CLOSED'))
        current = null
        scratchPrograms = null
      },
    }
  }

  /** A topic's `query(state, input, ctx)` against `engine`'s state, through the program the engine binds. */
  async #queryEngine(engine: DomainFoldEngine, topic: string, input: unknown, programs = this.#modulePrograms): Promise<unknown> {
    const hash = engine.getBinding(topic)
    const program = hash === undefined ? undefined : programs?.get(hash, engine.domain)
    if (program === undefined) throw new Error(`SESSION_TOPIC_NOT_QUERYABLE:${topic}`)
    return program.query(engine.getTopicState(topic), input, this.#programReadContext(engine))
  }

  /**
   * What a read hands a topic's program besides its state: the domain's topics, the program each
   * topic runs and the latest grants, the surfaces a write's fold context hands it
   * (`ProgramReadContext`), so nested reads and SQL `chronolog_*` functions answer alike.
   */
  #programReadContext(engine: DomainFoldEngine): { label: string; topics: Record<string, unknown>; topicPrograms: Map<string, string>; authorityGrants: Readonly<Record<string, readonly string[]>> | undefined; foldHeads: DomainFoldHeads } {
    const topics: Record<string, unknown> = {}
    for (const [t, v] of engine.topicStates()) topics[t] = v
    return {
      label: engine.label,
      topics,
      topicPrograms: new Map(engine.topicPrograms()),
      authorityGrants: this.#authorityView?.grants(Number.MAX_SAFE_INTEGER),
      foldHeads: copyFoldHeads(engine.foldHeads()),
    }
  }

  /** The fact id of `topic`'s last accepted write in the local state; `null` while none changed it. */
  topicLastOp(topic: string): string | null {
    const domain = this.domainOfTopic(topic)
    return domain === undefined ? null : (this.#engines.get(domain)?.getTopicLastOp(topic) ?? null)
  }

  /**
   * Synchronize with host:
   *  1. Flush pending offline outbox (with automatic honest-offline-writer rewrap retry on
   *     `EPOCH_ROTATION_REQUIRED`!).
   *  2. Pull sequenced catch-up entries via `pullAfter`, decrypt, and converge local fold state.
   */
  async syncWithHost(): Promise<SessionSyncResult> {
    let first = await this.#syncWithHostOnce()
    // Handed over: follow the log to its new sequencer and sync there
    if (first.rejected.some(r => r.code === 'LOG_HANDED_OVER') && (await this.followSuccessor())) first = await this.#syncWithHostOnce()
    // What the fold ran for others, attested and sent in the same sync
    if (this.#pendingAttestations.size > 0 && (await this.publishAttestations()) > 0) {
      const next = await this.#syncWithHostOnce()
      return { ...next, pulledCount: first.pulledCount + next.pulledCount, pushedCount: first.pushedCount + next.pushedCount, rewrappedCount: first.rewrappedCount + next.rewrappedCount, rejected: [...first.rejected, ...next.rejected] }
    }
    return first
  }

  /**
   * Sign and queue an execution claim for each derivation this device executed while folding and
   * has not claimed yet (`modules.derive.attest`): one claims-only fact per domain. Returns how
   * many claims it queued.
   */
  async publishAttestations(): Promise<number> {
    const mine = bytesToHex(this.identity.publicKey)
    const byDomain = new Map<string, FactPart[]>()
    for (const [key, { domain, answer: a, intentId }] of this.#pendingAttestations) {
      if (this.#derivationUses.has(domain)) continue
      this.#pendingAttestations.delete(key)
      const claimed = this.#derivationClaims?.claims(a.keys.drvHash).some(c => c.signerHex === mine && c.runtime === a.profile && c.readsRoot === a.readsRoot && c.outputRoot === a.outputRoot) ?? false
      if (claimed || !this.#domainSpecs.has(domain)) continue
      let parts = byDomain.get(domain)
      if (parts === undefined) byDomain.set(domain, parts = [])
      parts.push(buildClaimPart({
        kind: 'execution',
        derivationHash: a.keys.drvHash,
        outputRoot: a.outputRoot,
        runtime: a.profile,
        ...(intentId !== undefined ? { intentId } : {}),
        context: { reads: a.readsRoot },
      }))
    }
    let queued = 0
    for (const [domain, parts] of byDomain) {
      const spec = this.#domainSpecs.get(domain)!
      const nowMs = this.#now()
      const currentEpoch = spec.label === 'public' ? undefined : (this.getGroupKey(spec.label)?.epoch ?? 1)
      const credential = this.#guestCredentialParts(spec)
      const allParts = credential.length > 0 ? [...parts, ...credential] : parts
      const target = { kind: 'log' as const, logId: this.logId }
      if (!this.#canIAttest({ author: this.identity.publicKey, parts: allParts, target }, nowMs)) continue
      await this.#commitAuthored(domain, {
        v: 1,
        author: this.identity.publicKey,
        authorTime: nowMs,
        target,
        label: spec.label,
        ...(currentEpoch !== undefined ? { epoch: currentEpoch } : {}),
        parts: allParts,
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
      }, { nowMs, attest: false, ...(currentEpoch !== undefined ? { currentEpoch } : {}) })
      queued += parts.length
    }
    return queued
  }

  /**
   * Move to the service a handover named, when the log's takeover chain (checked from its genesis)
   * moved past the current service and its latest takeover names an endpoint whose service is that
   * sequencer. Needs `resolveService`. Returns whether the session moved.
   */
  async followSuccessor(): Promise<boolean> {
    const current = this.#host
    if (current === null || this.#resolveService === null) return false
    const takeovers = await current.takeoversOf(this.logId)
    const chain = sequencerChainOf(await this.#logGenesis(), takeovers, { nowMs: this.#hostNow() })
    if ((await current.info()).sequencerPublicKeyHex === chain.sequencerHex) return false
    const latest = takeovers[takeovers.length - 1]
    const endpoint = latest?.statement.context?.['successorEndpoint']
    if (typeof endpoint !== 'string' || latest!.statement.context?.['successorKey'] !== chain.sequencerHex) return false
    const next = this.#resolveService(endpoint)
    if ((await next.info()).sequencerPublicKeyHex !== chain.sequencerHex) return false
    this.#host = next
    this.#skewMs = 0
    return true
  }

  async #syncWithHostOnce(): Promise<SessionSyncResult> {
    if (!this.host || !this.#online) {
      return { pulledCount: 0, pushedCount: 0, rewrappedCount: 0, rejected: [] }
    }

    let pushedCount = 0
    let rewrappedCount = 0
    const rejected: Array<{ factId: string; code: string; reason?: string }> = []

    // 1. Flush offline outbox first so offline writes trigger rewrap retry if epoch rotated while offline
    // Each domain's items go in order, a batch (one statement) at a time
    // An item leaves the outbox once it settled or the service refused it for good; anything else
    // (no key yet, a failed request, an error part-way) stays for the next sync, in order
    const taken = this.#pendingOutbox.splice(0)
    const done = new Set<PendingOutboxItem>()
    const byDomain = new Map<string, PendingOutboxItem[]>()
    for (const item of taken) {
      const list = byDomain.get(item.domain) ?? []
      list.push(item)
      byDomain.set(item.domain, list)
    }
    const refuse = (domain: string, item: PendingOutboxItem, code: string, reason?: string) => {
      rejected.push({ factId: item.factId, code, ...(reason !== undefined ? { reason } : {}) })
      if (RETRYABLE_SUBMIT_CODES.has(code)) return
      // Refused for good: the write leaves the outbox and this device's state (no ghost write that
      // only this device sees); its outcome stays readable by fact id
      done.add(item)
      this.#refusedWrites.set(item.factId, { domain, code, ...(reason !== undefined ? { reason } : {}) })
      this.#knownFacts.get(domain)?.delete(item.factId)
      this.#store?.deleteFact(domain, item.factId)
      refusedDomains.add(domain)
    }
    const refusedDomains = new Set<string>()
    let authorityRefreshed = false
    const settle = (domain: string, item: PendingOutboxItem, res: SubmitEntryResult & { ok: true }) => {
      pushedCount += 1
      done.add(item)
      this.#recordSettledCommand(domain, item.fact, res.statement, item.factId, res.entry.position)
    }
    try {
      for (const [domain, items] of byDomain) {
        const spec = this.#domainSpecs.get(domain)!
        try {
          for (let at = 0; at < items.length; ) {
            const chunk: { item: PendingOutboxItem; publicFact?: SignedFact; encryptedEnvelope?: EncryptedFactEnvelope }[] = []
            let bytes = 0
            for (; at < items.length && chunk.length < SUBMIT_BATCH_ENTRIES; at++) {
              const item = items[at]!
              // A batch stays well inside a request body: a large fact goes in a batch of its own
              const size = encodeLogWire(item.fact).length
              if (chunk.length > 0 && bytes + size > LOG_BATCH_BYTES) break
              bytes += size
              if (spec.label === 'public') {
                chunk.push({ item, publicFact: item.fact })
                continue
              }
              // The newest key held that is at least the authored epoch: an offline write made before a
              // rotation this device already knows of goes out under the new key at once
              const newest = this.getGroupKey(spec.label)
              const epoch = Math.max(item.authoredEpoch ?? 1, newest?.epoch ?? 1)
              const key = this.getGroupKey(spec.label, epoch)?.key
              if (!key) {
                rejected.push({ factId: item.factId, code: 'MISSING_GROUP_KEY', reason: `No key for ${spec.label}@${epoch}` })
                continue
              }
              chunk.push({ item, encryptedEnvelope: await this.#wrapFactForEpoch(item, spec.label, epoch, key) })
            }
            if (chunk.length === 0) continue
            await this.#publishDeclaredContent(chunk.map(c => c.item.fact))
            const results = await this.host.submitEntries(this.logId, {
              domain,
              items: chunk.map(c => (c.publicFact !== undefined ? { publicFact: c.publicFact } : { encryptedEnvelope: c.encryptedEnvelope! })),
            })
            // Items the service wants under a newer epoch: open that key once, rewrap the SAME signed
            // facts and send them again as one batch
            const rewrap = new Map<number, PendingOutboxItem[]>()
            for (const [i, res] of results.entries()) {
              const item = chunk[i]!.item
              if (res.ok) {
                settle(domain, item, res)
              } else if (res.code === 'EPOCH_ROTATION_REQUIRED' && spec.label !== 'public') {
                const list = rewrap.get(res.minWriteEpoch) ?? []
                list.push(item)
                rewrap.set(res.minWriteEpoch, list)
              } else {
                refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
              }
            }
            for (const [epoch, list] of rewrap) {
              const newKey = await this.#obtainGroupKey(spec.label, epoch)
              if (newKey === null) {
                // Only a principal the log no longer lets write has lost these writes; anyone else
                // waits for a member to seal the new key to it. Decide on the log's current authority
                // (the push runs before this sync's authority pull)
                if (!authorityRefreshed) {
                  authorityRefreshed = true
                  await this.#pullAuthority()
                }
                if (this.#authorityView !== null && !this.#authorityAllowsMe('write')) {
                  for (const item of list) refuse(domain, item, 'MEMBER_REMOVED_NO_KEY', `No key for epoch ${epoch}`)
                } else {
                  for (const item of list) rejected.push({ factId: item.factId, code: 'AWAITING_GROUP_KEY', reason: `${spec.label}@${epoch}` })
                }
                continue
              }
              const envelopes: EncryptedFactEnvelope[] = []
              for (const item of list) envelopes.push(await this.#wrapFactForEpoch(item, spec.label, epoch, newKey))
              const retried = await this.host.submitEntries(this.logId, { domain, items: envelopes.map(e => ({ encryptedEnvelope: e })) })
              for (const [i, res] of retried.entries()) {
                const item = list[i]!
                if (res.ok) {
                  settle(domain, item, res)
                  rewrappedCount += 1
                  this.#rewrappedTotal += 1
                } else {
                  refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
                }
              }
            }
          }
        } catch (err) {
          // A failed request leaves this domain's remaining items queued, in order; other domains
          // and the pull below still run (a write that cannot go out never stops reading)
          rejected.push({ factId: `domain:${domain}`, code: submitErrorCode(err), reason: errorMessage(err) })
        }
      }
    } finally {
      this.#pendingOutbox.unshift(...taken.filter(item => !done.has(item)))
      for (const item of done) this.#store?.deleteOutbox(item.factId)
    }
    for (const domain of refusedDomains) await this.#rebuildDomainEngine(domain)

    // 2. The authority first (commands fold under the authority heights they link), then every domain
    await this.#pullAuthority()
    if (this.#divergence.has(AUTHORITY_DOMAIN)) rejected.push(this.#divergedRejection(AUTHORITY_DOMAIN))
    let pulledCount = 0
    // Domains folded again in this pass: an interrupted fold that was not is tried again below
    const refolded = new Set<string>(refusedDomains)
    for (const [dName] of this.#domainSpecs.entries()) {
      let domainTouched = false
      try {
        // Page through what the domain gained since the cursor, along its verified statement chain
        let retried = false
        for (;;) {
          if (this.#divergence.has(dName)) {
            rejected.push(this.#divergedRejection(dName))
            break
          }
          const cursor = this.#cursors.get(dName) ?? 0
          const tipBefore = this.#chainTips.get(dName)?.hash
          // A public domain's pull is unsigned, so caches in front of the service may answer it
          const pulled = await this.#withHostClock(() => this.host!.pullAfter(this.logId, dName, cursor,
            this.#domainSpecs.get(dName)?.label === 'public' ? undefined : { reader: this.#request('pull', this.logId, { domain: dName }) }))
          // The service no longer keeps history this device has not read yet (`history_retention`):
          // the domain starts again from a newer checkpoint (`installCheckpoints` with `rebase`)
          const pruned = pulled.entries.find(e => e.position > cursor && e.publicFact === undefined && e.encryptedEnvelope === undefined
            && this.#authorityView?.withdrawn(e.factId, Number.MAX_SAFE_INTEGER) !== true)
          if (pruned !== undefined) {
            this.#prunedBehind.add(dName)
            rejected.push({ factId: `domain:${dName}`, code: 'HISTORY_PRUNED', reason: `${dName}: the service dropped history from position ${pruned.position}; start again from a checkpoint` })
            break
          }
          const walk = await this.#walkChain(dName, cursor, pulled.entries, pulled.statements, pulled.takeovers, true)
          const page = await this.#ingestChainedPage(dName, cursor, pulled.entries, walk)
          pulledCount += page.newCount
          if (page.touched) domainTouched = true
          if (page.lockedAt === undefined) this.#locked.delete(dName)
          // Stop before the first fact this device cannot read yet: it is pulled again once its key arrives
          if (page.lockedAt !== undefined) break
          if (walk.stop !== null) {
            if (walk.stop.kind === 'diverged') continue
            // A gap (left-out statements or entries, a garbled answer): pull again from the last
            // verified position; only a gap that persists is reported, and the cursor stays put
            const progressed = page.reached > cursor || this.#chainTips.get(dName)?.hash !== tipBefore
            if (!progressed && retried) {
              rejected.push({ factId: `domain:${dName}`, code: walk.stop.kind === 'gap' ? 'PULL_GAP' : 'PULL_STATEMENT_INVALID', reason: `${dName}: ${walk.stop.reason}` })
              break
            }
            retried = !progressed
            continue
          }
          if (pulled.more !== true || page.reached === cursor) {
            if (pulled.more !== true) await this.#linkEmptyTail(dName, pulled.tipHeight, pulled.takeovers)
            break
          }
        }
      } catch (err) {
        if (err instanceof Error && (err.message.startsWith('PULL_UNAUTHORIZED') || err.message.startsWith('PULL_STATEMENT_INVALID'))) {
          rejected.push({ factId: `domain:${dName}`, code: err.message.split(':')[0]!, reason: err.message })
        } else {
          throw err
        }
      } finally {
        if (domainTouched) {
          await this.#rebuildDomainEngine(dName)
          refolded.add(dName)
        }
      }
    }

    // A domain statement may link an authority height settled after the authority was pulled above
    // (a write after a quiet spell settles a fresh one): pull it, so those commands fold settled now
    const authorityHeight = this.#authorityReached()
    const waiting = [...this.#chainTips].filter(([d, t]) => d !== AUTHORITY_DOMAIN && t.statement.links.authorityHeight > authorityHeight).map(([d]) => d)
    if (waiting.length > 0 && !this.#divergence.has(AUTHORITY_DOMAIN)) {
      await this.#pullAuthority()
      for (const d of waiting) {
        await this.#rebuildDomainEngine(d)
        refolded.add(d)
      }
    }

    // A fold stopped before a fact on a fault of this device goes on once the fault is gone (the
    // content became fetchable, the sandbox recovered): every sync tries it again
    for (const d of [...this.#interrupted.keys()]) if (!refolded.has(d)) await this.#rebuildDomainEngine(d)

    await this.#store?.flush()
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

  /**
   * Put the content facts declare (`declaredContent`) on the log before they go out, when
   * this device holds it: the service refuses a fact whose declared content it lacks
   * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
   */
  async #publishDeclaredContent(facts: readonly SignedFact[]): Promise<void> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) return
    const roots = new Set<string>()
    for (const fact of facts) {
      for (const root of declaredContent(fact)) {
        if (!this.#hostHolds.has(root)) roots.add(root)
      }
    }
    for (const root of roots) {
      if (!(await cas.ensureLoaded(root, 'public'))) continue
      try {
        await this.publishContent([root])
      } catch {
        // Not all of it here, or not this device's to put: the service decides on the fact
      }
    }
  }

  /**
   * What a write declares (`UnsignedFact.content`) beyond its parts: `extra`, and for a sealed
   * write the private content references its parts carry (`sealedPartContent`: encrypted manifest
   * roots, which the service stores and cannot read from the sealed parts). A sealed write never
   * declares a `cas:` reference by itself, since it may name plaintext: name one in `extra`.
   */
  #declarations(fact: Pick<UnsignedFact, 'label' | 'parts'>, extra: readonly string[] = []): readonly string[] {
    const ids = new Set(extra)
    if (fact.label !== 'public') for (const id of sealedPartContent(fact.parts)) ids.add(id)
    if (ids.size > MAX_FACT_CONTENT) throw new Error(`FACT_CONTENT_TOO_LARGE:${ids.size}>${MAX_FACT_CONTENT} (declare at most MAX_FACT_CONTENT content ids)`)
    return [...ids].sort()
  }

  /**
   * Content this session put on the host (`publishContent`), closed under links: a node in it has
   * its whole subgraph in it. Later publications send only what lies outside it.
   */
  readonly #hostHolds = new Set<string>()

  /** Why the service refused this device's write `factId` for good, if it did. */
  refusalOf(factId: string): { readonly domain: string; readonly code: string; readonly reason?: string } | undefined {
    return this.#refusedWrites.get(factId)
  }

  readonly #refusedWrites = new Map<string, { readonly domain: string; readonly code: string; readonly reason?: string }>()

  /** Settled entries this session skipped because they could not be read, newest last (bounded). */
  invalidEntries(): readonly InvalidLogEntry[] {
    return this.#invalidEntries.slice()
  }

  #noteInvalidEntry(domain: string, entry: StoredLogEntry, reason: string): void {
    this.#invalidEntries.push({ domain, position: entry.position, statementHeight: entry.statementHeight, reason })
    if (this.#invalidEntries.length > MAX_INVALID_ENTRY_DIAGNOSTICS) this.#invalidEntries.shift()
  }

  async #ingestStoredEntry(
    domain: string,
    entry: StoredLogEntry,
    statement?: DomainSettlementStatement,
    deferRebuild = false,
  ): Promise<'new' | 'known' | 'locked' | 'invalid' | 'withdrawn'> {
    const known = this.#knownFacts.get(domain)!
    let fact: SignedFact | null = null
    if (entry.publicFact === undefined && entry.encryptedEnvelope === undefined) {
      // A withdrawn fact's entry, its body dropped: nothing to fold. A body missing otherwise is the service's fault
      if (this.#authorityView?.withdrawn(entry.factId, Number.MAX_SAFE_INTEGER) === true) return 'withdrawn'
      this.#noteInvalidEntry(domain, entry, 'ENTRY_BODY_MISSING: the log did not withdraw this fact')
      return 'invalid'
    }
    if (entry.publicFact !== undefined) {
      if (!targetMatchesLog(entry.publicFact.target, this.#genesis ?? { logId: this.logId }) || !verifySignedFact(entry.publicFact)) return 'invalid'
      fact = entry.publicFact
    } else if (entry.encryptedEnvelope !== undefined) {
      const env = entry.encryptedEnvelope
      if (!targetMatchesLog(env.target, this.#genesis ?? { logId: this.logId })) return 'invalid'
      const key = await this.#obtainGroupKey(env.label, env.epoch)
      // No key for it yet: the caller keeps its place and reads it again once a key arrives
      if (key === null) return 'locked'
      try {
        fact = await decryptFactFromGroup(env, key)
      } catch (err) {
        // Holding the epoch key and still failing means the entry itself is bad (junk ciphertext, a
        // forged inner fact): skip it, so one writer cannot stop every reader at this position
        this.#noteInvalidEntry(domain, entry, errorMessage(err))
        return 'invalid'
      }
    }
    if (!fact) return 'invalid'
    // Always the id this device computes: a host-supplied id could overwrite another known fact
    const factId = computeFactId(fact)
    const isNew = !known.has(factId)
    known.set(factId, fact)
    this.#ingestClaims(fact, statement?.time)
    if (isNew) this.#store?.putFact(domain, factId, fact)
    if (statement !== undefined) {
      this.#recordSettledCommand(domain, fact, statement, factId, entry.position)
    }
    if (!deferRebuild) {
      await this.#rebuildDomainEngine(domain)
    }
    return isNew ? 'new' : 'known'
  }

  #recordSettledCommand(
    domain: string,
    fact: SignedFact,
    statement: DomainSettlementStatement,
    knownFactId?: string,
    position?: number,
  ): void {
    const history = this.#settledHistory.get(domain)!
    const idSet = this.#settledFactIds.get(domain)!
    const factId = knownFactId ?? computeFactId(fact)
    if (idSet.has(factId)) return
    idSet.add(factId)
    this.#store?.putSettlement(domain, factId, {
      height: statement.height,
      position: position ?? statement.to,
      statementTimeMs: statement.time,
      links: statement.links,
    })
    // A fact the domain's checkpoint already holds the effect of: settled, never folded again
    const cp = this.#checkpointBases.get(domain)
    if (cp !== undefined && statement.height <= cp.height) return
    // A statement settles a batch: within it, entries go in position order. A record arriving out
    // of order is inserted in place; only one landing before what the settled engine already folded
    // makes it fold again from the start
    const at = position ?? statement.to
    const rec = { height: statement.height, position: at, factId, fact, statementTimeMs: statement.time, links: statement.links }
    const before = (r: SettledCommandRecord) => r.height < rec.height || (r.height === rec.height && r.position < at)
    let lo = history.length
    if (lo > 0 && !before(history[lo - 1]!)) {
      lo = 0
      let hi = history.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (before(history[mid]!)) lo = mid + 1
        else hi = mid
      }
    }
    const live = this.#liveFold.get(domain)
    if (live !== undefined && live.settled === history && lo < live.settledCount) {
      // The live fold (and snapshots of it) hold this array: they keep the order they folded
      const copy = history.slice()
      copy.splice(lo, 0, rec)
      this.#settledHistory.set(domain, copy)
    } else {
      history.splice(lo, 0, rec)
    }
    const base = this.#settledEngines.get(domain)
    if (base !== undefined && lo < base.applied) this.#settledEngines.delete(domain)
  }

  /**
   * The engine a domain's settled fold starts from: its checkpoint's state when it booted from
   * one (with the programs its bindings name), else the genesis bindings.
   */
  async #baseEngine(domain: string): Promise<DomainFoldEngine> {
    const engine = this.#freshEngine(domain)
    const cp = this.#checkpointBases.get(domain)
    if (cp === undefined) return engine
    if (this.#authorityView !== null && this.#modulePrograms !== null) {
      for (const b of this.#authorityView.bindings(cp.authorityHeight).values()) {
        if (b.domain !== domain) continue
        const program = await this.#programFor(b)
        if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      }
    }
    engine.importState(cp.state)
    return engine
  }

  /** An engine with the domain's programs and initial bindings, nothing applied. */
  #freshEngine(domain: string): DomainFoldEngine {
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
    return engine
  }

  /**
   * The domain's state: its settled commands in order, then its provisional facts. The settled
   * prefix is kept and only extended (from scratch only when a record lands before its end, or the
   * authority checker changed); provisional facts go on a copy of it.
   */
  /**
   * Run `fn` alone among this domain's engine changes. A rebuild reads how far the settled engine
   * got, awaits, then records how far it got: two at once (a sibling tab's notice during a host
   * sync) would both apply the same settled facts, and an author applying to an engine a rebuild is
   * about to replace would vanish from view.
   */
  #withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.#domainLocks.get(domain) ?? Promise.resolve()
    const run = prev.then(fn, fn)
    const settledRun = run.then(() => undefined, () => undefined)
    this.#domainLocks.set(domain, settledRun)
    void settledRun.then(() => {
      if (this.#domainLocks.get(domain) === settledRun) this.#domainLocks.delete(domain)
    })
    return run
  }

  readonly #domainLocks = new Map<string, Promise<void>>()

  #rebuildDomainEngine(domain: string): Promise<void> {
    return this.#withDomainLock(domain, () => this.#rebuildDomainEngineNow(domain))
  }

  async #rebuildDomainEngineNow(domain: string): Promise<void> {
    let base = this.#settledEngines.get(domain)
    if (base === undefined) {
      base = { engine: await this.#baseEngine(domain), applied: 0 }
      this.#settledEngines.set(domain, base)
    }
    const settled = this.#settledHistory.get(domain) ?? []
    const settledIds = this.#settledFactIds.get(domain) ?? new Set<string>()
    // Content fetched for in this pass (asked for once, whichever fold needs it)
    const tried = new Set<string>()
    // Where the fold stopped on a fault of this device: the settled fold goes no further than the
    // fact before it, and stays there until a later pass gets past it
    let interruption: FoldInterruptedError | null = null
    let applied = base.applied
    for (let i = base.applied; i < settled.length; i++) {
      const rec = settled[i]!
      // A command folds under the authority its statement links: wait for the authority to get there
      if (this.#authorityView !== null && rec.links.authorityHeight > this.#authorityReached()) break
      await this.#syncBindings(base.engine, domain, rec.links.authorityHeight)
      // Replay each settled command strictly against its exact committed `links.foreignImports` cut!
      try {
        await this.#fold(base.engine, {
          facts: [rec.fact],
          authorityPosition: rec.links.authorityHeight,
          authority: this.#makeAuthorityOracle(rec.links.foreignImports),
          statementTimeMs: rec.statementTimeMs,
          isSettled: true,
          height: rec.height,
        }, tried)
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        interruption = err
        break
      }
      applied = i + 1
    }
    base.applied = applied
    const engine = base.engine.clone()
    await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)

    // Apply any remaining provisional (unsequenced / P2P) facts in canonical authored order
    const known = this.#knownFacts.get(domain)!
    const provisional: SignedFact[] = []
    for (const [id, f] of known.entries()) {
      if (!settledIds.has(id)) provisional.push(f)
    }
    // Settled commands still waiting for their authority height go on as provisional
    for (let i = applied; i < settled.length; i++) provisional.push(settled[i]!.fact)
    if (provisional.length > 0) {
      provisional.sort(compareFactOrder)
      const latestForeign = Object.fromEntries(this.#latestForeignCut.entries())
      try {
        await this.#fold(engine, {
          facts: provisional,
          authorityPosition: Number.MAX_SAFE_INTEGER,
          authority: this.#makeAuthorityOracle(latestForeign),
          statementTimeMs: provisional[provisional.length - 1]!.authorTime ?? 0,
          isSettled: false,
        }, tried)
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        // The facts after it wait with it (no outcome), in the order they fold in
        interruption ??= err
      }
    }
    this.#setInterruption(domain, interruption)
    this.#engines.set(domain, engine)
    this.#liveFold.set(domain, { settled, settledCount: applied, provisional })
    this.#notifyChange([domain])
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

  async ingestPeerFacts(domain: string, facts: readonly SignedFact[]): Promise<number> {
    const known = this.#knownFacts.get(domain)
    if (!known) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    let added = 0
    for (const f of facts) {
      if (!verifySignedFact(f)) continue
      const id = computeFactId(f)
      if (!known.has(id)) {
        known.set(id, f)
        this.#ingestClaims(f)
        this.#store?.putFact(domain, id, f)
        added += 1
      }
    }
    if (added > 0) await this.#rebuildDomainEngine(domain)
    return added
  }

  /**
   * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
   * facts, group keys and settlements. Their outbox stays theirs to send. Returns the domains that
   * changed, and notifies change listeners about them.
   */
  async syncFromStore(): Promise<readonly string[]> {
    const loaded = await this.#store?.load()
    if (loaded === undefined || loaded === null) return []
    for (const k of loaded.groupKeys) {
      const byEpoch = this.#groupKeys.get(k.group)
      if (byEpoch?.has(k.epoch) === true) continue
      // With its seed, or the write-back would drop the seed the sibling stored
      this.setGroupKey(k.group, k.epoch, k.key, k.pseudonymSeed)
    }
    const changed: string[] = []
    this.#changeSource = 'store'
    try {
    for (const [domain, facts] of loaded.facts) {
      const known = this.#knownFacts.get(domain)
      if (known === undefined) continue
      const settled = loaded.settlements.get(domain)
      let added = 0
      for (const [id, f] of facts) {
        if (known.has(id) || !verifySignedFact(f)) continue
        known.set(id, f)
        this.#ingestClaims(f, settled?.get(id)?.statementTimeMs)
        added += 1
      }
      if (added > 0) {
        await this.#rebuildDomainEngine(domain)
        changed.push(domain)
      }
    }
    if (changed.length > 0) this.#notifyChange(changed)
    } finally {
      this.#changeSource = 'local'
    }
    return changed
  }

  /** Multi-round content-intrinsic Negentropy reconciliation directly between two peers (§11.1). */
  async reconcileWithPeer(
    peer: LogSession,
    domain: string,
  ): Promise<{ readonly rounds: number; readonly sentToPeer: number; readonly receivedFromPeer: number; readonly complete: boolean }> {
    const localRec = new NegentropyReconciler(this.exportNegentropyItems(domain))
    const peerRec = new NegentropyReconciler(peer.exportNegentropyItems(domain))

    const localNeeds = new Set<string>()
    const peerNeeds = new Set<string>()
    let msg: NegentropyMessage | null = localRec.initiate()
    let rounds = 0
    let turn: 'peer' | 'local' = 'peer'

    while (msg !== null && rounds < MAX_NEGENTROPY_ROUNDS) {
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
    const sentToPeer = await peer.ingestPeerFacts(domain, toSend)
    const receivedFromPeer = await this.ingestPeerFacts(domain, toReceive)
    // Past the round limit what was found so far is exchanged, and `complete: false` says another
    // reconciliation finds the rest
    return { rounds, sentToPeer, receivedFromPeer, complete: msg === null }
  }

  /** Reconcile unsequenced set with `LogService.reconcileUnsequenced` using content-intrinsic keys. */
  async reconcileWithHost(
    domain: string,
  ): Promise<{ readonly rounds: number; readonly downloaded: number; readonly hostMissingIds: readonly string[]; readonly complete: boolean }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const localRec = new NegentropyReconciler(this.exportNegentropyItems(domain))
    let msg: NegentropyMessage | null = localRec.initiate()
    const needFromHost = new Set<string>()
    const hostNeeds = new Set<string>()
    let rounds = 0

    while (msg !== null && rounds < MAX_NEGENTROPY_ROUNDS) {
      rounds += 1
      const sent = msg
      const hostRes = await this.#withHostClock(() => this.host!.reconcileUnsequenced(this.logId, domain, sent, {
        reader: this.#request('pull', this.logId, { domain }),
      }))
      for (const id of hostRes.haveIds) needFromHost.add(id)
      for (const id of hostRes.needIds) hostNeeds.add(id)
      if (hostRes.nextMessage === null) {
        msg = null
        break
      }
      const localRes = localRec.reconcile(hostRes.nextMessage)
      for (const id of localRes.needIds) needFromHost.add(id)
      for (const id of localRes.haveIds) hostNeeds.add(id)
      msg = localRes.nextMessage
    }

    const missingEntries =
      needFromHost.size === 0
        ? []
        : await this.#withHostClock(() => this.host!.getEntriesByFactIds(this.logId, domain, [...needFromHost], {
            reader: this.#request('pull', this.logId, { domain }),
          }))
    let downloaded = 0
    for (const entry of missingEntries) {
      if ((await this.#ingestStoredEntry(domain, entry, undefined, true)) === 'new') downloaded += 1
    }
    if (downloaded > 0) {
      await this.#rebuildDomainEngine(domain)
    }
    return { rounds, downloaded, hostMissingIds: [...hostNeeds], complete: msg === null }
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
      await this.#withHostClock(() => this.host!.updateSubscriptionTags(
        this.#request('update_subscription', this.logId, { subscriptionId: existing.subscriptionId, opaqueTags }),
      ))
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
    const sub = await this.#withHostClock(() => this.host!.registerSubscription(
      this.#request('subscribe', this.logId, {
        group: params.group,
        opaqueTags,
        ...(params.layer1Wakeups !== undefined ? { layer1Wakeups: params.layer1Wakeups } : {}),
      }),
    ))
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
  /** The domains a notice of `group` can name a fact in: those holding that label (`preferred` first). */
  #noticeDomains(group: string, preferred?: string): string[] {
    const out: string[] = []
    if (preferred !== undefined && this.#domainSpecs.get(preferred)?.label === group) out.push(preferred)
    for (const [name, spec] of this.#domainSpecs) if (spec.label === group && name !== preferred) out.push(name)
    if (out.length === 0 && preferred !== undefined && this.#domainSpecs.has(preferred)) out.push(preferred)
    return out
  }

  async pollAndVerifyNotices(options?: { readonly domain?: string; readonly confirmExisting?: boolean }): Promise<ProcessedNoticeReport> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const host = this.host
    // Read without draining: each notice is acknowledged once processed, so one that fails (or a
    // poll that stops part-way) comes again instead of being lost
    const notices = await this.#withHostClock(() => this.host!.deliverNotices(this.#request('deliver_notices', this.logId, { consume: false })))

    let epochRotationsHandled = 0
    const acceptedNotices: Array<{ factHash: string; viewHash: string; matchedTags: readonly string[] }> = []
    const flaggedBadNotices: Array<{ factHash: string; senderHex: string; viewHash: string }> = []
    const layer1Positions: number[] = []
    const failedNotices: Array<{ id: string | null; reason: string }> = []
    const processed: string[] = []

    for (const notice of notices) {
      try {
        await (async () => {
          if (notice.layer === 1) {
            if (notice.kind === 'epoch_rotation' && notice.newEpoch !== undefined) {
              // Wake up, sync new epoch key, and re-register opaque tags for the new epoch!
              const newKey = await this.#obtainGroupKey(notice.group, notice.newEpoch)
              if (newKey !== null) {
                const subMeta = this.#subscriptionsByGroup.get(notice.group)
                if (subMeta && this.trustAxes.metadata !== 'hardened') {
                  const notifyKey = deriveNotifyKey(newKey, notice.group, notice.newEpoch)
                  const refreshedTags = subMeta.selectors.map(s => computeOpaqueNoticeTag(notifyKey, s))
                  await this.#withHostClock(() => this.host!.updateSubscriptionTags(
                    this.#request('update_subscription', this.logId, {
                      subscriptionId: subMeta.subscriptionId,
                      opaqueTags: refreshedTags,
                    }),
                  ))
                }
                epochRotationsHandled += 1
              }
            } else {
              layer1Positions.push(notice.position)
            }
            return
          }

          // Layer-2 opaque_tag verification against pinned `notice.viewHash`, in the domain of the
          // notice's group (`options.domain` first, when it holds that group)
          let entry: StoredLogEntry | undefined
          for (const domain of this.#noticeDomains(notice.group, options?.domain)) {
            const entries = await this.#withHostClock(() => this.host!.getEntriesByFactIds(this.logId, domain, [notice.factHash], {
              reader: this.#request('pull', this.logId, { domain }),
            }))
            entry = entries.find(e => e.factId === notice.factHash && entryFactId(e) === notice.factHash)
            if (entry !== undefined) break
          }
          if (!entry) return

          let fact: SignedFact | null = null
          let header: OuterNoticeHeader | undefined
          if (entry.encryptedEnvelope !== undefined) {
            header = entry.encryptedEnvelope.outerNoticeHeader
            const key = await this.#obtainGroupKey(notice.group, notice.epoch)
            if (key !== null) {
              try {
                fact = await decryptFactFromGroup(entry.encryptedEnvelope, key)
              } catch {
                // A notice pointing at an unreadable entry is skipped, not fatal to the rest of the batch
                fact = null
              }
            }
          } else if (entry.publicFact !== undefined) {
            fact = entry.publicFact
            header = entry.publicFact.outerNoticeHeader
          }

          if (!fact || !header) return
          const pinnedView = this.#notificationViews.get(header.viewHash)
          const keyInfo = this.getGroupKey(notice.group, header.epoch)
          if (!pinnedView || !keyInfo) return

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
              await confirmBadNotice(host, this.logId, {
                group: notice.group,
                senderHex: notice.senderHex,
                factHash: notice.factHash,
                confirmer: this.identity,
              })
            } else {
              await reportBadNotice(host, this.logId, {
                group: notice.group,
                senderHex: notice.senderHex,
                factHash: notice.factHash,
                reporter: this.identity,
                viewHash: header.viewHash,
              })
            }
          }
        })()
        if (notice.id !== undefined) processed.push(notice.id)
      } catch (err) {
        failedNotices.push({ id: notice.id ?? null, reason: errorMessage(err) })
      }
    }
    if (processed.length > 0) {
      await this.#withHostClock(() => this.host!.ackNotices(this.#request('deliver_notices', this.logId, { ids: processed })))
    }

    return {
      epochRotationsHandled,
      acceptedNotices,
      flaggedBadNotices,
      layer1Positions,
      failedNotices,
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

    // Only this export's wakeups, read without draining: notices of the source log for other
    // aliases or groups stay queued for whoever processes them, and these are acknowledged only
    // once the import is activated (a failure leaves them to come again)
    const group = `export:${sub.viewName}`
    const wakeups = (await sub.sourceHost.deliverNotices(this.#request('deliver_notices', sub.sourceLogId, { consume: false })))
      .filter(n => n.layer === 1 && n.group === group && n.logId === sub.sourceLogId)
    const latestPos = wakeups.length > 0 ? Math.max(...wakeups.map(n => n.position)) : undefined

    const bundle = await sub.sourceHost.proveExportedViewLookup(
      sub.sourceLogId,
      sub.viewName,
      lookupKey,
      latestPos,
    )

    const parsedClaims = extractClaimAssertions(bundle.claim)
    if (parsedClaims.length === 0) {
      throw new Error('FOREIGN_IMPORT_CLAIM_SIGNATURE_INVALID')
    }
    if (sub.trustedClaimers && !sub.trustedClaimers.has(parsedClaims[0]!.signerHex)) {
      throw new Error('FOREIGN_IMPORT_UNTRUSTED_CLAIMER')
    }
    // The cut must be one the source's sequencer of its epoch signed (following any takeovers from
    // the genesis sequencer); the proof is then checked against its root
    let chain: SequencerChain
    try {
      chain = sequencerChainOf(sub.sourceGenesis, bundle.takeovers ?? [], { nowMs: this.#now() })
    } catch (err) {
      throw new Error(`FOREIGN_IMPORT_CUT_INVALID:${String(err)}`, { cause: err })
    }
    const cut = verifyImportCut({
      sourceLogId: sub.sourceLogId,
      viewName: sub.viewName,
      chain,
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

    // An import a delegation gives roles through moves only with what changed in its grants
    const held = this.authority?.latest().registers.imports.get(localAlias)
    const facts = held?.grants !== undefined
      ? (await readDelegationImport(sub.sourceHost, { sourceLogId: sub.sourceLogId, viewName: sub.viewName, atHeight: bundle.height, held })).facts
      : [undefined]
    let targetStmt: DomainSettlementStatement | undefined
    for (const grants of facts) {
      targetStmt = await activateForeignImport(this.host, this.logId, {
        activator: this.identity,
        alias: localAlias,
        sourceLogId: sub.sourceLogId,
        viewName: sub.viewName,
        sourceGenesis: sub.sourceGenesis,
        statement: bundle.statement,
        takeovers: bundle.takeovers ?? [],
        ...(grants !== undefined ? { grants } : {}),
      })
    }
    const acked = wakeups.flatMap(n => (n.id !== undefined && n.position <= bundle.height ? [n.id] : []))
    if (acked.length > 0) await sub.sourceHost.ackNotices(this.#request('deliver_notices', sub.sourceLogId, { ids: acked }))

    return {
      localAlias,
      sourceHeight: bundle.height,
      sourceViewRoot: bundle.viewRoot,
      keyIncluded,
      targetAuthorityHeight: targetStmt!.height,
      targetStatementHash: computeStatementHash(targetStmt!),
    }
  }

  /**
   * Publish this log's delegation view (`chronolog-delegation-view/v1`, needs `bind`): the accounts
   * and device keys that hold roles on logs delegating to it (`delegate`). Each publication is a new
   * cut: `grants`, the full set, replaces the last one; or `{ set, removed }` changes the latest one
   * (O(changed) for the service, and for the logs that follow it).
   */
  async publishDelegationView(
    grants: readonly DelegationGrant[] | Pick<DelegationViewChanges, 'set' | 'removed'>,
    options: { readonly viewName?: string; readonly domain?: string } = {},
  ): Promise<PublishedExportView> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const domain = options.domain ?? [...this.#domainSpecs.values()].find(d => d.isDefaultDomain)?.domain ?? [...this.#domainSpecs.keys()][0]
    if (domain === undefined) throw new Error('DELEGATION_VIEW_NO_DOMAIN')
    const viewName = options.viewName ?? DEFAULT_DELEGATION_VIEW
    const body = isGrantList(grants)
      ? { domain, viewName, entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }
      : { domain, viewName, changes: { set: delegationViewEntries(grants.set), removed: [...grants.removed] }, keyMode: 'order-keyed' as const }
    return this.#withHostClock(() => this.host!.publishExportedView(this.logId, this.#request('publish_export', this.logId, body)))
  }

  /**
   * Import view `viewName` of `sourceLogId` (served by `sourceHost`) under `alias`, or move a declared
   * import to the source's latest cut (or `atHeight`). A new alias is declared (needs `bind`, the
   * source genesis checked against its id); a declared one is relayed (needs `read`). A delegation
   * view brings what changed in its grants since the cut held (`readDelegationImport`, in as many
   * facts as that takes), so a delegation (`delegate`) can give roles from it.
   */
  async importExportedView(params: {
    readonly sourceHost: LogServiceApi
    readonly alias: string
    readonly sourceLogId?: string
    readonly viewName?: string
    readonly atHeight?: number
  }): Promise<{ readonly height: number; readonly statementHash: string; readonly grants: number | null }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const registers = this.authority?.latest().registers
    const declared = registers?.imports.get(params.alias)
    const sourceLogId = params.sourceLogId ?? declared?.sourceLogId
    const viewName = params.viewName ?? declared?.viewName
    if (sourceLogId === undefined || viewName === undefined) throw new Error(`IMPORT_UNKNOWN:${params.alias} is not declared: name its source log and view`)
    const relay = declared !== undefined && declared.sourceLogId === sourceLogId && declared.viewName === viewName
    let delegation: Awaited<ReturnType<typeof readDelegationImport>> | null = null
    try {
      delegation = await readDelegationImport(params.sourceHost, {
        sourceLogId, viewName,
        ...(params.atHeight !== undefined ? { atHeight: params.atHeight } : {}),
        ...(relay ? { held: declared } : {}),
      })
    } catch (err) {
      // Not a delegation view: imported as an ordinary one, unless a delegation gives roles through it
      if (registers?.delegations.has(params.alias) === true || !/DELEGATION_VIEW_INVALID|AUTHORITY_MALFORMED/u.test(String(err))) throw err
    }
    const cut = delegation?.cut ?? (await params.sourceHost.readExportedView(sourceLogId, viewName, { ...(params.atHeight !== undefined ? { atHeight: params.atHeight } : {}), limit: 1 }))
    let sourceGenesis: DomainLogGenesis | undefined
    if (!relay) {
      sourceGenesis = await params.sourceHost.genesisOf(sourceLogId)
      if (sourceGenesis.logId !== sourceLogId || computeGenesisLogId(sourceGenesis) !== sourceLogId) throw new Error('FOREIGN_SOURCE_GENESIS_MISMATCH')
    }
    // A large change spans several facts: the first declares the import, the last completes the cut
    for (const [i, grants] of (delegation?.facts ?? [undefined]).entries()) {
      const res = await this.submitAuthority([{
        relation: 'import',
        alias: params.alias,
        sourceLogId,
        viewName,
        ...(sourceGenesis !== undefined && i === 0 ? { sourceGenesis: sourceGenesis as unknown as SourceGenesis } : {}),
        statement: cut.statement,
        ...(cut.takeovers.length > 0 ? { takeovers: cut.takeovers } : {}),
        ...(grants !== undefined ? { grants } : {}),
      }])
      if (!res.ok) throw Object.assign(new Error(`${res.code}: ${res.reason}`), { code: res.code })
    }
    const grants = delegation === null ? null : this.authority?.latest().registers.imports.get(params.alias)?.grants?.size ?? null
    return { height: cut.height, statementHash: cut.statementHash, grants }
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
  async replaySettledPrefix(
    domain: string,
    maxHeight?: number,
  ): Promise<{
    readonly outcomes: readonly CommandOutcomeRecord[]
    readonly stateRoot: string
    readonly topicStates: Readonly<Record<string, unknown>>
  }> {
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
      if (this.#authorityView !== null && rec.links.authorityHeight > this.#authorityReached()) break
      await this.#syncBindings(engine, domain, rec.links.authorityHeight)
      const { outcomes } = await this.#fold(engine, {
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
    for (const t of engine.topics) {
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
    const settledPrefix = await this.replaySettledPrefix(domainName)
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
    if (this.#authorityView !== null && this.#modulePrograms !== null) {
      for (const b of this.#authorityView.latest().registers.bindings.values()) {
        if (b.domain !== domainName) continue
        const program = await this.#programFor(b)
        settledEngine.registerProgram(program)
        settledEngine.bindInitial(b.topic, program.hash, settledPrefix.topicStates[b.topic] ?? b.initialState)
      }
    }

    let cleanForkResult: CleanForkReconstructionResult | undefined
    let bootstrapDerivationHash: string
    // The fork goes on from the state this session replayed from the settled history (never a root
    // the service names: a checkpoint can be stale, of another height, or wrong). The parent's
    // checkpoint shares the same CAS root when it is of this state, so nothing is copied.
    let sharedStateRoot = settledPrefix.stateRoot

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
          ...(await this.#familyRootIfCopy()),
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
