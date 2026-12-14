import {
  bytesToHex,
  createSha256,
  hexToBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from './cbor-helper.js'

export const MLDSA65_PUBLIC_KEY_BYTES = 1952
export const MLDSA65_SIGNATURE_BYTES = 3309
export const MLKEM768_PUBLIC_KEY_BYTES = 1184
export const HASH_HEX_RE = /^[0-9a-f]{64}$/u

export type FactTarget =
  | { readonly kind: 'log'; readonly logId: string }
  | { readonly kind: 'lineage'; readonly logId: string }
  /**
   * Valid in every log of the fork family rooted at `rootLogId`. `logId` names the copy the command
   * was written in (its home); absent, its home is the root. A family command enters its home as
   * itself; any other log of the family takes it as an import (`FactPart` `import`), re-dated there.
   */
  | { readonly kind: 'family'; readonly rootLogId: string; readonly logId?: string }

export type FactLabel = string

export type FactPart =
  | {
      readonly kind: 'command'
      readonly topic: string
      readonly command: string
      readonly input: unknown
      readonly gasLimit?: number
      readonly maxFeePerGas?: number
    }
  | {
      readonly kind: 'upgrade'
      readonly topic: string
      readonly newProgramHash: string
      readonly migrationInput: unknown
    }
  | {
      readonly kind: 'assertion'
      readonly relation: string
      readonly tuple: readonly unknown[]
    }
  | {
      /**
       * A family command written in another log of the fork family, as its author signed it: the
       * importing log folds its commands at the import's own place (its author time), under the
       * importing log's rules for the command's author (`importedFactOf`). The only part of its fact.
       */
      readonly kind: 'import'
      readonly fact: SignedFact
    }

export interface CrossLogLink {
  readonly logId: string
  readonly height: number
  readonly statementHash: string
}

export interface OuterNoticeHeader {
  readonly v: 1
  readonly factHash: string
  readonly group: string
  readonly epoch: number
  readonly viewHash: string
  readonly tags: readonly string[]
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

export interface UnsignedFact {
  readonly v: 1
  readonly author: Uint8Array
  readonly authorTime: number | null
  readonly target: FactTarget
  readonly label: FactLabel
  readonly epoch?: number
  readonly parts: readonly FactPart[]
  readonly crossLinks?: readonly CrossLogLink[]
  readonly nonce?: Uint8Array
  /**
   * The author's command id: the caller-chosen name of the logical request this fact carries
   * (`COMMAND_ID_RE`). Request identity is `(logId, application owner, scope, author, commandId)`:
   * a retry of one request, re-signed later or on another device, keeps it, so programs see one
   * request (`tx.operationId`) and derive the same effect ids. Absent: the fact's intent id.
   */
  readonly commandId?: string
  /**
   * What the author read before writing (optimistic concurrency): each named topic's last accepted
   * write as of the fact's place in the fold. A fact whose assumption no longer holds there is
   * refused whole (`ASSUMPTION_FAILED:<topic>`). Absent: no assumption.
   */
  readonly assumes?: readonly FactAssumption[]
  /**
   * Content the fact declares beyond what its parts name: content ids (lowercase 64-hex, strictly
   * ascending) its programs may read, which the log service must hold before it settles the fact.
   * A private fact declares here, and only here, the content its sealed parts bring in, as the ids
   * the service stores (an encrypted manifest root, `ContentReference.id`, never a plaintext hash);
   * its envelope carries the same list in clear (`EncryptedFactEnvelope.content`). Absent: none.
   */
  readonly content?: readonly string[]
}

/** The most content ids one fact declares (`UnsignedFact.content`). */
export const MAX_FACT_CONTENT = 256

/**
 * One assumption of a fact (`UnsignedFact.assumes`): `topic`'s last accepted write is the fact
 * `lastOpId`, or `null` for a topic no write has changed yet. Topics are distinct, in the fact's domain.
 */
export interface FactAssumption {
  readonly topic: string
  readonly lastOpId: string | null
}

/** The most assumptions one fact carries. */
export const MAX_FACT_ASSUMPTIONS = 64

/** A command id (`UnsignedFact.commandId`): 1 to 128 characters, starting with a letter or digit. */
export const COMMAND_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:#-]{0,127}$/u

export interface SignedFact extends UnsignedFact {
  readonly signature: Uint8Array
  readonly outerNoticeHeader?: OuterNoticeHeader
}

export interface EncryptedFactEnvelope {
  readonly v: 1
  readonly format: 'chronolog-enc-fact/v1'
  readonly target: FactTarget
  readonly label: string
  readonly epoch: number
  readonly author: Uint8Array | null
  readonly authorTime: number | null
  /** The hidden author's epoch pseudonym: an ML-DSA-65 public key whose hash the log lists for the epoch. */
  readonly mailboxKey?: Uint8Array
  /** ML-DSA-65 signature by `mailboxKey` over the outer payload (hidden author). */
  readonly mailboxTag?: Uint8Array
  readonly ciphertext: Uint8Array
  readonly outerNoticeHeader?: OuterNoticeHeader
  /** ML-DSA-65 signature by `author` over the outer payload (named author). */
  readonly authorSignature?: Uint8Array
  /**
   * The sealed fact's declared content (`UnsignedFact.content`), in clear so the service can hold it
   * before it settles the envelope; covered by the outer signature, and equal to the inner fact's.
   */
  readonly content?: readonly string[]
}

export interface LocalViewCutRef {
  readonly height: number
  readonly viewRoot: string
}

export interface ForeignImportCutRef {
  readonly height: number
  readonly statementHash: string
  readonly root: string
}

/** Exact committed dependency cut for a settlement statement (§4.2, §4.4, §6.3, §8.2). */
export interface CommittedDependencyLinks {
  readonly authorityHeight: number
  readonly authorityStatementHash: string
  readonly localViews?: Readonly<Record<string, LocalViewCutRef>>
  readonly foreignImports?: Readonly<Record<string, ForeignImportCutRef>>
}

export interface TakeoverMetadata {
  readonly kind: 'governed' | 'timed'
  readonly anchorHeight: number
  readonly preTakeoverEpoch: number
  readonly reason?: string
}

export interface SettlementStatementBody {
  readonly v: 1
  readonly log: string
  readonly domain: string
  readonly contract: string
  readonly epoch: number
  readonly height: number
  readonly predecessor: string | null
  readonly from: number
  readonly to: number
  readonly throughMs: number | null
  readonly delta: string
  readonly time: number
  readonly links: CommittedDependencyLinks
  readonly recoveryFence: number
  readonly takeover?: TakeoverMetadata
  readonly successor?: string
  readonly context?: Readonly<Record<string, unknown>>
}

export interface StatementSignature {
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

export interface DomainSettlementStatement extends SettlementStatementBody {
  readonly signatures: readonly StatementSignature[]
}

export interface LegacyDerivationRecordV1 {
  readonly v: 1
  readonly format: 'chronolog-drv/v1'
  readonly kind: 'checkpoint' | 'index' | 'view' | 'build' | 'fork-bootstrap' | 'rewrap' | 'clean-fork'
  readonly fnHash: string
  readonly inputs: Readonly<Record<string, string>>
  readonly params: Readonly<Record<string, unknown>>
  readonly limits: {
    readonly maxFuel: number
    readonly maxStackBytes?: number
  }
}

export interface UnifiedDerivationInputPublic {
  readonly name: string
  readonly ref: string
}

export interface UnifiedDerivationInputSalted {
  readonly name: string
  readonly salted: string
  readonly sealed: string
  readonly group: string
  readonly epoch: number
}

export type UnifiedDerivationInput = UnifiedDerivationInputPublic | UnifiedDerivationInputSalted

export interface DerivationRecordV2 {
  readonly format: 'chronolog-drv/v2'
  readonly profile: 'quickjs-inline' | 'wasi-cas-v1' | 'chronolog-replay-v1' | 'wasi-proc-v1' | 'wasi-proc-v2' | 'wasi-proc-v3' | 'riscv-linux-v1' | 'wasm-continuation-v1' | 'external'
  readonly fn: string
  readonly inputs: readonly UnifiedDerivationInput[]
  readonly params: Readonly<Record<string, unknown>>
  readonly limits: {
    readonly maxMemoryBytes: number
    readonly maxFuel: number
  }
}

/** Unified derivation descriptor: canonical `chronolog-drv/v2` plus pinned historical `chronolog-drv/v1` reader. */
export type DerivationRecord = DerivationRecordV2 | LegacyDerivationRecordV1

export class KernelCodecError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`)
    this.name = 'KernelCodecError'
  }
}

const FACT_SIGN_DOMAIN = utf8('chronolog/fact/v1')
const INTENT_ID_DOMAIN = utf8('chronolog/intent/v1')
const NOTICE_SIGN_DOMAIN = utf8('chronolog/notice-header/v1')
const STATEMENT_SIGN_DOMAIN = utf8('chronolog/statement/v1')

/** Assertion relations that carry optional evidence/claims rather than semantic intent. */
export const EVIDENCE_ASSERTION_RELATIONS: ReadonlySet<string> = new Set([
  'claim',
  'audit',
  'challenge',
  // A guest writer's sign-in credential (a join attestation for its key): who it is, not what it asks
  'credential',
  // The name a signed-in guest writes under (`guest_name`): who it says it is, not what it asks
  'guest_name',
])

/** True when a fact part is optional evidence (excluded from semantic invocation identity). */
export function isEvidenceAssertionPart(part: FactPart): boolean {
  return part.kind === 'assertion' && EVIDENCE_ASSERTION_RELATIONS.has(part.relation)
}

function assertHashHex(value: string, field: string): void {
  if (!HASH_HEX_RE.test(value)) {
    throw new KernelCodecError('CODEC_INVALID_HASH', `${field} must be a 64-hex SHA-256 digest`)
  }
}

function assertLabel(label: string): void {
  if (label !== 'public' && !HASH_HEX_RE.test(label) && label !== 'default') {
    throw new KernelCodecError('CODEC_INVALID_LABEL', `Invalid label: ${label}`)
  }
}

function assertTarget(target: FactTarget): void {
  if (target.kind === 'log' || target.kind === 'lineage') {
    assertHashHex(target.logId, 'target.logId')
  } else if (target.kind === 'family') {
    assertHashHex(target.rootLogId, 'target.rootLogId')
    if (target.logId !== undefined) {
      assertHashHex(target.logId, 'target.logId')
      // One form per home: the root's own commands name no `logId`
      if (target.logId === target.rootLogId) throw new KernelCodecError('CODEC_INVALID_TARGET', 'a family target names its home only when it is not the root')
    }
  } else {
    throw new KernelCodecError('CODEC_INVALID_TARGET', 'Unknown target kind')
  }
}

function assertPublicKey(key: Uint8Array, field: string): void {
  if (!(key instanceof Uint8Array) || key.length !== MLDSA65_PUBLIC_KEY_BYTES) {
    throw new KernelCodecError(
      'CODEC_INVALID_PQ_KEY',
      `${field} must be a ${MLDSA65_PUBLIC_KEY_BYTES}-byte FIPS 204 ML-DSA-65 public key`,
    )
  }
}

function assertSignature(sig: Uint8Array, field: string): void {
  if (!(sig instanceof Uint8Array) || sig.length !== MLDSA65_SIGNATURE_BYTES) {
    throw new KernelCodecError(
      'CODEC_INVALID_PQ_SIGNATURE',
      `${field} must be a ${MLDSA65_SIGNATURE_BYTES}-byte FIPS 204 ML-DSA-65 signature`,
    )
  }
}

/** Validate fact invariants, including §3.2's strict rule that authority assertions must be `log`-targeted. */
export function validateUnsignedFact(fact: UnsignedFact): void {
  if (fact.v !== 1) throw new KernelCodecError('CODEC_INVALID_VERSION', `Expected fact v1, got ${String(fact.v)}`)
  assertPublicKey(fact.author, 'author')
  if (fact.authorTime !== null && (!Number.isSafeInteger(fact.authorTime) || fact.authorTime < 0)) {
    throw new KernelCodecError('CODEC_INVALID_TIME', 'authorTime must be null or a non-negative safe integer')
  }
  assertTarget(fact.target)
  assertLabel(fact.label)
  if (!Array.isArray(fact.parts) || fact.parts.length === 0) {
    throw new KernelCodecError('CODEC_EMPTY_PARTS', 'Fact must contain at least one part')
  }
  let hasAssertion = false
  for (const part of fact.parts as readonly unknown[]) {
    if (part === null || typeof part !== 'object') {
      throw new KernelCodecError('CODEC_INVALID_PART', 'Fact part must be an object')
    }
    const rec = part as Record<string, unknown>
    if (rec['kind'] === 'assertion') {
      hasAssertion = true
      if (typeof rec['relation'] !== 'string' || rec['relation'].length === 0) {
        throw new KernelCodecError('CODEC_INVALID_ASSERTION', 'Assertion relation must be non-empty')
      }
      if (!Array.isArray(rec['tuple'])) {
        throw new KernelCodecError('CODEC_INVALID_ASSERTION', 'Assertion tuple must be an array')
      }
    } else if (rec['kind'] === 'command') {
      if (typeof rec['topic'] !== 'string' || rec['topic'].length === 0) {
        throw new KernelCodecError('CODEC_INVALID_COMMAND', 'Command topic must be non-empty')
      }
      if (typeof rec['command'] !== 'string' || rec['command'].length === 0) {
        throw new KernelCodecError('CODEC_INVALID_COMMAND', 'Command name must be non-empty')
      }
      if (rec['gasLimit'] !== undefined && (typeof rec['gasLimit'] !== 'number' || !Number.isSafeInteger(rec['gasLimit']) || rec['gasLimit'] <= 0)) {
        throw new KernelCodecError('CODEC_INVALID_GAS', 'gasLimit must be a positive safe integer')
      }
    } else if (rec['kind'] === 'upgrade') {
      if (typeof rec['topic'] !== 'string' || rec['topic'].length === 0) {
        throw new KernelCodecError('CODEC_INVALID_UPGRADE', 'Upgrade topic must be non-empty')
      }
      if (typeof rec['newProgramHash'] !== 'string') {
        throw new KernelCodecError('CODEC_INVALID_UPGRADE', 'upgrade.newProgramHash must be a string')
      }
      assertHashHex(rec['newProgramHash'], 'upgrade.newProgramHash')
    } else if (rec['kind'] === 'import') {
      validateImportPart(fact, rec['fact'])
    } else {
      throw new KernelCodecError('CODEC_INVALID_PART', 'Unknown fact part kind')
    }
  }
  if (fact.commandId !== undefined && (typeof fact.commandId !== 'string' || !COMMAND_ID_RE.test(fact.commandId))) {
    throw new KernelCodecError('CODEC_INVALID_COMMAND_ID', 'commandId must be 1 to 128 of [A-Za-z0-9_.:#-], starting with a letter or digit')
  }
  if (fact.assumes !== undefined) validateAssumptions(fact.assumes)
  if (fact.content !== undefined) validateDeclaredContent(fact.content)
  if (hasAssertion && fact.target.kind !== 'log') {
    throw new KernelCodecError(
      'CODEC_ASSERTION_NON_LOG_TARGET',
      'Authority assertions must be strictly log-targeted (never lineage or family)',
    )
  }
  if (fact.crossLinks !== undefined) {
    for (const link of fact.crossLinks) {
      assertHashHex(link.logId, 'crossLink.logId')
      assertHashHex(link.statementHash, 'crossLink.statementHash')
      if (!Number.isSafeInteger(link.height) || link.height < 0) {
        throw new KernelCodecError('CODEC_INVALID_CROSS_LINK', 'crossLink.height must be >= 0')
      }
    }
  }
}

/**
 * An `import` part: the only part of a public, log-targeted fact that declares and assumes nothing
 * itself, carrying a signed public family fact of command parts only (never another import).
 */
function validateImportPart(outer: UnsignedFact, inner: unknown): void {
  const invalid = (why: string) => new KernelCodecError('CODEC_INVALID_IMPORT', why)
  if (outer.parts.length !== 1) throw invalid('an import is the only part of its fact')
  if (outer.target.kind !== 'log' || outer.label !== 'public') throw invalid('an import is a public fact of its log')
  if (outer.assumes !== undefined || outer.content !== undefined || outer.commandId !== undefined || outer.crossLinks !== undefined || outer.epoch !== undefined) {
    throw invalid('an import names nothing but the imported fact')
  }
  if (inner === null || typeof inner !== 'object') throw invalid('an import carries a signed fact')
  const fact = inner as SignedFact
  validateUnsignedFact(fact)
  assertSignature(fact.signature, 'import.fact.signature')
  if (fact.outerNoticeHeader !== undefined) throw invalid('an imported fact carries no notice header')
  if (fact.target.kind !== 'family' || fact.label !== 'public') throw invalid('only public family facts are imported')
  if (fact.parts.some(part => part.kind !== 'command')) throw invalid('only command facts are imported')
}

/** The family fact an `import` fact carries, or null for any other fact. */
export function importedFactOf(fact: Pick<UnsignedFact, 'parts'>): SignedFact | null {
  const part = fact.parts.length === 1 ? fact.parts[0]! : undefined
  return part?.kind === 'import' ? part.fact : null
}

/** A declared content list (`UnsignedFact.content`, `EncryptedFactEnvelope.content`): 1 to `MAX_FACT_CONTENT` ascending 64-hex ids. */
export function validateDeclaredContent(content: readonly string[]): void {
  if (!Array.isArray(content) || content.length === 0 || content.length > MAX_FACT_CONTENT) {
    throw new KernelCodecError('CODEC_INVALID_CONTENT', `content must list 1 to ${MAX_FACT_CONTENT} content ids`)
  }
  let prev = ''
  for (const id of content as readonly unknown[]) {
    if (typeof id !== 'string' || !HASH_HEX_RE.test(id) || id <= prev) {
      throw new KernelCodecError('CODEC_INVALID_CONTENT', 'content ids are distinct 64-hex digests in ascending order')
    }
    prev = id
  }
}

function validateAssumptions(assumes: readonly FactAssumption[]): void {
  if (!Array.isArray(assumes) || assumes.length === 0 || assumes.length > MAX_FACT_ASSUMPTIONS) {
    throw new KernelCodecError('CODEC_INVALID_ASSUMPTION', `assumes must list 1 to ${MAX_FACT_ASSUMPTIONS} assumptions`)
  }
  const topics = new Set<string>()
  for (const a of assumes as readonly unknown[]) {
    const rec = a as Record<string, unknown> | null
    if (rec === null || typeof rec !== 'object' || Object.keys(rec).length !== 2) {
      throw new KernelCodecError('CODEC_INVALID_ASSUMPTION', 'an assumption is exactly { topic, lastOpId }')
    }
    const topic = rec['topic']
    const lastOpId = rec['lastOpId']
    if (typeof topic !== 'string' || topic.length === 0 || topics.has(topic)) {
      throw new KernelCodecError('CODEC_INVALID_ASSUMPTION', 'assumption topics are distinct non-empty strings')
    }
    if (lastOpId !== null && (typeof lastOpId !== 'string' || !HASH_HEX_RE.test(lastOpId))) {
      throw new KernelCodecError('CODEC_INVALID_ASSUMPTION', 'assumption lastOpId is null or a 64-hex fact id')
    }
    topics.add(topic)
  }
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

export function encodeUnsignedFactPayload(fact: UnsignedFact): Uint8Array {
  validateUnsignedFact(fact)
  const payload: Record<string, unknown> = {
    v: fact.v,
    author: fact.author,
    authorTime: fact.authorTime,
    target: fact.target,
    label: fact.label,
    parts: fact.parts,
  }
  if (fact.epoch !== undefined) payload['epoch'] = fact.epoch
  if (fact.crossLinks !== undefined && fact.crossLinks.length > 0) {
    payload['crossLinks'] = fact.crossLinks
  }
  if (fact.nonce !== undefined) payload['nonce'] = fact.nonce
  if (fact.commandId !== undefined) payload['commandId'] = fact.commandId
  if (fact.assumes !== undefined) payload['assumes'] = fact.assumes
  if (fact.content !== undefined) payload['content'] = fact.content
  return encodeKernelCbor(payload)
}

export function signFact(fact: UnsignedFact, signingSeed: Uint8Array): SignedFact {
  const bodyBytes = encodeUnsignedFactPayload(fact)
  const sig = signMLDSA65Sync(signingSeed, concatBytes(FACT_SIGN_DOMAIN, bodyBytes))
  return { ...fact, signature: sig }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

export function verifySignedFact(fact: SignedFact): boolean {
  try {
    validateUnsignedFact(fact)
    assertSignature(fact.signature, 'signature')
    const bodyBytes = encodeUnsignedFactPayload(fact)
    if (!verifyMLDSA65Sync(fact.author, concatBytes(FACT_SIGN_DOMAIN, bodyBytes), fact.signature)) {
      return false
    }
    // An import vouches for no one: the imported fact holds by its own author's signature
    const imported = importedFactOf(fact)
    if (imported !== null && !verifySignedFact(imported)) return false
    if (fact.outerNoticeHeader !== undefined) {
      const factHash = computeFactId(fact)
      if (fact.outerNoticeHeader.factHash !== factHash) return false
      if (!bytesEqual(fact.outerNoticeHeader.signer, fact.author)) return false
      if (!verifyOuterNoticeHeader(fact.outerNoticeHeader)) return false
    }
    return true
  } catch {
    return false
  }
}

export function encodeSignedFact(fact: SignedFact): Uint8Array {
  validateUnsignedFact(fact)
  assertSignature(fact.signature, 'signature')
  const record: Record<string, unknown> = {
    v: fact.v,
    author: fact.author,
    authorTime: fact.authorTime,
    target: fact.target,
    label: fact.label,
    parts: fact.parts,
    signature: fact.signature,
  }
  if (fact.epoch !== undefined) record['epoch'] = fact.epoch
  if (fact.crossLinks !== undefined && fact.crossLinks.length > 0) {
    record['crossLinks'] = fact.crossLinks
  }
  if (fact.nonce !== undefined) record['nonce'] = fact.nonce
  if (fact.commandId !== undefined) record['commandId'] = fact.commandId
  if (fact.assumes !== undefined) record['assumes'] = fact.assumes
  if (fact.content !== undefined) record['content'] = fact.content
  if (fact.outerNoticeHeader !== undefined) {
    record['outerNoticeHeader'] = fact.outerNoticeHeader
  }
  return encodeKernelCbor(record)
}

export function decodeSignedFact(bytes: Uint8Array): SignedFact {
  const raw = decodeKernelCbor(bytes) as Record<string, unknown>
  const fact = raw as unknown as SignedFact
  validateUnsignedFact(fact)
  assertSignature(fact.signature, 'signature')
  return fact
}

export function computeFactId(fact: SignedFact): string {
  const bodyBytes = encodeUnsignedFactPayload(fact)
  return bytesToHex(createSha256().update(bodyBytes).update(fact.signature).digest())
}

/**
 * Semantic invocation identity independent of hedged ML-DSA-65 signatures,
 * outer notice headers, and optional evidence assertions (`claim`, `audit`, `challenge`).
 *
 * Adding, removing, or relaying optional evidence preserves `intentId`, deterministic RNG,
 * effect identities, continuations, and semantic ordering.
 */
export function computeIntentId(fact: UnsignedFact): string {
  validateUnsignedFact(fact)
  const semanticParts = fact.parts.filter(part => !isEvidenceAssertionPart(part))
  const canonicalCore: Record<string, unknown> = {
    v: fact.v,
    author: fact.author,
    authorTime: fact.authorTime,
    target: fact.target,
    label: fact.label,
    parts: semanticParts,
  }
  if (fact.epoch !== undefined) canonicalCore['epoch'] = fact.epoch
  if (fact.crossLinks !== undefined && fact.crossLinks.length > 0) {
    canonicalCore['crossLinks'] = fact.crossLinks
  }
  if (fact.nonce !== undefined) canonicalCore['nonce'] = fact.nonce
  if (fact.commandId !== undefined) canonicalCore['commandId'] = fact.commandId
  if (fact.assumes !== undefined) canonicalCore['assumes'] = fact.assumes
  if (fact.content !== undefined) canonicalCore['content'] = fact.content
  const coreBytes = encodeKernelCbor(canonicalCore)
  return bytesToHex(createSha256().update(INTENT_ID_DOMAIN).update(coreBytes).digest())
}

export function signOuterNoticeHeader(
  header: Omit<OuterNoticeHeader, 'signature'>,
  signingSeed: Uint8Array,
): OuterNoticeHeader {
  assertHashHex(header.factHash, 'outerNoticeHeader.factHash')
  assertHashHex(header.viewHash, 'outerNoticeHeader.viewHash')
  assertPublicKey(header.signer, 'outerNoticeHeader.signer')
  const payload = encodeKernelCbor({
    v: header.v,
    factHash: header.factHash,
    group: header.group,
    epoch: header.epoch,
    viewHash: header.viewHash,
    tags: [...header.tags],
    signer: header.signer,
  })
  const signature = signMLDSA65Sync(signingSeed, concatBytes(NOTICE_SIGN_DOMAIN, payload))
  return { ...header, signature }
}

export function verifyOuterNoticeHeader(header: OuterNoticeHeader): boolean {
  try {
    if (header.v !== 1) return false
    assertHashHex(header.factHash, 'outerNoticeHeader.factHash')
    assertHashHex(header.viewHash, 'outerNoticeHeader.viewHash')
    assertPublicKey(header.signer, 'outerNoticeHeader.signer')
    assertSignature(header.signature, 'outerNoticeHeader.signature')
    const payload = encodeKernelCbor({
      v: header.v,
      factHash: header.factHash,
      group: header.group,
      epoch: header.epoch,
      viewHash: header.viewHash,
      tags: [...header.tags],
      signer: header.signer,
    })
    return verifyMLDSA65Sync(header.signer, concatBytes(NOTICE_SIGN_DOMAIN, payload), header.signature)
  } catch {
    return false
  }
}

export function encodeStatementBody(body: SettlementStatementBody): Uint8Array {
  if (body.v !== 1) throw new KernelCodecError('CODEC_INVALID_STATEMENT', 'Expected statement v1')
  assertHashHex(body.log, 'statement.log')
  assertHashHex(body.contract, 'statement.contract')
  assertHashHex(body.delta, 'statement.delta')
  if (body.predecessor !== null) assertHashHex(body.predecessor, 'statement.predecessor')
  if (body.successor !== undefined) assertHashHex(body.successor, 'statement.successor')
  if (!Number.isSafeInteger(body.height) || body.height < 0) {
    throw new KernelCodecError('CODEC_INVALID_STATEMENT', 'height must be >= 0')
  }
  if (!Number.isSafeInteger(body.recoveryFence) || body.recoveryFence < 0) {
    throw new KernelCodecError('CODEC_INVALID_STATEMENT', 'recoveryFence must be >= 0')
  }
  // Every count and time a verifier compares must be an exact non-negative integer: NaN or
  // Infinity would make delay and staleness comparisons silently pass.
  const nonNegativeInt = (value: unknown, field: string): void => {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
      throw new KernelCodecError('CODEC_INVALID_STATEMENT', `${field} must be a non-negative safe integer`)
    }
  }
  nonNegativeInt(body.epoch, 'epoch')
  nonNegativeInt(body.from, 'from')
  nonNegativeInt(body.to, 'to')
  nonNegativeInt(body.time, 'time')
  if (body.throughMs !== null) nonNegativeInt(body.throughMs, 'throughMs')
  if (typeof body.links !== 'object' || body.links === null) {
    throw new KernelCodecError('CODEC_INVALID_STATEMENT', 'links must be a record')
  }
  nonNegativeInt(body.links.authorityHeight, 'links.authorityHeight')
  if (body.takeover !== undefined) {
    const t = body.takeover
    if (typeof t !== 'object' || t === null || (t.kind !== 'governed' && t.kind !== 'timed')) {
      throw new KernelCodecError('CODEC_INVALID_STATEMENT', 'takeover.kind must be governed or timed')
    }
    nonNegativeInt(t.anchorHeight, 'takeover.anchorHeight')
    nonNegativeInt(t.preTakeoverEpoch, 'takeover.preTakeoverEpoch')
  }
  const canonicalBody: Record<string, unknown> = {
    v: body.v,
    log: body.log,
    domain: body.domain,
    contract: body.contract,
    epoch: body.epoch,
    height: body.height,
    predecessor: body.predecessor,
    from: body.from,
    to: body.to,
    throughMs: body.throughMs,
    delta: body.delta,
    time: body.time,
    links: body.links,
    recoveryFence: body.recoveryFence,
  }
  if (body.takeover !== undefined) canonicalBody['takeover'] = body.takeover
  if (body.successor !== undefined) canonicalBody['successor'] = body.successor
  if (body.context !== undefined) canonicalBody['context'] = body.context
  return encodeKernelCbor(canonicalBody)
}

export function computeStatementHash(body: SettlementStatementBody): string {
  return bytesToHex(sha256Sync(encodeStatementBody(body)))
}

export function signStatement(
  body: SettlementStatementBody,
  signerPublicKey: Uint8Array,
  signingSeed: Uint8Array,
): StatementSignature {
  assertPublicKey(signerPublicKey, 'signerPublicKey')
  const bodyBytes = encodeStatementBody(body)
  const signature = signMLDSA65Sync(signingSeed, concatBytes(STATEMENT_SIGN_DOMAIN, bodyBytes))
  return { signer: signerPublicKey, signature }
}

export function verifyStatementSignature(
  body: SettlementStatementBody,
  sig: StatementSignature,
): boolean {
  try {
    assertPublicKey(sig.signer, 'sig.signer')
    assertSignature(sig.signature, 'sig.signature')
    const bodyBytes = encodeStatementBody(body)
    return verifyMLDSA65Sync(sig.signer, concatBytes(STATEMENT_SIGN_DOMAIN, bodyBytes), sig.signature)
  } catch {
    return false
  }
}

export function computeDerivationHash(record: DerivationRecord): string {
  if (record.format === 'chronolog-drv/v2') {
    if (typeof record.fn !== 'string' || record.fn.length === 0) {
      throw new KernelCodecError('CODEC_INVALID_DERIVATION', 'Invalid chronolog-drv/v2 fn reference')
    }
    const sortedInputs = [...record.inputs].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    return bytesToHex(sha256Sync(encodeKernelCbor({
      format: 'chronolog-drv/v2',
      profile: record.profile,
      fn: record.fn,
      inputs: sortedInputs,
      params: record.params,
      limits: record.limits,
    })))
  }
  if (record.v !== 1 || record.format !== 'chronolog-drv/v1') {
    throw new KernelCodecError('CODEC_INVALID_DERIVATION', 'Invalid derivation record header')
  }
  assertHashHex(record.fnHash, 'derivation.fnHash')
  return bytesToHex(sha256Sync(encodeKernelCbor(record)))
}

const ENVELOPE_OUTER_DOMAIN = utf8('chronolog/enc-fact-outer/v1:')

/**
 * The bytes an envelope's outer signature covers: everything a blind service acts on (target,
 * label, epoch, claimed author and time, declared content) bound to the ciphertext. A named author signs it with
 * their key; a hidden author signs it with the epoch's mailbox key, which only key holders derive.
 */
export function encodeEnvelopeOuterPayload(env: EncryptedFactEnvelope): Uint8Array {
  return concatBytes(
    ENVELOPE_OUTER_DOMAIN,
    encodeKernelCbor({
      target: env.target,
      label: env.label,
      epoch: env.epoch,
      author: env.author,
      authorTime: env.authorTime,
      ciphertext: sha256Sync(env.ciphertext),
      ...(env.content !== undefined ? { content: env.content } : {}),
    }),
  )
}

/**
 * Check who sent an envelope, without decrypting it. A named author must have signed the outer
 * payload; a hidden author must carry a mailbox key that `acceptsMailboxKey` admits (a pseudonym
 * the log lists) and a mailbox tag that verifies under it.
 */
export function verifyEnvelopeOuter(
  env: EncryptedFactEnvelope,
  acceptsMailboxKey?: (publicKey: Uint8Array) => boolean,
): { readonly ok: true; readonly author: Uint8Array | null } | { readonly ok: false; readonly reason: string } {
  try {
    const payload = encodeEnvelopeOuterPayload(env)
    if (env.author !== null) {
      if (env.authorSignature === undefined) return { ok: false, reason: 'ENVELOPE_AUTHOR_UNSIGNED' }
      if (!verifyMLDSA65Sync(env.author, payload, env.authorSignature)) {
        return { ok: false, reason: 'ENVELOPE_AUTHOR_SIGNATURE_INVALID' }
      }
      return { ok: true, author: env.author }
    }
    if (env.mailboxTag === undefined || env.mailboxKey === undefined || acceptsMailboxKey?.(env.mailboxKey) !== true) {
      return { ok: false, reason: 'ENVELOPE_MAILBOX_UNVERIFIED' }
    }
    if (!verifyMLDSA65Sync(env.mailboxKey, payload, env.mailboxTag)) {
      return { ok: false, reason: 'ENVELOPE_MAILBOX_TAG_INVALID' }
    }
    return { ok: true, author: null }
  } catch {
    return { ok: false, reason: 'ENVELOPE_MALFORMED' }
  }
}

export function isAnonymousAuthor(author: Uint8Array): boolean {
  if (author.length !== MLDSA65_PUBLIC_KEY_BYTES) return false
  for (let i = 0; i < author.length; i++) {
    if (author[i] !== 0) return false
  }
  return true
}

export function makeAnonymousAuthor(): Uint8Array {
  return new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES)
}

export { bytesToHex, hexToBytes }
