/**
 * Page-fact sequence proofs (docs/PAGE_OBSERVATIONS.md, `proofs/sequence/page`): the public program
 * schema and the statement checks around the pinned verifier WASM. The verifier picks the pinned
 * page image by journal format; this module binds source, label, program, coverage and every
 * authentication batch.
 */
import { assertKnownOptions, bytesToHex, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { casRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import { createSequenceReceiptVerifier } from './sequence-proof-runtime.js'
import { FuelMeter } from './wasm-sandbox.js'
import { normalizePageSignatureRows, verifyPageSignatureRows, type PageSignatureRow } from './page-signature-rows.js'

export type SequenceScalar = null | boolean | number | string
/** The page guest's expression grammar (`Expr` in proofs/sequence/page/core/src/shared.rs). */
export type SequenceExpression =
  | { readonly op: 'literal'; readonly value: SequenceScalar }
  | { readonly op: 'field' | 'exists'; readonly path: readonly string[] }
  | { readonly op: 'eq' | 'lt' | 'le' | 'add' | 'sub' | 'mul'; readonly left: SequenceExpression; readonly right: SequenceExpression }
  | { readonly op: 'and' | 'or'; readonly args: readonly SequenceExpression[] }
  | { readonly op: 'not'; readonly arg: SequenceExpression }
  | { readonly op: 'contains'; readonly text: SequenceExpression; readonly part: SequenceExpression }
/** One receipt and its public journal. */
export interface SequenceProof { readonly receipt: Uint8Array; readonly journal: Uint8Array }
export interface SequenceProofLimits { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number }
/** CAS refs of one receipt and its journal. */
export interface SequenceReceiptRefs { readonly receiptRef: string; readonly journalRef: string }

/** The public program of a page-fact proof (the page guest's `PageProgram`). */
export interface PageSequenceProgram {
  /** `signed-updates`: command parts of signed facts, no claim the page's programs accepted them. `records`: the bounded records fold of one topic. */
  readonly profile: { readonly kind: 'signed-updates' } | { readonly kind: 'records'; readonly topic: string }
  /** Only facts by these authors (SHA-256 of the key, 64 hex, ascending) make rows; an import's author is its command's. */
  readonly authors?: readonly string[]
  /**
   * Only imports by these importers (as `authors`) make rows: the keys the receiver takes as members
   * writing the program's topics. Absent, `authors` stands for it (any key when neither is given).
   */
  readonly importers?: readonly string[]
  readonly filter: SequenceExpression
  /** Keep the last selected row (authored order) per value of this expression. */
  readonly distinct?: SequenceExpression
  readonly output: { readonly kind: 'count' | 'any' | 'all' | 'snapshot' } |
    { readonly kind: 'sum' | 'min' | 'max' | 'last'; readonly value: SequenceExpression } |
    { readonly kind: 'tally'; readonly key: SequenceExpression }
  readonly result?: SequenceExpression
}
export type PageSequenceOutput = SequenceScalar | { readonly commitment: string } | Readonly<Record<string, number>>
export interface PageSequenceAuthentication {
  readonly format: 'chronolog-page-auth/v2'
  readonly source: string
  readonly label: string
  readonly commitment: string
  readonly coverage: readonly string[]
  /**
   * What the batch's ML-DSA-65 checks state: the entries `tr ‖ µ ‖ SHAKE256(sig)` sorted, cut by
   * the ML-DSA circuit's canonical plan under `caps` (`zk` or `public`) into `chunks`, and one digest
   * (128 hex) per chunk, `SHAKE256("chronolog/mldsa65-batch/v1" ‖ u32le(n) ‖ 0 0 ‖ entries…, 64)`:
   * the input of one circuit proof of `len` checks, in the single-key shape when `singleKey`.
   */
  readonly signatures: {
    readonly caps: 'zk' | 'public'
    readonly count: number
    readonly chunks: readonly { readonly len: number; readonly singleKey: boolean }[]
    readonly digests: readonly string[]
  }
}
export interface PageSequenceProjection {
  readonly format: 'chronolog-page-projection/v2'
  readonly source: string
  readonly label: string
  readonly authentication: readonly PageSequenceAuthentication[]
  readonly coverage: readonly string[]
  readonly program: PageSequenceProgram
  readonly output: PageSequenceOutput
}
/**
 * A batch authenticated by disclosed signatures instead of an authentication receipt: the batch's
 * commitment (as the projection journal states it) and rows that rebuild its signature statement
 * (`page-signature-rows.ts`). The facts' payloads stay hidden; their keys, µ and signatures do not.
 */
export interface PageDisclosedAuthentication { readonly commitment: string; readonly signatures: readonly PageSignatureRow[] }
export type PageBatchAuthentication = SequenceProof | PageDisclosedAuthentication
export interface PageDisclosedAuthenticationRefs { readonly commitment: string; readonly signaturesRef: string }
export interface PageSequenceProofBundle { readonly projection: SequenceProof; readonly authentication: readonly PageBatchAuthentication[] }
export interface PageSequenceProofRefs { readonly projection: SequenceReceiptRefs; readonly authentication: readonly (SequenceReceiptRefs | PageDisclosedAuthenticationRefs)[] }
export const isDisclosedAuthentication = (a: PageBatchAuthentication | SequenceReceiptRefs | PageDisclosedAuthenticationRefs): a is PageDisclosedAuthentication | PageDisclosedAuthenticationRefs =>
  Object.hasOwn(a, 'commitment')

const HEX = /^[0-9a-f]{64}$/u
/** A disclosed rows blob: 256 rows of hex key, µ and signature, with JSON framing. */
const MAX_PAGE_SIGNATURE_BYTES = 3 * 1024 * 1024
const LABEL = (label: unknown): boolean => label === 'public' || label === 'default' || (typeof label === 'string' && HEX.test(label))

/** The page program schema, matching the pinned page guest. Anything else throws `PAGE_SEQUENCE_PROGRAM_INVALID`. */
export function normalizePageSequenceProgram(raw: unknown): PageSequenceProgram {
  const invalid = (): never => { throw new Error('PAGE_SEQUENCE_PROGRAM_INVALID') }
  const obj = (value: unknown): Record<string, unknown> => {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return invalid()
    return value as Record<string, unknown>
  }
  const keys = (value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []) => {
    if (required.some(k => !Object.hasOwn(value, k)) || Object.keys(value).some(k => !required.includes(k) && !optional.includes(k))) invalid()
  }
  const scalar = (v: unknown) => v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isSafeInteger(v)) ||
    (typeof v === 'string' && v.length <= 8192 && /^[\x20-\x7e]*$/u.test(v))
  const p = obj(normalizeJsonValue(raw))
  if (new TextEncoder().encode(canonicalJson(p as JsonValue)).length > 16384) invalid()
  keys(p, ['profile', 'filter', 'output'], ['authors', 'importers', 'distinct', 'result'])
  const profile = obj(p.profile)
  if (profile.kind === 'signed-updates') keys(profile, ['kind'])
  else if (profile.kind === 'records') {
    keys(profile, ['kind', 'topic'])
    if (typeof profile.topic !== 'string' || profile.topic.length === 0 || new TextEncoder().encode(profile.topic).length > 256) invalid()
  } else invalid()
  for (const a of [p.authors, p.importers]) {
    if (a !== undefined && (!Array.isArray(a) || a.length > 128 || a.some((x, i) => typeof x !== 'string' || !HEX.test(x) || (i > 0 && (a[i - 1] as string) >= x)))) invalid()
  }
  let budget = 128
  const expr = (raw: unknown, depth = 0): void => {
    if (depth > 16 || --budget < 0) invalid()
    const e = obj(raw)
    if (e.op === 'literal') { keys(e, ['op', 'value']); if (!scalar(e.value)) invalid() }
    else if (e.op === 'field' || e.op === 'exists') {
      keys(e, ['op', 'path'])
      if (!Array.isArray(e.path) || e.path.length > 16 || e.path.some(x => typeof x !== 'string' || new TextEncoder().encode(x).length > 256)) invalid()
    } else if (e.op === 'and' || e.op === 'or') {
      keys(e, ['op', 'args'])
      if (!Array.isArray(e.args) || e.args.length > 32) invalid()
      for (const arg of e.args as unknown[]) expr(arg, depth + 1)
    } else if (e.op === 'not') { keys(e, ['op', 'arg']); expr(e.arg, depth + 1) }
    else if (e.op === 'contains') { keys(e, ['op', 'text', 'part']); expr(e.text, depth + 1); expr(e.part, depth + 1) }
    else if (['eq', 'lt', 'le', 'add', 'sub', 'mul'].includes(e.op as string)) { keys(e, ['op', 'left', 'right']); expr(e.left, depth + 1); expr(e.right, depth + 1) }
    else invalid()
  }
  // Same order and shared node budget as the guest's validation
  expr(p.filter)
  if (p.distinct !== undefined) expr(p.distinct)
  const output = obj(p.output)
  if (['count', 'any', 'all', 'snapshot'].includes(output.kind as string)) keys(output, ['kind'])
  else if (['sum', 'min', 'max', 'last'].includes(output.kind as string)) { keys(output, ['kind', 'value']); expr(output.value) }
  else if (output.kind === 'tally') { keys(output, ['kind', 'key']); expr(output.key) }
  else invalid()
  if (p.result !== undefined) expr(p.result)
  if (output.kind === 'snapshot' && (profile.kind !== 'records' || p.distinct !== undefined || p.result !== undefined ||
      canonicalJson(p.filter as JsonValue) !== canonicalJson({ op: 'literal', value: true }))) invalid()
  return p as unknown as PageSequenceProgram
}

const DIGEST = /^[0-9a-f]{128}$/u
/**
 * A batch's signature statement: chunks tiling its `count` checks, a digest each. Each covered fact
 * is one check, an import two (its own and the imported command's), and facts of one signed batch
 * share their root's check: one to `2 × facts` for facts, and at most 256, as a batch holds.
 */
function signatureStatement(value: unknown, facts: number): boolean {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const s = value as Record<string, unknown>
  if (Object.keys(s).sort().join() !== 'caps,chunks,count,digests' || (s.caps !== 'zk' && s.caps !== 'public') ||
      !Number.isSafeInteger(s.count) || (s.count as number) < Math.min(facts, 1) || (s.count as number) > Math.min(2 * facts, 256)) return false
  const count = s.count as number
  const { chunks, digests } = s
  if (!Array.isArray(chunks) || !Array.isArray(digests) || digests.length !== chunks.length || !digests.every(d => typeof d === 'string' && DIGEST.test(d))) return false
  let total = 0
  for (const c of chunks as unknown[]) {
    if (c === null || typeof c !== 'object' || Object.keys(c).sort().join() !== 'len,singleKey') return false
    const { len, singleKey } = c as { len: unknown; singleKey: unknown }
    // The ML-DSA circuit pins a key for every size up to 16; a single-key proof covers two or more
    if (!Number.isSafeInteger(len) || (len as number) < 1 || (len as number) > 16 || typeof singleKey !== 'boolean' || (singleKey && (len as number) < 2)) return false
    total += len as number
  }
  return total === count
}

const ids = (values: unknown): values is string[] =>
  Array.isArray(values) && values.length <= 256 && values.every((v, i) => typeof v === 'string' && HEX.test(v) && (i === 0 || (values[i - 1] as string) < v))

function journal(bytes: Uint8Array): Record<string, unknown> {
  if (!(bytes instanceof Uint8Array) || bytes.length > 32768) throw new Error('PAGE_SEQUENCE_JOURNAL_LIMIT')
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('PAGE_SEQUENCE_JOURNAL_INVALID')
  return value as Record<string, unknown>
}

/** The statement a projection journal makes, parsed without verifying its receipt (for building a certificate). */
export function readPageSequenceJournal(bytes: Uint8Array): PageSequenceProjection {
  const p = journal(bytes)
  if (p.format !== 'chronolog-page-projection/v2' || typeof p.source !== 'string' || !HEX.test(p.source) || !LABEL(p.label) ||
      !ids(p.coverage) || !Array.isArray(p.authentication)) throw new Error('PAGE_SEQUENCE_JOURNAL_INVALID')
  return { ...p, program: normalizePageSequenceProgram(p.program) } as unknown as PageSequenceProjection
}

/** What a page-fact proof must prove, chosen by the verifier. */
export interface PageSequenceRequirement {
  readonly source: string
  readonly label: string
  readonly program: PageSequenceProgram
}
export interface VerifyPageSequenceProofOptions extends SequenceProofLimits {
  readonly wasm?: Uint8Array
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}
const PAGE_SEQUENCE_REQUIREMENT = optionKeys<PageSequenceRequirement>()(['source', 'label', 'program'])
const VERIFY_PAGE_SEQUENCE_PROOF_OPTIONS = optionKeys<VerifyPageSequenceProofOptions>()(['fuel', 'maxMemoryBytes', 'wasm', 'precompiledModules'])

/**
 * Verify a page-fact proof against an independently chosen source, label and program: the
 * projection receipt and every authentication receipt it names, under one fuel meter. Returns the
 * statement (coverage and output). A projection receipt alone is never enough.
 */
export async function verifyPageSequenceProof(bundle: PageSequenceProofBundle, requirement: PageSequenceRequirement, options: VerifyPageSequenceProofOptions = {}): Promise<PageSequenceProjection> {
  assertKnownOptions(requirement, PAGE_SEQUENCE_REQUIREMENT, 'verifyPageSequenceProof requirement')
  assertKnownOptions(options, VERIFY_PAGE_SEQUENCE_PROOF_OPTIONS, 'verifyPageSequenceProof')
  if (!HEX.test(requirement.source) || !LABEL(requirement.label)) throw new Error('PAGE_SEQUENCE_REQUIREMENT_INVALID')
  const program = normalizePageSequenceProgram(requirement.program)
  if (!Array.isArray(bundle.authentication) || bundle.authentication.length < 1 || bundle.authentication.length > 16) throw new Error('PAGE_SEQUENCE_BATCH_LIMIT')
  const verifier = await createSequenceReceiptVerifier(options.wasm, options.precompiledModules === undefined ? {} : { precompiledModules: options.precompiledModules })
  const fuel = options.fuel ?? new FuelMeter(2_000_000)
  const limits = { fuel, ...(options.maxMemoryBytes === undefined ? {} : { maxMemoryBytes: options.maxMemoryBytes }) }
  const owned = (proof: SequenceProof) => {
    if (!(proof.receipt instanceof Uint8Array) || !(proof.journal instanceof Uint8Array) || proof.receipt.length > 1024 * 1024 || proof.journal.length > 32768) throw new Error('PAGE_SEQUENCE_PROOF_BYTES_INVALID')
    // Verify and parse the same copied bytes
    return { receipt: Uint8Array.from(proof.receipt), journal: Uint8Array.from(proof.journal) }
  }
  const projection = owned(bundle.projection)
  verifier.verify(projection, limits)
  const p = readPageSequenceJournal(projection.journal)
  if (p.source !== requirement.source || p.label !== requirement.label ||
      canonicalJson(p.program as unknown as JsonValue) !== canonicalJson(program as unknown as JsonValue)) throw new Error('PAGE_SEQUENCE_STATEMENT_MISMATCH')
  if (p.authentication.length !== bundle.authentication.length) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_MISSING')
  const supplied = new Set<string>()
  // Typed again: Array.isArray above narrows the readonly list to any[]
  const batches: readonly PageBatchAuthentication[] = bundle.authentication
  for (const proof of batches) {
    if (isDisclosedAuthentication(proof)) {
      // Rows stand for the batch the projection names by this commitment
      const statement = p.authentication.find(a => a.commitment === proof.commitment)
      if (statement === undefined) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_MISMATCH')
      verifyPageSignatureRows(statement.signatures, normalizePageSignatureRows(proof.signatures), fuel)
      const encoded = canonicalJson(statement as unknown as JsonValue)
      if (supplied.has(encoded)) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_DUPLICATE')
      supplied.add(encoded)
      continue
    }
    const a = owned(proof)
    verifier.verify(a, limits)
    const statement = journal(a.journal)
    if (statement.format !== 'chronolog-page-auth/v2' || statement.source !== requirement.source || statement.label !== requirement.label ||
        typeof statement.commitment !== 'string' || !HEX.test(statement.commitment) || !ids(statement.coverage) ||
        !signatureStatement(statement.signatures, statement.coverage.length)) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_INVALID')
    const encoded = canonicalJson(statement as JsonValue)
    if (supplied.has(encoded)) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_DUPLICATE')
    supplied.add(encoded)
  }
  if (p.authentication.some(a => !supplied.has(canonicalJson(a as unknown as JsonValue)))) throw new Error('PAGE_SEQUENCE_AUTHENTICATION_MISMATCH')
  return p
}

/** Put a bundle's receipts and journals as public blobs (never witnesses). */
export async function putPageSequenceProof(cas: ContentAddressedStore, bundle: PageSequenceProofBundle): Promise<PageSequenceProofRefs> {
  if (!Array.isArray(bundle.authentication) || bundle.authentication.length < 1 || bundle.authentication.length > 16) throw new Error('PAGE_SEQUENCE_BATCH_LIMIT')
  const put = async (proof: SequenceProof): Promise<SequenceReceiptRefs> => {
    if (!(proof.receipt instanceof Uint8Array) || proof.receipt.length === 0 || proof.receipt.length > 1048576 ||
        !(proof.journal instanceof Uint8Array) || proof.journal.length > 32768) throw new Error('PAGE_SEQUENCE_PROOF_BYTES_INVALID')
    return { receiptRef: casRef((await putBlobDag(cas, proof.receipt, 'public')).hash), journalRef: casRef((await putBlobDag(cas, proof.journal, 'public')).hash) }
  }
  const projection = await put(bundle.projection)
  const authentication: (SequenceReceiptRefs | PageDisclosedAuthenticationRefs)[] = []
  const batches: readonly PageBatchAuthentication[] = bundle.authentication
  for (const proof of batches) {
    authentication.push(isDisclosedAuthentication(proof)
      ? { commitment: proof.commitment, signaturesRef: casRef((await putBlobDag(cas, utf8(JSON.stringify(normalizePageSignatureRows(proof.signatures))), 'public')).hash) }
      : await put(proof))
  }
  return { projection, authentication }
}

/** Read a bundle back from content, bounded by `fuel`. */
export async function readPageSequenceProof(cas: ContentAddressedStore, refs: PageSequenceProofRefs, fuel: FuelMeter): Promise<PageSequenceProofBundle> {
  const read = async (r: SequenceReceiptRefs): Promise<SequenceProof> => ({
    journal: await readProofBlob(cas, r.journalRef, 32768, fuel),
    receipt: await readProofBlob(cas, r.receiptRef, 1048576, fuel),
  })
  const authentication: PageBatchAuthentication[] = []
  const entries: readonly (SequenceReceiptRefs | PageDisclosedAuthenticationRefs)[] = refs.authentication
  for (const r of entries) {
    authentication.push(isDisclosedAuthentication(r)
      ? { commitment: r.commitment, signatures: normalizePageSignatureRows(JSON.parse(new TextDecoder().decode(await readProofBlob(cas, r.signaturesRef, MAX_PAGE_SIGNATURE_BYTES, fuel)))) }
      : await read(r))
  }
  return { projection: await read(refs.projection), authentication }
}

/**
 * The opening of a records snapshot (`output: { kind: 'snapshot' }`): what the page core commits for
 * the records `state` it folded over `coverage` under the 32-byte `salt`, as
 * SHA-256(u32be len ‖ "chronolog/sequence-snapshot/v1" ‖ 0 ‖ canonical JSON [source, coverage,
 * salt bytes, state]). A disclosed state checks against a verified projection's commitment.
 */
export function pageSnapshotCommitment(input: {
  readonly source: string
  readonly coverage: readonly string[]
  readonly state: JsonValue
  readonly salt: Uint8Array
}): string {
  const coverage: readonly string[] = input.coverage
  if (!HEX.test(input.source) || !Array.isArray(coverage) || coverage.length > PAGE_SNAPSHOT_MAX_COVERAGE ||
      coverage.some((v, i) => typeof v !== 'string' || !HEX.test(v) || (i > 0 && coverage[i - 1]! >= v)) || input.salt.length !== 32) {
    throw new Error('PAGE_SEQUENCE_SNAPSHOT_INPUT_INVALID')
  }
  const domain = utf8('chronolog/sequence-snapshot/v1')
  const body = utf8(canonicalJson([input.source, [...input.coverage], [...input.salt], input.state] as JsonValue))
  const bytes = new Uint8Array(4 + domain.length + 1 + body.length)
  new DataView(bytes.buffer).setUint32(0, domain.length)
  bytes.set(domain, 4)
  bytes.set(body, 5 + domain.length)
  return bytesToHex(sha256Sync(bytes))
}
const PAGE_SNAPSHOT_MAX_COVERAGE = 4096

/** SHA-256 of a page author's key, as page programs name authors (`authors`, the rows' `author`). */
export function pageAuthorId(publicKey: Uint8Array): string {
  return bytesToHex(sha256Sync(publicKey))
}
