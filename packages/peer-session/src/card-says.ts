/**
 * `card-says` (S3): prover/checker side for hiding `wasm-native` runs over committed leaves of a
 * person's card `evidence` Merkle tree (docs/design-T-identity-tree.md §5.2, §5.4).
 *
 * NOT REVIEWED: under DECISIONS.md D2, S3 hiding proofs remain off by default until an outside
 * review of `proofs/wasm-native` hiding runs and `rust/private/card-says` completes.
 *
 * Shared evidence tree format (also used by S2 selective opening and `person-card.ts` in T6):
 * - Fixed depth `CARD_SAYS_EVIDENCE_DEPTH = 4` (16 slots, `0..15`).
 * - Empty slot: `SHA-256("chronolog/person-card-evidence-empty/v1\0")`.
 * - Field leaf: `SHA-256("chronolog/person-card-evidence-leaf/v1\0" || u16_be(nameLen) || name || salt(32) || u16_be(valLen) || val)`.
 * - Internal node: `SHA-256("chronolog/person-card-evidence-node/v1\0" || left(32) || right(32))`.
 * - Name digest (`name_eq`): `SHA-256("chronolog/card-says-name/v1\0" || utf8(legalName))`.
 */
import {
  base64ToBytes, bytesToBase64, bytesToHex, concatBytes, decodeUtf8, equalBytes, hexToBytes, runArgs, runOutcome, sha256Sync, takeRun, throwHostFault, utf8,
} from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import type { FuelMeter } from '../../materializer/src/fuel.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import {
  putWasiProcessProof, runWasiProcessForProof, verifyWasiProcessProof, wasiProcessProofBundle,
  type OpenFields, type WasiProcessProof, type WasiProcessRun,
} from '../../materializer/src/wasi-process-proof.js'
import { proveWasmNative, wasmNativeAsk, type WasmNativeProved } from '../../materializer/src/wasm-native-prover.js'
import { CARD_SAYS_REF, CARD_SAYS_WASM_SHA256 } from './card-says-artifact.generated.js'
import { saidBy } from './said-by.js'

export { CARD_SAYS_REF, CARD_SAYS_WASM_SHA256 }

export const CARD_SAYS_FORMAT = 'chronolog-card-says/v1' as const
export const CARD_SAYS_EVIDENCE_DEPTH = 4
export const CARD_SAYS_MAX_FIELDS = 1 << CARD_SAYS_EVIDENCE_DEPTH
export const CARD_SAYS_MAX_FIELD_NAME_BYTES = 32
export const CARD_SAYS_MAX_VALUE_BYTES = 256
export const CARD_SAYS_MAX_COUNTRIES = 256
export const CARD_SAYS_WITNESS_VERSION = 1
export const CARD_SAYS_WITNESS_BYTES = 1 + 1 + 2 + CARD_SAYS_MAX_FIELD_NAME_BYTES + 32 + 2 + 2 + CARD_SAYS_MAX_VALUE_BYTES + CARD_SAYS_EVIDENCE_DEPTH * 32
export const CARD_SAYS_OPENS = ['program', 'args', 'limits', 'outcome', 'stdout'] as const
export const CARD_SAYS_LIMITS = { maxFuel: 100_000_000, maxMemoryBytes: 16 * 65536 } as const

const EVIDENCE_EMPTY_TAG = utf8('chronolog/person-card-evidence-empty/v1\0')
const EVIDENCE_LEAF_TAG = utf8('chronolog/person-card-evidence-leaf/v1\0')
const EVIDENCE_NODE_TAG = utf8('chronolog/person-card-evidence-node/v1\0')
const NAME_HASH_TAG = utf8('chronolog/card-says-name/v1\0')
const PLACE_TAG = utf8('chronolog/card-says-place/v1\0')

const HEX64 = /^[0-9a-f]{64}$/u
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
const COUNTRY_RE = /^[A-Z]{2}$/u
const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/u

export type CardSaysErrorCode =
  | 'CARD_SAYS_STATEMENT'
  | 'CARD_SAYS_WITNESS'
  | 'CARD_SAYS_PROGRAM'
  | 'CARD_SAYS_PROGRAM_UNBUILT'
  | 'CARD_SAYS_RULES'
  | 'CARD_SAYS_CASE'
  | 'CARD_SAYS_HIDDEN'
  | 'CARD_SAYS_REFUSED'
  | 'CARD_SAYS_ANSWER'
  | 'CARD_SAYS_BUNDLE'
  | 'CARD_SAYS_PROOF'

export class CardSaysError extends Error {
  constructor(readonly code: CardSaysErrorCode, detail: string, options?: ErrorOptions) {
    super(`${code}: ${detail}`, options)
    this.name = 'CardSaysError'
  }
}

export interface EvidenceField {
  readonly name: string
  readonly value: string
  readonly salt: Uint8Array
}

export interface EvidenceOpening {
  readonly name: string
  readonly value: string
  readonly salt: Uint8Array
  readonly index: number
  readonly siblings: readonly Uint8Array[]
}

export interface EvidenceTree {
  readonly root: string
  readonly leaves: readonly Uint8Array[]
  readonly entries: ReadonlyMap<string, EvidenceOpening>
}

export interface BornBeforePredicate {
  readonly kind: 'born_before'
  readonly before: string
}

export interface CountryInPredicate {
  readonly kind: 'country_in'
  readonly countries: readonly string[]
}

export interface NameEqPredicate {
  readonly kind: 'name_eq'
  readonly nameHash: string
}

export type CardSaysPredicate = BornBeforePredicate | CountryInPredicate | NameEqPredicate

export interface CardSaysStatement {
  readonly root: string
  readonly case: string
  readonly predicate: CardSaysPredicate
}

export interface CardSaysAnswer {
  readonly format: typeof CARD_SAYS_FORMAT
  readonly root: string
  readonly case: string
  readonly predicate: CardSaysPredicate
}

export interface CardSaysProofBundle {
  readonly certificate: WasiProcessProof
  readonly blobs: Readonly<Record<string, string>>
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i]!
  return acc === 0
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return isLeapYear(year) ? 29 : 28
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30
  if (month >= 1 && month <= 12) return 31
  return 0
}

function validateDate(value: string): string {
  const match = DATE_RE.exec(value)
  if (match === null) throw new CardSaysError('CARD_SAYS_STATEMENT', `invalid date ${JSON.stringify(value)}`)
  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) {
    throw new CardSaysError('CARD_SAYS_STATEMENT', `invalid calendar date ${JSON.stringify(value)}`)
  }
  return value
}

function validateHex64(value: string, label: string): string {
  if (typeof value !== 'string' || !HEX64.test(value)) {
    throw new CardSaysError('CARD_SAYS_STATEMENT', `${label} must be 64 lowercase hex characters`)
  }
  return value
}

function validateFieldName(name: string): Uint8Array {
  if (typeof name !== 'string' || name.length === 0) {
    throw new CardSaysError('CARD_SAYS_WITNESS', 'field name must be non-empty')
  }
  let encoded: Uint8Array
  try { encoded = utf8(name) } catch (error) {
    throwHostFault(error)
    throw new CardSaysError('CARD_SAYS_WITNESS', 'field name is not valid UTF-8', { cause: error })
  }
  if (encoded.length === 0 || encoded.length > CARD_SAYS_MAX_FIELD_NAME_BYTES || encoded.includes(0)) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `field name must be 1..${CARD_SAYS_MAX_FIELD_NAME_BYTES} UTF-8 bytes without NUL`)
  }
  return encoded
}

function validateFieldValue(value: string): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw new CardSaysError('CARD_SAYS_WITNESS', 'field value must be non-empty')
  }
  let encoded: Uint8Array
  try { encoded = utf8(value) } catch (error) {
    throwHostFault(error)
    throw new CardSaysError('CARD_SAYS_WITNESS', 'field value is not valid UTF-8', { cause: error })
  }
  if (encoded.length === 0 || encoded.length > CARD_SAYS_MAX_VALUE_BYTES || encoded.includes(0)) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `field value must be 1..${CARD_SAYS_MAX_VALUE_BYTES} UTF-8 bytes without NUL`)
  }
  return encoded
}

function validateSalt(salt: Uint8Array): Uint8Array {
  if (!(salt instanceof Uint8Array) || salt.length !== 32 || isAllZero(salt)) {
    throw new CardSaysError('CARD_SAYS_WITNESS', 'salt must be 32 non-zero bytes')
  }
  return salt
}

function u16be(n: number): Uint8Array {
  const out = new Uint8Array(2)
  out[0] = (n >>> 8) & 0xff
  out[1] = n & 0xff
  return out
}

function u16le(n: number): Uint8Array {
  const out = new Uint8Array(2)
  out[0] = n & 0xff
  out[1] = (n >>> 8) & 0xff
  return out
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function resolveProgramRef(programRef?: string): string {
  const ref = programRef ?? CARD_SAYS_REF
  if (ref === '') {
    throw new CardSaysError('CARD_SAYS_PROGRAM_UNBUILT', 'card-says.wasm has not been built yet; run: node tools/build-card-says.ts')
  }
  if (!CAS_REF_RE.test(ref)) {
    throw new CardSaysError('CARD_SAYS_PROGRAM', 'programRef must be a cas:sha256-... reference')
  }
  return ref
}

// ---------------------------------------------------------------------------
// Evidence Merkle tree (shared by S2 selective opening, S3 card-says, and T6)
// ---------------------------------------------------------------------------

let cachedEmptyLeaf: Uint8Array | undefined

export function evidenceEmptyLeaf(): Uint8Array {
  return (cachedEmptyLeaf ??= sha256Sync(EVIDENCE_EMPTY_TAG)).slice()
}

export function evidenceLeafHash(name: string, salt: Uint8Array, value: string): Uint8Array {
  const nameBytes = validateFieldName(name)
  const saltBytes = validateSalt(salt)
  const valueBytes = validateFieldValue(value)
  return sha256Sync(concatBytes(
    EVIDENCE_LEAF_TAG,
    u16be(nameBytes.length),
    nameBytes,
    saltBytes,
    u16be(valueBytes.length),
    valueBytes,
  ))
}

export function evidenceNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== 32 || right.length !== 32) {
    throw new CardSaysError('CARD_SAYS_WITNESS', 'Merkle node children must be 32 bytes')
  }
  return sha256Sync(concatBytes(EVIDENCE_NODE_TAG, left, right))
}

/**
 * Builds a fixed-depth (`CARD_SAYS_EVIDENCE_DEPTH = 4`, 16 slots) evidence Merkle tree.
 * Fields are sorted canonically by UTF-8 field name unless `preserveOrder` is true (useful for
 * testing arbitrary leaf slots `0..15`). Duplicate field names are always refused.
 */
export function buildEvidenceTree(
  fields: readonly EvidenceField[],
  options: { readonly preserveOrder?: boolean } = {},
): EvidenceTree {
  if (fields.length === 0 || fields.length > CARD_SAYS_MAX_FIELDS) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `evidence tree requires 1..${CARD_SAYS_MAX_FIELDS} fields`)
  }
  const seen = new Set<string>()
  const validated = fields.map(field => {
    validateFieldName(field.name)
    validateFieldValue(field.value)
    validateSalt(field.salt)
    if (seen.has(field.name)) {
      throw new CardSaysError('CARD_SAYS_WITNESS', `duplicate evidence field ${JSON.stringify(field.name)}`)
    }
    seen.add(field.name)
    return { name: field.name, value: field.value, salt: field.salt.slice() }
  })
  const ordered = options.preserveOrder === true
    ? validated
    : [...validated].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

  const empty = evidenceEmptyLeaf()
  const leaves: Uint8Array[] = Array.from({ length: CARD_SAYS_MAX_FIELDS }, () => empty.slice())
  for (let i = 0; i < ordered.length; i++) {
    const f = ordered[i]!
    leaves[i] = evidenceLeafHash(f.name, f.salt, f.value)
  }

  const levels: Uint8Array[][] = [leaves]
  let current = leaves
  for (let depth = 0; depth < CARD_SAYS_EVIDENCE_DEPTH; depth++) {
    const next: Uint8Array[] = []
    for (let i = 0; i < current.length; i += 2) {
      next.push(evidenceNodeHash(current[i]!, current[i + 1]!))
    }
    levels.push(next)
    current = next
  }
  const root = bytesToHex(current[0]!)
  const entries = new Map<string, EvidenceOpening>()
  for (let index = 0; index < ordered.length; index++) {
    const f = ordered[index]!
    const siblings: Uint8Array[] = []
    let at = index
    for (let depth = 0; depth < CARD_SAYS_EVIDENCE_DEPTH; depth++) {
      siblings.push(levels[depth]![at ^ 1]!.slice())
      at >>>= 1
    }
    entries.set(f.name, { name: f.name, value: f.value, salt: f.salt.slice(), index, siblings })
  }
  return { root, leaves: leaves.map(leaf => leaf.slice()), entries }
}

export function openEvidenceField(tree: EvidenceTree, name: string): EvidenceOpening {
  const entry = tree.entries.get(name)
  if (entry === undefined) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `evidence field ${JSON.stringify(name)} not found`)
  }
  return {
    name: entry.name,
    value: entry.value,
    salt: entry.salt.slice(),
    index: entry.index,
    siblings: entry.siblings.map(s => s.slice()),
  }
}

/** S2 selective opening check: verifies one evidence leaf against the card's `evidence` root. */
export function verifyEvidenceOpening(root: string, opening: EvidenceOpening): boolean {
  if (!HEX64.test(root)) return false
  if (!Number.isInteger(opening.index) || opening.index < 0 || opening.index >= CARD_SAYS_MAX_FIELDS) return false
  if (opening.siblings.length !== CARD_SAYS_EVIDENCE_DEPTH) return false
  if (opening.siblings.some(s => !(s instanceof Uint8Array) || s.length !== 32)) return false
  try {
    let current = evidenceLeafHash(opening.name, opening.salt, opening.value)
    for (let level = 0; level < CARD_SAYS_EVIDENCE_DEPTH; level++) {
      const sibling = opening.siblings[level]!
      current = ((opening.index >>> level) & 1) === 1
        ? evidenceNodeHash(sibling, current)
        : evidenceNodeHash(current, sibling)
    }
    return equalBytes(current, hexToBytes(root))
  } catch (error) {
    if (error instanceof CardSaysError) return false
    throw error
  }
}

// ---------------------------------------------------------------------------
// Predicates, statements, and witness encoding
// ---------------------------------------------------------------------------

/** Domain-separated digest of a person's legal name for `name_eq` predicates. */
export function cardNameHash(name: string): string {
  const valueBytes = validateFieldValue(name)
  return bytesToHex(sha256Sync(concatBytes(NAME_HASH_TAG, valueBytes)))
}

export function bornBeforePredicate(before: string): BornBeforePredicate {
  return { kind: 'born_before', before: validateDate(before) }
}

/** Builds a canonically sorted `country_in` predicate; rejects invalid codes, duplicates, or empty lists. */
export function countryInPredicate(countries: readonly string[]): CountryInPredicate {
  if (!Array.isArray(countries) || countries.length === 0 || countries.length > CARD_SAYS_MAX_COUNTRIES) {
    throw new CardSaysError('CARD_SAYS_STATEMENT', `country_in requires 1..${CARD_SAYS_MAX_COUNTRIES} ISO-2 country codes`)
  }
  const seen = new Set<string>()
  for (const code of countries) {
    if (typeof code !== 'string' || !COUNTRY_RE.test(code)) {
      throw new CardSaysError('CARD_SAYS_STATEMENT', `invalid ISO-2 country code ${JSON.stringify(code)}`)
    }
    if (seen.has(code)) {
      throw new CardSaysError('CARD_SAYS_STATEMENT', `duplicate country code ${JSON.stringify(code)}`)
    }
    seen.add(code)
  }
  return { kind: 'country_in', countries: [...seen].sort() }
}

export function nameEqPredicate(name: string): NameEqPredicate {
  return { kind: 'name_eq', nameHash: cardNameHash(name) }
}

/** Validates and returns a canonical copy of a `CardSaysStatement`. */
export function validateCardSaysStatement(statement: CardSaysStatement): CardSaysStatement {
  if (!isPlainRecord(statement)) throw new CardSaysError('CARD_SAYS_STATEMENT', 'statement must be an object')
  const own = Reflect.ownKeys(statement)
  if (own.length !== 3 || !own.includes('root') || !own.includes('case') || !own.includes('predicate')) {
    throw new CardSaysError('CARD_SAYS_STATEMENT', 'statement must contain only root, case, and predicate')
  }
  const root = validateHex64(statement.root, 'root')
  const caseId = validateHex64(statement.case, 'case')
  const pred = statement.predicate
  if (!isPlainRecord(pred)) throw new CardSaysError('CARD_SAYS_STATEMENT', 'predicate must be an object')
  const pKeys = Reflect.ownKeys(pred)
  if (pred.kind === 'born_before') {
    if (pKeys.length !== 2 || !pKeys.includes('before') || typeof pred.before !== 'string') {
      throw new CardSaysError('CARD_SAYS_STATEMENT', 'born_before predicate has unexpected fields')
    }
    return { root, case: caseId, predicate: { kind: 'born_before', before: validateDate(pred.before) } }
  }
  if (pred.kind === 'country_in') {
    if (pKeys.length !== 2 || !pKeys.includes('countries') || !Array.isArray(pred.countries)) {
      throw new CardSaysError('CARD_SAYS_STATEMENT', 'country_in predicate has unexpected fields')
    }
    const list = pred.countries as readonly unknown[]
    if (list.length === 0 || list.length > CARD_SAYS_MAX_COUNTRIES) {
      throw new CardSaysError('CARD_SAYS_STATEMENT', `country_in requires 1..${CARD_SAYS_MAX_COUNTRIES} countries`)
    }
    const normalized: string[] = []
    let prev = ''
    for (const item of list) {
      if (typeof item !== 'string' || !COUNTRY_RE.test(item)) {
        throw new CardSaysError('CARD_SAYS_STATEMENT', `invalid country code ${JSON.stringify(item)}`)
      }
      if (prev !== '' && item <= prev) {
        throw new CardSaysError('CARD_SAYS_STATEMENT', 'country_in countries must be strictly sorted without duplicates')
      }
      normalized.push(item)
      prev = item
    }
    return { root, case: caseId, predicate: { kind: 'country_in', countries: normalized } }
  }
  if (pred.kind === 'name_eq') {
    if (pKeys.length !== 2 || !pKeys.includes('nameHash') || typeof pred.nameHash !== 'string') {
      throw new CardSaysError('CARD_SAYS_STATEMENT', 'name_eq predicate has unexpected fields')
    }
    return { root, case: caseId, predicate: { kind: 'name_eq', nameHash: validateHex64(pred.nameHash, 'nameHash') } }
  }
  throw new CardSaysError('CARD_SAYS_STATEMENT', `unknown predicate kind ${JSON.stringify(pred.kind)}`)
}

/** 32-byte `place` binding a `card-says` proof to one specific challenge case. */
export function cardSaysPlace(caseId: string): Uint8Array {
  return sha256Sync(concatBytes(PLACE_TAG, utf8(validateHex64(caseId, 'case'))))
}

/** Canonical CLI arguments for `card-says.wasm`. */
export function cardSaysArgs(statement: CardSaysStatement): readonly [string, string] {
  const valid = validateCardSaysStatement(statement)
  return ['card-says', canonicalJson(valid as unknown as JsonValue)]
}

/** Fixed 456-byte binary stdin witness for `card-says.wasm` (size never depends on the field). */
export function encodeCardSaysWitness(opening: EvidenceOpening): Uint8Array {
  if (!Number.isInteger(opening.index) || opening.index < 0 || opening.index >= CARD_SAYS_MAX_FIELDS) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `leaf index must be in 0..${CARD_SAYS_MAX_FIELDS - 1}`)
  }
  if (opening.siblings.length !== CARD_SAYS_EVIDENCE_DEPTH) {
    throw new CardSaysError('CARD_SAYS_WITNESS', `witness requires ${CARD_SAYS_EVIDENCE_DEPTH} siblings`)
  }
  const nameBytes = validateFieldName(opening.name)
  const saltBytes = validateSalt(opening.salt)
  const valueBytes = validateFieldValue(opening.value)
  for (const sibling of opening.siblings) {
    if (!(sibling instanceof Uint8Array) || sibling.length !== 32) {
      throw new CardSaysError('CARD_SAYS_WITNESS', 'each Merkle sibling must be 32 bytes')
    }
  }
  const out = new Uint8Array(CARD_SAYS_WITNESS_BYTES)
  out[0] = CARD_SAYS_WITNESS_VERSION
  out[1] = opening.index
  out.set(u16le(nameBytes.length), 2)
  out.set(nameBytes, 4)
  out.set(saltBytes, 36)
  out.set(u16le(valueBytes.length), 68)
  // bytes 70..72 remain zero (reserved)
  out.set(valueBytes, 72)
  for (let i = 0; i < CARD_SAYS_EVIDENCE_DEPTH; i++) {
    out.set(opening.siblings[i]!, 328 + i * 32)
  }
  return out
}

function expectedStdout(statement: CardSaysStatement): string {
  const valid = validateCardSaysStatement(statement)
  return `${canonicalJson({
    format: CARD_SAYS_FORMAT,
    root: valid.root,
    case: valid.case,
    predicate: valid.predicate,
  } as unknown as JsonValue)}\n`
}

// ---------------------------------------------------------------------------
// Running, proving, reading, and checking
// ---------------------------------------------------------------------------

function freshSalt(salt?: Uint8Array): Uint8Array {
  if (salt !== undefined) return validateSalt(salt).slice()
  for (let attempt = 0; attempt < 8; attempt++) {
    const candidate = globalThis.crypto.getRandomValues(new Uint8Array(32))
    if (!isAllZero(candidate)) return candidate
  }
  throw new CardSaysError('CARD_SAYS_WITNESS', 'RNG returned all-zero salt')
}

export interface RunCardSaysOptions {
  readonly module: Uint8Array
  readonly statement: CardSaysStatement
  readonly opening: EvidenceOpening
  readonly salt?: Uint8Array
  /** Optional pinned `cas:sha256-...` ref to verify `module` against before running. */
  readonly expectedProgramRef?: string
}

/** Runs `card-says.wasm` in an isolated in-memory CAS for proving; throws `CardSaysError` on refusal. */
export async function runCardSays(options: RunCardSaysOptions): Promise<WasiProcessRun> {
  const statement = validateCardSaysStatement(options.statement)
  const witness = encodeCardSaysWitness(options.opening)
  const salt = freshSalt(options.salt)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const moduleRef = casRef((await putBlobDag(cas, options.module, 'public')).hash)
  if (options.expectedProgramRef !== undefined && moduleRef !== options.expectedProgramRef) {
    throw new CardSaysError('CARD_SAYS_PROGRAM', `module ref ${moduleRef} does not match expected ${options.expectedProgramRef}`)
  }
  const run = await runWasiProcessForProof({
    cas,
    partition: 'public',
    context: {},
    salt,
    place: cardSaysPlace(statement.case),
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: moduleRef,
      ...CARD_SAYS_LIMITS,
    },
    inputs: {
      args: [...cardSaysArgs(statement)],
      timeMs: 0,
      intentId: 'card-says',
      stdinBase64: bytesToBase64(witness),
    },
  })
  const output = run.output as { readonly exitCode?: number; readonly stdout?: string; readonly stderr?: string; readonly rejected?: string }
  if (output.exitCode !== 0) {
    const why = output.stderr?.trim() || output.rejected || `exit ${String(output.exitCode)}`
    throw new CardSaysError('CARD_SAYS_REFUSED', why)
  }
  if (output.stdout !== expectedStdout(statement)) {
    throw new CardSaysError('CARD_SAYS_ANSWER', 'program stdout did not match canonical statement')
  }
  return run
}

export interface ProveCardSaysOptions extends RunCardSaysOptions {
  /** Optional override for the prover (defaults to `proveWasmNative`). */
  readonly prove?: (asked: Uint8Array) => Promise<WasmNativeProved>
}

export interface ProvedCardSays {
  readonly run: WasiProcessRun
  readonly bundle: CardSaysProofBundle
  readonly proofBytes: number
  readonly runBytes: number
  readonly bundleBytes: number
}

/** Runs `card-says.wasm` and produces a self-contained hiding `wasm-native/v1` proof bundle. */
export async function proveCardSays(options: ProveCardSaysOptions): Promise<ProvedCardSays> {
  const run = await runCardSays(options)
  const asked = wasmNativeAsk(run, options.module)
  const proved = await (options.prove ?? proveWasmNative)(asked)
  if (!equalBytes(proved.run, run.stated.run)) {
    throw new CardSaysError('CARD_SAYS_PROOF', 'prover returned proof for another run')
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await putBlobDag(cas, options.module, 'public')
  const certificate = await putWasiProcessProof(cas, { proof: proved.proof, run, open: CARD_SAYS_OPENS })
  const bundle = await wasiProcessProofBundle(cas, certificate)
  const runBlob = bundle.blobs[certificate.runRef]
  if (runBlob === undefined) throw new CardSaysError('CARD_SAYS_BUNDLE', 'missing run blob')
  return {
    run,
    bundle,
    proofBytes: proved.proof.length,
    runBytes: base64ToBytes(runBlob).length,
    bundleBytes: utf8(JSON.stringify(bundle)).length,
  }
}

export interface ReadCardSaysOptions {
  /** Expected `cas:sha256-...` ref of `card-says.wasm` (defaults to pinned `CARD_SAYS_REF`). */
  readonly programRef?: string
}

/**
 * Checks the opened fields of an already-verified hiding run of `card-says.wasm` against `expected`.
 * Refuses wrong case (`place`), wrong rules, wrong program, wrong card root / predicate (`args` or
 * `stdout`), non-zero exit, or a run that accidentally opened `input`.
 */
export function readCardSays(open: OpenFields, expected: CardSaysStatement, options: ReadCardSaysOptions = {}): CardSaysAnswer {
  const stmt = validateCardSaysStatement(expected)
  const programRef = resolveProgramRef(options.programRef)
  if (open.input !== undefined) {
    throw new CardSaysError('CARD_SAYS_HIDDEN', 'card-says proof must keep input hidden')
  }
  if (open.place === undefined || !equalBytes(open.place, cardSaysPlace(stmt.case))) {
    throw new CardSaysError('CARD_SAYS_CASE', 'proof is not bound to this case')
  }
  const args = cardSaysArgs(stmt)
  let parsed: JsonValue
  try {
    parsed = saidBy(open, { program: [programRef], args }, why => {
      if (why === 'RULES') throw new CardSaysError('CARD_SAYS_RULES', 'proof used other process rules')
      if (why === 'PROGRAM') throw new CardSaysError('CARD_SAYS_PROGRAM', 'proof is not of card-says.wasm')
      if (why === 'ASKED') throw new CardSaysError('CARD_SAYS_STATEMENT', 'proof is for another card root, case, or predicate')
      if (why === 'REFUSED') throw new CardSaysError('CARD_SAYS_REFUSED', 'program did not exit with code 0')
      throw new CardSaysError('CARD_SAYS_HIDDEN', 'required proof fields are not opened')
    })
  } catch (error) {
    if (error instanceof CardSaysError) throw error
    throwHostFault(error)
    throw new CardSaysError('CARD_SAYS_ANSWER', 'stdout is not valid UTF-8 JSON', { cause: error })
  }
  // Enforce exact canonical stdout bytes (no extra keys, whitespace, or alternate encoding).
  if (open.stdout === undefined || decodeUtf8(open.stdout) !== expectedStdout(stmt)) {
    throw new CardSaysError('CARD_SAYS_ANSWER', 'stdout does not match canonical answer')
  }
  if (!isPlainRecord(parsed) || parsed.format !== CARD_SAYS_FORMAT || parsed.root !== stmt.root || parsed.case !== stmt.case) {
    throw new CardSaysError('CARD_SAYS_ANSWER', 'answer fields do not match statement')
  }
  return {
    format: CARD_SAYS_FORMAT,
    root: stmt.root,
    case: stmt.case,
    predicate: stmt.predicate,
  }
}

export interface VerifyCardSaysOptions extends ReadCardSaysOptions {
  readonly fuel?: FuelMeter
}

const MOST_BUNDLED_BLOBS = 4

function unpackBundle(bundle: CardSaysProofBundle): Map<string, Uint8Array> {
  if (!isPlainRecord(bundle) || !isPlainRecord(bundle.certificate) || !isPlainRecord(bundle.blobs)) {
    throw new CardSaysError('CARD_SAYS_BUNDLE', 'malformed proof bundle')
  }
  const proof: unknown = bundle.certificate.proof
  if (!isPlainRecord(proof) || proof.engine !== 'program' || proof.batchRef !== undefined || (proof.modules !== undefined && (!Array.isArray(proof.modules) || proof.modules.length > 0))) {
    throw new CardSaysError('CARD_SAYS_BUNDLE', 'card-says requires a standalone known-program wasm-native proof')
  }
  const entries = Object.entries(bundle.blobs)
  if (entries.length === 0 || entries.length > MOST_BUNDLED_BLOBS) {
    throw new CardSaysError('CARD_SAYS_BUNDLE', `bundle must contain 1..${MOST_BUNDLED_BLOBS} blobs`)
  }
  const blobs = new Map<string, Uint8Array>()
  for (const [ref, b64] of entries) {
    if (!CAS_REF_RE.test(ref) || typeof b64 !== 'string') {
      throw new CardSaysError('CARD_SAYS_BUNDLE', 'invalid blob entry')
    }
    let bytes: Uint8Array
    try { bytes = base64ToBytes(b64) } catch (error) {
      throwHostFault(error)
      throw new CardSaysError('CARD_SAYS_BUNDLE', 'invalid base64 blob', { cause: error })
    }
    if (casRef(computeBlobDagHash(bytes)) !== ref) {
      throw new CardSaysError('CARD_SAYS_BUNDLE', `blob hash mismatch for ${ref}`)
    }
    blobs.set(ref, bytes)
  }
  return blobs
}

/**
 * Verifies a self-contained `card-says` hiding proof bundle on an inspector's or juror's device.
 * Checks bundle integrity, opened statement/case/program/rules bindings, and the cryptographic
 * `wasm-native/v1` proof via `verifyWasiProcessProof`.
 */
export async function verifyCardSaysProof(
  bundle: CardSaysProofBundle,
  expected: CardSaysStatement,
  options: VerifyCardSaysOptions = {},
): Promise<CardSaysAnswer> {
  const stmt = validateCardSaysStatement(expected)
  const programRef = resolveProgramRef(options.programRef)
  const blobs = unpackBundle(bundle)

  // Reject wrong case/root/predicate/program/rules or leaked input before invoking the WASM verifier.
  const runBlob = blobs.get(bundle.certificate.runRef)
  if (runBlob === undefined) {
    throw new CardSaysError('CARD_SAYS_BUNDLE', 'bundle is missing runRef blob')
  }
  const handed = takeRun(runBlob)
  if (handed === null) {
    throw new CardSaysError('CARD_SAYS_BUNDLE', 'malformed handed run')
  }
  const preOpen: OpenFields = Object.fromEntries(
    Object.entries(handed.open).flatMap(([field, opened]) => (opened === undefined ? [] : [[field, opened.bytes] as const])),
  )
  readCardSays(preOpen, stmt, { programRef })

  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const bytes of blobs.values()) {
    await putBlobDag(cas, bytes, 'public')
  }

  const programHash = hexToBytes(programRef.slice('cas:sha256-'.length))
  try {
    const verdict = await verifyWasiProcessProof(cas, bundle.certificate, {
      place: cardSaysPlace(stmt.case),
      expect: {
        program: programHash,
        args: runArgs(cardSaysArgs(stmt)),
        outcome: runOutcome('exit'),
      },
      ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
    })
    return readCardSays(verdict.open, stmt, { programRef })
  } catch (error) {
    if (error instanceof CardSaysError) throw error
    throwHostFault(error)
    const msg = error instanceof Error ? error.message : String(error)
    if (msg.includes('WASI_PROCESS_PLACE_MISMATCH')) throw new CardSaysError('CARD_SAYS_CASE', msg, { cause: error })
    if (msg.includes('WASI_PROCESS_RULES_MISMATCH')) throw new CardSaysError('CARD_SAYS_RULES', msg, { cause: error })
    if (msg.includes('WASI_PROCESS_IMAGE_MISMATCH')) throw new CardSaysError('CARD_SAYS_PROGRAM', msg, { cause: error })
    if (msg.includes('WASI_PROCESS_RUN_MISMATCH')) throw new CardSaysError('CARD_SAYS_STATEMENT', msg, { cause: error })
    throw new CardSaysError('CARD_SAYS_PROOF', msg, { cause: error })
  }
}
