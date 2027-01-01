/**
 * Run requests: a run that somebody else is asked to do, the sealing of what goes in and comes out, and
 * the 40 bytes that are claimed of it. docs/PRIVATE_COMPUTE_PHASE1.md §3 is the specification.
 *
 *   const { key, draft, box } = await sealWork(work, runId, { maxFuel, runs }, executorKey)
 *   const request = runRequest(draft, refOfStored(box))                         // what an entry asks
 *   const opened = await openWork(request, box, mySecretKey, runIdOf)           // the executor
 *   const said = saidOf(opened.salt, resultOfRun, units)                        // what it claims
 *
 * The sealing is a composition of our own of reviewed parts. `specs/crypto/sealed_run.pv` says what it holds.
 * What is public (`draft`, `box`) and what is secret (`key`, `salt`) are fields of their own. Nothing here
 * says which `runs` is weaker than another: modes have no order, and who can read decides that elsewhere.
 */
import {
  base64ToBytes, bytesToBase64, bytesToHex, concatBytes, equalBytes, hexToBytes, JSON_VALUE_LIMITS, sha256Sync, throwHostFault, utf8,
} from '@chronolog/canonical'
import {
  aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase,
} from '@chronolog/crypto'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'

export const RUN_WORK_FORMAT = 'chronolog-run-work/v1'
export const RUN_REQUEST_FORMAT = 'chronolog-run-request/v1'
export const RUN_BOX_FORMAT = 'chronolog-run-box/v1'
export const RUN_OUTPUT_FORMAT = 'chronolog-run-output/v1'
export const RUN_OPENING_FORMAT = 'chronolog-run-opening/v1'
/** Most bytes of a work, a box or an output, sealed or not: what one content may have (`MAX_BLOB_BYTES`). */
export const MAX_RUN_CONTENT_BYTES = 16 * 1024 * 1024
export const MAX_RUN_OPENING_WRAPS = 16
/** A claim: 32 bytes of hash and 8 of units. */
export const RUN_SAID_BYTES = 40

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** How a run may be done. A later mode brings its own fields. */
export interface TrustedRuns {
  readonly mode: 'trusted'
  /** The id by which the place of the ask knows them: a key id in a log, a principal in a ledger. */
  readonly executor: string
}
export type Runs = TrustedRuns

/** What is asked. The entry that carries it signs it; price, deadline and who asks are terms of the ask. */
export interface RunRequest {
  readonly format: typeof RUN_REQUEST_FORMAT
  /** The run id; of a sealed request, its commitment. */
  readonly run: string
  /** `cas:sha256-…` of the work; of a sealed request, of the box. */
  readonly work: string
  readonly sealed: boolean
  /** The most units that may be claimed. */
  readonly maxFuel: number
  readonly runs: Runs
}
/** A request before its work is stored: what the box is bound to. */
export type RunDraft = Omit<RunRequest, 'format' | 'work'>

/** A run record (`chronolog-run-record/v1`) as far as it is looked at here. Chronolog OS reads the rest. */
export interface RunWorkRecord {
  readonly format: 'chronolog-run-record/v1'
  readonly fn: string
  readonly inputs: JsonValue
  readonly context: JsonValue
  readonly answers: readonly unknown[]
}
/** A content node. Whether its bytes are those of its hash shows when it is stored. */
export interface RunNode { readonly hash: string; readonly links: readonly string[]; readonly base64: string }
export interface RunWork { readonly format: typeof RUN_WORK_FORMAT; readonly record: RunWorkRecord; readonly nodes: readonly RunNode[] }
/** `nodes` are those that `output` names and the work didn't bring. */
export interface RunOutput { readonly format: typeof RUN_OUTPUT_FORMAT; readonly output: JsonValue; readonly nodes: readonly RunNode[] }

export interface SealedWork {
  /** The content key. It opens input and output; the asker keeps it until it has the output. */
  readonly key: Uint8Array
  readonly salt: Uint8Array
  readonly draft: RunDraft
  readonly box: Uint8Array
}
export interface OpenedWork {
  /** The content key, or null where the request is public. */
  readonly key: Uint8Array | null
  readonly salt: Uint8Array
  readonly work: RunWork
}

/** Why an executor won't do a run. */
export type RunRefusal = 'unreadable' | 'other_run' | 'incomplete' | 'too_much' | 'terms' | 'busy'

/** A request as an executor meets it, in a log or in a ledger. */
export interface RunAsk {
  readonly place: string
  /** The request id in a log, the job id in a ledger. */
  readonly id: string
  readonly request: RunRequest
  readonly deadlineMs: number
  readonly pays?: { readonly maxUnits: bigint; readonly price: bigint }
}

/** The one interface between the places where runs are asked for and those who do them. */
export interface RunDesk {
  offer(key: Uint8Array, maxFuel: number): Promise<void>
  /** Those to me that are open and final enough to begin. */
  asks(signal: AbortSignal): AsyncIterable<RunAsk>
  content(ref: string): Promise<Uint8Array | null>
  /** `said` is the 40 bytes of `saidOf`, `output` the bytes of `sealOutput`. */
  claim(ask: RunAsk, said: Uint8Array, output: Uint8Array): Promise<void>
  refuse(ask: RunAsk, code: RunRefusal): Promise<void>
}

/** What a device does that was drawn to check others' runs. */
export interface RunCheckDesk {
  /** Those for which I am drawn. `opening` is null for a public request. */
  checks(signal: AbortSignal): AsyncIterable<RunAsk & { readonly opening: Uint8Array | null, readonly untilMs: number }>
  /** The 40 bytes, or `null`: the opening doesn't open. Hides them, and shows them when it is time, with whether the output is the one they stand for. */
  report(ask: RunAsk, said: Uint8Array | null, delivered: (output: Uint8Array | null) => Promise<boolean>): Promise<void>
}

/**
 * Something that isn't in the form of §3, or doesn't open. `unreadable` and `other_run` are what an executor
 * refuses with. A fault of this device is never one of these: it goes on up as a `HostFaultError`.
 */
export type RunFormatCode = 'invalid_request' | 'invalid_work' | 'invalid_output' | 'invalid_opening' | 'unreadable' | 'other_run'
export class RunFormatError extends Error {
  constructor(readonly code: RunFormatCode, detail: string, options?: ErrorOptions) {
    super(`${code}: ${detail}`, options)
    this.name = 'RunFormatError'
  }
}

// ---------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const isHash = (value: unknown): value is string => typeof value === 'string' && HASH.test(value)
const isRef = (value: unknown): value is string => typeof value === 'string' && REF.test(value)

/** `value` with exactly these fields, or refused. */
function fieldsOf(value: unknown, names: readonly string[], code: RunFormatCode, what: string): Readonly<Record<string, unknown>> {
  const own = value !== null && typeof value === 'object' && !Array.isArray(value) ? Reflect.ownKeys(value) : []
  if (own.length !== names.length || !names.every(name => own.includes(name))) throw new RunFormatError(code, `${what} has other fields`)
  return value as Readonly<Record<string, unknown>>
}

/** Standard base64 with its padding, one spelling for each byte string; null for any other text. */
function bytesOf(text: unknown): Uint8Array | null {
  if (typeof text !== 'string' || text.length % 4 !== 0 || text.includes('-') || text.includes('_')) return null
  try { return base64ToBytes(text) } catch (error) { throwHostFault(error); return null }
}

// The record's own depth and two around it
const LIMITS = { maxBytes: MAX_RUN_CONTENT_BYTES, maxNodes: JSON_VALUE_LIMITS.maxNodes, maxDepth: JSON_VALUE_LIMITS.maxDepth + 2 }

function encode(value: unknown, code: RunFormatCode): Uint8Array {
  try { return utf8(canonicalJson(value as JsonValue, LIMITS)) } catch (error) {
    throwHostFault(error)
    throw new RunFormatError(code, 'no JSON within the limits', { cause: error })
  }
}

/** The value of canonical JSON. Another spelling of the same value is refused, so a content has one form. */
function decode(bytes: Uint8Array, code: RunFormatCode): unknown {
  try {
    if (bytes.length > MAX_RUN_CONTENT_BYTES) throw new RunFormatError(code, 'too long')
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), value = JSON.parse(text) as JsonValue
    if (canonicalJson(value, LIMITS) !== text) throw new RunFormatError(code, 'not canonical JSON')
    return value
  } catch (error) {
    if (error instanceof RunFormatError) throw error
    throwHostFault(error)
    throw new RunFormatError(code, 'no JSON within the limits', { cause: error })
  }
}

function readDraft(value: Readonly<Record<string, unknown>>): RunDraft {
  const bad = (what: string) => new RunFormatError('invalid_request', what)
  const { run, sealed, maxFuel } = value
  if (!isHash(run)) throw bad('run')
  if (typeof sealed !== 'boolean') throw bad('sealed')
  if (!Number.isSafeInteger(maxFuel) || (maxFuel as number) < 1) throw bad('maxFuel')
  const { mode, executor } = fieldsOf(value.runs, ['mode', 'executor'], 'invalid_request', 'runs')
  if (mode !== 'trusted') throw bad('mode')
  if (!isHash(executor)) throw bad('executor')
  return { run, sealed, maxFuel: maxFuel as number, runs: { mode, executor } }
}

/** `value` as a request, or refused (`invalid_request`). */
export function readRunRequest(value: unknown): RunRequest {
  const fields = fieldsOf(value, ['format', 'run', 'work', 'sealed', 'maxFuel', 'runs'], 'invalid_request', 'a request')
  if (fields.format !== RUN_REQUEST_FORMAT) throw new RunFormatError('invalid_request', 'format')
  const { work } = fields
  if (!isRef(work)) throw new RunFormatError('invalid_request', 'work')
  return { format: RUN_REQUEST_FORMAT, ...readDraft(fields), work }
}

/** The request for what was stored as `work`: the work, or the box of `sealWork`. */
export function runRequest(draft: RunDraft, work: string): RunRequest {
  return readRunRequest({ ...draft, format: RUN_REQUEST_FORMAT, work })
}

/** Nodes as they are written: by hash, each once. */
function readNodes(value: unknown, code: RunFormatCode): readonly RunNode[] {
  if (!Array.isArray(value)) throw new RunFormatError(code, 'nodes')
  let last = ''
  return (value as unknown[]).map(item => {
    const { hash, links, base64 } = fieldsOf(item, ['hash', 'links', 'base64'], code, 'a node')
    if (!isHash(hash) || !Array.isArray(links) || !(links as unknown[]).every(isHash) || bytesOf(base64) === null) throw new RunFormatError(code, 'a node')
    if (hash <= last) throw new RunFormatError(code, 'nodes out of order')
    last = hash
    return { hash, links: links as string[], base64: base64 as string }
  })
}
const inOrder = (nodes: readonly RunNode[]): readonly RunNode[] => [...nodes].sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))

function readWork(value: unknown): RunWork {
  const fields = fieldsOf(value, ['format', 'record', 'nodes'], 'invalid_work', 'a work')
  if (fields.format !== RUN_WORK_FORMAT) throw new RunFormatError('invalid_work', 'format')
  const record = fieldsOf(fields.record, ['format', 'fn', 'inputs', 'context', 'answers'], 'invalid_work', 'a record')
  if (record.format !== 'chronolog-run-record/v1' || !isRef(record.fn) || !Array.isArray(record.answers)) throw new RunFormatError('invalid_work', 'record')
  return { format: RUN_WORK_FORMAT, record: record as unknown as RunWorkRecord, nodes: readNodes(fields.nodes, 'invalid_work') }
}

/** The bytes of a work: what a public request names, and what a box holds. Its nodes are put in order. */
export function encodeRunWork(work: RunWork): Uint8Array {
  return encode(readWork({ ...work, nodes: inOrder(work.nodes) }), 'invalid_work')
}
/** `bytes` as a work, or refused (`invalid_work`). The record is still to be read, and nodes checked as they are stored. */
export const readRunWork = (bytes: Uint8Array): RunWork => readWork(decode(bytes, 'invalid_work'))

function readOutput(value: unknown): RunOutput {
  const fields = fieldsOf(value, ['format', 'output', 'nodes'], 'invalid_output', 'an output')
  if (fields.format !== RUN_OUTPUT_FORMAT) throw new RunFormatError('invalid_output', 'format')
  return { format: RUN_OUTPUT_FORMAT, output: fields.output as JsonValue, nodes: readNodes(fields.nodes, 'invalid_output') }
}

// ---------------------------------------------------------------------------
// Ids, salt and keys
// ---------------------------------------------------------------------------

const tagged = (tag: string, ...parts: readonly Uint8Array[]): Uint8Array => sha256Sync(concatBytes(utf8(`${tag}\0`), ...parts))

function idBytes(id: string): Uint8Array {
  if (!isHash(id)) throw new TypeError('an id is 64 lowercase hex digits')
  return hexToBytes(id)
}

/** What names a request. The order of its keys doesn't matter. */
export function runRequestId(request: RunRequest): string {
  const { format: _, ...rest } = readRunRequest(request)
  return bytesToHex(tagged(RUN_REQUEST_FORMAT, encode(rest, 'invalid_request')))
}

/** What the box of a request is bound to: all of the request but the box's own name. Takes a draft or a request. */
export function runDraftId(request: RunDraft): string {
  const { run, sealed, maxFuel, runs } = request
  return bytesToHex(tagged('chronolog-run-draft/v1', encode(readDraft({ run, sealed, maxFuel, runs }), 'invalid_request')))
}

const derive = (key: Uint8Array, info: string): Uint8Array => hkdfSha256(key, new Uint8Array(0), utf8(info), 32)

/** What hides the run id and the result of a sealed request; 32 zero bytes for a public one (`null`). */
export const runSalt = (key: Uint8Array | null): Uint8Array => key === null ? new Uint8Array(32) : derive(contentKey(key), 'chronolog-run-salt/v1')

/** `run` of a sealed request. It fixes the key as well as the run, since the salt is made of the key. */
export const runCommitment = (salt: Uint8Array, runId: string): string => bytesToHex(tagged('chronolog-run-commit/v1', saltBytes(salt), idBytes(runId)))

function contentKey(key: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new TypeError('a content key has 32 bytes')
  return key
}
function saltBytes(salt: Uint8Array): Uint8Array {
  if (salt.length !== 32) throw new TypeError('a salt has 32 bytes')
  return salt
}
const random = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length))

// ---------------------------------------------------------------------------
// Sealing
// ---------------------------------------------------------------------------

const NONCE_BYTES = 12
const TAG_BYTES = 16
/** The HPKE ciphertext of a content key. */
const WRAP_BYTES = 32 + TAG_BYTES
const BOX_TAG = utf8(`${RUN_BOX_FORMAT}\0`)
const OUTPUT_TAG = utf8(`${RUN_OUTPUT_FORMAT}\0`)
const WRAP_AT = BOX_TAG.length + MLKEM_ENCAPSULATED_KEY_BYTES
const BODY_AT = WRAP_AT + WRAP_BYTES
/** How much longer a box is than its work. */
export const RUN_BOX_OVERHEAD = BODY_AT + NONCE_BYTES + TAG_BYTES

/** Nonce and ciphertext under a key made of the content key for this one purpose. */
function sealBody(key: Uint8Array, info: string, aad: Uint8Array, text: Uint8Array): Uint8Array {
  const own = derive(contentKey(key), info), nonce = random(NONCE_BYTES)
  try { return concatBytes(nonce, aes256GcmSealSync(own, nonce, aad, text)) } finally { own.fill(0) }
}

/** What `sealBody` sealed, or null where it isn't that. */
function openBody(key: Uint8Array, info: string, aad: Uint8Array, body: Uint8Array): Uint8Array | null {
  if (body.length < NONCE_BYTES + TAG_BYTES) return null
  const own = derive(contentKey(key), info)
  try { return aes256GcmOpenSync(own, body.subarray(0, NONCE_BYTES), aad, body.subarray(NONCE_BYTES)) } catch (error) {
    throwHostFault(error)
    return null
  } finally { own.fill(0) }
}

/** The content key out of a wrap, or null where it isn't one for this key and purpose. */
async function unwrap(secretKey: Uint8Array, enc: Uint8Array, wrap: Uint8Array, info: string, aad: Uint8Array): Promise<Uint8Array | null> {
  try {
    const key = await mlkemOpenBase(secretKey, enc, wrap, utf8(info), aad)
    return key.length === 32 ? key : null
  } catch (error) {
    // Only what the wrap itself brings about. A secret key of the wrong length is the caller's mistake
    if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') return null
    throw error
  }
}

/**
 * Seals a work to an executor under a key drawn for it alone. `runId` is that of `work.record`
 * (`runIdOf` in Chronolog OS). Store `box`, and ask with `runRequest(draft, its reference)`.
 */
export async function sealWork(work: RunWork, runId: string, terms: { readonly maxFuel: number; readonly runs: Runs }, executorKey: Uint8Array): Promise<SealedWork> {
  const text = encodeRunWork(work)
  if (text.length + RUN_BOX_OVERHEAD > MAX_RUN_CONTENT_BYTES) throw new RunFormatError('invalid_work', 'too long to be sealed')
  const key = random(32), salt = runSalt(key)
  const draft = readDraft({ run: runCommitment(salt, runId), sealed: true, maxFuel: terms.maxFuel, runs: terms.runs })
  const aad = idBytes(runDraftId(draft)), body = sealBody(key, 'chronolog-run-input/v1', aad, text)
  const { encapsulatedKey, ciphertext } = await mlkemSealBase(executorKey, key, utf8(RUN_BOX_FORMAT), aad)
  return { key, salt, draft, box: concatBytes(BOX_TAG, encapsulatedKey, ciphertext, body) }
}

function boxOf(content: Uint8Array): Uint8Array {
  if (content.length < RUN_BOX_OVERHEAD || content.length > MAX_RUN_CONTENT_BYTES || !equalBytes(content.subarray(0, BOX_TAG.length), BOX_TAG)) {
    throw new RunFormatError('unreadable', 'no box')
  }
  return content
}

/**
 * What a request asks for, from the content that it names, by the executor. Refuses with `unreadable` or
 * `other_run`. `runIdOf` reads the record and gives its id; where it throws, the record is unreadable.
 * For a public request the secret key isn't used.
 */
export async function openWork(request: RunRequest, content: Uint8Array, secretKey: Uint8Array, runIdOf: (record: unknown) => string): Promise<OpenedWork> {
  const asked = readRunRequest(request)
  if (!asked.sealed) return openWorkWith(null, asked, content, runIdOf)
  const box = boxOf(content)
  const key = await unwrap(secretKey, box.subarray(BOX_TAG.length, WRAP_AT), box.subarray(WRAP_AT, BODY_AT), RUN_BOX_FORMAT, idBytes(runDraftId(asked)))
  if (key === null) throw new RunFormatError('unreadable', 'the box is not for this key and request')
  return openWorkWith(key, asked, box, runIdOf)
}

/** The same with the content key: for the asker, and for a checker who has it from `readOpening`. `null` for a public request. */
export async function openWorkWith(key: Uint8Array | null, request: RunRequest, content: Uint8Array, runIdOf: (record: unknown) => string): Promise<OpenedWork> {
  const asked = readRunRequest(request)
  if (asked.sealed !== (key !== null)) throw new TypeError('a sealed request is opened with its key, a public one with null')
  const text = key === null ? content : openBody(key, 'chronolog-run-input/v1', idBytes(runDraftId(asked)), boxOf(content).subarray(BODY_AT))
  if (text === null) throw new RunFormatError('unreadable', 'the box does not open')
  let work: RunWork, runId: string
  try {
    work = readRunWork(text)
    runId = runIdOf(work.record)
  } catch (error) {
    throwHostFault(error)
    throw new RunFormatError('unreadable', 'no work in it', { cause: error })
  }
  const salt = runSalt(key)
  // AES-GCM alone lets one ciphertext open to two texts under two keys. The salt comes from the key that
  // opened this one, so whoever gets past here has the key and the run that the request was made with.
  if ((key === null ? runId : runCommitment(salt, runId)) !== asked.run) throw new RunFormatError('other_run', 'the work is not that of the request')
  return { key, salt, work }
}

/** The bytes to deliver: an output with its nodes, sealed under the request's key, or as it is (`null`) for a public request. */
export async function sealOutput(key: Uint8Array | null, requestId: string, { output, nodes }: Pick<RunOutput, 'output' | 'nodes'>): Promise<Uint8Array> {
  const text = encode(readOutput({ format: RUN_OUTPUT_FORMAT, output, nodes: inOrder(nodes) }), 'invalid_output')
  const bytes = key === null ? text : concatBytes(OUTPUT_TAG, sealBody(key, RUN_OUTPUT_FORMAT, idBytes(requestId), text))
  if (bytes.length > MAX_RUN_CONTENT_BYTES) throw new RunFormatError('invalid_output', 'too long')
  return bytes
}

/** What was delivered, or refused (`invalid_output`). Whether it is the output that was claimed is still to be compared (`saidOf`). */
export async function openOutput(key: Uint8Array | null, requestId: string, content: Uint8Array): Promise<RunOutput> {
  const marked = content.length <= MAX_RUN_CONTENT_BYTES && equalBytes(content.subarray(0, OUTPUT_TAG.length), OUTPUT_TAG)
  const text = key === null ? content : marked ? openBody(key, RUN_OUTPUT_FORMAT, idBytes(requestId), content.subarray(OUTPUT_TAG.length)) : null
  if (text === null) throw new RunFormatError('invalid_output', 'it does not open')
  return readOutput(decode(text, 'invalid_output'))
}

// ---------------------------------------------------------------------------
// What is claimed
// ---------------------------------------------------------------------------

/** The units of an output: its fuel, or all that was allowed where it names none (`{ rejected }`). */
export function unitsOf(output: JsonValue, maxFuel: number): number {
  const usage = output !== null && typeof output === 'object' && !Array.isArray(output) ? (output as { readonly [name: string]: JsonValue }).usage : undefined
  const units = usage !== null && typeof usage === 'object' && !Array.isArray(usage) ? (usage as { readonly [name: string]: JsonValue }).wasmOps : undefined
  return Number.isSafeInteger(units) && (units as number) >= 0 ? units as number : maxFuel
}

/** The 40 bytes that are claimed, from the 36 of `resultOfRun`. Whoever runs the request again gets the same. */
export function saidOf(salt: Uint8Array, resultOfRun: Uint8Array, units: number | bigint): Uint8Array {
  if (resultOfRun.length !== 36) throw new TypeError('a result of a run has 36 bytes')
  const count = BigInt(units)
  if (count < 0n || count >= 1n << 64n) throw new RangeError('units are a whole number of 8 bytes')
  const said = new Uint8Array(RUN_SAID_BYTES)
  said.set(tagged('chronolog-run-result/v1', saltBytes(salt), resultOfRun))
  new DataView(said.buffer).setBigUint64(32, count)
  return said
}

/** What checkers say where the run is fine and the claimed output can't be had, or is another. Nobody may claim it. */
export const saidUndelivered = (): Uint8Array => new Uint8Array(RUN_SAID_BYTES).fill(0xff)

// ---------------------------------------------------------------------------
// Openings
// ---------------------------------------------------------------------------

/** Shows a sealed request to checkers, each with an ML-KEM-768 key of their own. They then can read its input and its output. */
export async function makeOpening(requestId: string, key: Uint8Array, checkers: readonly { readonly to: string; readonly key: Uint8Array }[]): Promise<Uint8Array> {
  if (checkers.length < 1 || checkers.length > MAX_RUN_OPENING_WRAPS || new Set(checkers.map(({ to }) => to)).size !== checkers.length) {
    throw new RunFormatError('invalid_opening', `1 to ${MAX_RUN_OPENING_WRAPS} checkers, each once`)
  }
  const request = idBytes(requestId)
  const wraps = await Promise.all(checkers.map(async ({ to, key: theirs }) => {
    const { encapsulatedKey, ciphertext } = await mlkemSealBase(theirs, contentKey(key), utf8(RUN_OPENING_FORMAT), concatBytes(request, idBytes(to)))
    return { to, enc: bytesToBase64(encapsulatedKey), wrap: bytesToBase64(ciphertext) }
  }))
  return encode({ format: RUN_OPENING_FORMAT, request: requestId, wraps }, 'invalid_opening')
}

/**
 * The key that an opening gives to `to`, or null: it is malformed, of another request, or not for them. A key
 * that is false shows itself in `openWorkWith`, and such an opening counts as none too.
 */
export async function readOpening(opening: Uint8Array, requestId: string, to: string, secretKey: Uint8Array): Promise<Uint8Array | null> {
  const aad = concatBytes(idBytes(requestId), idBytes(to))
  let mine: { readonly enc: Uint8Array; readonly wrap: Uint8Array } | null = null
  try {
    const { format, request, wraps } = fieldsOf(decode(opening, 'invalid_opening'), ['format', 'request', 'wraps'], 'invalid_opening', 'an opening')
    if (format !== RUN_OPENING_FORMAT || request !== requestId || !Array.isArray(wraps) || wraps.length < 1 || wraps.length > MAX_RUN_OPENING_WRAPS) return null
    const seen = new Set<string>()
    for (const item of wraps as unknown[]) {
      const fields = fieldsOf(item, ['to', 'enc', 'wrap'], 'invalid_opening', 'a wrap')
      const reader = fields.to, enc = bytesOf(fields.enc), wrap = bytesOf(fields.wrap)
      if (!isHash(reader) || seen.has(reader) || enc?.length !== MLKEM_ENCAPSULATED_KEY_BYTES || wrap?.length !== WRAP_BYTES) return null
      seen.add(reader)
      if (reader === to) mine = { enc, wrap }
    }
  } catch (error) {
    if (error instanceof RunFormatError) return null
    throw error
  }
  return mine === null ? null : unwrap(secretKey, mine.enc, mine.wrap, RUN_OPENING_FORMAT, aad)
}
