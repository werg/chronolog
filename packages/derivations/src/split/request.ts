/**
 * The request for a run that a group does on shares (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.1), and the ids that follow from it. `readRunRequest` of `@chronolog/derivations/runs` refuses this
 * form, and has to. The program `groups` reads the same one (`rust/private/groups-program/src/ask.rs`).
 */
import { base64ToBytes, bytesToHex, concatBytes, equalBytes, hexToBytes, JSON_VALUE_LIMITS, throwHostFault, utf8 } from '@chronolog/canonical'
import { MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeBlobDagHash } from '@chronolog/records'
import { readRuns, RunsFormError, type NamedRuns, type Runs } from '../modes.js'
import { RUN_REQUEST_FORMAT } from '../runs.js'
import { hashOf, idBytes, isId, SplitFormatError, u32be, type Id } from './form.js'

export interface SplitRequest {
  readonly format: typeof RUN_REQUEST_FORMAT
  /** The run id of the public part. */
  readonly run: Id
  /** `cas:sha256-…` of the public part: program, sizes, public inputs. **No hidden input is in it.** */
  readonly work: string
  /** The public part is never sealed. What is hidden comes as dealings. */
  readonly sealed: false
  readonly maxFuel: number
  readonly runs: NamedRuns
  /** `cas:sha256-…` of what the group computes. Each seat checks that it is what the pinned compiler makes of the work, before it takes its seat. */
  readonly circuit: string
  /** How many of the circuit's inputs come from each of `runs.owners`. Those of the first owner are the first ones. */
  readonly gives: readonly number[]
  /** Base64 of the asker's ML-KEM-768 key for this request alone. */
  readonly reply: string
}
/** A request before its work is stored. */
export type SplitDraft = Omit<SplitRequest, 'format' | 'work'>

const LIMITS = { maxBytes: 65_536, maxNodes: 8_192, maxDepth: JSON_VALUE_LIMITS.maxDepth }
const isRef = (value: unknown): value is string => typeof value === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value)
const FIELDS = ['format', 'run', 'work', 'sealed', 'maxFuel', 'runs', 'circuit', 'gives', 'reply']

/** `value` as a request to three named seats, or a `SplitFormatError`. */
export function readSplitRequest(value: unknown): SplitRequest {
  const bad = (what: string, options?: ErrorOptions) => new SplitFormatError('invalid_request', what, options)
  const own = value !== null && typeof value === 'object' && !Array.isArray(value) ? Reflect.ownKeys(value) : []
  if (own.length !== FIELDS.length || !FIELDS.every(name => own.includes(name))) throw bad('it has other fields')
  const { format, run, work, sealed, maxFuel, circuit, gives, reply, runs: way } = value as Readonly<Record<string, unknown>>
  if (format !== RUN_REQUEST_FORMAT) throw bad('format')
  if (!isId(run)) throw bad('run')
  if (!isRef(work)) throw bad('work')
  if (sealed !== false) throw bad('sealed')
  if (!Number.isSafeInteger(maxFuel) || (maxFuel as number) < 1) throw bad('maxFuel')
  if (!isRef(circuit)) throw bad('circuit')
  let runs: Runs
  try { runs = readRuns(way) } catch (error) {
    if (error instanceof RunsFormError) throw bad('runs', { cause: error })
    throw error
  }
  if (runs.mode !== 'split') throw bad('mode')
  if (runs.scheme !== 'rep3-v1') throw new SplitFormatError('unsupported', 'a drawn group')
  // Outputs for the log need prepared secrets (§5.6), and a request names no key for anybody else
  if (!runs.opens.every(({ to }) => to === 'reply')) throw new SplitFormatError('unsupported', 'outputs for anybody but the asker')
  if (!Array.isArray(gives) || gives.length !== runs.owners.length || !(gives as unknown[]).every(n => Number.isSafeInteger(n) && (n as number) >= 1)) throw bad('gives')
  if (typeof reply !== 'string' || replyKey(reply) === null) throw bad('reply')
  return { format, run, work, sealed, maxFuel: maxFuel as number, runs, circuit, gives: [...gives as number[]], reply }
}

/** The request for what was stored as `work`. */
export const splitRequest = (draft: SplitDraft, work: string): SplitRequest => readSplitRequest({ ...draft, format: RUN_REQUEST_FORMAT, work })

function replyKey(text: string): Uint8Array | null {
  if (text.length !== 4 * Math.ceil(MLKEM_PUBLIC_KEY_BYTES / 3) || text.includes('-') || text.includes('_')) return null
  try {
    const key = base64ToBytes(text)
    return key.length === MLKEM_PUBLIC_KEY_BYTES ? key : null
  } catch (error) { throwHostFault(error); return null }
}
/** The key that outputs are sealed to. */
export function replyKeyOf(request: SplitRequest): Uint8Array {
  const key = replyKey(request.reply)
  if (key === null) throw new SplitFormatError('invalid_request', 'reply')
  return key
}

const textOf = (value: object): Uint8Array => utf8(canonicalJson(value as JsonValue, LIMITS))

/** The bytes that a request's id is the hash of. The entry `ask` of the program `groups` brings them. Its format stands before them in the hash, and not in them. */
export function splitRequestText(request: SplitRequest): Uint8Array {
  const { format: _, ...rest } = readSplitRequest(request)
  return textOf(rest)
}
/** The request of `splitRequestText`, or a `SplitFormatError` where the bytes aren't the one writing of it. */
export function parseSplitRequest(text: Uint8Array): SplitRequest {
  let value: unknown
  try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(text)) } catch (error) {
    throwHostFault(error)
    throw new SplitFormatError('invalid_request', 'no JSON', { cause: error })
  }
  const request = readSplitRequest(value !== null && typeof value === 'object' ? { ...value, format: RUN_REQUEST_FORMAT } : value)
  if (!equalBytes(splitRequestText(request), text)) throw new SplitFormatError('invalid_request', 'written in another way')
  return request
}
/** What names a request. Hashed as `runRequestId` does. */
export const splitRequestId = (request: SplitRequest): Id => bytesToHex(hashOf(RUN_REQUEST_FORMAT, splitRequestText(request)))
/** What dealings are bound to: all of the request but the name of its public part, as in `runDraftId`. Takes a draft or a request. */
export function splitDraftId({ run, sealed, maxFuel, runs, circuit, gives, reply }: SplitDraft): Id {
  const { format: _, work: _work, ...draft } = splitRequest({ run, sealed, maxFuel, runs, circuit, gives, reply }, `cas:sha256-${'0'.repeat(64)}`)
  return bytesToHex(hashOf('chronolog-run-draft/v1', textOf(draft)))
}

/** What a log calls these bytes as content, as in `cas:sha256-…` and as `putBlobDag` stores them. It isn't their SHA-256, and only by this name can an entry declare them. */
export const contentHash = (bytes: Uint8Array): Uint8Array => hexToBytes(computeBlobDagHash(bytes))

/** One attempt of a request, by one group, with one circuit. */
export interface SplitRun {
  readonly request: SplitRequest
  /** From 0 to the request's `redos`. Each has dealings and seats of its own. */
  readonly attempt: number
  /** The file that `request.circuit` names. */
  readonly circuit: Uint8Array
}
/** All that names the attempt, in one order. */
function named({ request, attempt, circuit }: SplitRun): Uint8Array {
  if (!Number.isSafeInteger(attempt) || attempt < 0 || attempt > request.runs.redos) throw new RangeError('the request has no such attempt')
  const name = contentHash(circuit)
  if (`cas:sha256-${bytesToHex(name)}` !== request.circuit) throw new SplitFormatError('invalid_circuit', 'not the one that the request names')
  return concatBytes(idBytes(splitRequestId(request)), u32be(attempt), ...request.runs.group.named.map(idBytes), name)
}
/** The engine's `context`: no two runs have the same. Pair keys and outputs are bound to it. */
export const splitContext = (run: SplitRun): Uint8Array => hashOf('chronolog-split-context/v1', named(run))

/** What stands for a run that is done, from the three sealed outputs' hashes **that the log agreed on**. What one seat heard of the others can be a liar's. The program `groups` compares the same hash (`entry::done_hash`). */
export function splitDoneLeaf(run: SplitRun, outputs: readonly Uint8Array[]): Uint8Array {
  if (outputs.length !== run.request.runs.group.named.length || !outputs.every(h => h.length === 32)) throw new TypeError('one hash for each seat')
  return hashOf('chronolog-split-done/v1', named(run), ...outputs)
}
