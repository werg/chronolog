/**
 * The request for a run that a group does on shares (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.1), and the ids that follow from it. `readRunRequest` of `@chronolog/derivations/runs` refuses this
 * form, and has to. The program `groups` reads the same one (`rust/private/groups-program/src/ask.rs`).
 */
import { base64ToBytes, bytesToHex, concatBytes, equalBytes, hexToBytes, JSON_VALUE_LIMITS, throwHostFault, utf8 } from '@chronolog/canonical'
import { MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeBlobDagHash } from '@chronolog/records'
import { readRuns, RunsFormError, type DrawnRuns, type NamedRuns, type Runs } from '../modes.js'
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
  readonly runs: NamedRuns | DrawnRuns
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

/** `value` as a request to three named seats or a drawn group, or a `SplitFormatError`. */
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
  // One owner deals all that is hidden, also what the outputs are masked with (drawn.ts). With several each would have to be sure of the others' dealings (§6.4)
  if (runs.scheme === 'gr32-v1' && runs.owners.length !== 1) throw new SplitFormatError('unsupported', 'a drawn group with the data of several')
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

/** Who was drawn for a request, **as the log has it in its final state**: in the program `groups` the first field of the row `group`, the names in `sits`, and the rows `sealing`. **Only of epoch 0:** in later ones the seats have shares that holders dealt anew, and no session does that yet. */
export interface DrawnSeats {
  readonly asker: Id
  /** All `n` of them, in the order of the draw. */
  readonly names: readonly Id[]
  /** The ML-KEM-768 key of each. Null for somebody who stood no more when the group was drawn. */
  readonly keys: readonly (Uint8Array | null)[]
  /** Places of those who are out of this try, which the group said in the tries before (`out` of the row `group`, a bit for each). Who has no key needn't stand here. */
  readonly out: readonly number[]
}
/** One attempt of a request, by one group, with one circuit. */
export interface SplitRun {
  readonly request: SplitRequest
  /** From 0 to the request's `redos`. Of three named seats each has dealings of its own. In a drawn group it is the field `tries` of the row `group`, and all have the same dealing, which has pads and covers for each of them (drawn.ts). */
  readonly attempt: number
  /** The file that `request.circuit` names. */
  readonly circuit: Uint8Array
  /** For a drawn group, and only then. */
  readonly drawn?: DrawnSeats
}
/**
 * The places in the group, from 0, of those who compute. Of a drawn group these are the first `2c + 1` that have a key and aren't out. The others have shares, and send nothing until one of them is needed: with more than these a liar could compare answers (§2.4).
 * What the sessions call the place of a seat is its place in this list.
 */
export function computing({ request: { runs }, drawn }: SplitRun): readonly number[] {
  if (runs.scheme === 'rep3-v1') return runs.group.named.map((_, i) => i)
  const { n, c } = runs.group.drawn
  if (drawn?.names.length !== n || drawn.keys.length !== n) throw new TypeError('a drawn group comes with all of its seats')
  // An owner knows the pads, and the log shows the masked outputs to everybody
  if (runs.owners[0] !== drawn.asker) throw new SplitFormatError('unsupported', 'a drawn group with the data of somebody else than the asker')
  const some = holders(drawn).slice(0, 2 * c + 1)
  if (some.length < 2 * c + 1) throw new SplitFormatError('unsupported', 'too few of the group are left')
  return some
}
/** Of a drawn group all who can compute, in their order. */
export const holders = ({ keys, out }: DrawnSeats): readonly number[] => keys.flatMap((key, seat) => key === null || out.includes(seat) ? [] : [seat])
/** All that names the attempt, in one order. */
function named(run: SplitRun): Uint8Array {
  const { request, attempt, circuit, drawn } = run, { runs } = request
  if (!Number.isSafeInteger(attempt) || attempt < 0 || attempt > runs.redos) throw new RangeError('the request has no such attempt')
  const name = contentHash(circuit)
  if (`cas:sha256-${bytesToHex(name)}` !== request.circuit) throw new SplitFormatError('invalid_circuit', 'not the one that the request names')
  const seats = runs.scheme === 'rep3-v1' ? runs.group.named.map(idBytes) : [Uint8Array.from(computing(run)), ...drawn!.names.map(idBytes)]
  return concatBytes(idBytes(splitRequestId(request)), u32be(attempt), ...seats, name)
}
/** The engine's `context`: no two runs have the same. Pair keys and outputs are bound to it. */
export const splitContext = (run: SplitRun): Uint8Array => hashOf('chronolog-split-context/v1', named(run))

/**
 * What stands for a run that is done, from the outputs' hashes **that the log agreed on**, one for each seat of the group. What one seat heard of the others can be a liar's. Of three named seats the program `groups` has the same
 * hash (`entry::done_hash`). Of a drawn group those who didn't compute have null, which stands here as 32 zeros.
 */
export function splitDoneLeaf(run: SplitRun, outputs: readonly (Uint8Array | null)[]): Uint8Array {
  const { runs } = run.request, seats = runs.scheme === 'rep3-v1' ? runs.group.named.length : runs.group.drawn.n
  if (outputs.length !== seats || !outputs.every(h => h === null ? runs.scheme === 'gr32-v1' : h.length === 32)) throw new TypeError('one hash for each seat')
  return hashOf('chronolog-split-done/v1', named(run), ...outputs.map(h => h ?? new Uint8Array(32)))
}
