/**
 * A checkpoint that names the last one whose memory was saved, and what each step since was given
 * (docs/WASI_PROCESSES.md, "What a step saves"). A device that keeps the instance goes on in it. Any other
 * takes the saved checkpoint and makes those steps again: they read nothing but what is recorded here, so
 * they end where they ended before.
 */
import { decodeUtf8, equalBytes, setOwn, utf8 } from '@chronolog/canonical'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import { jsonSize, sameJson, settleJson, withinJson, type JsonSize } from './settled-json.js'

export const WASM_REPLAY_CHECKPOINT_FORMAT = 'chronolog-wasm-replay-checkpoint/v1' as const

const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

/** The most a device repeats to go on from one: fuel that all its steps used, and their number. */
export const REPLAY_MAX_FUEL = 500_000_000, REPLAY_MAX_STEPS = 32
const LIMITS = { maxBytes: 32 * 1024, maxNodes: 4096, maxDepth: 24 }

type Fields = Readonly<Record<string, JsonValue>>

/** What a step was given, all but its checkpoint, and the fuel it used. */
export interface ReplayStep {
  readonly descriptor: Fields
  readonly quantum: Fields
  /** Its clock, operation and context (`inputs` of the run beside `quantum`). */
  readonly rest: Fields
  readonly used: number
}

export interface ReplayCheckpoint {
  /** The saved checkpoint the first step began from. */
  readonly base: string
  readonly steps: readonly ReplayStep[]
}

const PARTS = ['descriptor', 'quantum', 'rest'] as const
/** A step as it is stored: of each part the fields that differ from the step before, and the names of those it lacks. */
type StoredStep = { readonly used: number } & { readonly [K in typeof PARTS[number]]?: { readonly set?: Fields; readonly gone?: readonly string[] } }

const NOTHING: Omit<ReplayStep, 'used'> = { descriptor: {}, quantum: {}, rest: {} }
const isFields = (value: unknown): value is Fields => value !== null && typeof value === 'object' && !Array.isArray(value)

/** What `now` has that `before` has not: `now` itself, of `before`'s values and settled ones, with the difference as it is stored. */
function change(before: Fields, now: Fields): { readonly now: Fields; readonly stored?: { readonly set?: Fields; readonly gone?: readonly string[] } } {
  const set: Record<string, JsonValue> = {}, kept: Record<string, JsonValue> = {}
  for (const [name, value] of Object.entries(now)) {
    const known = Object.hasOwn(before, name)
    if (known && sameJson(before[name], value)) { setOwn(kept, name, before[name]!); continue }
    const own = settleJson(value)
    setOwn(set, name, own)
    setOwn(kept, name, own)
  }
  const gone = Object.keys(before).filter(name => !Object.hasOwn(now, name)).sort(), changed = Object.keys(set).length > 0
  if (!changed && gone.length === 0) return { now: before }
  return { now: kept, stored: { ...(changed ? { set } : {}), ...(gone.length > 0 ? { gone } : {}) } }
}

/** One of these as a device goes on from it: each step adds its own row to the text of the others. */
export interface ReplayNote extends ReplayCheckpoint {
  /** What all its steps used. */
  readonly fuel: number
  readonly rows: string
  /** What the rows take. */
  readonly size: JsonSize
}

/** The checkpoint `base` with no step after it, which is stored as itself. */
export const replayNote = (base: string): ReplayNote => ({ base, steps: [], fuel: 0, rows: '', size: { bytes: 0, nodes: 0, depth: 0 } })

/** `note` after one more step; undefined where that is more than one may hold. The step can change afterwards. */
export function addReplayStep(note: ReplayNote, step: ReplayStep): ReplayNote | undefined {
  const fuel = note.fuel + step.used, before = note.steps.at(-1) ?? NOTHING
  if (note.steps.length >= REPLAY_MAX_STEPS || fuel > REPLAY_MAX_FUEL) return undefined
  try {
    const row: Record<string, JsonValue> = { used: step.used }, now: Record<string, Fields> = {}
    for (const part of PARTS) {
      const changed = change(before[part], step[part])
      now[part] = changed.now
      if (changed.stored !== undefined) row[part] = changed.stored
    }
    const added = jsonSize(row), first = note.steps.length === 0, size = {
      bytes: note.size.bytes + added.bytes + (first ? 0 : 1), nodes: note.size.nodes + added.nodes, depth: Math.max(note.size.depth, added.depth),
    }
    const made = { base: note.base, steps: [...note.steps, { ...now, used: step.used } as unknown as ReplayStep], fuel, size }
    // The list of rows is a value of its own, and they lie two deep
    const whole = { bytes: allButRows(note.base).length + size.bytes, nodes: size.nodes + 4, depth: size.depth + 2 }
    return withinJson(whole, LIMITS) ? { ...made, rows: `${note.rows}${first ? '' : ','}${canonicalJson(row, LIMITS)}` } : undefined
  } catch (error) {
    if (error instanceof ProtocolError) return undefined
    throw error
  }
}

/** All of its text but the rows. */
const allButRows = (base: string): string => canonicalJson({ format: WASM_REPLAY_CHECKPOINT_FORMAT, base, steps: [] })

/** The bytes of the node of `note`, which links its base alone. */
export const replayBytes = ({ base, rows }: ReplayNote): Uint8Array => utf8(`${allButRows(base).slice(0, -2)}${rows}]}`)

/** The bytes of a checkpoint's node; undefined where they are more than one may hold. */
export function encodeReplayCheckpoint({ base, steps }: ReplayCheckpoint): Uint8Array | undefined {
  let note: ReplayNote | undefined = replayNote(base)
  for (const step of steps) if ((note = addReplayStep(note, step)) === undefined) return undefined
  return replayBytes(note)
}

/** The checkpoint in a node: null if it is another kind of node, undefined if it is none that `encodeReplayCheckpoint` gives. */
export function readReplayCheckpoint(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): ReplayNote | null | undefined {
  let parsed: { readonly format?: unknown; readonly base?: unknown; readonly steps?: unknown }
  try { parsed = JSON.parse(decodeUtf8(node.bytes)) as typeof parsed } catch { return null }
  if (!isFields(parsed) || parsed.format !== WASM_REPLAY_CHECKPOINT_FORMAT) return null
  if (typeof parsed.base !== 'string' || !CAS_REF_RE.test(parsed.base) || node.links.length !== 1 || node.links[0] !== parsed.base.slice(-64) ||
      !Array.isArray(parsed.steps) || parsed.steps.length === 0 || parsed.steps.length > REPLAY_MAX_STEPS) return undefined
  let note = replayNote(parsed.base)
  for (const row of parsed.steps as Partial<StoredStep>[]) {
    if (!isFields(row) || !Number.isSafeInteger(row.used) || (row.used as number) < 0) return undefined
    const step: Record<string, unknown> = { used: row.used }, before = note.steps.at(-1) ?? NOTHING
    for (const part of PARTS) {
      const changed = row[part]
      if (changed !== undefined && !isFields(changed)) return undefined
      const { set = {}, gone = [] } = changed ?? {}
      if (!isFields(set) || !Array.isArray(gone)) return undefined
      step[part] = Object.fromEntries(Object.entries({ ...before[part], ...set }).filter(([name]) => !gone.includes(name)))
    }
    const next = addReplayStep(note, step as unknown as ReplayStep)
    if (next === undefined) return undefined
    note = next
  }
  // One checkpoint has one encoding
  return equalBytes(replayBytes(note), node.bytes) ? note : undefined
}

/** The saved checkpoint (its hash) a node names if it is one of these: what a device fetches ahead of a step from there. */
export function replayBase(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): string | undefined {
  // These are JSON; other nodes may hold bytes that are no text
  if (node.bytes[0] !== 0x7b || node.bytes.byteLength > LIMITS.maxBytes) return undefined
  return readReplayCheckpoint(node)?.base.slice(-64)
}
