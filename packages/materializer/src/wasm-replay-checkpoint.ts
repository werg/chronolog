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

/**
 * The most a device repeats to go on from one. A small waiting step leaves a job that may rest there for long, so whoever
 * opens it repeats little (`REPLAY_MAX_FUEL`). While a job runs, the bound is what saving would have spared: a device that
 * comes anew fetches the whole memory, so it may repeat for about as long as that takes (`replayQuantumFuel`). Every part
 * of this follows from the step, never from the device (docs/FASTER_STARTS.md, "Measurements").
 */
export const REPLAY_MAX_FUEL = 500_000_000, REPLAY_MAX_QUANTUM_FUEL = 4_000_000_000, REPLAY_MAX_STEPS = 128
/** Fuel for each byte of memory: at about 1 fuel a nanosecond, what fetching that byte takes at 15 MB/s. */
export const REPLAY_FUEL_PER_BYTE = 64
/** The most fuel that is repeated at all: what a job with this much memory, or more, repeats. */
export const REPLAY_MOST_QUANTUM_FUEL = 1024 * 1024 * 1024 * REPLAY_FUEL_PER_BYTE
/** The most fuel a job with `memoryBytes` of memory repeats. */
export const replayQuantumFuel = (memoryBytes: number): number =>
  Math.max(REPLAY_MAX_QUANTUM_FUEL, Math.min(memoryBytes * REPLAY_FUEL_PER_BYTE, REPLAY_MOST_QUANTUM_FUEL))
/**
 * The most processes of a job with which a step is noted: those that have run since the saved checkpoint, each of
 * which every device keeps in an instance of its own while the job goes on, however much memory they have. Below the
 * most instances that are kept (16).
 */
export const REPLAY_MAX_PROCESSES = 8
const LIMITS = { maxBytes: 64 * 1024, maxNodes: 8192, maxDepth: 24 }
const HEX64 = /^[0-9a-f]{64}$/u

type Fields = Readonly<Record<string, JsonValue>>

/** What a step was given, all but its checkpoint, the fuel it used, and optional hash of its staged effects. */
export interface ReplayStep {
  readonly descriptor: Fields
  readonly quantum: Fields
  /** Its clock, operation and context (`inputs` of the run beside `quantum`). */
  readonly rest: Fields
  readonly used: number
  /** SHA-256 of canonical JSON `{ commands, writes }` when the step produced drive commands or topic writes. */
  readonly effectsHash?: string
  /** Sorted unique CAS hashes of blobs referenced by staged commands or writes, linked from the note node. */
  readonly effectRefs?: readonly string[]
  /** True when the step ended with `waitReason: 'quantum'` (may repeat up to `REPLAY_MAX_QUANTUM_FUEL`). */
  readonly quantumStep?: boolean
}

export interface ReplayCheckpoint {
  /** The saved checkpoint the first step began from, or null when step 0 started fresh (no prior checkpoint). */
  readonly base: string | null
  readonly steps: readonly ReplayStep[]
}

const PARTS = ['descriptor', 'quantum', 'rest'] as const
/** A step as it is stored: of each part the fields that differ from the step before, and the names of those it lacks. */
type StoredStep = { readonly used: number; readonly effects?: string; readonly effectRefs?: readonly string[]; readonly q?: true } & { readonly [K in typeof PARTS[number]]?: { readonly set?: Fields; readonly gone?: readonly string[] } }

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

/** The checkpoint `base` (or fresh start `null`) with no step after it, which is stored as itself. */
export const replayNote = (base: string | null): ReplayNote => ({ base, steps: [], fuel: 0, rows: '', size: { bytes: 0, nodes: 0, depth: 0 } })

/** Collect all CAS hashes referenced by `value` (drive roots, delivery blobs, etc.). */
function collectCasRefs(value: JsonValue | undefined, out: Set<string>): void {
  if (typeof value === 'string') {
    if (CAS_REF_RE.test(value)) out.add(value.slice(-64))
  } else if (Array.isArray(value)) {
    for (const item of value as readonly JsonValue[]) collectCasRefs(item, out)
  } else if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value)) collectCasRefs(v, out)
  }
}

/** A body that came over HTTP and is too large for its delivery is named in the delivery's text (`bodyRef`). */
function collectBodyRefs(value: unknown, out: Set<string>): void {
  if (value === null || typeof value !== 'object') return
  for (const [name, item] of Object.entries(value)) {
    if (name === 'bodyRef' && typeof item === 'string' && CAS_REF_RE.test(item)) out.add(item.slice(-64))
    else collectBodyRefs(item, out)
  }
}
function collectDeliveredBodies(deliveries: JsonValue, out: Set<string>): void {
  if (!Array.isArray(deliveries)) return
  for (const delivery of deliveries as readonly JsonValue[]) {
    if (!isFields(delivery) || delivery.kind !== 'http' || typeof delivery.data !== 'string') continue
    try { collectBodyRefs(JSON.parse(delivery.data), out) } catch { /* no program reads a body out of this */ }
  }
}

/**
 * The sorted unique CAS links a replay checkpoint node must carry: its `base` (when non-null),
 * plus any CAS refs in each step's `rest.context` (e.g. drive `treeRoot`) and `quantum.deliveries`.
 * Package refs in `descriptor.packages` are intentionally NOT linked (they remain lazy, as in descriptors).
 */
export function replayLinks(note: ReplayCheckpoint): string[] {
  const links = new Set<string>()
  if (note.base !== null && CAS_REF_RE.test(note.base)) links.add(note.base.slice(-64))
  for (const step of note.steps) {
    if (step.rest.context !== undefined) collectCasRefs(step.rest.context, links)
    if (step.quantum.deliveries !== undefined) {
      collectCasRefs(step.quantum.deliveries, links)
      collectDeliveredBodies(step.quantum.deliveries, links)
    }
    if (step.effectRefs !== undefined) for (const hash of step.effectRefs) if (HEX64.test(hash)) links.add(hash)
  }
  return [...links].sort()
}

/** `note` after one more step; undefined where that is more than one may hold. The step can change afterwards. */
export function addReplayStep(note: ReplayNote, step: ReplayStep, maxFuel: number = REPLAY_MOST_QUANTUM_FUEL): ReplayNote | undefined {
  const fuel = note.fuel + step.used, before = note.steps.at(-1) ?? NOTHING
  if (note.steps.length >= REPLAY_MAX_STEPS || fuel > maxFuel) return undefined
  if (step.effectsHash !== undefined && !HEX64.test(step.effectsHash)) return undefined
  const effectRefs = step.effectRefs === undefined || step.effectRefs.length === 0 ? undefined : [...new Set(step.effectRefs)].sort()
  if (effectRefs !== undefined && !effectRefs.every(hash => HEX64.test(hash))) return undefined
  try {
    const row: Record<string, JsonValue> = {
      used: step.used,
      ...(step.effectsHash === undefined ? {} : { effects: step.effectsHash }),
      ...(effectRefs === undefined ? {} : { effectRefs }),
      ...(step.quantumStep === true ? { q: true } : {}),
    }
    const now: Record<string, Fields> = {}
    for (const part of PARTS) {
      const changed = change(before[part], step[part])
      now[part] = changed.now
      if (changed.stored !== undefined) row[part] = changed.stored
    }
    const added = jsonSize(row), first = note.steps.length === 0, size = {
      bytes: note.size.bytes + added.bytes + (first ? 0 : 1), nodes: note.size.nodes + added.nodes, depth: Math.max(note.size.depth, added.depth),
    }
    const storedStep: ReplayStep = {
      ...(now as unknown as Pick<ReplayStep, 'descriptor' | 'quantum' | 'rest'>),
      used: step.used,
      ...(step.effectsHash === undefined ? {} : { effectsHash: step.effectsHash }),
      ...(effectRefs === undefined ? {} : { effectRefs }),
      ...(step.quantumStep === true ? { quantumStep: true } : {}),
    }
    const made = { base: note.base, steps: [...note.steps, storedStep], fuel, size }
    // The list of rows is a value of its own, and they lie two deep
    const whole = { bytes: allButRows(note.base).length + size.bytes, nodes: size.nodes + 4, depth: size.depth + 2 }
    return withinJson(whole, LIMITS) ? { ...made, rows: `${note.rows}${first ? '' : ','}${canonicalJson(row, LIMITS)}` } : undefined
  } catch (error) {
    if (error instanceof ProtocolError) return undefined
    throw error
  }
}

/** All of its text but the rows. */
const allButRows = (base: string | null): string => canonicalJson({ format: WASM_REPLAY_CHECKPOINT_FORMAT, base, steps: [] })

/** The bytes of the node of `note`. */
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
  if ((parsed.base !== null && (typeof parsed.base !== 'string' || !CAS_REF_RE.test(parsed.base))) ||
      !Array.isArray(parsed.steps) || parsed.steps.length === 0 || parsed.steps.length > REPLAY_MAX_STEPS) return undefined
  let note = replayNote(parsed.base)
  for (const row of parsed.steps as Partial<StoredStep>[]) {
    if (!isFields(row) || !Number.isSafeInteger(row.used) || (row.used as number) < 0) return undefined
    if (row.effects !== undefined && (typeof row.effects !== 'string' || !HEX64.test(row.effects))) return undefined
    if (row.effectRefs !== undefined && (!Array.isArray(row.effectRefs) || row.effectRefs.length === 0 || !row.effectRefs.every((h, i, arr) => typeof h === 'string' && HEX64.test(h) && (i === 0 || arr[i - 1]! < h)))) return undefined
    if (row.q !== undefined && row.q !== true) return undefined
    const step: Record<string, unknown> = {
      used: row.used,
      ...(row.effects === undefined ? {} : { effectsHash: row.effects }),
      ...(row.effectRefs === undefined ? {} : { effectRefs: row.effectRefs }),
      ...(row.q === true ? { quantumStep: true } : {}),
    }
    const before = note.steps.at(-1) ?? NOTHING
    for (const part of PARTS) {
      const changed = row[part]
      if (changed !== undefined && !isFields(changed)) return undefined
      const { set = {}, gone = [] } = changed ?? {}
      if (!isFields(set) || !Array.isArray(gone)) return undefined
      step[part] = Object.fromEntries(Object.entries({ ...before[part], ...set }).filter(([name]) => !gone.includes(name)))
    }
    const maxFuel = row.q === true ? REPLAY_MOST_QUANTUM_FUEL : REPLAY_MAX_FUEL
    const next = addReplayStep(note, step as unknown as ReplayStep, maxFuel)
    if (next === undefined) return undefined
    note = next
  }
  const expectedLinks = replayLinks(note)
  if (node.links.length !== expectedLinks.length || node.links.some((link, i) => link !== expectedLinks[i])) return undefined
  // One checkpoint has one encoding
  return equalBytes(replayBytes(note), node.bytes) ? note : undefined
}

/** The saved checkpoint (its hash) a node names if it is one of these: what a device fetches ahead of a step from there. */
export function replayBase(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): string | undefined {
  // These are JSON; other nodes may hold bytes that are no text
  if (node.bytes[0] !== 0x7b || node.bytes.byteLength > LIMITS.maxBytes) return undefined
  const base = readReplayCheckpoint(node)?.base
  return base == null ? undefined : base.slice(-64)
}
