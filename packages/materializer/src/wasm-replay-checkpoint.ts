/**
 * A checkpoint that names the last one whose memory was saved, and what each step since was given
 * (docs/WASI_PROCESSES.md, "What a step saves"). A device that keeps the instance goes on in it. Any other
 * takes the saved checkpoint and makes those steps again: they read nothing but what is recorded here, so
 * they end where they ended before.
 */
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'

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
const same = (a: JsonValue | undefined, b: JsonValue): boolean => a !== undefined && (a === b || canonicalJson(a) === canonicalJson(b))

function difference(before: Fields, now: Fields): { set?: Fields; gone?: string[] } | undefined {
  const set = Object.fromEntries(Object.entries(now).filter(([name, value]) => !same(Object.hasOwn(before, name) ? before[name] : undefined, value)))
  const gone = Object.keys(before).filter(name => !Object.hasOwn(now, name)).sort()
  if (Object.keys(set).length === 0 && gone.length === 0) return undefined
  return { ...(Object.keys(set).length > 0 ? { set } : {}), ...(gone.length > 0 ? { gone } : {}) }
}

/** The bytes of a checkpoint's node, which links `base` alone; undefined where they are more than one may hold. */
export function encodeReplayCheckpoint({ base, steps }: ReplayCheckpoint): Uint8Array | undefined {
  let before = NOTHING
  const stored = steps.map(step => {
    const row: Record<string, unknown> = { used: step.used }
    for (const part of PARTS) {
      const changed = difference(before[part], step[part])
      if (changed !== undefined) row[part] = changed
    }
    before = step
    return row
  })
  try { return utf8(canonicalJson({ format: WASM_REPLAY_CHECKPOINT_FORMAT, base, steps: stored } as unknown as JsonValue, LIMITS)) } catch { return undefined }
}

/** The checkpoint in a node: null if it is another kind of node, undefined if it is none that `encodeReplayCheckpoint` gives. */
export function readReplayCheckpoint(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): ReplayCheckpoint | null | undefined {
  let parsed: { readonly format?: unknown; readonly base?: unknown; readonly steps?: unknown }
  try { parsed = JSON.parse(decodeUtf8(node.bytes)) as typeof parsed } catch { return null }
  if (!isFields(parsed) || parsed.format !== WASM_REPLAY_CHECKPOINT_FORMAT) return null
  if (typeof parsed.base !== 'string' || !CAS_REF_RE.test(parsed.base) || node.links.length !== 1 || node.links[0] !== parsed.base.slice(-64) ||
      !Array.isArray(parsed.steps) || parsed.steps.length === 0 || parsed.steps.length > REPLAY_MAX_STEPS) return undefined
  let before = NOTHING, fuel = 0
  const steps: ReplayStep[] = []
  for (const row of parsed.steps as Partial<StoredStep>[]) {
    if (!isFields(row) || !Number.isSafeInteger(row.used) || (row.used as number) < 0) return undefined
    fuel += row.used as number
    const step: Record<string, unknown> = { used: row.used }
    for (const part of PARTS) {
      const changed = row[part]
      if (changed !== undefined && !isFields(changed)) return undefined
      const { set = {}, gone = [] } = changed ?? {}
      if (!isFields(set) || !Array.isArray(gone)) return undefined
      step[part] = Object.fromEntries(Object.entries({ ...before[part], ...set }).filter(([name]) => !gone.includes(name)))
    }
    const read = step as unknown as ReplayStep
    before = read
    steps.push(read)
  }
  const checkpoint = { base: parsed.base, steps }
  // One checkpoint has one encoding
  const encoded = fuel > REPLAY_MAX_FUEL ? undefined : encodeReplayCheckpoint(checkpoint)
  return encoded !== undefined && decodeUtf8(encoded) === decodeUtf8(node.bytes) ? checkpoint : undefined
}

/** The saved checkpoint (its hash) a node names if it is one of these: what a device fetches ahead of a step from there. */
export function replayBase(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): string | undefined {
  // These are JSON; other nodes may hold bytes that are no text
  if (node.bytes[0] !== 0x7b || node.bytes.byteLength > LIMITS.maxBytes) return undefined
  return readReplayCheckpoint(node)?.base.slice(-64)
}
