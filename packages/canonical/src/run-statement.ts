/**
 * One statement about a run (docs/RUN_STATEMENT.md): 16 fields of bytes, a leaf for each, and a name over the leaves.
 * `proofs/system/run-statement` has the same for the programs that are proved.
 */
import { PROCESS_RULES } from './process-rules.js'
import { utf8 } from './bytes.js'
import { CanonicalError } from './errors.js'
import { sha256Sync } from './sync-hash.js'

/** The first eight are the question, the others the answer. */
export const RUN_FIELDS = ['program', 'rules', 'args', 'input', 'environment', 'grants', 'limits', 'place', 'outcome', 'stdout', 'stderr', 'effects', 'reads', 'state', 'fuel', 'given'] as const
export type RunField = (typeof RUN_FIELDS)[number]
export { PROCESS_RULES }
/** The `rules` of one slice of a job (docs/WASM_NATIVE_JOBS.md): those of a process, by their name. */
export const SLICE_RULES: string = PROCESS_RULES.replace(' ', ' quantum ')
/** The salt of a public run: everybody has its keys. */
export const PUBLIC_RUN: Uint8Array = new Uint8Array(32)

/** A run by its name, and by the names of its question and of its answer. */
export interface RunNames { readonly question: Uint8Array; readonly answer: Uint8Array; readonly run: Uint8Array }
export interface StatedRun extends RunNames { readonly leaves: readonly Uint8Array[] }
/** What opens one field, and says nothing of the others. */
export interface OpenField { readonly key: Uint8Array; readonly bytes: Uint8Array }

const FORM = utf8('chronolog/run/v1')
const concat = (parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}
const u64 = (...values: readonly number[]): Uint8Array => {
  const out = new Uint8Array(8 * values.length), view = new DataView(out.buffer)
  values.forEach((value, i) => {
    if (!Number.isSafeInteger(value) || value < 0) throw new CanonicalError('INVALID_RUN', 'A run has only whole numbers from zero on')
    view.setBigUint64(8 * i, BigInt(value), true)
  })
  return out
}
const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i])

export const runKey = (salt: Uint8Array, field: RunField): Uint8Array => sha256Sync(concat([salt, u64(RUN_FIELDS.indexOf(field))]))
const leafOf = (field: RunField, { key, bytes }: OpenField): Uint8Array => sha256Sync(concat([key, FORM, u64(RUN_FIELDS.indexOf(field), bytes.length), bytes]))
function namesOf(leaves: readonly Uint8Array[]): RunNames {
  const question = sha256Sync(concat(leaves.slice(0, 8))), answer = sha256Sync(concat(leaves.slice(8)))
  return { question, answer, run: sha256Sync(concat([question, answer])) }
}

/** Names a run. A field that isn't given is empty. `salt`: 32 random bytes, new for each run, or `PUBLIC_RUN`. */
export function stateRun(salt: Uint8Array, fields: Readonly<Partial<Record<RunField, Uint8Array>>>): StatedRun {
  if (salt.length !== 32) throw new CanonicalError('INVALID_RUN', 'A salt has 32 bytes')
  const leaves = RUN_FIELDS.map(field => leafOf(field, { key: runKey(salt, field), bytes: fields[field] ?? new Uint8Array() }))
  return { leaves, ...namesOf(leaves) }
}

const number = (value: number): Uint8Array => {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, value, true)
  return out
}
/** A run as one hands it to another: all leaves, and the fields that are open. How many these are, then for each its number, key, length and bytes, in the order of the numbers. */
export function handOverRun(leaves: readonly Uint8Array[], open: Readonly<Partial<Record<RunField, OpenField>>>): Uint8Array {
  const fields = RUN_FIELDS.flatMap((field, i) => {
    const opened = open[field]
    return opened === undefined ? [] : [number(i), opened.key, number(opened.bytes.length), opened.bytes]
  })
  return concat([...leaves, number(fields.length / 4), ...fields])
}
export interface HandedRun extends StatedRun { readonly open: Readonly<Partial<Record<RunField, OpenField>>> }
/** Null: it has another form, or something in it isn't of this run. The fields are parts of `bytes`. */
export function takeRun(bytes: Uint8Array): HandedRun | null {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  if (bytes.length < 516) return null
  const leaves = RUN_FIELDS.map((_, i) => bytes.slice(32 * i, 32 * i + 32)), open: Partial<Record<RunField, OpenField>> = {}
  let at = 516, from = 0
  for (let n = view.getUint32(512, true); n > 0; n--) {
    if (bytes.length < at + 40) return null
    const i = view.getUint32(at, true), end = at + 40 + view.getUint32(at + 36, true), field = RUN_FIELDS[i]
    if (field === undefined || i < from || end > bytes.length) return null
    const opened = { key: bytes.slice(at + 4, at + 36), bytes: bytes.subarray(at + 40, end) }
    if (!same(leafOf(field, opened), leaves[i]!)) return null
    open[field] = opened
    at = end
    from = i + 1
  }
  return at === bytes.length ? { leaves, ...namesOf(leaves), open } : null
}

/** What a proof of a run shows: its name. If the run could take other proofs for shown, then the image by which it did follows, since no program knows its own. */
export const runJournal = (run: Uint8Array, by?: Uint8Array): Uint8Array => by === undefined || by.every(byte => byte === 0) ? run : concat([run, by])

/** The fields that are opened, if they are those of `run`. Null: something here isn't. */
export function openRun(run: Uint8Array, leaves: readonly Uint8Array[], open: Readonly<Partial<Record<RunField, OpenField>>>): Partial<Record<RunField, Uint8Array>> | null {
  if (leaves.length !== 16 || leaves.some(leaf => leaf.length !== 32) || !same(namesOf(leaves).run, run)) return null
  const out: Partial<Record<RunField, Uint8Array>> = {}
  for (const [name, opened] of Object.entries(open)) {
    const field = name as RunField, leaf = leaves[RUN_FIELDS.indexOf(field)]
    if (leaf === undefined || opened.key.length !== 32 || !same(leafOf(field, opened), leaf)) return null
    out[field] = opened.bytes
  }
  return out
}

function text(value: string): Uint8Array {
  if (value.includes('\0')) throw new CanonicalError('INVALID_RUN', 'A program gets no text with a zero in it')
  return utf8(`${value}\0`)
}
/** `args`, as a program gets them. */
export const runArgs = (args: readonly string[]): Uint8Array => concat(args.map(text))
/** `environment`: the time, then the id that random numbers come from, the folder, and each variable, all with a zero after them. The names are in the order of their bytes. */
export function runEnvironment(timeMs: number, id: string, folder: string, variables: Readonly<Record<string, string>>): Uint8Array {
  const sorted = Object.entries(variables).map(([name, value]) => {
    if (name.includes('=')) throw new CanonicalError('INVALID_RUN', 'A variable has no = in its name')
    return { name: utf8(name), all: text(`${name}=${value}`) }
  }).sort((a, b) => {
    const at = a.name.findIndex((byte, i) => byte !== b.name[i])
    return at < 0 ? a.name.length - b.name.length : a.name[at]! - (b.name[at] ?? -1)
  })
  return concat([u64(timeMs), text(id), text(folder), ...sorted.map(v => v.all)])
}
export const runLimits = (fuel: number, memoryBytes: number): Uint8Array => u64(fuel, memoryBytes)
/** `fuel`: all that a run took, and how much of that was for its instructions. The latter is zero for a run that did not exit. */
export const runFuel = (all: number, instructions: number): Uint8Array => u64(all, instructions)

/** How a run ended, by its number. */
export const RUN_ENDS = ['exit', 'signal', 'trapped', 'fuel_exhausted', 'stack_exhausted', 'module_rejected', 'deadlock'] as const
/** `outcome`. Code and signal are zero where a run had none. */
export function runOutcome(end: (typeof RUN_ENDS)[number], code = 0, signal = 0): Uint8Array {
  const out = new Uint8Array(6)
  out[0] = RUN_ENDS.indexOf(end)
  new DataView(out.buffer).setInt32(1, code, true)
  out[5] = signal
  return out
}

/**
 * Added to the number of an end if the run is a slice of a longer one (docs/WASM_NATIVE_JOBS.md). Everybody can prove the last slice of a job from a state of their own making, and it exits like any
 * program. So no slice has an outcome that a whole run can have, and who compares with `exit` refuses it.
 */
const SLICE = 0x80
/** How a slice ended: like its job, or `suspended`, and the job goes on from its `state`. */
export const SLICE_ENDS = [...RUN_ENDS, 'suspended'] as const
/** `outcome` of a slice. For `suspended` the code says what the job waits for. */
export function sliceOutcome(end: (typeof SLICE_ENDS)[number], code = 0, signal = 0): Uint8Array {
  const out = runOutcome('exit', code, signal)
  out[0] = SLICE | SLICE_ENDS.indexOf(end)
  return out
}
/** What an `outcome` says. Null if no run and no slice has it. */
export function readOutcome(outcome: Uint8Array): { readonly slice: boolean; readonly end: (typeof SLICE_ENDS)[number]; readonly code: number; readonly signal: number } | null {
  const slice = outcome[0]! >= SLICE, end = (slice ? SLICE_ENDS : RUN_ENDS)[outcome[0]! & ~SLICE]
  if (outcome.length !== 6 || end === undefined) return null
  return { slice, end, code: new DataView(outcome.buffer, outcome.byteOffset, 6).getInt32(1, true), signal: outcome[5]! }
}
