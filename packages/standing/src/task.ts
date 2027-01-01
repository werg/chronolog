/**
 * Standing tasks: the record, its ids, what a slot adds to the run, and its leaf. docs/PRIVATE_COMPUTE_PHASE2-4.md §4
 * is the specification. Hashes, references and canonical JSON are as in `@chronolog/derivations/runs`.
 */
import { areSteps, bytesToHex, concatBytes, hexToBytes, JSON_VALUE_LIMITS, sha256Sync, throwHostFault, utf8, type Path } from '@chronolog/canonical'
import { RUN_SAID_BYTES, type RunWorkRecord } from '@chronolog/derivations/runs'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'

export const TASK_FORMAT = 'chronolog-task/v1'
export const MAX_TASK_STANDBYS = 3
export const MAX_TASK_READS = 16
export const MAX_TASK_FETCHES = 16
export const MIN_TASK_EVERY_MS = 60_000
export const MIN_TASK_GRACE_MS = 60_000
/** How far ahead a task may end. From when it is asked for, which whoever takes it up compares. */
export const MAX_TASK_MS = 366 * 24 * 3_600_000

/** A row of a domain, in this log or another one. */
export interface TaskRow { readonly log: string; readonly domain: string; readonly path: Path }
export type TaskWhen =
  | { readonly every: number; readonly first: number }
  | { readonly row: TaskRow; readonly atMost: number; readonly per: number }
/** Who runs it. The split form comes with its own phase. */
export interface TaskRuns { readonly mode: 'trusted'; readonly executor: string; readonly standby: readonly string[] }
export interface TaskActs { readonly most: number; readonly waitMs: number; readonly lateMs: number }

export interface StandingTask {
  readonly format: typeof TASK_FORMAT
  /** `cas:sha256-…` of the work; of a sealed task, of its box. */
  readonly work: string
  /** The run id of the work's record; of a sealed task, its commitment. */
  readonly base: string
  readonly sealed: boolean
  /** For each slot. */
  readonly maxFuel: number
  readonly runs: TaskRuns
  readonly when: TaskWhen
  readonly reads: readonly TaskRow[]
  /** The requests to outside that the program may make, by name. */
  readonly fetch: readonly string[]
  /** The output's file `carry` is the next slot's input. */
  readonly carry: boolean
  readonly untilMs: number
  readonly graceMs: number
  readonly act: TaskActs | null
}
/** A task before its work is stored: what the boxes are bound to. */
export type TaskDraft = Omit<StandingTask, 'format' | 'work'>

/** Something that isn't in the form of §4, or doesn't open. A fault of this device is never one of these. */
export type TaskFormatCode = 'invalid_task' | 'invalid_slot' | 'unreadable' | 'other_run'
export class TaskFormatError extends Error {
  constructor(readonly code: TaskFormatCode, detail: string, options?: ErrorOptions) {
    super(`${code}: ${detail}`, options)
    this.name = 'TaskFormatError'
  }
}

// ---------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const isHash = (value: unknown): value is string => typeof value === 'string' && HASH.test(value)
const isRef = (value: unknown): value is string => typeof value === 'string' && REF.test(value)
const isWhole = (value: unknown, least: number, most = Number.MAX_SAFE_INTEGER): value is number => Number.isSafeInteger(value) && (value as number) >= least && (value as number) <= most
const once = (values: readonly string[]): boolean => new Set(values).size === values.length

const LIMITS = { maxBytes: 65_536, maxNodes: 8_192, maxDepth: JSON_VALUE_LIMITS.maxDepth }

/** `value` with exactly these fields, or refused. */
function fieldsOf(value: unknown, names: readonly string[], code: TaskFormatCode, what: string): Readonly<Record<string, unknown>> {
  const own = value !== null && typeof value === 'object' && !Array.isArray(value) ? Reflect.ownKeys(value) : []
  if (own.length !== names.length || !names.every(name => own.includes(name))) throw new TaskFormatError(code, `${what} has other fields`)
  return value as Readonly<Record<string, unknown>>
}
/** A list of at most `most`, each of them read. */
function listOf<T>(value: unknown, most: number, code: TaskFormatCode, what: string, read: (item: unknown) => T): readonly T[] {
  if (!Array.isArray(value) || value.length > most) throw new TaskFormatError(code, `${what}: a list of at most ${most}`)
  return Array.from(value as unknown[], read)
}
function encode(value: unknown, code: TaskFormatCode): Uint8Array {
  try { return utf8(canonicalJson(value as JsonValue, LIMITS)) } catch (error) {
    throwHostFault(error)
    throw new TaskFormatError(code, 'no JSON within the limits', { cause: error })
  }
}

/** A path as JSON has it: no bytes and no big integers, which JSON can't say. */
function readPath(value: unknown, code: TaskFormatCode): Path {
  if (!Array.isArray(value) || value.length === 0 || !areSteps(value)) throw new TaskFormatError(code, 'path')
  encode(value, code)
  return value as Path
}
function readRow(value: unknown): TaskRow {
  const { log, domain, path } = fieldsOf(value, ['log', 'domain', 'path'], 'invalid_task', 'a row')
  if (!isHash(log)) throw new TaskFormatError('invalid_task', 'log')
  if (typeof domain !== 'string' || !domain.startsWith('/')) throw new TaskFormatError('invalid_task', 'domain')
  return { log, domain, path: readPath(path, 'invalid_task') }
}

function readWhen(value: unknown, untilMs: number): TaskWhen {
  const bad = (what: string) => new TaskFormatError('invalid_task', what)
  if (value !== null && typeof value === 'object' && Object.hasOwn(value, 'row')) {
    const { row, atMost, per } = fieldsOf(value, ['row', 'atMost', 'per'], 'invalid_task', 'when')
    if (!isWhole(atMost, 1)) throw bad('atMost')
    if (!isWhole(per, 1)) throw bad('per')
    return { row: readRow(row), atMost, per }
  }
  const { every, first } = fieldsOf(value, ['every', 'first'], 'invalid_task', 'when')
  if (!isWhole(every, MIN_TASK_EVERY_MS)) throw bad('every')
  if (!isWhole(first, 0, untilMs)) throw bad('first')
  return { every, first }
}

/** What is left of a task without `format` and `work`, or refused. */
export function readTaskDraft(value: unknown): TaskDraft {
  const bad = (what: string) => new TaskFormatError('invalid_task', what)
  const fields = fieldsOf(value, ['base', 'sealed', 'maxFuel', 'runs', 'when', 'reads', 'fetch', 'carry', 'untilMs', 'graceMs', 'act'], 'invalid_task', 'a task')
  const { base, sealed, maxFuel, carry, untilMs, graceMs } = fields
  if (!isHash(base)) throw bad('base')
  if (typeof sealed !== 'boolean') throw bad('sealed')
  if (!isWhole(maxFuel, 1)) throw bad('maxFuel')
  const runs = fieldsOf(fields.runs, ['mode', 'executor', 'standby'], 'invalid_task', 'runs')
  const { mode, executor } = runs
  if (mode !== 'trusted') throw bad('mode')
  if (!isHash(executor)) throw bad('executor')
  const standby = listOf(runs.standby, MAX_TASK_STANDBYS, 'invalid_task', 'standby', item => {
    if (!isHash(item)) throw bad('standby')
    return item
  })
  // One who stood there twice would have two turns
  if (!once([executor, ...standby])) throw bad('each seat is another one')
  if (!isWhole(untilMs, 1)) throw bad('untilMs')
  const when = readWhen(fields.when, untilMs)
  const reads = listOf(fields.reads, MAX_TASK_READS, 'invalid_task', 'reads', readRow)
  const fetch = listOf(fields.fetch, MAX_TASK_FETCHES, 'invalid_task', 'fetch', item => {
    if (typeof item !== 'string' || item === '') throw bad('fetch')
    return item
  })
  if (!once(fetch)) throw bad('fetch: each name once')
  if (typeof carry !== 'boolean') throw bad('carry')
  if (!isWhole(graceMs, MIN_TASK_GRACE_MS)) throw bad('graceMs')
  let act: TaskActs | null = null
  if (fields.act !== null) {
    const { most, waitMs, lateMs } = fieldsOf(fields.act, ['most', 'waitMs', 'lateMs'], 'invalid_task', 'act')
    if (!isWhole(most, 0, 65_536)) throw bad('most')
    if (!isWhole(waitMs, 0)) throw bad('waitMs')
    if (!isWhole(lateMs, 1)) throw bad('lateMs')
    act = { most, waitMs, lateMs }
  }
  const draft: TaskDraft = { base, sealed, maxFuel, runs: { mode, executor, standby }, when, reads, fetch, carry, untilMs, graceMs, act }
  encode(draft, 'invalid_task')
  return draft
}

/** `value` as a task, or refused (`invalid_task`). That it ends within `MAX_TASK_MS` is for whoever knows the time. */
export function readTask(value: unknown): StandingTask {
  const own = value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Readonly<Record<string, unknown>> : {}
  const { format, work, ...draft } = own
  if (format !== TASK_FORMAT) throw new TaskFormatError('invalid_task', 'format')
  if (!isRef(work)) throw new TaskFormatError('invalid_task', 'work')
  return { format: TASK_FORMAT, work, ...readTaskDraft(draft) }
}
/** The task for what was stored as `work`: the work, or the box of `sealTaskWork`. */
export const standingTask = (draft: TaskDraft, work: string): StandingTask => readTask({ ...draft, format: TASK_FORMAT, work })

// ---------------------------------------------------------------------------
// Ids
// ---------------------------------------------------------------------------

const tagged = (tag: string, ...parts: readonly Uint8Array[]): Uint8Array => sha256Sync(concatBytes(utf8(`${tag}\0`), ...parts))

/** What names a task. The order of its keys doesn't matter. */
export function taskId(task: StandingTask): string {
  const { format: _, ...rest } = readTask(task)
  return bytesToHex(tagged(TASK_FORMAT, encode(rest, 'invalid_task')))
}
/** What the boxes of a task are bound to: all of it but the box's own name. Takes a draft or a task. */
export function taskDraftId(task: TaskDraft): string {
  const { base, sealed, maxFuel, runs, when, reads, fetch, carry, untilMs, graceMs, act } = task
  const draft = readTaskDraft({ base, sealed, maxFuel, runs, when, reads, fetch, carry, untilMs, graceMs, act })
  return bytesToHex(tagged('chronolog-task-draft/v1', encode(draft, 'invalid_task')))
}
/** All seats in their order: the executor is seat 0. */
export const seatsOf = ({ runs }: Pick<TaskDraft, 'runs'>): readonly string[] => [runs.executor, ...runs.standby]

/** Eight bytes, the highest first. */
export function u64be(n: number): Uint8Array {
  if (!isWhole(n, 0)) throw new RangeError('a slot has a whole number')
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n))
  return out
}

// ---------------------------------------------------------------------------
// The run of a slot
// ---------------------------------------------------------------------------

/** A row as the slot read it: in the state with this root, as content. `value` is null where that state has no such row. */
export interface SlotRow { readonly root: string; readonly path: Path; readonly value: string | null }
/** What a slot adds to the run. Its rows stand in the order of the task's `reads`. */
export interface SlotInput {
  readonly n: number
  readonly due: number
  readonly rows: readonly SlotRow[]
  /** References of the receipts of what it asked outside. */
  readonly receipts: readonly string[]
  /** Reference of the file `carry` of the slot before, or null. */
  readonly carry: string | null
}
type Fresh = Pick<SlotInput, 'rows' | 'receipts' | 'carry'>

/** As many receipts as one slot may have. */
export const MAX_SLOT_RECEIPTS = 256

function readFresh({ rows, receipts, carry }: { readonly [name in keyof Fresh]: unknown }): Fresh {
  const bad = (what: string) => new TaskFormatError('invalid_slot', what)
  if (carry !== null && !isRef(carry)) throw bad('carry')
  return {
    rows: listOf(rows, MAX_TASK_READS, 'invalid_slot', 'rows', item => {
      const { root, path, value } = fieldsOf(item, ['root', 'path', 'value'], 'invalid_slot', 'a row')
      if (!isHash(root)) throw bad('root')
      if (value !== null && !isRef(value)) throw bad('value')
      return { root, path: readPath(path, 'invalid_slot'), value }
    }),
    receipts: listOf(receipts, MAX_SLOT_RECEIPTS, 'invalid_slot', 'receipts', item => {
      if (!isRef(item)) throw bad('a receipt')
      return item
    }),
    carry,
  }
}

/** The record of slot `slot.n`: that of the base with one more input, `slot`. Whoever has the same five has the same run id. */
export function recordOf(base: RunWorkRecord, slot: SlotInput): RunWorkRecord {
  const { inputs } = base
  if (inputs === null || typeof inputs !== 'object' || Array.isArray(inputs) || Object.hasOwn(inputs, 'slot')) {
    throw new TaskFormatError('invalid_slot', 'the inputs of a standing run are named, and none is `slot`')
  }
  const fields = fieldsOf(slot, ['n', 'due', 'rows', 'receipts', 'carry'], 'invalid_slot', 'a slot')
  if (!isWhole(fields.n, 0) || !isWhole(fields.due, 0)) throw new TaskFormatError('invalid_slot', 'n and due')
  const { rows, receipts, carry } = readFresh(fields as unknown as Fresh)
  const added = { n: fields.n, due: fields.due, rows, receipts, carry } as unknown as JsonValue
  encode(added, 'invalid_slot')
  return { ...base, inputs: { ...(inputs as { readonly [name: string]: JsonValue }), slot: added } }
}

const hashOfRef = (ref: string): string => ref.slice('cas:sha256-'.length)
/** What a slot read that its number doesn't say. */
export function freshOf(slot: Fresh): Uint8Array {
  const { rows, receipts, carry } = readFresh(slot)
  return tagged('chronolog-task-fresh/v1', encode({
    rows: rows.map(({ root, path, value }) => [root, path, value === null ? null : hashOfRef(value)]),
    receipts,
    carry: carry === null ? null : hashOfRef(carry),
  }, 'invalid_slot'))
}

/** What stands in the place of an act where there is none. */
export const noAct = (): Uint8Array => new Uint8Array(32)
/** The hash of what a slot asks to be done. The entry's `opening` is no part of it, since that has this hash in it. */
export function actHash(task: string, n: number, what: JsonValue): Uint8Array {
  if (!isHash(task)) throw new TypeError('an id is 64 lowercase hex digits')
  u64be(n)
  return tagged('chronolog-task-act/v1', encode({ task, n, what }, 'invalid_slot'))
}

export interface TaskLeaf {
  /** `runSalt` of the slot's key. Without it a leaf says nothing; 32 zero bytes where the task is public. */
  readonly salt: Uint8Array
  readonly task: string
  readonly n: number
  readonly fresh: Uint8Array
  /** The 40 bytes of `saidOf`: result and units. */
  readonly said: Uint8Array
  /** SHA-256 of the output as it is delivered. */
  readonly output: Uint8Array
  readonly act: Uint8Array
}
/** The bytes of a leaf, as `leaf_text` of `rust/private/standing` has them. Each part has its own length, so they stand for one leaf alone. */
export function leafText({ salt, task, n, fresh, said, output, act }: TaskLeaf): Uint8Array {
  if (![salt, fresh, output, act].every(part => part.length === 32) || said.length !== RUN_SAID_BYTES || !isHash(task)) throw new TypeError('a part of a leaf has another length')
  return concatBytes(utf8('chronolog-task-leaf/v1\0'), salt, hexToBytes(task), u64be(n), fresh, said, output, act)
}
/** What stands in the executor's beat for a slot. */
export const leafOf = (leaf: TaskLeaf): Uint8Array => sha256Sync(leafText(leaf))
