/**
 * Compute tasks: pure deterministic work a device's one worker pool runs beside reducer calls
 * (the reducer host's pool, docs/KERNEL_WORKER.md "Compute tasks"). A task is a pure function of
 * its input, named by `kind`, so where it runs (a pool worker, or the calling thread through the
 * pool's in-process endpoint) never changes its answer. This module holds what does not depend on
 * the pool: task definitions, the pool's size, the scheduling priorities, the jet wrapper and the
 * result equality the determinism tests and jet audits use.
 */
import { perfCount } from '@chronolog/canonical'
import type { ExecutionProfileId, JetRegistry } from './contracts.js'

/**
 * Who waits for the work, most urgent first: this device's writes and queries, ingest of others'
 * facts, the verification backlog, long runs. Scheduling only: never part of a result or a key.
 */
export type ComputePriority = 'own' | 'ingest' | 'verify' | 'long'
export const COMPUTE_PRIORITIES: readonly ComputePriority[] = ['own', 'ingest', 'verify', 'long']

/** A pure task: same input, same output, on every thread. */
export interface ComputeTask<I = unknown, O = unknown> {
  readonly kind: string
  /** `env.jets`: the jets the caller's registry sent (`runWithJets`), on whichever thread runs it. */
  run(input: I, env: ComputeTaskEnv): O | Promise<O>
  /** Buffers of the result a worker moves back instead of copying. */
  transferOut?(output: O): readonly ArrayBuffer[]
}

/** What runs compute tasks (the reducer host's pool). */
export interface ComputeRunner {
  /** The most workers it runs (0: in process only). */
  readonly cap: number
  /** True once a worker thread listens (until then, tasks run in process). */
  readonly parallel: boolean
  /** Workers listening with nothing to run now (what an `opportunistic` task can take). */
  readonly idle: number
  /** Start the first worker now, so its load overlaps other work. */
  start(): void
  /** One task. */
  runTask<O = unknown>(kind: string, input: unknown, options?: ComputeRunOptions): Promise<O>
  /**
   * A task whose input and output are arrays of the same length, over `items`, split into parts
   * spread across workers. The result is in input order, whichever part finished first.
   */
  runBatch<I, O>(kind: string, items: readonly I[], options?: ComputeBatchOptions): Promise<O[]>
}

/** What a task gets beside its input. */
export interface ComputeTaskEnv {
  readonly jets?: JetRegistry
}

export interface ComputeRunOptions {
  readonly priority?: ComputePriority
  /** The caller's jets: a worker gets the live worker-safe ones (`jetsForWorker`) and reports back. */
  readonly jets?: JetRegistry
  /** Tasks of one chain run one after another, in the order they were submitted. */
  readonly chain?: string
  /** Input buffers to move to the worker instead of copying (the caller gives them up). */
  readonly transfer?: readonly ArrayBuffer[]
  /**
   * Run only on a worker that is free now: never queue behind other work and never take this
   * thread; otherwise the task is skipped (`runTask` rejects with `ComputeSkippedError`). For work
   * the caller would only do earlier than it must (a signature prewarm). A pool without workers
   * runs it in process as any task.
   */
  readonly opportunistic?: boolean
}

/** An `opportunistic` task found no free worker: it did not run. */
export class ComputeSkippedError extends Error {
  readonly code = 'COMPUTE_SKIPPED' as const
  constructor(kind: string) {
    super(`COMPUTE_SKIPPED:${kind}`)
    this.name = 'ComputeSkippedError'
  }
}

export interface ComputeBatchOptions {
  readonly priority?: ComputePriority
  readonly jets?: JetRegistry
  /** Items per part (default: two parts per worker, one part in process). */
  readonly partSize?: number
}

export interface ComputeEnvironment {
  readonly hardwareConcurrency?: number
  /** `navigator.deviceMemory`: gigabytes, rounded by the browser. */
  readonly deviceMemory?: number
  readonly mobile?: boolean
}

export function detectEnvironment(): ComputeEnvironment {
  const nav = (globalThis as { readonly navigator?: { readonly hardwareConcurrency?: number; readonly deviceMemory?: number; readonly userAgent?: string; readonly userAgentData?: { readonly mobile?: boolean } } }).navigator
  const mobile = nav?.userAgentData?.mobile ?? (typeof nav?.userAgent === 'string' && /Mobi|Android|iPhone|iPad/u.test(nav.userAgent))
  return { ...(nav?.hardwareConcurrency === undefined ? {} : { hardwareConcurrency: nav.hardwareConcurrency }), ...(nav?.deviceMemory === undefined ? {} : { deviceMemory: nav.deviceMemory }), mobile }
}

/** How many workers a pool may run: hardwareConcurrency − 1, at least 1, and 1 on a phone. */
export function computePoolCap(env: ComputeEnvironment = detectEnvironment()): number {
  if (env.mobile === true) return 1
  const cores = env.hardwareConcurrency
  if (cores === undefined || !Number.isFinite(cores)) return 1
  return Math.max(1, Math.floor(cores) - 1)
}

const MB = 1 << 20

/**
 * How much memory the programs kept between their steps may take on this device: a sixteenth of what the browser
 * says it has, 512 MB where it doesn't say, 160 MB on a phone. At most 1 GB.
 */
export function keptProgramBytes(env: ComputeEnvironment = detectEnvironment()): number {
  if (env.mobile === true) return 160 * MB
  const gb = env.deviceMemory
  if (gb === undefined || !Number.isFinite(gb)) return 512 * MB
  return Math.min(1024, Math.max(160, Math.floor(gb * 64))) * MB
}

/** Run one task by its definition (a worker's or the in-process endpoint's side). */
export function runComputeTask(tasks: ReadonlyMap<string, ComputeTask>, kind: string, input: unknown, env: ComputeTaskEnv = {}): unknown {
  const task = tasks.get(kind)
  if (task === undefined) throw new Error(`COMPUTE_TASK_UNKNOWN: ${kind}`)
  perfCount(`compute.task:${kind}`)
  return task.run(input, env)
}

export interface JetTaskOptions {
  /** The canonical program the task runs. */
  readonly programHash: string
  readonly profileId?: ExecutionProfileId
  /** The audit sampling key (default `programHash`), e.g. a fact id. */
  readonly sampleKey?: string
  /** Never use a jet (audit mode, docs/JETS.md). */
  readonly auditMode?: boolean
  /** Equality of two results for audits (default `sameComputeValue`). */
  readonly sameResult?: (a: unknown, b: unknown) => boolean
}

/**
 * A task through a `JetRegistry` (docs/JETS.md): a registered, unquarantined jet for the program
 * answers, on whichever thread runs the task (a worker gets the session's live worker-safe jets and
 * its audit rate, `worker-jets.ts`); the registry's deterministic sampling decides an audit against
 * the canonical task, and a mismatch quarantines the jet (reported back to the session from a
 * worker) and returns the canonical answer. No jet, or audit mode: the canonical task.
 */
export async function runWithJets<O>(jets: JetRegistry | null | undefined, canonical: () => Promise<O>, input: unknown, options: JetTaskOptions): Promise<O> {
  if (jets === null || jets === undefined || options.auditMode === true) return canonical()
  const jet = jets.resolve(options.programHash, options.profileId === undefined ? {} : { profileId: options.profileId })
  if (jet === null) return canonical()
  perfCount('compute.jet.hit')
  const outcome = await jet.invoke(input, undefined)
  if (!jets.shouldAudit(options.sampleKey ?? options.programHash)) return outcome.value as O
  jets.recordAudit()
  perfCount('compute.jet.audit')
  const answer = await canonical()
  if (!(options.sameResult ?? sameComputeValue)(outcome.value, answer)) {
    perfCount('compute.jet.divergence')
    jets.recordDivergence(jet, `compute task for ${options.programHash} differs from its canonical program`)
  }
  return answer
}

/** Structural equality of task results (bytes compared by value). */
export function sameComputeValue(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (a instanceof Uint8Array || b instanceof Uint8Array) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
    return true
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
    for (let i = 0; i < a.length; i++) if (!sameComputeValue(a[i], b[i])) return false
    return true
  }
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return Number.isNaN(a) && Number.isNaN(b)
  const ka = Object.keys(a), kb = Object.keys(b)
  if (ka.length !== kb.length) return false
  for (const k of ka) if (!Object.hasOwn(b, k) || !sameComputeValue((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) return false
  return true
}

/** True when `value` runs compute tasks (a reducer host with a pool). */
export function isComputeRunner(value: unknown): value is ComputeRunner {
  const v = value as Partial<ComputeRunner> | null
  return v !== null && typeof v === 'object' && typeof v.runTask === 'function' && typeof v.runBatch === 'function' && typeof v.cap === 'number'
}
