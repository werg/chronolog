import type { WorkingSet } from './hot-pages.js'
/**
 * Derivation runs that are not reducer invocations (docs/KERNEL_WORKER.md): a `wasi-proc-v3`
 * descriptor's program, run for `DerivationTable`. A reducer host runs them where it
 * runs reducer calls (`ReducerSandbox.runJob`: on a reducer worker, so a long run never stalls the
 * session thread, or on the host's in-process endpoint). Either way `runDerivationJob`
 * is the only executor, so output, reads, fuel and the content written are the same.
 */
import type { ComputePriority } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import type { ProcTopicQueryFn, WasiProcV3Descriptor } from './wasi-proc-v3.js'
import type { QuantumObservations } from './wasi-proc-v3-quantum.js'
import type { ProcessWorkers } from './process-workers.js'
import type { WasiProgramBuilds } from './program-builds.js'

/** One derivation run: plain data (it is posted to a reducer worker as it is). */
export type DerivationJob =
  | {
    readonly kind: 'wasi-proc-v3'
    readonly descriptor: WasiProcV3Descriptor
    readonly inputs: JsonValue
    readonly context: JsonValue
    readonly partition: CasPartition
    readonly drvHash?: string
    readonly memoScope?: string
  }
  | {
    readonly kind: 'warm-wasi-program'
    readonly programRef: string
    readonly partition: CasPartition
  }
  | {
    /** The build a process of `descriptor` takes of the library `file` (`cas:sha256-…`), made ahead. */
    readonly kind: 'side-build'
    readonly descriptor: WasiProcV3Descriptor
    readonly file: string
    readonly partition: CasPartition
  }
  | {
    /** Store the emitted modules this thread made for `programs` and has not stored (`EmittedModuleBuilds`). */
    readonly kind: 'keep-builds'
    readonly programs: readonly string[]
    readonly partition: CasPartition
  }

/** What the session lends a run: its CAS, and the log queries a descriptor that queries the log makes. */
export interface DerivationJobEnv {
  readonly cas: ContentAddressedStore
  /** `chronolog_proc.log_query` (a host read on a reducer worker). */
  readonly queryTopic?: ProcTopicQueryFn
  /** The asking call's priority on a pooled host (default `long`), as `DeriveScheduling`. Scheduling only. */
  readonly priority?: ComputePriority
  /** The asking call waits on this run: a pooled host never queues it (`DeriveScheduling.nested`). */
  readonly nested?: boolean
  /** Nobody waits on this run: a pooled host runs it on a worker or not at all (`ComputeSkippedError`). */
  readonly background?: boolean
  /** Builds kept beyond one run (`WasiProgramBuilds`; host reads on a reducer worker). */
  readonly programBuilds?: WasiProgramBuilds
  /** Where the processes of a run may compute while others do: the worker's that has the run. */
  readonly processWorkers?: ProcessWorkers
  /** Fetch from the log what this device's store lacks for a run, which waits for it (a host read on a reducer worker). */
  readonly fetchMissing?: FetchMissing
}

/** Content a run lacks: nodes it reads alone, or a tree it reads whole. */
export type MissingContent = { readonly nodes: readonly string[] } | { readonly tree: string }
/** Resolves once it was asked for, whether or not anybody gave it. */
export type FetchMissing = (missing: MissingContent) => Promise<void>

/** A run's answer: its output, and for `wasi-proc-v3` what it read (`reads`, a plain record). */
export interface DerivationJobResult {
  readonly output: JsonValue
  readonly reads?: JsonValue
  /** The pages a resident program's quantum touched (advice for a later resume, never output). */
  readonly workingSet?: WorkingSet
  /** The libraries a quantum put on its drive (advice for `BuildsAhead`, never output). */
  readonly libraries?: readonly string[]
  readonly observed?: QuantumObservations
  /**
   * What the run has left to do for later runs, which nobody waits on: the host gives it to the
   * thread that ran it, with the same `env`, once this answer is on its way.
   */
  readonly after?: DerivationJob
  /** Emitted module refs stored by `keep-builds`, to register with `env.programBuilds.keep` after durable CAS adoption. */
  readonly kept?: readonly { readonly key: string; readonly ref: string }[]
}

/** Run `job` against `env` (on whichever thread calls it). */
export async function runDerivationJob(job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult> {
  if (job.kind === 'wasi-proc-v3') {
    const { executeWasiProcV3 } = await import('./wasi-proc-v3.js')
    let observed: QuantumObservations | undefined
    const res = await executeWasiProcV3({
      onQuantumObservations: value => { observed = value },
      cas: env.cas,
      descriptor: job.descriptor,
      inputs: job.inputs,
      context: job.context,
      partition: job.partition,
      ...(env.queryTopic === undefined ? {} : { queryTopic: env.queryTopic }),
      ...(env.programBuilds === undefined ? {} : { programBuilds: env.programBuilds }),
      ...(env.processWorkers === undefined ? {} : { workers: env.processWorkers }),
      ...(env.fetchMissing === undefined ? {} : { fetchMissing: env.fetchMissing }),
      ...(job.drvHash === undefined ? {} : { drvHash: job.drvHash }),
      ...(job.memoScope === undefined ? {} : { memoScope: job.memoScope }),
    })
    return { ...(observed === undefined ? {} : { observed }),
      ...(res.unkept === undefined ? {} : { after: { kind: 'keep-builds', programs: res.unkept, partition: job.partition } as const }),
      output: res.output, reads: res.reads as unknown as JsonValue, ...(res.workingSet === undefined ? {} : { workingSet: res.workingSet }),
      ...(res.libraries === undefined ? {} : { libraries: res.libraries }) }
  }
  if (job.kind === 'keep-builds') {
    if (env.programBuilds === undefined) return { output: false }
    const { createEmittedModuleBuilds } = await import('./wasi-proc-v3-quantum.js')
    const emitted = createEmittedModuleBuilds({ cas: env.cas, partition: job.partition, builds: env.programBuilds })
    for (const program of job.programs) emitted.saw!(program)
    const kept = await emitted.keep!({ defer: true })
    return { output: true, ...(kept.length === 0 ? {} : { kept }) }
  }
  if (job.kind === 'side-build') {
    if (env.programBuilds === undefined) return { output: false }
    const { buildSideModuleAhead } = await import('./side-build-job.js')
    return { output: await buildSideModuleAhead(env.cas, job.descriptor, job.file, job.partition, env.programBuilds, env.processWorkers) }
  }
  const { warmWasiContinuationProgram } = await import('./wasi-proc-v3-quantum.js')
  return { output: await warmWasiContinuationProgram(env.cas, job.programRef, job.partition) !== null }
}
