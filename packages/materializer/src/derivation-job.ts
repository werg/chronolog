/**
 * Derivation runs that are not reducer invocations (docs/KERNEL_WORKER.md): a `wasi-proc-v3` or
 * `wasi-process` descriptor's program, run for `DerivationTable`. A reducer host runs them where it
 * runs reducer calls (`ReducerSandbox.runJob`: on a reducer worker, so a long run never stalls the
 * session thread); a sandbox without `runJob` runs them in process. Either way `runDerivationJob`
 * is the only executor, so output, reads, fuel and the content written are the same.
 */
import type { ComputePriority, JetRegistry } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import type { ProcTopicQueryFn, WasiProcV3Descriptor } from './wasi-proc-v3.js'
import type { QuantumObservations, QuantumWorkingSet } from './wasi-proc-v3-quantum.js'
import type { WasiProcessDescriptor } from './wasi-process-derivation.js'
import type { WasiProcessVerifierSource } from './wasi-process-verifier.js'
import type { ProgramBuilds, WasiProgramBuilds } from './program-builds.js'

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
    readonly auditMode?: boolean
    /** The pinned receipt verifier's bytes (`chronolog_proc.zk_verify`). */
    readonly zkVerifier?: WasiProcessVerifierSource
  }
  | {
    readonly kind: 'wasi-process'
    readonly descriptor: WasiProcessDescriptor
    readonly input: JsonValue
    readonly partition: CasPartition
  }
  | {
    readonly kind: 'warm-wasi-program'
    readonly programRef: string
    readonly partition: CasPartition
  }

/** What the session lends a run: its CAS, and the log queries a descriptor that queries the log makes. */
export interface DerivationJobEnv {
  readonly cas: ContentAddressedStore
  /** `chronolog_proc.log_query` (a host read on a reducer worker). */
  readonly queryTopic?: ProcTopicQueryFn
  /** Local accelerators: the session's in process; on a reducer worker, the live worker-safe ones it was sent (`worker-jets.ts`). */
  readonly jetRegistry?: JetRegistry
  /** The asking call's priority on a pooled host (default `long`), as `DeriveScheduling`. Scheduling only. */
  readonly priority?: ComputePriority
  /** The asking call waits on this run: a pooled host never queues it (`DeriveScheduling.nested`). */
  readonly nested?: boolean
  /** On this thread only: the verifier's loader, for a job that names none (loaded on its first `zk_verify`). */
  readonly zkVerifier?: () => Promise<WasiProcessVerifierSource>
  /** On this thread only: side module builds kept beyond one run (`ProgramBuilds`). */
  readonly builds?: ProgramBuilds
  /** One-shot builds kept beyond one run (`WasiProgramBuilds`; host reads on a reducer worker). */
  readonly programBuilds?: WasiProgramBuilds
  /** On this thread only: fetch content nodes this device lacks, for a lazy resume's pages (`fetchClaimNodes`). */
  readonly fetchNodes?: (hashes: readonly string[]) => Promise<unknown>
}

/** A run's answer: its output, and for `wasi-proc-v3` what it read (`reads`, a plain record). */
export interface DerivationJobResult {
  readonly output: JsonValue
  readonly reads?: JsonValue
  /** The pages a resident program's quantum touched (advice for a later resume, never output). */
  readonly workingSet?: QuantumWorkingSet
  readonly observed?: QuantumObservations
}

/** The `wasi-process` runner, created once per thread (its compiled modules serve every table). */
let wasiProcessRunner: Promise<(cas: ContentAddressedStore, d: WasiProcessDescriptor, input: JsonValue, partition: CasPartition) => Promise<JsonValue>> | undefined

/** Tests: forget the runner, so the next `wasi-process` job creates it again (`createWasiProcessDescriptorRunner`). */
export function resetDerivationJobRunners(): void {
  wasiProcessRunner = undefined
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
      ...(env.jetRegistry === undefined ? {} : { jetRegistry: env.jetRegistry }),
      ...(job.auditMode === undefined ? {} : { auditMode: job.auditMode }),
      ...(job.zkVerifier !== undefined ? { zkVerifier: job.zkVerifier } : env.zkVerifier !== undefined ? { zkVerifier: env.zkVerifier } : {}),
      ...(env.builds === undefined ? {} : { builds: env.builds }),
      ...(env.programBuilds === undefined ? {} : { programBuilds: env.programBuilds }),
      ...(env.fetchNodes === undefined ? {} : { fetchNodes: env.fetchNodes }),
      ...(job.drvHash === undefined ? {} : { drvHash: job.drvHash }),
      ...(job.memoScope === undefined ? {} : { memoScope: job.memoScope }),
    })
    return { ...(observed === undefined ? {} : { observed }), output: res.output, reads: res.reads as unknown as JsonValue, ...(res.workingSet === undefined ? {} : { workingSet: res.workingSet }) }
  }
  if (job.kind === 'warm-wasi-program') {
    const { warmWasiContinuationProgram } = await import('./wasi-proc-v3-quantum.js')
    const warmed = await warmWasiContinuationProgram(env.cas, job.programRef, job.partition)
    return { output: warmed !== null }
  }
  const load = wasiProcessRunner ??= import(/*! @chronolog-lazy */ './wasi-process-derive-runner.js').then(m => m.createWasiProcessDescriptorRunner())
  void load.catch(() => { if (wasiProcessRunner === load) wasiProcessRunner = undefined })
  return { output: await (await load)(env.cas, job.descriptor, job.input, job.partition) }
}
