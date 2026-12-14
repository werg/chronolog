/**
 * Jets on pool workers (docs/KERNEL_WORKER.md "Jets on workers"): one jet dispatch for reducer
 * calls, derivation jobs and compute tasks, wherever they run. The session's `JetRegistry` decides:
 * it sends each run the live jets a worker can build (`jetsForWorker`: never a quarantined one,
 * never one whose binding is not `workerSafe`) with its audit rate. The worker builds them from
 * their `JetWorkerEntry` into a `WorkerJetRegistry`, which resolves, samples and audits exactly as
 * the session's registry would (same jets, same `auditSampled` rule and rate), and reports what
 * happened: hits, audits, and any jet it quarantined after a divergence. The session applies that
 * report to its registry (`applyWorkerJetReport`), so the next run is not sent the quarantined jet.
 */
import { perfCount } from '@chronolog/canonical'
import { auditSampled, JetRegistry, type ChronologJet, type ExecutionProfileId, type JetDivergenceRecord, type JetWorkerEntry } from './contracts.js'

/** A jet as a run sends it to a worker. */
export interface WireJet {
  readonly jetId: string
  readonly programHash: string
  readonly profileId?: ExecutionProfileId
  readonly worker: JetWorkerEntry
}

/** The jets a run sends, with the session registry's audit rate. */
export interface WireJets {
  readonly auditSampleRate: number
  readonly jets: readonly WireJet[]
}

/** What a worker's jets did during one run. */
export interface WireJetReport {
  readonly hits: number
  readonly audits: number
  /** Jets the run quarantined: after a divergence (`divergence`), or a malformed outcome. */
  readonly quarantined: readonly {
    readonly jetId: string
    readonly reason: string
    readonly divergence?: { readonly programHash: string; readonly profileId?: ExecutionProfileId }
  }[]
  /** Jets the worker could not build (their runs on workers stop: `JetsOnWorkers.unavailable`). */
  readonly unavailable: readonly string[]
}

/** True when `jet` may run on a pool worker: it says how to build it there and its binding is worker-safe. */
export function jetRunsOnWorkers(jet: ChronologJet): boolean {
  return jet.worker?.workerSafe === true
}

/**
 * The jets a run on a worker takes from `registry`: each live jet with a worker-safe entry and not
 * in `unavailable`. Undefined when there is none (the worker's registry stays empty).
 */
export function jetsForWorker(registry: JetRegistry | undefined, unavailable?: ReadonlySet<string>): WireJets | undefined {
  if (registry === undefined) return undefined
  const jets: WireJet[] = []
  for (const jet of registry.list()) {
    if (!jetRunsOnWorkers(jet) || registry.isQuarantined(jet.jetId) || unavailable?.has(jet.jetId) === true) continue
    jets.push({ jetId: jet.jetId, programHash: jet.programHash, ...(jet.profileId === undefined ? {} : { profileId: jet.profileId }), worker: jet.worker! })
  }
  return jets.length === 0 ? undefined : { auditSampleRate: registry.auditSampleRate, jets }
}

/**
 * Apply a worker's report to the session registry: its hits and audits count there, and a jet it
 * quarantined is quarantined there (a divergence recorded as one, through `onDivergence`).
 */
export function applyWorkerJetReport(registry: JetRegistry, report: WireJetReport, unavailable?: Set<string>): void {
  registry.recordWorkerRuns(report.hits, report.audits)
  for (const q of report.quarantined) {
    if (registry.isQuarantined(q.jetId)) continue
    if (q.divergence === undefined) registry.quarantine(q.jetId, q.reason)
    else registry.recordDivergence({ jetId: q.jetId, programHash: q.divergence.programHash, ...(q.divergence.profileId === undefined ? {} : { profileId: q.divergence.profileId }) }, q.reason)
  }
  for (const jetId of report.unavailable) unavailable?.add(jetId)
}

type Register = (registry: JetRegistry, ...args: unknown[]) => unknown

/**
 * A pool worker's registry: the jets the current run was sent, built from their entries (each
 * module loaded once per worker), with the session's audit rate. One run at a time uses it (a
 * worker runs one call at a time); `prepare` sets it up for a run and `take` returns the run's report.
 */
export class WorkerJetRegistry extends JetRegistry {
  readonly #built = new Map<string, Promise<readonly ChronologJet[]>>()
  #rate = 0
  #hits = 0
  #audits = 0
  #quarantined: WireJetReport['quarantined'][number][] = []
  #unavailable: string[] = []
  #divergence = false

  /** Set up for one run: exactly the jets sent (built on first use), none quarantined, the session's rate. */
  async prepare(wire: WireJets | undefined): Promise<void> {
    for (const jet of this.list()) {
      this.unregister(jet.programHash, jet.profileId)
      this.unquarantine(jet.jetId)
    }
    this.#rate = wire?.auditSampleRate ?? 0
    this.#hits = 0
    this.#audits = 0
    this.#quarantined = []
    this.#unavailable = []
    for (const sent of wire?.jets ?? []) {
      const jet = (await this.#build(sent.worker)).find(j => j.jetId === sent.jetId && j.programHash === sent.programHash && j.profileId === sent.profileId)
      if (jet === undefined) { perfCount('worker.jet.unavailable'); this.#unavailable.push(sent.jetId); continue }
      this.register(jet)
    }
  }

  /** What the run's jets did, or undefined when nothing happened. */
  take(): WireJetReport | undefined {
    if (this.#hits === 0 && this.#audits === 0 && this.#quarantined.length === 0 && this.#unavailable.length === 0) return undefined
    return { hits: this.#hits, audits: this.#audits, quarantined: this.#quarantined, unavailable: this.#unavailable }
  }

  #build(entry: JetWorkerEntry): Promise<readonly ChronologJet[]> {
    const key = JSON.stringify([entry.module, entry.export ?? 'registerJets', entry.args ?? []])
    let built = this.#built.get(key)
    if (built === undefined) {
      built = (async () => {
        const capture = new JetRegistry()
        const mod = await import(/* @vite-ignore */ entry.module) as Record<string, unknown>
        const register = mod[entry.export ?? 'registerJets']
        if (typeof register !== 'function') return []
        await (register as Register)(capture, ...(entry.args ?? []))
        return capture.list()
      })().catch(() => [])
      this.#built.set(key, built)
    }
    return built
  }

  override get auditSampleRate(): number { return this.#rate }

  override shouldAudit(sampleKey: string): boolean { return auditSampled(this.#rate, sampleKey) }

  override resolve(programHash: string, options?: { readonly profileId?: ExecutionProfileId; readonly disableJets?: boolean }): ChronologJet | null {
    const jet = super.resolve(programHash, options)
    if (jet !== null) this.#hits++
    return jet
  }

  override recordAudit(): void {
    super.recordAudit()
    this.#audits++
  }

  override quarantine(jetId: string, reason: string, nowMs?: number): void {
    super.quarantine(jetId, reason, nowMs)
    if (!this.#divergence) this.#quarantined.push({ jetId, reason })
  }

  override recordDivergence(jet: Pick<ChronologJet, 'jetId' | 'programHash' | 'profileId'>, reason: string, nowMs?: number): JetDivergenceRecord {
    this.#quarantined.push({ jetId: jet.jetId, reason, divergence: { programHash: jet.programHash, ...(jet.profileId === undefined ? {} : { profileId: jet.profileId }) } })
    this.#divergence = true
    try { return super.recordDivergence(jet, reason, nowMs) } finally { this.#divergence = false }
  }
}
