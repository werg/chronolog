/**
 * Jets on pool workers (docs/KERNEL_WORKER.md "Jets on workers"): one jet dispatch for reducer
 * calls, derivation jobs and compute tasks, wherever they run. The session's `JetRegistry` decides:
 * it sends each run the live jets a worker can build (`jetsForWorker`: never a quarantined one,
 * never one whose binding is not `workerSafe`) with its audit rate. The worker builds them from
 * their `JetWorkerEntry` into a `WorkerJetRegistry`, which resolves, samples and audits exactly as
 * the session's registry would (same jets, same `auditSampled` rule and rate), and reports what
 * happened: hits, audits, and any jet it quarantined after a divergence. The session applies that
 * report to its registry (`applyWorkerJetReport`), so the next run is not sent the quarantined jet.
 * A profile's own jet that is not sent (quarantined, not worker-safe, or not buildable) is sent as
 * blocked, so the worker never falls back to the profile-free jet the session's would shadow.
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
  /**
   * Profile-specific keys whose jet is not sent: the session's registry resolves them to that jet
   * (or to none, quarantined), never to the profile-free one, and so does the worker's.
   */
  readonly blocked?: readonly { readonly programHash: string; readonly profileId: ExecutionProfileId }[]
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
 * in `unavailable`; each profile-specific jet left out is `blocked`. Undefined when there is
 * neither (the worker's registry stays empty).
 */
export function jetsForWorker(registry: JetRegistry | undefined, unavailable?: { has(jetId: string): boolean }): WireJets | undefined {
  if (registry === undefined) return undefined
  const jets: WireJet[] = []
  const blocked: { programHash: string; profileId: ExecutionProfileId }[] = []
  for (const jet of registry.list()) {
    if (!jetRunsOnWorkers(jet) || registry.isQuarantined(jet.jetId) || unavailable?.has(jet.jetId) === true) {
      if (jet.profileId !== undefined) blocked.push({ programHash: jet.programHash, profileId: jet.profileId })
      continue
    }
    jets.push({ jetId: jet.jetId, programHash: jet.programHash, ...(jet.profileId === undefined ? {} : { profileId: jet.profileId }), worker: jet.worker! })
  }
  if (jets.length === 0 && blocked.length === 0) return undefined
  return { auditSampleRate: registry.auditSampleRate, jets, ...(blocked.length === 0 ? {} : { blocked }) }
}

/**
 * Jets a worker could not build, each kept off workers for a while that doubles with every
 * failure (1 s up to 60 s by default), then sent again: a transient load failure (a module still
 * being written, a worker short of memory) does not keep a jet off workers for the session's life.
 */
export class UnavailableJets {
  readonly #until = new Map<string, { readonly until: number; readonly backoff: number }>()
  constructor(readonly baseMs = 1_000, readonly maxMs = 60_000, readonly now: () => number = Date.now) {}
  has(jetId: string): boolean {
    const entry = this.#until.get(jetId)
    return entry !== undefined && this.now() < entry.until
  }
  add(jetId: string): void {
    const prev = this.#until.get(jetId)
    const backoff = prev === undefined ? this.baseMs : Math.min(this.maxMs, prev.backoff * 2)
    this.#until.set(jetId, { until: this.now() + backoff, backoff })
  }
}

/**
 * Apply a worker's report to the session registry: its hits and audits count there, and a jet it
 * quarantined is quarantined there (a divergence recorded as one, through `onDivergence`).
 */
export function applyWorkerJetReport(registry: JetRegistry, report: WireJetReport, unavailable?: { add(jetId: string): void }): void {
  registry.recordWorkerRuns(report.hits, report.audits)
  for (const q of report.quarantined) {
    if (registry.isQuarantined(q.jetId)) continue
    if (q.divergence === undefined) registry.quarantine(q.jetId, q.reason)
    else registry.recordDivergence({ jetId: q.jetId, programHash: q.divergence.programHash, ...(q.divergence.profileId === undefined ? {} : { profileId: q.divergence.profileId }) }, q.reason)
  }
  for (const jetId of report.unavailable) unavailable?.add(jetId)
}

type Register = (registry: JetRegistry, ...args: unknown[]) => unknown

const blockKey = (programHash: string, profileId: ExecutionProfileId): string => `${profileId}:${programHash}`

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
  readonly #blocked = new Set<string>()

  /** What diverges here, the session's registry reports. */
  constructor() { super({ onDivergence: () => {} }) }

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
    this.#blocked.clear()
    for (const b of wire?.blocked ?? []) this.#blocked.add(blockKey(b.programHash, b.profileId))
    for (const sent of wire?.jets ?? []) {
      const jet = (await this.#build(sent.worker)).find(j => j.jetId === sent.jetId && j.programHash === sent.programHash && j.profileId === sent.profileId)
      if (jet === undefined) {
        perfCount('worker.jet.unavailable')
        this.#unavailable.push(sent.jetId)
        // Not built here: its profile runs canonical, as the session would never use the profile-free jet for it
        if (sent.profileId !== undefined) this.#blocked.add(blockKey(sent.programHash, sent.profileId))
        continue
      }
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
      })().catch(() => {
        // Built again the next time a run sends it (the session backs off: `UnavailableJets`)
        this.#built.delete(key)
        return []
      })
      this.#built.set(key, built)
    }
    return built
  }

  override get auditSampleRate(): number { return this.#rate }

  override shouldAudit(sampleKey: string): boolean { return auditSampled(this.#rate, sampleKey) }

  override resolve(programHash: string, options?: { readonly profileId?: ExecutionProfileId; readonly disableJets?: boolean }): ChronologJet | null {
    if (options?.profileId !== undefined && options.disableJets !== true && this.#blocked.has(blockKey(programHash, options.profileId))) {
      perfCount('jet.resolve')
      perfCount('jet.blocked-skip')
      return null
    }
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
