import { perfCount } from '@chronolog/canonical'

/**
 * Durable continuation checkpoint returned by a yielding/preempted execution.
 * Carries fencing fields (`incarnation`, `branchId`, `expectedCheckpointRoot`, `consumedStepId`)
 * so delayed wakes or competing runners cannot double-resume obsolete work.
 */
export interface DurableContinuation {
  readonly incarnation: string
  readonly branchId: string
  readonly expectedCheckpointRoot: string
  readonly inputCursor: number
  readonly consumedStepId: string
  readonly kind: 'cooperative' | 'transformed-wasm' | 'interpreter'
  readonly wakeAtMs?: number
  readonly wakeAtVirtualTime?: bigint
}

/**
 * A native implementation of a finality verifier program (`finality-verifier-v1`), answering in the
 * program's place. It must answer what the program answers; a `VerifierJetRegistry` samples that.
 */
export interface VerifierJetImplementation<TCall = never, TResult = unknown> {
  readonly jetId: string
  readonly version: string
  /** The program it stands for. */
  readonly programHash: string
  invoke(call: TCall): TResult
}

export interface JetDivergenceRecord {
  readonly jetId: string
  readonly programHash: string
  readonly reason: string
  readonly detectedAtMs: number
}

export interface VerifierJetRegistryOptions {
  /**
   * Fraction `[0, 1]` of calls to check against the program (default `0`). The answer waits for the
   * comparison.
   */
  readonly auditSampleRate?: number
  /** Called whenever a jet diverges and is quarantined, e.g. to publish evidence to a registry log (default: an error on the console). */
  readonly onDivergence?: (record: JetDivergenceRecord) => void
}

export interface VerifierJetRegistryDiagnostics {
  readonly auditSampleRate: number
  readonly registered: readonly {
    readonly jetId: string
    readonly version: string
    readonly programHash: string
    readonly quarantined: boolean
  }[]
  readonly quarantined: readonly { readonly jetId: string; readonly reason: string; readonly quarantinedAtMs: number }[]
  readonly divergences: readonly JetDivergenceRecord[]
  readonly hits: number
  readonly audits: number
}

/** Divergence records a `VerifierJetRegistry` keeps (`divergences`), the latest. */
export const MAX_DIVERGENCE_RECORDS = 256

/** Nobody else says so: a jet computed something else than the program it stands for. */
function reportDivergence({ jetId, programHash, reason }: JetDivergenceRecord): void {
  console.error(`JET_DIVERGENCE: the native engine ${jetId} gave another answer than the program ${programHash} and is not used again in this session (${reason}). Please report it with the program and its input.`)
}

/** The finality verifier jets a session asks, with deterministic audit sampling and quarantine. */
export class VerifierJetRegistry {
  readonly #byProgram = new Map<string, VerifierJetImplementation>()
  readonly #quarantined = new Map<string, VerifierJetRegistryDiagnostics['quarantined'][number]>()
  readonly #divergences: JetDivergenceRecord[] = []
  readonly #auditSampleRate: number
  readonly #onDivergence: (record: JetDivergenceRecord) => void
  #hits = 0
  #audits = 0

  constructor(options: VerifierJetRegistryOptions = {}) {
    const rate = options.auditSampleRate ?? 0
    if (!Number.isFinite(rate) || rate < 0 || rate > 1) throw new Error('JET_AUDIT_SAMPLE_RATE_INVALID')
    this.#auditSampleRate = rate
    this.#onDivergence = options.onDivergence ?? reportDivergence
  }

  get auditSampleRate(): number {
    return this.#auditSampleRate
  }

  /** Deterministic audit sampling decision for a call keyed `sampleKey`. */
  shouldAudit(sampleKey: string): boolean {
    const rate = this.#auditSampleRate
    if (rate <= 0) return false
    if (rate >= 1) return true
    let h = 2166136261
    for (let i = 0; i < sampleKey.length; i++) {
      h ^= sampleKey.charCodeAt(i)
      h = Math.imul(h, 16777619)
    }
    return ((h >>> 0) / 0x1_0000_0000) < rate
  }

  register(jet: VerifierJetImplementation): void {
    if (!jet.jetId || !jet.programHash) {
      throw new Error('JET_REGISTRATION_INVALID')
    }
    this.#byProgram.set(jet.programHash, jet)
  }

  quarantine(jetId: string, reason: string, nowMs = Date.now()): void {
    perfCount('jet.quarantine')
    this.#quarantined.set(jetId, { jetId, reason, quarantinedAtMs: nowMs })
  }

  /** Quarantine `jet` after a differential mismatch and emit a structured `JetDivergenceRecord`. */
  recordDivergence(jet: Pick<VerifierJetImplementation, 'jetId' | 'programHash'>, reason: string, nowMs = Date.now()): JetDivergenceRecord {
    this.quarantine(jet.jetId, reason, nowMs)
    const record: JetDivergenceRecord = { jetId: jet.jetId, programHash: jet.programHash, reason, detectedAtMs: nowMs }
    this.#divergences.push(record)
    // The latest ones only: a long-lived registry never grows without bound
    if (this.#divergences.length > MAX_DIVERGENCE_RECORDS) this.#divergences.shift()
    this.#onDivergence(record)
    return record
  }

  /**
   * Pass a divergence another registry recorded to this one's `onDivergence` (a registry that
   * answers on this one's behalf, such as a finality runtime's own standard jets). Nothing here
   * is quarantined: the jet is not registered here.
   */
  notifyDivergence(record: JetDivergenceRecord): void {
    this.#onDivergence(record)
  }

  isQuarantined(jetId: string): boolean {
    return this.#quarantined.has(jetId)
  }

  resolve(programHash: string): VerifierJetImplementation | null {
    perfCount('jet.resolve')
    const candidate = this.#byProgram.get(programHash)
    if (candidate === undefined) return null
    if (this.#quarantined.has(candidate.jetId)) { perfCount('jet.quarantined-skip'); return null }
    this.#hits++
    perfCount('jet.hit')
    return candidate
  }

  recordAudit(): void {
    this.#audits++
    perfCount('jet.audit')
  }

  diagnostics(): VerifierJetRegistryDiagnostics {
    return {
      auditSampleRate: this.#auditSampleRate,
      registered: [...this.#byProgram.values()].map(j => ({
        jetId: j.jetId,
        version: j.version,
        programHash: j.programHash,
        quarantined: this.#quarantined.has(j.jetId),
      })),
      quarantined: [...this.#quarantined.values()],
      divergences: this.#divergences.slice(),
      hits: this.#hits,
      audits: this.#audits,
    }
  }
}

let defaultRegistry: VerifierJetRegistry | null = null

/**
 * Configure (or clear with `null`) the process-wide default `VerifierJetRegistry`, asked by sessions
 * opened without `finalityJets`.
 */
export function setDefaultVerifierJetRegistry(registry: VerifierJetRegistry | null): void {
  defaultRegistry = registry
}

/** Return the process-wide default `VerifierJetRegistry`, or `null` when none is configured. */
export function getDefaultVerifierJetRegistry(): VerifierJetRegistry | null {
  return defaultRegistry
}
