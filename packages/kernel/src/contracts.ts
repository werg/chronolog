import { perfCount } from '@chronolog/canonical'
import type { FactLabel, FactPart, FactTarget } from './codec.js'
import { USAGE_COUNTER_KINDS, type UsageVector } from './fuel.js'

/**
 * Authoritative execution profiles supported behind Chronolog's shared
 * capability-scoped, revisioned computation contract.
 */
export type ExecutionProfileId =
  | 'esm-quickjs'
  | 'wasm-pure'
  | 'wasi-cas-v1'
  | 'wasi-proc-v2'
  | 'wasi-proc-v3'
  | 'wasm-continuation-v1'
  | 'datalog-v1'
  | 'riscv-linux-v1'
  /** A finality verifier program (docs/SOVEREIGN_DOMAINS.md §3): pinned wasm, float-free, zero-import, fuel- and memory-bounded. */
  | 'finality-verifier-v1'

/**
 * Metering policy separated from execution semantics and local host policy.
 * - `bytecode`: mandatory under sovereign / paranoid policies (full fuel + stack instrumentation).
 * - `cooperative`: skips per-block WASM rewriting on cooperative logs; program/emulator reports deterministic semantic usage and yield boundaries.
 * - `none`: validation-only on trusted local/personal logs, bounded by local host watchdogs.
 */
export type MeteringPolicy = 'bytecode' | 'cooperative' | 'none'

/** Optional non-consensus WebGPU capability metadata (strictly for ephemeral UIs and verified local Jets). */
export interface WebGpuCapability {
  readonly available: boolean
  readonly adapter?: string
  readonly maxBufferSize?: number
  readonly features?: readonly string[]
}

/** Explicit declaration of what a physical host environment can execute natively. */
export interface HostCapabilityProfile {
  readonly precompiledModules: boolean
  readonly dynamicWasmCompile: boolean
  readonly portableInterpreter: boolean
  readonly interruptibleWorker: boolean
  readonly maxMemoryBytes: number
  readonly durableStorage: boolean
  readonly webgpu?: WebGpuCapability
}

/**
 * Contract 1 — Semantic Intent.
 * Stable identity (`intentId`) independent of signatures, outer notice headers, and optional evidence.
 * Drives deterministic RNG seeds, logical effect IDs, continuations, retries, and memoization.
 */
export interface InvocationIntent {
  readonly intentId: string
  readonly authorHex: string
  readonly target: FactTarget
  readonly label: FactLabel
  readonly authorTime: number | null
  readonly parts: readonly FactPart[]
}

/**
 * Contract 3 — Immutable Revision Commitment.
 * Evidence about a revision is strictly separate from its semantic identity.
 */
export interface RevisionCommitment {
  readonly logId: string
  readonly domain: string
  readonly label: FactLabel
  readonly stateRoot: string
  readonly authorityPosition: number
  readonly authorityRoot: string | null
  readonly bindingsRoot: string | null
  readonly importedViewRoots: Readonly<Record<string, string>>
  readonly settledHeight: number
  readonly isSettled: boolean
}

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
  readonly kind: 'cooperative' | 'transformed-wasm' | 'interpreter' | 'machine-snapshot'
  readonly wakeAtMs?: number
  readonly wakeAtVirtualTime?: bigint
}

/**
 * Contract 4 — Staged Transition result produced by evaluating an Intent against a Revision.
 */
export interface StagedTransition {
  readonly intentId: string
  readonly priorRevision: RevisionCommitment
  readonly nextStateRoot: string
  readonly status: 'accepted' | 'rejected' | 'fuel_exhausted' | 'yielded'
  readonly reason?: string
  readonly continuation?: DurableContinuation
  readonly usage: UsageVector
  readonly totalFuel: number
}

/**
 * Contract 5 — Attenuated Capability boundary.
 * Distinguishes narrow capabilities (e.g. `key-courier`, `vfs:read`, `scope:spawn:*`)
 * from blanket administrative authority and records confidentiality label joins.
 */
export interface AttenuatedCapability {
  readonly principalHex: string
  readonly action: string
  readonly resource: string
  readonly allowedLabels: readonly FactLabel[]
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  readonly expiresAtPosition?: number
}

/**
 * Contract 6 — Explicit Evidence taxonomy.
 * Keeps input authorship, execution claims, independent replay, quorum trust,
 * settlement certificates, and dispute challenges strictly distinguishable.
 */
export type EvidenceKind =
  | 'authorship'
  | 'execution-claim'
  | 'replay-verification'
  | 'quorum-trust'
  | 'settlement-certificate'
  | 'dispute-challenge'

export interface EvidenceRecord {
  readonly kind: EvidenceKind
  readonly intentId?: string
  readonly derivationHash?: string
  readonly outputRoot?: string
  readonly signerHex: string
  readonly height?: number
  readonly stepIndex?: number
}

/**
 * What a jet returns: the program's result plus exactly what the canonical executor would have
 * charged for it. The host charges `usage` against the invocation's own budget and depth limit
 * (`vm:fuel_exhausted` / `vm:stack_exhausted` exactly where the canonical path would end), so a
 * replica with a jet never accepts an invocation a replica without one rejects.
 */
export interface JetOutcome<TResult = unknown> {
  readonly value: TResult
  /** The canonical path's deterministic usage for this invocation (including at the point it would trap). */
  readonly usage: UsageVector
  /** Peak call depth, in the canonical path's frame units (`WASM_MAX_CALL_DEPTH` budget). */
  readonly maxCallDepth: number
}

/**
 * Pluggable accelerator interface (registered in `@chronolog/kernel` to keep the
 * package dependency DAG acyclic across `datalog`, `derivations`, and `materializer`).
 *
 * A jet MUST match the canonical program's observable outputs, CAS mutations,
 * continuations, and semantic `UsageVector` (`JetOutcome`). It is strictly an opt-in local
 * accelerator; `verifyJetEquivalence` checks value and usage against the canonical executor.
 */
export interface ChronologJet<TInput = unknown, TContext = unknown, TResult = unknown> {
  readonly jetId: string
  readonly version: string
  readonly programHash: string
  readonly profileId?: ExecutionProfileId
  /** How a pool worker builds this jet (`JetWorkerEntry`); without one its runs stay on the session thread. */
  readonly worker?: JetWorkerEntry
  invoke(input: TInput, ctx: TContext): JetOutcome<TResult> | Promise<JetOutcome<TResult>>
}

/**
 * How a reducer pool worker builds the same jet (docs/KERNEL_WORKER.md "Jets on workers"): it
 * imports `module` (a URL or specifier the worker resolves) and calls its export `export` (default
 * `registerJets`) with a registry of its own followed by `args` (structured-cloneable); the jet
 * registered there under the same `jetId`, program and profile answers the worker's runs. Only a
 * binding that loads in a worker thread, and in several at once, says `workerSafe: true`: plain
 * JavaScript, WebAssembly, or a context-aware N-API addon (napi-rs, `napi_register_module_v1` /
 * `NAPI_MODULE_INIT`; never a legacy `NODE_MODULE`). Otherwise the jet's runs stay on the session thread.
 */
export interface JetWorkerEntry {
  readonly module: string
  readonly export?: string
  readonly args?: readonly unknown[]
  readonly workerSafe: boolean
}

/** The registry's deterministic audit sampling: whether the run keyed `sampleKey` is audited at `rate`. */
export function auditSampled(rate: number, sampleKey: string): boolean {
  if (rate <= 0) return false
  if (rate >= 1) return true
  let h = 2166136261
  for (let i = 0; i < sampleKey.length; i++) {
    h ^= sampleKey.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return ((h >>> 0) / 0x1_0000_0000) < rate
}

/** True when `value` has the `JetOutcome` shape with a well-formed usage vector. */
export function isJetOutcome(value: unknown): value is JetOutcome {
  if (value === null || typeof value !== 'object' || !('value' in value)) return false
  const { usage, maxCallDepth } = value as { usage?: unknown; maxCallDepth?: unknown }
  if (!Number.isSafeInteger(maxCallDepth) || (maxCallDepth as number) < 0) return false
  if (usage === null || typeof usage !== 'object') return false
  for (const key of USAGE_COUNTER_KINDS) {
    const n = (usage as Record<string, unknown>)[key]
    if (!Number.isSafeInteger(n) || (n as number) < 0) return false
  }
  return true
}

export const JET_MANIFEST_FORMAT = 'chronolog-jet-manifest/v1' as const

/**
 * `host-js`: a TypeScript accelerator running in the host's own JS engine (portable everywhere the host runs).
 * `stark-verifier-wasm-v1` is a proving form: a zero-import wasm verifier of proofs that the canonical
 * program accepted inputs it never sees. It runs nothing, so its equivalence is audited by the prover
 * (`auditProvingForm`), the one party holding the inputs.
 */
export type JetAbi = 'host-js' | 'wasm-aot-v1' | 'wasm-component-v1' | 'napi-linux-x64' | 'napi-linux-arm64' | 'napi-darwin-arm64' | 'napi-darwin-x64' | 'napi-win32-x64' | 'host-native-v1' | 'stark-verifier-wasm-v1'

/**
 * Signed/shareable descriptor advertising a conforming accelerator for a canonical program.
 * A jet never changes consensus identity (`targetProgram`, `profile`); hosts admit it only
 * when its builder attestation satisfies local policy and can differentially audit it anytime.
 */
export interface JetManifest {
  readonly format: typeof JET_MANIFEST_FORMAT
  readonly jetId: string
  readonly version: string
  /** Canonical CAS hash (64 hex or `cas:sha256-...`) of the accelerated program or emulator. */
  readonly targetProgram: string
  readonly profile: ExecutionProfileId
  readonly abi: JetAbi
  /** CAS reference to the jet binary or portable Wasm accelerator. */
  readonly artifact: string
  readonly usageParity: 'exact' | 'bounded-oracle'
  readonly buildAttestation?: {
    readonly builder: string
    readonly sourceCommit: string
    readonly reproducible: boolean
  }
}

const HEX64_OR_CAS_RE = /^(?:cas:sha256-)?([0-9a-f]{64})$/u

/** Parse and validate a `chronolog-jet-manifest/v1` record, normalizing `targetProgram` to 64-hex. */
export function parseJetManifest(value: unknown): JetManifest {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('JET_MANIFEST_INVALID')
  const v = value as Record<string, unknown>
  if (v.format !== JET_MANIFEST_FORMAT) throw new Error('JET_MANIFEST_FORMAT_INVALID')
  if (typeof v.jetId !== 'string' || v.jetId.length === 0 || v.jetId.length > 128) throw new Error('JET_MANIFEST_ID_INVALID')
  if (typeof v.version !== 'string' || v.version.length === 0 || v.version.length > 64) throw new Error('JET_MANIFEST_VERSION_INVALID')
  const targetMatch = typeof v.targetProgram === 'string' ? HEX64_OR_CAS_RE.exec(v.targetProgram) : null
  if (targetMatch === null) throw new Error('JET_MANIFEST_TARGET_INVALID')
  if (typeof v.profile !== 'string' || v.profile.length === 0) throw new Error('JET_MANIFEST_PROFILE_INVALID')
  if (typeof v.abi !== 'string' || v.abi.length === 0) throw new Error('JET_MANIFEST_ABI_INVALID')
  if (typeof v.artifact !== 'string' || !HEX64_OR_CAS_RE.test(v.artifact)) throw new Error('JET_MANIFEST_ARTIFACT_INVALID')
  if (v.usageParity !== 'exact' && v.usageParity !== 'bounded-oracle') throw new Error('JET_MANIFEST_PARITY_INVALID')
  let buildAttestation: JetManifest['buildAttestation']
  if (v.buildAttestation !== undefined) {
    if (v.buildAttestation === null || typeof v.buildAttestation !== 'object' || Array.isArray(v.buildAttestation)) {
      throw new Error('JET_MANIFEST_ATTESTATION_INVALID')
    }
    const a = v.buildAttestation as Record<string, unknown>
    if (typeof a.builder !== 'string' || a.builder.length === 0 || typeof a.sourceCommit !== 'string' || typeof a.reproducible !== 'boolean') {
      throw new Error('JET_MANIFEST_ATTESTATION_INVALID')
    }
    buildAttestation = { builder: a.builder, sourceCommit: a.sourceCommit, reproducible: a.reproducible }
  }
  return {
    format: JET_MANIFEST_FORMAT,
    jetId: v.jetId,
    version: v.version,
    targetProgram: targetMatch[1]!,
    profile: v.profile as ExecutionProfileId,
    abi: v.abi as JetAbi,
    artifact: v.artifact,
    usageParity: v.usageParity,
    ...(buildAttestation !== undefined ? { buildAttestation } : {}),
  }
}

export interface JetDivergenceRecord {
  readonly jetId: string
  readonly programHash: string
  readonly profileId?: ExecutionProfileId
  readonly reason: string
  readonly detectedAtMs: number
}

export interface QuarantinedJetInfo {
  readonly jetId: string
  readonly reason: string
  readonly quarantinedAtMs: number
}

export interface JetRegistryOptions {
  /** Fraction `[0, 1]` of invocations to differentially audit against the canonical oracle (default `0`). */
  readonly auditSampleRate?: number
  /** Hook called whenever a jet diverges and is quarantined (e.g. to publish evidence to a registry log). */
  readonly onDivergence?: (record: JetDivergenceRecord) => void
}

/**
 * Registry of conforming local accelerators with audit-mode disable, deterministic sampling,
 * and runtime quarantine.
 */
export interface JetRegistryDiagnostics {
  readonly auditSampleRate: number
  readonly hostAbi: JetAbi | null
  readonly registered: readonly {
    readonly jetId: string
    readonly version: string
    readonly programHash: string
    readonly profileId?: ExecutionProfileId
    readonly quarantined: boolean
  }[]
  readonly quarantined: readonly QuarantinedJetInfo[]
  readonly divergences: readonly JetDivergenceRecord[]
  readonly hits: number
  readonly audits: number
}

/** Detect the current runtime's native jet ABI (safe in Node, browsers, and Cloudflare Workers). */
export function detectHostJetAbi(): JetAbi | null {
  const proc = (globalThis as { process?: { platform?: string; arch?: string } }).process
  if (proc && typeof proc.platform === 'string' && typeof proc.arch === 'string') {
    const key = `${proc.platform}-${proc.arch}`
    if (key === 'linux-x64') return 'napi-linux-x64'
    if (key === 'linux-arm64') return 'napi-linux-arm64'
    if (key === 'darwin-arm64') return 'napi-darwin-arm64'
    if (key === 'darwin-x64') return 'napi-darwin-x64'
    if (key === 'win32-x64') return 'napi-win32-x64'
    return 'host-native-v1'
  }
  return 'wasm-aot-v1'
}

/** Divergence records a `JetRegistry` keeps (`divergences()`), the latest. */
export const MAX_DIVERGENCE_RECORDS = 256

export class JetRegistry {
  readonly #byKey = new Map<string, ChronologJet>()
  readonly #quarantined = new Map<string, QuarantinedJetInfo>()
  readonly #divergences: JetDivergenceRecord[] = []
  readonly #auditSampleRate: number
  readonly #onDivergence: ((record: JetDivergenceRecord) => void) | undefined
  #hits = 0
  #audits = 0

  constructor(options: JetRegistryOptions = {}) {
    const rate = options.auditSampleRate ?? 0
    if (!Number.isFinite(rate) || rate < 0 || rate > 1) throw new Error('JET_AUDIT_SAMPLE_RATE_INVALID')
    this.#auditSampleRate = rate
    this.#onDivergence = options.onDivergence
  }

  static #key(programHash: string, profileId?: ExecutionProfileId): string {
    return profileId === undefined ? programHash : `${profileId}:${programHash}`
  }

  get auditSampleRate(): number {
    return this.#auditSampleRate
  }

  /** Deterministic audit sampling decision for an invocation key (e.g. factId or derivation key). */
  shouldAudit(sampleKey: string): boolean {
    return auditSampled(this.#auditSampleRate, sampleKey)
  }

  register<TInput, TContext, TResult>(jet: ChronologJet<TInput, TContext, TResult>): void {
    if (!jet.jetId || !jet.programHash) {
      throw new Error('JET_REGISTRATION_INVALID')
    }
    this.#byKey.set(JetRegistry.#key(jet.programHash, jet.profileId), jet)
  }

  unregister(programHash: string, profileId?: ExecutionProfileId): boolean {
    return this.#byKey.delete(JetRegistry.#key(programHash, profileId))
  }

  quarantine(jetId: string, reason: string, nowMs = Date.now()): void {
    perfCount('jet.quarantine')
    this.#quarantined.set(jetId, { jetId, reason, quarantinedAtMs: nowMs })
  }

  /** Quarantine `jet` after a differential mismatch and emit a structured `JetDivergenceRecord`. */
  recordDivergence(
    jet: Pick<ChronologJet, 'jetId' | 'programHash' | 'profileId'>,
    reason: string,
    nowMs = Date.now(),
  ): JetDivergenceRecord {
    this.quarantine(jet.jetId, reason, nowMs)
    const record: JetDivergenceRecord = {
      jetId: jet.jetId,
      programHash: jet.programHash,
      ...(jet.profileId !== undefined ? { profileId: jet.profileId } : {}),
      reason,
      detectedAtMs: nowMs,
    }
    this.#divergences.push(record)
    // The latest ones only: a long-lived registry (a pool worker's) never grows without bound
    if (this.#divergences.length > MAX_DIVERGENCE_RECORDS) this.#divergences.shift()
    this.#onDivergence?.(record)
    return record
  }

  /**
   * Pass a divergence another registry recorded to this one's `onDivergence` (a registry that
   * answers on this one's behalf, such as a finality runtime's own standard jets). Nothing here
   * is quarantined: the jet is not registered here.
   */
  notifyDivergence(record: JetDivergenceRecord): void {
    this.#onDivergence?.(record)
  }

  divergences(): readonly JetDivergenceRecord[] {
    return this.#divergences.slice()
  }

  unquarantine(jetId: string): boolean {
    return this.#quarantined.delete(jetId)
  }

  isQuarantined(jetId: string): boolean {
    return this.#quarantined.has(jetId)
  }

  quarantineInfo(jetId: string): QuarantinedJetInfo | undefined {
    return this.#quarantined.get(jetId)
  }

  resolve(
    programHash: string,
    options?: { readonly profileId?: ExecutionProfileId; readonly disableJets?: boolean },
  ): ChronologJet | null {
    perfCount('jet.resolve')
    if (options?.disableJets === true) return null
    const exact = options?.profileId !== undefined
      ? this.#byKey.get(JetRegistry.#key(programHash, options.profileId))
      : undefined
    const candidate = exact ?? this.#byKey.get(JetRegistry.#key(programHash))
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

  /** Count jet runs and audits a pool worker made for this registry (`applyWorkerJetReport`; its own perf counters came with its reply). */
  recordWorkerRuns(hits: number, audits: number): void {
    this.#hits += hits
    this.#audits += audits
  }

  list(): readonly ChronologJet[] {
    return [...this.#byKey.values()]
  }

  diagnostics(): JetRegistryDiagnostics {
    return {
      auditSampleRate: this.#auditSampleRate,
      hostAbi: detectHostJetAbi(),
      registered: [...this.#byKey.values()].map(j => ({
        jetId: j.jetId,
        version: j.version,
        programHash: j.programHash,
        ...(j.profileId !== undefined ? { profileId: j.profileId } : {}),
        quarantined: this.#quarantined.has(j.jetId),
      })),
      quarantined: [...this.#quarantined.values()],
      divergences: this.#divergences.slice(),
      hits: this.#hits,
      audits: this.#audits,
    }
  }
}

/**
 * Prover-side audit of a proving-form jet. Before proving that the canonical program decided `claimed`
 * on `inputs`, a sampled prover (`registry.shouldAudit(sampleKey)`) re-runs the canonical program on each
 * input. Any disagreement quarantines the jet with a `JetDivergenceRecord`. Returns whether the proving
 * form may be used, which is false once the jet is quarantined.
 */
export async function auditProvingForm<TInput>(
  registry: JetRegistry,
  jet: Pick<ChronologJet, 'jetId' | 'programHash' | 'profileId'>,
  sampleKey: string,
  inputs: readonly TInput[],
  claimed: readonly boolean[],
  canonical: (input: TInput) => boolean | Promise<boolean>,
): Promise<boolean> {
  if (registry.isQuarantined(jet.jetId)) return false
  if (inputs.length !== claimed.length) throw new Error('JET_AUDIT_LENGTH_MISMATCH')
  if (!registry.shouldAudit(sampleKey)) return true
  registry.recordAudit()
  for (let i = 0; i < inputs.length; i++) {
    const expected = await canonical(inputs[i]!)
    if (expected !== claimed[i]) {
      registry.recordDivergence(jet, `proving form claimed ${claimed[i]} for input ${i}; canonical program decided ${expected}`)
      return false
    }
  }
  return true
}

let defaultJetRegistry: JetRegistry | null = null

/**
 * Configure (or clear with `null`) the process-wide default `JetRegistry` automatically attached
 * to sessions opened without an explicit `jetRegistry` option.
 */
export function setDefaultJetRegistry(registry: JetRegistry | null): void {
  defaultJetRegistry = registry
}

/** Return the process-wide default `JetRegistry`, or `null` when none is configured. */
export function getDefaultJetRegistry(): JetRegistry | null {
  return defaultJetRegistry
}
