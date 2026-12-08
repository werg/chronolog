import type { FactLabel, FactPart, FactTarget } from './codec.js'
import type { UsageVector } from './fuel.js'

/**
 * Authoritative execution profiles supported behind Chronolog's shared
 * capability-scoped, revisioned computation contract.
 */
export type ExecutionProfileId =
  | 'esm-quickjs'
  | 'wasm-pure'
  | 'wasi-cas-v1'
  | 'wasi-proc-v1'
  | 'datalog-v1'
  | 'riscv-linux-v1'

/**
 * Metering policy separated from execution semantics and local host policy.
 * - `bytecode`: mandatory under sovereign / paranoid policies (full fuel + stack instrumentation).
 * - `cooperative`: skips per-block WASM rewriting on cooperative logs; program/emulator reports deterministic semantic usage and yield boundaries.
 * - `none`: validation-only on trusted local/personal logs, bounded by local host watchdogs.
 */
export type MeteringPolicy = 'bytecode' | 'cooperative' | 'none'

/** Persistence tier for a Chronolog topic or live channel. */
export type PersistenceTier = 'persistent' | 'ephemeral-shared' | 'ephemeral-local'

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

/** Optional linear-time and read-set preconditions attached to a command intent. */
export interface InvocationPreconditions {
  /** Expected prior topic/domain state root (32-byte hex); rejects as `proc:state_diverged` on mismatch. */
  readonly expectedStateRoot?: string
  /** Bounded read-set hash assumptions; rejects as `vfs:stale_read` if any entry changed before commit. */
  readonly basedOnReads?: readonly { readonly path: string; readonly expectedHash: string | null }[]
  /** Require `effectiveTimeMs >= lastEffectiveTimeMs`; rejects as `proc:clock_regression` on backward jump. */
  readonly monotonicTime?: boolean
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
  readonly preconditions?: InvocationPreconditions
}

/**
 * Contract 2 — Execution Profile descriptor pinning semantics for a computation.
 */
export interface ExecutionProfile {
  readonly profileId: ExecutionProfileId
  readonly programHash: string
  readonly metering: MeteringPolicy
  readonly canonicalNaN: boolean
  readonly allowedBuiltins: readonly string[]
  readonly maxMemoryBytes: number
  readonly maxFuel: number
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
 * Pluggable accelerator interface (registered in `@chronolog/kernel` to keep the
 * package dependency DAG acyclic across `datalog`, `derivations`, and `materializer`).
 *
 * A jet MUST match the canonical program's observable outputs, CAS mutations,
 * continuations, and semantic `UsageVector`. It is strictly an opt-in local accelerator.
 */
export interface ChronologJet<TInput = unknown, TContext = unknown, TResult = unknown> {
  readonly jetId: string
  readonly version: string
  readonly programHash: string
  readonly profileId?: ExecutionProfileId
  invoke(input: TInput, ctx: TContext): TResult | Promise<TResult>
}

export interface QuarantinedJetInfo {
  readonly jetId: string
  readonly reason: string
  readonly quarantinedAtMs: number
}

/**
 * Registry of conforming local accelerators with audit-mode disable and runtime quarantine.
 */
export class JetRegistry {
  readonly #byKey = new Map<string, ChronologJet>()
  readonly #quarantined = new Map<string, QuarantinedJetInfo>()

  static #key(programHash: string, profileId?: ExecutionProfileId): string {
    return profileId === undefined ? programHash : `${profileId}:${programHash}`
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
    this.#quarantined.set(jetId, { jetId, reason, quarantinedAtMs: nowMs })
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
    if (options?.disableJets === true) return null
    const exact = options?.profileId !== undefined
      ? this.#byKey.get(JetRegistry.#key(programHash, options.profileId))
      : undefined
    const candidate = exact ?? this.#byKey.get(JetRegistry.#key(programHash))
    if (candidate === undefined) return null
    if (this.#quarantined.has(candidate.jetId)) return null
    return candidate
  }

  list(): readonly ChronologJet[] {
    return [...this.#byKey.values()]
  }
}
