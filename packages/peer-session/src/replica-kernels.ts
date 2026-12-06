import type { TopicKernelOptions } from '@chronolog/materializer'
import { observationVerificationBudget, UnsupportedReducerRuntimeError } from '@chronolog/materializer'
/**
 * The kernel set of one replica and the history-admission (control) pass that feeds it:
 * - `main`: folds every admitted op this replica holds (its local state);
 * - `control` (private-log full replica): blind kernel folding every public op, the admission probe
 *   that lockboxes are opened from;
 * - `admittedControl` (private-log full replica): blind kernel folding only admitted public ops,
 *   created when evidence excludes one;
 * - `probe` (public log / blind host with evidence): judges history before `main` folds it;
 * - `final`: the finalized view under a non-open history policy.
 * Every kernel is built by `newKernel()`; the SQLite-CAS driver is loaded lazily, only when the
 * reducers need it, and a kernel built before it loaded is swapped for one that has it.
 */
import { evaluateAdmission, type AdmissionDecision } from '@chronolog/authority'
import type { InputSettlement } from '@chronolog/authority/settlement'
import { verifiedKeyExposures, type KeyExposure, ObservationContextTracker, observationEvidenceRefs, type VerifiedObservationContext, createPublicEvaluationStore, TopicKernel, type KernelMaterializedCache, type KernelOperationInput, type KernelTraceEvent, type QuickJsSandboxOptions, type SqliteBuiltinDriver } from '@chronolog/materializer'
import { decodeLogGenesis, isControlTopic, PRIVATE_REDUCERS_PREFIX, type JsonValue } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { admissionOpRef, finalizedInputs, materializeControl } from './control-plane.js'
import type { FactStore } from './fact-store.js'
import type { KeyGroups } from './key-groups.js'
import type { AdmissionRosterView, SessionAdmission } from './admission.js'
import { reducersNeedSqlite } from './sqlite-need.js'
import { openBranchInitialState } from './branches.js'
import type { BranchInitialState } from '@chronolog/materializer/branch-bootstrap'

export interface ReplicaKernelsOptions {
  readonly genesisBytes: Uint8Array
  readonly privateLog: boolean
  readonly cas: ContentAddressedStore
  readonly blindHostMode: boolean
  readonly sandboxOptions: QuickJsSandboxOptions
  /** Main-kernel suffix folding (OpenApplicationSessionOptions.fold). */
  readonly fold?: { readonly high: number; readonly keep: number; readonly checkpoint?: number }
  readonly sqliteDriver?: SqliteBuiltinDriver
  readonly sqliteWasmModule?: WebAssembly.Module
  readonly sqliteWasmLoader?: () => Promise<WebAssembly.Module>
  /** Called whenever the main kernel is replaced (its snapshot frontier goes with it). */
  readonly onReplace: () => void
  /** Optional zero-overhead trace observer for main kernel operation outcomes. */
  readonly onKernelTrace?: (event: KernelTraceEvent) => void
}

/** Inputs of one control pass. */
export interface ControlPassDeps {
  readonly logId: string
  readonly facts: FactStore
  readonly keyGroups: KeyGroups
  readonly admission: SessionAdmission
  readonly roster: AdmissionRosterView
  /** Pull missing CAS nodes from mirrors (0 when none configured or nothing arrived). */
  readonly pullMissing: () => Promise<number>
  readonly hasMirrors: boolean
  /**
   * A control bundle is provisional (control-snapshot.ts): the control kernel must keep the
   * replica's own verified state, so this pass folds no public op into it (the main kernel serves
   * the bundle's state for reads; the background settlement replays the covered ops).
   */
  /** The control kernel dropped a restored frontier because an op sorted before it. */
  readonly onControlReset?: () => void
  /** Wraps kernel materialization (the session lets fact ingestion run meanwhile). */
  readonly whileMaterializing?: <T>(work: () => Promise<T>) => Promise<T>
}

function hasNonOpenSchedule(admission: JsonValue | null): boolean {
  if (admission === null || typeof admission !== 'object' || Array.isArray(admission)) return false
  const schedule = (admission as Readonly<Record<string, JsonValue>>).schedule
  if (!Array.isArray(schedule) || schedule.length === 0) return false
  return schedule.some(entry => {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) return true
    const policy = (entry as Readonly<Record<string, JsonValue>>).policy
    return policy === null || typeof policy !== 'object' || Array.isArray(policy) || (policy as Readonly<Record<string, JsonValue>>).mode !== 'open'
  })
}

export class ReplicaKernels {
  readonly #o: ReplicaKernelsOptions
  readonly #observations = new ObservationContextTracker()
  #observationContext: VerifiedObservationContext | undefined
  #keyExposures: readonly KeyExposure[] = []
  get observationMissing(): readonly string[] { return [...this.#observations.missing] }
  #driver: SqliteBuiltinDriver | undefined
  #loading: Promise<SqliteBuiltinDriver> | undefined
  /** `$reducers` / `$mounts` configurations already scanned and found not to need SQLite. */
  readonly #negative = new Set<string>()
  readonly #branchMissingCas = new Set<string>()
  #branchInitialState: BranchInitialState = { topics: {}, executionState: {} }
  #main: TopicKernel
  #mainHasSqlite: boolean
  #control: TopicKernel | null
  #admittedControl: TopicKernel | null = null
  #probe: TopicKernel | null = null
  #probeHasSqlite = false
  #final: TopicKernel | null = null
  readonly #finalScopes = new Map<string, TopicKernel>()
  /** Read views holding a kernel; a replaced kernel stays alive until its last view is released. */
  readonly #pins = new Map<TopicKernel, number>()
  /** Roots captured by read views survive rewinds that replace snapshots inside the same kernel. */
  readonly #viewRoots = new Map<string, number>()
  readonly #retired = new Set<TopicKernel>()
  readonly #retirements = new Set<Promise<void>>()
  /** Public-op evaluations shared by every kernel of this replica (one QuickJS evaluation per public op and pre-state). */
  readonly #publicEvaluations = createPublicEvaluationStore()

  constructor(options: ReplicaKernelsOptions) {
    this.#o = options
    this.#driver = options.sqliteDriver
    this.#mainHasSqlite = options.sqliteDriver !== undefined
    this.#main = this.newKernel()
    // The main kernel bounds ordinary reducer replay to its suffix; every
    // path that rematerializes it handles KERNEL_FRONTIER_REWIND by a full replay.
    this.#main.enableFolding(options.fold)
    this.#control = options.privateLog && !options.blindHostMode ? this.newKernel({ blind: true }) : null
  }

  get branchInitialState(): BranchInitialState { return this.#branchInitialState }
  get branchMissingCas(): readonly string[] { return [...this.#branchMissingCas] }
  get main(): TopicKernel { return this.#main }
  get control(): TopicKernel | null { return this.#control }
  get final(): TopicKernel | null { return this.#final }
  finalForScope(scopeKey: string): TopicKernel | null { return this.#finalScopes.get(scopeKey) ?? null }
  get sqliteDriver(): SqliteBuiltinDriver | undefined { return this.#driver }

  /** Kernel whose `$*` state drives control decisions (the replica's own control replay while a snapshot is provisional). */
  controlView(provisional: boolean): TopicKernel {
    return provisional ? this.#admittedControl ?? this.#control ?? this.#main : this.#main
  }

  /** Every live kernel (main first). */
  all(): TopicKernel[] {
    return [this.#main, this.#control, this.#admittedControl, this.#probe, this.#final, ...this.#finalScopes.values()].filter((k): k is TopicKernel => k !== null)
  }

  /** Live state and every unreleased view's captured CAS graph. */
  gcRoots(): Set<string> {
    const roots = new Set(this.#viewRoots.keys())
    for (const kernel of this.all()) for (const root of kernel.gcRoots()) roots.add(root)
    return roots
  }

  /** A fresh kernel for this log (session blind mode unless `blind` is set; SQLite once loaded). */
  #kernelOptions(options: { readonly blind?: boolean; readonly replaySliceMs?: number } = {}): TopicKernelOptions {
    return {
      keyExposures: this.#keyExposures,
      ...(this.#observationContext === undefined ? {} : { observationContext: this.#observationContext }),
      genesis: this.#o.genesisBytes,
      cas: this.#o.cas,
      branchInitialState: this.#branchInitialState,
      blindHostMode: options.blind ?? this.#o.blindHostMode,
      ...(options.blind !== true && this.#o.onKernelTrace !== undefined ? { onKernelTrace: this.#o.onKernelTrace } : {}),
      ...(options.replaySliceMs === undefined ? {} : { replaySliceMs: options.replaySliceMs }),
      publicEvaluations: this.#publicEvaluations,
      ...this.#o.sandboxOptions,
      ...(this.#driver === undefined ? {} : { sqliteDriver: this.#driver }),
    }
  }
  newKernel(options: { readonly blind?: boolean; readonly replaySliceMs?: number } = {}): TopicKernel {
    return new TopicKernel(this.#kernelOptions(options))
  }

  /** Explicit replay capture shares exactly the live owner's configuration, without live memo tables. */
  captureInterpretationOptions() {
    const { observationContext: _context, publicEvaluations: _memo, onKernelTrace: _trace, ...kernel } = this.#kernelOptions()
    return { kernel: { ...kernel, keyExposures: structuredClone(this.#keyExposures),
      branchInitialState: structuredClone(this.#branchInitialState) }, observationRefs: [...this.#observationContext?.refs ?? []] }
  }

  readonly observationHistoryMissing = new Set<string>()

  async refreshObservations(logId: string, facts: FactStore): Promise<void> {
    for (const id of this.observationHistoryMissing) if (facts.holdsOp(id)) this.observationHistoryMissing.delete(id)
    const refs = observationEvidenceRefs(facts.evidenceList(), logId)
    const genesis = decodeLogGenesis(this.#o.genesisBytes)
    const context = await this.#observations.update(refs, { cas: this.#o.cas,
      fuelBudget: observationVerificationBudget(genesis.limits.maxFuel), maxMemoryBytes: genesis.limits.maxMemoryBytes,
      sandboxOptions: refs.length === 0 ? this.#o.sandboxOptions : await this.replaySandboxOptions() })
    const exposures = verifiedKeyExposures(facts.evidenceList(), logId)
    if (JSON.stringify(exposures) === JSON.stringify(this.#keyExposures) && JSON.stringify(context.refs) === JSON.stringify(this.#observationContext?.refs ?? [])) return
    // Evidence is not an arrival event applied to old state. It is an explicit new replay input.
    // Never use an old frontier or a cached public evaluation under the new context.
    facts.unpackAll()
    for (const kernel of this.all()) for (const id of kernel.adoptedFrontierOpIds()) {
      if (!facts.holdsOp(id)) this.observationHistoryMissing.add(id)
    }
    this.#observationContext = context
    this.#keyExposures = exposures
    for (const kernel of [this.#probe, this.#admittedControl]) if (kernel !== null) this.#retire(kernel)
    this.#probe = null
    this.#admittedControl = null
    this.resetControl()
    this.replace(this.newKernel())
  }

  /** Replace the control kernel by a fresh one that replays every held public op (private full replicas). */
  resetControl(): void {
    if (this.#control === null) return
    this.#retire(this.#control)
    this.#control = this.newKernel({ blind: true })
  }

  /** Swap the control kernel (a settled control bundle's verifier); private full replicas only. */
  replaceControl(next: TopicKernel): void {
    if (this.#control === null) { this.#dispose(next); return }
    if (next !== this.#control) this.#retire(this.#control)
    this.#control = next
  }

  /** Swap the main owner, retain the old kernel for held views, and invalidate dependent snapshot state. */
  replace(next: TopicKernel): void {
    next.enableFolding(this.#o.fold)
    if (next !== this.#main) this.#retire(this.#main)
    this.#main = next
    this.#mainHasSqlite = this.#driver !== undefined
    if (this.#final !== null) this.#retire(this.#final)
    this.#final = null
    for (const kernel of this.#finalScopes.values()) this.#retire(kernel)
    this.#finalScopes.clear()
    this.#o.onReplace()
  }

  /** Replace the main owner with a fresh kernel; callers replay its original facts. */
  rebuildMain(): void {
    this.replace(this.newKernel())
  }

  /**
   * Keep `kernel` and its captured CAS roots alive for a read view. A kernel swap must not dispose
   * its query runtime, and a rewind inside the same kernel must not collect the view's old state.
   * Capture synchronously with the view; release decrements only this capture (idempotently).
   */
  retain(kernel: TopicKernel): () => void {
    const roots = kernel.gcRoots()
    for (const root of roots) this.#viewRoots.set(root, (this.#viewRoots.get(root) ?? 0) + 1)
    this.#pins.set(kernel, (this.#pins.get(kernel) ?? 0) + 1)
    let released = false
    return () => {
      if (released) return
      released = true
      for (const root of roots) {
        const left = (this.#viewRoots.get(root) ?? 1) - 1
        if (left > 0) this.#viewRoots.set(root, left)
        else this.#viewRoots.delete(root)
      }
      const left = (this.#pins.get(kernel) ?? 1) - 1
      if (left > 0) { this.#pins.set(kernel, left); return }
      this.#pins.delete(kernel)
      if (this.#retired.delete(kernel)) this.#dispose(kernel)
    }
  }

  #retire(kernel: TopicKernel): void {
    if (this.#pins.has(kernel)) this.#retired.add(kernel)
    else this.#dispose(kernel)
  }

  #dispose(kernel: TopicKernel): void {
    kernel.dispose()
    const pending = kernel.retentionSettled
    this.#retirements.add(pending)
    void pending.finally(() => this.#retirements.delete(pending))
  }

  get retentionSettled(): Promise<void> {
    return Promise.all([...this.#retirements, ...this.all().map(kernel => kernel.retentionSettled), ...[...this.#retired].map(kernel => kernel.retentionSettled)]).then(() => undefined)
  }

  /** The one lazy SQLite-CAS driver load (a failed load is retried on the next call). */
  async loadSqlite(): Promise<SqliteBuiltinDriver> {
    if (this.#driver !== undefined) return this.#driver
    const loader = this.#loading ??= (async () => {
      const { createSqliteCasDriver } = await import('chronolog-db')
      const wasmModule = this.#o.sqliteWasmModule ?? (this.#o.sqliteWasmLoader !== undefined ? await this.#o.sqliteWasmLoader() : undefined)
      // A reducer worker opens its own driver from the same compiled module.
      this.#o.sandboxOptions.reducerHost?.useSqliteWasm?.(wasmModule)
      return createSqliteCasDriver({ ...(wasmModule === undefined ? {} : { wasmModule }) })
    })()
    try {
      this.#driver = await loader
    } catch (err) {
      if (this.#loading === loader) this.#loading = undefined
      throw err
    }
    return this.#driver
  }

  /**
   * Retry a replay once after provisioning a builtin this SDK actually supplies.
   * A received batch can install a program and invoke it before configuration discovery
   * sees the new binding. Availability is a host concern; the original facts replay
   * unchanged on a fresh owner, never as rejected commands or with a substitute pin.
   */
  async withSupportedRuntime<T>(work: () => Promise<T>, rebuild: () => void | Promise<void>): Promise<T> {
    try {
      return await work()
    } catch (error) {
      if (!(error instanceof UnsupportedReducerRuntimeError) ||
          error.required.js !== error.supported.js ||
          Object.keys(error.required.builtins ?? {}).length !== 1 ||
          error.supported.builtins?.['chronolog:sqlite'] !== undefined) throw error
      const required = error.required.builtins?.['chronolog:sqlite']
      const { SQLITE_CAS_BUILTIN_ID } = await import('chronolog-db')
      if (required !== SQLITE_CAS_BUILTIN_ID ||
          (this.#driver !== undefined && this.#driver.builtinId !== required)) throw error
      await this.loadSqlite()
      await rebuild()
      // Deliberately outside the catch: a second failure remains unavailable.
      return work()
    }
  }

  /**
   * Cache verification executes original facts and can discover the same declared capabilities
   * as ordinary replay. Resolve the current owner again after provisioning and replacement;
   * a failed attempt's kernel is never reused or promoted from the candidate's state.
   */
  async restoreCache(scope: 'main' | 'control', cache: KernelMaterializedCache, inputs: readonly KernelOperationInput[]): Promise<boolean> {
    return this.withSupportedRuntime(async () => {
      const kernel = scope === 'main' ? this.#main : this.#control
      return kernel !== null && await kernel.restoreMaterializedCache(cache, inputs)
    }, () => {
      if (scope === 'main') this.rebuildMain()
      else this.resetControl()
    })
  }

  /** Prepare the shared lazy runtime for an explicitly requested foreign replay. */
  async replaySandboxOptions(): Promise<QuickJsSandboxOptions> {
    return { ...this.#o.sandboxOptions, sqliteDriver: await this.loadSqlite() }
  }

  /** Load the driver when the reducers (default: the main kernel's) need it; true when the main kernel must be rebuilt. */
  async ensureSqlite(reducersOverride?: JsonValue | null, mountsOverride?: JsonValue | null): Promise<boolean> {
    if (this.#driver !== undefined) return !this.#mainHasSqlite
    const main = this.#main
    const extraReducers: JsonValue[] = []
    const extraHashes: string[] = []
    if (!this.#o.blindHostMode && this.#o.privateLog) {
      for (const name of Object.keys(main.topics)) {
        if (!name.startsWith(PRIVATE_REDUCERS_PREFIX)) continue
        const val = main.topic(name)
        if (val !== null) {
          extraReducers.push(val)
          extraHashes.push(`${name}=${main.topicHash(name) ?? ''}`)
        }
      }
    }
    const memoKey = `${reducersOverride !== undefined ? JSON.stringify(reducersOverride) : `hash:${main.topicHash('$reducers') ?? ''}`}\0${mountsOverride !== undefined ? JSON.stringify(mountsOverride) : `mhash:${main.topicHash('$mounts') ?? ''}`}\0${extraHashes.sort().join(';')}`
    if (this.#negative.has(memoKey)) return false
    const reducersRaw = reducersOverride !== undefined ? reducersOverride : main.topic('$reducers')
    if (reducersRaw === null) return false
    const mountsRaw = mountsOverride !== undefined ? mountsOverride : main.topic('$mounts')
    const skip = (topic: string): boolean => this.#o.blindHostMode && this.#o.privateLog && !isControlTopic(topic)
    const { needs, incomplete } = await reducersNeedSqlite(this.#o.cas, reducersRaw, mountsRaw, skip, extraReducers)
    if (!needs) {
      if (!incomplete) {
        if (this.#negative.size > 64) this.#negative.clear()
        this.#negative.add(memoKey)
      }
      return false
    }
    await this.loadSqlite()
    return !this.#mainHasSqlite
  }

  /** True when the main kernel was built without the driver its reducers need (and now can be). */
  async needsRebuild(reducers: JsonValue | null, mounts?: JsonValue | null): Promise<boolean> {
    return !this.#mainHasSqlite && await this.ensureSqlite(reducers, mounts) && this.#driver !== undefined
  }

  /** Recreate private control evaluators when their declared program closure first requires SQLite. */
  async #prepareControlRuntime(d: ControlPassDeps): Promise<boolean> {
    if (this.#control === null || this.#control.sandbox.sqliteBuiltinId !== null) return false
    await this.ensureSqlite(this.#control.topic('$reducers'), this.#control.topic('$mounts'))
    if (this.#driver === undefined) return false
    // The old public outcomes used a different builtin set. Replaying all held facts under
    // the prepared runtime gives control and application kernels the same execution meaning.
    d.facts.unpackAll()
    this.resetControl()
    if (this.#admittedControl !== null) {
      this.#retire(this.#admittedControl)
      this.#admittedControl = null
    }
    d.onControlReset?.()
    return true
  }

  /**
   * The history-admission pass: fold public ops on the control kernel(s), open lockboxes, decrypt
   * envelopes, decide admission, refresh the roster and rewrap pending own ops. Returns the kernel
   * holding the admitted control state, every held op as kernel input, and whether anything was
   * rewrapped.
   */
  async admitHistory(d: ControlPassDeps): Promise<{
    readonly control: TopicKernel
    readonly all: ReadonlyMap<string, KernelOperationInput>
    readonly rewrapped: boolean
  }> {
    return this.withSupportedRuntime(() => this.#admitHistory(d), () => {
      d.facts.unpackAll()
      this.resetControl()
      for (const kernel of [this.#probe, this.#admittedControl]) if (kernel !== null) this.#retire(kernel)
      this.#probe = null
      this.#admittedControl = null
      this.rebuildMain()
      d.onControlReset?.()
    })
  }

  async #admitHistory(d: ControlPassDeps): Promise<{
    readonly control: TopicKernel
    readonly all: ReadonlyMap<string, KernelOperationInput>
    readonly rewrapped: boolean
  }> {
    await this.#prepareControlRuntime(d)
    const publicOps = d.facts.publicInputs()
    if (this.#control !== null) {
      // Private log full replica: the public control pass runs on the isolated blind control
      // kernel (the admission probe), so the main kernel never loses private ops or suffix
      // snapshots mid-rematerialization. Lockboxes are opened from the probe state (a superset;
      // keys are commitment-bound, so a key from an excluded rotation is never selected).
      let controlOps = publicOps
      if (d.admission.pinnedFrontier !== null && this.#control.frontierOrderLength > 0 && controlOps.length > 0) {
        const pf = d.admission.pinnedFrontier
        const included = new Set(pf.includedOpIds)
        controlOps = controlOps.filter(op => {
          const ref = admissionOpRef(op)
          return !(ref.authorTimestampMs <= pf.closedThroughMs && !included.has(ref.opId))
        })
      }
      const meanwhile = d.whileMaterializing ?? (<T>(work: () => Promise<T>): Promise<T> => work())
      const control = this.#control
      let controlPass: Awaited<ReturnType<TopicKernel['materialize']>>
      try {
        controlPass = await meanwhile(() => control.materialize(controlOps))
      } catch (error) {
        if (!(error instanceof Error) || error.message !== 'KERNEL_FRONTIER_REWIND') throw error
        // An op sorts before a restored control frontier. Without that frontier's public ops the
        // control kernel keeps it and parks the op (`history/<opId>`) until they or a newer
        // checkpoint arrive; with them it replays every public op held.
        let parked = false
        let recovered: Awaited<ReturnType<TopicKernel['materialize']>> | undefined
        if (this.#control.hasAdoptedFrontier && !this.#control.frontierHeld(opId => d.facts.holdsOp(opId))) {
          try {
            recovered = await meanwhile(() => control.materialize(controlOps, { parkBeforeFrontier: true }))
            parked = true
          } catch (again) {
            if (!(again instanceof Error) || again.message !== 'KERNEL_FRONTIER_REWIND') throw again
          }
        }
        if (!parked) {
          this.#retire(this.#control)
          const fresh = this.#control = this.newKernel({ blind: true })
          d.onControlReset?.()
          recovered = await meanwhile(() => fresh.materialize(controlOps))
        }
        controlPass = recovered!
      }
      // A reducer installation in this pass can introduce SQLite. This restart happens
      // at most once: the replacement control kernel keeps the one loaded driver.
      if (await this.#prepareControlRuntime(d)) return this.#admitHistory(d)
      await d.keyGroups.unsealAvailable(this.#control)
      for (let hop = 0; hop < 8 && d.keyGroups.missingTreeCount > 0 && d.hasMirrors; hop++) {
        if (await d.pullMissing() === 0) break
        await d.keyGroups.unsealAvailable(this.#control)
      }
      this.#branchMissingCas.clear()
      const initial = await openBranchInitialState({ genesis: decodeLogGenesis(this.#o.genesisBytes), cas: this.#o.cas, keys: (group, epoch) => d.keyGroups.candidates(group, epoch), known: this.#branchInitialState, onMissing: hash => this.#branchMissingCas.add(hash) })
      if (Object.keys(initial.topics).some(topic => !Object.hasOwn(this.#branchInitialState.topics, topic)) ||
          Object.keys(initial.executionState).some(group => !Object.hasOwn(this.#branchInitialState.executionState, group))) {
        this.#branchInitialState = initial
        this.rebuildMain()
      }
      await d.facts.decryptPending((group, epoch) => d.keyGroups.candidates(group, epoch))
      const all = d.facts.kernelInputs(this.#o.blindHostMode)
      const evidence = d.facts.evidenceList()
      const needAll = evidence.length > 0 || d.admission.pinnedFrontier !== null || hasNonOpenSchedule(this.#control.topic('$admission'))
      const probe = this.#control
      // Read from the facts before ingestion may run (`meanwhile`).
      const rawInputs = [...(needAll ? d.facts.allKernelInputs(this.#o.blindHostMode) : all).values()]
      const activeScopes = d.admission.consensusScopes()
      const needsTopics = activeScopes.some(s => typeof s.contract.scope === 'object' && s.contract.scope.kind === 'topics')
      const admissionOps = await Promise.all(rawInputs.map(async input => {
        const ref = admissionOpRef(input)
        if (!needsTopics || ref.visibility !== 'public' || ref.topics !== undefined || input.load === undefined) return ref
        await input.load()
        return { ...ref, topics: input.core.updates.map(u => u.topic) }
      }))
      const needsEnvelopes = activeScopes.some(s => s.contract.scope === 'log' || (typeof s.contract.scope === 'object' && s.contract.scope.kind === 'group'))
      const envelopeIndex = needsEnvelopes ? d.facts.settlementEnvelopes() : null
      const scopedAdmissionOps = envelopeIndex === null ? admissionOps : admissionOps.map(op => {
        if (op.visibility === 'public') return op
        const digests = envelopeIndex.get(op.opId) ?? []
        const group = op.group ?? (digests.length > 0 ? d.facts.envelopeGroup(digests[0]!) ?? undefined : undefined)
        return { ...op, ...(group === undefined ? {} : { group }), envelopeDigests: digests }
      })
      const pass = await meanwhile(() => materializeControl({
        logId: d.logId,
        probe,
        publicOps: controlOps,
        probeResult: controlPass,
        admissionOps: scopedAdmissionOps,
        evidence,
        pinnedFrontier: d.admission.pinnedFrontier,
        admitted: () => this.#admittedControl ??= this.newKernel({ blind: true }),
      }))
      const hasSettlement = pass.admission.settlement !== undefined || (pass.admission.settlements !== undefined && pass.admission.settlements.size > 0)
      if (!hasSettlement) d.admission.decision = pass.admission
      else {
        await d.admission.commitDecision(pass.admission)
        const decided = d.admission.decision
        if (decided.settlements !== undefined && decided.settlements.size > 0) {
          for (const s of decided.settlements.values()) d.facts.bindSettlement(s)
        } else if (decided.settlement !== undefined) {
          d.facts.bindSettlement(decided.settlement)
        }
      }
      await d.facts.supersedeEvidence(pass.admission.supersededEvidence)
      await d.roster.refresh(pass.control)
      return { control: pass.control, all, rewrapped: await d.keyGroups.rewrapPendingLocalOps(pass.control) }
    }
    // Public log or blind host: admission itself can import SQLite. Prepare the same
    // declared runtime before either the main evaluator or a history probe executes.
    if (await this.ensureSqlite()) {
      d.facts.unpackAll()
      this.rebuildMain()
    }
    // With evidence or a pinned frontier, a persistent probe judges history so the
    // main kernel never transiently exposes excluded operations.
    const all = d.facts.kernelInputs(this.#o.blindHostMode)
    if (d.facts.evidenceCount > 0 || d.admission.pinnedFrontier !== null) {
      if (this.#probe !== null && this.#driver !== undefined && !this.#probeHasSqlite) {
        this.#dispose(this.#probe)
        this.#probe = null
      }
      if (this.#probe === null) {
        this.#probe = this.newKernel()
        this.#probeHasSqlite = this.#driver !== undefined
      }
      const pass = await materializeControl({
        logId: d.logId,
        probe: this.#probe,
        publicOps,
        admissionOps: [...d.facts.allKernelInputs(this.#o.blindHostMode).values()].map(admissionOpRef),
        evidence: d.facts.evidenceList(),
        pinnedFrontier: d.admission.pinnedFrontier,
        admitted: 'caller',
      })
      const hasSettlement = pass.admission.settlement !== undefined || (pass.admission.settlements !== undefined && pass.admission.settlements.size > 0)
      if (!hasSettlement) d.admission.decision = pass.admission
      else {
        await d.admission.commitDecision(pass.admission)
        const decided = d.admission.decision
        if (decided.settlements !== undefined && decided.settlements.size > 0) {
          for (const s of decided.settlements.values()) d.facts.bindSettlement(s)
        } else if (decided.settlement !== undefined) {
          d.facts.bindSettlement(decided.settlement)
        }
      }
      await d.facts.supersedeEvidence(pass.admission.supersededEvidence)
      return { control: pass.control, all, rewrapped: false }
    }
    d.admission.decision = await evaluateAdmission({
      logId: d.logId,
      ops: [...all.values()].map(admissionOpRef),
      evidence: [],
      pinnedFrontier: null,
      evaluator: this.#main.createAdmissionEvaluator(),
    })
    return { control: this.#main, all, rewrapped: false }
  }

  /** Fold the finalized view under a closed history frontier (null clears it). */
  async materializeFinal(all: Iterable<KernelOperationInput>, decision: AdmissionDecision, facts?: FactStore): Promise<TopicKernel | null> {
    const allList = [...all]
    const settlements = decision.settlements
    const batchesFor = (settlement: InputSettlement, envIndex: ReadonlyMap<string, readonly string[]> | null): readonly { readonly height: number; readonly opIds: readonly string[] }[] | undefined => {
      if (settlement.batchesSince === undefined) return undefined
      let digestToOp: Map<string, string> | null = null
      if (envIndex !== null) {
        digestToOp = new Map()
        for (const [opId, digests] of envIndex) for (const d of digests) digestToOp.set(d, opId)
      }
      const out: { readonly height: number; readonly opIds: readonly string[] }[] = []
      for (const batch of settlement.batchesSince()) {
        const opIds: string[] = []
        for (const item of batch.inputs) {
          if (item.kind === 'operation') opIds.push(item.id)
          else {
            const mapped = digestToOp?.get(item.id)
            if (mapped !== undefined) opIds.push(mapped)
          }
        }
        out.push({ height: batch.height, opIds })
      }
      return out
    }
    if (settlements !== undefined && settlements.size > 0) {
      const needsEnvelopes = [...settlements.values()].some(s => s.scope === 'log' || (typeof s.scope === 'object' && s.scope.kind === 'group'))
      const envIndex = needsEnvelopes && facts !== undefined ? facts.settlementEnvelopes() : null
      for (const [scopeKey, settlement] of settlements) {
        const scoped = allList.filter(input => {
          const base = admissionOpRef(input)
          const digests = envIndex !== null && base.visibility === 'encrypted' ? (envIndex.get(base.opId) ?? []) : undefined
          const group = base.group ?? (digests !== undefined && digests.length > 0 && facts !== undefined ? facts.envelopeGroup(digests[0]!) ?? undefined : undefined)
          return settlement.classify({ ...base, ...(group === undefined ? {} : { group }), ...(digests === undefined ? {} : { envelopeDigests: digests }) }) === 'included'
        })
        let kernel = this.#finalScopes.get(scopeKey)
        if (kernel === undefined) { kernel = this.newKernel(); this.#finalScopes.set(scopeKey, kernel) }
        const settlementBatches = batchesFor(settlement, envIndex)
        await kernel.materialize(scoped, settlementBatches === undefined ? {} : { settlementBatches })
      }
      for (const [scopeKey, kernel] of [...this.#finalScopes.entries()]) {
        if (!settlements.has(scopeKey)) { this.#retire(kernel); this.#finalScopes.delete(scopeKey) }
      }
    } else if (this.#finalScopes.size > 0) {
      for (const kernel of this.#finalScopes.values()) this.#retire(kernel)
      this.#finalScopes.clear()
    }
    if (decision.closedThroughMs === null) return null
    this.#final ??= this.newKernel()
    const primaryBatches = decision.settlement !== undefined
      ? batchesFor(decision.settlement, (decision.settlement.scope === 'log' || (typeof decision.settlement.scope === 'object' && decision.settlement.scope.kind === 'group')) && facts !== undefined ? facts.settlementEnvelopes() : null)
      : undefined
    await this.#final.materialize(finalizedInputs(allList, decision), primaryBatches === undefined ? {} : { settlementBatches: primaryBatches })
    return this.#final
  }

  /** The session is closing: no kernel waits for (or starts) a reducer call on a worker. */
  abortReducerCalls(): void {
    for (const kernel of [...this.all(), ...this.#retired]) kernel.abortReducerCalls()
  }

  dispose(): void {
    for (const kernel of [...this.all(), ...this.#retired]) this.#dispose(kernel)
    this.#retired.clear()
    this.#pins.clear()
    this.#viewRoots.clear()
  }
}
