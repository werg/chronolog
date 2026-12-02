/**
 * Admission surface of an `ApplicationSession`: the evaluated `$admission` roster (who reads,
 * writes, administers), the history-admission decision and locally pinned frontier, the
 * `session.admission.*` API (status, policies, checkpoints, evidence, checkpoint bootstrap) and
 * the `$seals` readers.
 */
import { bytesToHex } from '@chronolog/canonical'
import { privateSealsTopic, isControlTopic, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import {
  check,
  computeAdmissionScopeId,
  computeIncludedSetDigest,
  decodeRecord,
  encodeRecord,
  signAdmissionCheckpoint,
  hasCheckpointCoverage,
  type AdmissionCheckpointPayload,
  type AdmissionDecision,
  type AdmissionEquivocation,
  type AdmissionEvidence,
  type PinnedFrontier,
  type SigningIdentity,
} from '@chronolog/authority'
import { putCoverage, readCheckpointCoverage, readReplayCheckpoint, type KernelOperationInput, type ReplayCheckpointBase, type ReplayCheckpointCompiler, type ReplayStateBase, type TopicKernel } from '@chronolog/materializer'
import { compareInputs, inputOrder } from './session-model.js'
import type { BytesStore } from '@chronolog/records'
import { opFields } from './key-groups.js'
import type { ApplicationOperation, ApplicationSubmission } from './operation.js'
import type {
  AdmissionMultisigInfo,
  AdmissionRoster,
  AdmissionScheduleEntry,
  CheckpointBootstrapSnapshot,
  GuardiansConfig,
  MemberRecord,
  RecoveryRequestRecord,
  SealsTopicState,
} from './session-model.js'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }
const HEX32 = /^[0-9a-f]{64}$/u

interface EvaluatedAdmissionRoster {
  readonly mode: 'attested' | 'open' | 'multisig' | 'custom'
  readonly members: readonly MemberRecord[]
  readonly readers: ReadonlySet<string>
  readonly writers: ReadonlySet<string>
  readonly administrators: ReadonlySet<string>
  readonly publishers: ReadonlySet<string>
  readonly openReaders: boolean
  readonly openWriters: boolean
  readonly blockedAuthors: ReadonlySet<string>
  readonly admission: { readonly hostKey?: string } | null
  readonly guardians: GuardiansConfig | null
  readonly recoveryRequests: Readonly<Record<string, RecoveryRequestRecord>>
  readonly multisig: AdmissionMultisigInfo | null
}

const EMPTY_DECISION: AdmissionDecision = {
  closedThroughMs: null,
  includedOpIds: new Set(),
  excludedOpIds: new Set(),
  latestCheckpoint: null,
  verifiedEvidence: [],
  equivocations: [],
  supersededEvidence: [],
}

/** Normalized `$admission.schedule` of a kernel (an implicit open policy when none is set). */
export function admissionSchedule(kernel: TopicKernel): readonly AdmissionScheduleEntry[] {
  const raw = kernel.topic('$admission') as { readonly schedule?: unknown } | null
  if (raw !== null && typeof raw === 'object' && Array.isArray(raw.schedule) && raw.schedule.length > 0) {
    return raw.schedule.filter(
      (entry): entry is AdmissionScheduleEntry =>
        entry !== null && typeof entry === 'object' &&
        typeof (entry as { effectiveAfterMs?: unknown }).effectiveAfterMs === 'number' &&
        (entry as { policy?: unknown }).policy !== undefined,
    )
  }
  return [{ effectiveAfterMs: -1, policy: { kind: 'open' } }]
}

function parseStringList(val: unknown): { readonly keys: Set<string>; readonly open: boolean } {
  const keys = new Set<string>()
  let open = false
  if (Array.isArray(val)) {
    for (const item of val) {
      if (item === '*') open = true
      else if (typeof item === 'string') keys.add(item)
    }
  }
  return { keys, open }
}

const asObject = <T>(v: unknown): T | null => (v !== null && typeof v === 'object' && !Array.isArray(v) ? v as T : null)

/** Evaluate `$admission`'s roster query into membership sets (null fails closed). */
async function evaluateRoster(kernel: TopicKernel): Promise<EvaluatedAdmissionRoster | null> {
  try {
    const s = asObject<Record<string, unknown>>(await kernel.query('$admission', { kind: 'roster' }))
    if (s === null) return null
    const readers = parseStringList(s.readers)
    const writers = parseStringList(s.writers)
    const admission = asObject<{ readonly hostKey?: string }>(s.admission)
    const msRaw = asObject<{ readonly threshold?: unknown; readonly signers?: unknown; readonly proposals?: Record<string, JsonValue> }>(s.multisig)
    const multisig: AdmissionMultisigInfo | null = msRaw !== null && typeof msRaw.threshold === 'number' && Array.isArray(msRaw.signers)
      ? { threshold: msRaw.threshold, signers: msRaw.signers.filter((k): k is string => typeof k === 'string'), proposals: msRaw.proposals ?? {} }
      : null
    const openReaders = s.openReaders === true || readers.open
    const openWriters = s.openWriters === true || writers.open
    const mode: EvaluatedAdmissionRoster['mode'] =
      s.mode === 'attested' || s.mode === 'open' || s.mode === 'multisig'
        ? s.mode
        : multisig !== null ? 'multisig' : (openReaders || openWriters) ? 'open' : admission !== null ? 'attested' : 'custom'
    return {
      mode,
      members: Array.isArray(s.members)
        ? s.members.filter((m): m is MemberRecord => m !== null && typeof m === 'object' && typeof (m as MemberRecord).publicKey === 'string')
        : [],
      readers: readers.keys,
      writers: writers.keys,
      administrators: parseStringList(s.administrators).keys,
      publishers: parseStringList(s.publishers).keys,
      openReaders,
      openWriters,
      blockedAuthors: parseStringList(s.blockedAuthors).keys,
      admission,
      guardians: asObject<GuardiansConfig>(s.guardians),
      recoveryRequests: asObject<Record<string, RecoveryRequestRecord>>(s.recoveryRequests) ?? {},
      multisig,
    }
  } catch {
    return null // fail closed if $admission cannot be evaluated
  }
}

/** The evaluated `$admission` roster, refreshed when `$admission` or `$reducers` changes. */
export class AdmissionRosterView {
  readonly #privateLog: boolean
  #roster: EvaluatedAdmissionRoster | null = null
  #hash = ''

  constructor(privateLog: boolean) { this.#privateLog = privateLog }

  clear(): void { this.#roster = null; this.#hash = '' }

  async refresh(kernel: TopicKernel): Promise<void> {
    const hash = `${kernel.topicHash('$admission') ?? ''}:${kernel.topicHash('$reducers') ?? ''}:${kernel.observationContext?.digest ?? ''}`
    if (this.#roster !== null && hash === this.#hash) return
    this.#roster = await evaluateRoster(kernel)
    this.#hash = hash
  }

  roster(): AdmissionRoster {
    const p = this.#roster
    if (p === null) {
      return {
        members: [], readers: [], writers: [], administrators: [], publishers: [],
        openReaders: false, openWriters: false, blockedAuthors: [], admission: null,
        guardians: null, recoveryRequests: {}, multisig: null,
      }
    }
    return {
      mode: p.mode,
      members: p.members,
      readers: p.openReaders ? ['*'] : [...p.readers].sort(),
      writers: p.openWriters ? ['*'] : [...p.writers].sort(),
      administrators: [...p.administrators].sort(),
      publishers: [...p.publishers].sort(),
      openReaders: p.openReaders,
      openWriters: p.openWriters,
      blockedAuthors: [...p.blockedAuthors].sort(),
      admission: p.admission,
      guardians: p.guardians,
      recoveryRequests: p.recoveryRequests,
      multisig: p.multisig,
    }
  }

  member(publicKey: string): MemberRecord | null {
    return this.#roster?.members.find(m => m.publicKey === publicKey) ?? null
  }

  isBlockedAuthor(publicKey: string): boolean {
    return this.#roster !== null && this.#roster.blockedAuthors.has(publicKey)
  }

  isMember(publicKey: string): boolean {
    const r = this.#roster
    if (r === null) return false
    if (r.openWriters || r.openReaders) return HEX32.test(publicKey)
    return r.members.some(m => m.publicKey === publicKey) || r.readers.has(publicKey) || r.writers.has(publicKey) || r.administrators.has(publicKey)
  }

  isReader(publicKey: string): boolean {
    if (!this.#privateLog) return true
    const r = this.#roster
    if (r === null) return false
    if (r.openReaders) return HEX32.test(publicKey)
    return r.readers.has(publicKey)
  }

  isWriter(publicKey: string): boolean {
    const r = this.#roster
    if (r === null || r.blockedAuthors.has(publicKey)) return false
    if (r.openWriters) return HEX32.test(publicKey)
    return r.writers.has(publicKey) || r.administrators.has(publicKey)
  }

  isAdministrator(publicKey: string): boolean {
    return this.#roster !== null && this.#roster.administrators.has(publicKey)
  }

  isPublisher(publicKey: string): boolean {
    return this.#roster !== null && this.#roster.publishers.has(publicKey)
  }
}

/** `$seals` (locked reducers and frozen/append-only JSON paths) of a kernel. */
export function readSeals(kernel: TopicKernel): SealsTopicState {
  const raw = kernel.topic('$seals') as Partial<SealsTopicState> | null
  const reducers: Record<string, true> = {}
  const paths: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  if (raw !== null && typeof raw === 'object') {
    if (raw.reducers && typeof raw.reducers === 'object') {
      for (const [k, v] of Object.entries(raw.reducers)) if (v === true) reducers[k] = true
    }
    if (raw.paths && typeof raw.paths === 'object') {
      for (const [t, rules] of Object.entries(raw.paths)) {
        if (!rules || typeof rules !== 'object') continue
        const clean: Record<string, 'frozen' | 'append-only'> = {}
        for (const [p, mode] of Object.entries(rules)) if (mode === 'frozen' || mode === 'append-only') clean[p] = mode
        if (Object.keys(clean).length > 0) paths[t] = clean
      }
    }
  }
  return { reducers, paths }
}

/** Private path seals of one key group (`chronolog.seals.<group>`); `{}` when none. */
export function readPrivateSeals(kernel: TopicKernel, group: string): Readonly<Record<string, Readonly<Record<string, 'frozen' | 'append-only'>>>> {
  const raw = kernel.topic(privateSealsTopic(group)) as { readonly paths?: Record<string, Record<string, string>> } | null
  const out: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  for (const [t, rules] of Object.entries(raw?.paths ?? {})) {
    const clean: Record<string, 'frozen' | 'append-only'> = {}
    for (const [p, mode] of Object.entries(rules ?? {})) if (mode === 'frozen' || mode === 'append-only') clean[p] = mode
    if (Object.keys(clean).length > 0) out[t] = clean
  }
  return out
}

/**
 * Submit reducer pins and path seals (see `ApplicationSession.seal`): public `$seals` for reducer
 * pins and `$*` paths, the encrypted `chronolog.seals.<group>` topic of each key group otherwise.
 */
export async function submitSeals(deps: {
  readonly privateLog: boolean
  readonly kernel: TopicKernel
  readonly topicGroup: (topic: string) => string
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
}, options: {
  readonly reducers?: readonly string[]
  readonly paths?: readonly { readonly topic: string; readonly path: string; readonly mode?: 'frozen' | 'append-only'; readonly allowMutableReducer?: boolean }[]
} & OpOptions): Promise<ApplicationOperation> {
  const at = options.authorTimestampMs === undefined ? {} : { authorTimestampMs: options.authorTimestampMs }
  const publicBoundTopics = (deps.kernel.topic('$reducers') as { readonly topics?: Record<string, unknown> } | null)?.topics ?? {}
  const publicPaths = (options.paths ?? []).filter(p => !deps.privateLog || isControlTopic(p.topic))
  const privatePaths = (options.paths ?? []).filter(p => deps.privateLog && !isControlTopic(p.topic))
  const allReducers = [...new Set([...(options.reducers ?? []), ...privatePaths.filter(p => p.allowMutableReducer !== true).map(p => p.topic)])]
  const publicReducers: string[] = []
  const privateReducersByGroup = new Map<string, string[]>()
  for (const topic of allReducers) {
    // On private logs, a topic bound privately (not in public `$reducers.topics`) seals its reducer
    // inside `chronolog.seals.<group>` so its name never leaks into public `$seals`.
    if (deps.privateLog && !isControlTopic(topic) && !Object.hasOwn(publicBoundTopics, topic)) {
      const group = deps.topicGroup(topic)
      privateReducersByGroup.set(group, [...(privateReducersByGroup.get(group) ?? []), topic])
    } else {
      publicReducers.push(topic)
    }
  }
  const pathsByGroup = new Map<string, typeof privatePaths[number][]>()
  for (const p of privatePaths) {
    const group = deps.topicGroup(p.topic)
    pathsByGroup.set(group, [...(pathsByGroup.get(group) ?? []), p])
  }
  const allPrivateGroups = [...new Set([...pathsByGroup.keys(), ...privateReducersByGroup.keys()])].sort()
  const publicUpdates: TopicUpdate[] = []
  // An empty request still goes to `$seals`, whose reducer rejects it (`invalid_seal`).
  if (publicReducers.length > 0 || publicPaths.length > 0 || allPrivateGroups.length === 0) {
    publicUpdates.push({
      topic: '$seals',
      input: {
        action: 'seal',
        ...(publicReducers.length === 0 ? {} : { reducers: publicReducers }),
        ...(publicPaths.length === 0 ? {} : { paths: publicPaths as unknown as JsonValue }),
      },
    })
  }
  let last: ApplicationOperation | null = null
  if (publicUpdates.length > 0) {
    last = await deps.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...(options.operationId === undefined ? {} : { operationId: options.operationId }),
      ...at,
      updates: publicUpdates,
    })
    if (allPrivateGroups.length > 0) check((await last.materialized()).outcome === 'accepted', 'SEAL_REDUCER_PIN_REJECTED')
  }
  for (const group of allPrivateGroups) {
    const paths = pathsByGroup.get(group) ?? []
    const reducers = privateReducersByGroup.get(group) ?? []
    last = await deps.submit({
      awaitMaterialized: true,
      ...(options.operationId === undefined ? {} : { operationId: `${options.operationId}:${group}` }),
      ...at,
      updates: [{
        topic: privateSealsTopic(group),
        input: {
          action: 'seal',
          ...(reducers.length === 0 ? {} : { reducers }),
          ...(paths.length === 0 ? {} : { paths: paths.map(p => ({ topic: p.topic, path: p.path, ...(p.mode === undefined ? {} : { mode: p.mode }) })) as unknown as JsonValue }),
        },
      }],
    })
  }
  return last!
}

export interface SessionAdmissionOptions {
  readonly logId: string
  /** The current admission roster (members, permissions, policy). */
  readonly roster: () => AdmissionRoster
  readonly identity: SigningIdentity
  readonly store: BytesStore
  /** Store key prefix of the log (`v2/<logId>`). */
  readonly prefix: string
  readonly kernel: () => TopicKernel
  readonly replayCheckpoint: ReplayCheckpointCompiler
  /** Exact history retained by an adopted checkpoint, including after fact compaction. */
  readonly replayBase: () => ReplayCheckpointBase | null
  readonly replayStateBase: () => ReplayStateBase | null | Promise<ReplayStateBase | null>
  /** True while the session rests on an unaudited provisional or administrator-trusted snapshot. */
  readonly hasUnauditedSnapshot?: () => boolean
  /** Every held op as kernel input (public plus decrypted). */
  readonly inputs: () => ReadonlyMap<string, KernelOperationInput>
  readonly retained: (opId: string) => boolean
  readonly addEvidence: (evidence: AdmissionEvidence, extra?: readonly { readonly key: string; readonly value: Uint8Array }[]) => Promise<string>
  readonly mergeEvidence: (evidence: readonly AdmissionEvidence[]) => Promise<void>
  /** Adopt checkpoint state as this replica's frontier (the one snapshot adoption path). */
  readonly adoptCheckpoint: (snapshot: CheckpointBootstrapSnapshot, frontier: PinnedFrontier) => Promise<void>
  readonly submit: (input: ApplicationSubmission) => Promise<ApplicationOperation>
  readonly serial: <T>(work: () => Promise<T>) => Promise<T>
  /** Rematerialize (inside the serial lane) and notify fact listeners. */
  readonly rematerialize: () => Promise<void>
  readonly emitFacts: () => void
}

/** History-admission state (decision + pinned frontier) and the `session.admission` API. */
export class SessionAdmission {
  readonly #o: SessionAdmissionOptions
  #decision: AdmissionDecision = EMPTY_DECISION
  #pinnedFrontier: PinnedFrontier | null = null

  constructor(options: SessionAdmissionOptions) { this.#o = options }

  get decision(): AdmissionDecision { return this.#decision }
  set decision(next: AdmissionDecision) { this.#decision = next }
  get pinnedFrontier(): PinnedFrontier | null { return this.#pinnedFrontier }

  /**
   * Store a verified checkpoint's evidence chain (oldest first, the target checkpoint last) and pin
   * the target's frontier, unless a later frontier is already pinned: the admission state a
   * replica booted from that checkpoint needs instead of the history before it.
   */
  async adoptEvidenceChain(chain: readonly AdmissionEvidence[]): Promise<void> {
    const target = chain.at(-1)
    if (target === undefined) return
    for (const ev of chain.slice(0, -1)) await this.#o.addEvidence(ev)
    const payload = target.payload
    // The bundle carried the coverage subgraph; a replica that cannot read it keeps the evidence unpinned.
    const includedOpIds = hasCheckpointCoverage(payload) && payload.logId === this.#o.logId &&
        typeof payload.stateRoot === 'string' && typeof payload.historyDigest === 'string'
      ? await readCheckpointCoverage(this.#o.kernel().cas, payload, this.#o.logId).catch(() => null)
      : null
    if (!hasCheckpointCoverage(payload) || includedOpIds === null) {
      await this.#o.addEvidence(target)
      return
    }
    const frontier: PinnedFrontier = {
      closedThroughMs: typeof payload.closedThroughMs === 'bigint' ? payload.closedThroughMs : BigInt(Number(payload.closedThroughMs)),
      stateRoot: payload.stateRoot,
      historyDigest: payload.historyDigest,
      includedOpIds,
    }
    if (this.#pinnedFrontier !== null && this.#pinnedFrontier.closedThroughMs >= frontier.closedThroughMs) {
      await this.#o.addEvidence(target)
      return
    }
    this.#pinnedFrontier = frontier
    await this.#o.addEvidence(target, [{ key: `${this.#o.prefix}/pinned-frontier`, value: encodeRecord(frontier) }])
  }

  /** Load a persisted `pinned-frontier` entry; true when it was one. */
  hydrate(rest: string, value: Uint8Array): boolean {
    if (rest !== 'pinned-frontier') return false
    try {
      const pf = decodeRecord<PinnedFrontier>(value)
      if (pf && typeof pf.closedThroughMs === 'bigint' && typeof pf.stateRoot === 'string' && typeof pf.historyDigest === 'string' && Array.isArray(pf.includedOpIds)) {
        this.#pinnedFrontier = pf
      }
    } catch { /* ignore corrupt entry */ }
    return true
  }

  schedule(): readonly AdmissionScheduleEntry[] { return admissionSchedule(this.#o.kernel()) }

  /** True when a non-open history policy (or a pinned frontier) is active: a final view exists. */
  hasActivePolicy(): boolean {
    if (this.#pinnedFrontier !== null) return true
    return this.schedule().some(entry => {
      const p = entry.policy as { readonly kind?: unknown } | null
      return p !== null && typeof p === 'object' && p.kind !== 'open'
    })
  }

  /** Plain-language lifecycle of one op for UI badges. */
  opStatus(opId: string): 'equivocated' | 'finalized' | 'excluded' | 'synced' | 'local' {
    if (this.#decision.equivocations.length > 0) return 'equivocated'
    if (this.#decision.includedOpIds.has(opId)) return 'finalized'
    if (this.#decision.excludedOpIds.has(opId)) return 'excluded'
    if (this.#o.retained(opId)) return 'synced'
    return 'local'
  }

  scheduleAdmissionPolicy(options: { readonly effectiveAfterMs: bigint | number; readonly policy: JsonValue } & OpOptions): Promise<ApplicationOperation> {
    return this.#o.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{ topic: '$admission', input: { action: 'schedulePolicy', effectiveAfterMs: Number(options.effectiveAfterMs), policy: options.policy } }],
    })
  }

  /** The checkpoint scope that is active at `throughMs` (respecting monotonic policy handoff). */
  #activeScope(throughMs: bigint): { readonly scopeId: string; readonly kind: string | undefined } {
    const logId = this.#o.logId
    const scopeEntries = this.schedule().map(entry => ({ entry, scopeId: computeAdmissionScopeId(logId, entry.effectiveAfterMs, entry.policy) }))
    const closedByScope = new Map<string, bigint>()
    for (const ev of this.#decision.verifiedEvidence) {
      const p = ev.payload as Partial<AdmissionCheckpointPayload> | null
      if (!p || typeof p !== 'object' || typeof p.scopeId !== 'string') continue
      const closed = typeof p.closedThroughMs === 'bigint' ? p.closedThroughMs : BigInt(Number(p.closedThroughMs ?? 0))
      const prev = closedByScope.get(p.scopeId)
      if (prev === undefined || closed > prev) closedByScope.set(p.scopeId, closed)
    }
    let activeIdx = 0
    for (let i = 0; i < scopeEntries.length; i++) {
      const cur = scopeEntries[i]!
      if (BigInt(cur.entry.effectiveAfterMs) > throughMs) break
      if (i > 0) {
        const prev = scopeEntries[i - 1]!
        const prevKind = (prev.entry.policy as { readonly kind?: string } | null)?.kind
        if (prevKind !== 'open') {
          const prevClosed = closedByScope.get(prev.scopeId)
          if (prevClosed === undefined || prevClosed < BigInt(cur.entry.effectiveAfterMs)) break
        }
      }
      activeIdx = i
    }
    const active = scopeEntries[activeIdx]!
    return { scopeId: active.scopeId, kind: (active.entry.policy as { readonly kind?: string } | null)?.kind }
  }

  /** Admitted held ops with `authorTimestampMs <= throughMs`, in canonical order. */
  #admittedThrough(throughMs: bigint): KernelOperationInput[] {
    const included: KernelOperationInput[] = []
    for (const [opId, input] of this.#o.inputs()) {
      if (this.#decision.excludedOpIds.has(opId)) continue
      if (inputOrder(input).authorTimestampMs <= throughMs) included.push(input)
    }
    return included.sort(compareInputs)
  }

  readonly api = {
    /** The admission roster: members with their permissions, readers/writers, blocked authors, `$admission` policy. */
    roster: (): AdmissionRoster => this.#o.roster(),

    status: (): AdmissionDecision & {
      readonly schedule: readonly AdmissionScheduleEntry[]
      readonly pinnedFrontier: PinnedFrontier | null
    } => ({ ...this.#decision, schedule: this.schedule(), pinnedFrontier: this.#pinnedFrontier }),

    opStatus: (opId: string): 'equivocated' | 'finalized' | 'excluded' | 'synced' | 'local' => this.opStatus(opId),

    equivocations: (): readonly AdmissionEquivocation[] => this.#decision.equivocations,

    schedulePolicy: (options: { readonly effectiveAfterMs: bigint | number; readonly policy: JsonValue } & OpOptions): Promise<ApplicationOperation> =>
      this.scheduleAdmissionPolicy(options),

    pinCheckpoint: (options: {
      readonly closedThroughMs: bigint | number
      readonly stateRoot: string
      readonly historyDigest: string
      readonly includedOpIds: readonly string[]
    } & OpOptions): Promise<ApplicationOperation> => this.#o.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: '$admission',
        input: {
          action: 'pinCheckpoint',
          closedThroughMs: Number(options.closedThroughMs),
          stateRoot: options.stateRoot,
          historyDigest: options.historyDigest,
          includedOpIds: [...options.includedOpIds],
        },
      }],
    }),

    pinFrontier: async (frontier: PinnedFrontier | null): Promise<void> => {
      await this.#o.serial(async () => {
        this.#pinnedFrontier = frontier
        if (frontier === null) await this.#o.store.delete?.(`${this.#o.prefix}/pinned-frontier`)
        else await this.#o.store.put(`${this.#o.prefix}/pinned-frontier`, encodeRecord(frontier), { durability: 'strict' })
        await this.#o.rematerialize()
      })
    },

    /**
     * Sign a checkpoint over admitted public history through the requested timestamp. On a
     * public log that is the complete state; on a private log it is the control partition only.
     * `session.checkpoint()` computes a private replica's complete state without publishing it.
     */
    createCheckpoint: (options: {
      readonly throughMs: bigint
      readonly kind?: string
      readonly scopeId?: string
      readonly data?: JsonValue | ((payload: AdmissionCheckpointPayload) => JsonValue | Promise<JsonValue>)
    }): Promise<{ readonly evidence: AdmissionEvidence; readonly snapshot: CheckpointBootstrapSnapshot }> => this.#o.serial(async () => {
      const active = this.#activeScope(options.throughMs)
      check(options.scopeId !== undefined || active.kind !== 'open', 'ADMISSION_CHECKPOINT_POLICY_NOT_ACTIVE')
      const privateLog = this.#o.kernel().genesis.privateLog
      // Admission evidence is blind-readable. Its checkpoint is the public control partition;
      // full private state checkpoints are separate private CAS computations, never public evidence.
      const included = this.#admittedThrough(options.throughMs).filter(i => !privateLog || i.core.visibility === 'public')
      const kernel = this.#o.kernel()
      const base = this.#o.replayBase()
      // A new signature must not turn a revocable administrator-trust shortcut (or provisional
      // snapshot) into an independently admitted computation.
      check(!this.#o.hasUnauditedSnapshot?.() && base?.verification !== 'administrator-trusted', 'CHECKPOINT_BASE_AUDIT_REQUIRED')
      const prior = this.#decision.closedThroughMs
      const advancing = prior !== null && options.throughMs >= prior
      const previous = this.#decision.latestCheckpoint?.payload as Partial<AdmissionCheckpointPayload> | undefined
      let stateBase = base === null ? await this.#o.replayStateBase() : null
      // Each frontier closes from the previously admitted state plus the suffix: replay is bounded
      // per step, not by the whole history, and works after the covered bodies are evicted.
      if (advancing && previous?.derivation !== undefined) {
        const adopted = await kernel.adoptedFrontierCache()
        const cache = adopted !== null && adopted.stateRoot === previous.stateRoot && adopted.historyDigest === previous.historyDigest
          ? adopted
          : await readReplayCheckpoint(kernel.cas, previous.derivation.outputRef, 'public').catch((error: unknown) => {
            // Without the admitted output, only a history base that still holds every covered body can close.
            const held = this.#o.inputs()
            if (base === null || [...this.#decision.includedOpIds].some(id => !held.has(id))) throw error
            return null
          })
        if (cache !== null && cache.logId === this.#o.logId && cache.blindHostMode === privateLog &&
            cache.stateRoot === previous.stateRoot && cache.historyDigest === previous.historyDigest &&
            computeIncludedSetDigest(cache.frontierOpIds) === previous.includedSetDigest) {
          stateBase = { cache, verification: 'admitted' }
        }
      }
      if (stateBase !== null) {
        check(stateBase.verification !== 'administrator-trusted', 'CHECKPOINT_BASE_AUDIT_REQUIRED')
        check(stateBase.cache.frontierMaxTimestampMs <= options.throughMs && stateBase.cache.frontierOpIds.every(id =>
          this.#decision.includedOpIds.has(id) && !this.#decision.excludedOpIds.has(id)), 'CHECKPOINT_BASE_NOT_FINALIZED')
      }
      const checkpoint = await (async () => {
        const req = {
          inputs: included, scope: privateLog ? 'control' : 'state',
          evidence: this.#decision.verifiedEvidence, pinnedFrontier: this.#pinnedFrontier,
          throughMs: options.throughMs,
        } as const
        if (stateBase === null) return this.#o.replayCheckpoint({ ...req, ...(base === null ? {} : { base }) })
        try {
          return await this.#o.replayCheckpoint({ ...req, stateBase })
        } catch (error) {
          // A concurrent or equivocating checkpoint at the same frontier can admit an op at or
          // before `stateBase.cache.frontierMaxTimestampMs`. Fall back to full replay (or history
          // base) when every covered op is still held locally, instead of bricking checkpointing.
          const includedIds = new Set(included.map(i => bytesToHex(i.opId)))
          const rewind = error instanceof Error &&
            ['KERNEL_FRONTIER_REWIND', 'REPLAY_BASE_ADMISSION_CHANGED', 'REPLAY_BASE_THROUGH_REWIND'].includes(error.message)
          if (!rewind || !stateBase.cache.frontierOpIds.every(id => includedIds.has(id))) throw error
          return this.#o.replayCheckpoint({ ...req, ...(base === null ? {} : { base }) })
        }
      })()
      const snapshot: CheckpointBootstrapSnapshot = { ...checkpoint.snapshot, derivation: checkpoint.derivation }
      const { opIds } = checkpoint
      if (advancing) {
        const covered = new Set(opIds)
        check([...this.#decision.includedOpIds].every(id => covered.has(id)), 'CHECKPOINT_HISTORY_INCOMPLETE')
      }
      const payload: AdmissionCheckpointPayload = {
        logId: this.#o.logId,
        scopeId: options.scopeId ?? active.scopeId,
        closedThroughMs: options.throughMs,
        includedSetDigest: computeIncludedSetDigest(opIds),
        historyDigest: snapshot.historyDigest,
        stateRoot: snapshot.stateRoot,
        derivation: checkpoint.derivation,
        coverageRef: await putCoverage(kernel.cas, opIds, 'public'),
      }
      const data: JsonValue = options.data === undefined
        ? { signatures: [await signAdmissionCheckpoint(payload, this.#o.identity)] }
        : typeof options.data === 'function' ? await options.data(payload) : options.data
      const evidence: AdmissionEvidence = { kind: options.kind ?? 'checkpoint', payload, data }
      await this.#o.addEvidence(evidence)
      await this.#o.rematerialize()
      this.#o.emitFacts()
      return { evidence, snapshot }
    }),

    submitEvidence: (evidence: readonly AdmissionEvidence[]): Promise<void> => this.#o.mergeEvidence(evidence),

    /**
     * Adopt a checkpoint's state as this replica's frontier: the evidence is stored, its frontier
     * is pinned locally (the caller vouches for it), and the state goes through the one snapshot
     * adoption path as a locally sealed bundle, so the covered ops are never replayed.
     */
    bootstrapFromCheckpoint: (evidence: AdmissionEvidence, snapshot: CheckpointBootstrapSnapshot): Promise<void> => this.#o.serial(async () => {
      const payload = evidence.payload as AdmissionCheckpointPayload
      check(hasCheckpointCoverage(payload) && payload.logId === this.#o.logId, 'CHECKPOINT_CHAIN_MISMATCH')
      check(payload.stateRoot === snapshot.stateRoot && payload.historyDigest === snapshot.historyDigest, 'CHECKPOINT_SNAPSHOT_MISMATCH')
      check(payload.derivation?.drvRef === snapshot.derivation.drvRef && payload.derivation.outputRef === snapshot.derivation.outputRef && payload.derivation.runtime === snapshot.derivation.runtime, 'CHECKPOINT_DERIVATION_MISMATCH')
      // A control frontier cannot replace private application state or close unseen private
      // operations. Full private replicas bootstrap through an encrypted state snapshot instead.
      check(!this.#o.kernel().genesis.privateLog || this.#o.kernel().blindHostMode, 'CHECKPOINT_CONTROL_SCOPE_ONLY')
      const frontier: PinnedFrontier = {
        closedThroughMs: typeof payload.closedThroughMs === 'bigint' ? payload.closedThroughMs : BigInt(Number(payload.closedThroughMs)),
        stateRoot: payload.stateRoot,
        historyDigest: payload.historyDigest,
        includedOpIds: await readCheckpointCoverage(this.#o.kernel().cas, payload, this.#o.logId),
      }
      await this.#o.adoptCheckpoint(snapshot, frontier)
      this.#pinnedFrontier = frontier
      await this.#o.addEvidence(evidence, [{ key: `${this.#o.prefix}/pinned-frontier`, value: encodeRecord(frontier) }])
      await this.#o.rematerialize()
    }),
  }
}

/** The `$admission.setMember` update admitting (or updating) one member. */
export function memberUpdate(options: {
  readonly publicKey: string
  readonly wrapKey?: string
  readonly pqWrapKey?: string
  readonly label?: string
  readonly subject?: string
  readonly scopes?: readonly string[]
  readonly expiresAtMs?: number
  readonly reader?: boolean
  readonly writer?: boolean
  readonly administrator?: boolean
  readonly publisher?: boolean
  readonly observation?: MemberRecord['observation']
  readonly attestation?: { readonly payload: JsonValue; readonly signature: string }
}): TopicUpdate {
  const member: Record<string, JsonValue> = {
    publicKey: options.publicKey,
    ...(options.wrapKey ? { wrapKey: options.wrapKey } : {}),
    ...(options.pqWrapKey ? { pqWrapKey: options.pqWrapKey } : {}),
    ...(options.label ? { label: options.label } : {}),
    ...(options.subject ? { subject: options.subject } : {}),
    ...(options.scopes && options.scopes.length > 0 ? { scopes: [...options.scopes] } : {}),
    ...(options.expiresAtMs !== undefined ? { expiresAtMs: options.expiresAtMs } : {}),
    ...(options.observation === undefined ? {} : { observation: options.observation }),
    reader: options.reader ?? true,
    writer: options.writer ?? true,
    administrator: options.administrator ?? false,
    publisher: options.publisher ?? false,
  }
  return {
    topic: '$admission',
    input: { action: 'setMember', member, ...(options.attestation ? { attestation: options.attestation as unknown as JsonValue } : {}) },
  }
}
