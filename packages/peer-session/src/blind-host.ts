import { isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { observationVerificationBudget } from '@chronolog/materializer'
import {
  bytesToHex,
  decodeUtf8,
  utf8,
} from '@chronolog/canonical'
import type { AdmissionCheckpointPayload, AdmissionDecision, AdmissionEvidence, PinnedFrontier } from '@chronolog/authority'
import {
  verifiedKeyExposures, type KeyExposure, ObservationContextTracker, observationEvidenceRefs, type VerifiedObservationContext,
  decodeMaterializedCache,
  encodeMaterializedCache,
  putReplayState,
  readReplayState,
  seedStandardModules,
  TopicKernel,
  type KernelMaterializedCache,
  type KernelOperationInput,
  type KernelOperationOutcome,
  type QuickJsSandboxOptions,
} from '@chronolog/materializer'
import {
  decodeCasNode,
  encodeCasNode,
  hashCasNode,
  MemoryBytesStore,
  ContentAddressedStore,
  putPackageDag,
  parseCasRef,
  tryParseCasRef,
  type CasPartition,
  type PutPackageInput,
} from '@chronolog/records'
import {
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  genesisLogId,
  HOST_PASS_SATISFIES,
  isControlTopic,
  type ExecutionState,
  type JsonValue,
  type LogGenesis,
  type OperationAttestation,
  type OperationCore,
} from '@chronolog/protocol'
import { finalizedInputs, materializeControl } from './control-plane.js'
import { openSnapshotBundle } from './snapshot-codec.js'

const HEX32 = /^[0-9a-f]{64}$/u

export interface BlindHostCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
}

function collectCasStringsFromJson(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 24 || value === null || value === undefined) return
  if (typeof value === 'string') {
    const hash = tryParseCasRef(value)
    if (hash !== null) out.add(hash)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectCasStringsFromJson(item, out, depth + 1)
    return
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>
    // Also retain explicit casRoots arrays (e.g. $mounts.<name>.casRoots)
    if (Array.isArray(rec.casRoots)) {
      for (const h of rec.casRoots) {
        if (typeof h === 'string' && HEX32.test(h)) out.add(h)
      }
    }
    for (const v of Object.values(rec)) collectCasStringsFromJson(v, out, depth + 1)
  }
}

/**
 * Compute the exact set of public CAS node hashes reachable from a log's genesis,
 * materialized `$*` control topics (`$reducers`, `$mounts`, `$builders`, `$publications`),
 * public operation payloads, and transitive `CasNode.links` (including `chronolog-pkg/v1`,
 * `chronolog-tree/v1`, `chronolog-drv/v1`, and mounted subgraphs).
 */
export async function collectControlReferencedCasHashes(options: {
  readonly genesis?: LogGenesis
  readonly topics?: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
  readonly publicOps?: readonly OperationCore[]
  /** Only evidence already accepted by the log's history-admission policy. */
  readonly verifiedEvidence?: readonly AdmissionEvidence[]
  readonly cas?: ContentAddressedStore
  readonly casNodes?: ReadonlyMap<string, Uint8Array>
  /** Further roots kept with their subgraph (a blind host's accepted control state base). */
  readonly roots?: readonly string[]
}): Promise<Set<string>> {
  const roots = new Set<string>()
  for (const ref of options.roots ?? []) roots.add(parseCasRef(ref))
  if (options.genesis !== undefined) {
    if (options.genesis.executionState?.public !== undefined) roots.add(parseCasRef(options.genesis.executionState.public))
    for (const [topic, val] of Object.entries(options.genesis.initialTopics)) {
      if (isControlTopic(topic)) collectCasStringsFromJson(val, roots)
    }
  }
  if (options.executionState.public !== undefined) roots.add(parseCasRef(options.executionState.public))
  if (options.topics !== undefined) {
    for (const [topic, val] of Object.entries(options.topics)) {
      if (isControlTopic(topic)) collectCasStringsFromJson(val, roots)
    }
  }
  if (options.publicOps !== undefined) {
    for (const op of options.publicOps) {
      if (op.historyInclusion !== undefined) collectCasStringsFromJson(op.historyInclusion.historyRef, roots)
      for (const u of op.updates) {
        if (isControlTopic(u.topic)) collectCasStringsFromJson(u.input, roots)
      }
    }
  }
  for (const evidence of options.verifiedEvidence ?? []) {
    const payload = evidence.payload as Partial<AdmissionCheckpointPayload> | null
    if (payload !== null && typeof payload === 'object' && payload.derivation !== undefined) {
      collectCasStringsFromJson(payload.derivation.drvRef, roots)
      collectCasStringsFromJson(payload.derivation.outputRef, roots)
      collectCasStringsFromJson(payload.coverageRef, roots)
    }
  }

  // BFS over explicit CasNode.links
  const visited = new Set<string>(roots)
  const queue = [...roots]
  for (let at = 0; at < queue.length; at++) {
    const hash = queue[at]!
    let links: readonly string[] = []
    if (options.cas !== undefined) {
      const node = await options.cas.get(hash, 'public')
      if (node !== null) links = node.links
    } else if (options.casNodes !== undefined) {
      const raw = options.casNodes.get(hash)
      if (raw !== undefined) {
        try {
          if (hashCasNode(raw) === hash) {
            links = decodeCasNode(raw).links
          }
        } catch { /* leaf or invalid */ }
      }
    }
    for (const link of links) {
      if (HEX32.test(link) && !visited.has(link)) {
        visited.add(link)
        queue.push(link)
      }
    }
  }
  return visited
}

export interface ControlAdmissionSummary {
  readonly mode: 'attested' | 'multisig' | 'open' | 'custom'
  readonly openRead: boolean
  readonly openWrite: boolean
  readonly members: readonly Record<string, JsonValue>[]
  readonly readers: readonly string[]
  readonly writers: readonly string[]
  readonly administrators: readonly string[]
  readonly publishers: readonly string[]
  readonly blockedAuthors: readonly string[]
  readonly removedMembers: readonly string[]
  readonly admission: JsonValue | null
}

function stringList(v: unknown): string[] {
  if (!Array.isArray(v)) return []
  return [...new Set(v.filter(isSigningPublicKeyHex))].sort()
}

/**
 * Extract normalized admission roster from a blind-host `TopicKernel` via the
 * universal `$admission` `{ kind: 'roster' }` query contract.
 */
export async function extractControlAdmission(kernel: TopicKernel): Promise<ControlAdmissionSummary> {
  let summary: Record<string, unknown> = {}
  try {
    const q = await kernel.query('$admission', { kind: 'roster' })
    if (q !== null && typeof q === 'object' && !Array.isArray(q)) {
      summary = q as Record<string, unknown>
    }
  } catch { /* custom $admission without roster query */ }

  const rawMembers = Array.isArray(summary.members)
    ? summary.members.filter((m): m is Record<string, JsonValue> => m !== null && typeof m === 'object' && !Array.isArray(m))
    : []
  const hasWildcard = (v: unknown): boolean => Array.isArray(v) && v.includes('*')
  const readers = stringList(summary.readers)
  const writers = stringList(summary.writers)
  const administrators = stringList(summary.administrators)
  const publishers = stringList(summary.publishers)
  const blockedAuthors = stringList(summary.blockedAuthors)
  const removedMembers = stringList(summary.removedMembers)
  const admission = (summary.admission as JsonValue | undefined) ?? null
  const openRead = summary.openReaders === true || summary.openRead === true || hasWildcard(summary.readers)
  const openWrite = summary.openWriters === true || summary.openWrite === true || hasWildcard(summary.writers)
  const mode: ControlAdmissionSummary['mode'] =
    summary.mode === 'open' || summary.mode === 'multisig' || summary.mode === 'attested'
      ? summary.mode
      : 'custom'

  return {
    mode,
    openRead,
    openWrite,
    members: rawMembers,
    readers,
    writers,
    administrators,
    publishers,
    blockedAuthors,
    removedMembers,
    admission,
  }
}

export interface ReplayBlindHostOptions {
  readonly genesis: LogGenesis
  readonly publicOps: readonly KernelOperationInput[]
  readonly publicCasNodes: readonly BlindHostCasNode[]
  readonly evidence?: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly observationProofModules?: QuickJsSandboxOptions['observationProofModules']
  readonly wasmModule?: QuickJsSandboxOptions['wasmModule']
  /** When true (default), replays finalized control topics if admission evidence closes a frontier. */
  readonly includeFinalized?: boolean
}

export interface BlindHostControlResult {
  readonly stateRoot: string
  readonly historyDigest: string
  /**
   * The public partition's state root and rolling history digest. Every full replica of the same
   * public facts reports the identical `partitionRoots().public` (CRDT contract §4), whatever key
   * groups it decrypts; blind hosts hold no other partition.
   */
  readonly publicPartition: { readonly stateRoot: string | null; readonly historyDigest: string | null }
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly outcomes: readonly KernelOperationOutcome[]
  readonly pendingDependencies: readonly string[]
  /** Admitted control state: ops excluded by `admission` are not folded (identical to full replicas). */
  readonly roster: ControlAdmissionSummary
  readonly initialRoster: ControlAdmissionSummary
  readonly admission: AdmissionDecision
  readonly finalizedTopics: Readonly<Record<string, JsonValue>> | null
  readonly referencedCasHashes: ReadonlySet<string>
  /** Independently verified observation and key-exposure facts, never checkpoint authority. */
  readonly verifiedFactEvidence: readonly AdmissionEvidence[]
  /** Per-key-group per-epoch ML-DSA-65 mailbox verification keys from `$keys` (`{ default: { '0': hex }, <groupId>: {...} }`). */
  readonly mailboxVerifyKeys: Readonly<Record<string, Readonly<Record<string, string>>>>
  /** Public guard receipts, revisions, handles and counters, committed inside `stateRoot`. */
  readonly executionState: ExecutionState
  /**
   * Normalized `$admission` history schedule (`query('$admission', { kind: 'schedule' })`), sorted
   * by `effectiveAfterMs`; empty when the log's `$admission` does not answer that query.
   */
  readonly admissionSchedule: readonly BlindHostScheduleEntry[]
}

/** One entry of the normalized `$admission` history schedule. */
export interface BlindHostScheduleEntry {
  readonly effectiveAfterMs: number
  readonly policy: JsonValue
}

/** Options of a persistent blind-host control replica (`openBlindHostControl`). */
export interface BlindHostControlOptions {
  readonly genesis: LogGenesis
  readonly publicCasNodes?: readonly BlindHostCasNode[]
  readonly observationProofModules?: QuickJsSandboxOptions['observationProofModules']
  readonly wasmModule?: QuickJsSandboxOptions['wasmModule']
  /**
   * Resume from `exportState()` bytes this host wrote earlier: the replica loads the state and folds
   * only `publicOps` it does not cover. `publicOps` is every held public op (as `apply` would get
   * them, the covered ones included); `evidence` / `pinnedFrontier` are the current history inputs.
   * An op older than the saved state's last op that the state does not cover rebuilds from genesis,
   * as does a state that does not match (another log, a covered op missing from `publicOps`, a CAS
   * node it references not in `publicCasNodes`): the result always equals a full replay.
   */
  readonly restore?: {
    readonly state: Uint8Array
    readonly publicOps: readonly KernelOperationInput[]
    readonly evidence?: readonly AdmissionEvidence[]
    readonly pinnedFrontier?: PinnedFrontier | null
  }
  /**
   * Replay from an accepted control state instead of genesis: a `chronolog-replay-state/v1` ref
   * (control scope, public partition; its subgraph among `publicCasNodes`), e.g. from
   * `controlStateBaseFromBundle` or `exportStateBase`. The replica needs none of the ops the state
   * covers: later ops fold on top of it, and an op that may sort before it and that it does not
   * cover is parked (`history/<opId>` pending dependency) until a newer base covers it.
   * `summary().referencedCasHashes` then roots the state and only the ops it does not cover, so
   * CAS that only covered ops named (e.g. lockbox sets the key chain pruned) becomes collectable.
   * Trust: the caller accepted the state (it is not re-derived here). A restore falls back to it.
   */
  readonly base?: string
}

/** An accepted control state a blind host replays from (`BlindHostControlOptions.base`). */
export interface BlindHostStateBase {
  /** `cas:sha256-<hex>` of the `chronolog-replay-state/v1` record. */
  readonly ref: string
  /** The record's whole public subgraph (cache blob, coverage, execution state). */
  readonly nodes: readonly BlindHostCasNode[]
}

/** Header of `BlindHostControl.exportState()` bytes (`u32be header length || header JSON || parts`). */
const BLIND_HOST_STATE_FORMAT = 'chronolog-blind-host-state/v2'

interface BlindHostStateHeader {
  readonly format: typeof BLIND_HOST_STATE_FORMAT
  readonly logId: string
  /** Byte lengths: probe cache, [admitted cache], then the shared execution-state CAS nodes. */
  readonly parts: readonly number[]
  readonly admitted: boolean
}

function frameParts(header: BlindHostStateHeader, parts: readonly Uint8Array[]): Uint8Array {
  const head = utf8(JSON.stringify(header))
  const out = new Uint8Array(4 + head.length + parts.reduce((n, p) => n + p.length, 0))
  new DataView(out.buffer).setUint32(0, head.length)
  out.set(head, 4)
  let at = 4 + head.length
  for (const part of parts) { out.set(part, at); at += part.length }
  return out
}

function unframeParts(bytes: Uint8Array): { readonly header: BlindHostStateHeader; readonly parts: Uint8Array[] } | null {
  try {
    if (bytes.length < 4) return null
    const headLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0)
    if (4 + headLen > bytes.length) return null
    const header = JSON.parse(decodeUtf8(bytes.subarray(4, 4 + headLen))) as BlindHostStateHeader
    if (header.format !== BLIND_HOST_STATE_FORMAT || !Array.isArray(header.parts) || typeof header.logId !== 'string') return null
    const parts: Uint8Array[] = []
    let at = 4 + headLen
    for (const raw of header.parts as readonly unknown[]) {
      if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0 || at + raw > bytes.length) return null
      const len = raw
      parts.push(bytes.subarray(at, at + len))
      at += len
    }
    return at === bytes.length && parts.length >= (header.admitted ? 2 : 1) ? { header, parts } : null
  } catch {
    return null
  }
}

/** What one `apply` / `retract` pass did. */
export interface BlindHostApplyResult {
  /**
   * Cheap incremental fingerprint of the admitted control state: the kernel revision digest over
   * the state root, history digest and order length. Equal fingerprints mean identical `$*`
   * state and canonical history; no op is re-hashed to compute it.
   */
  readonly fingerprint: string
  readonly stateRoot: string
  readonly historyDigest: string
  /** Number of admitted public ops folded. */
  readonly orderLength: number
  /** Outcome of every op passed to this call, by op id hex (accepted, or rejected with its code). */
  readonly outcomes: ReadonlyMap<string, KernelOperationOutcome>
  readonly pendingDependencies: readonly string[]
  readonly admission: AdmissionDecision
  /** Ops this pass re-evaluated: only those sorting at or after the earliest new op. */
  readonly replayed: number
}

/**
 * A persistent blind-host control replica: one per log, kept by the host (e.g. per Worker
 * isolate) across pushes. `apply()` folds only ops that sort after what it already holds (a late
 * op rewinds to the nearest kernel snapshot before it, never further), reports every new op's
 * outcome, and returns a fingerprint, so a push costs O(new ops) instead of O(control log).
 * Passes run one at a time and yield to the event loop during long replays.
 */
export class BlindHostControl {
  readonly genesis: LogGenesis
  readonly #cas: ContentAddressedStore
  readonly #observations = new ObservationContextTracker()
  #observationContext: VerifiedObservationContext | undefined
  #keyExposures: readonly KeyExposure[] = []
  #probe: TopicKernel
  #admitted: TopicKernel | null = null
  readonly #ops = new Map<string, KernelOperationInput>()
  #evidence: readonly AdmissionEvidence[] = []
  #pinnedFrontier: PinnedFrontier | null = null
  #control: TopicKernel
  #admission: AdmissionDecision | null = null
  #queue: Promise<unknown> = Promise.resolve()
  #disposed = false
  #base: { readonly ref: string; readonly cache: KernelMaterializedCache; readonly ids: ReadonlySet<string> } | null = null
  readonly #proofModules: QuickJsSandboxOptions['observationProofModules']
  readonly #wasmModule: QuickJsSandboxOptions['wasmModule']

  private constructor(genesis: LogGenesis, cas: ContentAddressedStore, wasmModule: QuickJsSandboxOptions['wasmModule'], proofModules: QuickJsSandboxOptions['observationProofModules']) {
    this.genesis = genesis
    this.#cas = cas
    this.#wasmModule = wasmModule
    this.#proofModules = proofModules
    this.#probe = this.#newKernel()
    this.#control = this.#probe
  }

  static async open(options: BlindHostControlOptions): Promise<BlindHostControl> {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await seedStandardModules(cas)
    const control = new BlindHostControl(options.genesis, cas, options.wasmModule, options.observationProofModules)
    await control.addCasNodes(options.publicCasNodes ?? [])
    if (options.base !== undefined) {
      try { await control.#adoptBase(options.base) } catch (error) { control.dispose(); throw error }
    }
    if (options.restore !== undefined) await control.#restore(options.restore)
    return control
  }

  /** The accepted control state this replica replays from (null: genesis). */
  get base(): string | null { return this.#base?.ref ?? null }

  async #adoptBase(ref: string): Promise<void> {
    let cache: KernelMaterializedCache
    try { cache = await readReplayState(this.#cas, ref, 'public') } catch { throw new Error('BLIND_HOST_BASE_INVALID') }
    if (!cache.blindHostMode || cache.logId !== bytesToHex(this.#probe.logId) || cache.orderOpIds.length !== 0) throw new Error('BLIND_HOST_BASE_INVALID')
    this.#base = { ref, cache, ids: new Set(cache.frontierOpIds) }
    this.#probe.dispose()
    this.#probe = await this.#baseKernel()
    this.#control = this.#probe
    // The admitted kernel (used when evidence excludes ops) starts from the same state.
    this.#admitted = await this.#baseKernel()
  }

  /** A kernel at the base state (a genesis kernel without one). */
  async #baseKernel(): Promise<TopicKernel> {
    const kernel = this.#newKernel()
    if (this.#base !== null && !await kernel.restoreSnapshotFrontier(this.#base.cache)) {
      kernel.dispose()
      throw new Error('BLIND_HOST_BASE_INVALID')
    }
    return kernel
  }

  /**
   * The replica's current admitted control state as a base for a later `open({ base })`: every
   * folded op becomes covered. Host-computed, like `exportState`.
   */
  exportStateBase(): Promise<BlindHostStateBase> {
    return this.#serial(async () => {
      await this.#control.commitMaterializedCache()
      return stateBaseNodes(this.#cas, this.genesis, this.#control.exportMaterializedCache({ suffix: false }))
    })
  }

  /**
   * What `open({ restore })` did: `resumed` when it continued from the saved state (false: it
   * rebuilt from genesis), and how many ops it folded (`replayed`). Null when opened without one.
   */
  get restored(): { readonly resumed: boolean; readonly replayed: number } | null { return this.#restoreInfo }
  #restoreInfo: { readonly resumed: boolean; readonly replayed: number } | null = null
  #restored = false

  async #restore(input: NonNullable<BlindHostControlOptions['restore']>): Promise<void> {
    for (const op of input.publicOps) {
      const id = bytesToHex(op.opId)
      if (!this.#ops.has(id)) this.#ops.set(id, op)
    }
    this.#evidence = input.evidence ?? []
    this.#pinnedFrontier = input.pinnedFrontier ?? null
    const framed = unframeParts(input.state)
    if (framed !== null && framed.header.logId === bytesToHex(this.#probe.logId)) {
      const [probePart, ...rest] = framed.parts
      const admittedPart = framed.header.admitted ? rest.shift() : undefined
      try {
        await this.#cas.putManyVerified(rest.map(bytes => ({ hash: hashCasNode(bytes), bytes, partition: 'public' as const })))
        const ops = [...this.#ops.values()]
        const probeCache = decodeMaterializedCache(probePart!)
        let ok = probeCache !== null && await this.#probe.restoreMaterializedCache(probeCache, ops)
        if (ok && admittedPart !== undefined) {
          const admittedCache = decodeMaterializedCache(admittedPart)
          ok = admittedCache !== null && await (this.#admitted ??= this.#newKernel()).restoreMaterializedCache(admittedCache, ops)
        }
        this.#restored = ok
      } catch {
        this.#restored = false
      }
      if (!this.#restored) {
        // A partial restore leaves the kernels inconsistent: start both from the base (or genesis).
        this.#probe.dispose()
        this.#admitted?.dispose()
        this.#admitted = this.#base === null ? null : await this.#baseKernel()
        this.#probe = await this.#baseKernel()
        this.#control = this.#probe
      }
    }
    const folded = await this.#fold([])
    this.#restoreInfo = { resumed: this.#restored, replayed: folded.replayed }
  }

  /**
   * The replica's state as bytes for `openBlindHostControl({ restore })`: the probe kernel's
   * materialized cache (and the admitted kernel's, when evidence excludes ops) with execution-state CAS
   * nodes they need. Host-internal: the host computed it, so it is not signed; a restore checks it
   * against the genesis, ops and CAS it is given and rebuilds from genesis on any mismatch.
   */
  exportState(): Promise<Uint8Array> {
    return this.#serial(async () => {
      const kernels = [this.#probe, ...(this.#control !== this.#probe && this.#admitted !== null ? [this.#admitted] : [])]
      const caches: Uint8Array[] = []
      const roots = new Set<string>()
      for (const kernel of kernels) {
        await kernel.commitMaterializedCache()
        for (const root of Object.values(kernel.executionState)) roots.add(parseCasRef(root))
        for (const root of kernel.archiveRoots()) roots.add(root)
        caches.push(encodeMaterializedCache(kernel.exportMaterializedCache()))
      }
      const nodes: Uint8Array[] = []
      for (const hash of await this.#cas.reachable(roots)) {
        const node = await this.#cas.get(hash, 'public')
        if (node === null) throw new Error('BLIND_HOST_EXECUTION_STATE_MISSING')
        nodes.push(encodeCasNode(node.bytes, node.links))
      }
      const parts = [...caches, ...nodes]
      return frameParts({
        format: BLIND_HOST_STATE_FORMAT,
        logId: bytesToHex(this.#probe.logId),
        parts: parts.map(p => p.length),
        admitted: kernels.length === 2,
      }, parts)
    })
  }

  #newKernel(): TopicKernel {
    return new TopicKernel({
      keyExposures: this.#keyExposures,
      ...(this.#observationContext === undefined ? {} : { observationContext: this.#observationContext }),
      genesis: this.genesis,
      cas: this.#cas,
      blindHostMode: true,
      ...(this.#proofModules === undefined ? {} : {observationProofModules:this.#proofModules}),
      ...(this.#wasmModule === undefined ? {} : { wasmModule: this.#wasmModule }),
    })
  }

  #serial<T>(work: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(() => {
      if (this.#disposed) throw new Error('BLIND_HOST_CONTROL_DISPOSED')
      return work()
    })
    this.#queue = run.catch(() => undefined)
    return run
  }

  /** Public CAS nodes the held ops reference (reducer modules, packages). */
  async addCasNodes(nodes: readonly BlindHostCasNode[]): Promise<void> {
    if (nodes.length === 0) return
    await this.#cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
  }

  /**
   * Read one encoded public CAS node, including execution metadata computed by this replica.
   * Hosts can answer lazy CAS requests or retain a served snapshot's roots without interpreting
   * exportState's internal frame. Authorization and storage quotas belong to the host adapter.
   */
  readPublicCas(hash: string): Promise<Uint8Array | null> {
    return this.#serial(() => {
      if (!HEX32.test(hash)) throw new Error('CAS_HASH_INVALID')
      return this.#cas.getRaw(hash, 'public')
    })
  }

  /**
   * Drop unused public CAS nodes (for example, a transferred node refused for quota). Shared
   * retention protects live state, captured views and declared durable dependencies. Returns
   * how many unretained nodes were removed; it never evicts a live reducer to satisfy a quota.
   */
  dropCasNodes(hashes: readonly string[]): Promise<number> {
    return this.#serial(() => this.#cas.deleteNodes(hashes, 'public'))
  }

  /**
   * The current admission roster (`$admission` `{ kind: 'roster' }`, normalized), without the
   * rest of `summary()`: one query against the kept kernel, answered from its query cache until
   * the control state changes.
   */
  roster(): Promise<ControlAdmissionSummary> {
    return this.#serial(() => extractControlAdmission(this.#control))
  }

  /**
   * May `actor` exercise `capability` (`writer`, `reader`, `administrator`, `scope:<name>`, ...) at
   * `atMs` (an op's `authorTimestampMs`), optionally under a host pass `attestation` it would carry?
   * Answered by the log's own `$admission` (`query({ kind: 'can', ... })`) over the admitted control
   * state, exactly as reducers see it via `ctx.can`; repeats come from the kernel's query cache. On
   * a private log an attestation is never honoured (the kernel rejects such ops), so this returns
   * false; a pass is only offered for the capabilities a pass can satisfy (`HOST_PASS_SATISFIES`).
   */
  canAct(input: {
    readonly actor: string
    readonly capability: string
    readonly atMs: number
    readonly attestation?: OperationAttestation
  }): Promise<boolean> {
    return this.#serial(async () => {
      if (input.attestation !== undefined && this.genesis.privateLog) return false
      const pass = input.attestation !== undefined && HOST_PASS_SATISFIES.includes(input.capability)
      try {
        const q = await this.#control.query('$admission', {
          kind: 'can',
          capability: input.capability,
          actor: input.actor,
          atMs: input.atMs,
          ...(pass ? { attestation: input.attestation as unknown as JsonValue } : {}),
        })
        return q === true
      } catch {
        return false
      }
    })
  }

  /** The history-admission decision of the last fold (null before the first). */
  get admission(): AdmissionDecision | null { return this.#admission }

  /** Every held public op (verified by the caller), in insertion order. */
  get publicOps(): readonly KernelOperationInput[] { return [...this.#ops.values()] }

  /** Current fingerprint (see `BlindHostApplyResult.fingerprint`). */
  get fingerprint(): string { return this.#control.revision('local').digest }

  /** The outcome of a held op, or null when it is not folded (unknown, excluded or pending). */
  outcome(opId: string): KernelOperationOutcome | null {
    return this.#control.materializedOutcomes.find(o => o.opId === opId) ?? null
  }

  /**
   * Add verified public ops (and optionally replace the evidence / pinned frontier) and fold them.
   * Ops already held are ignored; the result reports the outcome of every op passed in.
   */
  apply(input: {
    readonly publicOps: readonly KernelOperationInput[]
    readonly publicCasNodes?: readonly BlindHostCasNode[]
    readonly evidence?: readonly AdmissionEvidence[]
    readonly pinnedFrontier?: PinnedFrontier | null
  }): Promise<BlindHostApplyResult> {
    return this.#serial(async () => {
      await this.addCasNodes(input.publicCasNodes ?? [])
      for (const op of input.publicOps) {
        const id = bytesToHex(op.opId)
        if (!this.#ops.has(id)) this.#ops.set(id, op)
      }
      if (input.evidence !== undefined) this.#evidence = input.evidence
      if (input.pinnedFrontier !== undefined) this.#pinnedFrontier = input.pinnedFrontier
      return this.#fold(input.publicOps.map(op => bytesToHex(op.opId)))
    })
  }

  /** Drop held ops (e.g. a push the host refused) and fold the rest; outcomes are of the remaining ops. */
  retract(opIds: readonly string[]): Promise<BlindHostApplyResult> {
    return this.#serial(async () => {
      for (const id of opIds) this.#ops.delete(id)
      return this.#fold([])
    })
  }

  async #fold(reported: readonly string[]): Promise<BlindHostApplyResult> {
    // A failed refresh must not leave an old permission summary available.
    this.#admission = null
    const context = await this.#observations.update(observationEvidenceRefs(this.#evidence, bytesToHex(this.#probe.logId)), {
      cas: this.#cas, fuelBudget: observationVerificationBudget(this.genesis.limits.maxFuel), maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      sandboxOptions: {...(this.#wasmModule === undefined ? {} : {wasmModule:this.#wasmModule}),...(this.#proofModules === undefined ? {} : {observationProofModules:this.#proofModules})},
    })
    const exposures = verifiedKeyExposures(this.#evidence, bytesToHex(this.#probe.logId))
    if (JSON.stringify(exposures) !== JSON.stringify(this.#keyExposures) || JSON.stringify(context.refs) !== JSON.stringify(this.#observationContext?.refs ?? [])) {
      if (this.#base !== null && [...this.#base.ids].some(id => !this.#ops.has(id))) throw new Error('OBSERVATION_REPLAY_HISTORY_UNAVAILABLE')
      this.#observationContext = context
      this.#keyExposures = exposures
      this.#base = null
      this.#probe.dispose()
      this.#admitted?.dispose()
      this.#admitted = null
      this.#probe = this.#newKernel()
      this.#control = this.#probe
    }
    const publicOps = [...this.#ops.values()]
    const pass = await materializeControl({
      logId: bytesToHex(this.#probe.logId),
      probe: this.#probe,
      publicOps,
      evidence: this.#evidence,
      pinnedFrontier: this.#pinnedFrontier,
      // A separate admitted kernel keeps the probe from rewinding back and forth when evidence
      // excludes ops.
      admitted: () => this.#admitted ??= this.#newKernel(),
      ...(this.#base === null ? {} : { parkBeforeFrontier: true }),
    })
    this.#control = pass.control
    this.#admission = pass.admission
    const byId = new Map(pass.result.outcomes.map(o => [o.opId, o]))
    const outcomes = new Map<string, KernelOperationOutcome>()
    for (const id of reported) { const o = byId.get(id); if (o !== undefined) outcomes.set(id, o) }
    const revision = pass.control.revision('local')
    return {
      fingerprint: revision.digest,
      stateRoot: revision.stateRoot,
      historyDigest: revision.historyDigest,
      orderLength: revision.orderLength,
      outcomes,
      pendingDependencies: pass.result.pendingDependencies,
      admission: pass.admission,
      replayed: pass.result.outcomes.length - (pass.result.replayedFrom ?? 0),
    }
  }

  /**
   * The full host summary at the current state (roster, admission, finalized topics, GC roots,
   * mailbox keys, schedule, execution state). Costs queries and a CAS walk; call it when needed, not
   * on every push.
   */
  summary(options: { readonly includeFinalized?: boolean } = {}): Promise<BlindHostControlResult> {
    return this.#serial(async () => {
      const admission = this.#admission ?? (await this.#fold([])).admission
      const kernel = this.#control
      const publicOps = [...this.#ops.values()]
      const genesisKernel = this.#newKernel()
      let initialRoster: ControlAdmissionSummary
      try { initialRoster = await extractControlAdmission(genesisKernel) } finally { genesisKernel.dispose() }
      const snap = kernel.snapshot()
      const roster = await extractControlAdmission(kernel)
      let finalizedTopics: Readonly<Record<string, JsonValue>> | null = null
      if (options.includeFinalized !== false && admission.closedThroughMs !== null) {
        const finalKernel = await this.#baseKernel()
        try {
          await finalKernel.materialize(finalizedInputs(publicOps, admission), this.#base === null ? {} : { parkBeforeFrontier: true })
          finalizedTopics = finalKernel.snapshot().topics
        } finally {
          finalKernel.dispose()
        }
      }
      // From a base, only the ops it does not cover are roots: CAS that covered ops alone named
      // is no longer needed to replay (the base state holds their effect).
      const base = this.#base
      const referencedCasHashes = await collectControlReferencedCasHashes({
        genesis: this.genesis,
        topics: snap.topics,
        executionState: kernel.executionState,
        publicOps: (base === null ? publicOps : publicOps.filter(op => !base.ids.has(bytesToHex(op.opId)))).map(op => op.core),
        roots: [...(base === null ? [] : [base.ref]), ...(this.#observationContext?.refs ?? [])],
        verifiedEvidence: admission.verifiedEvidence,
        cas: this.#cas,
      })
      let mailboxVerifyKeys: Record<string, Record<string, string>> = { default: {} }
      try {
        const q = await kernel.query('$keys', { kind: 'mailboxKeys' })
        if (q !== null && typeof q === 'object' && !Array.isArray(q)) {
          const cleaned: Record<string, Record<string, string>> = {}
          for (const [group, epochs] of Object.entries(q as Record<string, unknown>)) {
            if (epochs !== null && typeof epochs === 'object' && !Array.isArray(epochs)) {
              const epMap: Record<string, string> = {}
              for (const [ep, keyHex] of Object.entries(epochs as Record<string, unknown>)) {
                if (typeof keyHex === 'string' && isSigningPublicKeyHex(keyHex)) epMap[ep] = keyHex
              }
              cleaned[group] = epMap
            }
          }
          mailboxVerifyKeys = cleaned
        }
      } catch { /* custom $keys without mailboxKeys query */ }
      let admissionSchedule: BlindHostScheduleEntry[] = []
      try {
        const q = await kernel.query('$admission', { kind: 'schedule' })
        if (Array.isArray(q)) {
          admissionSchedule = q
            .filter((e): e is Record<string, JsonValue> => e !== null && typeof e === 'object' && !Array.isArray(e))
            .filter(e => typeof e.effectiveAfterMs === 'number' && Number.isSafeInteger(e.effectiveAfterMs))
            .map(e => ({ effectiveAfterMs: e.effectiveAfterMs as number, policy: e.policy ?? null }))
            .sort((a, b) => a.effectiveAfterMs - b.effectiveAfterMs)
        }
      } catch { /* custom $admission without schedule query */ }
      const publicPartition = kernel.partitionRoots().public ?? { stateRoot: null, historyDigest: null }
      return {
        stateRoot: snap.stateRoot,
        historyDigest: snap.historyDigest,
        publicPartition,
        executionState: kernel.executionState,
        admissionSchedule,
        topics: snap.topics,
        outcomes: kernel.materializedOutcomes,
        pendingDependencies: [...kernel.pendingDependencies, ...[...this.#observations.missing].map(hash => 'cas/'+hash)],
        verifiedFactEvidence: [
          ...this.#evidence.filter(e => observationEvidenceRefs([e],bytesToHex(kernel.logId)).some(ref => this.#observationContext?.refs.includes(ref))),
          ...this.#keyExposures as unknown as AdmissionEvidence[],
        ],
        roster,
        initialRoster,
        admission,
        finalizedTopics,
        referencedCasHashes,
        mailboxVerifyKeys,
      }
    })
  }

  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.#probe.dispose()
    this.#admitted?.dispose()
  }
}

async function stateBaseNodes(cas: ContentAddressedStore, genesis: LogGenesis, cache: KernelMaterializedCache): Promise<BlindHostStateBase> {
  const ref = await putReplayState(cas, genesis, cache, 'control', 'public')
  const nodes: BlindHostCasNode[] = []
  for (const hash of await cas.reachable(new Set([parseCasRef(ref)]))) {
    const node = await cas.get(hash, 'public')
    if (node === null) throw new Error('BLIND_HOST_EXECUTION_STATE_MISSING')
    nodes.push({ hash, bytes: encodeCasNode(node.bytes, node.links) })
  }
  return { ref, nodes }
}

/**
 * A blind host's replay base from an accepted control bundle (scope `control`, a private log's
 * plaintext public partition): the bundle's seal and header are checked, its whole frontier and
 * suffix become the covered state. Trust is the caller's: pass only a bundle it accepted (e.g. one
 * the log's snapshot policy trusts). Throws `BLIND_HOST_BASE_INVALID` for any other bundle.
 */
export async function controlStateBaseFromBundle(options: {
  readonly genesis: LogGenesis
  readonly bundle: Uint8Array
  readonly publicCasNodes?: readonly BlindHostCasNode[]
  readonly observationProofModules?: QuickJsSandboxOptions['observationProofModules']
  readonly wasmModule?: QuickJsSandboxOptions['wasmModule']
}): Promise<BlindHostStateBase> {
  const logId = bytesToHex(genesisLogId(encodeLogGenesis(options.genesis)))
  const opened = await openSnapshotBundle(options.bundle, logId, options.genesis.privateLog, () => undefined)
  if (opened === null || opened.header.scope !== 'control' || !opened.cache.blindHostMode) throw new Error('BLIND_HOST_BASE_INVALID')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await seedStandardModules(cas)
  await cas.putManyVerified([
    ...(options.publicCasNodes ?? []).map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })),
    ...opened.casNodes.filter(n => n.partition === 'public').map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })),
  ])
  const kernel = new TopicKernel({ genesis: options.genesis, cas, blindHostMode: true, ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }) })
  try {
    if (!await kernel.restoreSnapshotFrontier(opened.cache)) throw new Error('BLIND_HOST_BASE_INVALID')
    return await stateBaseNodes(cas, options.genesis, kernel.exportMaterializedCache({ suffix: false }))
  } finally {
    kernel.dispose()
  }
}

/** Open a persistent blind-host control replica (see `BlindHostControl`). */
export function openBlindHostControl(options: BlindHostControlOptions): Promise<BlindHostControl> {
  return BlindHostControl.open(options)
}

/**
 * One-shot blind-host control replay: replays public control operations (`$reducers`,
 * `$admission`, `$keys`, `$publications`, `$mounts`, `$builders`) with `blindHostMode: true`
 * and zero decryption keys through the same `materializeControl` derivation full replicas use
 * (`$admission.admit(...)` over external evidence; excluded ops are not folded), and computes
 * exact reachable public CAS hashes for GC. Hosts that see repeated pushes keep a
 * `BlindHostControl` instead.
 */
export async function replayBlindHostControl(options: ReplayBlindHostOptions): Promise<BlindHostControlResult> {
  const control = await openBlindHostControl({
    genesis: options.genesis,
    publicCasNodes: options.publicCasNodes,
    ...(options.observationProofModules === undefined ? {} : {observationProofModules:options.observationProofModules}),
    ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
  })
  try {
    await control.apply({ publicOps: options.publicOps, evidence: options.evidence ?? [], pinnedFrontier: options.pinnedFrontier ?? null })
    return await control.summary(options.includeFinalized === undefined ? {} : { includeFinalized: options.includeFinalized })
  } finally {
    control.dispose()
  }
}

export interface DryRunReducerUpgradeOptions {
  readonly specifier: string
  /** Either a raw UTF-8 ES module source string or a `chronolog-pkg/v1` package input. */
  readonly source?: string
  readonly pkg?: PutPackageInput
  readonly exportName?: string
  /** Optional sample topic name & payloads to dry-run against `reduce()` and `query()`. */
  readonly topic?: string
  readonly initialState?: JsonValue
  readonly sampleInputs?: readonly { readonly payload: JsonValue; readonly author?: string; readonly timestampMs?: bigint }[]
  readonly sampleQuery?: JsonValue
  readonly observationProofModules?: QuickJsSandboxOptions['observationProofModules']
  readonly wasmModule?: QuickJsSandboxOptions['wasmModule']
}

export interface DryRunReducerUpgradeResult {
  readonly ok: boolean
  readonly ref: string
  readonly hash: string
  readonly casNodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[]
  readonly description?: JsonValue
  readonly sampleOutcomes: readonly { readonly ok: boolean; readonly code?: string; readonly state?: JsonValue }[]
  readonly sampleQueryResult?: JsonValue
  readonly error?: string
}

/**
 * Validate a candidate ES module or `chronolog-pkg/v1` reducer in an isolated ephemeral
 * `MemoryBytesStore` QuickJS-NG sandbox before submitting a `$reducers` upgrade operation.
 */
export async function dryRunReducerUpgrade(options: DryRunReducerUpgradeOptions): Promise<DryRunReducerUpgradeResult> {
  if (options.source === undefined && options.pkg === undefined) {
    throw new Error('DRY_RUN_REQUIRES_SOURCE_OR_PACKAGE')
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await seedStandardModules(cas)

  let rootHash: string
  if (options.pkg !== undefined) {
    const placed = await putPackageDag(cas, options.pkg, 'public')
    rootHash = placed.hash
  } else {
    const rawBytes = utf8(options.source!)
    const encoded = encodeCasNode(rawBytes, [])
    rootHash = hashCasNode(encoded)
    await cas.putRaw(rootHash, encoded, 'public')
  }
  const ref = `cas:sha256-${rootHash}`
  const subgraph = await cas.collectSubgraph([rootHash], { allowedPartition: 'public', maxNodes: 512, maxBytes: 16 * 1024 * 1024 })
  const topicName = options.topic ?? 'dry_run'
  const authorHex = '11'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: {
        runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
        imports: { [options.specifier]: ref },
        topics: {
          [topicName]: {
            module: options.specifier,
            ...(options.exportName === undefined ? {} : { export: options.exportName }),
          },
        },
      },
      ...(options.initialState === undefined ? {} : { [topicName]: options.initialState }),
    },
    limits: DEFAULT_GENESIS_LIMITS,
    salt: new Uint8Array(16),
  }

  const kernel = new TopicKernel({
    genesis,
    cas,
    ...(options.observationProofModules === undefined ? {} : {observationProofModules:options.observationProofModules}),
    ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
  })
  const sampleOutcomes: { readonly ok: boolean; readonly code?: string; readonly state?: JsonValue }[] = []
  try {
    // Trigger module load + optional describe()
    let description: JsonValue | undefined
    try {
      const desc = await kernel.describe()
      if (desc !== null && desc !== undefined) description = desc
    } catch { /* optional describe */ }

    const genesisBytes = encodeLogGenesis(genesis)
    const logIdBytes = kernel.logId
    void genesisBytes

    if (options.sampleInputs !== undefined && options.sampleInputs.length > 0) {
      let idx = 0
      const ops: KernelOperationInput[] = options.sampleInputs.map(sample => {
        idx += 1
        const opId = new Uint8Array(32)
        opId[31] = idx
        const authorBytes = new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES)
        const hex = sample.author ?? authorHex
        for (let i = 0; i < MLDSA65_PUBLIC_KEY_BYTES; i++) authorBytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
        return {
          opId,
          verified: true,
          core: {
            version: 1,
            logId: logIdBytes,
            visibility: 'public',
            author: authorBytes,
            authorTimestampMs: sample.timestampMs ?? BigInt(1_700_000_000_000 + idx),
            nonce: new Uint8Array(16),
            operationId: `dry-run-${idx}`,
            updates: [{ topic: topicName, input: sample.payload }],
          },
        }
      })
      const mat = await kernel.materialize(ops)
      const finalState = kernel.snapshot().topics[topicName]
      for (const out of mat.outcomes) {
        sampleOutcomes.push({
          ok: out.outcome === 'accepted',
          ...(typeof out.rejectionCode === 'string' ? { code: out.rejectionCode } : {}),
          ...(finalState === undefined ? {} : { state: finalState }),
        })
      }
    }

    let sampleQueryResult: JsonValue | undefined
    try {
      const q = await kernel.query(topicName, options.sampleQuery ?? {})
      if (q !== undefined) sampleQueryResult = q
    } catch (qErr) {
      const msg = qErr instanceof Error ? qErr.message : String(qErr)
      if (!msg.includes('query_not_implemented') && options.sampleQuery !== undefined) {
        return {
          ok: false,
          ref,
          hash: rootHash,
          casNodes: subgraph,
          ...(description === undefined ? {} : { description }),
          sampleOutcomes,
          error: msg,
        }
      }
    }

    return {
      ok: true,
      ref,
      hash: rootHash,
      casNodes: subgraph,
      ...(description === undefined ? {} : { description }),
      sampleOutcomes,
      ...(sampleQueryResult === undefined ? {} : { sampleQueryResult }),
    }
  } catch (err) {
    return {
      ok: false,
      ref,
      hash: rootHash,
      casNodes: subgraph,
      sampleOutcomes,
      error: err instanceof Error ? err.message : String(err),
    }
  } finally {
    kernel.dispose()
  }
}
