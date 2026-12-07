import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { createSigningIdentity, type SigningIdentity } from '@chronolog/authority'
import type { DomainProgram } from '@chronolog/kernel'
import type { JsonValue, LogGenesis, TopicUpdate } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { signHostRequest } from './datalog-authority.js'
import type { ApplicationDefinition } from './definition.js'
import { openApplicationDevice } from './device.js'
import {
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  sealGroupLockbox,
  type CreateDomainLogOptions,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'
import {
  createLogGenesis,
  type CreateLogGenesisOptions,
  type GenesisCasNode,
  type GenesisFuelDefaults,
  type LogMemberSeed,
  type LogTopicSeed,
  type PackedBundleInput,
} from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession, SimulationResult } from './session.js'
import type { ApplicationEvent, CommandOptions } from './session-types.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'

export interface TestPeerSpec {
  readonly name: string
  readonly reader?: boolean
  readonly writer?: boolean
  readonly administrator?: boolean
  readonly publisher?: boolean
  readonly scopes?: readonly string[]
  readonly label?: string
  readonly subject?: string
}

export interface TestPeerHandle<D extends ApplicationDefinition = ApplicationDefinition> {
  readonly name: string
  readonly index: number
  readonly publicKey: string
  readonly wrapPublicKey: string
  readonly identity: SigningIdentity
  readonly session: ApplicationSession<D>
}

export interface CreateTestLogOptions<D extends ApplicationDefinition = ApplicationDefinition> {
  /** Peer specs or peer count (default: `['alice']`, where peer 0 is creator/administrator). */
  readonly peers?: number | readonly (string | TestPeerSpec)[]
  readonly privateLog?: boolean
  readonly imports?: Readonly<Record<string, string>>
  readonly privateImports?: Readonly<Record<string, string>>
  readonly bundle?: PackedBundleInput
  readonly topics?: Readonly<Record<string, LogTopicSeed>>
  readonly definition?: D
  readonly fuel?: GenesisFuelDefaults
  readonly admission?: CreateLogGenesisOptions['admission']
  readonly admissionSchedule?: CreateLogGenesisOptions['admissionSchedule']
  readonly topicAccess?: CreateLogGenesisOptions['topicAccess']
  readonly signalPolicy?: CreateLogGenesisOptions['signalPolicy']
  readonly interpretation?: CreateLogGenesisOptions['interpretation']
  readonly seals?: CreateLogGenesisOptions['seals']
  readonly frozenReducers?: boolean
  readonly enableMounts?: boolean
  readonly enableForks?: boolean
  readonly builders?: CreateLogGenesisOptions['builders']
  readonly consensus?: CreateLogGenesisOptions['consensus']
}

export interface TestSubmitOptions extends Omit<CommandOptions, 'authorTimestampMs'> {
  /** Peer name or index (defaults to peer 0). */
  readonly as?: string | number
  /** Deterministic signed timestamp in milliseconds (number or bigint). */
  readonly timestampMs?: number | bigint
}

export interface TestApplyResult<TState extends JsonValue = JsonValue> {
  readonly ok: boolean
  readonly outcome: 'accepted' | 'rejected' | 'quarantined'
  readonly rejectionCode: string | null
  readonly rejectionDetail: string | null
  readonly opId: string
  readonly operationId: string
  readonly state: TState | null
  readonly stateRoot: string
  readonly events: readonly ApplicationEvent[]
}

export interface TestLogHandle<D extends ApplicationDefinition = ApplicationDefinition> {
  readonly logId: string
  readonly genesis: LogGenesis
  readonly genesisBytes: Uint8Array
  readonly casNodes: readonly GenesisCasNode[]
  readonly peers: readonly TestPeerHandle<D>[]
  /** Look up a peer by name or 0-based index (defaults to peer 0). */
  peer(nameOrIndex?: string | number): TestPeerHandle<D>
  /** Submit one or more topic updates as a peer and await deterministic materialization. */
  submit(updates: readonly TopicUpdate[], options?: TestSubmitOptions): Promise<TestApplyResult>
  /** Deliver facts from `from` peer to `to` peer (one-way). */
  sync(from: string | number, to: string | number): Promise<void>
  /** Fully synchronize all peers with each other in canonical pairwise passes. */
  syncAll(): Promise<void>
  /** Assert every peer converged to the exact same `stateRoot` and `partitionRoots` (and optional query output). */
  assertConverged(options?: { readonly topic?: string; readonly query?: JsonValue }): Promise<{ readonly stateRoot: string; readonly value?: JsonValue }>
  /** Close all peer sessions cleanly. */
  close(): Promise<void>
  [Symbol.asyncDispose](): Promise<void>
}

function normalizePeers(spec: CreateTestLogOptions['peers']): readonly TestPeerSpec[] {
  if (spec === undefined) return [{ name: 'alice', administrator: true, writer: true, reader: true, publisher: true }]
  if (typeof spec === 'number') {
    const count = Math.max(1, Math.floor(spec))
    const defaults = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank']
    return Array.from({ length: count }, (_, i) => ({
      name: defaults[i] ?? `peer-${i + 1}`,
      administrator: i === 0,
      writer: true,
      reader: true,
      publisher: i === 0,
    }))
  }
  if (spec.length === 0) throw new Error('TEST_LOG_REQUIRES_AT_LEAST_ONE_PEER')
  return spec.map((entry, i) => typeof entry === 'string'
    ? { name: entry, administrator: i === 0, writer: true, reader: true, publisher: i === 0 }
    : {
        name: entry.name,
        administrator: entry.administrator ?? i === 0,
        writer: entry.writer ?? true,
        reader: entry.reader ?? true,
        publisher: entry.publisher ?? i === 0,
        ...(entry.scopes === undefined ? {} : { scopes: entry.scopes }),
        ...(entry.label === undefined ? {} : { label: entry.label }),
        ...(entry.subject === undefined ? {} : { subject: entry.subject }),
      })
}

function toBigIntTimestamp(ts: number | bigint | undefined): bigint | undefined {
  if (ts === undefined) return undefined
  return typeof ts === 'bigint' ? ts : BigInt(Math.trunc(ts))
}

/**
 * Create an in-memory multi-peer Chronolog test harness with zero boilerplate.
 * Ideal for unit-testing reducers, admission policies, SQLite transactions,
 * offline authoring, late-arrival rewinds, and multi-peer convergence.
 */
export async function createTestLog<const D extends ApplicationDefinition = ApplicationDefinition>(
  options: CreateTestLogOptions<D> = {},
): Promise<TestLogHandle<D>> {
  const peerSpecs = normalizePeers(options.peers)
  const identities = await Promise.all(peerSpecs.map(() => createSigningIdentity()))
  const wrapPairs = await Promise.all(peerSpecs.map(async () => {
    const pair = await createWrapKeyPair()
    return { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
  }))
  const privateLog = options.privateLog ?? false
  const epochKey = privateLog ? crypto.getRandomValues(new Uint8Array(32)) : undefined
  const members: LogMemberSeed[] = peerSpecs.map((spec, i) => ({
    publicKey: identities[i]!.publicKey,
    wrapKey: wrapPairs[i]!.publicKey,
    reader: spec.reader ?? true,
    writer: spec.writer ?? true,
    administrator: spec.administrator ?? i === 0,
    publisher: spec.publisher ?? i === 0,
    ...(spec.scopes === undefined ? {} : { scopes: spec.scopes }),
    ...(spec.label === undefined ? {} : { label: spec.label }),
    ...(spec.subject === undefined ? {} : { subject: spec.subject }),
  }))

  const created = await createLogGenesis({
    creator: members[0]!,
    members: members.slice(1),
    privateLog,
    ...(epochKey === undefined ? {} : { epoch0Key: epochKey }),
    ...(options.imports === undefined ? {} : { imports: options.imports }),
    ...(options.privateImports === undefined ? {} : { privateImports: options.privateImports }),
    ...(options.bundle === undefined ? {} : { bundle: options.bundle }),
    ...(options.topics === undefined ? {} : { topics: options.topics }),
    ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
    ...(options.admission === undefined ? {} : { admission: options.admission }),
    ...(options.admissionSchedule === undefined ? {} : { admissionSchedule: options.admissionSchedule }),
    ...(options.topicAccess === undefined ? {} : { topicAccess: options.topicAccess }),
    ...(options.signalPolicy === undefined ? {} : { signalPolicy: options.signalPolicy }),
    ...(options.interpretation === undefined ? {} : { interpretation: options.interpretation }),
    ...(options.seals === undefined ? {} : { seals: options.seals }),
    ...(options.frozenReducers === undefined ? {} : { frozenReducers: options.frozenReducers }),
    ...(options.enableMounts === undefined ? {} : { enableMounts: options.enableMounts }),
    ...(options.enableForks === undefined ? {} : { enableForks: options.enableForks }),
    ...(options.builders === undefined ? {} : { builders: options.builders }),
    ...(options.consensus === undefined ? {} : { consensus: options.consensus }),
  })

  const peers: TestPeerHandle<D>[] = []
  try {
    for (let i = 0; i < peerSpecs.length; i++) {
      const store = new MemoryBytesStore()
      const device = await openApplicationDevice({
        store,
        create: true,
        managedSigner: identities[i]!,
        managedWrapKey: wrapPairs[i]!,
      })
      const session = await createApplicationSession<D>({
        device,
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
        ...(epochKey === undefined ? {} : { epochKeys: new Map([[0, epochKey]]) }),
        ...(options.definition === undefined ? {} : { definition: options.definition }),
      })
      peers.push({
        name: peerSpecs[i]!.name,
        index: i,
        publicKey: identities[i]!.publicKey,
        wrapPublicKey: wrapPairs[i]!.publicKey,
        identity: identities[i]!,
        session,
      })
    }
  } catch (error) {
    await Promise.allSettled(peers.map(p => p.session.close()))
    throw error
  }

  const resolvePeer = (nameOrIndex?: string | number): TestPeerHandle<D> => {
    if (nameOrIndex === undefined) return peers[0]!
    if (typeof nameOrIndex === 'number') {
      const p = peers[nameOrIndex]
      if (!p) throw new Error(`TEST_PEER_NOT_FOUND:${nameOrIndex}`)
      return p
    }
    const p = peers.find(peer => peer.name === nameOrIndex)
    if (!p) throw new Error(`TEST_PEER_NOT_FOUND:${nameOrIndex}`)
    return p
  }

  let closed = false
  const close = async (): Promise<void> => {
    if (closed) return
    closed = true
    await Promise.allSettled(peers.map(p => p.session.close()))
  }

  const sync = async (from: string | number, to: string | number): Promise<void> => {
    const src = resolvePeer(from)
    const dst = resolvePeer(to)
    if (src.index === dst.index) return
    const facts = await src.session.exportFacts()
    await dst.session.mergeFacts(facts)
  }

  const syncAll = async (): Promise<void> => {
    // Two sweeps guarantee transitive delivery even across 3+ peers.
    for (let i = 0; i < peers.length; i++) {
      for (let j = 0; j < peers.length; j++) {
        if (i !== j) await sync(i, j)
      }
    }
  }

  const submit = async (updates: readonly TopicUpdate[], submitOpts: TestSubmitOptions = {}): Promise<TestApplyResult> => {
    const actor = resolvePeer(submitOpts.as)
    const ts = toBigIntTimestamp(submitOpts.timestampMs)
    const op = await actor.session.submit({
      updates,
      ...(submitOpts.operationId === undefined ? {} : { operationId: submitOpts.operationId }),
      ...(ts === undefined ? {} : { authorTimestampMs: ts }),
      ...(submitOpts.visibility === undefined ? {} : { visibility: submitOpts.visibility }),
      ...(submitOpts.assumptions === undefined ? {} : { assumptions: submitOpts.assumptions }),
      ...(submitOpts.attestation === undefined ? {} : { attestation: submitOpts.attestation }),
    })
    const mat = await op.materialized()
    const topicName = updates[0]?.topic
    const state = topicName === undefined ? null : actor.session.topic(topicName)
    const { events } = actor.session.readEvents()
    const opEvents = events.filter(ev => ev.opId === op.id)
    return {
      ok: mat.outcome === 'accepted',
      outcome: mat.outcome,
      rejectionCode: mat.rejectionCode,
      rejectionDetail: mat.rejectionDetail ?? null,
      opId: op.id,
      operationId: op.operationId,
      state,
      stateRoot: mat.revision.stateRoot,
      events: opEvents,
    }
  }

  const assertConverged = async (check?: { readonly topic?: string; readonly query?: JsonValue }) => {
    const roots = await Promise.all(peers.map(async p => {
      const view = await p.session.readView()
      try {
        const partRoots = p.session.partitionRoots()
        const value: JsonValue | undefined = check?.topic === undefined
          ? undefined
          : ((await p.session.query(check.topic, check.query ?? null)).value as JsonValue)
        return {
          name: p.name,
          stateRoot: view.revision.stateRoot,
          partitionRoots: partRoots,
          value,
        }
      } finally {
        view.release()
      }
    }))
    const expected = roots[0]!
    for (let i = 1; i < roots.length; i++) {
      const cur = roots[i]!
      if (cur.stateRoot !== expected.stateRoot) {
        throw new Error(
          `TEST_CONVERGENCE_MISMATCH: stateRoot diverged between ${expected.name} (${expected.stateRoot}) and ${cur.name} (${cur.stateRoot})`,
        )
      }
      if (JSON.stringify(cur.partitionRoots) !== JSON.stringify(expected.partitionRoots)) {
        throw new Error(
          `TEST_CONVERGENCE_MISMATCH: partitionRoots diverged between ${expected.name} and ${cur.name}`,
        )
      }
      if (check?.topic !== undefined && JSON.stringify(cur.value) !== JSON.stringify(expected.value)) {
        throw new Error(
          `TEST_CONVERGENCE_MISMATCH: query(${check.topic}) diverged between ${expected.name} (${JSON.stringify(expected.value)}) and ${cur.name} (${JSON.stringify(cur.value)})`,
        )
      }
    }
    return check?.topic === undefined
      ? { stateRoot: expected.stateRoot }
      : { stateRoot: expected.stateRoot, value: expected.value ?? null }
  }

  return {
    logId: created.logId,
    genesis: created.genesis,
    genesisBytes: created.genesisBytes,
    casNodes: created.casNodes,
    peers,
    peer: resolvePeer,
    submit,
    sync,
    syncAll,
    assertConverged,
    close,
    [Symbol.asyncDispose]: close,
  }
}

export interface CreateReducerTestOptions<TState extends JsonValue = JsonValue> {
  /** Inline ES module source for the reducer under test. */
  readonly source?: string
  /** Pre-packed bundle from `packReducers()` (imports + CAS nodes). */
  readonly bundle?: PackedBundleInput
  /** Module specifier inside `bundle` or `imports` (defaults to `'app/reducer'` or sole bundle entry). */
  readonly module?: string
  /** Named export inside the reducer module (defaults to `'default'`). */
  readonly export?: string
  /** Topic name (defaults to `'app'`). */
  readonly topic?: string
  readonly initialState?: TState
  readonly config?: JsonValue
  readonly imports?: Readonly<Record<string, string>>
  readonly extraTopics?: Readonly<Record<string, LogTopicSeed>>
  readonly peers?: CreateTestLogOptions['peers']
  readonly privateLog?: boolean
  readonly fuel?: GenesisFuelDefaults
  readonly admission?: CreateLogGenesisOptions['admission']
  readonly topicAccess?: CreateLogGenesisOptions['topicAccess']
}

export interface ReducerTestHandle<TState extends JsonValue = JsonValue> {
  readonly log: TestLogHandle
  readonly topic: string
  /** Apply a raw payload update to the topic under test. */
  apply(input: JsonValue, options?: TestSubmitOptions): Promise<TestApplyResult<TState>>
  /** Invoke a named command `{ command, arguments }` (for `defineReducer` / named ABI modules). */
  command(name: string, args?: JsonValue, options?: TestSubmitOptions): Promise<TestApplyResult<TState>>
  /** Apply an update and throw a descriptive error if it was not accepted. */
  expectAccepted(input: JsonValue, options?: TestSubmitOptions): Promise<TestApplyResult<TState>>
  /** Apply an update and throw if it succeeded or rejected with an unexpected code. */
  expectRejected(input: JsonValue, expectedCode?: string, options?: TestSubmitOptions): Promise<TestApplyResult<TState>>
  /** Dry-run an update without mutating state or signing an operation. */
  simulate(input: JsonValue, options?: { readonly as?: string | number }): Promise<SimulationResult>
  /** Read the current state of the topic under test on the chosen peer (default peer 0). */
  state(as?: string | number): Promise<TState | null>
  /** Run a read-only query against the topic under test on the chosen peer (default peer 0). */
  query<TOut extends JsonValue = JsonValue>(input?: JsonValue, as?: string | number): Promise<TOut>
  /** Run a named query `{ query, arguments }` (for `defineReducer` / named ABI modules). */
  namedQuery<TOut extends JsonValue = JsonValue>(name: string, args?: JsonValue, as?: string | number): Promise<TOut>
  sync(from: string | number, to: string | number): Promise<void>
  syncAll(): Promise<void>
  assertConverged(queryInput?: JsonValue): Promise<{ readonly stateRoot: string; readonly value?: JsonValue }>
  close(): Promise<void>
  [Symbol.asyncDispose](): Promise<void>
}

/**
 * High-level single-topic unit testing harness for Chronolog reducers.
 * Supports inline JS source, pre-packed `@chronolog/pack` bundles, SQLite topics,
 * multi-peer offline scenarios, and deterministic timestamp ordering.
 */
export async function createReducerTest<TState extends JsonValue = JsonValue>(
  options: CreateReducerTestOptions<TState>,
): Promise<ReducerTestHandle<TState>> {
  const topic = options.topic ?? 'app'
  let moduleSpec = options.module
  const imports: Record<string, string> = { ...(options.imports ?? {}) }

  if (options.source !== undefined) {
    moduleSpec ??= 'app/reducer'
    imports[moduleSpec] = options.source
  } else if (moduleSpec === undefined && options.bundle !== undefined) {
    const keys = Object.keys(options.bundle.imports)
    if (keys.length !== 1) {
      throw new Error(`REDUCER_TEST_MODULE_REQUIRED: bundle has ${keys.length} entries (${keys.join(', ')}); pass \`module\``)
    }
    moduleSpec = keys[0]!
  } else if (moduleSpec === undefined) {
    throw new Error('REDUCER_TEST_SOURCE_OR_BUNDLE_REQUIRED')
  }

  const topicSeed: LogTopicSeed = {
    module: moduleSpec,
    ...(options.export === undefined ? {} : { export: options.export }),
    ...(options.config === undefined ? {} : { config: options.config }),
    ...(options.initialState === undefined ? {} : { initialState: options.initialState }),
  }

  const log = await createTestLog({
    ...(options.peers === undefined ? {} : { peers: options.peers }),
    ...(options.privateLog === undefined ? {} : { privateLog: options.privateLog }),
    ...(Object.keys(imports).length === 0 ? {} : { imports }),
    ...(options.bundle === undefined ? {} : { bundle: options.bundle }),
    topics: {
      ...(options.extraTopics ?? {}),
      [topic]: topicSeed,
    },
    ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
    ...(options.admission === undefined ? {} : { admission: options.admission }),
    ...(options.topicAccess === undefined ? {} : { topicAccess: options.topicAccess }),
  })

  const apply = async (input: JsonValue, opts?: TestSubmitOptions): Promise<TestApplyResult<TState>> => {
    return (await log.submit([{ topic, input }], opts)) as TestApplyResult<TState>
  }

  const command = async (name: string, args: JsonValue = {}, opts?: TestSubmitOptions): Promise<TestApplyResult<TState>> => {
    return apply({ command: name, arguments: args }, opts)
  }

  const expectAccepted = async (input: JsonValue, opts?: TestSubmitOptions): Promise<TestApplyResult<TState>> => {
    const res = await apply(input, opts)
    if (!res.ok) {
      throw new Error(
        `REDUCER_TEST_EXPECTED_ACCEPTED: got ${res.outcome} (${res.rejectionCode ?? 'unknown'}${res.rejectionDetail ? `: ${res.rejectionDetail}` : ''})`,
      )
    }
    return res
  }

  const expectRejected = async (
    input: JsonValue,
    expectedCode?: string,
    opts?: TestSubmitOptions,
  ): Promise<TestApplyResult<TState>> => {
    const res = await apply(input, opts)
    if (res.ok) {
      throw new Error(`REDUCER_TEST_EXPECTED_REJECTED: operation was unexpectedly accepted (opId=${res.opId})`)
    }
    if (expectedCode !== undefined && res.rejectionCode !== expectedCode) {
      throw new Error(
        `REDUCER_TEST_REJECTION_CODE_MISMATCH: expected "${expectedCode}", got "${res.rejectionCode ?? 'null'}"${res.rejectionDetail ? ` (${res.rejectionDetail})` : ''}`,
      )
    }
    return res
  }

  const simulate = async (input: JsonValue, opts?: { readonly as?: string | number }): Promise<SimulationResult> => {
    const peer = log.peer(opts?.as)
    return peer.session.simulate({ updates: [{ topic, input }] })
  }

  const state = async (as?: string | number): Promise<TState | null> => {
    return log.peer(as).session.topic(topic) as TState | null
  }

  const query = async <TOut extends JsonValue = JsonValue>(input: JsonValue = null, as?: string | number): Promise<TOut> => {
    return (await log.peer(as).session.query(topic, input)).value as TOut
  }

  const namedQuery = async <TOut extends JsonValue = JsonValue>(
    name: string,
    args: JsonValue = {},
    as?: string | number,
  ): Promise<TOut> => {
    return query<TOut>({ query: name, arguments: args }, as)
  }

  const assertConverged = (queryInput?: JsonValue) =>
    log.assertConverged(queryInput === undefined ? { topic } : { topic, query: queryInput })

  return {
    log,
    topic,
    apply,
    command,
    expectAccepted,
    expectRejected,
    simulate,
    state,
    query,
    namedQuery,
    sync: (from, to) => log.sync(from, to),
    syncAll: () => log.syncAll(),
    assertConverged,
    close: () => log.close(),
    [Symbol.asyncDispose]: () => log.close(),
  }
}

export interface ReplayDeterminismStep {
  readonly peer?: string | number
  readonly input: JsonValue
  readonly timestampMs: number | bigint
  readonly operationId?: string
}

/**
 * Execute a scenario on two independent peers and verify that delivering facts in
 * multiple orders (forward and reverse) converges to identical `stateRoot` and state.
 */
export async function testReplayDeterminism<TState extends JsonValue = JsonValue>(
  options: CreateReducerTestOptions<TState> & {
    readonly steps: readonly ReplayDeterminismStep[]
  },
): Promise<{ readonly stateRoot: string; readonly state: TState | null }> {
  const peerNames = options.peers ?? ['alice', 'bob']
  const forward = await createReducerTest<TState>({ ...options, peers: peerNames })
  const reverse = await createReducerTest<TState>({ ...options, peers: peerNames })
  try {
    // Author each step on its assigned peer without syncing yet.
    for (let i = 0; i < options.steps.length; i++) {
      const step = options.steps[i]!
      const peerArg = step.peer ?? (i % forward.log.peers.length)
      await forward.apply(step.input, {
        as: peerArg,
        timestampMs: step.timestampMs,
        ...(step.operationId === undefined ? {} : { operationId: step.operationId }),
      })
    }
    // Export each peer's disjoint authored facts BEFORE syncing so forward vs reverse delivery
    // genuinely exercises out-of-order arrival and rewinds.
    const exported = await Promise.all(forward.log.peers.map(p => p.session.exportFacts()))
    await forward.syncAll()
    const fwd = await forward.assertConverged()
    const fwdState = await forward.state()

    // Deliver exported sets into two fresh sessions on the same genesis in forward vs reversed peer order.
    const freshAStore = new MemoryBytesStore()
    const freshBStore = new MemoryBytesStore()
    const idA = forward.log.peers[0]!.identity
    const devA = await openApplicationDevice({ store: freshAStore, create: true, managedSigner: idA })
    const devB = await openApplicationDevice({ store: freshBStore, create: true, managedSigner: idA })
    const sessA = await createApplicationSession({ device: devA, genesis: forward.log.genesisBytes, casNodes: forward.log.casNodes })
    const sessB = await createApplicationSession({ device: devB, genesis: forward.log.genesisBytes, casNodes: forward.log.casNodes })
    try {
      for (const batch of exported) await sessA.mergeFacts(batch)
      for (const batch of [...exported].reverse()) await sessB.mergeFacts(batch)
      const revA = (await sessA.readView())
      const revB = (await sessB.readView())
      try {
        if (revA.revision.stateRoot !== fwd.stateRoot || revB.revision.stateRoot !== fwd.stateRoot) {
          throw new Error(
            `REPLAY_DETERMINISM_MISMATCH: expected ${fwd.stateRoot}, forward=${revA.revision.stateRoot}, reverse=${revB.revision.stateRoot}`,
          )
        }
      } finally {
        revA.release()
        revB.release()
      }
    } finally {
      await sessA.close()
      await sessB.close()
    }
    return { stateRoot: fwd.stateRoot, state: fwdState }
  } finally {
    await forward.close()
    await reverse.close()
  }
}

export interface LogSessionTestBinding {
  readonly domain: string
  readonly topic: string
  readonly programHash: string
  readonly initialState?: unknown
}

export interface CreateLogSessionTestOptions {
  /** Peer names or count (default: `['alice', 'bob']`; peer 0 is creator). */
  readonly peers?: number | readonly string[]
  /** Domain programs registered on every peer's `LogSession`. */
  readonly programs: readonly DomainProgram[]
  /** Topic bindings across `'public'` and/or `'private'` domains. */
  readonly bindings: readonly LogSessionTestBinding[]
  /** Include an encrypted `'private'` domain with ML-KEM-768 lockboxes (auto-enabled if any binding targets `'private'`). */
  readonly privateDomain?: boolean
  readonly admissionPreset?: CreateDomainLogOptions['admissionPreset']
  readonly createdAtMs?: number
}

export interface LogSessionTestPeer {
  readonly name: string
  readonly index: number
  readonly identity: LogPrincipalIdentity
  readonly session: LogSession
}

export interface LogSessionTestHandle {
  readonly host: LogService
  readonly logId: string
  readonly genesis: DomainLogGenesis
  readonly privateGroupId: string | null
  readonly peers: readonly LogSessionTestPeer[]
  peer(nameOrIndex?: string | number): LogSessionTestPeer
  command(options: {
    readonly domain: string
    readonly topic: string
    readonly command: string
    readonly input?: unknown
    readonly as?: string | number
    readonly authorTimeMs?: number
  }): Promise<void>
  sync(as?: string | number): Promise<void>
  syncAll(): Promise<void>
  state<T = unknown>(domain: string, topic: string, as?: string | number): T
  assertConverged<T = unknown>(domain: string, topic: string): T
}

/**
 * Zero-boilerplate multi-peer test harness for the unified `LogService` / `LogSession` API
 * (Datalog authority presets, Prolly-tree inclusion proofs, encrypted private domains,
 * ML-KEM-768 lockboxes, and Negentropy sync).
 */
export async function createLogSessionTest(options: CreateLogSessionTestOptions): Promise<LogSessionTestHandle> {
  const peerNames = options.peers === undefined
    ? ['alice', 'bob']
    : typeof options.peers === 'number'
      ? Array.from({ length: Math.max(1, Math.floor(options.peers)) }, (_, i) => ['alice', 'bob', 'carol', 'dave'][i] ?? `peer-${i + 1}`)
      : options.peers
  if (peerNames.length === 0) throw new Error('LOG_SESSION_TEST_REQUIRES_AT_LEAST_ONE_PEER')

  const createdAtMs = options.createdAtMs ?? 1_700_000_000_000
  let clockMs = createdAtMs + 1_000
  const now = () => {
    clockMs += 10
    return clockMs
  }

  const host = new LogService({ now })
  const identities = peerNames.map(name => createLogIdentity({ accountId: `acct:${name}` }))
  const hasPrivate = options.privateDomain === true || options.bindings.some(b => b.domain === 'private')
  const privateGroupId = hasPrivate ? bytesToHex(sha256Sync(utf8('group:test-private'))) : null
  const epoch1Key = hasPrivate ? generateEpochKey() : null

  const publicTopics = [...new Set(options.bindings.filter(b => b.domain === 'public').map(b => b.topic))]
  const privateTopics = [...new Set(options.bindings.filter(b => b.domain === 'private').map(b => b.topic))]

  const domains: { readonly domain: string; readonly label: string; readonly isDefaultDomain: boolean; readonly topics: readonly string[]; readonly order: 'authored' }[] = []
  if (publicTopics.length > 0 || !hasPrivate) {
    domains.push({ domain: 'public', label: 'public', isDefaultDomain: true, topics: publicTopics.length > 0 ? publicTopics : ['default'], order: 'authored' })
  }
  if (hasPrivate && privateGroupId !== null) {
    domains.push({ domain: 'private', label: privateGroupId, isDefaultDomain: true, topics: privateTopics.length > 0 ? privateTopics : ['private'], order: 'authored' })
  }

  const genesis = await createLog(host, {
    creator: identities[0]!,
    createdAtMs,
    admissionPreset: options.admissionPreset ?? 'attestedAdmission',
    trustedIssuers: [host.identity.publicKeyHex],
    domains,
    ...(hasPrivate && privateGroupId !== null && epoch1Key !== null ? { initialGroups: [groupEpoch(privateGroupId, epoch1Key)] } : {}),
  })

  const lockboxes = hasPrivate && privateGroupId !== null && epoch1Key !== null
    ? await Promise.all(identities.map(id => sealGroupLockbox({
        logId: genesis.logId,
        group: privateGroupId,
        epoch: 1,
        epochKey: epoch1Key,
        recipientPublicKeyHex: id.publicKeyHex,
        recipientWrapPublicKey: id.wrapPublicKey,
      })))
    : []

  if (lockboxes.length > 0) {
    await host.storeLockboxes(
      genesis.logId,
      signHostRequest({
        action: 'store_lockboxes',
        logId: genesis.logId,
        body: { lockboxes: [lockboxes[0]!] },
        issuedAtMs: now(),
        signer: identities[0]!,
      }),
    )
  }

  const peers: LogSessionTestPeer[] = []
  for (let i = 0; i < identities.length; i++) {
    const id = identities[i]!
    const session = new LogSession({
      logId: genesis.logId,
      identity: id,
      host,
      domains: genesis.domains,
      programs: options.programs,
      initialBindings: options.bindings,
      now,
    })
    if (i === 0) {
      if (hasPrivate && privateGroupId !== null && epoch1Key !== null) {
        session.setGroupKey(privateGroupId, 1, epoch1Key)
      }
    } else {
      const admitted = await session.selfAdmit({
        accountId: `acct:${peerNames[i]!}`,
        attestation: host.issueJoinAttestation(genesis.logId, {
          deviceHex: id.publicKeyHex,
          accountId: `acct:${peerNames[i]!}`,
          issuedAtMs: now(),
        }),
        ...(lockboxes[i] === undefined ? {} : { lockboxes: [lockboxes[i]!] }),
      })
      if (!admitted.ok) throw new Error(`LOG_SESSION_TEST_ADMIT_FAILED:${peerNames[i]!}:${admitted.reason ?? 'unknown'}`)
      if (hasPrivate && privateGroupId !== null && epoch1Key !== null) {
        session.setGroupKey(privateGroupId, 1, epoch1Key)
      }
    }
    peers.push({ name: peerNames[i]!, index: i, identity: id, session })
  }

  const resolvePeer = (nameOrIndex?: string | number): LogSessionTestPeer => {
    if (nameOrIndex === undefined) return peers[0]!
    if (typeof nameOrIndex === 'number') {
      const p = peers[nameOrIndex]
      if (!p) throw new Error(`LOG_SESSION_TEST_PEER_NOT_FOUND:${nameOrIndex}`)
      return p
    }
    const p = peers.find(peer => peer.name === nameOrIndex)
    if (!p) throw new Error(`LOG_SESSION_TEST_PEER_NOT_FOUND:${nameOrIndex}`)
    return p
  }

  const sync = async (as?: string | number): Promise<void> => {
    await resolvePeer(as).session.syncWithHost()
  }

  const syncAll = async (): Promise<void> => {
    for (const p of peers) await p.session.syncWithHost()
    for (const p of peers) await p.session.syncWithHost()
  }

  const state = <T = unknown>(domain: string, topic: string, as?: string | number): T => {
    return resolvePeer(as).session.getEngine(domain).getTopicState(topic) as T
  }

  const assertConverged = <T = unknown>(domain: string, topic: string): T => {
    const first = state<T>(domain, topic, 0)
    const expectedJson = JSON.stringify(first)
    for (let i = 1; i < peers.length; i++) {
      const cur = state<T>(domain, topic, i)
      if (JSON.stringify(cur) !== expectedJson) {
        throw new Error(
          `LOG_SESSION_TEST_CONVERGENCE_MISMATCH: ${domain}/${topic} diverged between ${peers[0]!.name} (${expectedJson}) and ${peers[i]!.name} (${JSON.stringify(cur)})`,
        )
      }
    }
    return first
  }

  return {
    host,
    logId: genesis.logId,
    genesis,
    privateGroupId,
    peers,
    peer: resolvePeer,
    async command(cmd) {
      await resolvePeer(cmd.as).session.authorCommand({
        domain: cmd.domain,
        topic: cmd.topic,
        command: cmd.command,
        input: cmd.input ?? {},
        ...(cmd.authorTimeMs === undefined ? {} : { authorTimeMs: cmd.authorTimeMs }),
      })
    },
    sync,
    syncAll,
    state,
    assertConverged,
  }
}
