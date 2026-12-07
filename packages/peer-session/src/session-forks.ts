/**
 * State-based forking, cooperative fork registry, cherry-picking, history inclusion, and
 * following for `ApplicationSession`. Explicit-dependency collaborator matching `SessionAdmission`,
 * `KeyGroups`, and `SessionContent`.
 */
import { bytesToHex } from '@chronolog/canonical'
import { check } from '@chronolog/authority'
import { assertValidPrivateReducersConfig, assertValidReducersConfig, canonicalJson, compareOperationOrder, decodeLogGenesis, decodeSignedOperation, encodeEncryptedEnvelope, encodeSignedOperation, isApplicationTopic, isControlTopic, normalizeSealsState, selfIdentifiedGroupOf, verifyForkOrigin, verifySignedOperation, type JsonValue, type LogGenesis, controlFamilyTopic, controlFamilyGroupOf } from '@chronolog/protocol'
import {
  collectReducerModuleImports,
  putReplayHistory,
  readReplayHistory,
  resolveHistoryInclusion,
  STANDARD_MODULE_IMPORTS,
  type QuickJsSandboxOptions,
  type ReplayCheckpoint,
  type ReplayCheckpointBase,
  type ReplayCheckpointCompiler,
  type ReplayHistoryEntry,
  type SqliteBuiltinDriver,
  type TopicKernel,
} from '@chronolog/materializer'
import { forkTopicBindings, reconstructCleanForkSqlTopics } from '@chronolog/materializer/fork-bootstrap'
import { decodeDerivationNode, derivationInput, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import type { ApplicationDevice } from './device.js'
import type { FactStore } from './fact-store.js'
import type { KeyGroups } from './key-groups.js'
import { keyedMapEntries, type KeyedMap } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { createForkGenesis, inspectFork, type ForkCheckpoint, type ForkInfo, type CreatedLogFork, type ForkOptions, type LogTargetPolicy } from './forks.js'
import { inputOwnership } from './cas-ownership.js'
import { forkDataNodes } from './fork-cas.js'
import { projectForkExecutionState } from './fork-execution.js'
import { planForkGroupRecipients } from './fork-recipients.js'
import type { ApplicationOperation, ApplicationSubmission, MaterializedOperation } from './operation.js'
import type { KeysTopicState, MemberRecord, SessionCasNode, SessionFacts, SimulationResult } from './session-model.js'
import type { CommandOptions as OpOptions, MaterializedRevision } from './session-types.js'
import type { SessionSnapshots } from './snapshot.js'
import type { ControlSnapshots } from './control-snapshot.js'

const opFields = (o: OpOptions) => ({
  ...(o.operationId === undefined ? {} : { operationId: o.operationId }),
  ...(o.authorTimestampMs === undefined ? {} : { authorTimestampMs: o.authorTimestampMs }),
  ...(o.assumptions === undefined ? {} : { assumptions: o.assumptions }),
})

export interface SessionForksDeps {
  readonly logId: string
  readonly applicationId: string
  readonly genesis: LogGenesis
  readonly blindHostMode: boolean
  readonly device: ApplicationDevice
  readonly cas: ContentAddressedStore
  readonly facts: FactStore
  readonly keyGroups: KeyGroups
  readonly snapshots: SessionSnapshots
  readonly controlSnapshots: ControlSnapshots
  readonly sandboxOptions: QuickJsSandboxOptions
  readonly sqliteDriver?: () => SqliteBuiltinDriver | undefined
  readonly kernel: () => TopicKernel
  readonly isReader: (publicKey: string) => boolean
  readonly topic: (name: string) => JsonValue | null
  readonly revision: () => MaterializedRevision
  readonly opOutcome: (opId: string) => Promise<'accepted' | 'rejected' | null>
  readonly topicLastOpId: (topic: string) => Promise<string | null>
  readonly flushPending: () => Promise<void>
  readonly serial: <T>(work: () => Promise<T>) => Promise<T>
  readonly replayCheckpoint: ReplayCheckpointCompiler
  readonly submit: (submission: ApplicationSubmission) => Promise<ApplicationOperation>
  readonly simulate: (submission: ApplicationSubmission) => Promise<SimulationResult>
  readonly mergeFacts: (payload: SessionFacts) => Promise<unknown>
  readonly installEpochKey: (epoch: number, key: Uint8Array, group?: string) => Promise<void>
  readonly retryMaterialization: () => Promise<void>
}

export class SessionForks {
  readonly #d: SessionForksDeps

  constructor(deps: SessionForksDeps) { this.#d = deps }

  /** Verified identity and origin of this log, available without disclosing private state. */
  info(): ForkInfo { return inspectFork(this.#d.genesis) }

  /** The base a checkpoint resumes from: an accepted derivation, else an adopted state without history. */
  #base(): { readonly base: ReplayCheckpointBase } | Record<string, never> {
    const base = this.#d.snapshots.checkpointBase
    return base === null ? {} : { base }

  }

  /** Exact held history, including the original inputs of an adopted derivation checkpoint. */
  async #sourceHistory(): Promise<readonly ReplayHistoryEntry[]> {
    const history = new Map<string, ReplayHistoryEntry>()
    const base = this.#d.snapshots.replayBase
    if (base !== null) {
      const node = await this.#d.cas.get(parseCasRef(base.drvRef), this.#d.genesis.privateLog ? 'private' : 'any')
      check(node !== null, 'FORK_HISTORY_UNAVAILABLE')
      const drv = decodeDerivationNode(node.bytes)
      const historyRef = drv.profile === 'chronolog-replay-v1' ? derivationInput(drv, 'history') : undefined
      check(historyRef !== undefined, 'FORK_HISTORY_INVALID')
      for (const input of await readReplayHistory(this.#d.cas, historyRef)) history.set(bytesToHex(input.opId), input)
    }
    for (const id of this.#d.facts.allKernelInputs(false).keys()) {
      const signed = await this.#d.facts.signedOperation(id)
      check(signed !== null, `FORK_OPERATION_UNAVAILABLE:${id}`)
      const verified = await verifySignedOperation(signed)
      history.set(id, { ...verified, signed, ...(verified.core.encryptionContext ?? {}) })
    }
    return [...history.values()].sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  }

  /** Derive a checkpoint from exact signed history using the same computation format as builds. */
  async checkpoint(): Promise<ReplayCheckpoint> {
    await this.#d.flushPending()
    return this.#d.serial(async () => {
      const kernel = this.#d.kernel()
      check(!this.#d.blindHostMode && this.#d.isReader(this.#d.device.identity.publicKey), 'CHECKPOINT_READER_REQUIRED')
      check(!this.#d.snapshots.provisional && !this.#d.controlSnapshots.provisional && kernel.pendingDependencies.length === 0 && this.#d.facts.undecryptedCount === 0, 'CHECKPOINT_SOURCE_INCOMPLETE')
      const current = kernel.snapshot()
      const checkpoint = await this.#d.replayCheckpoint({
        partition: 'log', inputs: [...this.#d.facts.allKernelInputs(false).values()], materialized: kernel,
        ...this.#base(),
      })
      check(checkpoint.snapshot.stateRoot === current.stateRoot && checkpoint.snapshot.historyDigest === current.historyDigest, 'CHECKPOINT_SOURCE_REPLAY_MISMATCH')
      return checkpoint
    })
  }

  /** Derive source state, apply the origin rewrite, and create a separately governed child. */
  async fork(options: ForkOptions = {}): Promise<CreatedLogFork> {
    await this.#d.flushPending()
    return this.#d.serial(async () => {
      const kernel = this.#d.kernel()
      check(!this.#d.blindHostMode && this.#d.isReader(this.#d.device.identity.publicKey), 'FORK_READER_REQUIRED')
      check(!this.#d.snapshots.provisional && !this.#d.controlSnapshots.provisional && kernel.pendingDependencies.length === 0 && this.#d.facts.undecryptedCount === 0, 'FORK_SOURCE_INCOMPLETE')
      const snapshot = kernel.snapshot()
      check(options.expectedStateRoot === undefined || snapshot.stateRoot === options.expectedStateRoot, 'FORK_SOURCE_CHANGED')
      const mode = options.mode ?? 'closed'
      const sourceConfig = assertValidReducersConfig(snapshot.topics.$reducers)
      const sourceBindings = forkTopicBindings(snapshot.topics, this.#d.genesis.privateLog)
      const suppliedOrigin = options.origin === undefined ? null : options.origin instanceof Uint8Array ? decodeLogGenesis(options.origin) : options.origin
      const originBindings = suppliedOrigin === null ? {} : forkTopicBindings(suppliedOrigin.initialTopics, suppliedOrigin.privateLog)
      const selected: readonly string[] = options.topics ?? Object.keys(sourceBindings).filter(topic => isApplicationTopic(topic) && (suppliedOrigin === null || originBindings[topic] !== undefined))
      check(selected.length === new Set(selected).size && selected.every(topic => !isControlTopic(topic) && sourceBindings[topic] !== undefined), 'FORK_TOPIC_SELECTION_INVALID')
      // The standard follow rule stores its exact topic allowlist in public admission state.
      // Hidden bindings need an explicitly designed private target policy, never that preset.
      check(mode !== 'open' || !this.#d.genesis.privateLog || selected.every(topic => options.removeTopics?.includes(topic) || sourceConfig.topics[topic] !== undefined), 'FORK_PRIVATE_FOLLOW_REQUIRES_TARGET_POLICY')
      const checkpoint = await this.#d.replayCheckpoint({
        partition: 'log', inputs: [...this.#d.facts.allKernelInputs(false).values()], materialized: kernel,
        ...this.#base(),
      })
      check(checkpoint.snapshot.stateRoot === snapshot.stateRoot && checkpoint.snapshot.historyDigest === snapshot.historyDigest, 'FORK_SOURCE_REPLAY_MISMATCH')
      const sourceCheckpoint: ForkCheckpoint = { historyRef: checkpoint.historyRef, derivation: { ...checkpoint.derivation } }
      const publication = await this.#d.cas.beginPublication()
      try {
        const creator = {
          publicKey: this.#d.device.identity.publicKey, wrapKey: this.#d.device.wrapKey.publicKey,
          reader: true, writer: true, administrator: true, publisher: true,
        }
        const fresh = options.origin === undefined ? await createLogGenesis({ creator, privateLog: this.#d.genesis.privateLog, enableForks: true }) : null
        const origin = fresh?.genesis ?? suppliedOrigin!
        check(mode !== 'open' || origin.privateLog === this.#d.genesis.privateLog, 'FORK_FOLLOW_PARTITION_MISMATCH')
        if (fresh !== null) await publication.cas.putManyVerified(fresh.casNodes)
        if (options.casNodes !== undefined) await publication.cas.putManyVerified(options.casNodes)
        const originConfig = assertValidReducersConfig(origin.initialTopics.$reducers)
        const topics: Record<string, JsonValue> = structuredClone(origin.initialTopics)
        if (fresh !== null) {
          topics.$reducers = {
            ...originConfig, imports: { ...sourceConfig.imports, ...originConfig.imports },
            topics: { ...originConfig.topics, ...Object.fromEntries(selected.filter(topic => sourceConfig.topics[topic] !== undefined).map(topic => [topic, sourceConfig.topics[topic]!])) },
          } as unknown as JsonValue
        }
        for (const topic of selected) {
          if (snapshot.topics[topic] !== undefined) topics[topic] = snapshot.topics[topic]!
        }
        const inheritedMetadata = new Set<string>()
        // Private application bindings are selected from decrypted state, never moved into
        // public $reducers. A supplied destination binding wins; a control-only destination
        // may inherit the selected binding in its encrypted group registry.
        if (origin.privateLog) for (const [name, raw] of Object.entries(snapshot.topics)) {
          const group = controlFamilyGroupOf('reducers', name)
          if (group === null || raw === null) continue
          const source = assertValidPrivateReducersConfig(raw, sourceConfig.imports, group)
          const inherited = Object.fromEntries(selected.filter(topic => !options.removeTopics?.includes(topic) && source.topics[topic] !== undefined && originBindings[topic] === undefined)
            .map(topic => [topic, source.topics[topic]!]))
          if (Object.keys(inherited).length === 0) continue
          const destination = topics[name] === undefined ? null : assertValidPrivateReducersConfig(topics[name], originConfig.imports, group)
          topics[name] = { ...source, ...destination, imports: { ...source.imports, ...destination?.imports },
            topics: { ...inherited, ...destination?.topics } } as unknown as JsonValue
          inheritedMetadata.add(name)
          const sealsName = controlFamilyTopic('seals', group)
          if (snapshot.topics[sealsName] !== undefined && topics[sealsName] === undefined) {
            const seals = normalizeSealsState(snapshot.topics[sealsName])
            topics[sealsName] = { reducers: Object.fromEntries(Object.entries(seals.reducers).filter(([topic]) => Object.hasOwn(inherited, topic))),
              paths: Object.fromEntries(Object.entries(seals.paths).filter(([topic]) => Object.hasOwn(inherited, topic))) }
            inheritedMetadata.add(sealsName)
          }
        }
        Object.assign(topics, structuredClone(options.rewrite ?? {}))
        for (const topic of options.removeTopics ?? []) delete topics[topic]
        if (options.clean === true || options.permittedTablesByTopic !== undefined) {
          const driver = this.#d.sandboxOptions.sqliteDriver ?? this.#d.sqliteDriver?.()
          if (driver !== undefined) {
            const reconstructed = reconstructCleanForkSqlTopics({
              driver,
              cas: this.#d.cas,
              topics,
              sourcePartition: this.#d.genesis.privateLog ? 'private' : 'public',
              targetPartition: origin.privateLog ? 'private' : 'public',
              ...(options.permittedTablesByTopic !== undefined ? { permittedTablesByTopic: options.permittedTablesByTopic } : {}),
            })
            Object.assign(topics, reconstructed.topics)
          }
        }
        const registry = this.#d.genesis.initialTopics.$forks as Readonly<Record<string, JsonValue>> | undefined
        const sealedKeyScopes: JsonValue = {
          ...((registry?.sealedKeyScopes ?? {}) as Readonly<Record<string, JsonValue>>),
          ...(this.#d.genesis.privateLog ? { [this.#d.logId]: await this.#d.keyGroups.retainedReadScope() as unknown as JsonValue } : {}),
        }
        let config = assertValidReducersConfig(topics.$reducers)
        if (options.removeTopics !== undefined) {
          config = { ...config, topics: Object.fromEntries(Object.entries(config.topics).filter(([topic]) => !options.removeTopics!.includes(topic))) }
        }
        const closure = await collectReducerModuleImports(config, Object.keys(config.topics), this.#d.cas, this.#d.sandboxOptions)
        const privateRoots = new Set<string>(), publicImports = { ...closure.imports }
        if (origin.privateLog) for (const [name, raw] of Object.entries(topics)) {
          const group = controlFamilyGroupOf('reducers', name)
          if (group === null || raw === null) continue
          const privateConfig = assertValidPrivateReducersConfig(raw, config.imports, group)
          const bindings = Object.fromEntries(Object.entries(privateConfig.topics).filter(([topic]) => !options.removeTopics?.includes(topic)))
          const privateClosure = await collectReducerModuleImports({ ...config, imports: { ...privateConfig.imports, ...config.imports }, topics: bindings },
            Object.keys(bindings), this.#d.cas, this.#d.sandboxOptions)
          for (const root of privateClosure.roots) privateRoots.add(root)
          // Standard modules remain shared; application specifiers and source bytes stay private.
          for (const [specifier, ref] of Object.entries(privateClosure.imports)) if (specifier.startsWith('chronolog/')) publicImports[specifier] = ref
          const imports = Object.fromEntries(Object.entries(privateClosure.imports).filter(([specifier]) => !Object.hasOwn(publicImports, specifier)))
          topics[name] = { ...privateConfig, imports, topics: bindings,
            ...(privateConfig.unmetered === undefined ? {} : { unmetered: privateConfig.unmetered.filter(ref => privateRoots.has(parseCasRef(ref))) }) } as unknown as JsonValue
        }
        topics.$reducers = { ...config, imports: publicImports } as unknown as JsonValue
        const destinationBindings = forkTopicBindings(topics, origin.privateLog)
        for (const topic of selected) if (!options.removeTopics?.includes(topic)) {
          check(destinationBindings[topic] !== undefined, `BRANCH_DESTINATION_REDUCER_REQUIRED:${topic}`)
        }
        const admission = topics.$admission as Readonly<Record<string, JsonValue>> | undefined
        if (options.mode !== undefined) {
          check(config.topics.$admission?.module === 'chronolog/admission', 'FORK_CUSTOM_ADMISSION_REQUIRES_TARGET_POLICY')
          topics.$admission = { ...admission, logTargets: {
            sources: mode === 'open' ? [{ logId: this.#d.logId, topics: selected.filter(topic => destinationBindings[topic] !== undefined) }] : [],
            ...(config.topics.$forks === undefined ? {} : { registryTopic: '$forks' }),
          } }
        }
        if (origin.privateLog) {
          const members = keyedMapEntries(admission?.members as unknown as KeyedMap<MemberRecord> | undefined)
          const standardAdmission = config.topics.$admission?.module === 'chronolog/admission'
          const readers = [...new Set([
            ...members.filter(([, member]) => member.reader === true).map(([publicKey]) => publicKey),
            ...(Array.isArray(admission?.admins) ? admission.admins.filter((key): key is string => typeof key === 'string') : []),
            ...(Array.isArray(admission?.signers) ? admission.signers.filter((key): key is string => typeof key === 'string') : []),
            ...(standardAdmission ? [] : Object.values(options.groupRecipients ?? {}).flat()),
          ])]
          const keys = topics.$keys as unknown as KeysTopicState
          const groups = { ...keys?.groups }
          for (const [topic, binding] of Object.entries(destinationBindings)) {
            if (isControlTopic(topic)) continue
            const group = binding.group ?? selfIdentifiedGroupOf(topic) ?? 'default'
            const source = (snapshot.topics.$keys as unknown as KeysTopicState | undefined)?.groups[group]
            groups[group] ??= { distribution: source?.distribution ?? 'flat', policy: { ...source?.policy }, currentEpoch: -1, epochs: {} }
          }
          groups.default ??= { currentEpoch: -1, epochs: {} }
          const recipients = planForkGroupRecipients({
            groupIds: Object.keys(groups), childReaders: readers,
            ...(readers.includes(this.#d.device.identity.publicKey) ? { creator: this.#d.device.identity.publicKey } : {}),
            sourceKeys: snapshot.topics.$keys as unknown as KeysTopicState,
            ...(options.groupRecipients === undefined ? {} : { overrides: options.groupRecipients }),
          })
          topics.$keys = { ...keys, groups: Object.fromEntries(Object.entries(groups).map(([group, state]) => [group, { ...state, members: recipients[group] ?? [] }])) } as unknown as JsonValue
        }
        check(options.execution === undefined || options.execution === 'project' || options.execution === 'reset', 'FORK_EXECUTION_POLICY_INVALID')
        const copied = [...new Set([...selected, ...inheritedMetadata])].filter(topic => destinationBindings[topic] !== undefined && !options.removeTopics?.includes(topic))
        await kernel.commitExecutionState()
        const projectedExecution = await projectForkExecutionState(publication.cas, {
          source: kernel.executionState, sourceTopics: snapshot.topics, sourcePrivate: this.#d.genesis.privateLog,
          destinationTopics: topics, destinationPrivate: origin.privateLog, topics: copied,
          guardTopics: copied.filter(topic => snapshot.topics[topic] !== undefined && topics[topic] !== undefined && canonicalJson(snapshot.topics[topic]) === canonicalJson(topics[topic])),
          guards: options.execution ?? 'project',
        })
        const executionState: Record<string, string> = { ...projectedExecution, ...origin.executionState }
        const selectedNodes = await forkDataNodes(this.#d.cas, { ...topics, retainedKeyScopes: sealedKeyScopes }, [
          ...closure.roots, ...privateRoots, ...Object.values(executionState).map(parseCasRef), ...(options.resourceRoots ?? []).map(parseCasRef),
        ])
        const casNodes = origin.privateLog ? selectedNodes : selectedNodes.map(node => ({ ...node, partition: 'public' as const }))
        const maxTimestamp = kernel.exportMaterializedCache({ suffix: false }).frontierMaxTimestampMs
        const parentOrigin = this.#d.genesis.fork?.origins.at(-1)
        const originTimestamp = parentOrigin === undefined ? 0n : verifyForkOrigin(parentOrigin).core.authorTimestampMs
        const minimum = (originTimestamp > maxTimestamp ? originTimestamp : maxTimestamp) + 1n
        const timestamp = options.authorTimestampMs ?? (BigInt(Date.now()) > minimum ? BigInt(Date.now()) : minimum)
        check(timestamp >= minimum, 'FORK_ORIGIN_PRECEDES_SOURCE')
        const fork = await createForkGenesis({
          parent: this.#d.genesis, identity: this.#d.device.identity, initialTopics: topics, privateLog: origin.privateLog, limits: origin.limits,
          executionState,
          sourceStateRoot: snapshot.stateRoot, sourceHistoryDigest: snapshot.historyDigest, sourceCheckpoint,
          sealedKeyScopes, contentScopes: { ...((registry?.contentScopes ?? {}) as Readonly<Record<string, string>>), [this.#d.applicationId]: this.#d.logId },
          casNodes,
          mode, authorTimestampMs: timestamp,
          ...(options.removeTopics === undefined ? {} : { removeTopics: options.removeTopics }),
          ...(options.label === undefined ? {} : { label: options.label }),
          ...(options.epoch0Key === undefined ? {} : { epoch0Key: options.epoch0Key }),
        })
        // The returned origin owns its serialized bytes; source audit inputs have separate owners.
        await publication.finish()
        return fork
      } catch (error) { await publication.abort(); throw error }
    })
  }

  /** Relay original signatures into this log; encrypted transport uses this log's current keys. */
  async followOperations(operations: readonly Uint8Array[]): Promise<void> {
    check(operations.length <= 100_000, 'FORK_HISTORY_LIMIT')
    await this.#d.flushPending()
    const publicOps: Uint8Array[] = [], encryptedEnvelopes: Uint8Array[] = []
    for (const bytes of operations) {
      const signed = decodeSignedOperation(bytes)
      const { core, opId } = await verifySignedOperation(signed)
      if (core.visibility === 'public') { publicOps.push(bytes.slice()); continue }
      check(this.#d.genesis.privateLog && this.#d.isReader(this.#d.device.identity.publicKey), 'FORK_READER_REQUIRED')
      const group = core.encryptionContext!.group
      const epoch = this.#d.keyGroups.currentEpoch(group)
      const epochKey = this.#d.keyGroups.groupKey(group, epoch)
      check(epoch >= 0 && epochKey !== undefined, 'EPOCH_KEY_REQUIRED')
      encryptedEnvelopes.push(encodeEncryptedEnvelope(await this.#d.keyGroups.encryptOperationEnvelope({
        epochKey, epoch, group, opBytes: bytes, logIdBytes: core.logId, opIdBytes: opId, authorBytes: core.author,
      })))
    }
    await this.#d.mergeFacts({ publicOps, encryptedEnvelopes, casNodes: [], evidence: [], retentions: [] })
  }

  /** Install fresh keys and provision each group to its explicitly planned destination audience. */
  async initializeKeys(keys: Readonly<Record<string, Uint8Array>>, options: OpOptions = {}): Promise<readonly MaterializedOperation[]> {
    check(this.#d.genesis.fork !== undefined, 'FORK_REQUIRED')
    for (const [group, key] of Object.entries(keys)) await this.#d.installEpochKey(0, key, group)
    await this.#d.retryMaterialization()
    const results: MaterializedOperation[] = []
    for (const [group, key] of Object.entries(keys).sort(([a], [b]) => a.localeCompare(b))) {
      if ((this.#d.keyGroups.keysState().groups[group]?.currentEpoch ?? -1) >= 0) continue
      const planned = this.#d.keyGroups.keysState().groups[group]?.members ?? []
      const members = this.#d.keyGroups.memberKeys(planned.filter(publicKey => this.#d.isReader(publicKey)))
      const rotation = await this.#d.keyGroups.buildRotationUpdate(group, { newEpochKey: key, members })
      // Submission failures may follow a durable signed write, so retain the publication
      // until the operation acknowledgement establishes its durable owner.
      const op = await this.#d.submit({
        visibility: 'public', awaitMaterialized: true, updates: [rotation.update],
        ...opFields(options), ...(options.operationId === undefined ? {} : { operationId: `${options.operationId}:${group}` }),
      })
      const outcome = await op.materialized()
      await rotation.publication?.finish()
      results.push(outcome)
      check(outcome.outcome === 'accepted', `BRANCH_KEY_INITIALIZATION_FAILED:${outcome.rejectionCode ?? 'unknown'}`)
    }
    return results
  }

  /** Explicitly enable the standard cooperative registry and target policy on an existing log. */
  async enable(options: OpOptions = {}): Promise<ApplicationOperation> {
    await this.#d.flushPending()
    const config = assertValidReducersConfig(this.#d.topic('$reducers'))
    const admission = config.topics.$admission
    check(admission?.module === 'chronolog/admission' && ['attestedAdmission', 'openAdmission', 'multisigAdmission'].includes(admission.export ?? ''), 'FORK_CUSTOM_ADMISSION_REQUIRES_TARGET_HOOK')
    const state = this.#d.topic('$admission') as Readonly<Record<string, JsonValue>>
    const prior = state.logTargets !== null && typeof state.logTargets === 'object' && !Array.isArray(state.logTargets)
      ? state.logTargets as Readonly<Record<string, JsonValue>> : {}
    return this.#d.submit({
      visibility: 'public', awaitMaterialized: true, ...opFields(options),
      updates: [
        { topic: '$reducers', input: { imports: { 'chronolog/admission': STANDARD_MODULE_IMPORTS['chronolog/admission']!, 'chronolog/forks': STANDARD_MODULE_IMPORTS['chronolog/forks']! }, topics: { $forks: { module: 'chronolog/forks', export: 'registeredForks' } } } },
        { topic: '$admission', input: { action: 'setLogTargets', policy: { ...prior, sources: prior.sources ?? [], registryTopic: '$forks' } } },
      ],
    })
  }

  setLogTargets(policy: LogTargetPolicy, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.#d.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$admission', input: { action: 'setLogTargets', policy: policy as unknown as JsonValue } }] })
  }

  /** A verified child origin becomes a parent-community notice; this grants no merge permission. */
  register(input: { readonly genesisBytes: Uint8Array; readonly label?: string }, options: OpOptions = {}): Promise<ApplicationOperation> {
    const info = inspectFork(input.genesisBytes)
    check(info.parentLogId === this.#d.logId && info.originHash !== undefined, 'FORK_PARENT_MISMATCH')
    return this.#d.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$forks', input: {
      command: 'register', arguments: { logId: info.logId, parentLogId: info.parentLogId, originHash: info.originHash,
        ...(input.label === undefined ? {} : { label: input.label }),
      },
    } }] })
  }

  setStatus(input: { readonly logId: string; readonly action: 'include' | 'close' | 'select'; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.#d.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$forks', input: { command: input.action, arguments: { logId: input.logId, ...(input.opIds === undefined ? {} : { opIds: input.opIds }) } } }] })
  }

  /** Export immutable signed originals, in canonical order, without shipping unrelated history. */
  async exportOperations(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<readonly Uint8Array[]> {
    await this.#d.flushPending()
    check(this.#d.isReader(this.#d.device.identity.publicKey) && !this.#d.blindHostMode, 'FORK_READER_REQUIRED')
    const requested = options.opIds === undefined ? null : new Set(options.opIds)
    const out: Uint8Array[] = []
    for (const input of await this.#sourceHistory()) {
      const id = bytesToHex(input.opId)
      if (requested !== null && !requested.has(id)) continue
      if (await this.#d.opOutcome(id) !== 'accepted') continue
      if (bytesToHex(input.core.logId) !== this.#d.logId || input.core.importedFrom !== undefined) continue
      if (options.includeControl !== true) {
        if (input.core.updates.some(u => isControlTopic(u.topic))) continue
        if (input.core.historyInclusion !== undefined) {
          const included = await resolveHistoryInclusion(this.#d.cas, input.core.historyInclusion)
          if (included.leaves.some(entry => entry.core.updates.some(update => isControlTopic(update.topic)))) continue
        }
      }
      out.push(encodeSignedOperation(input.signed))
      requested?.delete(id)
    }
    check(requested === null || requested.size === 0, `FORK_OPERATION_NOT_EXPORTABLE:${[...(requested ?? [])].join(',')}`)
    return out
  }

  /** A selectively shareable history root with exactly its reachable CAS dependencies. */
  async exportHistory(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<{
    readonly historyRef: string; readonly opIds: readonly string[]; readonly casNodes: readonly SessionCasNode[];
  }> {
    const operations = await this.exportOperations(options)
    const entries = await Promise.all(operations.map(async bytes => {
      const signed = decodeSignedOperation(bytes)
      return { signed, ...await verifySignedOperation(signed) }
    }))
    const publication = await this.#d.cas.beginPublication()
    try {
      const historyRef = await putReplayHistory(publication.cas, entries, entries.some(entry => entry.core.visibility === 'encrypted') ? 'private' : 'public')
      const casNodes: SessionCasNode[] = []
      for (const hash of await this.#d.cas.reachable([parseCasRef(historyRef)])) {
        const publicBytes = await this.#d.cas.getRaw(hash, 'public')
        const bytes = publicBytes ?? await this.#d.cas.getRaw(hash, 'private')
        check(bytes !== null, `BRANCH_HISTORY_DEPENDENCY_MISSING:${hash}`)
        casNodes.push({ hash, bytes, partition: publicBytes === null ? 'private' : 'public' })
      }
      await publication.finish({ owners: inputOwnership(this.#d.logId, [historyRef]) })
      return { historyRef, opIds: entries.map(entry => bytesToHex(entry.opId)), casNodes }
    } catch (error) { await publication.abort(); throw error }
  }

  /** Apply one original operation now, preserving its proof and checking destination policy. */
  async cherryPick(bytes: Uint8Array, options: OpOptions = {}): Promise<ApplicationOperation> {
    const signed = decodeSignedOperation(bytes)
    const original = await verifySignedOperation(signed)
    check(original.core.importedFrom === undefined, 'FORK_NESTED_IMPORT_REQUIRES_ORIGINAL')
    await this.#d.flushPending()
    return this.#d.submit({
      ...opFields(options), operationId: options.operationId ?? `cherry-pick:${bytesToHex(original.opId)}`,
      visibility: original.core.visibility, updates: original.core.updates, importedFrom: signed, awaitMaterialized: true,
      assumptions: { checks: [
        { kind: 'topic_revision', topic: '$admission', lastOpId: await this.#d.topicLastOpId('$admission') },
        { kind: 'topic_revision', topic: '$forks', lastOpId: await this.#d.topicLastOpId('$forks') },
      ] },
    })
  }

  async #historySubmission(input: { readonly historyRef: string; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationSubmission> {
    await this.#d.flushPending()
    const inclusion = { historyRef: input.historyRef, ...(input.opIds === undefined ? {} : { opIds: [...new Set(input.opIds)].sort() }) }
    const resolved = await resolveHistoryInclusion(this.#d.cas, inclusion)
    check(resolved.leaves.length > 0, 'FORK_HISTORY_EMPTY')
    const visibility = resolved.leaves[0]!.core.visibility
    check(resolved.leaves.every(entry => entry.core.visibility === visibility), 'OPERATION_CROSS_PARTITION_FORBIDDEN')
    check(this.#d.genesis.privateLog || visibility === 'public', 'PUBLIC_LOG_PRIVATE_HISTORY_FORBIDDEN')
    const groups = new Set(resolved.leaves.flatMap(entry => entry.core.updates.map(update => this.#d.keyGroups.topicGroup(update.topic))))
    if (visibility === 'encrypted') check(groups.size === 1, 'OPERATION_CROSS_GROUP_FORBIDDEN')
    return {
      ...opFields(options), visibility, updates: [], historyInclusion: inclusion, awaitMaterialized: true,
      ...(visibility === 'encrypted' ? { keyGroup: [...groups][0]! } : {}),
      assumptions: { checks: [
        { kind: 'topic_revision', topic: '$admission', lastOpId: await this.#d.topicLastOpId('$admission') },
        { kind: 'topic_revision', topic: '$forks', lastOpId: await this.#d.topicLastOpId('$forks') },
      ] },
    }
  }

  async includeHistory(input: { readonly historyRef: string; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    const publication = await this.#d.cas.beginPublication([parseCasRef(input.historyRef)])
    let submitting = false
    try {
      const submission = await this.#historySubmission(input, options)
      submitting = true
      const operation = await this.#d.submit(submission)
      await publication.finish()
      return operation
    } catch (error) { if (!submitting) await publication.abort(); throw error }
  }

  async #prepareMerge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }) {
    check(input.operations.length <= 10_000, 'FORK_MERGE_LIMIT')
    const selected = input.opIds === undefined ? null : new Set(input.opIds)
    const unique = new Set<string>()
    const candidates = []
    for (const bytes of input.operations) {
      const signed = decodeSignedOperation(bytes)
      const verified = await verifySignedOperation(signed)
      const id = bytesToHex(verified.opId)
      if (selected !== null && !selected.has(id)) continue
      if (unique.has(id)) continue
      unique.add(id)
      candidates.push({ signed, ...verified, id })
    }
    check(selected === null || [...selected].every(id => unique.has(id)), 'FORK_SELECTION_MISSING')
    check(candidates.length > 0, 'FORK_HISTORY_EMPTY')
    candidates.sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
    const partition = candidates.some(entry => entry.core.visibility === 'encrypted') ? 'private' : 'public'
    const publication = await this.#d.cas.beginPublication()
    try {
      const historyRef = await putReplayHistory(publication.cas, candidates, partition)
      await publication.finish({ owners: inputOwnership(this.#d.logId, [historyRef]) })
      return { historyRef, candidates }
    } catch (error) { await publication.abort(); throw error }
  }

  /** Preview the exact atomic inclusion using the destination's real reducers and policy. */
  async previewMerge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<{
    readonly historyRef: string; readonly sourceOpIds: readonly string[]; readonly before: MaterializedRevision; readonly simulation: SimulationResult;
  }> {
    const { historyRef, candidates } = await this.#prepareMerge(input)
    const submission = await this.#historySubmission({ historyRef }, options)
    const before = this.#d.revision()
    return { historyRef, sourceOpIds: candidates.map(candidate => candidate.id), before, simulation: await this.#d.simulate(submission) }
  }

  /** Construct a shared history value and merge its selection in one atomic destination operation. */
  async merge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<readonly { readonly sourceOpId: string; readonly opId: string; readonly outcome: 'accepted' | 'rejected'; readonly rejectionCode: string | null }[]> {
    const { historyRef, candidates } = await this.#prepareMerge(input)
    const op = await this.includeHistory({ historyRef }, { ...options, operationId: options.operationId ?? `merge:${crypto.randomUUID()}` })
    const result = await op.materialized()
    return candidates.map(candidate => ({ sourceOpId: candidate.id, opId: op.id, outcome: result.outcome, rejectionCode: result.rejectionCode }))
  }
}
