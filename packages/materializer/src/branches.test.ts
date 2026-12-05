import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  effectiveGenesisHash, generateSigningKeyPair, genesisLineage, genesisLogId, operationIdDigest,
  signBranchOrigin, signOperationCore, type SigningKeyPair, type JsonValue, type LogGenesis,
  type OperationCore, type SignedOperation, type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createPublicEvaluationStore, TopicKernel, type KernelOperationInput, type TopicKernelOptions } from './kernel.js'
import { CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { commitExecutionPartition } from './execution-state.js'

const hash = (value: number): Uint8Array => new Uint8Array(32).fill(value)
const SOURCE = hash(71)
const SOURCE_HEX = bytesToHex(SOURCE)
const kernels: TopicKernel[] = []
afterEach(() => { for (const kernel of kernels.splice(0)) kernel.dispose() })

function open(options: TopicKernelOptions): TopicKernel {
  const kernel = new TopicKernel(options)
  kernels.push(kernel)
  return kernel
}

function input(core: OperationCore): KernelOperationInput {
  return { core, opId: operationIdDigest(core) }
}

function operation(target: Uint8Array, author: Uint8Array, operationId: string, time: bigint, updates: readonly TopicUpdate[], extra: Partial<OperationCore> = {}): OperationCore {
  return {
    version: 1, logId: target, author, operationId, authorTimestampMs: time,
    nonce: new Uint8Array(16).fill(1), visibility: 'public', updates,
    ...(extra.visibility === 'encrypted' ? { encryptionContext: { group: 'default', epoch: 0 } } : {}), ...extra,
  }
}

function increment(target: Uint8Array, author: Uint8Array, id: string, time: bigint, delta: number, extra: Partial<OperationCore> = {}): KernelOperationInput {
  return input(operation(target, author, id, time, [{ topic: 'counter', input: { delta } }], extra))
}

async function fixture(options: { readonly logTargets?: JsonValue; readonly sealed?: boolean; readonly privateLog?: boolean } = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const counter = await cas.put(utf8(`
    export default {
      reduce(state, tx, ctx) {
        if (!ctx.can('writer')) return { ok: false, code: 'writer_required' };
        return {
          ok: true, state: { ...state, count: state.count + tx.payload.delta },
          events: [{ topic: 'changed', payload: { actor: tx.author, target: tx.logId, source: tx.importedFrom || null } }],
        };
      },
      onConflict(state) { return { ok: true, state: { ...state, conflicts: state.conflicts + 1 } }; },
      query(state) { return state; },
    };
  `), [], 'public')
  const owner = await generateSigningKeyPair()
  const writer = await generateSigningKeyPair()
  const member = (keys: SigningKeyPair, administrator: boolean) => ({
    publicKey: bytesToHex(keys.publicKeyBytes), reader: true, writer: true, administrator, publisher: administrator,
  })
  const genesis: LogGenesis = {
    version: 1, privateLog: options.privateLog ?? false, salt: new Uint8Array(16).fill(3),
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 262144, maxUpdatesPerOp: 32, maxFuel: 500000 },
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID } },
        imports: { ...std, '@test/counter': `cas:sha256-${counter}` },
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
          $branches: { module: 'chronolog/branches', export: 'registeredBranches' },
          $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
          counter: { module: '@test/counter' },
          $mounts: { module: '@test/counter' },
        },
      },
      $admission: {
        members: { [bytesToHex(owner.publicKeyBytes)]: member(owner, true), [bytesToHex(writer.publicKeyBytes)]: member(writer, false) },
        logTargets: options.logTargets ?? { sources: [], registryTopic: '$branches' },
      },
      $branches: { branches: {} },
      $seals: { reducers: {}, paths: options.sealed ? { counter: { count: 'frozen' } } : {} },
      counter: { count: 0, conflicts: 0 },
      $mounts: { count: 0, conflicts: 0 },
    },
  }
  const kernel = open({ genesis, cas })
  const manage = (id: string, time: bigint, payload: JsonValue) => {
    const { action, ...args } = payload as Readonly<Record<string, JsonValue>>
    return input(operation(kernel.logId, owner.publicKeyBytes, id, time, [{ topic: '$branches', input: { command: action!, arguments: args } }]))
  }
  const register = (time = 10n) => manage('register', time, { action: 'register', logId: SOURCE_HEX, parentLogId: kernel.logIdHex, originHash: bytesToHex(hash(72)), label: 'Experiment' })
  async function pick(source: SignedOperation, id: string, time: bigint, sourceCore: OperationCore): Promise<KernelOperationInput> {
    const core = operation(kernel.logId, owner.publicKeyBytes, id, time, sourceCore.updates, { visibility: sourceCore.visibility, importedFrom: source })
    return input(core)
  }
  return { cas, owner, writer, genesis, kernel, manage, register, pick }
}

function codes(kernel: TopicKernel): readonly (readonly [string, string | null])[] {
  return kernel.outcomes.map(o => [o.operationId, o.rejectionCode] as const)
}

async function branch(parent: LogGenesis, base: LogGenesis, signer: SigningKeyPair): Promise<LogGenesis> {
  const origin = await signBranchOrigin({
    version: 1, parentLogId: genesisLogId(parent), author: signer.publicKeyBytes,
    authorTimestampMs: 100n, nonce: new Uint8Array(16).fill(7),
    sourceHistoryRef: 'cas:sha256-' + '11'.repeat(32),
    sourceDerivation: { drvRef: 'cas:sha256-' + '12'.repeat(32), outputRef: 'cas:sha256-' + '13'.repeat(32), runtime: 'chronolog/replay/v1' },
    genesisHash: effectiveGenesisHash(base),
  }, signer.privateKey)
  return { ...base, branch: { rootLogId: genesisLineage(parent).rootLogId, origins: [...(parent.branch?.origins ?? []), origin] } }
}

describe('branch-aware kernel admission and replay', () => {
  it('keeps closed forks isolated, continues opted-in parent operations, and excludes already-copied history', async () => {
    const h = await fixture()
    const copied = increment(h.kernel.logId, h.writer.publicKeyBytes, 'copied', 50n, 5)
    const later = increment(h.kernel.logId, h.writer.publicKeyBytes, 'later', 200n, 7)
    const executionState = await commitExecutionPartition(h.cas, {}, 'public', { ops: { [bytesToHex(copied.opId)]: {} } })
    const base = { ...h.genesis, executionState, initialTopics: { ...h.genesis.initialTopics, counter: { count: 10, conflicts: 0 } } }
    const closed = open({ genesis: await branch(h.genesis, base, h.owner), cas: h.cas })
    const admission = h.genesis.initialTopics.$admission as Record<string, JsonValue>
    const continuingBase = { ...base, initialTopics: { ...base.initialTopics, $admission: { ...admission, logTargets: { sources: [{ logId: h.kernel.logIdHex, topics: ['counter'] }] } } } }
    const continuing = open({ genesis: await branch(h.genesis, continuingBase, h.owner), cas: h.cas })
    await closed.materialize([later, copied])
    await continuing.materialize([copied, later])
    expect(closed.topic('counter')).toEqual({ count: 10, conflicts: 0 })
    expect(codes(closed)).toEqual([['later', 'log_target_denied']])
    expect(continuing.topic('counter')).toEqual({ count: 17, conflicts: 0 })
    expect(codes(continuing)).toEqual([['later', null]])
    expect(continuing.logIdHex).not.toBe(closed.logIdHex)
  })

  it('guards admission-only operations and still enforces roles after a source is admitted', async () => {
    const h = await fixture({ logTargets: { sources: [{ logId: SOURCE_HEX }] } })
    const stranger = await generateSigningKeyPair()
    const foreignPolicy = input(operation(SOURCE, h.owner.publicKeyBytes, 'foreign-policy', 10n, [{ topic: '$admission', input: { action: 'setLogTargets', policy: { sources: [{ logId: SOURCE_HEX, topics: ['$admission'] }] } } }]))
    const deniedAuthor = increment(SOURCE, stranger.publicKeyBytes, 'stranger', 20n, 5)
    const localRepair = input(operation(h.kernel.logId, h.owner.publicKeyBytes, 'local-policy', 30n, [{ topic: '$admission', input: { action: 'setLogTargets', policy: { sources: [] } } }]))
    await h.kernel.materialize([localRepair, deniedAuthor, foreignPolicy])
    expect(codes(h.kernel)).toEqual([['foreign-policy', 'log_target_denied'], ['stranger', 'writer_required'], ['local-policy', null]])
    expect(h.kernel.topic('counter')).toEqual({ count: 0, conflicts: 0 })
  })

  it('runs unrepresented parent facts against the fork state and rewritten reducer even before the origin timestamp', async () => {
    const h = await fixture()
    const policy = h.genesis.initialTopics.$admission as Record<string, JsonValue>
    const reducers = h.genesis.initialTopics.$reducers as Record<string, JsonValue>
    const imports = reducers.imports as Record<string, JsonValue>
    const filter = await h.cas.put(utf8(`export default {
      reduce(state, tx) {
        if (tx.payload.delta > 3) return {ok:false,code:'fork_filter'};
        return {ok:true,state:{...state,count:state.count + tx.payload.delta * 10}};
      }
    };`), [], 'public')
    const base: LogGenesis = { ...h.genesis, initialTopics: {
      ...h.genesis.initialTopics, counter: { count: 100, conflicts: 0 },
      $reducers: { ...reducers, imports: { ...imports, '@test/counter': `cas:sha256-${filter}` } },
      $admission: { ...policy, logTargets: { sources: [{ logId: h.kernel.logIdHex, topics: ['counter'] }] } },
    } }
    const child = open({ genesis: await branch(h.genesis, base, h.owner), cas: h.cas })
    const early = increment(h.kernel.logId, h.writer.publicKeyBytes, 'early', 1n, 2)
    const filtered = increment(h.kernel.logId, h.writer.publicKeyBytes, 'filtered', 2n, 4)
    await child.materialize([filtered, early])
    expect(child.topic('counter')).toEqual({ count: 120, conflicts: 0 })
    expect(codes(child)).toEqual([['early', null], ['filtered', 'fork_filter']])
    expect(child.revision('local').orderLength).toBe(2)
  })

  it('applies reviewed cherry-picks at review time, preserves provenance, and prevents repeat imports', async () => {
    const h = await fixture()
    const sourceCore = increment(SOURCE, h.writer.publicKeyBytes, 'source-change', 1n, 7).core
    const signed = await signOperationCore(sourceCore, h.writer.privateKey)
    const original = input(sourceCore)
    const select = h.manage('select', 20n, { action: 'select', logId: SOURCE_HEX, opIds: [bytesToHex(original.opId)] })
    const pick = await h.pick(signed, 'pick', 30n, sourceCore)
    const duplicate = await h.pick(signed, 'pick-again', 40n, sourceCore)
    await h.kernel.materialize([duplicate, pick, select, h.register(), original])
    expect(codes(h.kernel)).toEqual([['source-change', 'log_target_denied'], ['register', null], ['select', null], ['pick', null], ['pick-again', 'branch:already_imported']])
    expect(h.kernel.topic('counter')).toEqual({ count: 7, conflicts: 0 })
    const event = h.kernel.outcomes.find(o => o.operationId === 'pick')!.events[0]!
    expect(event.payload).toMatchObject({
      actor: bytesToHex(h.owner.publicKeyBytes), target: h.kernel.logIdHex,
      source: { author: bytesToHex(h.writer.publicKeyBytes), logId: SOURCE_HEX, opId: bytesToHex(original.opId), authorTimestampMs: 1 },
    })
  })

  it('uses registration status in canonical order, independent of arrival order, and rejects stale selections', async () => {
    const h = await fixture()
    const sourceCore = increment(SOURCE, h.writer.publicKeyBytes, 'old-source', 1n, 10).core
    const signed = await signOperationCore(sourceCore, h.writer.privateKey)
    const selectedId = bytesToHex(operationIdDigest(sourceCore))
    const entries = [
      h.register(), h.manage('select', 20n, { action: 'select', logId: SOURCE_HEX, opIds: [selectedId] }),
      await h.pick(signed, 'reviewed', 30n, sourceCore),
      h.manage('include', 40n, { action: 'include', logId: SOURCE_HEX }),
      increment(SOURCE, h.writer.publicKeyBytes, 'live', 50n, 3),
      h.manage('close', 60n, { action: 'close', logId: SOURCE_HEX }),
      increment(SOURCE, h.writer.publicKeyBytes, 'after-close', 70n, 100),
      h.manage('stale-select', 80n, { action: 'select', logId: SOURCE_HEX, opIds: [bytesToHex(hash(4))] }),
    ]
    const lateSource = increment(SOURCE, h.writer.publicKeyBytes, 'later-source', 55n, 200).core
    const lateSigned = await signOperationCore(lateSource, h.writer.privateKey)
    entries.push(await h.pick(lateSigned, 'stale-import', 90n, lateSource))
    await h.kernel.materialize(entries)
    const permuted = open({ genesis: h.genesis, cas: h.cas, snapshotInterval: 2 })
    const arrived: KernelOperationInput[] = []
    for (const entry of [...entries].reverse()) {
      arrived.push(entry)
      await permuted.materialize(arrived)
    }
    expect(permuted.snapshot().stateRoot).toBe(h.kernel.snapshot().stateRoot)
    expect(permuted.historyDigest).toBe(h.kernel.historyDigest)
    expect(codes(permuted)).toEqual(codes(h.kernel))
    expect(h.kernel.topic('counter')).toEqual({ count: 13, conflicts: 0 })
    expect(codes(h.kernel)).toContainEqual(['after-close', 'log_target_denied'])
    expect(codes(h.kernel)).toContainEqual(['stale-select', 'branch_closed'])
    expect(codes(h.kernel)).toContainEqual(['stale-import', 'log_target_denied'])
  })

  it('scopes operation ids by signed source log and restores foreign-operation caches exactly', async () => {
    const secondSource = bytesToHex(hash(73))
    const h = await fixture({ logTargets: { sources: [{ logId: SOURCE_HEX }, { logId: secondSource }] } })
    const entries = [
      increment(h.kernel.logId, h.writer.publicKeyBytes, 'same-id', 10n, 1),
      increment(SOURCE, h.writer.publicKeyBytes, 'same-id', 20n, 2),
      increment(hash(73), h.writer.publicKeyBytes, 'same-id', 30n, 4),
    ]
    await h.kernel.materialize(entries)
    expect(h.kernel.topic('counter')).toEqual({ count: 7, conflicts: 0 })
    const restored = open({ genesis: h.genesis, cas: h.cas })
    expect(await restored.restoreMaterializedCache(h.kernel.exportMaterializedCache(), [...entries].reverse())).toBe(true)
    const duplicateSourceId = increment(SOURCE, h.writer.publicKeyBytes, 'same-id', 40n, 100)
    const signed = await signOperationCore(entries[1]!.core, h.writer.privateKey)
    const duplicateImport = await h.pick(signed, 'import-already-direct', 50n, entries[1]!.core)
    const all = [...entries, duplicateSourceId, duplicateImport]
    await restored.materialize(all)
    const cold = open({ genesis: h.genesis, cas: h.cas })
    await cold.materialize([...all].reverse())
    expect(restored.snapshot().stateRoot).toBe(cold.snapshot().stateRoot)
    expect(restored.historyDigest).toBe(cold.historyDigest)
    expect(codes(restored)).toContainEqual(['same-id', 'operation_conflict'])
    expect(codes(restored)).toContainEqual(['import-already-direct', 'branch:already_imported'])
    expect(restored.topic('counter')).toEqual({ count: 7, conflicts: 0 })
  })

  it('enforces destination seals on imports while allowing a branch origin to rewrite its own seals', async () => {
    const h = await fixture({ sealed: true, logTargets: { sources: [{ logId: SOURCE_HEX }] } })
    const sourceCore = increment(SOURCE, h.writer.publicKeyBytes, 'source', 1n, 9).core
    const signed = await signOperationCore(sourceCore, h.writer.privateKey)
    const pick = await h.pick(signed, 'sealed-pick', 10n, sourceCore)
    await h.kernel.materialize([pick])
    expect(codes(h.kernel)).toEqual([['sealed-pick', 'seal:path_frozen']])
    const base = { ...h.genesis, initialTopics: { ...h.genesis.initialTopics, $seals: { reducers: {}, paths: {} }, counter: { count: 50, conflicts: 0 } } }
    const child = open({ genesis: await branch(h.genesis, base, h.owner), cas: h.cas })
    await child.materialize([increment(child.logId, h.writer.publicKeyBytes, 'child-edit', 20n, 2)])
    expect(child.topic('counter')).toEqual({ count: 52, conflicts: 0 })
    expect(h.kernel.topic('counter')).toEqual({ count: 0, conflicts: 0 })
  })

  it('does not share target-dependent public evaluation results across different log identities', async () => {
    const h = await fixture({ privateLog: true })
    const shared = createPublicEvaluationStore()
    const first = open({ genesis: h.genesis, cas: h.cas, publicEvaluations: shared })
    const second = open({ genesis: { ...h.genesis, salt: new Uint8Array(16).fill(9) }, cas: h.cas, publicEvaluations: shared })
    const entry = input(operation(first.logId, h.owner.publicKeyBytes, 'control', 10n, [{ topic: '$mounts', input: { delta: 1 } }]))
    await first.materialize([entry])
    await second.materialize([entry])
    expect(first.topic('$mounts')).toEqual({ count: 1, conflicts: 0 })
    expect(second.topic('$mounts')).toEqual({ count: 0, conflicts: 0 })
    expect(codes(second)).toEqual([['control', 'log_target_denied']])
  })

  it('keeps blind-host control roots equal when foreign control operations are explicitly admitted', async () => {
    const h = await fixture({ privateLog: true, logTargets: { sources: [{ logId: SOURCE_HEX, topics: ['$mounts'] }] } })
    const blind = open({ genesis: h.genesis, cas: h.cas, blindHostMode: true })
    const control = input(operation(SOURCE, h.owner.publicKeyBytes, 'same-id', 10n, [{ topic: '$mounts', input: { delta: 3 } }]))
    const data = increment(h.kernel.logId, h.writer.publicKeyBytes, 'same-id', 15n, 8, { visibility: 'encrypted' })
    const rejectedControl = input(operation(SOURCE, h.owner.publicKeyBytes, 'foreign-admission', 20n, [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'none' } }]))
    await h.kernel.materialize([data, rejectedControl, control])
    await blind.materialize([rejectedControl, data, control])
    expect(h.kernel.partitionRoots().public).toEqual(blind.partitionRoots().public)
    expect(h.kernel.topic('$mounts')).toEqual({ count: 3, conflicts: 0 })
    expect(h.kernel.topic('counter')).toEqual({ count: 8, conflicts: 0 })
    expect(blind.topic('counter')).toBeNull()
  })
})
