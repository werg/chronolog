import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, applicationEffectId, commandRequestKey, operationRequestIdentity, operationRequestIntent, decodeOperationCore, encodeOperationCore, generateSigningKeyPair, operationIdDigest, signOperationCore, verifySignedOperation, type SigningKeyPair, type LogGenesis, type OperationCore, type SignedOperation, type TopicUpdate } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { TopicKernel } from './kernel.js'
import { putReplayHistory, readReplayHistory, resolveHistoryInclusion } from './history.js'
import { seedStandardModules } from './std-modules.js'

const SOURCE = new Uint8Array(32).fill(61)
const SOURCE_ID = bytesToHex(SOURCE)
const kernels: TopicKernel[] = []
afterEach(() => { for (const kernel of kernels.splice(0)) kernel.dispose() })

async function fixture(privateLog = false, scoped = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const counter = await cas.put(utf8(`export default {
    reduce(state, tx, ctx) {
      if (!ctx.can('writer')) return {ok:false,code:'writer_required'};
      if (tx.payload.fail) return {ok:false,code:'deliberate_failure'};
      return {ok:true,state:{values:[...state.values,tx.payload.value]},events:[{topic:'added',slot:'entry',payload:{source:tx.importedFrom||null,actor:tx.author,time:tx.authorTimestampMs,request:tx.request,requestKey:tx.requestKey,intent:tx.intent,effectId:ctx.effectId('entry')}}]};
    }
  };`), [], 'public')
  const [owner, other, writer] = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair(), generateSigningKeyPair()])
  const member = (key: SigningKeyPair, administrator: boolean) => ({ publicKey: bytesToHex(key.publicKeyBytes), reader: true, writer: true, administrator, publisher: administrator })
  const genesis: LogGenesis = {
    version: 1, privateLog, salt: new Uint8Array(16).fill(6),
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 64, maxFuel: 1_000_000 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { ...imports, counter: casRef(counter) }, topics: {
        $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
        $forks: { module: 'chronolog/forks', export: 'registeredForks' },
        $seals: { module: 'chronolog/seals', export: 'monotonicSeals' }, counter: { module: 'counter' },
        ...(scoped ? { other: { module: 'counter' } } : {}),
      } },
      $admission: { members: { [bytesToHex(owner.publicKeyBytes)]: member(owner, true), [bytesToHex(other.publicKeyBytes)]: member(other, true), [bytesToHex(writer.publicKeyBytes)]: member(writer, false) },
        logTargets: { sources: [{ logId: SOURCE_ID, topics: ['counter', '$admission', '$seals', ...(scoped ? ['other'] : [])], importsOnly: true }] },
        // Two disjoint settled topic scopes: `counter` and `other`
        ...(scoped ? { consensusPartitions: Object.fromEntries(['counter', 'other'].map(topic => [topic, {
          format: 'chronolog-consensus-contract/v1', epoch: 0, partition: { kind: 'topics', topics: [topic] },
          verifier: { module: casRef(counter), export: 'verify' }, config: {},
        }])) } : {}) },
      $forks: { forks: {} }, $seals: { reducers: {}, paths: {} },
      ...(privateLog ? { $keys: { groups: { default: { policy: { maxOpsPerEpoch: 1 } } } } } : {}),
      counter: { values: [] },
      ...(scoped ? { other: { values: [] } } : {}),
    },
  }
  const open = (target = cas) => {
    const kernel = new TopicKernel({ genesis, cas: target })
    kernels.push(kernel)
    return kernel
  }
  const kernel = open()
  async function signed(options: { readonly id: string; readonly time: bigint; readonly updates?: readonly TopicUpdate[]; readonly historyRef?: string; readonly opIds?: readonly string[]; readonly key?: SigningKeyPair; readonly target?: Uint8Array; readonly context?: { readonly group: string; readonly epoch: number } }) {
    const key = options.key ?? owner
    const core: OperationCore = {
      version: 1, logId: options.target ?? SOURCE, author: key.publicKeyBytes, authorTimestampMs: options.time,
      operationId: options.id, nonce: new Uint8Array(16).fill(4), visibility: privateLog ? 'encrypted' : 'public',
      ...(privateLog ? { encryptionContext: options.context ?? { group: 'default', epoch: 0 } } : {}),
      updates: options.updates ?? [],
      ...(options.historyRef === undefined ? {} : { historyInclusion: { historyRef: options.historyRef, ...(options.opIds === undefined ? {} : { opIds: options.opIds }) } }),
    }
    const operation = await signOperationCore(core, key.privateKey)
    const opId = operationIdDigest(operation.coreBytes)
    return { signed: operation, core, opId, ...(core.encryptionContext === undefined ? {} : { ...core.encryptionContext }) }
  }
  const change = (id: string, time: bigint, value: string, extra: Omit<Parameters<typeof signed>[0], 'id' | 'time' | 'updates'> = {}) =>
    signed({ id, time, updates: [{ topic: 'counter', input: { value } }], ...extra })
  const history = (entries: readonly { readonly signed: SignedOperation }[]) => putReplayHistory(cas, entries, privateLog ? 'private' : 'public')
  const include = (id: string, time: bigint, historyRef: string, extra: Partial<Parameters<typeof signed>[0]> = {}) =>
    signed({ id, time, historyRef, target: kernel.logId, ...extra })
  return { cas, genesis, kernel, open, owner, other, writer, signed, change, history, include }
}

const values = (kernel: TopicKernel): readonly string[] => (kernel.topic('counter') as { values: string[] }).values

describe('atomic history inclusion', () => {
  it('runs source relative order at the destination position, preserving original attribution', async () => {
    const h = await fixture()
    const a = await h.change('a', 2n, 'A'), b = await h.change('b', 1n, 'B')
    const ref = await h.history([a, b])
    expect((await readReplayHistory(h.cas, ref)).map(e => e.core.operationId)).toEqual(['b', 'a'])
    const local = await h.change('local', 10n, 'local', { target: h.kernel.logId })
    const inclusion = await h.include('include', 20n, ref, { key: h.writer })
    await h.kernel.materialize([inclusion, local])
    expect(values(h.kernel)).toEqual(['local', 'B', 'A'])
    expect(h.kernel.outcomes.map(o => o.outcome)).toEqual(['accepted', 'accepted'])
    expect(h.kernel.outcomes[1]!.events.map(e => e.eventOrdinal)).toEqual([0, 1])
    expect(h.kernel.outcomes[1]!.events[0]!.payload).toMatchObject({ actor: bytesToHex(h.writer.publicKeyBytes), time: 20, source: { opId: bytesToHex(b.opId), author: bytesToHex(h.owner.publicKeyBytes), authorTimestampMs: 1, logId: SOURCE_ID } })
    expect(decodeOperationCore(inclusion.signed.coreBytes).historyInclusion).toEqual({ historyRef: ref })
    expect(await verifySignedOperation(inclusion.signed)).toMatchObject({ opId: inclusion.opId })
  })

  it('preserves the authored request through nested mapping and nonce retries without duplicating imported effects', async () => {
    const h = await fixture()
    const source = await h.change('source', 1n, 'A')
    const nested = await h.signed({ id: 'nested', time: 2n, historyRef: await h.history([source]) })
    const inclusion = await h.include('deliver', 10n, await h.history([nested]), { key: h.writer })
    const request = operationRequestIdentity(inclusion.core)
    const expectedEffect = applicationEffectId(request, 'import/' + commandRequestKey(operationRequestIdentity(source.core)) + '/entry')
    const original = await h.kernel.materialize([inclusion])
    expect(original.outcomes[0]?.outcome).toBe('accepted')
    expect(original.outcomes[0]?.events[0]).toMatchObject({
      id: expectedEffect,
      payload: { request, requestKey: commandRequestKey(request), intent: operationRequestIntent(inclusion.core),
        effectId: expectedEffect, source: { opId: bytesToHex(source.opId) } },
    })
    const retryCore: OperationCore = { ...inclusion.core, nonce: new Uint8Array(16).fill(7) }
    const retrySigned = await signOperationCore(retryCore, h.writer.privateKey)
    const retry = { core: retryCore, signed: retrySigned, opId: operationIdDigest(retrySigned.coreBytes) }
    expect(bytesToHex(retry.opId)).not.toBe(bytesToHex(inclusion.opId))
    const retried = await h.kernel.materialize([retry, inclusion])
    expect(values(h.kernel)).toEqual(['A'])
    expect(retried.outcomes.map(outcome => outcome.outcome)).toEqual(['accepted', 'accepted'])
    expect(retried.outcomes.filter(outcome => outcome.retryOf !== undefined)).toHaveLength(1)
    expect(retried.outcomes.flatMap(outcome => outcome.events).map(event => event.id)).toEqual([expectedEffect])
    expect(h.kernel.sourceConsumed(bytesToHex(source.opId))).toBe(true)
    expect(h.kernel.sourceConsumed(bytesToHex(nested.opId))).toBe(true)

    const changedCore: OperationCore = { ...inclusion.core, authorTimestampMs: 20n }
    const changedSigned = await signOperationCore(changedCore, h.writer.privateKey)
    const changed = { core: changedCore, signed: changedSigned, opId: operationIdDigest(changedSigned.coreBytes) }
    const conflicting = await h.kernel.materialize([changed, retry, inclusion])
    expect(conflicting.outcomes.at(-1)).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation_conflict', events: [] })
    expect(values(h.kernel)).toEqual(['A'])
  })

  it('links typed public attachments into the history CAS graph', async () => {
    const h = await fixture()
    const attachment = await h.cas.put(utf8('public attachment'), [], 'public')
    const source = await h.signed({ id: 'attachment', time: 1n, updates: [{ topic: 'counter', input: { profile: 'chronolog-blob-v2', hash: attachment, bytes: 17, mediaType: 'text/plain' } }] })
    const ref = await h.history([source])
    const graph = await h.cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' })
    expect(graph.some(node => node.hash === attachment)).toBe(true)
    expect((await readReplayHistory(h.cas, ref))[0]!.signed).toEqual(source.signed)
  })

  it('rolls back every topic, event and source receipt when a later source operation rejects', async () => {
    const h = await fixture()
    const a = await h.change('a', 1n, 'A')
    const bad = await h.signed({ id: 'bad', time: 2n, updates: [{ topic: 'counter', input: { fail: true } }] })
    const rejected = await h.include('bad-batch', 10n, await h.history([a, bad]))
    const retry = await h.include('one', 20n, await h.history([a]))
    await h.kernel.materialize([retry, rejected])
    expect(h.kernel.outcomes.map(o => [o.outcome, o.rejectionCode, o.events.length])).toEqual([['rejected', 'deliberate_failure', 0], ['accepted', null, 1]])
    expect(values(h.kernel)).toEqual(['A'])
    expect(h.kernel.sourceConsumed(bytesToHex(a.opId))).toBe(true)
    expect(h.kernel.sourceConsumed(bytesToHex(bad.opId))).toBe(false)
  })

  it('fixes permission at the inclusion boundary while included membership and seals evolve', async () => {
    const h = await fixture()
    const remove = await h.signed({ id: 'remove', time: 1n, updates: [{ topic: '$admission', input: { action: 'removeMember', publicKey: bytesToHex(h.owner.publicKeyBytes) } }] })
    const a = await h.change('a', 2n, 'A')
    const inclusion = await h.include('remove-and-write', 10n, await h.history([remove, a]))
    const later = await h.change('later', 20n, 'forbidden', { target: h.kernel.logId })
    await h.kernel.materialize([later, inclusion])
    expect(h.kernel.outcomes.map(o => o.outcome)).toEqual(['accepted', 'rejected'])
    expect(values(h.kernel)).toEqual(['A'])
    expect((h.kernel.topic('$admission') as { members: Record<string, unknown> }).members[bytesToHex(h.owner.publicKeyBytes)]).toBeUndefined()
  })

  it('expands nested histories and selectively imports source facts only once across cache restoration', async () => {
    const h = await fixture()
    const local = await h.change('local', 1n, 'local', { target: h.kernel.logId })
    const a = await h.change('a', 100n, 'A')
    const nested = await h.signed({ id: 'nested', time: 2n, historyRef: await h.history([local, a]) })
    const whole = await h.history([nested, a])
    expect((await resolveHistoryInclusion(h.cas, { historyRef: whole })).leaves.map(e => e.core.operationId)).toEqual(['local', 'a', 'a'])
    const inclusion = await h.include('include', 10n, whole)
    await h.kernel.materialize([inclusion, local])
    expect(values(h.kernel)).toEqual(['local', 'A'])
    const restored = h.open()
    expect(await restored.restoreVerifiedFrontier(h.kernel.exportVerifiedFrontier())).toBe(true)
    const again = await h.include('again', 20n, whole)
    await restored.materialize([again, a])
    expect(values(restored)).toEqual(['local', 'A'])
    expect(restored.outcomes.map(o => [o.operationId, o.outcome])).toEqual([['again', 'accepted']])
    expect(restored.sourceConsumed(bytesToHex(nested.opId))).toBe(true)
  })

  it('suspends before an unavailable nested value and resumes atomically once its CAS arrives', async () => {
    const h = await fixture()
    const a = await h.change('a', 1n, 'A')
    const nestedRef = await h.history([a])
    const container = await h.signed({ id: 'nested', time: 2n, historyRef: nestedRef })
    const ref = await h.history([container])
    const partial = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const hash of h.cas.listKnownHashes('public')) {
      if (hash !== parseCasRef(nestedRef)) await partial.putRaw(hash, (await h.cas.getRaw(hash, 'public'))!, 'public')
    }
    const kernel = h.open(partial)
    const before = await h.change('before', 5n, 'before', { target: kernel.logId })
    const inclusion = await h.include('include', 10n, ref)
    const after = await h.change('after', 20n, 'after', { target: kernel.logId })
    const first = await kernel.materialize([after, inclusion, before])
    expect(first.pendingDependencies).toEqual([`cas/${parseCasRef(nestedRef)}`])
    expect(values(kernel)).toEqual(['before'])
    expect(kernel.gcRoots().has(parseCasRef(ref))).toBe(true)
    await partial.putRaw(parseCasRef(nestedRef), (await h.cas.getRaw(parseCasRef(nestedRef), 'public'))!, 'public')
    await kernel.materialize([before, inclusion, after])
    expect(values(kernel)).toEqual(['before', 'A', 'after'])
  })

  it('uses the outer signed partition and one epoch budget charge for an encrypted inclusion', async () => {
    const h = await fixture(true)
    const a = await h.change('a', 1n, 'A'), b = await h.change('b', 2n, 'B')
    const ref = await h.history([a, b])
    const inclusion = await h.include('include', 10n, ref)
    const later = await h.change('later', 20n, 'forbidden', { target: h.kernel.logId })
    await h.kernel.materialize([{ ...inclusion, epoch: 99 }, later])
    expect(values(h.kernel)).toEqual(['A', 'B'])
    expect(h.kernel.outcomes[1]!.rejectionCode).toBe('epoch_op_budget_exhausted')
    const otherGroup = await h.include('wrong-group', 30n, ref, { context: { group: 'ab'.repeat(32), epoch: 0 } })
    const isolated = h.open()
    await isolated.materialize([otherGroup])
    expect(isolated.outcomes[0]!.rejectionCode).toBe('group:mismatch')
    expect(values(isolated)).toEqual([])
  })

  it('keeps one inclusion inside one settled topic scope, as one operation would be', async () => {
    const h = await fixture(false, true)
    const a = await h.change('a', 1n, 'A')
    const b = await h.signed({ id: 'b', time: 2n, updates: [{ topic: 'other', input: { value: 'B' } }] })
    const both = await h.include('both', 10n, await h.history([a, b]))
    const one = await h.include('one', 11n, await h.history([a]))
    await h.kernel.materialize([both, one])
    expect(h.kernel.outcomes.map(o => [o.outcome, o.rejectionCode ?? null])).toEqual([['rejected', 'settlement:cross_partition_write'], ['accepted', null]])
    expect(values(h.kernel)).toEqual(['A'])
    expect((h.kernel.topic('other') as { values: string[] }).values).toEqual([])
  })

  it('rejects missing selections and malformed operation forms before effects', async () => {
    const h = await fixture()
    const a = await h.change('a', 1n, 'A')
    const ref = await h.history([a])
    const missing = await h.include('missing', 10n, ref, { opIds: ['cd'.repeat(32)] })
    await h.kernel.materialize([missing])
    expect(h.kernel.outcomes[0]!.rejectionCode).toBe('history:selection_missing')
    const core = (await h.include('shape', 20n, ref)).core
    expect(() => encodeOperationCore({ ...core, updates: [{ topic: 'counter', input: null }] })).toThrow()
    expect(() => encodeOperationCore({ ...core, importedFrom: a.signed })).toThrow()
    expect(() => encodeOperationCore({ ...core, historyInclusion: { historyRef: ref, opIds: [] } })).toThrow()
    expect(() => encodeOperationCore({ ...core, historyInclusion: { historyRef: ref, opIds: ['ff'.repeat(32), '00'.repeat(32)] } })).toThrow()
  })
})
