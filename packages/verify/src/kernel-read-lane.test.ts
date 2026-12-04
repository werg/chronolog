import { expect, it, vi } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { operationIdDigest, type OperationCore } from '@chronolog/protocol'
import { inProcessReducerHost, TopicKernel, type KernelOperationInput, type ReducerHost } from '@chronolog/materializer'
import { createLogGenesis, createSigningIdentity } from '@chronolog/peer-session'
import { deferred } from '../../peer-session/src/content-test-fixture.js'

const MODULE = `import { put, get } from 'chronolog:cas';
const read = state => state === null ? null : JSON.parse(get(state)).bytesHex;
export default {
  reduce(_state, tx) { return { ok: true, state: 'cas:sha256-' + put(String(tx.payload), []) }; },
  query: read,
  describe: read,
};`

it('query and multi-topic describe keep one collected-safe revision while consensus replay advances independently', async () => {
  const author = (await createSigningIdentity()).publicKey
  await fc.assert(fc.asyncProperty(fc.record({
    values: fc.uniqueArray(fc.integer({ min: 1, max: 1_000_000 }), { minLength: 4, maxLength: 8 }),
    queryFirst: fc.boolean(),
    collectBeforeCommit: fc.boolean(),
  }), async ({ values, queryFirst, collectBeforeCommit }) => {
    const count = Math.floor(values.length / 2)
    const names = Array.from({ length: count }, (_, i) => `value${i}`)
    const oldValues = values.slice(0, count), newValues = values.slice(count, count * 2)
    const reduceStarted = deferred<void>(), queryStarted = deferred<void>(), describeStarted = deferred<void>()
    const resumeReduce = deferred<void>(), resumeQuery = deferred<void>(), resumeDescribe = deferred<void>()
    let pauseReduce = false, pauseQuery = false, pauseDescribe = false
    const host: ReducerHost = {
      ...inProcessReducerHost,
      sandbox(options) {
        const inner = inProcessReducerHost.sandbox(options)
        return {
          get sqliteBuiltinId() { return inner.sqliteBuiltinId },
          get disposed() { return inner.disposed },
          dispose: () => { inner.dispose() },
          async invoke(input) {
            if (input.moduleSpecifier === 'app/read') {
              if (input.method === 'reduce' && pauseReduce) {
                pauseReduce = false; reduceStarted.resolve(); await resumeReduce.promise
              } else if (input.method === 'query' && pauseQuery) {
                pauseQuery = false; queryStarted.resolve(); await resumeQuery.promise
              } else if (input.method === 'describe' && pauseDescribe) {
                pauseDescribe = false; describeStarted.resolve(); await resumeDescribe.promise
              }
            }
            return inner.invoke(input)
          },
        }
      },
    }
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const created = await createLogGenesis({
      creator: { publicKey: author }, privateLog: false,
      imports: { 'app/read': MODULE },
      topics: Object.fromEntries(names.map(name => [name, { module: 'app/read', initialState: null }])),
    })
    await cas.putManyVerified(created.casNodes)
    const kernel = new TopicKernel({ genesis: created.genesisBytes, cas, reducerHost: host })
    const pending: Promise<unknown>[] = []
    const track = <T>(task: Promise<T>): Promise<T> => { pending.push(task); void task.catch(() => undefined); return task }
    const operation = (seq: number, inputs: readonly number[]): KernelOperationInput => {
      const core: OperationCore = {
        version: 1, logId: kernel.logId, author: hexToBytes(author), operationId: `step-${seq}`,
        authorTimestampMs: BigInt(seq), nonce: new Uint8Array(16).fill(seq), visibility: 'public',
        updates: names.map((topic, index) => ({ topic, input: inputs[index]! })),
      }
      return { opId: operationIdDigest(core), core }
    }
    const collect = async (): Promise<ContentAddressedStore> => {
      const collector = new ContentAddressedStore({ store })
      await collector.collectGarbage([])
      return collector
    }
    try {
      const first = operation(1, oldValues), second = operation(2, newValues)
      await kernel.materialize([first])
      expect(kernel.materializedOutcomes[0]?.outcome).toBe('accepted')
      const oldRoots = names.map(name => parseCasRef(kernel.topic(name) as string))
      pauseReduce = pauseQuery = pauseDescribe = true
      const replay = track(kernel.materialize([first, second]))
      await reduceStarted.promise
      const query = track(kernel.query(names[0]!))
      const description = track(kernel.describe())
      let readsStarted = false
      void Promise.all([queryStarted.promise, describeStarted.promise]).then(() => { readsStarted = true })
      // Neither read may queue behind the suspended consensus call. These gates also keep both
      // old reads alive while the later frontier replaces every old rollback snapshot.
      await vi.waitFor(() => expect(readsStarted).toBe(true), { timeout: 2_000 })
      if (collectBeforeCommit) await collect()
      resumeReduce.resolve()
      await replay
      expect(kernel.materializedOutcomes[1]?.outcome).toBe('accepted')
      expect(await kernel.restoreVerifiedFrontier(kernel.exportVerifiedFrontier())).toBe(true)
      const cold = await collect()
      for (const root of oldRoots) expect(await cold.get(root, 'public')).not.toBeNull()

      const expected = (values: readonly number[]) => Object.fromEntries(names.map((name, i) => [name, bytesToHex(utf8(String(values[i])))]))
      const checkDescription = async () => {
        const result = await description
        expect(Object.fromEntries(names.map(name => [name, result[name]]))).toEqual(expected(oldValues))
      }
      if (queryFirst) { resumeQuery.resolve(); expect(await query).toBe(expected(oldValues)[names[0]!]) }
      else { resumeDescribe.resolve(); await checkDescription() }
      const partlyReleased = await collect()
      for (const root of oldRoots) expect(await partlyReleased.get(root, 'public')).not.toBeNull()
      if (queryFirst) { resumeDescribe.resolve(); await checkDescription() }
      else { resumeQuery.resolve(); expect(await query).toBe(expected(oldValues)[names[0]!]) }

      await kernel.retentionSettled
      const released = await collect()
      for (const root of oldRoots) expect(await released.get(root, 'public')).toBeNull()
      expect(await kernel.query(names[0]!)).toBe(expected(newValues)[names[0]!])
      const current = await kernel.describe()
      expect(Object.fromEntries(names.map(name => [name, current[name]]))).toEqual(expected(newValues))
    } finally {
      resumeReduce.resolve(); resumeQuery.resolve(); resumeDescribe.resolve()
      await Promise.allSettled(pending)
      kernel.dispose()
      await kernel.retentionSettled
    }
  }), { numRuns: 8, examples: [[{ values: [1, 2, 3, 4], queryFirst: true, collectBeforeCommit: true }]] })
})

it('serializes competing read-view retention allocations without blocking the reducer lane',async()=>{
  const author=(await createSigningIdentity()).publicKey,store=new MemoryBytesStore(),cas=new ContentAddressedStore({store})
  const created=await createLogGenesis({creator:{publicKey:author},privateLog:false,imports:{'app/read':MODULE},topics:{value:{module:'app/read',initialState:null}}})
  await cas.putManyVerified(created.casNodes)
  const kernel=new TopicKernel({genesis:created.genesisBytes,cas})
  const core:OperationCore={version:1,logId:kernel.logId,author:hexToBytes(author),operationId:'first',authorTimestampMs:1n,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'value',input:7}]}
  await kernel.materialize([{core,opId:operationIdDigest(core)}])
  const captures=await Promise.allSettled(Array.from({length:48},()=>kernel.pinState(()=>kernel.topic('value'))))
  try{
    const failures=captures.filter(v=>v.status==='rejected')
    expect(failures).toEqual([])
    const root=parseCasRef(kernel.topic('value') as string)
    await new ContentAddressedStore({store}).collectGarbage([])
    expect(await cas.get(root,'public')).not.toBeNull()
    for(const result of captures)if(result.status==='fulfilled')expect(result.value.value).toBe('cas:sha256-'+root)
  }finally{
    for(const result of captures)if(result.status==='fulfilled')result.value.release()
    kernel.dispose();await kernel.retentionSettled
  }
})
