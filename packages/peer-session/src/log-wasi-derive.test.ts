import { describe, expect, it, vi } from 'vitest'
import { bytesToHex, perfCounters } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  QuickJsSandbox, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
  putWasiProcessDescriptor,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { resultRoots } from './log-result-nodes.js'
import { PeerFactLink, memoryFrameLanePair } from './log-peer-facts.js'

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin: 'cas:sha256-' + put('first') }, params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (out.rejected) return { ok: false, code: out.rejected };
    const node = JSON.parse(get(out.stdoutRef));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { count: (state?.count ?? 0) + 1, out, text } };
  },
  query(state) { return state; },
};
`

describe('bounded native Wasm commands as page-log reducers', () => {
  it('resolves reducer-created inputs, signs the real profile, and folds the same state on a cold claims-only peer', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()
    try {
      const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
      const descriptor = await putWasiProcessDescriptor(cas, {
        format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
      })
      const module = await putPackageDag(cas, {
        name: 'test/wasi-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity({ accountId: 'owner' })
      const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }] })
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
      await writer.bootFromHost()
      expect((await writer.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      await writer.syncWithHost()
      const warmReader = async () => {
        const session = new LogSession({
          logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
          modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox,
            derive: { policy: { mode: 'claims-only', trustedSigners: new Set([bytesToHex(owner.publicKey)]), threshold: 1 } } },
        })
        await session.bootFromHost()
        await session.fetchContent([descriptor.slice('cas:sha256-'.length)])
        return session
      }
      // A branching tree forces forwarding through readers with independent stores.
      // No new result or input has been uploaded to the service.
      const linked = await Promise.all(Array.from({ length: 20 }, warmReader))
      const follower = await warmReader()
      const reads = vi.spyOn(host, 'getContent')
      const uploads = vi.spyOn(host, 'putContent')
      const submissions = vi.spyOn(host, 'submitEntries')
      const violations: Error[] = []
      const foldsBeforeForward: number[] = []
      const links = linked.map((session, i) => {
        const parent = i < 4 ? writer : linked[Math.floor(i / 4) - 1]!
        const [a, b] = memoryFrameLanePair()
        const controller = new AbortController()
        const options = { onViolation: (e: Error) => violations.push(e), peerMayRead: () => true, selfReads: () => true, initiator: false, signal: controller.signal }
        const send = new PeerFactLink({ ...options, session: parent, lane: a })
        const receive = new PeerFactLink({ ...options, session, lane: b })
        send.start()
        receive.start()
        const before = parent.costs().foldedFacts
        const unsubscribe = parent.onPeerFacts(event => {
          if (parent !== writer) foldsBeforeForward.push(parent.costs().foldedFacts - before)
          send.push(event.domain, event.factIds)
        })
        return { receive, stop: () => { unsubscribe(); controller.abort() } }
      })
      const intents: unknown[] = []
      const order: string[] = []
      const early: number[] = []
      writer.onOperationHint(() => order.push('hint'))
      writer.onPeerFacts(() => order.push('fact'))
      linked[0]!.onOperationHint(hint => {
        intents.push(hint)
        early.push(linked[0]!.peerItems('os').length)
      })
      const promotions = () => perfCounters()['session.live-fold.promoted'] ?? 0
      const beforeWrite = promotions()
      const written = await writer.authorCommand({ domain: 'os', topic: 'process', command: 'run', input: { stdin: 'hello from inside the reducer' }, attest: true })
      expect(promotions() - beforeWrite).toBe(1)
      try {
        expect(written.provisionalOutcome?.status).toBe('accepted')
        expect(extractClaimAssertions(written.fact)).toMatchObject(Array(2).fill({ kind: 'execution', runtime: 'wasi-proc-v2' }))
        await vi.waitFor(() => expect(links.every(link => link.receive.stats.factsReceived === 1)).toBe(true), { timeout: 5000 })
        expect(order.slice(0, 2)).toEqual(['hint', 'fact'])
        expect(intents).toMatchObject([{ source: 'peer', domain: 'os', commands: [
          { topic: 'process', command: 'run', input: { stdin: 'hello from inside the reducer' } },
        ] }])
        expect(early).toEqual([0])
        expect(intents[0]).not.toHaveProperty('signature')
        linked[0]!.receiveOperationHint({ domain: 'os', intentId: '0'.repeat(64),
          commands: [{ topic: 'process', command: 'run', input: null }], assumes: [{ topic: 'process', lastOpId: null }] })
        expect(intents).toHaveLength(1)
        expect(violations).toEqual([])
        expect(foldsBeforeForward).toEqual(Array(16).fill(0))
        const state = await writer.query('os', 'process', null)
        for (const session of linked) {
          expect(session.interruptedFolds.size).toBe(0)
          expect(await session.query('os', 'process', null)).toEqual(state)
        }
        expect(reads).not.toHaveBeenCalled()
        expect(uploads).not.toHaveBeenCalled()
        expect(submissions).not.toHaveBeenCalled()
      } finally {
        for (const link of links) link.stop()
        reads.mockRestore()
        uploads.mockRestore()
        submissions.mockRestore()
      }
      await writer.syncWithHost()
      const expected = await writer.query('os', 'process', null)
      expect(expected).toMatchObject({ count: 1, text: 'echo\0hello from inside the reducer', out: { exitCode: 0 } })

      const fetches = vi.spyOn(host, 'getContent')
      await follower.ingestPeerFacts('os', [written.fact])
      expect(await follower.query('os', 'process', null)).toEqual(expected)
      // One batch of claim evidence, then the stdout node the reducer actually reads.
      expect(fetches.mock.calls.length).toBeLessThanOrEqual(2)
      fetches.mockRestore()

      const coldCas = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity({ accountId: 'reader' }), host, domains: genesis.domains,
        modules: { cas: coldCas, sandbox, derive: { policy: { mode: 'claims-only', trustedSigners: new Set([bytesToHex(owner.publicKey)]), threshold: 1 } } },
      })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('os', 'process', null)).toEqual(expected)

      // Cold latecomer folding many claimed facts batches all shallow claim roots in one `{ links: false }` fetch
      // instead of issuing one serial HTTP getContent RTT per claimed fact.
      const claimRootHashes = new Set<string>()
      for (let i = 0; i < 10; i++) {
        const res = await writer.authorCommand({ domain: 'os', topic: 'process', command: 'run', input: { stdin: `batch-msg-${i}` }, attest: true })
        for (const h of resultRoots([res.fact])) claimRootHashes.add(h)
      }
      await writer.syncWithHost()
      const finalExpected = await writer.query('os', 'process', null)
      const coldLatecomerFetches = vi.spyOn(host, 'getContent')
      const latecomer = new LogSession({
        logId: genesis.logId, identity: createLogIdentity({ accountId: 'latecomer' }), host, domains: genesis.domains,
        modules: {
          cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
          sandbox,
          derive: { policy: { mode: 'claims-only', trustedSigners: new Set([bytesToHex(owner.publicKey)]), threshold: 1 } },
        },
      })
      await latecomer.bootFromHost()
      expect(latecomer.interruptedFolds.size).toBe(0)
      expect(await latecomer.query('os', 'process', null)).toEqual(finalExpected)
      const claimRootCalls = coldLatecomerFetches.mock.calls.filter(([, hashes, opts]) =>
        opts?.closure !== true && hashes.some(h => claimRootHashes.has(h)))
      expect(claimRootCalls).toHaveLength(1)
      expect(claimRootCalls[0]![1].length).toBeGreaterThanOrEqual(claimRootHashes.size)
      coldLatecomerFetches.mockRestore()
    } finally { sandbox.dispose() }
  })
})
