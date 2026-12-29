import { describe, expect, it, vi } from 'vitest'
import {
  QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
  putWasiProcV3Descriptor,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { PeerFactLink, memoryFrameLanePair } from './log-peer-facts.js'
import { claimsIn } from '@chronolog/derivations'
import { claimsAbout } from './entries.fixture.js'

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['echo'], stdinRef: 'cas:sha256-' + put('first'), intentId: tx.opId, timeMs: tx.authorTimestampMs }, context: null });
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['echo'], stdinRef: stdin, intentId: tx.opId, timeMs: tx.authorTimestampMs }, context: null });
    if (out.rejected) return { ok: false, code: out.rejected };
    const text = out.stdout;
    return { ok: true, state: { count: (state?.count ?? 0) + 1, out, text } };
  },
  query(state) { return state; },
};
`

describe('bounded native Wasm commands as page-log reducers', () => {
  it('resolves reducer-created inputs, claims the real profile, and folds the same state on a cold claims-only peer', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()
    try {
      const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
      const descriptor = await putWasiProcV3Descriptor(cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
      })
      const module = await putPackageDag(cas, {
        name: 'test/wasi-reducer', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner' })
      // The sandbox is this thread's own, so the run is made here: it asks for helpers then, and goes on where there are none
      const helpers = vi.fn(async () => undefined)
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox, derive: { policy: { mode: 'execute' } }, processWorkers: helpers } })
      await writer.bootFromHost()
      expect((await writer.bindTopic({ topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      await writer.syncWithHost()
      const warmReader = async () => {
        const session = new LogSession({
          logId: genesis.logId, identity: createLogIdentity(), host, genesis,
          modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox,
            derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } } },
        })
        await session.bootFromHost()
        await session.fetchContent([descriptor.slice('cas:sha256-'.length)])
        return session
      }
      // A branching tree forces forwarding through readers with independent stores.
      // No new result or input has been uploaded to the service.
      const linked = await Promise.all(Array.from({ length: 20 }, warmReader))
      const reads = vi.spyOn(host, 'getContent')
      const uploads = vi.spyOn(host, 'putContent')
      const submissions = vi.spyOn(host, 'submitEntries')
      const violations: Error[] = []
      const forwarded: { readonly copies: readonly string[]; readonly folds: number }[] = []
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
          if (parent !== writer) forwarded.push({ copies: event.copies, folds: parent.costs().foldedFacts - before })
          send.push(event.domain, event.copies)
        })
        return { receive, stop: () => { unsubscribe(); controller.abort() } }
      })
      const written = await writer.authorCommand({ topic: 'process', command: 'run', input: { stdin: 'hello from inside the reducer' } })
      // Its two runs, and the build of their program
      expect(await writer.publishAttestations()).toBe(3)
      try {
        expect(written.provisionalOutcome?.status).toBe('accepted')
        // The write, and then what it came to
        await vi.waitFor(() => expect(links.every(link => link.receive.stats.factsReceived === 2)).toBe(true), { timeout: 5000 })
        expect(claimsIn(written.entry)).toEqual([])
        for (const session of linked) expect(claimsAbout(session, '/', written.factId)).toMatchObject(Array(2).fill({ kind: 'execution', runtime: 'wasi-proc-v3' }))
        expect(violations).toEqual([])
        expect(forwarded).toHaveLength(32)
        // The write goes on before anybody it came to folds it
        expect(forwarded.filter(({ copies }) => copies.includes(written.entry.copy)).map(({ folds }) => folds)).toEqual(Array(16).fill(0))
        const state = await writer.query('process', null)
        for (const session of linked) {
          expect(session.interruptedFolds.size).toBe(0)
          expect(await session.query('process', null)).toEqual(state)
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
      const expected = await writer.query('process', null)
      expect(expected).toMatchObject({ count: 1, text: 'echo\0hello from inside the reducer', out: { exitCode: 0 } })
      expect(helpers).toHaveBeenCalled()

      const coldCas = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity(), host, genesis,
        modules: { cas: coldCas, sandbox, derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } } },
      })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('process', null)).toEqual(expected)
    } finally { sandbox.dispose() }
  })
})
