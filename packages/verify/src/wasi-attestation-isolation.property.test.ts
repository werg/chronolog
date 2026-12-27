import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { QuickJsSandbox, putWasiProcV3Descriptor, type ReducerInvocationInput } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession } from '../../peer-session/src/log-session.js'
import { claimsAbout } from '../../peer-session/src/entries.fixture.js'

const source = `
import { derive } from 'chronolog:derive';
import { put } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(JSON.stringify(tx.payload));
    const result = derive({ fn: ctx.config.derive.descriptors[0], context: null, inputs: { args: ['echo'], stdinRef: stdin, intentId: tx.opId, timeMs: tx.authorTimestampMs } });
    return { ok: true, state: result };
  },
  query(state) { return state; },
};
`

describe('Layer 3 — what is claimed of writes, each for itself', () => {
  it('attests the same predecessor state that concurrent writes in one domain commit against', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
    try {
      const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
      const descriptor = await putWasiProcV3Descriptor(cas, { format: 'chronolog-wasi-process-descriptor/v4', profile: 'wasi-proc-v3',
        program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
      const module = await putPackageDag(cas, { name: 'test/attestation-transaction', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': `
          import { derive } from 'chronolog:derive';
          export default {
            reduce(state, tx, ctx) {
              const n = state?.n ?? 0;
              const out = derive({ fn: ctx.config.derive.descriptors[0], context: null, inputs: { args: [String(n)], intentId: tx.opId, timeMs: tx.authorTimestampMs } });
              return { ok: true, state: { n: n + 1, out } };
            },
            query(state) { return state; },
          };
        ` }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
      const owner = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const genesis = await createLog(host, { creator: owner, domains: [
        { domain: 'process', isDefaultDomain: true, topics: ['process'] },
      ] })
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
      await writer.bootFromHost()
      expect((await writer.bindTopic({ domain: 'process', topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      const writes = await Promise.all(Array.from({ length: 4 }, (_, n) => writer.authorCommand({
        domain: 'process', topic: 'process', command: 'run', input: { n }, attest: true,
      })))
      await writer.syncWithHost()
      for (const written of writes) expect(claimsAbout(writer, 'process', written.factId)).toHaveLength(1)
      const reader = new LogSession({ logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
        modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox,
          derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } } } })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('process', 'process', null)).toEqual(await writer.query('process', 'process', null))
      expect(await reader.query('process', 'process', null)).toMatchObject({ n: 4 })
    } finally { sandbox.dispose() }
  })

  it.each([false, true])('keeps an identical public/private program scoped regardless of binding order (private first: %s)', async privateFirst => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
    try {
      const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
      const descriptor = await putWasiProcV3Descriptor(cas, { format: 'chronolog-wasi-process-descriptor/v4', profile: 'wasi-proc-v3',
        program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
      const module = await putPackageDag(cas, { name: 'test/domain-grant-isolation', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': `
          import { derive } from 'chronolog:derive';
          export default {
            reduce(state, tx, ctx) {
              try {
                const out = derive({ fn: ctx.config.derive.descriptors[0], context: null, inputs: { args: [], intentId: tx.opId, timeMs: tx.authorTimestampMs } });
                return { ok: true, state: { exitCode: out.exitCode } };
              } catch (error) { return { ok: true, state: { refused: String(error) } }; }
            },
            query(state) { return state; },
          };
        ` }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
      const owner = createLogIdentity(), key = generateEpochKey(), group = 'a1'.repeat(32)
      const store = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store })
      const genesis = await createLog(host, { creator: owner, domains: [
        { domain: 'public', isDefaultDomain: true, topics: ['public'] },
        { domain: 'private', privacy: { content: { group } }, isDefaultDomain: false, topics: ['private'] },
      ], initialGroups: [groupEpoch(group, key)] })
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
      await writer.bootFromHost(); writer.setGroupKey(group, key)
      for (const domain of privateFirst ? ['private', 'public'] : ['public', 'private']) {
        expect((await writer.bindTopic({ domain, topic: domain, module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
        const written = await writer.authorCommand({ domain, topic: domain, command: 'run', input: {}, attest: true })
        expect(written.provisionalOutcome?.status).toBe('accepted')
        await writer.syncWithHost()
        const claims = claimsAbout(writer, domain, written.factId)
        expect(claims).toHaveLength(1)
        expect('sealed' in (claims[0]!.context as object)).toBe(domain === 'private')
        // Whoever can't read the domain, the service for one, sees nothing of what was run there
        const kept = await Promise.all((await store.keys()).map(async key => Buffer.from((await store.get(key))!).toString('hex')))
        const drv = claims[0]!.derivationHash
        expect(kept.some(value => value.includes(drv) || value.includes(Buffer.from(drv).toString('hex')))).toBe(domain === 'public')
      }
      expect(await writer.query('public', 'public', null)).toEqual({ exitCode: 0 })
      expect(await writer.query('private', 'private', null)).toEqual({ exitCode: 0 })
    } finally { sandbox.dispose() }
  })

  it('keeps canonical inputs and per-domain claims through overlapping authoring folds', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      await fc.assert(fc.asyncProperty(fc.boolean(), fc.integer({ min: 0, max: 1000 }), async (reverse, value) => {
        const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
        const wasm = await putBlobDag(cas, buildInvocationWasiProcWasm(), 'public')
        const descriptor = await putWasiProcV3Descriptor(cas, { format: 'chronolog-wasi-process-descriptor/v4', profile: 'wasi-proc-v3',
          program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
        const module = await putPackageDag(cas, { name: 'test/attestation-isolation', version: '1.0.0', runtime: 'esm-quickjs',
          files: { 'index.mjs': source }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'] }, 'public')
        const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
        const owner = createLogIdentity()
        const genesis = await createLog(host, { creator: owner, domains: [
          { domain: 'left', isDefaultDomain: true, topics: ['left'] },
          { domain: 'right', isDefaultDomain: false, topics: ['right'] },
        ] })
        let release!: () => void
        const bothStarted = new Promise<void>(resolve => { release = resolve })
        const started = new Set<string>()
        const gated = {
          get sqliteBuiltinId() { return sandbox.sqliteBuiltinId },
          get disposed() { return sandbox.disposed },
          dispose() { sandbox.dispose() },
          async invoke(input: ReducerInvocationInput) {
            if (input.method === 'reduce' && input.tx?.intent === 'run' && !started.has(input.tx.opId)) {
              started.add(input.tx.opId)
              if (started.size === 2) release()
              await bothStarted
            }
            return sandbox.invoke(input)
          },
        }
        const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: gated } })
        await writer.bootFromHost()
        for (const topic of ['left', 'right']) expect((await writer.bindTopic({ domain: topic, topic, module: module.ref, imports: {},
          config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
        const domains = reverse ? ['right', 'left'] : ['left', 'right']
        const inputs = domains.map(domain => ({ z: domain, a: value }))
        const pending = Promise.all(domains.map((domain, i) => writer.authorCommand({ domain, topic: domain, command: 'run',
          // Deliberately noncanonical caller key order; both folds must see decoded bytes.
          input: inputs[i], attest: true })))
        await bothStarted
        // The write is signed by now, and says what the caller asked for then
        inputs[0]!.z = 'caller-mutated-after-signing'
        const writes = await pending
        await writer.syncWithHost()
        for (const [i, written] of writes.entries()) {
          expect(written.provisionalOutcome?.status).toBe('accepted')
          expect(claimsAbout(writer, domains[i]!, written.factId)).toMatchObject([{ runtime: 'wasi-proc-v3' }])
        }
        const reader = new LogSession({ logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
          modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox,
            derive: { policy: { mode: 'claims-only', trustedSigners: new Set([owner.id]), threshold: 1 } } } })
        await reader.bootFromHost()
        expect(reader.interruptedFolds.size).toBe(0)
        for (const domain of domains) expect(await reader.query(domain, domain, null)).toEqual(await writer.query(domain, domain, null))
      }), { numRuns: 6 })
    } finally { sandbox.dispose() }
  }, 30_000)
})
