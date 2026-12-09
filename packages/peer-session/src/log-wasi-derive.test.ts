import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  QuickJsSandbox, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
  putWasiProcessDescriptor,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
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
      const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['process'], order: 'arrival' }] })
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
      await writer.bootFromHost()
      expect((await writer.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      const written = await writer.authorCommand({ domain: 'os', topic: 'process', command: 'run', input: { stdin: 'hello from inside the reducer' }, attest: true })
      expect(written.provisionalOutcome?.status).toBe('accepted')
      expect(extractClaimAssertions(written.fact)).toMatchObject([{ kind: 'execution', runtime: 'wasi-proc-v1' }])
      await writer.syncWithHost()
      const expected = await writer.query('os', 'process', null)
      expect(expected).toMatchObject({ count: 1, text: 'echo\0hello from inside the reducer', out: { exitCode: 0 } })

      const coldCas = new ContentAddressedStore({ store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity({ accountId: 'reader' }), host, domains: genesis.domains,
        modules: { cas: coldCas, sandbox, derive: { policy: { mode: 'claims-only', trustedSigners: new Set([bytesToHex(owner.publicKey)]), threshold: 1 } } },
      })
      await reader.bootFromHost()
      expect(reader.interruptedFolds.size).toBe(0)
      expect(await reader.query('os', 'process', null)).toEqual(expected)
    } finally { sandbox.dispose() }
  })
})
