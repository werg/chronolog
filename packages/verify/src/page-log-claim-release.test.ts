import { expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, QuickJsSandbox, putMachineDescriptor,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogService, LogSession, notaryPolicy } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore, casRef, putPackageDag } from '@chronolog/records'
import { rowsIn } from '../../peer-session/src/checkpoint-state-fixture.js'

/** The settlement window; the test moves the service's clock past it by hand. */
const SLACK_MS = 1_000

// The first writer answer disagrees with independent execution. A reader that verifies every claim
// before a release (`verify: 'always'`; unset, a checkpoint would take them as claimed) stops on the
// second answer, after the table has already corrected the first.
it.each(['read', 'checkpoint'])('rebuilds the settled prefix after interrupted claim verification before releasing a %s', async gate => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const writer = new QuickJsSandbox(), verifier = new QuickJsSandbox()
  try {
    const descriptor = await putMachineDescriptor(cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await cas.put(utf8(`export default {
        derive({ inputs }) { return { output: inputs.n, reads: {} }; },
        query() { return true; }
      };`), [], 'public')), imports: {} }, maxRamBytes: 65_536, maxFuel: 1_000_000,
    })
    const reducer = await putPackageDag(cas, {
      name: 'test/claim-release', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
      files: { 'index.mjs': `import { derive } from 'chronolog:derive';
        export default {
          reduce(state, tx, ctx) {
            const fn = ctx.config.derive.descriptors[0];
            return { ok: true, state: [1, 2].map(n => derive({ fn, inputs: { n }, context: null })) };
          },
          query(state) { return state; }
        };` }, builtins: ['chronolog:derive'],
    }, 'public')
    // The service signs the anchors when told to, on a clock the test moves
    let ms = Date.now()
    const now = () => ms
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
    const identity = createLogIdentity()
    const { logId, domains } = await createLog(host, { creator: identity, creatorAccountId: 'writer', finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), domains: [
      { domain: 'd', isDefaultDomain: true, topics: ['calc'] },
    ] })
    const run = writer.invoke.bind(writer)
    let written = 0
    vi.spyOn(writer, 'invoke').mockImplementation(async input =>
      input.method === 'derive' && ++written === 1 ? { ok: true, value: { output: 99, reads: {} } } : run(input))
    const author = new LogSession({ logId, domains, identity, host, now, modules: { cas, sandbox: writer } })
    await author.bootFromHost()
    expect((await author.bindTopic({ domain: 'd', topic: 'calc', module: reducer.ref, imports: {},
      config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
    await author.authorCommand({ domain: 'd', topic: 'calc', command: 'run', input: {}, attest: true })
    await author.syncWithHost()
    // The service lists the write, then closes its window: the reader finds it final
    await host.anchor(logId)
    ms += 2_000
    await host.anchor(logId)
    const verify = verifier.invoke.bind(verifier)
    let attempts = 0
    vi.spyOn(verifier, 'invoke').mockImplementation(async input => {
      if (input.method === 'derive' && ++attempts === 2) throw new Error('test:device_unavailable')
      return verify(input)
    })
    const reader = new LogSession({ logId, domains, identity: createLogIdentity(), host, now,
      modules: { cas, sandbox: verifier, derive: { policy: { mode: 'trust', trustedSigners: new Set([identity.publicKeyHex]), threshold: 1 }, verify: 'always' } } })
    await reader.bootFromHost()
    expect(await reader.query('d', 'calc', null)).toEqual([99, 2])
    expect(attempts).toBe(0)
    const read = () => reader.queryFinal('d', 'calc', null)
    await expect(gate === 'read' ? read() : reader.exportCheckpoint('d')).rejects.toThrow('test:device_unavailable')
    expect(reader.derivationEvidence).toMatchObject([{ kind: 'overturn' }])
    if (gate === 'checkpoint') {
      const cp = await reader.exportCheckpoint('d')
      expect((await rowsIn(cp!)).states.get('calc')).toEqual([1, 2])
    }
    expect(await read()).toMatchObject({ kind: 'final', value: [1, 2] })
    expect(attempts).toBe(3)
  } finally { writer.dispose(); verifier.dispose() }
})
