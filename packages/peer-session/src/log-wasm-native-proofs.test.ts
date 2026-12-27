/** A log's answers from our own proofs (docs/WASM_NATIVE_PROOFS.md): a device with nothing in its store and no option about proofs takes them, and takes no false one. */
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { putWasiProcessProof, QuickJsSandbox, wasiProcessProofClaimNote } from '@chronolog/materializer'
import { DeriveKeyMemo } from '../../materializer/src/derive-bridge.js'
import { type Case, FIXTURES, runScenario, scenarioStore } from '../../materializer/src/wasi-process-proof-fixture.js'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putPackageDag } from '@chronolog/records'
import { written } from './entries.fixture.js'
import { createLogIdentity } from './log-session-identity.js'
import { createLog, LogService, LogSession } from './log-session.js'

const CASES = JSON.parse(readFileSync(`${FIXTURES}/../../system/cases.json`, 'utf8')) as Case[]
const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[tx.payload.which], inputs: tx.payload.inputs, context: tx.payload.context });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: [...(state ?? []), out] };
  },
  query(state) { return state; },
};
`

it('a new device takes the answers of private-balance and private-notes from a log by their proofs, and none by a changed one', async () => {
  const sandbox = new QuickJsSandbox()
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
    const reducer = await putPackageDag(cas, { name: 'test/wasm-native', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
    const items = await Promise.all(['private-balance', 'private-notes'].map(async name => {
      const { saltHex: _salt, placeHex: _place, ...scenario } = CASES.find(c => c.name === name)!.scenario
      const st = await scenarioStore(scenario, cas), run = await runScenario(scenario), receipt = new Uint8Array(readFileSync(`${FIXTURES}/../../wasm-native/fixtures/${name}-public/proof.bin`))
      const { profile, maxFuel, maxMemoryBytes } = st.descriptor, { drvHash } = new DeriveKeyMemo().keys({ fn: st.fn, inputs: st.inputs, context: st.context }, { profile, maxFuel, maxMemoryBytes })
      const certify = (bytes: Uint8Array) => putWasiProcessProof(cas, { profile: 'wasm-native/v1', engine: 'program', image: bytesToHex(run.fields.program), receipt: bytes, run: { ...run, journal: run.stated.run } })
      return { st, run, drvHash, good: await certify(receipt), bad: await certify(receipt.with(receipt.length >> 1, receipt[receipt.length >> 1]! ^ 1)) }
    }))
    /** What a device that never saw the log makes of it, if its answers have these proofs. */
    const read = async (which: 'good' | 'bad') => {
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['process'] }] })
      const writer = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
      await writer.bootFromHost()
      expect((await writer.bindTopic({ domain: 'os', topic: 'process', module: reducer.ref, imports: {}, config: { derive: { descriptors: items.map(i => i.st.fn) } } })).ok).toBe(true)
      await writer.publishContent([reducer.ref, ...items.flatMap(i => [i.st.fn, i[which].proof.receiptRef, i[which].runRef])].map(parseCasRef))
      for (const [index, { st }] of items.entries()) {
        const { provisionalOutcome } = await writer.authorCommand({ domain: 'os', topic: 'process', command: 'run', input: { which: index, inputs: st.inputs, context: st.context }, attest: false })
        expect(provisionalOutcome?.status).toBe('accepted')
      }
      await writer.syncWithHost()
      const notes = items.map(i => wasiProcessProofClaimNote(i.drvHash, i[which]))
      expect(await host.submitEntries(genesis.logId, { domain: 'os', items: [written(owner, { logId: genesis.logId, domain: 'os', at: writer.nextAuthorTime('os'), commands: [], notes })] })).toMatchObject([{ ok: true }])
      const reader = new LogSession({
        logId: genesis.logId, identity: createLogIdentity(), host, domains: genesis.domains,
        // It runs nothing and trusts nobody: only a proof gives it an answer
        modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox, derive: { policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 } } },
      })
      await reader.bootFromHost()
      return { reader, state: await reader.query('os', 'process', null).catch(() => null) }
    }
    const good = await read('good')
    expect(good.reader.interruptedFolds.size).toBe(0)
    expect(good.state).toEqual(items.map(i => i.run.output))
    expect(good.reader.attestation({ domain: 'os' })).toMatchObject({ proven: 2, executed: 0, claimed: 0 })
    const bad = await read('bad')
    expect(bad.state).toBeNull()
    expect(bad.reader.attestation({ domain: 'os' })).toMatchObject({ proven: 0, executed: 0, claimed: 0 })
  } finally { sandbox.dispose() }
}, 240_000)
