import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import {
  QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, WASI_PROCESS_REFERENCE_IMAGE_ID,
  putWasiProcessProof, putWasiProcV3Descriptor, runWasiProcessForProof, wasiProcessProofBundle,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import type * as VerifierWasm from '../../materializer/src/receipt-verifier-wasm.js'
import { EARLIER_RULES, restated, scenarioStore, seedDrive, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

/** Runs `zk verify` on the proof file the command names, as a shell does, and keeps the verdict. */
const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['zk', 'verify', '/mnt/proof.json'] },
      context: { drive: { format: 'chronolog-vfs/v2', treeRoot: tx.payload.treeRoot } } });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { exitCode: out.exitCode, stdout: out.stdout, stderr: out.stderr } };
  },
  query(state) { return state; },
};
`
const materializer = new URL('../../materializer/', import.meta.url)
const chunk = vi.hoisted(() => ({ asked: 0, reachable: true }))
vi.mock('../../materializer/src/receipt-verifier-wasm.js', async original => {
  const real = await original<typeof VerifierWasm>()
  return { get RECEIPT_VERIFIER_WASM() { chunk.asked++; if (!chunk.reachable) throw new TypeError('Failed to fetch dynamically imported module'); return real.RECEIPT_VERIFIER_WASM } }
})

/** The committed reference proof of the `pipeline` case, as a `zk verify` bundle. `forged`: with one bit of its receipt changed. */
async function pipelineBundle(forged = false): Promise<string> {
  const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
  const st = await scenarioStore(cases.find(c => c.name === 'pipeline')!.scenario)
  // The receipt is of a run by the rules before. `zk` checks receipts and says by which rules a run went, and whoever asks it decides
  const run = restated(await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' }), { rules: EARLIER_RULES })
  const receipt = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/proofs/pipeline/receipt.bin', import.meta.url)))
  if (forged) receipt[receipt.length - 9]! ^= 1
  const certificate = await putWasiProcessProof(st.cas, { profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt, run })
  return JSON.stringify(await wasiProcessProofBundle(st.cas, certificate))
}

describe('verifying a process proof inside a reducer', () => {
  it('gives every replica the same verdict without an option, also one that can\'t load the verifier at first', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()
    try {
      const zk = await putBlobDag(cas, new Uint8Array(readFileSync(new URL('assets/wasi-process-zk.wasm', materializer))), 'public')
      const descriptor = await putWasiProcV3Descriptor(cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(zk.hash), maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000,
      }, 'public')
      const good = await seedDrive(cas, { files: { '/proof.json': await pipelineBundle() } }), bad = await seedDrive(cas, { files: { '/proof.json': await pipelineBundle(true) } })
      const module = await putPackageDag(cas, {
        name: 'test/zk-verify', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['shell', 'forged'] }] })
      const replica = (who: string) => new LogSession({
        logId: genesis.logId, identity: who === 'owner' ? owner : createLogIdentity(), host, domains: genesis.domains,
        modules: { cas, sandbox, derive: { policy: { mode: 'execute' } } },
      })
      const writer = replica('owner')
      await writer.bootFromHost()
      for (const topic of ['shell', 'forged']) {
        expect((await writer.bindTopic({ domain: 'os', topic, module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      }
      expect(chunk.asked, 'nothing loads it before a run asks').toBe(0)

      // It can't be loaded: nothing is decided, and the fold goes on by itself once it can
      chunk.reachable = false
      const written = writer.authorCommand({ domain: 'os', topic: 'shell', command: 'verify', input: { treeRoot: good } }).catch(() => undefined)
      await vi.waitFor(() => { expect(chunk.asked).toBeGreaterThan(0) }, 60_000)
      await written
      expect(await writer.query('os', 'shell', null)).toBeNull()
      expect(writer.interruptedFolds.get('os')).toMatchObject({ reason: 'host-fault' })
      expect(writer.interruptedFolds.get('os')?.message).toContain('the verifier of process proofs did not load')
      chunk.reachable = true
      await vi.waitFor(async () => { expect(await writer.query('os', 'shell', null)).toMatchObject({ exitCode: 0 }) }, { timeout: 60_000, interval: 200 })
      const verdict = await writer.query('os', 'shell', null) as { stdout: string }
      expect(verdict.stdout).toMatch(/^verified [0-9a-f]{64}\n/u)

      const refused = await writer.authorCommand({ domain: 'os', topic: 'forged', command: 'verify', input: { treeRoot: bad } })
      expect(refused.provisionalOutcome?.status).toBe('accepted')
      const no = await writer.query('os', 'forged', null)
      expect(no).toMatchObject({ exitCode: 1, stderr: 'zk: receipt does not verify\n' })
      await writer.syncWithHost()

      const other = replica('reader')
      await other.bootFromHost()
      expect(other.interruptedFolds.size).toBe(0)
      expect(await other.query('os', 'shell', null)).toEqual(verdict)
      expect(await other.query('os', 'forged', null)).toEqual(no)
    } finally { sandbox.dispose() }
  }, 300_000)
})
