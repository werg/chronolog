import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, WASI_PROCESS_REFERENCE_IMAGE_ID,
  putWasiProcessProof, putWasiProcV3Descriptor, runWasiProcessForProof, wasiProcessProofBundle,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { scenarioStore, seedDrive, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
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
const verifierWasm = new Uint8Array(readFileSync(new URL('assets/sequence-verifier.wasm', materializer)))

/** The committed reference proof of the `pipeline` case, as a `zk verify` bundle. */
async function pipelineBundle(): Promise<string> {
  const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
  const st = await scenarioStore(cases.find(c => c.name === 'pipeline')!.scenario)
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
  const receipt = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/proofs/pipeline/receipt.bin', import.meta.url)))
  const certificate = await putWasiProcessProof(st.cas, {
    engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt, journal: run.journal,
    executables: run.invocation.executables, output: run.output, reads: run.observed,
  })
  return JSON.stringify(await wasiProcessProofBundle(st.cas, certificate))
}

describe('asking about a process proof inside a reducer', () => {
  it('folds the same refusal on every replica, with the pinned verifier or without it', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()
    try {
      const zk = await putBlobDag(cas, new Uint8Array(readFileSync(new URL('assets/wasi-process-zk.wasm', materializer))), 'public')
      const descriptor = await putWasiProcV3Descriptor(cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(zk.hash), maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000,
      }, 'public')
      const treeRoot = await seedDrive(cas, { files: { '/proof.json': await pipelineBundle() } })
      const module = await putPackageDag(cas, {
        name: 'test/zk-verify', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['shell'] }] })
      const replica = (who: string, withVerifier: boolean) => new LogSession({
        logId: genesis.logId, identity: who === 'owner' ? owner : createLogIdentity(), host, domains: genesis.domains,
        modules: { cas, sandbox, derive: { policy: { mode: 'execute' }, ...(withVerifier ? { processProofs: { verifierWasm } } : {}) } },
      })
      const writer = replica('owner', true)
      await writer.bootFromHost()
      expect((await writer.bindTopic({ domain: 'os', topic: 'shell', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      const written = await writer.authorCommand({ domain: 'os', topic: 'shell', command: 'verify', input: { treeRoot } })
      expect(written.provisionalOutcome?.status).toBe('accepted')
      await writer.syncWithHost()
      const verdict = await writer.query('os', 'shell', null) as { exitCode: number; stderr: string }
      expect(verdict).toMatchObject({ exitCode: 1, stderr: 'zk: receipt does not verify\n' })

      // Every replica says so, with the verifier or without
      for (const withVerifier of [true, false]) {
        const other = replica('reader', withVerifier)
        await other.bootFromHost()
        expect(other.interruptedFolds.size).toBe(0)
        expect(await other.query('os', 'shell', null)).toEqual(verdict)
      }
    } finally { sandbox.dispose() }
  }, 300_000)
})
