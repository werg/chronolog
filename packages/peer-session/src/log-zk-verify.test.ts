import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import {
  QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, putWasiProcessProof, putWasiProcV3Descriptor, wasiProcessProofBundle,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import type * as VerifierWasm from '../../materializer/src/wasm-native-checker-wasm.js'
import { runScenario, scenarioStore, seedDrive, type Case } from '../../materializer/src/wasi-process-proof-fixture.js'
import { createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'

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
vi.mock('../../materializer/src/wasm-native-checker-wasm.js', async original => {
  const real = await original<typeof VerifierWasm>()
  return { get WASM_NATIVE_CHECKER_WASM() { chunk.asked++; if (!chunk.reachable) throw new TypeError('Failed to fetch dynamically imported module'); return real.WASM_NATIVE_CHECKER_WASM } }
})

/** The committed proof of `private-balance`, as a `zk verify` bundle. `forged`: with one bit of it changed. */
async function balanceBundle(forged = false): Promise<string> {
  const cases = JSON.parse(readFileSync(new URL('../../../proofs/system/cases.json', import.meta.url), 'utf8')) as Case[]
  const { saltHex: _salt, placeHex: _place, ...scenario } = cases.find(c => c.name === 'private-balance')!.scenario
  const st = await scenarioStore(scenario), run = await runScenario(scenario)
  const receipt = new Uint8Array(readFileSync(new URL('../../../proofs/wasm-native/fixtures/private-balance-public/proof.bin', import.meta.url)))
  if (forged) receipt[receipt.length - 9]! ^= 1
  const certificate = await putWasiProcessProof(st.cas, { profile: 'wasm-native/v1', engine: 'program', image: bytesToHex(run.fields.program), receipt, run })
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
      const good = await seedDrive(cas, { files: { '/proof.json': await balanceBundle() } }), bad = await seedDrive(cas, { files: { '/proof.json': await balanceBundle(true) } })
      const module = await putPackageDag(cas, {
        name: 'test/zk-verify', version: '1.0.0', runtime: 'esm-quickjs',
        files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
      }, 'public')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner' })
      const replica = (who: string) => new LogSession({
        logId: genesis.logId, identity: who === 'owner' ? owner : createLogIdentity(), host, genesis,
        modules: { cas, sandbox, derive: { policy: { mode: 'execute' } } },
      })
      const writer = replica('owner')
      await writer.bootFromHost()
      for (const topic of ['shell', 'forged']) {
        expect((await writer.bindTopic({ topic, module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
      }
      expect(chunk.asked, 'nothing loads it before a run asks').toBe(0)

      // It can't be loaded: nothing is decided, and the fold goes on by itself once it can
      chunk.reachable = false
      const written = writer.authorCommand({ topic: 'shell', command: 'verify', input: { treeRoot: good } }).catch(() => undefined)
      await vi.waitFor(() => { expect(chunk.asked).toBeGreaterThan(0) }, 60_000)
      await written
      expect(await writer.query('shell', null)).toBeNull()
      expect(writer.interruptedFolds.get('/')).toMatchObject({ reason: 'host-fault' })
      expect(writer.interruptedFolds.get('/')?.message).toContain('the verifier of process proofs did not load')
      chunk.reachable = true
      await vi.waitFor(async () => { expect(await writer.query('shell', null)).toMatchObject({ exitCode: 0 }) }, { timeout: 60_000, interval: 200 })
      const verdict = await writer.query('shell', null) as { stdout: string }
      expect(verdict.stdout).toMatch(/^verified [0-9a-f]{64}\n/u)

      const refused = await writer.authorCommand({ topic: 'forged', command: 'verify', input: { treeRoot: bad } })
      expect(refused.provisionalOutcome?.status).toBe('accepted')
      const no = await writer.query('forged', null)
      expect(no).toMatchObject({ exitCode: 1, stderr: 'zk: the proof does not hold\n' })
      await writer.syncWithHost()

      const other = replica('reader')
      await other.bootFromHost()
      expect(other.interruptedFolds.size).toBe(0)
      expect(await other.query('shell', null)).toEqual(verdict)
      expect(await other.query('forged', null)).toEqual(no)
    } finally { sandbox.dispose() }
  }, 300_000)
})
