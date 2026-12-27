/**
 * What a device asks of a proof before it takes the proof's answer, beside that its receipt holds: a text stands in for the receipt (`sealed-stand-in.ts`), and all else is as it is.
 * The run reads a drive file, pipes it through a program of a package and writes a drive file.
 */
import { readFileSync } from 'node:fs'
import { FoldInterruptedError } from '@chronolog/kernel'
import { contentResourceHashes, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { standInReceipt } from '../../peer-session/src/sealed-stand-in.js'
import { DerivationTable, type DerivationTableOptions } from './derivation-table.js'
import { resolveExecutableIdentity } from './wasi-proc-v3.js'
import { adoptWasiProcessProof, putWasiProcessProof, runWasiProcessForProof, type WasiProcessProof } from './wasi-process-proof.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { type Case, CASES, type Scenario, scenarioStore, type ScenarioStore } from './wasi-process-proof-fixture.js'

vi.mock('./wasi-process-verifier.js', async real => (await import('../../peer-session/src/sealed-stand-in.js')).standInVerifier(await real()))

const scenario = (name: string): Scenario => (JSON.parse(readFileSync(CASES, 'utf8')) as Case[]).find(c => c.name === name)!.scenario
async function certified(st: ScenarioStore): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
  return putWasiProcessProof(st.cas, { profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: standInReceipt(run.journal), run })
}
function table(st: ScenarioStore, proofs: readonly WasiProcessProof[], options: Partial<DerivationTableOptions> = {}) {
  const rejected: string[] = []
  const t = new DerivationTable({
    cas: st.cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([st.fn]),
    policy: { mode: 'execute' }, proofs: () => proofs, onProofRejected: (_drv, error) => { rejected.push((error as Error).message) },
    ...options,
  })
  return { t, rejected }
}

describe('a proof that holds', () => {
  it('is not adopted, though its receipt holds, by a device that cannot load the program', async () => {
    const st = await scenarioStore(scenario('pipeline')), proof = await certified(st)
    const adopt = () => adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)
    await expect(adopt()).resolves.toMatchObject({ output: { exitCode: 0 } })
    const program = resolveExecutableIdentity(st.cas, st.descriptor.program, 'public', undefined).wasmHash, get = st.cas.get.bind(st.cas)
    const without = vi.spyOn(st.cas, 'get').mockImplementation((hash, ...rest) => hash === program ? Promise.resolve(null) : get(hash, ...rest))
    await expect(adopt()).rejects.toThrow('WASI_PROCESS_PROGRAM_MISSING')
    without.mockRestore()
  })
  it('is adopted as a derivation answer while its reads hold, and run again when they do not', async () => {
    const s = scenario('pipeline')
    const st = await scenarioStore(s)
    const proof = await certified(st)
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const claimsOnly = { policy: { mode: 'claims-only' as const, trustedSigners: new Set<string>(), threshold: 1 } }
    const held = [proof]
    const proven = table(st, held, claimsOnly)
    await proven.t.resolve(request)
    expect(proven.rejected).toEqual([])
    const answer = proven.t.known(request)!
    expect(answer.basis).toBe('proven')
    // Its badge names the receipt, and checking it again on demand adopts it again
    expect(proven.t.step(answer.keys.execKey)).toEqual({ drvHash: answer.keys.drvHash, basis: 'proven', claimers: [], proofRef: proof.proof.receiptRef })
    expect(await proven.t.recheckProofs()).toEqual({ checked: 1, failed: 0 })
    expect(proven.t.known(request)).toBe(answer)
    // A proof no longer to be had fails the check: the answer is dropped, to be answered another way
    held.length = 0
    expect(await proven.t.recheckProofs()).toEqual({ checked: 1, failed: 1 })
    expect(proven.t.known(request)).toBeUndefined()
    // The same answer, output and read-set roots as running it.
    const executed = table(st, [])
    await executed.t.resolve(request)
    expect(answer).toMatchObject({ outputRoot: executed.t.known(request)!.outputRoot, readsRoot: executed.t.known(request)!.readsRoot })
    // An unread file changed: the proof still holds. The input changed: it no longer does.
    for (const [file, holds] of [['/notes/b.txt', true], ['/notes/a.txt', false]] as const) {
      const changed = await scenarioStore({ ...s, drive: { ...s.drive!, files: { ...s.drive!.files, [file]: 'changed\n' } } }, st.cas)
      const other = { fn: st.fn, inputs: st.inputs, context: changed.context }
      const replica = table(st, [proof], claimsOnly)
      if (holds) {
        await replica.t.resolve(other)
        expect(replica.t.known(other)).toMatchObject({ basis: 'proven', outputRoot: answer.outputRoot })
      } else {
        await expect(replica.t.resolve(other)).rejects.toThrow(FoldInterruptedError)
        expect(replica.rejected).toEqual(['WASI_PROCESS_READS_STALE'])
      }
    }
  }, 120_000)
  it('is adopted with an output by reference once the device has what that names', async () => {
    const claimsOnly = { policy: { mode: 'claims-only' as const, trustedSigners: new Set<string>(), threshold: 1 } }
    for (const [name, inRun] of [['large-write', false], ['many-files', false], ['binary-output', true]] as const) {
      const st = await scenarioStore(scenario(name)), proof = await certified(st), request = { fn: st.fn, inputs: st.inputs, context: st.context }
      const executed = table(st, [])
      await executed.t.resolve(request)
      const answer = executed.t.known(request)!, named = contentResourceHashes([answer.output])
      expect(named).toHaveLength(1)
      // Another device, which has all but what the run made
      const other = await scenarioStore(scenario(name))
      for (const ref of [proof.proof.receiptRef, proof.runRef]) await putBlobDag(other.cas, (await readBlobDag(st.cas, parseCasRef(ref), 'public'))!, 'public')
      expect(await other.cas.get(named[0]!, 'public')).toBeNull()
      const alone = table(other, [proof], claimsOnly)
      if (inRun) await alone.t.resolve(request)
      else {
        await expect(alone.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
        expect(alone.rejected).toEqual(['WASI_PROCESS_CONTENT_MISSING'])
        const asked: string[] = []
        const online = table(other, [proof], { ...claimsOnly, prefetchRun: async hashes => {
          for (const hash of hashes) {
            asked.push(hash)
            const node = (await st.cas.get(hash, 'public'))!
            await other.cas.put(node.bytes, node.links, 'public')
          }
        } })
        await online.t.resolve(request)
        expect(online.t.known(request)).toMatchObject({ basis: 'proven', outputRoot: answer.outputRoot })
        expect(asked).toEqual([...named])
      }
      if (inRun) expect(alone.t.known(request)).toMatchObject({ basis: 'proven', outputRoot: answer.outputRoot })
      expect(await other.cas.get(named[0]!, 'public'), name).not.toBeNull()
    }
  }, 120_000)
})
