import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToHex, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { putWasiProcessProof, runWasiProcessForProof, wasiProcessProofBundle } from '../../materializer/src/wasi-process-proof.js'
import { type Case, scenarioStore } from '../../materializer/src/wasi-process-proof-fixture.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from '../../materializer/src/wasi-process-proof-artifact.js'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from './kernel.js'
import { verifyWasiProcessProof, wasiProcessFuel, wasiProcessOutput } from './proofs.js'

const fixtures = new URL('../../../proofs/wasi/fixtures/', import.meta.url)
const { scenario, journal } = (JSON.parse(readFileSync(new URL('cases.json', fixtures), 'utf8')) as Case[]).find(c => c.name === 'pipeline')!

/** The run of `pipeline` with its receipt, as somebody hands it over, and a store that has nothing but what they handed. */
async function handed() {
  const { cas, descriptor, inputs, context } = await scenarioStore(scenario), run = await runWasiProcessForProof({ cas, descriptor, inputs, context, partition: 'public' })
  const receipt = new Uint8Array(readFileSync(new URL('proofs/pipeline/receipt.bin', fixtures)))
  const { certificate, blobs } = await wasiProcessProofBundle(cas, await putWasiProcessProof(cas, { profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt, run }))
  const theirs = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const bytes of Object.values(blobs)) await putBlobDag(theirs, base64ToBytes(bytes), 'public')
  return { certificate, theirs, fields: run.fields }
}

describe('the check of a run that somebody else made, through the package', () => {
  it('takes a proof with nothing but what was handed over, and says what the run printed and took', async () => {
    const { certificate, theirs, fields } = await handed(), { run, open } = await verifyWasiProcessProof(theirs, certificate, { expect: { program: fields.program, limits: fields.limits } })
    expect(bytesToHex(run.run)).toBe(journal)
    expect(wasiProcessOutput(open)).toMatchObject({ exitCode: 0, stdout: 'ALPHA\nBETA GAMMA\nchild status 0\n' })
    expect(wasiProcessFuel(open).used).toBeGreaterThan(0)
  }, 120_000)

  it('refuses it for another place, for another program and by an image that nobody trusts here', async () => {
    const { certificate, theirs, fields } = await handed(), refused = (options: Parameters<typeof verifyWasiProcessProof>[2], proof = certificate) => expect(verifyWasiProcessProof(theirs, proof, options)).rejects
    await refused({ place: utf8('a question of today') }).toThrow('WASI_PROCESS_PLACE_MISMATCH')
    await refused({ expect: { program: fields.program.map(byte => byte ^ 1) } }).toThrow('WASI_PROCESS_RUN_MISMATCH')
    for (const expect of [{ module: fields.program }, { program: undefined }]) await refused({ expect: expect as object }).toThrow('WASI_PROCESS_EXPECT_INVALID')
    await refused({}, { ...certificate, proof: { ...certificate.proof, image: 'ab'.repeat(32) } }).toThrow('WASI_PROCESS_IMAGE_MISMATCH')
  }, 120_000)

  // Such a run opens what its owner picks, and its program sees no difference
  it.todo('takes a hidden run that opens what it printed [receipt proofs/pipeline-sealed]')
})
