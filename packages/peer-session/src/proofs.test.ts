import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToHex, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { putWasiProcessProof, runWasiProcessForProof, wasiProcessProofBundle } from '../../materializer/src/wasi-process-proof.js'
import { type Case, CASES, FIXTURES, type Scenario, scenarioStore } from '../../materializer/src/wasi-process-proof-fixture.js'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from './kernel.js'
import { verifyWasiProcessProof, wasiProcessFuel, wasiProcessOutput } from './proofs.js'

const { saltHex: _salt, placeHex: _place, ...scenario }: Scenario = (JSON.parse(readFileSync(CASES, 'utf8')) as Case[]).find(c => c.name === 'private-balance')!.scenario
const proved = (file: string) => new Uint8Array(readFileSync(`${FIXTURES}/../../wasm-native/fixtures/private-balance-public/${file}`))

/** The public run of `private-balance` with its proof, as somebody hands it over, and a store that has nothing but what they handed. */
async function handed() {
  const { cas, descriptor, inputs, context } = await scenarioStore(scenario), run = await runWasiProcessForProof({ cas, descriptor, inputs, context, partition: 'public' })
  const { certificate, blobs } = await wasiProcessProofBundle(cas, await putWasiProcessProof(cas, { profile: 'wasm-native/v1', engine: 'program', image: run.module.slice('cas:sha256-'.length), receipt: proved('proof.bin'), run: { ...run, journal: run.stated.run } }))
  const theirs = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const bytes of Object.values(blobs)) await putBlobDag(theirs, base64ToBytes(bytes), 'public')
  return { certificate, theirs, fields: run.fields }
}

describe('the check of a run that somebody else made, through the package', () => {
  it('takes a proof with nothing but what was handed over, and says what the run printed and took', async () => {
    const { certificate, theirs, fields } = await handed(), { run, open } = await verifyWasiProcessProof(theirs, certificate, { expect: { program: fields.program, limits: fields.limits } })
    expect(bytesToHex(run.run)).toBe(bytesToHex(proved('run.bin')))
    expect(wasiProcessOutput(open)).toMatchObject({ exitCode: 0, stdout: expect.stringContaining('"says":{"taken":') as string })
    expect(wasiProcessFuel(open).used).toBeGreaterThan(0)
  }, 120_000)

  it('refuses it for another place, for another program and by an image that nobody trusts here', async () => {
    const { certificate, theirs, fields } = await handed(), refused = (options: Parameters<typeof verifyWasiProcessProof>[2], proof = certificate) => expect(verifyWasiProcessProof(theirs, proof, options)).rejects
    await refused({ place: utf8('a question of today') }).toThrow('WASI_PROCESS_PLACE_MISMATCH')
    await refused({ expect: { program: fields.program.map(byte => byte ^ 1) } }).toThrow('WASI_PROCESS_RUN_MISMATCH')
    for (const expect of [{ module: fields.program }, { program: undefined }]) await refused({ expect: expect as object }).toThrow('WASI_PROCESS_EXPECT_INVALID')
    await refused({}, { ...certificate, proof: { ...certificate.proof, image: 'ab'.repeat(32) } }).toThrow('WASI_PROCESS_IMAGE_MISMATCH')
  }, 120_000)
})
