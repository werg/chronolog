/**
 * Cheap freshness gates for the committed sequence-proof artifacts. Building the guests and
 * proving receipts needs the pinned RISC Zero toolchain and runs only in the
 * sequence-proof workflow; these checks run in the ordinary suite so a change to a guest
 * source or a standard program fails here first. Repair: `node tools/regenerate-sequence-proof.mjs`.
 */
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { decodeLogGenesis, encodeLogGenesis } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, computeCasHash } from '@chronolog/records'
import { createSequenceRecordsGenesis } from '../../materializer/src/std/sequence-records.js'
import { instrumentWasmModule } from '../../materializer/src/wasm-sandbox.js'
import {
  SEQUENCE_AUTH_IMAGE_ID, SEQUENCE_EXTERNAL_AUTH_IMAGE_ID, SEQUENCE_IMAGE_ID, SEQUENCE_METERED_VERIFIER_SHA256,
  SEQUENCE_VERIFIER_CAS_REF, SEQUENCE_VERIFIER_SHA256,
} from '../../materializer/src/sequence-proof-artifact.js'
import { SEQUENCE_BUILD_INPUTS_FILE, sequenceProofInputsDigest } from '../../../tools/sequence-proof-inputs.js'

const root = fileURLToPath(new URL('../../../', import.meta.url))
const fixtures = `${root}proofs/sequence/fixtures/`
const assets = `${root}packages/materializer/assets/`
const REPAIR = 'stale sequence-proof artifacts: run node tools/regenerate-sequence-proof.mjs'
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')

/** The records genesis the current standard program produces for the same writers and salt. */
async function currentGenesis(bytes: Uint8Array): Promise<Uint8Array> {
  const genesis = decodeLogGenesis(bytes)
  const { writers } = genesis.initialTopics.$admission as { writers: string[] }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  return encodeLogGenesis(await createSequenceRecordsGenesis({ cas, writers, salt: genesis.salt }))
}

describe('Committed sequence-proof artifacts match their sources', () => {
  it('the guest sources are the ones the pinned images were built from', async () => {
    const recorded = JSON.parse(await readFile(`${root}${SEQUENCE_BUILD_INPUTS_FILE}`, 'utf8')) as { inputsSha256: string }
    expect(sequenceProofInputsDigest(root), REPAIR).toBe(recorded.inputsSha256)
  })

  it('the embedded records template and every witness genesis follow the current standard programs', async () => {
    const template = await readFile(`${fixtures}template-genesis.cbor`)
    expect(bytesToHex(await currentGenesis(template)), REPAIR).toBe(bytesToHex(template))
    for (const name of ['authenticate', 'attribute', 'authorization', 'snapshot', 'external']) {
      const witness = JSON.parse(await readFile(`${fixtures}${name}.json`, 'utf8')) as { genesis: number[] }
      const genesis = Uint8Array.from(witness.genesis)
      expect(bytesToHex(await currentGenesis(genesis)), `${name}.json: ${REPAIR}`).toBe(bytesToHex(genesis))
    }
  })

  it('the shipped verifier assets are the pinned build and its metered instrumentation', async () => {
    const raw = await readFile(`${assets}sequence-verifier.wasm`)
    const metered = await readFile(`${assets}sequence-verifier-metered.wasm`)
    expect(sha256(raw), REPAIR).toBe(SEQUENCE_VERIFIER_SHA256)
    expect(sha256(metered), REPAIR).toBe(SEQUENCE_METERED_VERIFIER_SHA256)
    expect(casRef(computeCasHash(raw))).toBe(SEQUENCE_VERIFIER_CAS_REF)
    expect(bytesToHex(sha256Sync(instrumentWasmModule(raw).bytes)), REPAIR).toBe(SEQUENCE_METERED_VERIFIER_SHA256)
  })

  it('every committed receipt was proven by the current guest images', async () => {
    const bundle = JSON.parse(await readFile(`${fixtures}receipt-bundle.json`, 'utf8')) as {
      images: { project: number[]; authenticate: number[]; external: number[] }
      verifierSha256: string
      files: Record<string, string>
    }
    expect(bundle.images, REPAIR).toEqual({
      project: SEQUENCE_IMAGE_ID, authenticate: SEQUENCE_AUTH_IMAGE_ID, external: SEQUENCE_EXTERNAL_AUTH_IMAGE_ID,
    })
    expect(bundle.verifierSha256, REPAIR).toBe(SEQUENCE_VERIFIER_SHA256)
    for (const [name, digest] of Object.entries(bundle.files)) expect(sha256(await readFile(`${fixtures}${name}`)), name).toBe(digest)
  })
})
