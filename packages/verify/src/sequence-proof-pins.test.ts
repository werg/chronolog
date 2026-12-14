/**
 * Cheap freshness gates for the committed page-proof artifacts. Building the guests and
 * proving receipts needs the pinned RISC Zero toolchain and runs only in the
 * sequence-proof workflow; these checks run in the ordinary suite so a change to a guest
 * or verifier source fails here first. Repair: `node tools/build-sequence-proof.mjs`, then
 * `node tools/regenerate-page-proof.mjs`.
 */
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'
import { instrumentWasmModule } from '../../materializer/src/wasm-sandbox.js'
import {
  SEQUENCE_METERED_VERIFIER_SHA256, SEQUENCE_PAGE_AUTH_IMAGE_ID, SEQUENCE_PAGE_IMAGE_ID, SEQUENCE_VERIFIER_CAS_REF, SEQUENCE_VERIFIER_SHA256,
} from '../../materializer/src/sequence-proof-artifact.js'
import { SEQUENCE_BUILD_INPUTS_FILE, sequenceProofInputsDigest } from '../../../tools/sequence-proof-inputs.js'

const root = fileURLToPath(new URL('../../../', import.meta.url))
const pageFixtures = `${root}proofs/sequence/page/fixtures/`
const assets = `${root}packages/materializer/assets/`
const REPAIR = 'stale sequence-proof artifacts: run node tools/build-sequence-proof.mjs'
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')

describe('Committed page-proof artifacts match their sources', () => {
  it('the guest sources are the ones the pinned images were built from', async () => {
    const recorded = JSON.parse(await readFile(`${root}${SEQUENCE_BUILD_INPUTS_FILE}`, 'utf8')) as { inputsSha256: string }
    expect(sequenceProofInputsDigest(root), REPAIR).toBe(recorded.inputsSha256)
  })

  it('the shipped verifier assets are the pinned build and its metered instrumentation', async () => {
    const raw = await readFile(`${assets}sequence-verifier.wasm`)
    const metered = await readFile(`${assets}sequence-verifier-metered.wasm`)
    expect(sha256(raw), REPAIR).toBe(SEQUENCE_VERIFIER_SHA256)
    expect(sha256(metered), REPAIR).toBe(SEQUENCE_METERED_VERIFIER_SHA256)
    expect(casRef(computeCasHash(raw))).toBe(SEQUENCE_VERIFIER_CAS_REF)
    expect(bytesToHex(sha256Sync(instrumentWasmModule(raw).bytes)), REPAIR).toBe(SEQUENCE_METERED_VERIFIER_SHA256)
  })

  it('every committed page receipt was proven by the current page images', async () => {
    const bundle = JSON.parse(await readFile(`${pageFixtures}receipt-bundle.json`, 'utf8')) as {
      images: { project: number[]; authenticate: number[] }
      verifierSha256: string
      files: Record<string, string>
    }
    const repair = 'stale page proof fixtures: run node tools/regenerate-page-proof.mjs'
    expect(bundle.images, repair).toEqual({ project: SEQUENCE_PAGE_IMAGE_ID, authenticate: SEQUENCE_PAGE_AUTH_IMAGE_ID })
    expect(bundle.verifierSha256, repair).toBe(SEQUENCE_VERIFIER_SHA256)
    for (const [name, digest] of Object.entries(bundle.files)) expect(sha256(await readFile(`${pageFixtures}${name}`)), name).toBe(digest)
  })
})
