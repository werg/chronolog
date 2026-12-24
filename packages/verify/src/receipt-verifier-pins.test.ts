/**
 * The committed receipt checker is the build of its sources. Building needs the pinned RISC Zero
 * toolchain and runs only in the process-proof workflow, so a source changed without a rebuild fails
 * here first. Repair: `node tools/build-receipt-verifier.mjs`.
 */
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { casRef, computeCasHash } from '@chronolog/records'
import { instrumentWasmModule } from '../../materializer/src/wasm-sandbox.js'
import {
  RECEIPT_VERIFIER_CAS_REF, RECEIPT_VERIFIER_METERED_SHA256, RECEIPT_VERIFIER_SHA256, RECEIPT_VERIFIER_SOURCES_SHA256,
} from '../../materializer/src/receipt-verifier-artifact.js'
import { packedMatches } from '../../../tools/lib/packed-wasm.mjs'
import { embeddedVerifierBefore, receiptVerifierSources } from '../../../tools/lib/receipt-verifier-inputs.js'

const root = fileURLToPath(new URL('../../../', import.meta.url))
const REPAIR = 'stale receipt checker: run node tools/build-receipt-verifier.mjs'
const asset = (name: string) => readFile(`${root}packages/materializer/assets/${name}`)

it('the pinned receipt checker was built from the sources as they are', () => {
  expect(receiptVerifierSources(root), REPAIR).toBe(RECEIPT_VERIFIER_SOURCES_SHA256)
})

it('the shipped files are the pinned build and its metered form', async () => {
  const raw = await asset('receipt-verifier.wasm')
  expect(bytesToHex(sha256Sync(raw)), REPAIR).toBe(RECEIPT_VERIFIER_SHA256)
  expect(casRef(computeCasHash(raw))).toBe(RECEIPT_VERIFIER_CAS_REF)
  const metered = await asset('receipt-verifier-metered.wasm')
  expect(bytesToHex(sha256Sync(metered)), REPAIR).toBe(RECEIPT_VERIFIER_METERED_SHA256)
  expect(packedMatches(await readFile(`${root}packages/materializer/src/receipt-verifier-wasm.ts`, 'utf8'), embeddedVerifierBefore, metered), REPAIR).toBe(true)
  expect(bytesToHex(sha256Sync(instrumentWasmModule(raw).bytes)), REPAIR).toBe(RECEIPT_VERIFIER_METERED_SHA256)
})
