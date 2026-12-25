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
import {
  SP1_RECEIPT_VERIFIER_CAS_REF, SP1_RECEIPT_VERIFIER_METERED_SHA256, SP1_RECEIPT_VERIFIER_SHA256, SP1_RECEIPT_VERIFIER_SOURCES_SHA256,
} from '../../materializer/src/sp1-receipt-verifier-artifact.js'
import {
  WASI_SP1_AGGREGATOR_ELF_SHA256,
  WASI_SP1_AGGREGATOR_VK,
  WASI_SP1_BASE_ELF_SHA256,
  WASI_SP1_COMPILER_ELF_SHA256,
  WASI_SP1_COMPILER_VK,
  WASI_SP1_GUEST_SOURCES_SHA256,
  WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256,
  WASI_SP1_QUANTUM_ELF_SHA256,
  WASI_SP1_QUANTUM_VK,
  WASI_SP1_REFERENCE_ELF_SHA256,
  WASI_SP1_REFERENCE_VK,
} from '../../materializer/src/sp1-guest-artifacts.js'
import { packedMatches } from '../../../tools/lib/packed-wasm.mjs'
import { embeddedSp1VerifierBefore, embeddedVerifierBefore, receiptVerifierSources, sp1GuestSources, sp1ReceiptVerifierSources } from '../../../tools/lib/receipt-verifier-inputs.js'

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

const SP1_REPAIR = 'stale SP1 receipt checker: run node tools/build-sp1-receipt-verifier.mjs'

it('the pinned SP1 receipt checker was built from its sources as they are', () => {
  expect(sp1ReceiptVerifierSources(root), SP1_REPAIR).toBe(SP1_RECEIPT_VERIFIER_SOURCES_SHA256)
})

it('the shipped SP1 verifier files are the pinned build and its metered form', async () => {
  const raw = await asset('sp1-receipt-verifier.wasm')
  expect(bytesToHex(sha256Sync(raw)), SP1_REPAIR).toBe(SP1_RECEIPT_VERIFIER_SHA256)
  expect(casRef(computeCasHash(raw))).toBe(SP1_RECEIPT_VERIFIER_CAS_REF)
  const metered = await asset('sp1-receipt-verifier-metered.wasm')
  expect(bytesToHex(sha256Sync(metered)), SP1_REPAIR).toBe(SP1_RECEIPT_VERIFIER_METERED_SHA256)
  expect(packedMatches(await readFile(`${root}packages/materializer/src/sp1-receipt-verifier-wasm.ts`, 'utf8'), embeddedSp1VerifierBefore, metered), SP1_REPAIR).toBe(true)
  expect(bytesToHex(sha256Sync(instrumentWasmModule(raw).bytes)), SP1_REPAIR).toBe(SP1_RECEIPT_VERIFIER_METERED_SHA256)
})

const SP1_GUEST_REPAIR = 'stale SP1 guests: run node tools/build-sp1-guests.mjs'

it('the pinned SP1 guests were built from the sources as they are', () => {
  expect(sp1GuestSources(root), SP1_GUEST_REPAIR).toBe(WASI_SP1_GUEST_SOURCES_SHA256)
})

it('all pinned SP1 guest ELF SHA-256 digests and verifying keys are valid distinct 64-hex digests', () => {
  const hex64 = /^[0-9a-f]{64}$/
  const elfDigests = [
    WASI_SP1_BASE_ELF_SHA256,
    WASI_SP1_REFERENCE_ELF_SHA256,
    WASI_SP1_COMPILER_ELF_SHA256,
    WASI_SP1_QUANTUM_ELF_SHA256,
    WASI_SP1_QUANTUM_AOT_BASE_ELF_SHA256,
    WASI_SP1_AGGREGATOR_ELF_SHA256,
  ]
  const vks = [
    WASI_SP1_REFERENCE_VK,
    WASI_SP1_COMPILER_VK,
    WASI_SP1_QUANTUM_VK,
    WASI_SP1_AGGREGATOR_VK,
  ]
  expect(elfDigests).toHaveLength(6)
  expect(vks).toHaveLength(4)
  const allDigests = [...elfDigests, ...vks, WASI_SP1_GUEST_SOURCES_SHA256]
  for (const digest of allDigests) {
    expect(digest).toMatch(hex64)
  }
  expect(new Set(elfDigests).size).toBe(elfDigests.length)
  expect(new Set(vks).size).toBe(vks.length)
  expect(new Set(allDigests).size).toBe(allDigests.length)
})
