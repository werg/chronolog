import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, concatBytes, sha256Sync } from '@chronolog/canonical'
import { generateSigningKeyPair } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, deflateRawDeterministic, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { FuelMeter } from './fuel.js'
import { DerivationTable } from './derivation-table.js'
import { type Case, type Scenario, scenarioStore, type ScenarioStore } from './wasi-process-proof-fixture.js'
import { RECEIPT_VERIFIER_CAS_REF } from './receipt-verifier-artifact.js'
import { SP1_RECEIPT_VERIFIER_CAS_REF } from './sp1-receipt-verifier-artifact.js'
import { WASI_SP1_AGGREGATOR_VK, WASI_SP1_COMPILER_VK, WASI_SP1_QUANTUM_VK, WASI_SP1_REFERENCE_VK } from './sp1-guest-artifacts.js'
import { createSp1ProverClient } from './sp1-prover-client.js'
import { installReceiptVerifierModule, wasiProcessReceiptVerifier, ZK_VERIFY_BUDGET } from './wasi-process-verifier.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import {
  adoptWasiProcessBatchProof, adoptWasiProcessProof, compressSp1Receipt, parseWasiProcessBatchJournal,
  parseWasiProcessChainJournal, parseWasiProcessJournal, parseWasiSp1CompileJournal,
  putWasiProcessBatchProof, putWasiProcessChainProof, putWasiProcessProof, putWasiSp1CompileProof,
  runWasiProcessForProof, signWasiSp1VkAttestation,
  verifyWasiProcessBatchProof, verifyWasiProcessChainProof, verifyWasiProcessProof,
  verifyWasiProcessReceipt, verifyWasiSp1CompileProof, wasiProcessBatchProofBundle,
  wasiProcessChainProofBundle, wasiProcessProofBundle, wasiSp1CompileProofBundle, WASI_SP1_BASE_HOST_REF,
  type WasiProcessProof, type WasiProcessSp1Build,
} from './wasi-process-proof.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario

const FIXTURE_CASES = ['notes', 'filter-upper', 'drive-cat', 'pipeline', 'call-fork', 'fuel-limits', 'pipe', 'drive-mv-dir'] as const

function readSp1Fixture(name: string): {
  readonly receipt: Uint8Array
  readonly vk: Uint8Array
  readonly vkHex: string
  readonly journal: Uint8Array
  readonly journalText: string
} {
  const dir = new URL(`../../../proofs/wasi/fixtures/proofs-sp1/${name}/`, import.meta.url)
  const receipt = new Uint8Array(readFileSync(new URL('receipt.bin', dir)))
  const vk = new Uint8Array(readFileSync(new URL('vk.bin', dir)))
  const journal = new Uint8Array(readFileSync(new URL('journal.json', dir)))
  return { receipt, vk, vkHex: bytesToHex(vk), journal, journalText: new TextDecoder().decode(journal) }
}

const PINNED_SP1_BASE_HOST = WASI_SP1_BASE_HOST_REF
const PINNED_SP1_COMPILER = 'chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0'

async function sp1Certificate(
  st: ScenarioStore,
  name: (typeof FIXTURE_CASES)[number],
  overrides: { readonly receipt?: Uint8Array; readonly vkHex?: string; readonly build?: Partial<WasiProcessSp1Build> } = {},
): Promise<{ readonly proof: WasiProcessProof; readonly vkHex: string }> {
  const fx = readSp1Fixture(name)
  const run = await runWasiProcessForProof({
    cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
  })
  expect(fx.journalText).toBe(run.journal)
  const vkHex = overrides.vkHex ?? fx.vkHex
  const sp1: WasiProcessSp1Build = {
    format: 'chronolog-wasi-sp1-build/v1',
    modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
    maxMemoryBytes: run.statement.maxMemoryBytes,
    compiler: PINNED_SP1_COMPILER,
    baseHost: PINNED_SP1_BASE_HOST,
    vkHash: vkHex,
    ...overrides.build,
  }
  const proof = await putWasiProcessProof(st.cas, {
    profile: 'sp1-rv64-wasi/v1',
    engine: 'aot',
    image: vkHex,
    sp1,
    receipt: overrides.receipt ?? fx.receipt,
    journal: run.journal,
    executables: run.invocation.executables,
    output: run.output,
    reads: run.observed,
  })
  return { proof, vkHex }
}

describe('SP1 Hypercube v6.10.0 RV64IM Mode B process proofs (sp1-rv64-wasi/v1)', () => {
  for (const name of FIXTURE_CASES) {
    it(`verifies the GPU-proved ${name} STARK receipt with deterministic fuel and adopts it in claims-only mode`, async () => {
      const st = await scenarioStore(scenario(name))
      const { proof, vkHex } = await sp1Certificate(st, name)
      const trustedJetImages = new Set([vkHex])

      const first = new FuelMeter(ZK_VERIFY_BUDGET)
      const second = new FuelMeter(ZK_VERIFY_BUDGET)
      const v1 = await verifyWasiProcessProof(st.cas, proof, { trustedJetImages, fuel: first })
      const v2 = await verifyWasiProcessProof(st.cas, proof, { trustedJetImages, fuel: second })
      expect(first.used).toBe(second.used)
      expect(first.used).toBeGreaterThan(50_000)
      expect(first.used).toBeLessThan(ZK_VERIFY_BUDGET)
      expect(v1.statement).toEqual(parseWasiProcessJournal(readSp1Fixture(name).journalText))
      expect(v2.statement).toEqual(v1.statement)

      // Exact fuel boundary: one unit less fails with fuel exhaustion.
      await expect(verifyWasiProcessProof(st.cas, proof, { trustedJetImages, fuel: new FuelMeter(first.used - 1) }))
        .rejects.toThrow(/fuel/iu)

      // Full adoption via adoptWasiProcessProof and DerivationTable claims-only mode.
      const adopted = await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof, { trustedJetImages })
      expect(adopted.statement.outcome).toBe('exit')

      const table = new DerivationTable({
        cas: st.cas,
        sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) },
        allowed: new Set([st.fn]),
        policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 },
        proofs: () => [proof],
        processProofs: { trustedJetImages },
      })
      const request = { fn: st.fn, inputs: st.inputs, context: st.context }
      await table.resolve(request)
      expect(table.known(request)).toMatchObject({ basis: 'proven', output: adopted.output })
    }, 120_000)
  }

  it('rejects untrusted VKs, build metadata mismatches, verifier cross-wiring, and tampered receipts/journals/VKs', async () => {
    const st = await scenarioStore(scenario('notes'))
    const fx = readSp1Fixture('notes')
    const otherFx = readSp1Fixture('filter-upper')
    const { proof, vkHex } = await sp1Certificate(st, 'notes')
    const trusted = new Set([vkHex])

    // Untrusted VK
    await expect(verifyWasiProcessProof(st.cas, proof)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(verifyWasiProcessProof(st.cas, proof, { trustedJetImages: new Set([otherFx.vkHex]) })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')

    // Cross-wired verifierRef (RISC Zero verifierRef on an SP1 certificate)
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, verifierRef: RECEIPT_VERIFIER_CAS_REF } }, { trustedJetImages: trusted }))
      .rejects.toThrow('WASI_PROCESS_PROOF_FORMAT')
    expect(proof.proof.verifierRef).toBe(SP1_RECEIPT_VERIFIER_CAS_REF)

    // Mismatched SP1 build metadata
    if (proof.proof.profile !== 'sp1-rv64-wasi/v1' || proof.proof.engine !== 'aot') throw new Error('expected sp1 aot profile')
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, sp1: { ...proof.proof.sp1, modules: [`cas:sha256-${'0'.repeat(64)}`] } } }, { trustedJetImages: trusted }))
      .rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, sp1: { ...proof.proof.sp1, maxMemoryBytes: 1024 } } }, { trustedJetImages: trusted }))
      .rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, sp1: { ...proof.proof.sp1, baseHost: 'not-a-sha256' } } }, { trustedJetImages: trusted }))
      .rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, sp1: { ...proof.proof.sp1, compiler: '' } } }, { trustedJetImages: trusted }))
      .rejects.toThrow('WASI_PROCESS_JET_MISMATCH')

    // Tampered receipt byte
    const tamperedReceipt = fx.receipt.slice()
    tamperedReceipt[tamperedReceipt.length - 17]! ^= 1
    await expect(verifyWasiProcessReceipt({ receipt: tamperedReceipt, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Truncated receipt
    await expect(verifyWasiProcessReceipt({ receipt: fx.receipt.slice(0, 64), journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Trailing byte (reject_trailing_bytes)
    await expect(verifyWasiProcessReceipt({ receipt: concatBytes(fx.receipt, new Uint8Array([0])), journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Non-Compressed SP1Proof discriminant (0 = Core) rejected pre-deserialization
    const coreTagged = fx.receipt.slice()
    coreTagged[0] = 0
    await expect(verifyWasiProcessReceipt({ receipt: coreTagged, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Wrong journal (another run's journal)
    await expect(verifyWasiProcessReceipt({ receipt: fx.receipt, journal: otherFx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Tampered VK hash (1 bit flipped) & all-zero VK hash & missing image
    const wrongVk = fx.vk.slice()
    wrongVk[0]! ^= 1
    await expect(verifyWasiProcessReceipt({ receipt: fx.receipt, journal: fx.journal, image: wrongVk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt: fx.receipt, journal: fx.journal, image: new Uint8Array(32) }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt: fx.receipt, journal: fx.journal }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // Static module installation path (workerd)
    const staticBytes = readFileSync(new URL('../assets/sp1-receipt-verifier-metered.wasm', import.meta.url))
    expect(bytesToHex(sha256Sync(staticBytes)).length).toBe(64)
    installReceiptVerifierModule(await WebAssembly.compile(staticBytes), 'sp1-rv64-wasi/v1')
    const verifier = await wasiProcessReceiptVerifier('sp1-rv64-wasi/v1')
    verifier.verify({ receipt: fx.receipt, journal: fx.journal, image: fx.vk }, { maxReceiptBytes: 2 * 1024 * 1024 })
  }, 120_000)

  it('compresses receipts with CGZ1 (< 1 MiB) and verifies them inside a WASI process via chronolog_proc.zk_verify', async () => {
    const fx = readSp1Fixture('notes')
    const cgz = compressSp1Receipt(fx.receipt)
    expect(cgz.length).toBeLessThan(900 * 1024)
    expect(cgz.slice(0, 4)).toEqual(new Uint8Array([0x43, 0x47, 0x5a, 0x31]))

    // Direct verifier accepts CGZ1 and rejects bit flips in Adler-32 trailer, trailing bytes, or zip-bomb declared size.
    await verifyWasiProcessReceipt({ receipt: cgz, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' })
    const badLast = cgz.slice()
    badLast[badLast.length - 1]! ^= 1
    await expect(verifyWasiProcessReceipt({ receipt: badLast, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt: concatBytes(cgz, new Uint8Array([0])), journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    const bomb = cgz.slice()
    new DataView(bomb.buffer).setUint32(4, 16 * 1024 * 1024, true)
    await expect(verifyWasiProcessReceipt({ receipt: bomb, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1' }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')

    // In-OS chronolog_proc.zk_verify inside a real executeWasiProcV3 guest!
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const data = (bytes: Uint8Array) => [...bytes].map(b => `\\${b.toString(16).padStart(2, '0')}`).join('')
    const runInOs = async (receipt: Uint8Array, journal: Uint8Array, image: Uint8Array | null) => {
      const jOff = Math.ceil(receipt.length / 8) * 8
      const iOff = Math.ceil((jOff + journal.length) / 8) * 8
      const imgData = image === null ? '' : `(data (i32.const ${iOff}) "${data(image)}")`
      const imgPtr = image === null ? 0 : iOff
      const wasm = wat(`(module
        (import "chronolog_proc" "zk_verify" (func $verify (param i32 i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 32)
        (data (i32.const 0) "${data(receipt)}")
        (data (i32.const ${jOff}) "${data(journal)}")
        ${imgData}
        (func (export "_start") (call $exit (i32.add (i32.const 10)
          (call $verify (i32.const 0) (i32.const ${receipt.length}) (i32.const ${jOff}) (i32.const ${journal.length}) (i32.const ${imgPtr}))))))`)
      const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
      const res = await executeWasiProcV3({
        cas,
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000 },
        inputs: { args: ['sp1-zk'] }, context: {}, partition: 'public',
      })
      return (res.output as { exitCode: number }).exitCode - 10
    }
    expect(await runInOs(cgz, fx.journal, fx.vk)).toBe(1)
    expect(await runInOs(badLast, fx.journal, fx.vk)).toBe(0)
    expect(await runInOs(cgz, fx.journal, null)).toBe(-2)
  }, 120_000)

  it('verifies the GPU-proved cxx-exceptions lowered C++ program on SP1 Mode B', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const cxxWasm = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))
    const dir = new URL('../../../proofs/wasi/fixtures/proofs-sp1/cxx-exceptions/', import.meta.url)
    const receipt = new Uint8Array(readFileSync(new URL('receipt.bin', dir)))
    const vk = new Uint8Array(readFileSync(new URL('vk.bin', dir)))
    const vkHex = bytesToHex(vk)
    const journal = new TextDecoder().decode(readFileSync(new URL('journal.json', dir)))

    const program = casRef((await putBlobDag(cas, cxxWasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 100_000_000, maxMemoryBytes: 16 * 1024 * 1024 }
    const inputs = { args: ['cxx'], stdin: '', cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public' })
    expect(journal).toBe(run.journal)

    const certificate = (bytes: Uint8Array) => putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1',
      engine: 'aot',
      image: vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [run.statement.module],
        maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER,
        baseHost: PINNED_SP1_BASE_HOST,
        vkHash: vkHex,
      },
      receipt: bytes,
      journal: run.journal,
      executables: run.invocation.executables,
      output: run.output,
      reads: run.observed,
    })
    const adopted = await adoptWasiProcessProof(cas, 'public', descriptor, inputs, await certificate(receipt), { trustedJetImages: new Set([vkHex]) })
    expect(adopted.output).toMatchObject({ exitCode: 0, stdout: 'start\ncleanup:.\ncaught:.\nint ok\n' })
    expect(adopted.output).toEqual(run.output)
    const changed = receipt.slice()
    changed[changed.length - 1]! ^= 1
    await expect(adoptWasiProcessProof(cas, 'public', descriptor, inputs, await certificate(changed), { trustedJetImages: new Set([vkHex]) })).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)

  it('verifies a recursive SP1 batch proof (3 runs folded into 1 receipt) in a single verifier call', async () => {
    const dir = new URL('../../../proofs/wasi/fixtures/proofs-sp1/batch-3/', import.meta.url)
    const receipt = new Uint8Array(readFileSync(new URL('receipt.bin', dir)))
    const aggVk = bytesToHex(new Uint8Array(readFileSync(new URL('vk.bin', dir))))
    const journal = new Uint8Array(readFileSync(new URL('journal.json', dir)))
    expect(receipt.length).toBeLessThan(900 * 1024)

    const childNames = ['notes', 'pipeline', 'call-fork'] as const
    const runs = childNames.map(n => {
      const fx = readSp1Fixture(n)
      return { vk: fx.vkHex, journal: fx.journal }
    })

    const fuel = new FuelMeter(ZK_VERIFY_BUDGET)
    const stmt = await verifyWasiProcessBatchProof({ receipt, journal, aggregatorVk: aggVk, runs }, { fuel })
    expect(stmt).toEqual(parseWasiProcessBatchJournal(journal))
    expect(stmt.runs.length).toBe(3)
    expect(fuel.used).toBeLessThan(400_000)

    // Refuses wrong child journal, reordered runs, or tampered batch receipt.
    const swapped = [runs[1]!, runs[0]!, runs[2]!]
    await expect(verifyWasiProcessBatchProof({ receipt, journal, aggregatorVk: aggVk, runs: swapped }))
      .rejects.toThrow('WASI_PROCESS_BATCH_MISMATCH')
    const badReceipt = receipt.slice()
    badReceipt[badReceipt.length - 1]! ^= 1
    await expect(verifyWasiProcessBatchProof({ receipt: badReceipt, journal, aggregatorVk: aggVk, runs }))
      .rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)

  it('verifies universal SP1 reference guest (notes-ref) with zero trustedJetImages allowlist', async () => {
    const st = await scenarioStore(scenario('notes'))
    const fx = readSp1Fixture('notes-ref')
    expect(fx.vkHex).toBe(WASI_SP1_REFERENCE_VK)
    const run = await runWasiProcessForProof({
      cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic,
    })
    expect(fx.journalText).toBe(run.journal)
    const proof = await putWasiProcessProof(st.cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'reference', image: WASI_SP1_REFERENCE_VK,
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables,
      output: run.output, reads: run.observed,
    })
    // Zero trustedJetImages and zero vkAttestations!
    const adopted = await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)
    expect(adopted.output).toEqual(run.output)
    await expect(verifyWasiProcessProof(st.cas, { ...proof, proof: { ...proof.proof, image: '0'.repeat(64) } }))
      .rejects.toThrow('WASI_PROCESS_IMAGE_MISMATCH')
  }, 120_000)

  it('verifies provable chronolog_proc.inflate_raw on SP1 Mode B', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sp1-ext/inflate-smoke.wasm', import.meta.url)))
    const fx = readSp1Fixture('inflate-smoke')
    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const payload = deflateRawDeterministic(new TextEncoder().encode('Chronolog deterministic SP1 Mode B inflate_raw!\n'.repeat(64)))
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 50_000_000, maxMemoryBytes: 524_288 }
    const inputs = { args: ['inflate-smoke'], stdinBase64: bytesToBase64(payload), cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    // Default posix/v1 profile still refuses inflate_raw (preserving RISC Zero contract)
    await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.inflate_raw')
    // SP1 host-extension opt-in produces exact matching journal & verifies!
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', allowSp1HostImports: true })
    expect(fx.journalText).toBe(run.journal)
    const proof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      },
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const adopted = await adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, { trustedJetImages: new Set([fx.vkHex]) })
    expect(adopted.output).toMatchObject({ exitCode: 0, stdout: 'Chronolog deterministic SP1 Mode B inflate_raw!\n'.repeat(64) })
  }, 120_000)

  it('verifies a provable recursive chronolog_proc.zk_verify WASI job (zk-verify-smoke verifying notes inside SP1)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sp1-ext/zk-verify-smoke.wasm', import.meta.url)))
    const notesFx = readSp1Fixture('notes')
    const fx = readSp1Fixture('zk-verify-smoke')
    const hdr = new Uint8Array(8)
    const dv = new DataView(hdr.buffer)
    dv.setUint32(0, notesFx.receipt.length, true)
    dv.setUint32(4, notesFx.journal.length, true)
    const stdinBytes = concatBytes(hdr, notesFx.vk, notesFx.receipt, notesFx.journal)

    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 100_000_000, maxMemoryBytes: 2 * 1024 * 1024 }
    const inputs = { args: ['zk-verify-smoke'], stdinBase64: bytesToBase64(stdinBytes), cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    // Default posix/v1 profile refuses zk_verify
    await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
    // SP1 recursive host-extension opt-in produces the exact bit-identical journal (including ZK_VERIFY_FUEL = 20_000_000)!
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', allowSp1HostImports: true })
    expect(fx.journalText).toBe(run.journal)
    expect(run.output).toMatchObject({ exitCode: 0, stdout: 'zk_verify=1\n' })
    const proof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      },
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const trusted = { trustedJetImages: new Set([fx.vkHex]) }
    expect((await verifyWasiProcessProof(cas, proof, trusted)).output).toEqual(run.output)
    // It shows that the notes were proved, and not that this is what the program was handed: no answer for a device that would run it
    await expect(adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, trusted)).rejects.toThrow('WASI_PROCESS_TAKES_PROOFS')
  }, 120_000)

  it('in-OS zk command verifies SP1 reference, SP1 Mode B (--vk), and recursive SP1 batch bundles', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const zkBytes = new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url)))
    const zkProg = casRef((await putBlobDag(cas, zkBytes, 'public')).hash)
    const runZk = async (args: string[], stdin = '') => {
      const res = await executeWasiProcV3({
        cas,
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: zkProg, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000 },
        inputs: { args: ['zk', ...args], stdin }, context: {}, partition: 'public',
      })
      return res.output as { exitCode: number; stdout: string; stderr: string }
    }

    // `zk sp1-image` prints pinned reference & aggregator VKs
    const img = await runZk(['sp1-image'])
    expect(img.exitCode).toBe(0)
    expect(img.stdout).toContain(`reference ${WASI_SP1_REFERENCE_VK}`)
    expect(img.stdout).toContain(`aggregator ${WASI_SP1_AGGREGATOR_VK}`)

    // 1. SP1 reference bundle (no --vk required!)
    const stRef = await scenarioStore(scenario('notes'), cas)
    const refFx = readSp1Fixture('notes-ref')
    const refRun = await runWasiProcessForProof({ cas, descriptor: stRef.descriptor, inputs: stRef.inputs, context: stRef.context, partition: 'public', queryTopic: stRef.queryTopic })
    const refCert = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'reference', image: WASI_SP1_REFERENCE_VK,
      receipt: refFx.receipt, journal: refFx.journalText, executables: refRun.invocation.executables, output: refRun.output, reads: refRun.observed,
    })
    const refOut = await runZk(['verify', '-'], JSON.stringify(await wasiProcessProofBundle(cas, refCert)))
    expect(refOut.exitCode, refOut.stderr).toBe(0)
    expect(refOut.stdout).toContain('verified ')

    // 2. SP1 Mode B bundle (requires --vk; refuses without it)
    const { proof: aotCert, vkHex: notesVk } = await sp1Certificate(stRef, 'notes')
    const aotBundle = JSON.stringify(await wasiProcessProofBundle(cas, aotCert))
    expect((await runZk(['verify', '-'], aotBundle)).exitCode).toBe(1)
    const aotOut = await runZk(['verify', '-', '--vk', notesVk], aotBundle)
    expect(aotOut.exitCode, aotOut.stderr).toBe(0)
    expect(aotOut.stdout).toContain('verified ')

    // 3. Recursive 3-in-1 SP1 batch bundle (pinned aggregator VK, 1 zk_verify call!)
    const batchFx = readSp1Fixture('batch-3')
    const entries = await Promise.all((['notes', 'pipeline', 'call-fork'] as const).map(async name => {
      const st = await scenarioStore(scenario(name), cas)
      const run = await runWasiProcessForProof({ cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
      const fx = readSp1Fixture(name)
      return {
        engine: 'aot' as const, image: fx.vkHex, journal: fx.journalText, executables: run.invocation.executables,
        output: run.output, reads: run.observed,
        sp1: {
          format: 'chronolog-wasi-sp1-build/v1' as const,
          modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
          maxMemoryBytes: run.statement.maxMemoryBytes, compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
        },
      }
    }))
    const batchCert = await putWasiProcessBatchProof(cas, {
      receipt: batchFx.receipt, batchJournal: batchFx.journalText, aggregatorVk: WASI_SP1_AGGREGATOR_VK, entries,
    })
    const batchOut = await runZk(['verify', '-'], JSON.stringify(await wasiProcessBatchProofBundle(cas, batchCert)))
    expect(batchOut.exitCode, batchOut.stderr).toBe(0)
    expect(batchOut.stdout).toContain('verified batch (3 runs)')

    // 4. Proof-carrying Mode B compile bundle (pinned compiler VK, zero extra allowlists!)
    const compileFx = readSp1Fixture('compile-notes')
    const compileCert = await putWasiSp1CompileProof(cas, {
      receipt: compileFx.receipt, journal: compileFx.journalText, compilerVk: WASI_SP1_COMPILER_VK,
    })
    const compileOut = await runZk(['verify', '-'], JSON.stringify(await wasiSp1CompileProofBundle(cas, compileCert)))
    expect(compileOut.exitCode, compileOut.stderr).toBe(0)
    expect(compileOut.stdout).toContain('verified compile ')

    // 5. Real 3-step Merkle-paged Wasm quantum chain bundle (pinned aggregator VK + --step-vk WASI_SP1_QUANTUM_VK)
    const chainFx = readSp1Fixture('chain-3')
    const chainCert = await putWasiProcessChainProof(cas, {
      receipt: chainFx.receipt, chainJournal: chainFx.journalText, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })
    const chainBundle = JSON.stringify(await wasiProcessChainProofBundle(cas, chainCert))
    const chainOut = await runZk(['verify', '-', '--step-vk', WASI_SP1_QUANTUM_VK], chainBundle)
    expect(chainOut.exitCode, chainOut.stderr).toBe(0)
    expect(chainOut.stdout).toContain('verified chain (3 steps)')
    // Refuses wrong --step-vk
    expect((await runZk(['verify', '-', '--step-vk', '0'.repeat(64)], chainBundle)).exitCode).toBe(1)
  }, 180_000)

  it('createSp1ProverClient talks to warm worker HTTP API, builds certificates, and adopts via on-log VK attestation', async () => {
    const st = await scenarioStore(scenario('notes'))
    const fx = readSp1Fixture('notes')
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
    const sp1: WasiProcessSp1Build = {
      format: 'chronolog-wasi-sp1-build/v1',
      modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
      maxMemoryBytes: run.statement.maxMemoryBytes, compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
    }
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        res.setHeader('content-type', 'application/json')
        if (req.method === 'GET' && req.url === '/health') {
          res.end(JSON.stringify({ ok: true, baseHost: PINNED_SP1_BASE_HOST }))
        } else if (req.method === 'POST' && req.url === '/vk') {
          res.end(JSON.stringify({ vkHash: fx.vkHex, stampedElfSha256: '1'.repeat(64), baseHost: PINNED_SP1_BASE_HOST, modules: sp1.modules, compileMs: 1.1, setupMs: 120 }))
        } else if (req.method === 'POST' && req.url === '/prove') {
          res.end(JSON.stringify({
            proof: { profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex, compressed: true, sp1 },
            vkHex: fx.vkHex, journal: fx.journalText, receiptHex: bytesToHex(fx.receipt),
          }))
        } else {
          res.statusCode = 404
          res.end(JSON.stringify({ error: 'not found' }))
        }
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    try {
      const addr = server.address() as { port: number }
      const client = createSp1ProverClient(`http://127.0.0.1:${addr.port}`)
      expect(await client.health()).toEqual({ ok: true, baseHost: PINNED_SP1_BASE_HOST })
      expect((await client.vk(run.input)).vkHash).toBe(fx.vkHex)
      const { certificate, sp1: provedSp1 } = await client.proveRun(st.cas, run)
      const kp = await generateSigningKeyPair()
      const attestation = await signWasiSp1VkAttestation(provedSp1, bytesToHex(kp.publicKey), kp.privateKey)
      const adopted = await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, certificate, {
        vkAttestations: [attestation], trustedVkSigners: '*',
      })
      expect(adopted.output).toEqual(run.output)
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  }, 120_000)

  it('adoptWasiProcessBatchProof verifies shared batch STARK once across all 3 runs', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const batchFx = readSp1Fixture('batch-3')
    const items = await Promise.all((['notes', 'pipeline', 'call-fork'] as const).map(async name => {
      const st = await scenarioStore(scenario(name), cas)
      const run = await runWasiProcessForProof({ cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
      const fx = readSp1Fixture(name)
      const sp1: WasiProcessSp1Build = {
        format: 'chronolog-wasi-sp1-build/v1',
        modules: [...new Set([run.statement.module, ...run.invocation.executables.map(e => e.module)])].sort(),
        maxMemoryBytes: run.statement.maxMemoryBytes, compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      }
      return { st, run, fx, sp1 }
    }))
    const batchCert = await putWasiProcessBatchProof(cas, {
      receipt: batchFx.receipt, batchJournal: batchFx.journalText, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
      entries: items.map(i => ({
        engine: 'aot' as const, image: i.fx.vkHex, journal: i.fx.journalText,
        executables: i.run.invocation.executables, output: i.run.output, reads: i.run.observed, sp1: i.sp1,
      })),
    })
    const verifiedBatches = new Map()
    const trustedJetImages = new Set(items.map(i => i.fx.vkHex))
    const f1 = new FuelMeter(8_000_000)
    const a1 = await adoptWasiProcessBatchProof(cas, 'public', items[0]!.st.descriptor, items[0]!.st.inputs, batchCert, { trustedJetImages, verifiedBatches, fuel: f1 })
    expect(a1.output).toEqual(items[0]!.run.output)
    expect(f1.used).toBeGreaterThan(200_000)
    // Runs 2 and 3 reuse the verified batch STARK verdict: near-zero fuel (< 5k)!
    const f2 = new FuelMeter(8_000_000)
    const a2 = await adoptWasiProcessBatchProof(cas, 'public', items[1]!.st.descriptor, items[1]!.st.inputs, batchCert, { trustedJetImages, verifiedBatches, fuel: f2 })
    expect(a2.output).toEqual(items[1]!.run.output)
    expect(f2.used).toBeLessThan(10_000)
    const f3 = new FuelMeter(8_000_000)
    const a3 = await adoptWasiProcessBatchProof(cas, 'public', items[2]!.st.descriptor, items[2]!.st.inputs, batchCert, { trustedJetImages, verifiedBatches, fuel: f3 })
    expect(a3.output).toEqual(items[2]!.run.output)
    expect(f3.used).toBeLessThan(10_000)
  }, 120_000)

  it('verifies proof-carrying Mode B compilation (wasi-sp1-compiler -> stampedElfSha256)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fx = readSp1Fixture('compile-notes')
    expect(fx.vkHex).toBe(WASI_SP1_COMPILER_VK)
    const cert = await putWasiSp1CompileProof(cas, {
      receipt: fx.receipt, journal: fx.journalText, compilerVk: WASI_SP1_COMPILER_VK,
    })
    const fuel1 = new FuelMeter(8_000_000), fuel2 = new FuelMeter(8_000_000)
    const stmt = await verifyWasiSp1CompileProof(cas, cert, { fuel: fuel1, expectedBaseHost: WASI_SP1_BASE_HOST_REF })
    await verifyWasiSp1CompileProof(cas, cert, { fuel: fuel2, expectedBaseHost: WASI_SP1_BASE_HOST_REF })
    expect(fuel1.used).toBe(fuel2.used)
    expect(stmt).toEqual(parseWasiSp1CompileJournal(fx.journalText))
    expect(stmt.baseHost).toBe(WASI_SP1_BASE_HOST_REF)
    expect(stmt.maxMemoryBytes).toBe(1048576)
    expect(stmt.stampedElfSha256).toMatch(/^[0-9a-f]{64}$/u)

    // Refuses wrong baseHost, untrusted compilerVk, or tampered receipt
    await expect(verifyWasiSp1CompileProof(cas, cert, { expectedBaseHost: `sha256:${'0'.repeat(64)}` }))
      .rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    await expect(verifyWasiSp1CompileProof(cas, { ...cert, compilerVk: '0'.repeat(64) }))
      .rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const bad = fx.receipt.slice()
    bad[bad.length - 1]! ^= 1
    const badCert = await putWasiSp1CompileProof(cas, { receipt: bad, journal: fx.journalText })
    await expect(verifyWasiSp1CompileProof(cas, badCert)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)

  it('verifies a real Merkle-paged 3-step Wasm continuation chain (wat/float.wasm, ramRoot_0 -> ramRoot_3) in one receipt', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fx = readSp1Fixture('chain-3')
    expect(fx.vkHex).toBe(WASI_SP1_AGGREGATOR_VK)
    const cert = await putWasiProcessChainProof(cas, {
      receipt: fx.receipt, chainJournal: fx.journalText, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })
    const fuel1 = new FuelMeter(8_000_000), fuel2 = new FuelMeter(8_000_000)
    const stmt = await verifyWasiProcessChainProof(cas, cert, {
      fuel: fuel1,
      trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]),
      expect: {
        fromStep: 0,
        toStep: 2,
        startRamRoot: '3f19ac396750eff4908460104264c3c0c8a50b962127c15b0bce4e3c2a1a4776',
        endRamRoot: '0b300eac425090992de18ea60b3b40428aa8bcb557e3660e49706bef2fa326e2',
        startCheckpointRoot: '69290b8588026ba3ad60f6e1d99f29448ee0de5823dff7507096315e564a25b3',
        endCheckpointRoot: '562a01aac740b883b4152614e3f3656a6b23b76abc8cd5081284b3ef630ae246',
      },
    })
    await verifyWasiProcessChainProof(cas, cert, { fuel: fuel2, trustedStepVks: new Set([WASI_SP1_QUANTUM_VK]) })
    expect(fuel1.used).toBe(fuel2.used)
    expect(stmt).toEqual(parseWasiProcessChainJournal(fx.journalText))
    expect(stmt.stepsCount).toBe(3)
    expect(stmt.totalFuelUsed).toBe(4821)
    expect(stmt.stepVks).toEqual([WASI_SP1_QUANTUM_VK, WASI_SP1_QUANTUM_VK, WASI_SP1_QUANTUM_VK])

    // Refuses wrong endRamRoot, untrusted step VK, or tampered chain receipt
    await expect(verifyWasiProcessChainProof(cas, cert, { expect: { endRamRoot: '00'.repeat(32) } }))
      .rejects.toThrow('WASI_PROCESS_CHAIN_MISMATCH')
    await expect(verifyWasiProcessChainProof(cas, cert, { trustedStepVks: new Set(['00'.repeat(32)]) }))
      .rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const bad = fx.receipt.slice()
    bad[bad.length - 1]! ^= 1
    const badCert = await putWasiProcessChainProof(cas, { receipt: bad, chainJournal: fx.journalText })
    await expect(verifyWasiProcessChainProof(cas, badCert)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)

  it('authorizes Mode B execution via proof-carrying WasiSp1CompileProof + trustedVkBindings (zero allowlist or VK attestation)', async () => {
    const st = await scenarioStore(scenario('notes'))
    const compileFx = readSp1Fixture('compile-notes')
    const compileStmt = parseWasiSp1CompileJournal(compileFx.journalText)
    const compileCert = await putWasiSp1CompileProof(st.cas, {
      receipt: compileFx.receipt, journal: compileFx.journalText, compilerVk: WASI_SP1_COMPILER_VK,
    })
    const { proof, vkHex } = await sp1Certificate(st, 'notes', {
      build: { stampedElfSha256: compileStmt.stampedElfSha256 },
    })
    const trustedVkBindings = new Map([[compileStmt.stampedElfSha256, vkHex]])

    // Succeeds with ZERO trustedJetImages and ZERO vkAttestations!
    const adopted = await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof, {
      compileProofs: [compileCert],
      trustedVkBindings,
    })
    expect(adopted.statement.outcome).toBe('exit')

    // Refuses when trustedVkBindings is missing or maps to another VK
    await expect(verifyWasiProcessProof(st.cas, proof, { compileProofs: [compileCert] }))
      .rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(verifyWasiProcessProof(st.cas, proof, {
      compileProofs: [compileCert],
      trustedVkBindings: new Map([[compileStmt.stampedElfSha256, '0'.repeat(64)]]),
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    // Refuses when stampedElfSha256 is absent from sp1 build metadata
    const { proof: noElfProof } = await sp1Certificate(st, 'notes')
    await expect(verifyWasiProcessProof(st.cas, noElfProof, {
      compileProofs: [compileCert],
      trustedVkBindings,
    })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
  }, 120_000)

  it('proves hardened CGZ1 validation in chronolog_proc.zk_verify inside SP1 (valid=1, bit-flipped=0, truncated=0)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sp1-ext/zk-verify-neg.wasm', import.meta.url)))
    const notesFx = readSp1Fixture('notes')
    const fx = readSp1Fixture('zk-verify-neg')
    const badReceipt = notesFx.receipt.slice()
    badReceipt[badReceipt.length - 1]! ^= 1
    const truncReceipt = notesFx.receipt.slice(0, 8)
    const stdin = new Uint8Array(32 + 16 + notesFx.journal.length + notesFx.receipt.length + badReceipt.length + truncReceipt.length)
    const dv = new DataView(stdin.buffer)
    stdin.set(notesFx.vk, 0)
    dv.setUint32(32, notesFx.journal.length, true)
    dv.setUint32(36, notesFx.receipt.length, true)
    dv.setUint32(40, badReceipt.length, true)
    dv.setUint32(44, truncReceipt.length, true)
    let off = 48
    stdin.set(notesFx.journal, off); off += notesFx.journal.length
    stdin.set(notesFx.receipt, off); off += notesFx.receipt.length
    stdin.set(badReceipt, off); off += badReceipt.length
    stdin.set(truncReceipt, off)

    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 200_000_000, maxMemoryBytes: 8 * 1024 * 1024 }
    const inputs = { args: ['zk-neg'], stdinBase64: bytesToBase64(stdin), cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', allowSp1HostImports: true })
    expect(run.output).toMatchObject({ exitCode: 0, stdout: '100\n' })
    expect(fx.journalText).toBe(run.journal)
    const proof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      },
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const trusted = { trustedJetImages: new Set([fx.vkHex]) }
    expect((await verifyWasiProcessProof(cas, proof, trusted)).output).toEqual(run.output)
    // It shows that the notes were proved, and not that this is what the program was handed: no answer for a device that would run it
    await expect(adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, trusted)).rejects.toThrow('WASI_PROCESS_TAKES_PROOFS')
  }, 120_000)

  it('verifies heavy multi-shard Rust sorting workload (heavy-sum-sort 32 KiB)', async () => {
    const fx = readSp1Fixture('heavy-sum-sort')
    const fuel1 = new FuelMeter(ZK_VERIFY_BUDGET)
    const fuel2 = new FuelMeter(ZK_VERIFY_BUDGET)
    await verifyWasiProcessReceipt({ receipt: fx.receipt, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1', fuel: fuel1 })
    await verifyWasiProcessReceipt({ receipt: fx.receipt, journal: fx.journal, image: fx.vk }, { profile: 'sp1-rv64-wasi/v1', fuel: fuel2 })
    expect(fuel1.used).toBe(fuel2.used)
    expect(fuel1.used).toBeLessThan(ZK_VERIFY_BUDGET)
    // The runtime says the same of the same run, its fuel too: the lines are those of `build_heavy_sum_sort_stdin` (`stamp_sp1.rs`)
    let state = 0x9e37_79b9_7f4a_7c15n, stdin = ''
    while (stdin.length < 32768) {
      state = BigInt.asUintN(64, state ^ state << 13n)
      state ^= state >> 7n
      state = BigInt.asUintN(64, state ^ state << 17n)
      stdin += `${(state >> 32n).toString(16).padStart(8, '0')}-${(state & 0xff_ffffn).toString(16).padStart(6, '0')}\n`
    }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = casRef((await putBlobDag(cas, new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sum.wasm', import.meta.url))), 'public')).hash)
    const run = await runWasiProcessForProof({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 200_000_000, maxMemoryBytes: 16 * 1024 * 1024 },
      inputs: { args: ['sum', '--sort'], stdin, cwd: '/mnt', timeMs: 1_765_584_000_000, intentId: '5f'.repeat(32) }, context: {}, partition: 'public',
    })
    expect(run.output).toMatchObject({ exitCode: 0 })
    expect(run.journal).toBe(fx.journalText)
  }, 120_000)

  it('createSp1ProverClient sends Bearer token on POST routes and supports proveChain', async () => {
    const chainFx = readSp1Fixture('chain-3')
    const seenAuth: string[] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        res.setHeader('content-type', 'application/json')
        if (req.method === 'POST') {
          seenAuth.push(req.headers.authorization ?? '')
          if (req.headers.authorization !== 'Bearer secret-xyz') {
            res.statusCode = 401
            res.end(JSON.stringify({ error: 'unauthorized' }))
            return
          }
        }
        if (req.method === 'POST' && req.url === '/prove-chain') {
          res.end(JSON.stringify({
            aggregatorVk: WASI_SP1_AGGREGATOR_VK,
            journal: chainFx.journalText,
            receiptHex: bytesToHex(chainFx.receipt),
          }))
        } else {
          res.statusCode = 404
          res.end(JSON.stringify({ error: 'not found' }))
        }
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    try {
      const addr = server.address() as { port: number }
      const item = { receiptHex: bytesToHex(chainFx.receipt), vkFullHex: '00000000', journal: chainFx.journalText }
      const unauth = createSp1ProverClient(`http://127.0.0.1:${addr.port}`)
      await expect(unauth.proveChain([item])).rejects.toThrow('401')
      const authed = createSp1ProverClient(`http://127.0.0.1:${addr.port}`, { bearerToken: 'secret-xyz' })
      const res = await authed.proveChain([item])
      expect(res.aggregatorVk).toBe(WASI_SP1_AGGREGATOR_VK)
      expect(res.journal).toBe(chainFx.journalText)
      expect(res.receipt).toEqual(chainFx.receipt)
      expect(seenAuth).toEqual(['', 'Bearer secret-xyz'])
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  }, 30_000)

  it('verifies provable chronolog_proc.cas_get & cas_put on SP1 Mode B via SP1X admittedCas trailer', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const seedHash = await cas.put(new TextEncoder().encode('chronolog-sp1-cas-payload'), [], 'public')
    const wasm = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sp1-ext/cas-get-smoke.wasm', import.meta.url)))
    const fx = readSp1Fixture('cas-get-smoke')
    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 50_000_000, maxMemoryBytes: 524_288 }
    const inputs = { args: ['cas-get-smoke'], stdin: '', cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    // Default posix/v1 profile still refuses cas_get/cas_put
    await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: { seed: casRef(seedHash) }, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.cas_get')
    // SP1 host-extension opt-in captures admittedCas and matches the GPU-proved journal bit-for-bit!
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: { seed: casRef(seedHash) }, partition: 'public', allowSp1HostImports: true })
    expect(run.input.admittedCas?.length).toBeGreaterThanOrEqual(1)
    expect(fx.journalText).toBe(run.journal)
    const proof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      },
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const adopted = await adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, { trustedJetImages: new Set([fx.vkHex]) })
    expect(String((adopted.output as { stdout?: string }).stdout)).toMatch(/^chronolog-sp1-cas-payload:[0-9a-f]{64}\n$/u)
  }, 120_000)

  it('verifies provable exact fflate level-6 chronolog_proc.deflate_raw on SP1 Mode B', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/sp1-ext/deflate-smoke.wasm', import.meta.url)))
    const fx = readSp1Fixture('deflate-smoke')
    const payload = new TextEncoder().encode('Chronolog exact fflate level-6 deflate_raw inside SP1!\n'.repeat(32) + '{"a":1,"b":[1,2,3,4,5,6,7,8,9]}\n')
    const expectedHex = `${bytesToHex(deflateRawDeterministic(payload, 6))}\n`
    const program = casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 50_000_000, maxMemoryBytes: 524_288 }
    const inputs = { args: ['deflate-smoke'], stdinBase64: bytesToBase64(payload), cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) }
    // Default posix/v1 still refuses deflate_raw
    await expect(runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public' }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.deflate_raw')
    const run = await runWasiProcessForProof({ cas, descriptor, inputs, context: {}, partition: 'public', allowSp1HostImports: true })
    expect(fx.journalText).toBe(run.journal)
    const proof = await putWasiProcessProof(cas, {
      profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: fx.vkHex,
      sp1: {
        format: 'chronolog-wasi-sp1-build/v1', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes,
        compiler: PINNED_SP1_COMPILER, baseHost: PINNED_SP1_BASE_HOST, vkHash: fx.vkHex,
      },
      receipt: fx.receipt, journal: fx.journalText, executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const adopted = await adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, { trustedJetImages: new Set([fx.vkHex]) })
    expect(adopted.output).toMatchObject({ exitCode: 0, stdout: expectedHex })
  }, 120_000)

  it('verifies a Mode B AOT-compiled 3-step quantum chain (wasi-sp1-quantum-aot -> chain-aot-3 over mTLS)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fx = readSp1Fixture('chain-aot-3')
    expect(fx.vkHex).toBe(WASI_SP1_AGGREGATOR_VK)
    const aotStepVk = '12ae7078ba0cd75f66fe8309f2ade3675b1e8a66d551ab595e7da655de7a6f50'
    const cert = await putWasiProcessChainProof(cas, {
      receipt: fx.receipt, chainJournal: fx.journalText, aggregatorVk: WASI_SP1_AGGREGATOR_VK,
    })
    // The aggregator takes steps by any key: without a word on theirs only those of the pinned guest count
    await expect(verifyWasiProcessChainProof(cas, cert)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const stmt = await verifyWasiProcessChainProof(cas, cert, {
      trustedStepVks: new Set([aotStepVk]),
      expect: {
        fromStep: 0,
        toStep: 2,
        startRamRoot: '3f19ac396750eff4908460104264c3c0c8a50b962127c15b0bce4e3c2a1a4776',
        endRamRoot: '0b300eac425090992de18ea60b3b40428aa8bcb557e3660e49706bef2fa326e2',
      },
    })
    expect(stmt.stepsCount).toBe(3)
    expect(stmt.totalFuelUsed).toBe(4821)
    expect(stmt.stepVks).toEqual([aotStepVk, aotStepVk, aotStepVk])
  }, 120_000)
})
