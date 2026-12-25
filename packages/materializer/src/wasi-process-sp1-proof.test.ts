import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, concatBytes, sha256Sync } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { FuelMeter } from './fuel.js'
import { DerivationTable } from './derivation-table.js'
import { type Case, type Scenario, scenarioStore, type ScenarioStore } from './wasi-process-proof-fixture.js'
import { RECEIPT_VERIFIER_CAS_REF } from './receipt-verifier-artifact.js'
import { SP1_RECEIPT_VERIFIER_CAS_REF } from './sp1-receipt-verifier-artifact.js'
import { installReceiptVerifierModule, wasiProcessReceiptVerifier, ZK_VERIFY_BUDGET } from './wasi-process-verifier.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import {
  adoptWasiProcessProof, compressSp1Receipt, parseWasiProcessBatchJournal, parseWasiProcessJournal,
  putWasiProcessProof, runWasiProcessForProof, verifyWasiProcessBatchProof, verifyWasiProcessProof,
  verifyWasiProcessReceipt,
  type WasiProcessProof, type WasiProcessSp1Build,
} from './wasi-process-proof.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario

const FIXTURE_CASES = ['notes', 'filter-upper', 'drive-cat', 'pipeline', 'call-fork', 'fuel-limits'] as const

function readSp1Fixture(name: (typeof FIXTURE_CASES)[number]): {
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

const PINNED_SP1_BASE_HOST = `sha256:${'a'.repeat(64)}`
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
    if (proof.proof.profile !== 'sp1-rv64-wasi/v1') throw new Error('expected sp1 profile')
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

    const proof = await putWasiProcessProof(cas, {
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
      receipt,
      journal: run.journal,
      executables: run.invocation.executables,
      output: run.output,
      reads: run.observed,
    })
    const adopted = await adoptWasiProcessProof(cas, 'public', descriptor, inputs, proof, { trustedJetImages: new Set([vkHex]) })
    expect(adopted.output).toMatchObject({ exitCode: 0, stdout: 'start\ncleanup:.\ncaught:.\nint ok\n' })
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
})
