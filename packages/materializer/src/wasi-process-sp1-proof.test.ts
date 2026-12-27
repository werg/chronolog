import { createServer } from 'node:http'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, concatBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { FuelMeter } from './fuel.js'
import { WASI_SP1_AGGREGATOR_VK, WASI_SP1_QUANTUM_VK } from './sp1-guest-artifacts.js'
import { createSp1ProverClient } from './sp1-prover-client.js'
import { ZK_VERIFY_BUDGET } from './wasi-process-verifier.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import {
  compressSp1Receipt, parseWasiProcessBatchJournal,
  parseWasiProcessChainJournal,
  putWasiProcessChainProof,
  verifyWasiProcessBatchProof, verifyWasiProcessChainProof,
  verifyWasiProcessReceipt,

} from './wasi-process-proof.js'

/** A receipt with what it shows: a run's name (`journal.bin`), or the text by which several proofs were taken as one (`journal.json`). */
interface Sp1Fixture { readonly receipt: Uint8Array; readonly vk: Uint8Array; readonly vkHex: string; readonly journal: Uint8Array }
function readSp1Fixture(name: string, journal = 'journal.bin'): Sp1Fixture {
  const file = (of: string) => new Uint8Array(readFileSync(new URL(`../../../proofs/wasi/fixtures/proofs-sp1/${name}/${of}`, import.meta.url))), vk = file('vk.bin')
  return { receipt: file('receipt.bin'), vk, vkHex: bytesToHex(vk), journal: file(journal) }
}
function readSp1TextFixture(name: string): Sp1Fixture & { readonly journalText: string } {
  const fx = readSp1Fixture(name, 'journal.json')
  return { ...fx, journalText: new TextDecoder().decode(fx.journal) }
}

describe('SP1 Hypercube v6.10.0 RV64IM Mode B process proofs (sp1-rv64-wasi/v1)', () => {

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

  it('verifies a real Merkle-paged 3-step Wasm continuation chain (wat/float.wasm, ramRoot_0 -> ramRoot_3) in one receipt', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fx = readSp1TextFixture('chain-3')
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

  it('createSp1ProverClient sends Bearer token on POST routes and supports proveChain', async () => {
    const chainFx = readSp1TextFixture('chain-3')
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
      const item = { receiptHex: bytesToHex(chainFx.receipt), vkFullHex: '00000000', journalHex: bytesToHex(chainFx.journal) }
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
})
