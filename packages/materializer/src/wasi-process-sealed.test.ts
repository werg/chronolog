import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToBase64, decodeUtf8, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { runScenario, scenarioStore, type Case, type Scenario } from './wasi-process-proof-fixture.js'
import {
  openWasiProcessFields, parseWasiProcessSealedJournal, putWasiProcessSealedProof, readWasiProcessOpenings, runWasiProcessForProof, verifyWasiProcessSealedProof,
  WASI_PROCESS_SEALED_FIELDS, type WasiProcessRun,
} from './wasi-process-proof.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const count: Scenario = cases.find(c => c.name === 'filter-count')!.scenario
const sealed = (salt = '11', change: Partial<Scenario> = {}): Promise<WasiProcessRun> => runScenario({ ...count, ...change, saltHex: salt.repeat(32), purposeHex: '22'.repeat(32) })
const differing = (a: WasiProcessRun, b: WasiProcessRun) => WASI_PROCESS_SEALED_FIELDS.filter(f => a.sealed!.statement.sealed[f] !== b.sealed!.statement.sealed[f])

describe('sealed process runs', () => {
  it('shows what the proof is for, and neither the program nor how it ended nor what it took', async () => {
    const run = await sealed()
    expect(Object.keys(JSON.parse(run.journal) as object)).toEqual(['format', 'reference', 'profile', 'io', 'rules', 'purpose', 'sealed'])
    for (const secret of [run.statement.module, 'exitCode', `${run.statement.fuel.used}`, `${run.statement.fuel.limit}`]) expect(run.journal).not.toContain(secret)
    expect(run.sealed!.statement.purpose).toBe('22'.repeat(32))
  })

  it('commits another input in the input alone, and nothing alike under another salt', async () => {
    const run = await sealed()
    // Two texts of the same length and count: only the input differs
    expect(differing(run, await sealed('11', { stdin: 'HELLO world\nthis is a test\n' }))).toEqual(['input'])
    expect(differing(run, await sealed('33'))).toEqual([...WASI_PROCESS_SEALED_FIELDS])
  })

  it('opens the fields its owner picks, and refuses a changed value, key or place', async () => {
    const salt = new Uint8Array(32).fill(0x11), run = await sealed(), { statement, values } = run.sealed!
    const openings = openWasiProcessFields(salt, values, ['stdout', 'module', 'outcome'])
    const shown = readWasiProcessOpenings(statement, openings)
    expect(Object.keys(shown).sort()).toEqual(['module', 'outcome', 'stdout'])
    expect(JSON.parse(decodeUtf8(shown.module!))).toBe(run.statement.module)
    expect(JSON.parse(decodeUtf8(shown.outcome!))).toEqual({ exitCode: 0, outcome: 'exit' })
    expect(decodeUtf8(shown.stdout!)).toBe((run.output as { stdout: string }).stdout)
    const [stdout, module] = openings as [typeof openings[0], typeof openings[0]]
    const refuse = (o: object) => expect(() => readWasiProcessOpenings(statement, [{ ...stdout, ...o }])).toThrow('WASI_PROCESS_OPENING_MISMATCH')
    refuse({ valueBase64: bytesToBase64(utf8(`${decodeUtf8(base64ToBytes(stdout.valueBase64))}1`)) })
    refuse({ key: module.key })
    refuse({ field: 'stderr' })
    expect(() => readWasiProcessOpenings(statement, [stdout, stdout])).toThrow('WASI_PROCESS_OPENING_INVALID')
  })

  it('takes only the exact journal text', async () => {
    const { journal } = await sealed()
    expect(() => parseWasiProcessSealedJournal(journal.replace('{"format"', '{ "format"'))).toThrow('WASI_PROCESS_JOURNAL_NOT_CANONICAL')
    expect(() => parseWasiProcessSealedJournal(journal.replace('"args"', '"arg"'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
  })

  it('refuses a proof by a system that does not hide, a jet, another purpose and a false opening before it reads the receipt', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await sealed(), purpose = new Uint8Array(32).fill(0x22)
    const openings = openWasiProcessFields(new Uint8Array(32).fill(0x11), run.sealed!.values, ['stdout'])
    const proof = await putWasiProcessSealedProof(cas, { receipt: new Uint8Array([1, 0, 0, 0]), journal: run.journal, openings })
    const refuse = (p: object, why: string, asked = purpose) => expect(verifyWasiProcessSealedProof(cas, { ...proof, ...p }, { purpose: asked })).rejects.toThrow(why)
    await refuse({ profile: 'sp1-rv64-wasi/v1' }, 'WASI_PROCESS_PROOF_DOES_NOT_HIDE')
    await refuse({ image: 'ab'.repeat(32) }, 'WASI_PROCESS_IMAGE_MISMATCH')
    await refuse({}, 'WASI_PROCESS_PURPOSE_MISMATCH', new Uint8Array(32))
    await refuse({ openings: [{ ...openings[0]!, valueBase64: '' }] }, 'WASI_PROCESS_OPENING_MISMATCH')
    // All of it is in order but the receipt
    await refuse({}, 'WASI_PROCESS_PROOF_INVALID')
  })

  it('takes other proofs that hold into its own, and has no proof where one does not', async () => {
    const at = new URL('../../../proofs/wasi/fixtures/proofs/pipeline/', import.meta.url), file = (name: string) => new Uint8Array(readFileSync(new URL(name, at)))
    // Checks the proof in its input, of 32 bits of length and a receipt, then a journal, twice, and exits with the answer plus 10
    const bytes = wat(`(module
      (import "chronolog_proc" "zk_verify" (func $verify (param i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32))) (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 32) (global $n (mut i32) (i32.const 0))
      (func $check (result i32) (call $verify (i32.const 1028) (i32.load (i32.const 1024)) (i32.add (i32.const 1028) (i32.load (i32.const 1024)))
        (i32.sub (i32.sub (global.get $n) (i32.const 4)) (i32.load (i32.const 1024))) (i32.const 0)))
      (func (export "_start") (loop $more
          (i32.store (i32.const 0) (i32.add (i32.const 1024) (global.get $n))) (i32.store (i32.const 4) (i32.const 1048576))
          (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
          (global.set $n (i32.add (global.get $n) (i32.load (i32.const 8)))) (br_if $more (i32.load (i32.const 8))))
        (drop (call $check)) (call $exit (i32.add (i32.const 10) (call $check)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), program = casRef((await putBlobDag(cas, bytes, 'public')).hash)
    const run = (receipt: Uint8Array, journal: Uint8Array, o: object = { salt: new Uint8Array(32).fill(1), purpose: new Uint8Array(32) }) => {
      const input = new Uint8Array(4 + receipt.length + journal.length)
      new DataView(input.buffer).setUint32(0, receipt.length, true)
      input.set(receipt, 4)
      input.set(journal, 4 + receipt.length)
      return runWasiProcessForProof({
        cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 << 20, maxFuel: 100_000_000 },
        inputs: { args: ['check'], stdinBase64: bytesToBase64(input) }, context: {}, partition: 'public', ...o,
      })
    }
    const receipt = file('receipt.bin'), journal = file('journal.json'), good = await run(receipt, journal)
    expect(good.output).toMatchObject({ exitCode: 11 })
    // Once, however often it was checked. The journal says by which image, as each sealed one does
    expect(good.input.proofs).toEqual([{ receiptBase64: bytesToBase64(receipt), journal: decodeUtf8(journal), imageHex: WASI_PROCESS_REFERENCE_IMAGE_ID }])
    expect(good.sealed!.statement.reference).toBe(WASI_PROCESS_REFERENCE_IMAGE_ID)
    expect(good.input.referenceHex).toBe(WASI_PROCESS_REFERENCE_IMAGE_ID)
    const none = 'WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify'
    await expect(run(receipt, utf8(decodeUtf8(journal).replace('"exitCode":0', '"exitCode":1')))).rejects.toThrow(none)
    await expect(run(receipt.with(receipt.length - 9, receipt.at(-9)! ^ 1), journal)).rejects.toThrow(none)
    await expect(run(receipt, journal, {}), 'a public run has no place to say by which image').rejects.toThrow(none)
    // Bad arguments are told, and need no proof
    expect((await run(new Uint8Array(), journal)).output).toMatchObject({ exitCode: 8 })
    expect((await sealed()).input.proofs).toBeUndefined()
  }, 60_000)

  it('takes a translated program only if the run opens what its image says: the program and its memory', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await sealed(), purpose = new Uint8Array(32).fill(0x22), { statement, values } = run.sealed!
    const open = (...fields: Parameters<typeof openWasiProcessFields>[2]) => openWasiProcessFields(new Uint8Array(32).fill(0x11), values, fields)
    const jet = { format: 'chronolog-wasi-jet-build/v2' as const, modules: [run.statement.module], maxMemoryBytes: count.maxMemoryBytes, translator: WASI_PROCESS_JET_TRANSLATOR, imageId: 'ab'.repeat(32) }
    const put = (o: object) => putWasiProcessSealedProof(cas, { receipt: new Uint8Array([1, 0, 0, 0]), journal: run.journal, openings: open('module', 'limits', 'stdout'), jet, ...o })
    const trusted = { purpose, trustedJetImages: new Set([jet.imageId]) }, proof = await put({})
    expect(statement.purpose).toBe('22'.repeat(32))
    // All of it is in order but the receipt
    await expect(verifyWasiProcessSealedProof(cas, proof, trusted)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessSealedProof(cas, proof, { purpose })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(verifyWasiProcessSealedProof(cas, { ...proof, image: 'cd'.repeat(32) }, trusted)).rejects.toThrow('WASI_PROCESS_IMAGE_MISMATCH')
    for (const openings of [open('module', 'stdout'), open('limits', 'stdout')]) {
      await expect(put({ openings })).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
      await expect(verifyWasiProcessSealedProof(cas, { ...proof, openings }, trusted)).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    }
    for (const other of [{ modules: [`cas:sha256-${'0'.repeat(64)}`] }, { maxMemoryBytes: jet.maxMemoryBytes + 65536 }]) await expect(put({ jet: { ...jet, ...other } })).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
  })

  it('has no purpose without a salt, and no functions that only SP1 proves with one', async () => {
    const st = await scenarioStore(count), run = (o: object) => runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', ...o })
    await expect(run({ purpose: new Uint8Array(32).fill(1) })).rejects.toThrow('WASI_PROCESS_PURPOSE_INVALID')
    await expect(run({ salt: new Uint8Array(32).fill(1), allowSp1HostImports: true })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:sealed_sp1')
  })
})
