import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, decodeUtf8, handOverRun, hexToBytes, PROCESS_RULES, RUN_FIELDS, type RunField, runKey, runOutcome, sha256Sync, stateRun, takeRun, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { runScenario, scenarioStore, type Case, type Scenario } from './wasi-process-proof-fixture.js'
import { putShownWasiProcessProof, putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyWasiProcessProof, type WasiProcessJetBuild, type WasiProcessRun } from './wasi-process-proof.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const count: Scenario = cases.find(c => c.name === 'filter-count')!.scenario, place = new Uint8Array(32).fill(0x22)
const hidden = (salt = '11', change: Partial<Scenario> = {}): Promise<WasiProcessRun> => runScenario({ ...count, ...change, saltHex: salt.repeat(32), placeHex: bytesToHex(place) }, hexToBytes(WASI_PROCESS_REFERENCE_IMAGE_ID))
const differing = (a: WasiProcessRun, b: WasiProcessRun) => RUN_FIELDS.filter((_, i) => bytesToHex(a.stated.leaves[i]!) !== bytesToHex(b.stated.leaves[i]!))
const REFERENCE = { profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID } as const, none = new Uint8Array([1, 0, 0, 0])

describe('hidden process runs', () => {
  it('have a proof that shows a name, and a certificate that shows what it is for and nothing else unasked', async () => {
    const run = await hidden()
    // The image by which it could take other proofs is there also when it took none: who sees the proof isn't told which
    expect(bytesToHex(run.journal)).toBe(bytesToHex(run.stated.run) + WASI_PROCESS_REFERENCE_IMAGE_ID)
    expect(run.fields.given.length).toBe(0)
    const shown = showWasiProcessRun(run, []), read = takeRun(shown)!
    expect(Object.keys(read.open).sort()).toEqual(['place', 'rules'])
    expect(read.open.place!.bytes).toEqual(place)
    for (const field of RUN_FIELDS.filter(f => f !== 'place' && f !== 'rules' && run.fields[f].length > 4)) expect(Buffer.from(shown).includes(Buffer.from(run.fields[field])), field).toBe(false)
  })

  it('are alike to nobody else under another salt, and differ in one leaf for another input', async () => {
    const run = await hidden()
    // Two texts of the same length and count: only the input differs
    expect(differing(run, await hidden('11', { stdin: 'HELLO world\nthis is a test\n' }))).toEqual(['input'])
    expect(differing(run, await hidden('33'))).toEqual([...RUN_FIELDS])
  })

  it('open the fields that their owner picks', async () => {
    const run = await hidden(), { open } = takeRun(showWasiProcessRun(run, ['stdout', 'program', 'outcome']))!
    expect(Object.keys(open).sort()).toEqual(['outcome', 'place', 'program', 'rules', 'stdout'])
    expect(casRef(bytesToHex(open.program!.bytes))).toBe(run.module)
    expect(open.outcome!.bytes).toEqual(runOutcome('exit'))
    expect(decodeUtf8(open.stdout!.bytes)).toBe((run.output as { stdout: string }).stdout)
    expect(open.stdout!.key).toEqual(runKey(new Uint8Array(32).fill(0x11), 'stdout'))
  })

  it('have no certificate by accident: the owner says what is open, and SP1, which hides nothing, proves none', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await hidden()
    await expect(putWasiProcessProof(cas, { ...REFERENCE, receipt: none, run })).rejects.toThrow('WASI_PROCESS_OPEN_FIELDS_MISSING')
    await expect(putWasiProcessProof(cas, { ...REFERENCE, profile: 'sp1-rv64-wasi/v1', receipt: none, run, open: ['stdout'] })).rejects.toThrow('WASI_PROCESS_PROOF_DOES_NOT_HIDE')
    // One that hides nothing has a proof by SP1 as well
    const st = await scenarioStore(count), shown = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    await expect(putWasiProcessProof(cas, { ...REFERENCE, profile: 'sp1-rv64-wasi/v1', receipt: none, run: shown })).resolves.toMatchObject({ proof: { profile: 'sp1-rv64-wasi/v1' } })
    const proof = await putWasiProcessProof(cas, { ...REFERENCE, receipt: none, run, open: ['stdout'] })
    const refuse = (o: Parameters<typeof verifyWasiProcessProof>[2], why: string) => expect(verifyWasiProcessProof(cas, proof, o)).rejects.toThrow(why)
    await refuse({}, 'WASI_PROCESS_PLACE_MISMATCH')
    await refuse({ place: new Uint8Array(32) }, 'WASI_PROCESS_PLACE_MISMATCH')
    // What stays closed can't be expected of it, also if it is so: the certificate shows no way to tell
    await refuse({ place, expect: { program: run.fields.program } }, 'WASI_PROCESS_RUN_MISMATCH')
    // All of it is in order but the receipt
    await refuse({ place, expect: { stdout: run.fields.stdout } }, 'WASI_PROCESS_PROOF_INVALID')
  })

  it('are of no use by other rules than this device\'s, nor without saying by which', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await hidden(), other = { ...run.fields, rules: utf8(`${PROCESS_RULES}, but others`) }
    const stated = stateRun(run.invocation.salt, other), proof = await putWasiProcessProof(cas, { ...REFERENCE, receipt: none, run: { ...run, fields: other, stated, journal: stated.run }, open: [] })
    await expect(verifyWasiProcessProof(cas, proof, { place })).rejects.toThrow('WASI_PROCESS_RULES_MISMATCH')
    const shown = handOverRun(run.stated.leaves, { place: { key: runKey(run.invocation.salt, 'place'), bytes: place } })
    const closed = await putShownWasiProcessProof(cas, { ...REFERENCE, receipt: none, shown, journal: run.stated.run })
    await expect(verifyWasiProcessProof(cas, closed, { place })).rejects.toThrow('WASI_PROCESS_RULES_MISMATCH')
    // A public run has them also where they stay closed
    const free = await runScenario(count), name = await putShownWasiProcessProof(cas, { ...REFERENCE, receipt: none, shown: handOverRun(free.stated.leaves, { place: { key: runKey(new Uint8Array(32), 'place'), bytes: new Uint8Array() } }), journal: free.stated.run })
    await expect(verifyWasiProcessProof(cas, name)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  })

  it('are proved by a translated program only if they open what its image says: the program and its memory', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await hidden()
    const jet: WasiProcessJetBuild = { format: 'chronolog-wasi-jet-build/v2', modules: [run.module], maxMemoryBytes: count.maxMemoryBytes, translator: WASI_PROCESS_JET_TRANSLATOR, imageId: 'ab'.repeat(32) }
    const put = (open: RunField[], o: Partial<WasiProcessJetBuild> = {}) => putWasiProcessProof(cas, { profile: 'risc0-wasi/v1', engine: 'jet', image: jet.imageId, receipt: none, run, open, jet: { ...jet, ...o } })
    const trusted = { place, trustedJetImages: new Set([jet.imageId]) }, proof = await put(['program', 'limits', 'stdout'])
    // All of it is in order but the receipt
    await expect(verifyWasiProcessProof(cas, proof, trusted)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessProof(cas, proof, { place })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    for (const open of [['program', 'stdout'], ['limits', 'stdout']] as RunField[][]) {
      await expect(put(open)).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
      const { runRef } = await putWasiProcessProof(cas, { ...REFERENCE, receipt: none, run, open })
      await expect(verifyWasiProcessProof(cas, { ...proof, runRef }, trusted)).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    }
    for (const other of [{ modules: [`cas:sha256-${'0'.repeat(64)}`] }, { maxMemoryBytes: jet.maxMemoryBytes + 65536 }]) await expect(put(['program', 'limits'], other)).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
  })

  it('have no salt with functions that only SP1 proves', async () => {
    const st = await scenarioStore(count)
    await expect(runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', salt: new Uint8Array(32).fill(1), allowSp1HostImports: true }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:hidden_sp1')
  })
})

describe('a run that takes other proofs', () => {
  it('has those that hold in its own proof, and no proof where one does not', async () => {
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
    const run = (receipt: Uint8Array, journal: Uint8Array, o: object = {}) => {
      const input = new Uint8Array(4 + receipt.length + journal.length)
      new DataView(input.buffer).setUint32(0, receipt.length, true)
      input.set(receipt, 4)
      input.set(journal, 4 + receipt.length)
      return runWasiProcessForProof({
        cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 << 20, maxFuel: 100_000_000 },
        inputs: { args: ['check'], stdinBase64: bytesToBase64(input) }, context: {}, partition: 'public', ...o,
      })
    }
    const receipt = file('receipt.bin'), journal = file('journal.bin'), hides = { salt: new Uint8Array(32).fill(1) }
    // A public run and a hidden one alike
    for (const good of [await run(receipt, journal), await run(receipt, journal, hides)]) {
      expect(good.output).toMatchObject({ exitCode: 11 })
      // Once, however often it was checked. The journal says by which image
      expect(good.input.proofs).toEqual([{ receiptBase64: bytesToBase64(receipt), journalHex: bytesToHex(journal), imageHex: WASI_PROCESS_REFERENCE_IMAGE_ID }])
      expect(bytesToHex(good.journal)).toBe(bytesToHex(good.stated.run) + WASI_PROCESS_REFERENCE_IMAGE_ID)
      expect(good.fields.given.length).toBe(64)
    }
    const no = 'WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify'
    await expect(run(receipt, journal.with(0, journal[0]! ^ 1))).rejects.toThrow(no)
    await expect(run(receipt, utf8('{}'))).rejects.toThrow(no)
    await expect(run(receipt.with(receipt.length - 9, receipt.at(-9)! ^ 1), journal)).rejects.toThrow(no)
    // Bad arguments are told, and need no proof
    const bad = await run(new Uint8Array(), journal)
    expect(bad.output).toMatchObject({ exitCode: 8 })
    // A public run without other proofs shows its name alone
    expect([bad.input.proofs, bad.fields.given.length, bad.journal.length]).toEqual([undefined, 0, 32])
  }, 60_000)

  it('names each SP1 proof that an SP1 guest took, by the key that the program gave', async () => {
    const at = new URL('../../../proofs/wasi/fixtures/', import.meta.url), file = (name: string) => new Uint8Array(readFileSync(new URL(name, at)))
    const receipt = file('proofs-sp1/batch-3/receipt.bin'), journal = file('proofs-sp1/batch-3/journal.json'), key = file('proofs-sp1/batch-3/vk.bin')
    // Reads a key, four lengths, a journal and three receipts, and prints what it was told of each
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), program = casRef((await putBlobDag(cas, file('sp1-ext/zk-verify-neg.wasm'), 'public')).hash)
    const run = (...receipts: Uint8Array[]) => runWasiProcessForProof({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 8 << 20, maxFuel: 200_000_000 },
      inputs: { args: ['check'], stdinBase64: bytesToBase64(Buffer.concat([key, new Uint8Array(new Uint32Array([journal.length, ...receipts.map(r => r.length)]).buffer), journal, ...receipts])) },
      context: {}, partition: 'public', allowSp1HostImports: true,
    })
    const good = await run(receipt, receipt, receipt)
    expect(good.output).toMatchObject({ exitCode: 0, stdout: '111\n' })
    expect(bytesToHex(good.fields.given)).toBe(bytesToHex(key) + bytesToHex(sha256Sync(journal)))
    // The run rests on no image but those it names: its journal is its name
    expect(good.journal).toEqual(good.stated.run)
    expect(good.input.byHex).toBe('0'.repeat(64))
    // An SP1 guest can't show that a receipt is none, nor check one of RISC Zero
    for (const other of [receipt.with(-1, receipt.at(-1)! ^ 1), receipt.slice(0, 8), file('proofs/notes-jet/receipt.bin')]) {
      await expect(run(receipt, receipt, other)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
    }
  }, 60_000)
})
