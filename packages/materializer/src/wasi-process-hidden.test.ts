import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, decodeUtf8, handOverRun, PROCESS_RULES, RUN_FIELDS, runKey, runOutcome, sha256Sync, stateRun, takeRun, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { runScenario, type Case, type Scenario } from './wasi-process-proof-fixture.js'
import { putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyWasiProcessProof, type WasiProcessRun } from './wasi-process-proof.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/system/cases.json', import.meta.url), 'utf8')) as Case[]
const count: Scenario = cases.find(c => c.name === 'filter-count')!.scenario, place = new Uint8Array(32).fill(0x22)
const hidden = (salt = '11', change: Partial<Scenario> = {}): Promise<WasiProcessRun> => runScenario({ ...count, ...change, saltHex: salt.repeat(32), placeHex: bytesToHex(place) })
const differing = (a: WasiProcessRun, b: WasiProcessRun) => RUN_FIELDS.filter((_, i) => bytesToHex(a.stated.leaves[i]!) !== bytesToHex(b.stated.leaves[i]!))
const image = new Uint8Array(32).fill(7), hiddenPrograms = new Set([bytesToHex(image)]), none = new Uint8Array([1, 0, 0, 0])

describe('hidden process runs', () => {
  it('have a proof that shows a name, and a certificate that shows what it is for and nothing else unasked', async () => {
    const run = await hidden()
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

  it('have no certificate by accident: the owner says what is open', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await hidden()
    await expect(putWasiProcessProof(cas, { proof: none, hiddenProgram: image, run })).rejects.toThrow('WASI_PROCESS_OPEN_FIELDS_MISSING')
    const proof = await putWasiProcessProof(cas, { proof: none, hiddenProgram: image, run, open: ['stdout'] })
    const refuse = (o: Parameters<typeof verifyWasiProcessProof>[2], why: string) => expect(verifyWasiProcessProof(cas, proof, o)).rejects.toThrow(why)
    await refuse({ hiddenPrograms }, 'WASI_PROCESS_PLACE_MISMATCH')
    await refuse({ place: new Uint8Array(32) }, 'WASI_PROCESS_PLACE_MISMATCH')
    // What stays closed can't be expected of it, also if it is so: the certificate shows no way to tell
    await refuse({ place, expect: { program: run.fields.program } }, 'WASI_PROCESS_RUN_MISMATCH')
    // All of it is in order but the proof
    await refuse({ place, expect: { stdout: run.fields.stdout } }, 'WASI_PROCESS_PROGRAM_UNTRUSTED')
    await refuse({ hiddenPrograms, place, expect: { stdout: run.fields.stdout } }, 'WASI_PROCESS_PROOF_INVALID')
  })

  it('are of no use by other rules than this device\'s, nor without saying by which', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), run = await hidden(), other = { ...run.fields, rules: utf8(`${PROCESS_RULES}, but others`) }
    const stated = stateRun(run.invocation.salt, other), proof = await putWasiProcessProof(cas, { proof: none, hiddenProgram: image, run: { ...run, fields: other, stated }, open: [] })
    await expect(verifyWasiProcessProof(cas, proof, { place })).rejects.toThrow('WASI_PROCESS_RULES_MISMATCH')
    const shown = handOverRun(run.stated.leaves, { place: { key: runKey(run.invocation.salt, 'place'), bytes: place } })
    const closed = await putWasiProcessProof(cas, { proof: none, hiddenProgram: image, run: shown })
    await expect(verifyWasiProcessProof(cas, closed, { place })).rejects.toThrow('WASI_PROCESS_RULES_MISMATCH')
    // A public run has them also where they stay closed
    const free = await runScenario(count), name = await putWasiProcessProof(cas, { proof: none, hiddenProgram: image, run: handOverRun(free.stated.leaves, { place: { key: runKey(new Uint8Array(32), 'place'), bytes: new Uint8Array() } }) })
    await expect(verifyWasiProcessProof(cas, name, { hiddenPrograms })).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  })
})

describe('a run that takes other proofs', () => {
  it('has those that hold in its own proof, and no proof where one does not', async () => {
    const at = new URL('../../../proofs/wasm-native/fixtures/private-balance-hidden-program/', import.meta.url), file = (name: string) => new Uint8Array(readFileSync(new URL(name, at)))
    // Checks the proof in its input, of 32 bits of length and a proof, then what the program is known by and the run's name, twice, and exits with the answer plus 10
    const bytes = wat(`(module
      (import "chronolog_proc" "zk_verify" (func $verify (param i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32))) (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 32) (global $n (mut i32) (i32.const 0))
      (func $check (result i32) (call $verify (i32.const 1028) (i32.load (i32.const 1024)) (i32.add (i32.const 1060) (i32.load (i32.const 1024)))
        (i32.sub (i32.sub (global.get $n) (i32.const 36)) (i32.load (i32.const 1024))) (i32.add (i32.const 1028) (i32.load (i32.const 1024)))))
      (func (export "_start") (loop $more
          (i32.store (i32.const 0) (i32.add (i32.const 1024) (global.get $n))) (i32.store (i32.const 4) (i32.const 1048576))
          (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
          (global.set $n (i32.add (global.get $n) (i32.load (i32.const 8)))) (br_if $more (i32.load (i32.const 8))))
        (drop (call $check)) (call $exit (i32.add (i32.const 10) (call $check)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), program = casRef((await putBlobDag(cas, bytes, 'public')).hash)
    const run = (proof: Uint8Array, name: Uint8Array, o: object = {}, by = known) => {
      const input = new Uint8Array(4 + proof.length + 32 + name.length)
      new DataView(input.buffer).setUint32(0, proof.length, true)
      input.set(proof, 4)
      input.set(by, 4 + proof.length)
      input.set(name, 36 + proof.length)
      return runWasiProcessForProof({
        cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 << 20, maxFuel: 100_000_000 },
        inputs: { args: ['check'], stdinBase64: bytesToBase64(input) }, context: {}, partition: 'public', ...o,
      })
    }
    const known = file('program.bin'), proof = file('proof.bin'), name = file('run.bin'), hides = { salt: new Uint8Array(32).fill(1) }
    // A public run and a hidden one alike
    for (const good of [await run(proof, name), await run(proof, name, hides)]) {
      expect(good.output).toMatchObject({ exitCode: 11 })
      // Once, however often it was checked
      expect(bytesToHex(good.fields.given)).toBe(bytesToHex(known) + bytesToHex(sha256Sync(name)))
    }
    const no = 'WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify'
    await expect(run(proof, name.with(0, name[0]! ^ 1))).rejects.toThrow(no)
    await expect(run(proof, name, {}, name)).rejects.toThrow(no)
    await expect(run(proof.with(proof.length - 9, proof.at(-9)! ^ 1), name)).rejects.toThrow(no)
    // Bad arguments are told, and need no proof
    const bad = await run(new Uint8Array(), name)
    expect(bad.output).toMatchObject({ exitCode: 8 })
    expect(bad.fields.given.length).toBe(0)
  }, 60_000)
})
