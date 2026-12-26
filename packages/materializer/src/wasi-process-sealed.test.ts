import { readFileSync } from 'node:fs'
import { base64ToBytes, bytesToBase64, decodeUtf8, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { runScenario, scenarioStore, type Case, type Scenario } from './wasi-process-proof-fixture.js'
import {
  openWasiProcessFields, parseWasiProcessSealedJournal, putWasiProcessSealedProof, readWasiProcessOpenings, runWasiProcessForProof, verifyWasiProcessSealedProof,
  WASI_PROCESS_SEALED_FIELDS, type WasiProcessRun,
} from './wasi-process-proof.js'
import { WASI_PROCESS_JET_TRANSLATOR } from './wasi-process-proof-artifact.js'

const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const count: Scenario = cases.find(c => c.name === 'filter-count')!.scenario
const sealed = (salt = '11', change: Partial<Scenario> = {}): Promise<WasiProcessRun> => runScenario({ ...count, ...change, saltHex: salt.repeat(32), purposeHex: '22'.repeat(32) })
const differing = (a: WasiProcessRun, b: WasiProcessRun) => WASI_PROCESS_SEALED_FIELDS.filter(f => a.sealed!.statement.sealed[f] !== b.sealed!.statement.sealed[f])

describe('sealed process runs', () => {
  it('shows what the proof is for, and neither the program nor how it ended nor what it took', async () => {
    const run = await sealed()
    expect(Object.keys(JSON.parse(run.journal) as object)).toEqual(['format', 'profile', 'io', 'rules', 'purpose', 'sealed'])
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
