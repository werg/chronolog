import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { type Case, runScenario, type Scenario } from './wasi-process-proof-fixture.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import {
  parseWasiProcessJournal, putWasiProcessProof, verifyWasiProcessProof, wasiProcessReadsDigest,
  type WasiProcessProof,
} from './wasi-process-proof.js'

/**
 * Differential fixtures shared with `proofs/wasi` (the reference engine's
 * `reference_matches_the_runtime_journals` test): each case pins the journal the runtime's run
 * produces and the witness the guest opens; both proving engines must commit the same bytes.
 */
const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario

describe('wasi-proc-v3 process proof statements', () => {
  it('covers every outcome and the drive, pipe, spawn and recorded-read profile', () => {
    const proven = cases.filter(c => c.journal !== undefined)
    const outcomes = new Set(proven.map(c => parseWasiProcessJournal(c.journal!).outcome))
    expect([...outcomes].sort()).toEqual(['exit', 'fuel_exhausted', 'module_rejected', 'stack_exhausted', 'trapped'])
    expect(cases.some(c => c.unprovable !== undefined)).toBe(true)
    const input = (name: string) => cases.find(c => c.name === name)!.input as { drive: { nodes: unknown[] }; executables: unknown[]; answers: unknown[]; users: unknown[] }
    expect(input('drive-write').drive.nodes.length).toBeGreaterThan(0)
    expect(input('pipe').executables).toHaveLength(2)
    expect(input('reads-log-sql-user').answers).toHaveLength(3)
    expect(input('reads-log-sql-user').users).toHaveLength(4)
  })

  for (const c of cases) {
    it(`commits the reference journal and witness for ${c.name}`, async () => {
      if (c.unprovable !== undefined) {
        await expect(runScenario(c.scenario)).rejects.toThrow(c.unprovable)
        return
      }
      const result = await runScenario(c.scenario)
      expect(result.journal).toBe(c.journal)
      expect(result.input).toEqual(c.input)
      expect(parseWasiProcessJournal(result.journal)).toEqual(result.statement)
      // The journal commits the read set the run observed; a replica checks it like a replay's.
      expect(result.statement.reads).toBe(wasiProcessReadsDigest(result.invocation.salt, result.observed))
    }, 60_000)
  }

  it('charges the exact fuel the runtime meter consumed, across query restarts', async () => {
    for (const name of ['filter-count', 'reads-log-sql-user', 'pipe']) {
      const s = scenario(name)
      const full = await runScenario(s)
      expect(full.statement.outcome).toBe('exit')
      const used = full.statement.fuel.used
      // One unit less than the run needs is exhausted at the limit; the exact amount still exits.
      const exact = await runScenario({ ...s, maxFuel: used })
      expect(exact.statement).toMatchObject({ outcome: 'exit', fuel: { limit: used, used } })
      const short = await runScenario({ ...s, maxFuel: used - 1 })
      expect(short.statement).toMatchObject({ outcome: 'fuel_exhausted', fuel: { limit: used - 1, used: used - 1 } })
    }
  }, 120_000)

  it('commits drive metadata, listings and delete lookups in the read set', async () => {
    const base = scenario('drive-ls-stat')
    const run = await runScenario(base)
    // A changed mtime is a changed read: the journal changes although the bytes are equal.
    const touched = await runScenario({ ...base, drive: { ...base.drive!, updatedAtMs: base.drive!.updatedAtMs! + 1 } })
    expect(touched.statement.reads).not.toBe(run.statement.reads)
    // Listings record their children, so an added sibling is a changed read.
    const sibling = await runScenario({ ...base, drive: { ...base.drive!, files: { ...base.drive!.files, '/notes/z.txt': 'z' } } })
    expect(sibling.statement.reads).not.toBe(run.statement.reads)
    expect(Object.keys(run.observed.entries)).toEqual(expect.arrayContaining(['/notes/a.txt', '/notes/b.txt', '/other.txt']))
    // A listing shows each child's kind and inode, so every listed child is a recorded entry,
    // also when the run stops (here: out of fuel) before it stats any of them.
    for (const name of ['drive-ls-stat', 'drive-fuel']) {
      const { input } = await runScenario(scenario(name))
      const listed = Object.entries(input.drive.dirs).flatMap(([dir, names]) => names.map(n => `${dir === '/' ? '' : dir}/${n}`))
      expect(listed.length).toBeGreaterThan(0)
      expect(Object.keys(input.drive.entries)).toEqual(expect.arrayContaining(listed))
    }
    // Deleting a committed file reads it: the delete commits only against that version.
    const write = await runScenario(scenario('drive-write'))
    expect(write.observed.entries['/other.txt']).toBeTypeOf('string')
  }, 60_000)

  it('rejects journals that are not in canonical form', () => {
    const journal = cases.find(c => c.name === 'filter-count')!.journal!
    expect(() => parseWasiProcessJournal(journal.replace('{"format"', '{ "format"'))).toThrow()
    expect(() => parseWasiProcessJournal(journal.replace('"exitCode":0', '"exitCode":null'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
    expect(() => parseWasiProcessJournal(journal.replace(/"used":\d+/u, '"used":1.5'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
    expect(() => parseWasiProcessJournal(journal.replace('"reads":', '"read":'))).toThrow('WASI_PROCESS_JOURNAL_INVALID')
  })

  it('binds a certificate to the invocation, the disclosed output and reads before the receipt check', async () => {
    const run = await runScenario(scenario('spawn-json'))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const proof = await putWasiProcessProof(cas, {
      engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: new Uint8Array([1, 0, 0, 0]), journal: run.journal,
      executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
    const expectRun = { module: run.statement.module, invocation: run.invocation, output: run.output }
    // Every binding holds, so the only remaining step is the pinned receipt check, which fails
    // closed without the pinned verifier.
    await expect(verifyWasiProcessProof(cas, proof, { expect: expectRun })).rejects.toThrow('WASI_PROCESS_PROOF_VERIFIER_MISMATCH')
    await expect(verifyWasiProcessProof(cas, proof, { expect: expectRun, verifierWasm: utf8('not the verifier') })).rejects.toThrow('WASI_PROCESS_PROOF_VERIFIER_MISMATCH')
    const reject = (p: WasiProcessProof, options: Parameters<typeof verifyWasiProcessProof>[2], code: string) =>
      expect(verifyWasiProcessProof(cas, p, options)).rejects.toThrow(code)
    await reject(proof, { expect: { ...expectRun, module: `cas:sha256-${'0'.repeat(64)}` } }, 'WASI_PROCESS_MODULE_MISMATCH')
    await reject(proof, { expect: { invocation: { ...run.invocation, args: ['tool', 'cat', '/mnt/notes/a.txt'] } } }, 'WASI_PROCESS_INVOCATION_MISMATCH')
    await reject({ ...proof, executables: [] }, { expect: { invocation: run.invocation } }, 'WASI_PROCESS_INVOCATION_MISMATCH')
    await reject(proof, { expect: { output: { ...(run.output as object), exitCode: 1 } } }, 'WASI_PROCESS_OUTPUT_MISMATCH')
    const other = await putWasiProcessProof(cas, { engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: new Uint8Array([1]), journal: run.journal, executables: [], output: { exitCode: 0 } })
    await reject({ ...proof, outputRef: other.outputRef! }, {}, 'WASI_PROCESS_OUTPUT_MISMATCH')
    await reject(proof, { salt: new Uint8Array(32).fill(1) }, 'WASI_PROCESS_READS_MISMATCH')
    await reject({ ...proof, proof: { ...proof.proof, image: '11'.repeat(32) } }, {}, 'WASI_PROCESS_IMAGE_MISMATCH')
    await reject({ ...proof, proof: { ...proof.proof, engine: 'jet' } }, {}, 'WASI_PROCESS_JET_UNTRUSTED')
    await reject({ ...proof, proof: { ...proof.proof, verifierRef: `cas:sha256-${'0'.repeat(64)}` } }, {}, 'WASI_PROCESS_PROOF_FORMAT')
    const jet = { format: 'chronolog-wasi-jet-build/v2', modules: [run.statement.module], maxMemoryBytes: run.statement.maxMemoryBytes, translator: 'sha256:other', imageId: '22'.repeat(32) } as const
    await reject({ ...proof, proof: { ...proof.proof, engine: 'jet', image: jet.imageId, jet } }, { trustedJetImages: new Set([jet.imageId]) }, 'WASI_PROCESS_JET_MISMATCH')
  }, 60_000)
})
