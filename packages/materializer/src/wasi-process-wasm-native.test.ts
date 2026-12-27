/**
 * Our own proofs of WebAssembly (docs/WASM_NATIVE_PROOFS.md) as certificates. The proofs are in proofs/wasm-native/fixtures (`node tools/make-wasm-native-proofs.ts`); the many refusals that need
 * no certificate are in proofs/wasm-native/checker/tests/refusals.rs. A device takes these proofs without being told to, so each of the nearest wrong ones has its refusal here.
 */
import { existsSync, readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, type RunField, stateRun, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { FuelMeter } from './fuel.js'
import { RECEIPT_VERIFIER_CAS_REF } from './receipt-verifier-artifact.js'
import { type Case, FIXTURES, runScenario, type Scenario, scenarioStore } from './wasi-process-proof-fixture.js'
import {
  adoptWasiProcessProof, putWasiProcessProof, verifyWasiProcessProof, verifyWasiProcessReceipt, type VerifyWasiProcessProofOptions, wasiProcessProofBundle, type WasiProcessProof, type WasiProcessRun,
} from './wasi-process-proof.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { ZK_VERIFY_BUDGET } from './wasi-process-verifier.js'

const cases = JSON.parse(readFileSync(`${FIXTURES}/../../system/cases.json`, 'utf8')) as Case[]
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario
/** The same without salt and place: what a derivation asks. */
const asked = (name: string): Scenario => { const { saltHex: _salt, placeHex: _place, ...rest } = scenario(name); return rest }
const at = (name: string, file: string) => `${FIXTURES}/../../wasm-native/fixtures/${name}/${file}`
const fixture = (name: string) => {
  const file = (of: string) => new Uint8Array(readFileSync(at(name, of)))
  return { receipt: file('proof.bin'), run: file('run.bin'), ...(existsSync(at(name, 'program.bin')) ? { program: bytesToHex(file('program.bin')) } : {}) }
}
const none = new Uint8Array(32)
const changed = (bytes: Uint8Array, i: number) => bytes.with(i, bytes[i]! ^ 1)
const module = (run: WasiProcessRun) => run.module.slice('cas:sha256-'.length)

/** A run's proof as a certificate, in a store that has the program. */
async function certified(name: string, run: WasiProcessRun, o: { readonly cas?: ContentAddressedStore; readonly open?: readonly RunField[]; readonly receipt?: Uint8Array } = {}): Promise<{ cas: ContentAddressedStore; proof: WasiProcessProof }> {
  const cas = o.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() }), { program, receipt } = fixture(name)
  await putBlobDag(cas, new Uint8Array(readFileSync(`${FIXTURES}/${scenario(name.replace(/-(?:public|hidden|system).*/u, '')).module}`)), 'public')
  const by = program === undefined ? { engine: 'program', image: module(run) } as const : { engine: 'hidden-program', image: program } as const
  // The native prover takes no proofs into a run, so its journal is the run's name alone
  const proof = await putWasiProcessProof(cas, { profile: 'wasm-native/v1', ...by, receipt: o.receipt ?? receipt, run: { ...run, journal: run.stated.run }, ...(o.open === undefined ? {} : { open: o.open }) })
  return { cas, proof }
}
const table = (st: Awaited<ReturnType<typeof scenarioStore>>, proof: WasiProcessProof, rejected: unknown[] = []) => new DerivationTable({
  cas: st.cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([st.fn]),
  policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 }, proofs: () => [proof], onProofRejected: (_, error) => { rejected.push(error) },
})

describe('Wasm-native process proofs (wasm-native/v1)', () => {
  for (const name of ['private-balance', 'private-notes']) {
    it(`of ${name} are the answer to a derivation, for a device that was told nothing`, async () => {
      const st = await scenarioStore(asked(name)), run = await runScenario(asked(name))
      expect(bytesToHex(fixture(`${name}-public`).run), 'both provers name the run alike').toBe(bytesToHex(run.stated.run))
      const { proof } = await certified(`${name}-public`, run, { cas: st.cas })
      const first = new FuelMeter(ZK_VERIFY_BUDGET), again = new FuelMeter(ZK_VERIFY_BUDGET)
      const verdict = await verifyWasiProcessProof(st.cas, proof, { fuel: first })
      expect(verdict.hiding).toBe('own-claim')
      expect(await verifyWasiProcessProof(st.cas, proof, { fuel: again })).toEqual(verdict)
      expect(first.used).toBe(again.used)
      await expect(verifyWasiProcessProof(st.cas, proof, { fuel: new FuelMeter(first.used - 1) })).rejects.toThrow(/fuel/iu)

      const adopted = await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)
      expect(adopted.output).toEqual(run.output)
      const request = { fn: st.fn, inputs: st.inputs, context: st.context }, derivations = table(st, proof)
      await derivations.resolve(request)
      expect(derivations.known(request)).toMatchObject({ basis: 'proven', output: run.output })
    }, 120_000)
  }

  it('of runs that read files answer while the files are as they were, and no longer', async () => {
    const claims = async (st: Awaited<ReturnType<typeof scenarioStore>>, proof: WasiProcessProof) => {
      const rejected: unknown[] = [], request = { fn: st.fn, inputs: st.inputs, context: st.context }, derivations = table(st, proof, rejected)
      await derivations.resolve(request).catch(() => undefined)
      const known = derivations.known(request)
      return known === undefined ? rejected.map(String).join() : { basis: known.basis, output: known.output }
    }
    const cat = asked('drive-cat'), st = await scenarioStore(cat), run = await runScenario(cat), { proof } = await certified('drive-cat-system', run, { cas: st.cas })
    expect(bytesToHex(fixture('drive-cat-system').run), 'both provers name the run alike').toBe(bytesToHex(run.stated.run))
    expect(run.output).toMatchObject({ exitCode: 0, stdout: 'alpha\nbeta\n' })
    expect(await claims(st, proof)).toEqual({ basis: 'proven', output: run.output })
    const withFile = (path: string, text: string) => scenarioStore({ ...cat, drive: { ...cat.drive!, files: { ...cat.drive!.files, [path]: text } } }, st.cas)
    // One that it didn't read may change; one that it read may not
    expect(await claims(await withFile('/other.txt', 'changed\n'), proof)).toEqual({ basis: 'proven', output: run.output })
    expect(await claims(await withFile('/notes/a.txt', 'gamma\n'), proof)).toContain('WASI_PROCESS_READS_STALE')
    // What it says that it read is a part of the run: with today's file in its place it is another run, which nobody proved
    const today = await runScenario({ ...cat, drive: { ...cat.drive!, files: { ...cat.drive!.files, '/notes/a.txt': 'gamma\n' } } })
    for (const o of [{ reads: today.fields.reads }, { stdout: today.fields.stdout }, { effects: utf8('{}') }]) {
      const fields = { ...run.fields, ...o }, lie = await certified('drive-cat-system', { ...run, fields, stated: stateRun(none, fields) }, { cas: st.cas })
      expect(await claims(st, lie.proof), Object.keys(o)[0]).toContain('WASI_PROCESS_')
    }

    const files = asked('package-files'), of = await scenarioStore(files), read = await runScenario(files), packages = await certified('package-files-system', read, { cas: of.cas })
    expect(await claims(of, packages.proof)).toEqual({ basis: 'proven', output: read.output })
    // Another file in a package makes it another package
    const tool = files.packages!.tool!, other = await scenarioStore({ ...files, packages: { ...files.packages, tool: { ...tool, files: { ...tool.files, 'share/note': 'another\n' } } } }, of.cas)
    expect(await claims(other, packages.proof)).toContain('WASI_PROCESS_INVOCATION_MISMATCH')
    // Each only by its own proof
    expect(await claims(st, (await certified('drive-cat-system', run, { cas: st.cas, receipt: fixture('package-files-system').receipt })).proof)).toContain('WASI_PROCESS_PROOF')
  }, 240_000)

  it('answer no other question, and no device takes a wrong one', async () => {
    const name = 'private-balance', st = await scenarioStore(asked(name)), run = await runScenario(asked(name)), { receipt } = fixture(`${name}-public`)
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const refused = async (proof: WasiProcessProof, why: string) => {
      await expect(adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof), why).rejects.toThrow(why)
      const rejected: unknown[] = [], derivations = table(st, proof, rejected)
      await derivations.resolve(request).catch(() => undefined)
      expect(derivations.known(request), why).toBeUndefined()
      expect(rejected.map(String).join()).toContain(why)
    }
    const { proof } = await certified(`${name}-public`, run, { cas: st.cas })
    // Another output under the leaves of the real run is no run at all. Stated anew it is one, well formed and false, and nobody has a proof of it
    const fields = { ...run.fields, stdout: utf8('a lie') }
    await expect(certified(`${name}-public`, { ...run, fields }, { cas: st.cas })).rejects.toThrow('WASI_PROCESS_RUN_INVALID')
    await refused((await certified(`${name}-public`, { ...run, fields, stated: stateRun(none, fields) }, { cas: st.cas })).proof, 'WASI_PROCESS_PROOF')
    const older = { ...run.fields, rules: utf8('other rules') }
    await refused((await certified(`${name}-public`, { ...run, fields: older, stated: stateRun(none, older) }, { cas: st.cas })).proof, 'WASI_PROCESS_INVOCATION_MISMATCH')
    // The proof of another run of the same program, and of another program
    await refused((await certified(`${name}-public`, run, { cas: st.cas, receipt: fixture(`${name}-hidden-run`).receipt })).proof, 'WASI_PROCESS_PROOF')
    await refused((await certified(`${name}-public`, run, { cas: st.cas, receipt: fixture('private-notes-public').receipt })).proof, 'WASI_PROCESS_PROOF')
    // Its bytes: the form's version, the kind of sizes, a table's size, the length, the commitment, the middle, the end
    for (const i of [0, 13, 15, 17, 58, 70, receipt.length >> 1, receipt.length - 1]) await refused((await certified(`${name}-public`, run, { cas: st.cas, receipt: changed(receipt, i) })).proof, 'WASI_PROCESS_PROOF')
    for (const cut of [receipt.slice(0, 40), receipt.slice(0, -1), new Uint8Array([...receipt, 0])]) await refused((await certified(`${name}-public`, run, { cas: st.cas, receipt: cut })).proof, 'WASI_PROCESS_PROOF')
    // An answer to other inputs
    await expect(adoptWasiProcessProof(st.cas, 'public', st.descriptor, { ...st.inputs, args: ['private-state', 'b'.repeat(64), 'null'] }, proof)).rejects.toThrow('WASI_PROCESS_INVOCATION_MISMATCH')
  }, 240_000)

  it('say themselves by which program they are, and nothing in a certificate chooses it', async () => {
    const run = await runScenario(asked('private-balance')), other = await runScenario(asked('private-notes'))
    const { cas, proof } = await certified('private-balance-public', run)
    const refuse = (p: object, why: string, o: VerifyWasiProcessProofOptions = {}) => expect(verifyWasiProcessProof(cas, { ...proof, proof: { ...proof.proof, ...p } }, o), why).rejects.toThrow(why)
    await refuse({ image: module(other) }, 'WASI_PROCESS_IMAGE_MISMATCH')
    await refuse({ image: '' }, 'WASI_PROCESS_IMAGE_MISMATCH')
    await refuse({ verifierRef: RECEIPT_VERIFIER_CAS_REF }, 'WASI_PROCESS_PROOF_FORMAT')
    await refuse({ profile: 'wasm-native/v0' }, 'WASI_PROCESS_PROOF_FORMAT')
    // As another prover's, and as another engine's
    await refuse({ engine: 'reference' }, 'WASI_PROCESS_PROOF_FORMAT')
    await refuse({ engine: 'jet' }, 'WASI_PROCESS_PROOF_FORMAT')
    // RISC Zero's receipts have at most 1 MiB, and this has more
    await refuse({ profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, verifierRef: RECEIPT_VERIFIER_CAS_REF }, 'PROOF_DAG_INVALID')
    await expect(verifyWasiProcessProof(cas, { ...proof, by: WASI_PROCESS_REFERENCE_IMAGE_ID })).rejects.toThrow('WASI_PROCESS_REFERENCE_MISMATCH')
    // Without the program there is nothing to check a proof against
    const bare = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const lone = await putWasiProcessProof(bare, { profile: 'wasm-native/v1', engine: 'program', image: module(run), receipt: fixture('private-balance-public').receipt, run: { ...run, journal: run.stated.run } })
    await expect(verifyWasiProcessProof(bare, lone)).rejects.toThrow('MISSING_DEPENDENCY')
    // A bundle has all that a check needs
    expect(Object.keys((await wasiProcessProofBundle(cas, proof)).blobs).sort()).toEqual([proof.proof.receiptRef, proof.runRef, run.module].sort())
  }, 120_000)

  it('of a hidden run show what its owner opened, for its place', async () => {
    const run = await runScenario(scenario('private-balance')), place = run.fields.place
    expect(bytesToHex(fixture('private-balance-hidden-run').run)).toBe(bytesToHex(run.stated.run))
    const { cas, proof } = await certified('private-balance-hidden-run', run, { open: ['program', 'outcome'] })
    const verdict = await verifyWasiProcessProof(cas, proof, { place, expect: { program: run.fields.program, outcome: run.fields.outcome } })
    expect(Object.keys(verdict.open).sort()).toEqual(['outcome', 'place', 'program', 'rules'])
    expect(verdict.hiding).toBe('own-claim')
    await expect(verifyWasiProcessProof(cas, proof)).rejects.toThrow('WASI_PROCESS_PLACE_MISMATCH')
    await expect(verifyWasiProcessProof(cas, proof, { place: changed(place, 0) })).rejects.toThrow('WASI_PROCESS_PLACE_MISMATCH')
    await expect(verifyWasiProcessProof(cas, proof, { place, expect: { input: run.fields.input } })).rejects.toThrow('WASI_PROCESS_RUN_MISMATCH')
    // The program has to be open, and it is no answer to a derivation, which asks for no place
    await expect(certified('private-balance-hidden-run', run, { open: ['outcome'] })).rejects.toThrow('WASI_PROCESS_IMAGE_MISMATCH')
    const st = await scenarioStore(asked('private-balance'), cas)
    await expect(adoptWasiProcessProof(cas, 'public', st.descriptor, st.inputs, proof)).rejects.toThrow('WASI_PROCESS_INVOCATION_MISMATCH')
  }, 120_000)

  it('of a hidden program are taken only by who knows already what its commitment stands for', async () => {
    const run = await runScenario(scenario('private-balance')), place = run.fields.place, name = 'private-balance-hidden-program', commitment = fixture(name).program!
    const { cas, proof } = await certified(name, run, { open: ['outcome'] }), trusted = { place, trustedJetImages: new Set([commitment]) }
    expect((await verifyWasiProcessProof(cas, proof, trusted)).open.program).toBeUndefined()
    // The proof itself doesn't show that the commitment is of the module that the run names. So a run that opens a program proves nothing about it by itself
    await expect(verifyWasiProcessProof(cas, proof, { place })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const claiming = await certified(name, run, { cas, open: ['program', 'outcome'] })
    await expect(verifyWasiProcessProof(cas, claiming.proof, { place, expect: { program: run.fields.program } })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const swapped = bytesToHex(changed(hexToBytes(commitment), 0)), as = (o: object) => ({ ...claiming.proof, proof: { ...claiming.proof.proof, ...o } }) as WasiProcessProof
    await expect(verifyWasiProcessProof(cas, as({ image: swapped }), trusted)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    await expect(verifyWasiProcessProof(cas, as({ image: swapped }), { place, trustedJetImages: new Set([swapped]) })).rejects.toThrow('WASI_PROCESS_PROOF')
    // As a program that all know, and a known program's proof as a hidden one's
    await expect(verifyWasiProcessProof(cas, as({ engine: 'program', image: module(run) }), trusted)).rejects.toThrow('WASI_PROCESS_PROOF')
    const known = await certified('private-balance-hidden-run', run, { cas, open: ['program'] })
    await expect(verifyWasiProcessProof(cas, { ...known.proof, proof: { ...known.proof.proof, engine: 'hidden-program', image: commitment } } as WasiProcessProof, trusted)).rejects.toThrow('WASI_PROCESS_PROOF')
  }, 120_000)

  it('reach the checker with a program or with a commitment, never with both or neither', async () => {
    const { receipt, run } = fixture('private-balance-public'), program = new Uint8Array(readFileSync(`${FIXTURES}/${scenario('private-balance').module}`)), check = { profile: 'wasm-native/v1' } as const
    await expect(verifyWasiProcessReceipt({ receipt, journal: run, module: program }, check)).resolves.toBeUndefined()
    await expect(verifyWasiProcessReceipt({ receipt, journal: run }, check)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt, journal: run, module: program, image: none }, check)).rejects.toThrow('WASI_PROCESS_PROOF_IMAGE_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt: receipt.slice(0, 1000), journal: run, module: program }, { profile: 'risc0-wasi/v1' })).rejects.toThrow('WASI_PROCESS_PROOF_IMAGE_INVALID')
    await expect(verifyWasiProcessReceipt({ receipt, journal: run, module: new Uint8Array(2 * 1024 * 1024 + 1) }, check)).rejects.toThrow('WASI_PROCESS_PROOF_ALLOCATION_FAILED')
  }, 120_000)
})
