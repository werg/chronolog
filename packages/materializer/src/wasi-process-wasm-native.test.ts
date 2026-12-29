/**
 * Our own proofs of WebAssembly (docs/WASM_NATIVE_PROOFS.md) as certificates. The proofs are in proofs/wasm-native/fixtures (`node tools/make-wasm-native-proofs.ts`); the many refusals that need
 * no certificate are in proofs/wasm-native/checker/tests/refusals.rs. A device takes these proofs without being told to, so each of the nearest wrong ones has its refusal here.
 */
import { existsSync, readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, decodeUtf8, hexToBytes, PROCESS_RULES, type RunField, stateRun, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, MERKLE_FANOUT, putBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { FuelMeter } from './fuel.js'
import { type Case, FIXTURES, runScenario, type Scenario, scenarioStore } from './wasi-process-proof-fixture.js'
import {
  adoptWasiProcessProof, putWasiProcessProof, verifyWasiProcessProof, type VerifyWasiProcessProofOptions, wasiProcessProofBundle, type WasiProcessProof, type WasiProcessRun,
} from './wasi-process-proof.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { runWasiProcessForProof } from './wasi-process-run.js'
import { checkWasmNative, proveWasmNative, wasmNativeAsk } from './wasm-native-prover.js'
import { ZK_VERIFY_BUDGET, processProofVerifier, type RunBeside } from './process-proof-verifier.js'
import { followJobSlices, type SlicedJob, slicesHold, type ToldSlice } from './job-slices.js'
import { type ModuleRoots, parseModuleRoots, type RunModule } from './module-roots.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

/** As `proofs/wasm-native/checker/examples/fixtures.rs` writes them. */
interface ProvedSlice {
  readonly at: ToldSlice['at']
  readonly run: string; readonly outcome: string; readonly fuel: number; readonly instructions: number; readonly stdout: string; readonly stderr: string
  readonly state: { readonly bytes: number; readonly root: string; readonly frames: string; readonly globals: string; readonly unread: number } | null
}

const cases = JSON.parse(readFileSync(`${FIXTURES}/../../system/cases.json`, 'utf8')) as Case[]
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario
/** The same without salt and place: what a derivation asks. */
const asked = (name: string): Scenario => { const { saltHex: _salt, placeHex: _place, ...rest } = scenario(name); return rest }
const at = (name: string, file: string) => `${FIXTURES}/../../wasm-native/fixtures/${name}/${file}`
const fixture = (name: string) => {
  const file = (of: string) => new Uint8Array(readFileSync(at(name, of)))
  return { proof: file('proof.bin'), run: file('run.bin'), ...(existsSync(at(name, 'program.bin')) ? { program: bytesToHex(file('program.bin')) } : {}) }
}
const none = new Uint8Array(32)
const changed = (bytes: Uint8Array, i: number) => bytes.with(i, bytes[i]! ^ 1)
const module = (run: WasiProcessRun) => run.module.slice('cas:sha256-'.length)

/** A run's proof as a certificate, in a store that has the program. */
async function certified(name: string, run: WasiProcessRun, o: { readonly cas?: ContentAddressedStore; readonly open?: readonly RunField[]; readonly bytes?: Uint8Array } = {}): Promise<{ cas: ContentAddressedStore; proof: WasiProcessProof }> {
  const cas = o.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() }), { program, proof: made } = fixture(name)
  await putBlobDag(cas, new Uint8Array(readFileSync(`${FIXTURES}/${scenario(name.replace(/-(?:folded|public|hidden|system).*/u, '')).module}`)), 'public')
  const proof = await putWasiProcessProof(cas, { proof: o.bytes ?? made, run, ...(program === undefined ? {} : { hiddenProgram: hexToBytes(program) }), ...(o.open === undefined ? {} : { open: o.open }) })
  return { cas, proof }
}
const table = (st: Awaited<ReturnType<typeof scenarioStore>>, proof: WasiProcessProof, rejected: unknown[] = []) => new DerivationTable({
  cas: st.cas, sandbox: jobsOnlySandbox('no reducer sandbox'), allowed: new Set([st.fn]),
  policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 }, proofs: () => [proof], onProofRejected: (_, error) => { rejected.push(error) },
})

describe('Wasm-native process proofs (wasm-native/v1)', () => {
  // The first one here: a device keeps the roots that it made
  it('need the program once: whoever made its root has what a check goes by', async () => {
    const run = await runScenario(asked('private-balance')), bare = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const lone = await putWasiProcessProof(bare, { proof: fixture('private-balance-public').proof, run })
    await expect(verifyWasiProcessProof(bare, lone)).rejects.toThrow('MISSING_DEPENDENCY')
    const { cas, proof } = await certified('private-balance-public', run)
    await verifyWasiProcessProof(cas, proof)
    await verifyWasiProcessProof(bare, lone)
  }, 120_000)

  for (const name of ['private-balance', 'private-notes']) {
    it(`of ${name} are the answer to a derivation, for a device that was told nothing`, async () => {
      const st = await scenarioStore(asked(name)), run = await runScenario(asked(name))
      expect(bytesToHex(fixture(`${name}-public`).run), 'both provers name the run alike').toBe(bytesToHex(run.stated.run))
      const { proof } = await certified(`${name}-public`, run, { cas: st.cas })
      const first = new FuelMeter(ZK_VERIFY_BUDGET), again = new FuelMeter(ZK_VERIFY_BUDGET)
      const verdict = await verifyWasiProcessProof(st.cas, proof, { fuel: first })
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

  it('are taken in their folded form as well, by the same rules', async () => {
    const name = 'private-balance-folded-public', st = await scenarioStore(asked('private-balance')), run = await runScenario(asked('private-balance'))
    const { proof } = await certified(name, run, { cas: st.cas })
    expect((await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)).output).toEqual(run.output)
    const { proof: bytes } = fixture(name)
    // What it is, its size, and the proof
    for (const i of [15, 16, 17, bytes.length >> 1, bytes.length - 1]) {
      await expect(adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, (await certified(name, run, { cas: st.cas, bytes: changed(bytes, i) })).proof), `byte ${i}`).rejects.toThrow('WASI_PROCESS_PROOF')
    }
    // Inside, a known program is a hidden one that everybody can name. That is no way around the images that a device trusts
    const image = bytesToHex(new Uint8Array(readFileSync(at(name, 'known-by.bin')))), hidden = { ...proof, proof: { ...proof.proof, engine: 'hidden-program', image } } as WasiProcessProof
    await expect(verifyWasiProcessProof(st.cas, hidden)).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')

    // Of a hidden program
    const of = 'private-balance-folded-hidden-program', secret = await runScenario(scenario('private-balance')), place = secret.fields.place, commitment = fixture(of).program!
    const folded = (await certified(of, secret, { cas: st.cas, open: ['outcome'] })).proof
    await verifyWasiProcessProof(st.cas, folded, { place, hiddenPrograms: new Set([commitment]) })
    await expect(verifyWasiProcessProof(st.cas, folded, { place })).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')
  }, 240_000)

  it('are taken of a run beside the system, by the roots of the modules that it knows', async () => {
    const name = 'private-balance-system', st = await scenarioStore(asked('private-balance')), run = await runScenario(asked('private-balance')), adopt = (proof: WasiProcessProof, o: { readonly moduleRoots?: ModuleRoots } = {}) => adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof, o)
    expect(bytesToHex(fixture(name).run)).toBe(bytesToHex(run.stated.run))
    const { proof } = await certified(name, run, { cas: st.cas }), beside = (modules: readonly RunModule[]) => ({ ...proof, proof: { ...proof.proof, modules } }) as WasiProcessProof
    expect((await adopt(proof)).output).toEqual(run.output)
    // The proof is of a run that knew the program alone, and says so
    await expect(adopt(beside([{ module: run.module }]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(adopt(beside([{ module: 'nothing' }]))).rejects.toThrow('WASI_PROCESS_PROOF_FORMAT')
    // A list goes before the module, and is believed: with the root of another one the right proof isn't taken
    const checker = await processProofVerifier(), of = (file: string, beside: RunBeside) => bytesToHex(checker.root({ module: new Uint8Array(readFileSync(`${FIXTURES}/${file}`)), beside }))
    const list = (root: string) => ({ moduleRoots: parseModuleRoots(`${module(run)} 0 ${root}\n`) }), { module: file } = scenario('private-balance')
    expect((await adopt(proof, list(of(file, 2)))).output).toEqual(run.output)
    await expect(adopt(proof, list(of(scenario('private-notes').module, 2)))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // One that is for something else is no root of it beside the system
    expect((await adopt(proof, list(of(file, 1)))).output).toEqual(run.output)
    for (const text of ['x', `${module(run)} 2 ${of(file, 2)}`, `${module(run)} 0 ${of(file, 2)}00`, `${module(run)} 0 ${of(file, 2)}\n${module(run)} 0 ${of(file, 2)}`]) expect(() => parseModuleRoots(text), text).toThrow('MODULE_ROOTS_INVALID')
  }, 240_000)

  it('are taken of a command that starts another program, by one folded proof and the roots of both modules', async () => {
    const name = 'spawn-program-folded', st = await scenarioStore(asked('spawn-program')), run = await runScenario(asked('spawn-program')), adopt = (proof: WasiProcessProof) => adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)
    expect(bytesToHex(fixture(name).run)).toBe(bytesToHex(run.stated.run))
    const started = { module: casRef((await putBlobDag(st.cas, new Uint8Array(readFileSync(`${FIXTURES}/../../system/fixtures/tool.wasm`)), 'public')).hash) }
    const { proof } = await certified(name, run, { cas: st.cas }), beside = (...modules: RunModule[]) => ({ ...proof, proof: { ...proof.proof, modules } }) as WasiProcessProof
    expect((await adopt(beside(started))).output).toEqual(run.output)
    // It is for a list of these two, and the device makes that list from what the certificate names: none may be left out, named twice, or be another one
    const other = await runScenario(asked('private-balance')), { proof: theirs } = await certified(name, other, { cas: st.cas })
    // The device has that program, too, so it isn't for want of it that the proof is refused
    await putBlobDag(st.cas, new Uint8Array(readFileSync(`${FIXTURES}/${scenario('private-balance').module}`)), 'public')
    for (const [i, wrong] of [proof, beside(started, started), beside({ module: run.module }), beside({ module: other.module }), beside(started, { module: other.module })].entries()) {
      await expect(adopt(wrong), `${i}`).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    }
    // More than there are places for
    await expect(adopt(beside(...Array.from({ length: 16 }, () => started)))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(adopt(theirs)).rejects.toThrow()
  }, 240_000)

  it('are taken of the slices of a job, one after the other', async () => {
    const run = await runScenario(asked('private-balance')), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await putBlobDag(cas, new Uint8Array(readFileSync(`${FIXTURES}/${scenario('private-balance').module}`)), 'public')
    const job: SlicedJob = { module: run.module, commitment: '', of: run.invocation }, name = 'private-balance-job'
    const { quantum, slices } = JSON.parse(readFileSync(at(name, 'slices.json'), 'utf8')) as { readonly quantum: number; readonly slices: readonly ProvedSlice[] }
    const proofs = slices.map((_, i) => new Uint8Array(readFileSync(at(name, `proof-${i}.bin`))))
    const told = slices.map(({ at: when, outcome, fuel, instructions, stdout, stderr, reads, effects, state }: ProvedSlice & { readonly reads?: string; readonly effects?: string; readonly state: (ProvedSlice['state'] & { readonly host?: string }) | null }): ToldSlice => ({
      quantumFuel: quantum, at: when, fuel, instructions, stdout: hexToBytes(stdout), stderr: hexToBytes(stderr),
      ...(reads === undefined ? {} : { reads: hexToBytes(reads) }),
      ...(effects === undefined ? {} : { effects: hexToBytes(effects) }),
      ...(state === null ? { end: 'exit', code: Number.parseInt(outcome.slice(2, 4), 16) } : {
        end: 'suspended', state: {
          memory: utf8(JSON.stringify({ v: 1, pageSize: 4096, byteLength: state.bytes, depth: Math.ceil(Math.log(state.bytes / 4096) / Math.log(MERKLE_FANOUT)), treeRoot: state.root })),
          frames: hexToBytes(state.frames), globals: hexToBytes(state.globals), unread: state.unread,
          ...(state.host === undefined ? {} : { hostState: hexToBytes(state.host) }),
        },
      }),
    }))
    const names: string[] = [], hold = slicesHold(cas, job, proofs), follow = (all: readonly ToldSlice[], by = hold) => followJobSlices(job, null, all, by)
    expect(await follow(told, async (name, i, shows) => { names.push(bytesToHex(name)); await hold(name, i, shows) }), 'the job ended').toBeNull()
    expect(names).toEqual(slices.map(s => s.run))
    // All of them together wrote what the whole run did
    expect(told.map(t => decodeUtf8(t.stdout)).join('')).toBe(decodeUtf8(run.fields.stdout))
    const [first, second, last] = told as [ToldSlice, ToldSlice, ToldSlice]
    for (const [what, all] of Object.entries({
      'one is missing': [first, last], 'more fuel': [{ ...first, fuel: first.fuel + 1 }], 'another output': [first, second, { ...last, stdout: utf8('a lie') }],
      'another state': [{ ...first, state: { ...first.state!, globals: changed(first.state!.globals, 0) } }],
    })) await expect(follow(all), what).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(follow(told, slicesHold(cas, job, [proofs[0]!, proofs[2]!, proofs[1]!]))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // A proof of the whole run is none of a slice, nor one of a slice of a run
    await expect(follow(told, slicesHold(cas, job, [fixture('private-balance-public').proof]))).rejects.toThrow('JOB_SLICE_PROOF')
    await expect(verifyWasiProcessProof(cas, (await certified('private-balance-public', run, { cas, bytes: proofs[2]! })).proof)).rejects.toThrow('WASI_PROCESS_PROOF')
  }, 240_000)

  it('answer no other question, and no device takes a wrong one', async () => {
    const name = 'private-balance', st = await scenarioStore(asked(name)), run = await runScenario(asked(name)), { proof: bytes } = fixture(`${name}-public`)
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
    await refused((await certified(`${name}-public`, run, { cas: st.cas, bytes: fixture(`${name}-hidden-run`).proof })).proof, 'WASI_PROCESS_PROOF')
    await refused((await certified(`${name}-public`, run, { cas: st.cas, bytes: fixture('private-notes-public').proof })).proof, 'WASI_PROCESS_PROOF')
    // Its bytes: the form's version, the kind of sizes, a table's size, the length, the commitment, the middle, the end
    for (const i of [0, 13, 16, 18, 59, 70, bytes.length >> 1, bytes.length - 1]) await refused((await certified(`${name}-public`, run, { cas: st.cas, bytes: changed(bytes, i) })).proof, 'WASI_PROCESS_PROOF')
    await refused((await certified(`${name}-public`, run, { cas: st.cas, bytes: changed(bytes, 15) })).proof, 'WASI_PROCESS_PROOF')
    for (const cut of [bytes.slice(0, 40), bytes.slice(0, -1), new Uint8Array([...bytes, 0])]) await refused((await certified(`${name}-public`, run, { cas: st.cas, bytes: cut })).proof, 'WASI_PROCESS_PROOF')
    // An answer to other inputs
    await expect(adoptWasiProcessProof(st.cas, 'public', st.descriptor, { ...st.inputs, args: ['private-state', 'b'.repeat(64), 'null'] }, proof)).rejects.toThrow('WASI_PROCESS_INVOCATION_MISMATCH')
  }, 240_000)

  it('say themselves by which program they are, and nothing in a certificate chooses it', async () => {
    const run = await runScenario(asked('private-balance')), other = await runScenario(asked('private-notes'))
    const { cas, proof } = await certified('private-balance-public', run)
    const refuse = (p: object, why: string, o: VerifyWasiProcessProofOptions = {}) => expect(verifyWasiProcessProof(cas, { ...proof, proof: { ...proof.proof, ...p } }, o), why).rejects.toThrow(why)
    await refuse({ image: module(other) }, 'WASI_PROCESS_IMAGE_MISMATCH')
    await refuse({ image: '' }, 'WASI_PROCESS_IMAGE_MISMATCH')
    await refuse({ verifierRef: run.module }, 'WASI_PROCESS_PROOF_FORMAT')
    await refuse({ profile: 'wasm-native/v0' }, 'WASI_PROCESS_PROOF_FORMAT')
    await refuse({ engine: 'reference' }, 'WASI_PROCESS_PROOF_FORMAT')
    await refuse({ engine: 'jet' }, 'WASI_PROCESS_PROOF_FORMAT')
    // A bundle has all that a check needs
    expect(Object.keys((await wasiProcessProofBundle(cas, proof)).blobs).sort()).toEqual([proof.proof.receiptRef, proof.runRef, run.module].sort())
  }, 120_000)

  it('of a hidden run show what its owner opened, for its place', async () => {
    const run = await runScenario(scenario('private-balance')), place = run.fields.place
    expect(bytesToHex(fixture('private-balance-hidden-run').run)).toBe(bytesToHex(run.stated.run))
    const { cas, proof } = await certified('private-balance-hidden-run', run, { open: ['program', 'outcome'] })
    const verdict = await verifyWasiProcessProof(cas, proof, { place, expect: { program: run.fields.program, outcome: run.fields.outcome } })
    expect(Object.keys(verdict.open).sort()).toEqual(['outcome', 'place', 'program', 'rules'])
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
    const { cas, proof } = await certified(name, run, { open: ['outcome'] }), trusted = { place, hiddenPrograms: new Set([commitment]) }
    expect((await verifyWasiProcessProof(cas, proof, trusted)).open.program).toBeUndefined()
    // The proof itself doesn't show that the commitment is of the module that the run names. So a run that opens a program proves nothing about it by itself
    await expect(verifyWasiProcessProof(cas, proof, { place })).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')
    const claiming = await certified(name, run, { cas, open: ['program', 'outcome'] })
    await expect(verifyWasiProcessProof(cas, claiming.proof, { place, expect: { program: run.fields.program } })).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')
    const swapped = bytesToHex(changed(hexToBytes(commitment), 0)), as = (o: object) => ({ ...claiming.proof, proof: { ...claiming.proof.proof, ...o } }) as WasiProcessProof
    await expect(verifyWasiProcessProof(cas, as({ image: swapped }), trusted)).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')
    await expect(verifyWasiProcessProof(cas, as({ image: swapped }), { place, hiddenPrograms: new Set([swapped]) })).rejects.toThrow('WASI_PROCESS_PROOF')
    // As a program that all know, and a known program's proof as a hidden one's
    await expect(verifyWasiProcessProof(cas, as({ engine: 'program', image: module(run) }), trusted)).rejects.toThrow('WASI_PROCESS_PROOF')
    const known = await certified('private-balance-hidden-run', run, { cas, open: ['program'] })
    await expect(verifyWasiProcessProof(cas, { ...known.proof, proof: { ...known.proof.proof, engine: 'hidden-program', image: commitment } }, trusted)).rejects.toThrow('WASI_PROCESS_PROOF')
  }, 120_000)

  it('are taken of many runs by one proof, which is checked once, for the runs in its list and no others', async () => {
    const name = 'private-balance-folded-batch', [proof, batch] = ['proof.bin', 'list.bin'].map(file => new Uint8Array(readFileSync(at(name, file)))) as [Uint8Array, Uint8Array]
    const st = await scenarioStore(asked('private-balance')), run = await runScenario(asked('private-balance')), hidden = await runScenario(scenario('private-balance')), place = hidden.fields.place
    const known = await putWasiProcessProof(st.cas, { proof, run, batch }), hiddenProgram = batch.slice(98, 130), secret = await putWasiProcessProof(st.cas, { proof, run: hidden, open: ['outcome'], hiddenProgram, batch })
    const verifiedBatches = new Set<string>(), first = new FuelMeter(ZK_VERIFY_BUDGET), next = new FuelMeter(ZK_VERIFY_BUDGET)
    expect((await adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, known, { verifiedBatches, fuel: first })).output).toEqual(run.output)
    const trusted = { place, hiddenPrograms: new Set([bytesToHex(hiddenProgram)]) }
    await verifyWasiProcessProof(st.cas, secret, { ...trusted, verifiedBatches, fuel: next })
    expect(next.used).toBeLessThan(first.used / 10)
    await expect(verifyWasiProcessProof(st.cas, secret, { place, verifiedBatches })).rejects.toThrow('WASI_PROCESS_PROGRAM_UNTRUSTED')
    // A run that isn't in the list, one by another program than the list says, and a list that the proof isn't for
    const fields = { ...run.fields, stdout: utf8('a lie') }, other = await putWasiProcessProof(st.cas, { proof, run: { ...run, fields, stated: stateRun(none, fields) }, batch })
    await expect(verifyWasiProcessProof(st.cas, other, { verifiedBatches })).rejects.toThrow('WASI_PROCESS_BATCH_MISMATCH')
    const swapped = await putWasiProcessProof(st.cas, { proof, run: hidden, open: ['program'], batch })
    await expect(verifyWasiProcessProof(st.cas, swapped, { place, verifiedBatches })).rejects.toThrow('WASI_PROCESS_BATCH_MISMATCH')
    const longer = new Uint8Array([...batch, 1, ...stateRun(none, fields).run, ...batch.slice(33, 65)])
    const added = await putWasiProcessProof(st.cas, { proof, run: { ...run, fields, stated: stateRun(none, fields) }, batch: longer })
    await expect(verifyWasiProcessProof(st.cas, added, { verifiedBatches })).rejects.toThrow('WASI_PROCESS_PROOF')
    await expect(verifyWasiProcessProof(st.cas, await putWasiProcessProof(st.cas, { proof: changed(proof, proof.length >> 1), run, batch }), { verifiedBatches })).rejects.toThrow('WASI_PROCESS_PROOF')
    for (const wrong of [batch.slice(0, -1), new Uint8Array([9, ...batch])]) await expect(verifyWasiProcessProof(st.cas, await putWasiProcessProof(st.cas, { proof, run, batch: wrong }))).rejects.toThrow('WASI_PROCESS_PROOF_FORMAT')
  }, 240_000)

  it("are made by a session's prover, which refuses a private run that is too large before it proves anything", async () => {
    const name = 'private-notes', run = await runScenario(scenario(name)), ask = wasmNativeAsk(run, new Uint8Array(readFileSync(`${FIXTURES}/${scenario(name).module}`)))
    await expect(proveWasmNative(ask, 2 ** 22)).rejects.toThrow('WASM_NATIVE_TOO_LARGE')
  }, 120_000)

  /** The run of this program on the runtime, and that a session's prover names it the same. The name has what the program wrote and what it cost. */
  const namedAlike = async (wat: string, env: Record<string, string> = {}) => {
    const parsed = binaryen.parseText(wat)
    parsed.setFeatures(binaryen.Features.BulkMemory)
    const bytes = parsed.emitBinary(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await runWasiProcessForProof({
      cas, partition: 'public', context: {}, inputs: { args: [], env, timeMs: 0, intentId: '0'.repeat(64) },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, bytes, 'public')).hash), maxFuel: 1 << 24, maxMemoryBytes: 1 << 20 },
    })
    expect(run.output).toMatchObject({ exitCode: 0 })
    expect(bytesToHex((await checkWasmNative(wasmNativeAsk(run, bytes))).run)).toBe(bytesToHex(run.stated.run))
    return run.output
  }
  const sourceOf = (name: string) => readFileSync(`${FIXTURES}/../../wasm-native/tests/${name}`, 'utf8')

  it("are had by a program that begins as every C program of the OS does, under the name that the runtime gives its run", async () => {
    await namedAlike(sourceOf('begins.wat'))
    await namedAlike(sourceOf('begins.wat'), { PWD: '/', HOME: '/tmp', A: '1=2', EMPTY: '' })
  }, 120_000)

  it('are had by a program that closes its standard files, under the name that the runtime gives its run', async () => {
    await namedAlike(sourceOf('closes.wat'))
  }, 120_000)

  it('name an output that is no text, or too large, by reference as the runtime does', async () => {
    const writes = (byte: number, n: number) => `(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 2)
      (func (export "_start")
        (memory.fill (i32.const 1024) (i32.const ${byte}) (i32.const ${n}))
        (i32.store (i32.const 0) (i32.const 1024))
        (i32.store (i32.const 4) (i32.const ${n}))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`
    // The second is past 64 KiB only as JSON writes it, with six bytes for each
    for (const [byte, n] of [[0xaa, 8], [1, 11_000]] as const) expect(await namedAlike(writes(byte, n)), `${n} of ${byte}`).toHaveProperty('stdoutRef')
  }, 120_000)

  it("need no proving to tell whether a session's prover has one, and why not", async () => {
    const run = await runScenario(scenario('private-balance')), program = (of: string) => new Uint8Array(readFileSync(`${FIXTURES}/${scenario(of).module}`))
    expect(bytesToHex((await checkWasmNative(wasmNativeAsk(run, program('private-balance')))).run)).toBe(bytesToHex(run.stated.run))
    // A run that reads a file needs the system, which that prover doesn't have
    const reads = await runScenario(asked('drive-cat'))
    await expect(checkWasmNative(wasmNativeAsk(reads, program('drive-cat')))).rejects.toThrow('WASM_NATIVE_NO_PROOF: no proof')
    const large = await runScenario(scenario('private-notes'))
    await expect(checkWasmNative(wasmNativeAsk(large, program('private-notes')), 2 ** 22)).rejects.toThrow('WASM_NATIVE_TOO_LARGE')
  }, 120_000)

  it('are checked by `zk` also where the proof is of more than the program: a run beside the system, one that starts another, and one in a list', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
    const zk = await put(new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url))))
    const ask = async (certificate: WasiProcessProof): Promise<{ exitCode?: number; stderr?: string }> => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { args: ['zk', 'verify', '-'], timeMs: 0, intentId: 'zk', stdin: JSON.stringify(await wasiProcessProofBundle(cas, certificate)) },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: zk, maxFuel: 500_000_000, maxMemoryBytes: 64 * 1024 * 1024 },
    })).output as object
    const yes = { exitCode: 0, stderr: '' }, no = { exitCode: 1, stderr: 'zk: the proof does not hold\n' }
    const naming = (proof: WasiProcessProof, o: object) => ({ ...proof, proof: { ...proof.proof, ...o } }) as WasiProcessProof

    // Beside the system, the program alone: the checker takes such a proof by its root
    const balance = await runScenario(asked('private-balance'))
    expect(await ask((await certified('private-balance-system', balance, { cas })).proof), 'beside the system').toMatchObject(yes)

    // With another program
    const spawn = await runScenario(asked('spawn-program')), started = { module: await put(new Uint8Array(readFileSync(`${FIXTURES}/../../system/fixtures/tool.wasm`))) }
    const two = (await certified('spawn-program-folded', spawn, { cas })).proof
    expect(await ask(naming(two, { modules: [started] })), 'two modules').toMatchObject(yes)
    expect(await ask(two), 'one module left out').toMatchObject(no)

    // One proof for a list of runs
    const [proof, batch] = ['proof.bin', 'list.bin'].map(file => new Uint8Array(readFileSync(at('private-balance-folded-batch', file)))) as [Uint8Array, Uint8Array]
    const listed = await putWasiProcessProof(cas, { proof, run: balance, batch })
    expect(await ask(listed), 'a list').toMatchObject(yes)
    const fields = { ...balance.fields, stdout: utf8('a lie') }
    expect(await ask(await putWasiProcessProof(cas, { proof, run: { ...balance, fields, stated: stateRun(none, fields) }, batch })), 'a run that the list lacks').toMatchObject(no)
  }, 240_000)

  it('are checked by `zk` for a program inside, which gets no other answer than a device', async () => {
    const run = await runScenario(scenario('private-balance')), place = bytesToHex(run.fields.place), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash), zk = await put(new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url))))
    const ask = async (bundle: unknown, ...args: string[]): Promise<{ exitCode?: number; stdout?: string; stderr?: string }> => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { args: ['zk', 'verify', '-', ...args], timeMs: 0, intentId: 'zk', stdin: JSON.stringify(bundle) },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: zk, maxFuel: 500_000_000, maxMemoryBytes: 64 * 1024 * 1024 },
    })).output as object
    const open = ['program', 'args', 'outcome', 'stdout'] as const, known = await certified('private-balance-hidden-run', run, { cas, open }), good = await wasiProcessProofBundle(cas, known.proof)
    // The run that asked has no proof of its own yet: its name would have to say what it was told, and by which checker
    const own = { cas, partition: 'public' as const, context: {}, inputs: { args: ['zk', 'verify', '-', '--place', place], timeMs: 0, intentId: 'zk', stdin: JSON.stringify(good) } }
    await expect(runWasiProcessForProof({ ...own, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: zk, maxFuel: 500_000_000, maxMemoryBytes: 64 * 1024 * 1024 } }))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronolog_proc.zk_verify')
    const yes = await ask(good, '--place', place, '--json')
    expect(yes.stderr).toBe('')
    expect(JSON.parse(yes.stdout!)).toMatchObject({ run: bytesToHex(run.stated.run), place, opened: { program: run.module, rules: PROCESS_RULES, outcome: { code: 0, end: 'exit' } } })
    expect((await ask(good)).stderr).toContain('pass --place')
    expect((await ask(good, '--place', `${place}00`)).stderr).toContain('for something else')

    /** The same certificate with something in it exchanged. */
    const bundled = async (o: object, more: Record<string, string> = {}) => ({ certificate: { ...known.proof, proof: { ...known.proof.proof, ...o } }, blobs: { ...good.blobs, ...more } })
    const { proof: right } = fixture('private-balance-hidden-run'), blob = async (bytes: Uint8Array) => ({ [await put(bytes)]: bytesToBase64(bytes) })
    for (const [what, bytes] of [['a changed byte', changed(right, right.length >> 1)], ['another run\'s', fixture('private-balance-public').proof], ['one that ends early', right.slice(0, -1)], ['none', utf8('x')]] as const) {
      const other = await blob(bytes)
      expect(await ask(await bundled({ receiptRef: Object.keys(other)[0] }, other), '--place', place), what).toMatchObject({ exitCode: 1, stderr: 'zk: the proof does not hold\n' })
    }
    // The program is the one that the run names, whatever the certificate says; and its bytes are looked at
    const notes = new Uint8Array(readFileSync(`${FIXTURES}/${scenario('private-notes').module}`))
    expect((await ask(await bundled({ image: await put(notes) }, await blob(notes)), '--place', place)).exitCode).toBe(0)
    expect((await ask(await bundled({}, { [run.module]: bytesToBase64(notes) }), '--place', place)).stderr).toContain('does not match its bytes')
    const closed = await certified('private-balance-hidden-run', run, { cas, open: ['outcome'] }).catch((error: unknown) => String(error))
    expect(closed).toContain('WASI_PROCESS_IMAGE_MISMATCH')

    const secret = await certified('private-balance-hidden-program', run, { cas, open: ['outcome'] }), hidden = await wasiProcessProofBundle(cas, secret.proof), commitment = fixture('private-balance-hidden-program').program!
    expect((await ask(hidden, '--place', place)).stderr).toContain(`pass --trust ${commitment}`)
    expect((await ask(hidden, '--place', place, '--trust', '00'.repeat(32))).stderr).toContain('pass --trust')
    expect((await ask(hidden, '--place', place, '--trust', commitment)).exitCode).toBe(0)
  }, 240_000)
})
