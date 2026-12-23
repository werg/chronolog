import { readFileSync } from 'node:fs'
import { HostFaultError } from './sandbox-errors.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { wasiProcessReceiptVerifier, ZK_VERIFY_FUEL } from './wasi-process-verifier.js'
import { executeWasiProcV3, putWasiProcV3Descriptor, resolveExecutableIdentity, resolveExecutableWasm, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, wasiProcV3Build } from './wasi-proc-v3.js'
import { CAS_BLOB_CHUNK_BYTES, casRef, computeBlobDagHash, putBlobDag, putPackageDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { FoldInterruptedError } from '@chronolog/kernel'
import { DerivationTable, type DerivationTableOptions } from './derivation-table.js'
import { type Case, runScenario, type Scenario, scenarioStore, type ScenarioStore, seedDrive } from './wasi-process-proof-fixture.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID, WASI_PROCESS_ZK_COMMAND_SHA256 } from './wasi-process-proof-artifact.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import {
  adoptWasiProcessProof, parseWasiProcessJournal, putWasiProcessProof, runWasiProcessForProof, verifyWasiProcessProof, wasiProcessJournal, wasiProcessProofBundle, wasiProcessReadsDigest,
  type WasiProcessJetBuild, type WasiProcessProof, type WasiProcessRun,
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

  it('proves a program that throws or catches as the plain module the runtime makes of it, as the command or as a child', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const source = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))
    const cxx = casRef((await putBlobDag(st.cas, source, 'public')).hash)
    const lowered = lowerWasmExceptions(source), module = casRef(computeBlobDagHash(lowered))
    expect(module).not.toBe(cxx)
    const run = (descriptor: typeof st.descriptor, args: string[]) =>
      runWasiProcessForProof({ cas: st.cas, descriptor, inputs: { ...st.inputs, args, stdin: 'abc' }, context: st.context, partition: 'public' })
    const command = await run({ ...st.descriptor, program: cxx }, ['cxx'])
    expect(command.statement).toMatchObject({ module, metered: bytesToHex(sha256Sync(wasiProcV3Build(source, { maxMemoryBytes: st.descriptor.maxMemoryBytes, lowering: 'static' }))) })
    expect(command.input.module).toBe(`base64:${bytesToBase64(lowered)}`)
    const child = await run({ ...st.descriptor, packages: { tool: cxx } }, ['tool', 'pipe', 'x'])
    expect(child.input.executables.find(e => e.package === cxx)?.module).toBe(`base64:${bytesToBase64(lowered)}`)
    expect(child.statement.module).toBe(st.descriptor.program)

    // A checker makes the module from the program again: only that one stands for it
    const proof = (executables: WasiProcessRun['invocation']['executables']) => putWasiProcessProof(st.cas, {
      engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: new Uint8Array([1]), journal: command.journal, executables, output: command.output, reads: command.observed,
    })
    const adopt = async (executables: WasiProcessRun['invocation']['executables']) =>
      adoptWasiProcessProof(st.cas, 'public', { ...st.descriptor, program: cxx }, { ...st.inputs, args: ['cxx'], stdin: 'abc' }, await proof(executables), { verifierWasm })
    await expect(adopt(command.invocation.executables)).rejects.toThrow('WASI_PROCESS_PROOFS_OFF')
    await expect(adopt(command.invocation.executables.map(e => ({ ...e, module: cxx })))).rejects.toThrow('WASI_PROCESS_MODULE_MISMATCH')
    await expect(adopt(command.invocation.executables.map(e => ({ ...e, module: st.descriptor.program })))).rejects.toThrow('WASI_PROCESS_EXECUTABLE_MISMATCH')
  }, 60_000)

  it('proves no run of a program whose exceptions cannot be lowered, or that loads modules', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const run = async (source: string) => {
      const program = casRef((await putBlobDag(st.cas, wat(source), 'public')).hash)
      return runWasiProcessForProof({ cas: st.cas, descriptor: { ...st.descriptor, program }, inputs: { ...st.inputs, args: ['x'] }, context: st.context, partition: 'public' })
    }
    await expect(run('(module (import "env" "t" (tag $t)) (memory (export "memory") 1) (func (export "_start") (throw $t)))'))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:exceptions')
    await expect(run('(module (import "env" "dlopen" (func (param i32 i32) (result i32))) (memory (export "memory") 1) (table (export "__indirect_function_table") 1 funcref) (func (export "_start")))'))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:dynamic_linking')
  })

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
    // Every binding holds, so it comes to the last step, which takes no process proof
    await expect(verifyWasiProcessProof(cas, proof, { expect: expectRun })).rejects.toThrow('WASI_PROCESS_PROOFS_OFF')
    const reject = (p: WasiProcessProof, options: Parameters<typeof verifyWasiProcessProof>[2], code: string) =>
      expect(verifyWasiProcessProof(cas, p, options)).rejects.toThrow(code)
    await reject(proof, { expect: { ...expectRun, module: `cas:sha256-${'0'.repeat(64)}` } }, 'WASI_PROCESS_MODULE_MISMATCH')
    await reject(proof, { expect: { invocation: { ...run.invocation, args: ['tool', 'cat', '/mnt/notes/a.txt'] } } }, 'WASI_PROCESS_INVOCATION_MISMATCH')
    await reject({ ...proof, executables: [] }, { expect: { invocation: run.invocation } }, 'WASI_PROCESS_INVOCATION_MISMATCH')
    // A certificate whose journal commits other child programs than the caller expects: the
    // certificate's executables must not stand in for the caller's.
    expect(run.invocation.executables.length).toBeGreaterThan(0)
    const swapped = run.invocation.executables.map((e, i) => i === 0 ? { ...e, module: `cas:sha256-${'3'.repeat(64)}` } : e)
    const swappedJournal = wasiProcessJournal({
      module: run.statement.module, metered: run.statement.metered, invocation: { ...run.invocation, executables: swapped },
      reads: run.observed, output: run.output, fuelUsed: run.statement.fuel.used,
    })
    const swappedProof = await putWasiProcessProof(cas, {
      engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: new Uint8Array([1, 0, 0, 0]), journal: swappedJournal,
      executables: swapped, output: run.output, reads: run.observed,
    })
    await reject(swappedProof, { expect: { invocation: run.invocation } }, 'WASI_PROCESS_INVOCATION_MISMATCH')
    // The same certificate bound to the invocation it does commit comes to the last step.
    await reject(swappedProof, { expect: { invocation: { ...run.invocation, executables: swapped } } }, 'WASI_PROCESS_PROOFS_OFF')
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

/** A certificate for a scenario's run, in the scenario's own store (receipt bytes supplied). */
async function certify(st: ScenarioStore, receipt: Uint8Array): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
  return putWasiProcessProof(st.cas, {
    engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt, journal: run.journal,
    executables: run.invocation.executables, output: run.output, reads: run.observed,
  })
}

function table(st: ScenarioStore, proofs: readonly WasiProcessProof[], options: Partial<DerivationTableOptions> = {}) {
  const rejected: string[] = []
  const t = new DerivationTable({
    cas: st.cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([st.fn]),
    policy: { mode: 'execute' }, proofs: () => proofs, onProofRejected: (_drv, error) => { rejected.push((error as Error).message) },
    ...options,
  })
  return { t, rejected }
}

describe('process proofs as derivation answers', () => {
  it('runs instead when a proof does not bind or verify, and a claims-only replica waits', async () => {
    const st = await scenarioStore(scenario('drive-cat'))
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const unverified = await certify(st, new Uint8Array([1, 0, 0, 0]))
    const other = await certify(await scenarioStore(scenario('drive-ls-stat'), st.cas), new Uint8Array([1, 0, 0, 0]))
    const forged = { ...unverified, executables: unverified.executables.map(e => ({ ...e, env: { INJECTED: '1' } })) }
    const { t, rejected } = table(st, [other, forged, unverified])
    await t.resolve(request)
    expect(t.known(request)).toMatchObject({ basis: 'executed' })
    // Another invocation, a program this CAS resolves differently, then a proof that binds: none is taken.
    expect(rejected).toEqual(['WASI_PROCESS_INVOCATION_MISMATCH', 'WASI_PROCESS_EXECUTABLE_MISMATCH', 'WASI_PROCESS_PROOFS_OFF'])
    const executed = t.known(request)!
    const waiting = table(st, [unverified], { policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 } })
    await expect(waiting.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
    expect(executed.output).toMatchObject({ exitCode: 0, stdout: 'alpha\nbeta\n' })
  }, 60_000)
})

/**
 * A real receipt (`proofs/wasi/fixtures/proofs/pipeline`, proved by the pinned reference image):
 * the `pipeline` case reads a drive file, pipes it through a `/pkg` child and writes a drive file.
 */
const proved = new URL('../../../proofs/wasi/fixtures/proofs/pipeline/', import.meta.url)
const read = (name: string) => new Uint8Array(readFileSync(new URL(name, proved)))
const verifierWasm = new Uint8Array(readFileSync(new URL('../assets/sequence-verifier.wasm', import.meta.url)))

/** The pinned verifier itself, asked about a receipt: a genuine one passes it. */
async function genuine(receipt: Uint8Array, journal: Uint8Array, image?: string): Promise<boolean> {
  const verifier = await wasiProcessReceiptVerifier({ verifierWasm })
  try { verifier.verify({ receipt, journal, ...(image === undefined ? {} : { image: hexToBytes(image) }) }); return true } catch (error) {
    expect((error as Error).message).toContain('WASI_PROCESS_PROOF_INVALID')
    return false
  }
}
function changed(receipt: Uint8Array): Uint8Array {
  receipt[receipt.length - 9]! ^= 1
  return receipt
}

async function provedCertificate(st: ScenarioStore): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
  expect(new TextDecoder().decode(read('journal.json'))).toBe(run.journal)
  return putWasiProcessProof(st.cas, {
    engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: read('receipt.bin'), journal: run.journal,
    executables: run.invocation.executables, output: run.output, reads: run.observed,
  })
}

describe('a proved drive, pipe and child-process run', () => {
  it('is refused by name, though its receipt is genuine', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    expect(await genuine(read('receipt.bin'), read('journal.json'))).toBe(true)
    expect(await genuine(changed(read('receipt.bin')), read('journal.json'))).toBe(false)
    await expect(verifyWasiProcessProof(st.cas, await provedCertificate(st), { verifierWasm })).rejects.toThrow('WASI_PROCESS_PROOFS_OFF')
  }, 120_000)

  it('answers no derivation: the run is made, or waited for', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const proof = await provedCertificate(st)
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const waiting = table(st, [proof], { policy: { mode: 'claims-only', trustedSigners: new Set<string>(), threshold: 1 }, processProofs: { verifierWasm } })
    await expect(waiting.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
    const running = table(st, [proof], { processProofs: { verifierWasm } })
    await running.t.resolve(request)
    expect(running.t.known(request)).toMatchObject({ basis: 'executed', output: { exitCode: 0, stdout: 'ALPHA\nBETA GAMMA\nchild status 0\n' } })
    expect([waiting.rejected, running.rejected]).toEqual([['WASI_PROCESS_PROOFS_OFF'], ['WASI_PROCESS_PROOFS_OFF']])
  }, 120_000)

  it('names a program\'s module from its package node alone, and reads at most a raw module\'s first chunk', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // The package names a module this replica does not hold: binding a proof needs only its name
    const absent = 'ab'.repeat(32)
    const pkg = await putPackageDag(cas, { runtime: 'wasi-proc-v3', fileRefs: { 'bin/tool.wasm': casRef(absent) }, tool: { bin: { tool: 'bin/tool.wasm' }, env: { MODE: 'x' } } }, 'public')
    expect(() => resolveExecutableIdentity(cas, pkg.ref, 'public', 'tool')).not.toThrow()
    expect(resolveExecutableIdentity(cas, pkg.ref, 'public', 'tool')).toEqual({ wasmHash: absent, toolEnv: { MODE: 'x' } })
    expect(() => resolveExecutableWasm(cas, pkg.ref, 'public', 'tool')).toThrow()
    // A raw module of three chunks with only its root and first chunk here
    const wasm = new Uint8Array(3 * CAS_BLOB_CHUNK_BYTES)
    wasm.set([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0])
    const blob = await putBlobDag(cas, wasm, 'public')
    const root = (await cas.get(blob.hash, 'public'))!
    const partial = new ContentAddressedStore({ store: new MemoryBytesStore() })
    partial.putSync(root.bytes, root.links, 'public')
    const first = (await cas.get(root.links[0]!, 'public'))!
    partial.putSync(first.bytes, first.links, 'public')
    expect(resolveExecutableIdentity(partial, casRef(blob.hash), 'public')).toEqual({ wasmHash: blob.hash })
    expect(() => resolveExecutableWasm(partial, casRef(blob.hash), 'public')).toThrow()
    // Not Wasm: refused, as running it would refuse it
    const text = await putBlobDag(cas, utf8('not wasm'), 'public')
    expect(() => resolveExecutableIdentity(cas, casRef(text.hash), 'public')).toThrow('PKG_NODE_INVALID')
  })

  it('answers a derivation that asks about a process proof the same on every replica', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const bundle = JSON.stringify(await wasiProcessProofBundle(st.cas, await provedCertificate(st)))
    const zk = new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url)))
    // Each replica has its own store holding the `zk` command and its descriptor.
    const replica = async (processProofs?: DerivationTableOptions['processProofs']) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const program = casRef((await putBlobDag(cas, zk, 'public')).hash)
      const fn = await putWasiProcV3Descriptor(cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000,
      }, 'public')
      const t = new DerivationTable({
        cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([fn]), policy: { mode: 'execute' },
        ...(processProofs === undefined ? {} : { processProofs }),
      })
      // The bundle is a drive file, as a shell user keeps it (too large for a request's inputs).
      const context = { drive: { format: 'chronolog-vfs/v2', treeRoot: await seedDrive(cas, { files: { '/proof.json': bundle } }) } }
      const request = { fn, inputs: { args: ['zk', 'verify', '/mnt/proof.json', '--print'] }, context }
      return { t, request }
    }
    const answers = []
    for (const r of [await replica({ verifierWasm }), await replica()]) {
      await r.t.resolve(r.request)
      answers.push(r.t.known(r.request)!)
    }
    expect(answers[0]).toMatchObject({ basis: 'executed', output: { exitCode: 1, stderr: 'zk: receipt does not verify\n' } })
    expect(answers[1]).toMatchObject({ outputRoot: answers[0]!.outputRoot, readsRoot: answers[0]!.readsRoot })
  }, 300_000)

  it('loads the pinned verifier on a run\'s first zk_verify only, and answers as a run with it loaded up front', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (name: string) => casRef((await putBlobDag(cas, new Uint8Array(readFileSync(new URL(`../../../proofs/wasi/fixtures/wat/${name}.wasm`, import.meta.url))), 'public')).hash)
    let loads = 0
    const loader = () => { loads++; return Promise.resolve({ verifierWasm }) }
    const run = (program: string, zkVerifier?: Parameters<typeof executeWasiProcV3>[0]['zkVerifier']) => executeWasiProcV3({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: ZK_VERIFY_FUEL * 2 },
      inputs: { args: ['verify'] }, context: {}, partition: 'public', ...(zkVerifier === undefined ? {} : { zkVerifier }),
    })
    // A run that never calls zk_verify never loads it
    expect((await run(await put('exit'), loader)).output).toMatchObject({ exitCode: 3 })
    expect(loads).toBe(0)
    // The first call loads it once; the run starts again and answers as an eager run does, fuel included
    const verify = await put('verify')
    const pending = run(verify, loader)
    await expect(pending).resolves.toMatchObject({ output: { exitCode: 0 } })
    const lazy = await pending
    expect(loads).toBe(1)
    expect(lazy).toEqual(await run(verify, { verifierWasm }))
    expect(lazy.output).toMatchObject({ exitCode: 0 })
    // With none, the call faults rather than answering
    await expect(run(verify)).rejects.toThrow(HostFaultError)
  }, 120_000)

  it('takes no process proof through chronolog_proc.zk_verify, and page proofs as before', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const bundle = JSON.stringify(await wasiProcessProofBundle(st.cas, await provedCertificate(st)))
    const zk = new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url)))
    expect(bytesToHex(sha256Sync(zk))).toBe(WASI_PROCESS_ZK_COMMAND_SHA256)
    const program = casRef((await putBlobDag(st.cas, zk, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000 } as const
    const zkRun = (args: string[], options: { zkVerifier?: { verifierWasm: Uint8Array } } = {}) => executeWasiProcV3({
      cas: st.cas, descriptor, inputs: { args: ['zk', 'verify', '-', ...args], stdin: bundle }, context: {}, partition: 'public', ...options,
    })
    const refused = await zkRun([], { zkVerifier: { verifierWasm } })
    expect(refused.output).toMatchObject({ exitCode: 1, stderr: 'zk: receipt does not verify\n' })
    // The same without the verifier: it is not asked
    expect(await zkRun([])).toEqual(refused)
    // A program that hands over a receipt and a journal it holds, and exits with the answer plus 10
    const data = (bytes: Uint8Array) => [...bytes].map(b => `\\${b.toString(16).padStart(2, '0')}`).join('')
    const answer = async (receipt: Uint8Array, journal: Uint8Array) => {
      const at = Math.ceil(receipt.length / 8) * 8
      const module = casRef((await putBlobDag(st.cas, wat(`(module
        (import "chronolog_proc" "zk_verify" (func $verify (param i32 i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 32)
        (data (i32.const 0) "${data(receipt)}") (data (i32.const ${at}) "${data(journal)}")
        (func (export "_start") (call $exit (i32.add (i32.const 10)
          (call $verify (i32.const 0) (i32.const ${receipt.length}) (i32.const ${at}) (i32.const ${journal.length}) (i32.const 0))))))`), 'public')).hash)
      const run = await executeWasiProcV3({ cas: st.cas, descriptor: { ...descriptor, program: module }, inputs: { args: ['v'] }, context: {}, partition: 'public', zkVerifier: { verifierWasm } })
      return (run.output as { exitCode: number }).exitCode - 10
    }
    const page = (name: string) => new Uint8Array(readFileSync(new URL(`../../../proofs/sequence/page/fixtures/${name}`, import.meta.url)))
    expect(await answer(read('receipt.bin'), read('journal.json'))).toBe(-4)
    expect(await answer(page('page-sum.receipt'), page('page-sum.journal'))).toBe(1)
    expect(await answer(changed(page('page-sum.receipt')), page('page-sum.journal'))).toBe(0)
    // One call costs the fixed charge (fuel, not a usage counter): a module that only calls it
    // (with a 1-byte "receipt", invalid) needs just over ZK_VERIFY_FUEL.
    const caller = casRef((await putBlobDag(st.cas, new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/wat/verify.wasm', import.meta.url))), 'public')).hash)
    const call = (maxFuel: number) => executeWasiProcV3({
      cas: st.cas, descriptor: { ...descriptor, program: caller, maxFuel }, inputs: { args: ['verify'] }, context: {}, partition: 'public', zkVerifier: { verifierWasm },
    })
    expect((await call(ZK_VERIFY_FUEL)).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
    expect((await call(ZK_VERIFY_FUEL + 1000)).output).toMatchObject({ exitCode: 0 })
    // Interpreting the verifier in the process exceeds the default budget.
    expect((await zkRun(['--portable'])).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
  }, 300_000)
})

/**
 * A jet receipt (`proofs/wasi/fixtures/proofs/notes-jet`): the single-module `notes` case (drive
 * read and write) proved on the jet built from `notes.wasm`, which commits the reference journal.
 */
describe('a proved run on a jet', () => {
  const jetDir = new URL('../../../proofs/wasi/fixtures/proofs/notes-jet/', import.meta.url)
  const jetFile = (name: string) => new Uint8Array(readFileSync(new URL(name, jetDir)))
  const built = JSON.parse(new TextDecoder().decode(jetFile('proof.json'))) as { image: string; jet: WasiProcessJetBuild }

  async function jetCertificate(st: ScenarioStore): Promise<WasiProcessProof> {
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    expect(new TextDecoder().decode(jetFile('journal.json'))).toBe(run.journal)
    return putWasiProcessProof(st.cas, {
      engine: 'jet', image: built.image, jet: built.jet, receipt: jetFile('receipt.bin'), journal: run.journal,
      executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
  }

  it('is refused by name for a trusted jet build that names the module, though its receipt is genuine', async () => {
    const st = await scenarioStore(scenario('notes'))
    const proof = await jetCertificate(st)
    expect(built.jet).toMatchObject({ translator: WASI_PROCESS_JET_TRANSLATOR, maxMemoryBytes: 1048576, imageId: built.image })
    await expect(verifyWasiProcessProof(st.cas, proof, { verifierWasm })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const trustedJetImages = new Set([built.image])
    await expect(verifyWasiProcessProof(st.cas, proof, { verifierWasm, trustedJetImages })).rejects.toThrow('WASI_PROCESS_PROOFS_OFF')
    // Genuine on its jet, not as the reference; a record naming another module is refused.
    expect(await genuine(jetFile('receipt.bin'), jetFile('journal.json'), built.image)).toBe(true)
    expect(await genuine(jetFile('receipt.bin'), jetFile('journal.json'))).toBe(false)
    const otherModule = await putWasiProcessProof(st.cas, {
      engine: 'jet', image: built.image, jet: { ...built.jet, modules: [proof.executables[0]!.module.replace(/.$/u, c => (c === '0' ? '1' : '0'))] },
      receipt: jetFile('receipt.bin'), journal: new TextDecoder().decode(jetFile('journal.json')), executables: proof.executables,
    })
    await expect(verifyWasiProcessProof(st.cas, otherModule, { verifierWasm, trustedJetImages })).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const replica = table(st, [proof], { policy: { mode: 'claims-only', trustedSigners: new Set<string>(), threshold: 1 }, processProofs: { verifierWasm, trustedJetImages } })
    await expect(replica.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
    expect(replica.rejected).toEqual(['WASI_PROCESS_PROOFS_OFF'])
  }, 120_000)
})

/**
 * A by-reference directory move, proved (`proofs/wasi/fixtures/proofs/drive-mv-dir-jet`): the
 * `drive-mv-dir` case (`mv /mnt/notes /mnt/archive`, then `cat /mnt/archive/b.txt`) on the jet
 * built from `tool.wasm`. Its journal is the runtime's, and its output stages the one `move` the
 * one-shot run stages, not a copy of the files.
 */
describe('a proved by-reference directory move', () => {
  const dir = new URL('../../../proofs/wasi/fixtures/proofs/drive-mv-dir-jet/', import.meta.url)
  const file = (name: string) => new Uint8Array(readFileSync(new URL(name, dir)))
  const built = JSON.parse(new TextDecoder().decode(file('proof.json'))) as { image: string; jet: WasiProcessJetBuild }

  async function certificate(st: ScenarioStore): Promise<WasiProcessProof> {
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    expect(new TextDecoder().decode(file('journal.json'))).toBe(run.journal)
    return putWasiProcessProof(st.cas, {
      engine: 'jet', image: built.image, jet: built.jet, receipt: file('receipt.bin'), journal: run.journal,
      executables: run.invocation.executables, output: run.output, reads: run.observed,
    })
  }

  it('is the run the runtime makes, and refused by name on its trusted jet', async () => {
    const st = await scenarioStore(scenario('drive-mv-dir'))
    const proof = await certificate(st)
    expect(built.jet).toMatchObject({ translator: WASI_PROCESS_JET_TRANSLATOR, maxMemoryBytes: 16777216, imageId: built.image })
    const trustedJetImages = new Set([built.image])
    await expect(verifyWasiProcessProof(st.cas, proof, { verifierWasm, trustedJetImages })).rejects.toThrow('WASI_PROCESS_PROOFS_OFF')
    await expect(verifyWasiProcessProof(st.cas, proof, { verifierWasm })).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    expect(await genuine(file('receipt.bin'), file('journal.json'), built.image)).toBe(true)
    expect(await genuine(changed(file('receipt.bin')), file('journal.json'), built.image)).toBe(false)
  }, 120_000)
})
