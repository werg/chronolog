#!/usr/bin/env node
// The gate of docs/HOMOMORPHIC.md §9.4: what it takes to prove that a contribution is encrypted well. It runs he-seal on inputs of real sizes, proves the runs with this machine's prover, as a
// contributor's computer would, and checks each certificate as anybody else does.
//
//   node --import tsx tools/measure-he-seal.ts            runs each case, and says its instructions and the size of its proof, or that it has none. Proves nothing: a minute, 1 GB
//     --cases=b12-vote,b13-range                          these alone. All: b12-vote, b12-bid, b12-range, b13-range
//     --rows                                              also the rows of every chip, which say what makes a run large (builds an example of proofs/wasm-native)
//     --prove                                             also proves and checks. Minutes to most of an hour for a case, and at least 8 GB: for a large machine
//     --eval                                              with --prove: he-eval takes the proof of b12-vote, and doesn't take it with one bit changed
//     --page                                              also asks the prover of a page, which makes proofs of one shard alone
//     --module=<wasm>                                     measures this build of he-seal (node tools/build-he-wasi.ts --try)
//     --json=<file>                                       writes the numbers there
//
// RAYON_NUM_THREADS says with how many threads to prove: 8 for a laptop in the middle. The gate: such a laptop proves a B12 contribution in 30 s, a phone can make a proof at all, and the
// proofs of a ballot can be held. This tool decides the first and with --page the second.
//
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { ownedTempDir } from './lib/owned-temp.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFile, writeFile } from 'node:fs/promises'
import { availableParallelism, cpus } from 'node:os'
import { join, resolve } from 'node:path'
import console from 'node:console'
import process from 'node:process'
import { fileURLToPath, URL } from 'node:url'
import { bytesToBase64, bytesToHex, encodeCanonicalCbor, equalBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { anyBytes, contentName, decode, encode, list, nullable, pair, record, text, uint } from '../packages/he/src/codec.js'
import { H } from '../packages/he/src/names.js'
import { Contribution, Job, JobHeader, KeyRequest, SealInput } from '../packages/he/src/records.js'
import { checkWasmNativeWith, proveWasmNativeWith } from '../packages/materializer/src/native-process-prover.js'
import { putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyWasiProcessProof, type WasiProcessRun } from '../packages/materializer/src/wasi-process-proof.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../packages/materializer/src/wasi-proc-v3.js'
import { checkWasmNative, wasmNativeAsk } from '../packages/materializer/src/wasm-native-prover.js'

const GATE_SECONDS = 30
const ALL = ['b12-vote', 'b12-bid', 'b12-range', 'b13-range']
/** The sizes of a folded proof, smallest first (`LONG` in proofs/wasm-native/src/folded.rs), once for each set of modules that a run may have: 2^class words in each shard. */
const SIZES = [[23, 2], [25, 1], [25, 2], [25, 4], [25, 8], [25, 16], [25, 32], [25, 64], [25, 128], [25, 256]] as const

const given = new Map(process.argv.slice(2).map(a => { const [, name, value] = /^--([a-z]+)(?:=(.+))?$/u.exec(a) ?? []; return [name ?? a, value] as const }))
for (const name of given.keys()) assert(['cases', 'rows', 'prove', 'eval', 'page', 'module', 'json'].includes(name), `there is no option ${name}`)
const cases = given.get('cases')?.split(',') ?? ALL
for (const name of cases) assert(ALL.includes(name), `there is no case ${name}`)
if (given.has('eval')) assert(given.has('prove') && !given.has('module') && cases.includes('b12-vote'), '--eval is for a proof of b12-vote by the module that he-eval has in it: with --prove, without --module')

const root = fileURLToPath(new URL('../', import.meta.url)), work = ownedTempDir('chronolog-he-seal-')
function done(what: string, command: string, args: readonly string[], cwd = root): void {
  const { status, error } = spawnSync(command, args, { cwd, stdio: 'inherit' })
  if (error) throw error
  assert.equal(status, 0, what)
}
const read = async (path: string): Promise<Uint8Array> => new Uint8Array(await readFile(path))

done('the inputs were not made', process.execPath, ['tools/protocol-cargo.ts', 'run', '--locked', '--release', '--manifest-path', 'rust/he/seal/Cargo.toml', '--example', 'inputs', '--', join(work, 'inputs')])
const cargo = process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', crate = `${root}proofs/wasm-native/native`
done('the prover was not built', cargo, ['build', '--locked', '--release'], crate)
// Between this tool and the prover: keeps the line that it says and what it took, since a dead process says no memory
const prover = join(work, 'prover.sh'), took = join(work, 'took'), said = join(work, 'said')
await writeFile(prover, `#!/bin/bash\n/usr/bin/time -o '${took}' -f '%M %e %U %S' '${crate}/target/release/chronolog-wasm-native-prover' "$@" | tee '${said}'\nexit "\${PIPESTATUS[0]}"\n`, { mode: 0o700 })
const wasm = resolve(given.get('module') ?? join(root, 'rust/he/seal/he-seal.wasm')), module = await read(wasm)

interface Measured {
  readonly name: string
  readonly fuel: number
  readonly runMs: number
  steps?: number
  shards?: number
  refused?: string
  page?: string
  proveSeconds?: number
  processorSeconds?: number
  peakMegabytes?: number
  proofBytes?: number
  shownBytes?: number
  checkMs?: number
}
const why = (error: unknown): string => (error instanceof Error ? error.message : String(error)).split('\n')[0]!
const measured: Measured[] = []

/** What a contribution's `proof` names, and what he-eval is asked (rust/he/eval). */
const SealProof = record({ run: anyBytes, proof: anyBytes })
const EvalRequest = record({ topic: text, path: anyBytes, job: anyBytes, request: anyBytes, n: uint(13), pk: contentName, rows: list(pair(anyBytes, nullable(anyBytes))) })

/** Whether he-eval counts the contribution with this proof. */
async function counts(cas: ContentAddressedStore, recorded: WasiProcessRun, proof: Uint8Array, input: SealInput): Promise<{ readonly counts: boolean; readonly ms: number }> {
  const links = new Set<string>()
  const keep = async (bytes: Uint8Array): Promise<string> => { const { hash } = await putBlobDag(cas, bytes, 'public'); links.add(hash); return casRef(hash) }
  const request = await read(join(work, 'inputs/B12.request')), ct = await read(join(work, 'inputs/b12-vote.ct'))
  const shown = encode(SealProof, { run: showWasiProcessRun(recorded, ['program', 'outcome', 'stdout']), proof })
  // The statement is pkid ‖ ctid ‖ predid ‖ ctx
  const row = encode(Contribution, { ctx: input.ctx, ctid: recorded.fields.stdout.slice(32, 64), pred: input.pred, cas: await keep(ct), proof: await keep(shown) })
  const path = encodeCanonicalCbor(['vote', 1n])
  const job = encode(Job, { kid: H('kid', request), inputs: { prefix: encodeCanonicalCbor(['vote']) }, circuit: [['sum', 0]], outputs: [[0, [0, 1, 2, 3, 4, 5, 6, 7]]] })
  const asked = encode(EvalRequest, { topic: 'measure', path: encodeCanonicalCbor(['job', 1n]), job, request, n: 7, pk: await keep(input.pk), rows: [[path, row]] })
  const { hash: requestHash } = await putBlobDag(cas, asked, 'public'), names = cas.putSync(new Uint8Array(), [...links], 'public')
  const program = casRef((await putBlobDag(cas, await read(join(root, 'rust/he/eval/he-eval.wasm')), 'public')).hash)
  assert.deepEqual(decode(KeyRequest, request).set, 'B12')
  const started = performance.now()
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: { args: ['he-eval', casRef(requestHash), casRef(names)] },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 2_000_000_000, maxMemoryBytes: 1 << 28 },
  })
  const ms = Math.round(performance.now() - started), { exitCode, stdout = '', stderr } = result.output as { readonly exitCode?: number; readonly stdout?: string; readonly stderr?: string }
  // Without this one there is nothing to add up, and the job is refused
  assert(exitCode === 0 || exitCode === 1, `he-eval: ${JSON.stringify(result.output).slice(0, 400)} ${stderr ?? ''}`)
  if (exitCode === 0) {
    const { header } = JSON.parse(stdout) as { readonly header: string }
    assert.equal(decode(JobHeader, (await readBlobDag(cas, parseCasRef(header), 'public'))!).included, 1)
  }
  return { counts: exitCode === 0, ms }
}

for (const name of cases) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), input = await read(join(work, 'inputs', `${name}.in`))
  const program = casRef((await putBlobDag(cas, module, 'public')).hash)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 1_000_000_000, maxMemoryBytes: 1 << 26 }
  let started = performance.now()
  // A new salt: the input has the plaintext and the coins, so the run is a hidden one
  const recorded = await runWasiProcessForProof({ cas, partition: 'public', descriptor, inputs: { args: ['he-seal'], stdinBase64: bytesToBase64(input) }, context: {}, salt: crypto.getRandomValues(new Uint8Array(32)) })
  const m: Measured = { name, fuel: recorded.fuelUsed, runMs: Math.round(performance.now() - started) }
  measured.push(m)
  assert(equalBytes(recorded.fields.outcome, new Uint8Array(6)), `${name}: ${JSON.stringify(recorded.output)}`)
  assert(equalBytes(recorded.fields.stdout, await read(join(work, 'inputs', `${name}.out`))), `${name}: another statement than the library gives`)
  console.log(`${name}: ${m.fuel.toLocaleString('en')} fuel, ${m.runMs} ms in the runtime`)

  if (given.has('rows')) done('the rows were not counted', cargo, ['run', '--locked', '--release', '--example', 'count', '--', wasm, join(work, 'inputs', `${name}.in`), 'he-seal'], `${root}proofs/wasm-native`)
  if (given.has('page')) {
    // Only runs it, and says at once whether it is too large
    m.page = await checkWasmNative(wasmNativeAsk(recorded, module)).then(() => 'has one', why)
    console.log(`${name}: a proof made in a page: ${m.page}`)
  }
  try { await checkWasmNativeWith(prover, recorded, { workDir: work }) } catch (error) {
    m.refused = why(error)
    console.log(`${name}: NO PROOF: ${m.refused}`)
    continue
  }
  const line = JSON.parse(await readFile(said, 'utf8')) as { readonly steps: number; readonly size: number }, [words, shards] = SIZES[line.size % SIZES.length]!
  Object.assign(m, { steps: line.steps, shards })
  console.log(`${name}: ${line.steps.toLocaleString('en')} instructions, ${shards} shards of 2^${words} words`)
  if (!given.has('prove')) continue

  const proved = await proveWasmNativeWith(prover, recorded, cas, { workDir: work })
  const [kilobytes, wall, user, system] = (await readFile(took, 'utf8')).trim().split(/\s+/u).slice(-4).map(Number) as [number, number, number, number]
  // What a contributor hands over. `input` stays closed
  const open = ['program', 'outcome', 'stdout'] as const
  const certificate = await putWasiProcessProof(cas, { proof: proved.proof, modules: proved.modules, run: recorded, open })
  const expect = { program: recorded.fields.program, outcome: recorded.fields.outcome, stdout: recorded.fields.stdout }
  // Once to load the verifier
  await verifyWasiProcessProof(cas, certificate, { expect })
  started = performance.now()
  const { open: opened } = await verifyWasiProcessProof(cas, certificate, { expect })
  const checkMs = Math.round(performance.now() - started)
  assert(opened.input === undefined, 'the certificate shows the plaintext')
  Object.assign(m, {
    proveSeconds: wall, processorSeconds: Math.round(user + system), peakMegabytes: Math.round(kilobytes / 1024), proofBytes: proved.proof.length, shownBytes: showWasiProcessRun(recorded, open).length, checkMs,
  })
  console.log(`${name}: proved in ${wall} s (${m.processorSeconds} s of processors), ${m.peakMegabytes} MB at most, a proof of ${m.proofBytes} bytes, checked in ${checkMs} ms`)
  const wrong = proved.proof.with(proved.proof.length >> 1, proved.proof[proved.proof.length >> 1]! ^ 1)
  await assert.rejects(putWasiProcessProof(cas, { proof: wrong, modules: proved.modules, run: recorded, open }).then(c => verifyWasiProcessProof(cas, c, { expect })), /WASI_PROCESS_PROOF_INVALID/u)
  if (given.has('eval') && name === 'b12-vote') {
    const sealed = decode(SealInput, input), good = await counts(cas, recorded, proved.proof, sealed), bad = await counts(cas, recorded, wrong, sealed)
    assert.deepEqual([good.counts, bad.counts], [true, false])
    console.log(`he-eval: the contribution counts, and with a changed proof it doesn't. ${good.ms} ms for one input`)
  }
}

console.log(`\n${cpus()[0]?.model ?? 'processor'}, ${process.env.RAYON_NUM_THREADS ?? availableParallelism()} threads. he-seal: ${module.length} bytes, ${bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', module as Uint8Array<ArrayBuffer>)))}`)
console.table(Object.fromEntries(measured.map(({ name, ...m }) => [name, m])))
if (given.get('json') !== undefined) await writeFile(given.get('json')!, `${JSON.stringify(measured, null, 2)}\n`)
const small = measured.filter(m => m.name.startsWith('b12')), times = small.flatMap(m => m.proveSeconds ?? [])
if (small.some(m => m.refused !== undefined)) console.log('THE GATE IS NOT PASSED: a B12 contribution has no proof at all.')
else if (times.length === 0) console.log(`The gate is open: nothing was proved (--prove). It asks for ${GATE_SECONDS} s.`)
else console.log(`${Math.max(...times) <= GATE_SECONDS ? 'Within' : 'NOT WITHIN'} the gate's ${GATE_SECONDS} s on this machine: ${Math.max(...times)} s. Say with it what machine that is.`)
