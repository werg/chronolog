/**
 * Runs for process proofs (docs/WASI_PROCESS_PROOFS.md).
 *
 *   node --import tsx tools/wasi-process-proof.ts fixtures             the shared cases (proofs/system/cases.json) and their programs anew
 *   node --import tsx tools/wasi-process-proof.ts run <scenario.json>  the run's name, its output and its witness
 *   node --import tsx tools/wasi-process-proof.ts witness <program.wasm> <run.json> <out.json>
 *       the witness of a program's run (`{ inputs, maxFuel, maxMemoryBytes }`), of the module this runtime makes of it, and in `<out.json>.run` what the run is said to be
 *   node --import tsx tools/wasi-process-proof.ts certify <out.json> <proof.bin> <bundle.json>
 *       certificate and `zk verify` bundle of a run from `witness` and its proof
 */
import { readdir, readFile, writeFile } from 'node:fs/promises'
import { relative, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import binaryen from 'binaryen'
import { bytesToHex } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { DESCRIPTOR_PASSING } from '../packages/materializer/src/wasi-descriptor-passing-fixture.js'
import { CASES, FIXTURES, generateCases, runScenario, type Case, type Scenario } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, wasiProcessProofBundle } from '../packages/materializer/src/wasi-process-proof.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../packages/materializer/src/wasi-proc-v3.js'
import { lowerWasmThreads } from '../packages/materializer/src/wasm-threads-lowering.js'
import type { JsonValue } from '@chronolog/protocol'

function assembled(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    if (module.validate() !== 1) throw new Error('a program of the fixtures is not valid')
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Each text of a folder beside it as a program, or as a library if its name says so. That begins with what it needs (`dylink.0`): 16 bytes of memory, aligned to 4 */
async function assembleAll(folder: string): Promise<void> {
  const about = [...new TextEncoder().encode('\x08dylink.0'), 1, 4, 16, 2, 0, 0]
  for (const name of await readdir(folder)) if (name.endsWith('.wat')) {
    const bytes = assembled(await readFile(resolve(folder, name), 'utf8'))
    await writeFile(resolve(folder, name.replace(/wat$/u, 'wasm')), !name.startsWith('library-') ? bytes
      : new Uint8Array([...bytes.subarray(0, 8), 0, about.length, ...about, ...bytes.subarray(8)]))
  }
}

if (process.argv[2] === 'fixtures') {
  const path = CASES
  for (const name of ['threads', 'long-threads']) {
    const threads = binaryen.parseText(await readFile(resolve(FIXTURES, `${name}.wat`), 'utf8'))
    threads.setFeatures(binaryen.Features.All)
    if (threads.validate() !== 1) throw new Error(`${name}.wat`)
    await writeFile(resolve(FIXTURES, `${name}.wasm`), lowerWasmThreads(threads.emitBinary()))
  }
  for (const { file, program } of DESCRIPTOR_PASSING) await writeFile(resolve(FIXTURES, `posix-v1/${file}.wasm`), program())
  for (const folder of ['posix-v1', 'libraries']) await assembleAll(resolve(FIXTURES, folder))
  const cases = JSON.parse(await readFile(path, 'utf8')) as Case[]
  const next = await generateCases(cases)
  await writeFile(path, `${JSON.stringify(next, null, 1)}\n`)
  console.log(`${next.length} cases written to ${relative(process.cwd(), path)}`)
} else if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runScenario(JSON.parse(await readFile(process.argv[3], 'utf8')) as Scenario)
  console.log(JSON.stringify({ run: bytesToHex(run.stated.run), output: run.output, input: run.input }))
} else if (process.argv[2] === 'witness' && process.argv[5] !== undefined) {
  const [program, request, out] = process.argv.slice(3) as [string, string, string]
  const { inputs, ...limits } = JSON.parse(await readFile(request, 'utf8')) as { inputs: Record<string, JsonValue>; maxFuel: number; maxMemoryBytes: number }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = casRef((await putBlobDag(cas, new Uint8Array(await readFile(program)), 'public')).hash)
  const run = await runWasiProcessForProof({
    cas, partition: 'public', context: {}, inputs, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, ...limits },
  })
  await writeFile(out, JSON.stringify(run.input))
  await writeFile(`${out}.run`, showWasiProcessRun(run))
  console.log(JSON.stringify(run.output))
} else if (process.argv[2] === 'certify' && process.argv[5] !== undefined) {
  const [inputPath, proof, out] = process.argv.slice(3) as [string, string, string]
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), bytes = async (path: string) => new Uint8Array(await readFile(path))
  const certificate = await putWasiProcessProof(cas, { proof: await bytes(proof), run: await bytes(`${inputPath}.run`) })
  await writeFile(out, `${JSON.stringify(await wasiProcessProofBundle(cas, certificate))}\n`)
  console.log(JSON.stringify(certificate))
} else if (import.meta.url === `file://${process.argv[1]}`) {
  console.error('usage: wasi-process-proof.ts fixtures | run <scenario.json> | witness <program.wasm> <run.json> <out.json> | certify <out.json> <proof.bin> <bundle.json>')
  process.exitCode = 2
}
