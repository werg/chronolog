/**
 * Differential fixtures for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 *   node --import tsx tools/wasi-process-proof.ts fixtures          regenerate proofs/wasi/fixtures/cases.json
 *   node --import tsx tools/wasi-process-proof.ts run <scenario.json> print the journal, output and witness
 *   node --import tsx tools/wasi-process-proof.ts input <case> <out.json>  write a case's witness (absolute module paths)
 *   node --import tsx tools/wasi-process-proof.ts certify <input.json> <prove-dir> <bundle.json>
 *       certificate and `zk verify` bundle from `chronolog-wasi-prover prove` output
 */
import { readFile, writeFile } from 'node:fs/promises'
import { dirname, relative, resolve } from 'node:path'
import { Buffer } from 'node:buffer'
import process from 'node:process'
import console from 'node:console'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { FIXTURES, generateCases, runScenario, type Case, type Scenario } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { putWasiProcessProof, wasiProcessProofBundle, type WasiProcessJetBuild } from '../packages/materializer/src/wasi-process-proof.js'
import type { WasiProcV3Reads } from '../packages/materializer/src/wasi-proc-v3.js'
import type { JsonValue } from '@chronolog/protocol'

if (process.argv[2] === 'fixtures') {
  const path = resolve(FIXTURES, 'cases.json')
  const cases = JSON.parse(await readFile(path, 'utf8')) as Case[]
  const next = await generateCases(cases)
  await writeFile(path, `${JSON.stringify(next, null, 1)}\n`)
  console.log(`${next.length} cases written to ${relative(process.cwd(), path)}`)
} else if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runScenario(JSON.parse(await readFile(process.argv[3], 'utf8')) as Scenario)
  console.log(JSON.stringify({ journal: run.journal, output: run.output, input: run.input }))
} else if (process.argv[2] === 'input' && process.argv[4] !== undefined) {
  const cases = JSON.parse(await readFile(resolve(FIXTURES, 'cases.json'), 'utf8')) as Case[]
  const input = structuredClone(cases.find(c => c.name === process.argv[3])?.input) as Record<string, unknown> & { module: string; executables: { module: string }[] }
  if (input === undefined) throw new Error(`no proven case ${process.argv[3]}`)
  const abs = (m: string) => (m.startsWith('base64:') ? m : resolve(FIXTURES, m))
  input.module = abs(input.module)
  for (const e of input.executables) e.module = abs(e.module)
  await writeFile(process.argv[4], JSON.stringify(input))
} else if (process.argv[2] === 'certify' && process.argv[5] !== undefined) {
  const [inputPath, dir, out] = process.argv.slice(3) as [string, string, string]
  const input = JSON.parse(await readFile(inputPath, 'utf8')) as { executables: { package: string; bin: string; module: string; env: Record<string, string> }[] }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = async (m: string) => {
    const bytes = m.startsWith('base64:') ? Buffer.from(m.slice(7), 'base64') : await readFile(resolve(dirname(inputPath), m))
    return casRef((await putBlobDag(cas, new Uint8Array(bytes), 'public')).hash)
  }
  const executables = await Promise.all(input.executables.map(async e => ({ package: e.package, bin: e.bin, module: await ref(e.module), env: e.env })))
  const proof = JSON.parse(await readFile(resolve(dir, 'proof.json'), 'utf8')) as { engine: 'reference' | 'jet'; image: string; jet?: WasiProcessJetBuild }
  const certificate = await putWasiProcessProof(cas, {
    engine: proof.engine, image: proof.image, receipt: new Uint8Array(await readFile(resolve(dir, 'receipt.bin'))),
    journal: await readFile(resolve(dir, 'journal.json'), 'utf8'), executables,
    output: JSON.parse(await readFile(resolve(dir, 'output.json'), 'utf8')) as JsonValue,
    reads: JSON.parse(await readFile(resolve(dir, 'reads.json'), 'utf8')) as WasiProcV3Reads,
    ...(proof.jet === undefined ? {} : { jet: proof.jet }),
  })
  await writeFile(out, `${JSON.stringify(await wasiProcessProofBundle(cas, certificate))}\n`)
  console.log(JSON.stringify(certificate))
} else if (import.meta.url === `file://${process.argv[1]}`) {
  console.error('usage: wasi-process-proof.ts fixtures | run <scenario.json> | input <case> <out.json> | certify <input.json> <prove-dir> <bundle.json>')
  process.exitCode = 2
}
