/**
 * Differential fixtures for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 *   node --import tsx tools/wasi-process-proof.ts fixtures          regenerate proofs/wasi/fixtures/cases.json
 *   node --import tsx tools/wasi-process-proof.ts run <scenario.json> print the journal, output and witness
 */
import { readFile, writeFile } from 'node:fs/promises'
import { relative, resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { FIXTURES, generateCases, runScenario, type Case, type Scenario } from '../packages/materializer/src/wasi-process-proof-fixture.js'

if (process.argv[2] === 'fixtures') {
  const path = resolve(FIXTURES, 'cases.json')
  const cases = JSON.parse(await readFile(path, 'utf8')) as Case[]
  const next = await generateCases(cases)
  await writeFile(path, `${JSON.stringify(next, null, 1)}\n`)
  console.log(`${next.length} cases written to ${relative(process.cwd(), path)}`)
} else if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runScenario(JSON.parse(await readFile(process.argv[3], 'utf8')) as Scenario)
  console.log(JSON.stringify({ journal: run.journal, output: run.output, input: run.input }))
} else if (import.meta.url === `file://${process.argv[1]}`) {
  console.error('usage: wasi-process-proof.ts fixtures | run <scenario.json>')
  process.exitCode = 2
}
