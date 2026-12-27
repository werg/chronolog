/**
 * Runs every case of `proofs/wasi/fixtures/cases.json` in the SP1 base guest, without proving, and
 * compares the journal with the engine's, or its refusal with the expected one. Programs with threads
 * or libraries are refused: only RISC Zero's reference image proves them. The other tests run the shared Rust code and the compiled
 * programs, but not the guest around them.
 *
 *   node --import tsx tools/test-sp1-guest-cases.ts <wasi-sp1-prover> [guest directory] [cases at a time]
 */
import './lib/contain-tmp.ts'
import { execFile } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { bytesToHex, PUBLIC_RUN, RUN_FIELDS, runOutcome, stateRun } from '@chronolog/canonical'
import { ownedTempDir } from './lib/owned-temp.ts'

interface Sp1GuestCaseInput {
  readonly module: string
  readonly executables: readonly { readonly module: string; readonly [key: string]: unknown }[]
  readonly [key: string]: unknown
}

interface Sp1GuestCase {
  readonly name: string
  readonly input?: Sp1GuestCaseInput
  readonly journal: string
  readonly leaves: readonly string[]
  readonly refused?: string
}

const at = (path: string): string => fileURLToPath(new URL(`../proofs/wasi/${path}`, import.meta.url))
const [prover, guests = at('artifacts/sp1'), jobs = '4'] = process.argv.slice(2)
if (prover === undefined) throw new Error('usage: node --import tsx tools/test-sp1-guest-cases.ts <wasi-sp1-prover> [guest directory] [cases at a time]')
// Some are no runs that can be proven
const allCases = JSON.parse(readFileSync(at('fixtures/cases.json'), 'utf8')) as readonly Sp1GuestCase[]
const cases = allCases.filter((c): c is Sp1GuestCase & { readonly input: Sp1GuestCaseInput } => c.input !== undefined)
const dir = ownedTempDir('chronolog-sp1-cases-')
const modulePath = (name: string): string => (name.startsWith('base64:') ? name : at(`fixtures/${name}`))
const rejected = bytesToHex(stateRun(PUBLIC_RUN, { outcome: runOutcome('module_rejected') }).leaves[RUN_FIELDS.indexOf('outcome')]!)
const failed: string[] = []
const queue = [...cases]
await Promise.all(Array.from({ length: Number(jobs) }, async () => {
  for (let c = queue.shift(); c !== undefined; c = queue.shift()) {
    const refused = /[1-9a-f]/u.test(String(c.input.saltHex)) ? 'SP1_PROOFS_DO_NOT_HIDE' : c.name.startsWith('threads-') ? 'wasi_ext.thread_start' : c.name.startsWith('libraries-') ? 'dynamic_linking' : c.refused
    const file = join(dir, `${c.name}.json`)
    writeFileSync(file, JSON.stringify({
      ...c.input,
      module: modulePath(c.input.module),
      executables: c.input.executables.map(e => ({ ...e, module: modulePath(e.module) })),
    }))
    try {
      const { stdout, stderr } = await promisify(execFile)(resolve(prover), ['execute', join(guests, 'wasi-sp1-base'), file], { maxBuffer: 1 << 28 })
      const said = `${stderr}\n${stdout}`
      const { journalHex: journal, insns } = JSON.parse(stdout.trim().split('\n').at(-1) ?? '') as { journalHex: string; insns: number }
      if (refused === undefined && journal === c.journal) { console.log(`${c.name} ${insns}`); continue }
      if (refused !== undefined && journal === '' && said.includes(refused.replace('WASI_PROCESS_NOT_PROVABLE:', ''))) { console.log(`${c.name} is refused`); continue }
      failed.push(`${c.name}: the journal is ${journal || said.trim()}\n  and not ${refused ?? c.journal}`)
    } catch (error) {
      const stderrText = String((error as { stderr?: unknown }).stderr ?? error)
      if (refused !== undefined && stderrText.includes(refused.replace('WASI_PROCESS_NOT_PROVABLE:', ''))) { console.log(`${c.name} is refused`); continue }
      // A program that no run compiles has no form here; the reference guest proves its refusal
      if (c.leaves[RUN_FIELDS.indexOf('outcome')] === rejected && stderrText.includes('ModuleRejected')) console.log(`${c.name} is no program`)
      else failed.push(`${c.name}: ${stderrText.trim().split('\n').slice(-4).join('\n  ')}`)
    }
  }
}))
for (const line of failed) console.error(`FAILED ${line}`)
console.log(`${cases.length - failed.length} of ${cases.length} cases agree`)
process.exitCode = failed.length > 0 ? 1 : 0
