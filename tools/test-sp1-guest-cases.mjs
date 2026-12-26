/* global console, process, URL */
/**
 * Runs every case of `proofs/wasi/fixtures/cases.json` in the SP1 base guest, without proving, and
 * compares the journal with the engine's, or its refusal with the expected one. Programs with threads
 * or libraries are refused: only RISC Zero's reference image proves them. The other tests run the shared Rust code and the compiled
 * programs, but not the guest around them.
 *
 *   node tools/test-sp1-guest-cases.mjs <wasi-sp1-prover> [guest directory] [cases at a time]
 */
import './lib/contain-tmp.mjs'
import { execFile } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { ownedTempDir } from './lib/owned-temp.mjs'

const at = path => fileURLToPath(new URL(`../proofs/wasi/${path}`, import.meta.url))
const [prover, guests = at('artifacts/sp1'), jobs = '4'] = process.argv.slice(2)
if (prover === undefined) throw new Error('usage: node tools/test-sp1-guest-cases.mjs <wasi-sp1-prover> [guest directory] [cases at a time]')
// Some are no runs that can be proven
const cases = JSON.parse(readFileSync(at('fixtures/cases.json'), 'utf8')).filter(c => c.input !== undefined), dir = ownedTempDir('chronolog-sp1-cases-')
const module = name => name.startsWith('base64:') ? name : at(`fixtures/${name}`)
const failed = []
const queue = [...cases]
await Promise.all(Array.from({ length: Number(jobs) }, async () => {
  for (let c = queue.shift(); c !== undefined; c = queue.shift()) {
    const refused = c.name.startsWith('threads-') ? 'wasi_ext.thread_start' : c.name.startsWith('libraries-') || c.name === 'call-dynamic' ? 'dynamic_linking' : c.refused
    const file = join(dir, `${c.name}.json`)
    writeFileSync(file, JSON.stringify({ ...c.input, module: module(c.input.module), executables: c.input.executables.map(e => ({ ...e, module: module(e.module) })) }))
    try {
      const { stdout, stderr } = await promisify(execFile)(resolve(prover), ['execute', join(guests, 'wasi-sp1-base'), file], { maxBuffer: 1 << 28 })
      const said = `${stderr}\n${stdout}`
      const { journal, insns } = JSON.parse(stdout.trim().split('\n').at(-1) ?? '')
      if (refused === undefined && journal === c.journal) { console.log(`${c.name} ${insns}`); continue }
      if (refused !== undefined && journal === '' && said.includes(refused.replace('WASI_PROCESS_NOT_PROVABLE:', ''))) { console.log(`${c.name} is refused`); continue }
      failed.push(`${c.name}: the journal is ${journal || said.trim()}\n  and not ${refused ?? c.journal}`)
    } catch (error) {
      if (refused !== undefined && String(error.stderr).includes(refused.replace('WASI_PROCESS_NOT_PROVABLE:', ''))) { console.log(`${c.name} is refused`); continue }
      // A program that no run compiles has no form here; the reference guest proves its refusal
      if (JSON.parse(c.journal).outcome === 'module_rejected' && String(error.stderr).includes('ModuleRejected')) console.log(`${c.name} is no program`)
      else failed.push(`${c.name}: ${String(error.stderr ?? error).trim().split('\n').slice(-4).join('\n  ')}`)
    }
  }
}))
for (const line of failed) console.error(`FAILED ${line}`)
console.log(`${cases.length - failed.length} of ${cases.length} cases agree`)
process.exitCode = failed.length > 0 ? 1 : 0
