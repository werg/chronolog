#!/usr/bin/env node
/** Run off-log protocol proofs; missing tools are explicit skips unless --require-tools. */
import { execFileSync, spawnSync } from 'node:child_process'
import console from 'node:console'
import process from 'node:process'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const cryptoDir = resolve(root, 'specs/crypto')
const required = process.argv.includes('--require-tools')
const groups = [
  { tool: 'tamarin-prover', args: ['--prove'], models: ['key_chain_and_groups.spthy', 'treekem_epochs.spthy', 'branch_scope_isolation.spthy'] },
  { tool: 'proverif', args: [], models: ['anonymous_envelopes.pv', 'key_exposure.pv'] },
]
let ran = 0
let skipped = 0
for (const { tool, args, models } of groups) {
  if (spawnSync('which', [tool], { stdio: 'ignore' }).status !== 0) {
    skipped += models.length
    console.log(`[${tool}] not found on PATH; skipping ${models.length} proof files.`)
    if (required) process.exitCode = 1
    continue
  }
  for (const model of models) {
    console.log(`[${tool}] verifying ${model}...`)
    const path = resolve(cryptoDir, model)
    // Both tools can exit zero after a counterexample or an inconclusive search.
    const output = execFileSync(tool, [...args, path], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 300_000 })
    console.log(output)
    if (tool === 'tamarin-prover') {
      const lemmas = [...readFileSync(path, 'utf8').matchAll(/^lemma\s+(\w+)\s*:/gm)].map(m => m[1])
      const results = [...output.matchAll(/^\s*(\w+) \((?:all-traces|exists-trace)\): (.+)$/gm)]
      if (!lemmas.length || results.length !== lemmas.length || lemmas.some(name => !results.some(m => m[1] === name && /^verified \(/.test(m[2]))) || /wellformedness check(?:s)? failed|wellformedness checks failed/i.test(output)) {
        throw new Error(`${model}: every lemma must be verified without wellformedness failures`)
      }
    } else {
      const results = output.match(/^RESULT .+$/gm) ?? []
      if (!results.length || results.some(line => !line.endsWith(' is true.'))) {
        throw new Error(`${model}: every query must be proved true`)
      }
    }
    ran++
  }
}
console.log(`[verify:crypto] ${ran} proof files verified; ${skipped} skipped.`)
