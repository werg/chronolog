#!/usr/bin/env node
/** Run every off-log protocol proof; only --allow-missing-tools permits an incomplete run. */
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import process from 'node:process'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const cryptoDir = resolve(root, 'specs/crypto')
const flags = process.argv.slice(2)
if (flags.some(flag => !['--require-tools', '--allow-missing-tools'].includes(flag)) ||
    (flags.includes('--require-tools') && flags.includes('--allow-missing-tools'))) {
  throw new Error('Usage: verify-crypto.mjs [--require-tools | --allow-missing-tools]')
}
const required = !flags.includes('--allow-missing-tools')
const groups = [
  { tool: 'tamarin-prover', args: ['--quit-on-warning', '--prove'], models: ['key_chain_and_groups.spthy', 'treekem_epochs.spthy', 'branch_scope_isolation.spthy'] },
  { tool: 'proverif', args: [], models: ['anonymous_envelopes.pv', 'key_exposure.pv', 'mlkem_secrecy.pv', 'group_recipient.pv', 'opaque_partition_settlement.pv'] },
]
let ran = 0
let skipped = 0
let failed = 0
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
    const result = spawnSync(tool, [...args, path], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 300_000 })
    const output = (result.stdout ?? '') + (result.stderr ?? '')
    console.log(output)
    let error = result.error?.message ?? (result.status !== 0 ? `checker exited ${result.status ?? result.signal}` : undefined)
    if (tool === 'tamarin-prover') {
      const lemmas = [...readFileSync(path, 'utf8').matchAll(/^\s*lemma\s+(\w+)\s*:/gm)].map(m => m[1])
      const results = [...output.matchAll(/^\s*(\w+) \((?:all-traces|exists-trace)\): (.+)$/gm)]
      if (!lemmas.length || results.length !== lemmas.length || lemmas.some(name => !results.some(m => m[1] === name && /^verified \(/.test(m[2]))) || /wellformedness check(?:s)? failed|wellformedness checks failed/i.test(output)) {
        error ??= 'every lemma must be verified without wellformedness failures'
      }
    } else {
      const results = output.match(/^RESULT .+$/gm) ?? []
      if (!results.length || results.some(line => !line.endsWith(' is true.'))) {
        error ??= 'every query must be proved true'
      }
    }
    if (error !== undefined) {
      failed++
      process.exitCode = 1
      console.error(`[${tool}] FAILED ${model}: ${error}`)
    } else ran++
  }
}
const status = failed > 0 ? 'FAILED' : skipped > 0 ? 'INCOMPLETE' : 'COMPLETE'
console.log(`[verify:crypto] ${status}: ${ran} proof files verified; ${skipped} skipped; ${failed} failed.`)
