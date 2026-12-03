#!/usr/bin/env node
/**
 * Run Chronolog's off-log symbolic cryptographic protocol proofs (Tamarin Prover & ProVerif).
 * Gracefully reports missing native binaries when run on machines without Tamarin/ProVerif installed.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import console from 'node:console'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const cryptoDir = resolve(root, 'specs/crypto')

function hasBin(name) {
  return spawnSync('which', [name], { stdio: 'ignore' }).status === 0
}

const tamarinModels = [
  'key_chain_and_groups.spthy',
  'treekem_epochs.spthy',
  'branch_scope_isolation.spthy',
]
const proverifModels = ['anonymous_envelopes.pv', 'xwing_classical_break.pv']

let ran = 0
if (hasBin('tamarin-prover')) {
  for (const m of tamarinModels) {
    console.log(`[tamarin] verifying ${m}...`)
    execFileSync('tamarin-prover', ['--prove', resolve(cryptoDir, m)], { stdio: 'inherit' })
    ran++
  }
} else {
  console.log('[tamarin] tamarin-prover not found on PATH; skipping Tamarin proofs (install tamarin-prover to execute).')
}

if (hasBin('proverif')) {
  for (const m of proverifModels) {
    console.log(`[proverif] verifying ${m}...`)
    execFileSync('proverif', [resolve(cryptoDir, m)], { stdio: 'inherit' })
    ran++
  }
} else {
  console.log('[proverif] proverif not found on PATH; skipping ProVerif equivalence checks (install proverif to execute).')
}

console.log(`[verify:crypto] completed (${ran} proof files executed).`)
