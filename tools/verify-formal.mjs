#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { runVitest, verificationSummary } from './lib/verification-report.mjs'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({ options: {
  json: { type: 'string' },
  'skip-crypto': { type: 'boolean' },
  'skip-lean': { type: 'boolean' },
} })
const output = values.json === undefined ? null : resolve(root, values.json)

function run(command, args) {
  console.log('+', command, ...args)
  const result = spawnSync(command, args, {
    cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 2_400_000,
  })
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed (${result.status ?? result.signal})`)
  return result.stdout
}

function report(summary) {
  const json = JSON.stringify(summary, null, 2)
  if (output !== null) {
    mkdirSync(dirname(output), { recursive: true })
    writeFileSync(output, json + '\n')
  }
  console.log(json)
}

try {
  run(process.execPath, ['tools/compile-std-programs.mjs', '--check'])
  run(process.execPath, ['tools/check-reducer-env.mjs'])
  /** @type {object} */
  let crypto = { skipped: true }
  if (!values['skip-crypto']) {
    const log = run(process.execPath, ['tools/verify-crypto.mjs', '--require-tools'])
    const match = /^\[verify:crypto\] COMPLETE: (\d+) proof files verified; 0 skipped; 0 failed\.$/mu.exec(log)
    if (!match || Number(match[1]) < 9) throw new Error('Incomplete symbolic proof suite')
    crypto = { verified: Number(match[1]), skipped: 0, failed: 0 }
  }
  /** @type {object} */
  let lean = { skipped: true }
  if (!values['skip-lean']) {
    // The exporter compiles every source with warnings as errors before comparison.
    const log = run(process.execPath, ['tools/export-core-proof.mjs', '--check'])
    const match = /^Verified (\d+) core theorems \((\d+) bytes\)$/mu.exec(log)
    if (!match || Number(match[1]) < 63) throw new Error('Incomplete Lean core export')
    lean = { coreTheorems: Number(match[1]), exportBytes: Number(match[2]) }
  }
  const results = runVitest(['packages/verify/src/', '--pool=forks', '--maxWorkers=2', '--minWorkers=1'])
  const { tla, implementation, certTestsPassed } = verificationSummary(results)
  report({
    ok: true, complete: !values['skip-crypto'] && !values['skip-lean'],
    generatedArtifactsChecked: 2, tla, crypto, implementation, lean: { ...lean, certTestsPassed },
  })
} catch (error) {
  report({ ok: false, complete: false, error: error.message })
  throw error
}
