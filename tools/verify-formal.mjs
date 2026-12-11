#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { verificationSummary } from './lib/verification-report.mjs'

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

const workDir = mkdtempSync(join(tmpdir(), 'chronolog-verify-formal-'))
try {
  run(process.execPath, ['tools/compile-std-programs.mjs', '--check'])
  run(process.execPath, ['tools/check-reducer-env.mjs'])
  let crypto = { skipped: true }
  if (!values['skip-crypto']) {
    const log = run(process.execPath, ['tools/verify-crypto.mjs', '--require-tools'])
    const match = /^\[verify:crypto\] COMPLETE: (\d+) proof files verified; 0 skipped; 0 failed\.$/mu.exec(log)
    if (!match || Number(match[1]) < 8) throw new Error('Incomplete symbolic proof suite')
    crypto = { verified: Number(match[1]), skipped: 0, failed: 0 }
  }
  let lean = { skipped: true }
  if (!values['skip-lean']) {
    // The exporter compiles every source with warnings as errors before comparison.
    const log = run(process.execPath, ['tools/export-core-proof.mjs', '--check'])
    const match = /^Verified (\d+) core theorems \((\d+) bytes\)$/mu.exec(log)
    if (!match || Number(match[1]) < 62) throw new Error('Incomplete Lean core export')
    lean = { coreTheorems: Number(match[1]), exportBytes: Number(match[2]) }
  }
  const path = join(workDir, 'verification.json')
  run(process.execPath, [
    'node_modules/vitest/vitest.mjs', 'run', 'packages/verify/src/', '--pool=forks',
    '--no-file-parallelism', '--no-allowOnly', '--reporter=default', '--reporter=json', '--outputFile=' + path,
  ])
  const { tla, implementation, certTestsPassed } = verificationSummary(JSON.parse(readFileSync(path, 'utf8')))
  report({
    ok: true, complete: !values['skip-crypto'] && !values['skip-lean'],
    generatedArtifactsChecked: 2, tla, crypto, implementation, lean: { ...lean, certTestsPassed },
  })
} catch (error) {
  report({ ok: false, complete: false, error: error.message })
  throw error
} finally {
  rmSync(workDir, { recursive: true, force: true })
}
