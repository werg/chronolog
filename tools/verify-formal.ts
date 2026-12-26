#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({
  options: {
    json: { type: 'string' },
    'skip-crypto': { type: 'boolean' },
    'skip-lean': { type: 'boolean' },
  },
})
const output = values.json === undefined ? null : resolve(root, values.json)

function run(command: string, args: readonly string[]): string {
  console.log('+', command, ...args)
  const result = spawnSync(command, [...args], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    timeout: 2_400_000,
  })
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed (${result.status ?? result.signal})`)
  return result.stdout
}

function report(summary: Record<string, unknown>): void {
  const json = JSON.stringify(summary, null, 2)
  if (output !== null) {
    mkdirSync(dirname(output), { recursive: true })
    writeFileSync(output, json + '\n')
  }
  console.log(json)
}

try {
  let crypto: Record<string, unknown> = { skipped: true }
  if (!values['skip-crypto']) {
    const log = run(process.execPath, ['tools/verify-crypto.ts', '--require-tools'])
    const match = /^\[verify:crypto\] COMPLETE: (\d+) proof files verified; 0 skipped; 0 failed\.$/mu.exec(log)
    if (!match || Number(match[1]) < 6) throw new Error('Incomplete symbolic proof suite')
    crypto = { verified: Number(match[1]), skipped: 0, failed: 0 }
  }
  let lean: Record<string, unknown> = { skipped: true }
  if (!values['skip-lean']) {
    // The exporter compiles every source with warnings as errors before comparison.
    const log = run(process.execPath, ['tools/export-core-proof.ts', '--check'])
    const match = /^Verified (\d+) core theorems \((\d+) bytes\)$/mu.exec(log)
    if (!match || Number(match[1]) < 60) throw new Error('Incomplete Lean core export')
    lean = { coreTheorems: Number(match[1]), exportBytes: Number(match[2]) }
  }
  report({
    ok: true,
    complete: !values['skip-crypto'] && !values['skip-lean'],
    crypto,
    lean,
  })
} catch (error) {
  report({ ok: false, complete: false, error: error instanceof Error ? error.message : String(error) })
  throw error
}
