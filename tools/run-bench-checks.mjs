#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { checkReport, runVitest } from './lib/verification-report.mjs'

// `pnpm bench:check`'s vitest half (vitest.bench.config.ts). A zero exit alone proves nothing here: a
// check that is skipped, todo, empty or missing passes silently, so every file must report at least
// its floor of tests and every one must have passed. Raise a floor when a check file gains tests.
const floors = {
  'bench/checks/cold-join.check.ts': 1,
  'bench/checks/no-finality-wait.check.ts': 1,
  'bench/checks/op-costs.check.ts': 4,
  'bench/checks/page-log.check.ts': 1,
  'bench/checks/page-size.check.ts': 2,
  'bench/checks/saved-log.check.ts': 1,
  // One test per member count; BENCH_LOAD_SIZES changes how many
  'bench/checks/server-load.check.ts': 1,
}

const root = resolve(import.meta.dirname, '..')
const files = readdirSync(join(root, 'bench/checks')).filter(name => name.endsWith('.check.ts')).map(name => 'bench/checks/' + name).sort()
for (const file of files) if (!(file in floors)) throw new Error('Bench check has no floor in tools/run-bench-checks.mjs: ' + file)
for (const file of Object.keys(floors)) if (!files.includes(file)) throw new Error('Bench check floor names a missing file: ' + file)

const results = runVitest(['--config', 'vitest.bench.config.ts'])
const verified = checkReport(results, files)
for (const [file, minimum] of Object.entries(floors)) {
  const actual = verified.get(file)?.size ?? 0
  if (actual < minimum) throw new Error(`Bench check below baseline for ${file}: ${actual} passed, expected at least ${minimum}`)
}
process.stdout.write(`Verified ${results.numPassedTests} bench checks across ${verified.size} files without skips\n`)
