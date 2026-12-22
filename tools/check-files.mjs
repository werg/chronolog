#!/usr/bin/env node
// Runs the test files whose inputs changed since a stored pass and reuses the pass of the others
// (docs/VERIFICATION.md, "Incremental checks").
//
//   node tools/check-files.mjs --suite strict|portable|coverage --store <dir> [--audit]
//                              [--files a.test.ts,b.test.ts] [--plan]
//
// --audit runs every file and fails if one a stored pass covers does not pass. --files checks only
// the named files, without the inventory of the whole suite. --plan only says what would run.
import './lib/contain-tmp.mjs'
import console from 'node:console'
import { appendFileSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { SUITES, checkFiles, storedPasses } from './check-cache/files.mjs'
import { ResultStore } from './check-cache/store.mjs'
import { headCommit } from './check-cache/trace-run.mjs'
import { checkFullInventory, testFiles } from './lib/verification-report.mjs'

const { values } = parseArgs({ options: {
  suite: { type: 'string' }, store: { type: 'string' }, audit: { type: 'boolean' }, files: { type: 'string' }, plan: { type: 'boolean' },
} })
if (values.store === undefined || values.suite === undefined || !Object.hasOwn(SUITES, values.suite)) {
  throw new Error('Expected --suite ' + Object.keys(SUITES).join('|') + ' and --store <dir>')
}
const root = realpathSync(resolve(import.meta.dirname, '..'))
const all = testFiles(root)
const files = values.files === undefined ? all : values.files.split(',')
const unknown = files.filter(file => !all.includes(file))
if (files.length === 0 || unknown.length) throw new Error('Unknown test files: ' + (unknown.join(', ') || '(none given)'))
const store = new ResultStore(values.store)
console.log(`Store: ${store.size} results in ${values.store}`)

if (values.plan) {
  const { known, why } = storedPasses({ root, suite: values.suite, files, store })
  for (const file of files) console.log(known.has(file) ? `reuse ${file}` : `run   ${file} (${why.get(file)})`)
  process.exit(0)
}

let stopped = false
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => { stopped = true })
const { rows, problems } = await checkFiles({ root, suite: values.suite, files, store, audit: values.audit, commit: headCommit(root), stopped: () => stopped })
store.save()

const lines = [], group = new Map()
for (const [file, row] of rows) group.set(row.status, [...(group.get(row.status) ?? []), file])
lines.push(`${values.suite}: ` + [...group].map(([status, list]) => `${list.length} ${status}`).join(', ') + ` of ${files.length} test files`)
const reasons = Map.groupBy([...rows].filter(([, row]) => row.why), ([, row]) => row.why)
for (const [why, list] of [...reasons].sort((a, b) => b[1].length - a[1].length).slice(0, 8)) lines.push(`  ran ${list.length}: ${why}`)
for (const [file, row] of rows) if (row.unstored) lines.push(`  never reused: ${file}: ${row.unstored.slice(0, 3).join('; ')}`)
if (problems.length === 0 && values.files === undefined && values.suite === 'strict') {
  const tests = checkFullInventory(new Map([...rows].map(([file, { tests: size }]) => [file, { size }])))
  lines.push(`Verified ${tests} assertions across ${rows.size} files without skips, each run now or reused from a run with the same inputs`)
}
for (const problem of problems) lines.push('FAILED: ' + problem)
console.log(lines.join('\n'))
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.map(line => line.replace(/^ {2}/u, '- ')).join('\n') + '\n')
if (problems.length || stopped) process.exitCode = 1
