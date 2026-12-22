// The test files of a run: which of them a stored pass covers, and the run of the rest.
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import process from 'node:process'
import { gunzipSync, gzipSync } from 'node:zlib'
import { ownedTempDir, removeOwnedTemp } from '../lib/owned-temp.mjs'
import { InputReader } from './inputs.mjs'
import { keyOf, runKey } from './store.mjs'
import { traced } from './trace-run.mjs'
import { digestInputs, vitestInputs } from './traces.mjs'

/**
 * How each suite runs Vitest. `strict` refuses a skipped test in any file, `portable` allows one
 * (some tests belong to one platform), `coverage` measures, and holds the thresholds over every file.
 */
export const SUITES = {
  strict: { args: ['--no-file-parallelism', '--no-allowOnly'], skips: false, coverage: false },
  portable: { args: ['--no-file-parallelism', '--no-allowOnly'], skips: true, coverage: false },
  coverage: {
    args: ['--coverage', '--coverage.provider=custom', '--coverage.customProviderModule=./tools/check-cache/coverage-provider.mjs',
      '--no-file-parallelism', '--testTimeout=900000', '--hookTimeout=900000', '--reporter=./tools/coverage-reporter.mjs',
      '--dangerouslyIgnoreUnhandledErrors'],
    skips: true, coverage: true,
  },
}

/** Random schedules and inputs whose worth is a fresh draw on every push: their passes are never stored. */
export const alwaysRuns = file => /(?:\.fuzz|chaos)\.test\.ts$/u.test(file)

/** The parts a run is split into, a Vitest process each: a part's passes are kept as soon as it ends. */
export function partsOf(files, durations, { targetMs = 180_000, most = 60 } = {}) {
  const parts = []
  let ms = Infinity
  for (const file of files) {
    const cost = durations[file] ?? 2_000
    if (ms + cost > targetMs || parts.at(-1).length >= most) { parts.push([]); ms = 0 }
    parts.at(-1).push(file)
    ms += cost
  }
  return parts
}

/** What one file did, from its entry in Vitest's JSON report. */
export function outcomeOf(result, skips) {
  const tests = result.assertionResults
  const passed = tests.filter(test => test.status === 'passed').length
  const titles = new Set(tests.map(test => test.fullName))
  const ms = Math.max(0, Math.round((result.endTime ?? 0) - (result.startTime ?? 0)))
  const failed = result.status !== 'passed' || tests.some(test => test.status === 'failed') || titles.size !== tests.length || titles.has('')
  const skipped = passed !== tests.length || passed === 0
  return { status: failed || (skipped && !skips) ? 'failed' : passed === 0 ? 'no evidence' : 'passed', tests: passed, ms }
}

const reportName = file => file.replace(/[^\w.-]/gu, '+') + '.json'

/** One Vitest process over `files`, traced. */
async function runPart({ root, files, args, skips, env, extra, stdio }) {
  const { result, traces, dispose } = await traced(root, async childEnv => {
    const report = join(childEnv.CHRONOLOG_TRACE_DIR, '..', 'report.json'), errors = join(childEnv.CHRONOLOG_TRACE_DIR, '..', 'errors.json')
    const child = spawn(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...args,
      '--reporter=default', '--reporter=json', '--outputFile.json=' + report, '--reporter=' + join(import.meta.dirname, 'reporter.mjs'),
      ...files.map(file => join(root, file))], { cwd: root, stdio, env: { ...childEnv, ...extra, CHRONOLOG_TRACE_REPORT: errors } })
    const stop = () => child.kill('SIGTERM')
    for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, stop)
    const exit = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', (code, signal) => resolve(code ?? signal)) })
    for (const signal of ['SIGINT', 'SIGTERM']) process.off(signal, stop)
    const json = path => existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null
    return { exit, report: json(report), errors: json(errors) }
  }, env)
  const outcomes = new Map(), problems = []
  for (const suite of result.report?.testResults ?? []) {
    const file = relative(root, suite.name).split(sep).join('/')
    if (!files.includes(file) || outcomes.has(file)) problems.push('Unexpected or duplicate test file: ' + file)
    outcomes.set(file, outcomeOf(suite, skips))
  }
  if (result.exit !== 0) problems.push('Vitest failed: ' + result.exit)
  const inputs = vitestInputs(root, traces)
  return {
    outcomes, problems, dispose, certain: result.errors?.unowned === 0,
    inputs: file => inputs.get(file) ?? { reasons: ['no trace of its worker'], records: [] },
  }
}

/**
 * Which files a stored pass covers now, and why each other one runs.
 * @param {{ root: string, suite: string, files: string[], store: import('./store.mjs').ResultStore, env?: NodeJS.ProcessEnv, args?: string[] }} options
 */
export function storedPasses({ root, suite, files, store, env = process.env, args = [] }) {
  const run = runKey(root, env), reader = new InputReader(root)
  const key = file => keyOf(run, { kind: 'test file', suite, args: [...SUITES[suite].args, ...args], file })
  const known = new Map(), why = new Map()
  for (const file of files) {
    const found = alwaysRuns(file) ? { entry: null, why: 'runs on every push' } : store.lookup(key(file), reader)
    if (found.entry === null) why.set(file, found.why)
    else known.set(file, found.entry)
  }
  return { key, known, why }
}

/**
 * Runs or reuses every file, each once.
 * @param {{
 *   root: string, suite: string, files: string[], store: import('./store.mjs').ResultStore, audit?: boolean,
 *   commit?: string | null, env?: NodeJS.ProcessEnv, stdio?: 'inherit' | 'ignore', args?: string[], stopped?: () => boolean,
 * }} options `audit` runs everything, and a stored pass the run does not repeat is a problem
 * @returns {Promise<{ rows: Map<string, any>, problems: string[] }>}
 */
export async function checkFiles({ root, suite, files, store, audit = false, commit = null, env = process.env, stdio = 'inherit', args: more = [], stopped = () => false }) {
  const { args: own, skips, coverage } = SUITES[suite]
  const args = [...own, ...more]
  const { key, known, why } = storedPasses({ root, suite, files, store, env, args: more })
  const rows = new Map(), problems = []
  for (const [file, entry] of known) {
    if (audit) why.set(file, 'audit')
    else rows.set(file, { status: 'reused', tests: entry.value.tests, ms: 0, commit: entry.commit })
  }

  // Raw coverage reports, one per test file: the last part totals them all
  const raw = ownedTempDir('chronolog-coverage-'), reused = join(raw, 'reused.json')
  mkdirSync(join(raw, 'files'))
  const rawReport = file => join(raw, 'files', reportName(file))
  if (coverage) for (const file of rows.keys()) writeFileSync(rawReport(file), gunzipSync(store.blob(known.get(file))))

  const order = [...why.keys()].sort((a, b) => Number(alwaysRuns(a)) - Number(alwaysRuns(b)))
  const parts = partsOf(order, store.durations)
  if (coverage && parts.length === 0) problems.push('No file ran, so none totalled the coverage')
  for (const [i, part] of parts.entries()) {
    if (stopped()) break
    const extra = {}
    if (coverage) extra.CHRONOLOG_TRACE_COVERAGE = join(raw, 'files')
    if (coverage && i === parts.length - 1) {
      extra.CHRONOLOG_TRACE_REUSED = reused
      writeFileSync(reused, JSON.stringify(readdirSync(join(raw, 'files')).map(name => join(raw, 'files', name))))
      for (const file of files) if (!part.includes(file) && !existsSync(rawReport(file))) problems.push('No coverage report of ' + file)
    }
    const ran = await runPart({ root, files: part, args, skips, env, extra, stdio })
    problems.push(...ran.problems)
    const reader = new InputReader(root) // what the files are now, not when the run was planned
    for (const file of part) {
      const row = { status: 'not reported', tests: 0, ms: 0, ...ran.outcomes.get(file), why: why.get(file) }
      rows.set(file, row)
      if (row.ms > 0) store.durations[file] = row.ms
      const before = known.get(file)
      if (before !== undefined && row.status !== 'passed') {
        problems.push(`${file}: the store holds a pass (${before.commit}) with these very inputs, and it now ${row.status}: the store is wrong or the test is not deterministic`)
      }
      if (row.status !== 'passed' || alwaysRuns(file)) continue
      const { reasons, inputs } = digestInputs(reader, ran.inputs(file))
      if (!ran.certain) reasons.push('the run had errors no file owns')
      if (coverage && !existsSync(rawReport(file))) reasons.push('no coverage report')
      if (reasons.length) row.unstored = reasons
      else store.add({ key: key(file), unit: `${suite} ${file}`, inputs, value: { tests: row.tests }, commit,
        ...(coverage ? { blob: gzipSync(readFileSync(rawReport(file))) } : {}) })
    }
    ran.dispose()
    store.save()
  }
  removeOwnedTemp(raw)
  for (const file of files) {
    if (!rows.has(file)) rows.set(file, { status: 'not run', tests: 0, ms: 0 })
    const { status } = rows.get(file)
    if (status !== 'passed' && status !== 'reused' && !(skips && status === 'no evidence')) problems.push(`${file}: ${status}`)
  }
  return { rows, problems }
}
