import inventory from '../test-inventory.json' with { type: 'json' }
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync, rmSync } from 'node:fs'
import { ownedTempDir } from './owned-temp.mjs'
import process from 'node:process'
import { join, relative, resolve, sep } from 'node:path'

const root = resolve(import.meta.dirname, '../..')
const prefix = 'packages/verify/src/'

// Each invocation gets a fresh directory so a stale report can never qualify
// the run. Stream Vitest output even while slow model suites are running.
export function runVitest(args) {
  const dir = ownedTempDir('chronolog-verify-')
  try {
    const path = join(dir, 'results.json')
    const result = spawnSync(process.execPath, [
      'node_modules/vitest/vitest.mjs', 'run', ...args, '--no-allowOnly',
      '--reporter=default', '--reporter=json', '--outputFile=' + path,
    ], { cwd: root, stdio: 'inherit' })
    if (result.error) throw result.error
    if (result.status !== 0) throw new Error('Vitest failed: ' + (result.status ?? result.signal))
    return JSON.parse(readFileSync(path, 'utf8'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Every test file `vitest.config.ts` includes. */
export function testFiles(cwd = root) {
  const discover = dir => readdirSync(join(cwd, dir), { withFileTypes: true }).flatMap(entry => {
    if (['node_modules', 'dist', 'artifacts', 'vendor'].includes(entry.name)) return []
    const path = dir + '/' + entry.name
    return entry.isDirectory() ? discover(path) : path.endsWith('.test.ts') ? [path] : []
  })
  return ['packages', 'test', 'tools'].flatMap(discover).sort()
}

/**
 * The floors of the whole suite.
 * @param {Map<string, { size: number }>} files the tests that passed in each file
 */
export function checkFullInventory(files) {
  checkInventory(files)
  const tests = [...files.values()].reduce((n, { size }) => n + size, 0)
  if (files.size < 402 || tests < 2640) throw new Error('Full test inventory below baseline')
  return tests
}

export function verificationFiles() {
  return /** @type {string[]} */ (readdirSync(join(root, prefix), { recursive: true }))
    .filter(name => name.endsWith('.test.ts'))
    .map(name => prefix + name.split(sep).join('/')).sort()
}

// Successful process exit alone does not establish that every test ran. Check
// the inventory against the individual results, including skipped assertions.
export function checkReport(report, expected, cwd = root) {
  const remaining = new Set(expected)
  const files = new Map()
  let passed = 0
  for (const suite of report.testResults) {
    const file = relative(cwd, resolve(cwd, suite.name)).split(sep).join('/')
    if (!remaining.delete(file)) throw new Error('Unexpected or duplicate test file: ' + file)
    if (suite.status !== 'passed' || !suite.assertionResults.length) throw new Error('Failed or empty suite: ' + file)
    const titles = new Set()
    for (const test of suite.assertionResults) {
      if (test.status !== 'passed') throw new Error(`${file}: ${test.fullName} was ${test.status}`)
      if (!test.fullName || titles.has(test.fullName)) throw new Error(`${file}: missing or duplicate title ${test.fullName}`)
      titles.add(test.fullName)
    }
    passed += titles.size
    files.set(file, titles)
  }
  if (remaining.size) throw new Error('Missing test files: ' + [...remaining].join(', '))
  if (!report.success || !passed || report.numTotalTests !== passed || report.numPassedTests !== passed ||
      report.numFailedTestSuites || report.numPendingTestSuites || report.numFailedTests || report.numPendingTests || report.numTodoTests) {
    throw new Error('Incomplete or inconsistent Vitest report')
  }
  return files
}

// The v3 migration removed the old application suites. Protect every
// remaining suite individually, including when a replacement has the same size.
export function checkInventory(files, /** @type {Record<string, number>} */ baseline = inventory) {
  for (const [file, minimum] of Object.entries(baseline)) {
    const actual = files.get(file)?.size ?? 0
    if (!Number.isSafeInteger(minimum) || minimum < 1 || actual < minimum) {
      throw new Error(`Test inventory below baseline for ${file}: ${actual} passed, expected at least ${minimum}`)
    }
  }
}

export function verificationSummary(report) {
  const files = checkReport(report, verificationFiles())
  checkInventory(files, Object.fromEntries(Object.entries(inventory).filter(([file]) => file.startsWith(prefix))))
  const take = name => {
    const path = prefix + name + '.test.ts'
    const tests = files.get(path)
    if (!tests) throw new Error('Missing required suite: ' + path)
    files.delete(path)
    return tests
  }
  const models = take('tla-specs')
  const runner = take('tla-runner')
  const certs = take('lean-cert')
  const specs = readdirSync(join(root, 'specs/tla')).filter(name => name.endsWith('.tla'))
  for (const name of specs) {
    if (![...models].some(title => title.endsWith('exhaustively verifies specs/tla/' + name))) {
      throw new Error('No passing exploration for ' + name)
    }
    if (![...models].some(title => title.includes('refutes specs/tla/' + name + ': '))) {
      throw new Error('No passing mutation for ' + name)
    }
  }
  const passed = [...files.values()].reduce((n, titles) => n + titles.size, 0)
  // Discovery catches omissions from the runner. Floors also catch accidental
  // deletions from the working tree. Raise these as the suite grows.
  if (specs.length < 48 || models.size < 279 || runner.size < 17 || certs.size < 9 || files.size < 114 || passed < 407) {
    throw new Error(`Verification below baseline: ${specs.length} models, ${models.size} model checks, ${runner.size} TLA runner checks, ${certs.size} certificate checks, ${passed} implementation checks in ${files.size} files`)
  }
  return {
    tla: { models: specs.length, passed: models.size, runnerChecks: runner.size },
    implementation: { files: files.size, passed },
    certTestsPassed: certs.size,
  }
}
