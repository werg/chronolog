import { readdirSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'

const root = resolve(import.meta.dirname, '../..')
const prefix = 'packages/verify/src/'

export function verificationFiles() {
  return readdirSync(join(root, prefix), { recursive: true })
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
      report.numFailedTests || report.numPendingTests || report.numTodoTests) {
    throw new Error('Incomplete or inconsistent Vitest report')
  }
  return files
}

export function verificationSummary(report) {
  const files = checkReport(report, verificationFiles())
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
  }
  const passed = [...files.values()].reduce((n, titles) => n + titles.size, 0)
  // Discovery catches omissions from the runner. Floors also catch accidental
  // deletions from the working tree. Raise these as the suite grows.
  if (specs.length < 33 || models.size < 100 || runner.size < 10 || certs.size < 8 || files.size < 140 || passed < 250) {
    throw new Error(`Verification below baseline: ${specs.length} models, ${models.size} model checks, ${runner.size} TLA runner checks, ${certs.size} certificate checks, ${passed} implementation checks in ${files.size} files`)
  }
  return {
    tla: { models: specs.length, passed: models.size, runnerChecks: runner.size },
    implementation: { files: files.size, passed },
    certTestsPassed: certs.size,
  }
}
