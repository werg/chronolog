import assert from 'node:assert/strict'
import test from 'node:test'
import { checkReport } from './lib/verification-report.mjs'

const evidence = 'packages/verify/src/internal-equivalence.test.ts'
const assertion = { fullName: 'checks the invariant', status: 'passed' }
const suite = { name: evidence, status: 'passed', assertionResults: [assertion] }
const report = { success: true, numPassedTests: 1, numTotalTests: 1, testResults: [suite] }
test('a passing total cannot hide a missing file, duplicate, skipped, empty or failed case', () => {
  const check = (files, results) => checkReport({ ...report, testResults: results }, files)
  assert.equal(check([evidence], [suite]).size, 1)
  assert.throws(() => check([evidence, 'new.test.ts'], [suite]), /Missing test files/u)
  assert.throws(() => check([evidence], [suite, suite]), /duplicate test file/u)
  assert.throws(() => check([evidence], [{ ...suite, assertionResults: [] }]), /empty suite/u)
  assert.throws(() => check([evidence], [{ ...suite, assertionResults: [assertion, assertion] }]), /duplicate title/u)
  for (const status of ['pending', 'skipped', 'todo', 'failed']) {
    assert.throws(() => check([evidence], [{ ...suite, assertionResults: [{ ...assertion, status }] }]), /was /u)
  }
  assert.throws(() => checkReport({ ...report, numPendingTestSuites: 1 }, [evidence]), /inconsistent/u)
  assert.throws(() => checkReport({ ...report, numTotalTests: 2 }, [evidence]), /inconsistent/u)
})
