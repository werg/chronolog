import assert from 'node:assert/strict'
import test from 'node:test'
import { checkInventory, checkReport } from './lib/verification-report.mjs'

const evidence = 'packages/verify/src/keytree-directory.test.ts'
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

test('the inventory catches a lost file or assertion even when another suite grows', () => {
  const baseline = { 'a.test.ts': 2, 'b.test.ts': 1 }
  const both = new Set(['first', 'second'])
  const one = new Set(['first'])
  const files = new Map([['a.test.ts', both], ['b.test.ts', one]])
  checkInventory(files, baseline)
  files.set('b.test.ts', both)
  files.set('a.test.ts', one)
  assert.throws(() => checkInventory(files, baseline), /a.test.ts.*1.*2/u)
  files.delete('a.test.ts')
  assert.throws(() => checkInventory(files, baseline), /a.test.ts.*0.*2/u)
})
