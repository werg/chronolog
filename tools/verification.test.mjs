import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { changedPaths, requirements } from './verify-changes.mjs'
import { checkInventory, checkReport } from './lib/verification-report.mjs'
import { isCoverageUpdateTimeout } from './coverage-reporter.mjs'

const source = 'packages/peer-session/src/key-groups.ts'
const evidence = 'packages/verify/src/keytree-directory.test.ts'
const gaps = (changed, files = []) => requirements(changed, files).filter(c => !c.evidence.length).map(c => c.label)

test('requires all applicable layers and distinguishes runnable variants from unit tests', () => {
  assert.deepEqual(gaps(['README.md', 'packages/crypto/src/hpke.test.ts', 'packages/protocol/src/version.ts']), [])
  assert.deepEqual(gaps([source], ['packages/peer-session/src/key-groups.test.ts', 'specs/crypto/README.md']),
    ['implementation', 'state machine', 'symbolic protocol'])
  assert.deepEqual(gaps([source], [evidence, 'specs/tla/KeyGroupsAndRewrap.tla', 'specs/crypto/group_recipient.pv']), [])
  assert.deepEqual(gaps(['packages/materializer/src/replay-sequence.ts'], [evidence, 'specs/tla/ReplaySequencePages.tla']),
    ['core laws'])
  assert.deepEqual(gaps(['protocols/src/lib.rs'], [evidence, 'specs/tla/PageLogFold.tla']),
    ['consensus engine'])
  assert.deepEqual(gaps(['protocols/src/lib.rs'], [evidence, 'specs/tla/PageLogFold.tla', 'protocols/tests/step_abi.rs']), [])
  assert.deepEqual(gaps(['packages/verify/src/tla.ts', 'packages/verify/src/lean.ts'], [evidence]),
    ['Lean verifier', 'TLA verifier'])
  assert.deepEqual(gaps(['packages/materializer/src/protocol-step-journal.ts'], [evidence]), ['consensus engine'])
  assert.deepEqual(gaps(['packages/materializer/src/protocol-step-journal.ts'],
    [evidence, 'packages/materializer/src/protocol-runtime-journal.test.ts']), [])
  assert.deepEqual(gaps(['packages/materializer/src/std/programs/interpretation.mjs'], [evidence]),
    ['state machine', 'core laws'])
  assert.deepEqual(gaps(['specs/lean/wasi-checker/src/main.rs']), ['Lean verifier'])
  assert.deepEqual(gaps(['packages/materializer/src/std/programs/builders.mjs'], ['packages/verify/src/tla-specs.test.ts']),
    ['implementation', 'state machine'])
})

test('includes committed, staged, untracked and removed paths, without credit for deleting tests', () => {
  const dir = mkdtempSync(join(tmpdir(), 'verification-diff-'))
  const git = (...args) => execFileSync('git', ['-c', 'user.name=test', '-c', 'user.email=test@example.org', ...args], { cwd: dir })
  try {
    git('init', '-q')
    for (const file of [source, evidence]) {
      mkdirSync(join(dir, file, '..'), { recursive: true })
      writeFileSync(join(dir, file), 'original')
    }
    git('add', '.')
    git('commit', '-qm', 'base')
    git('branch', 'base')
    chmodSync(join(dir, evidence), 0o755)
    assert.deepEqual(changedPaths('base', dir).evidence, [])
    writeFileSync(join(dir, evidence), '   original  ')
    assert.deepEqual(changedPaths('base', dir).evidence, [])
    writeFileSync(join(dir, evidence), '')
    assert.deepEqual(changedPaths('base', dir).evidence, [])
    writeFileSync(join(dir, evidence), 'new assertion')
    assert.deepEqual(changedPaths('base', dir).evidence, [evidence])
    git('rm', '-q', '-f', source, evidence)
    git('commit', '-qm', 'drop both')
    const staged = 'packages/verify/src/file with spaces.test.ts'
    mkdirSync(join(dir, staged, '..'), { recursive: true })
    writeFileSync(join(dir, staged), 'staged')
    git('add', '.')
    const local = 'specs/crypto/local.pv'
    mkdirSync(join(dir, local, '..'), { recursive: true })
    writeFileSync(join(dir, local), 'local')
    writeFileSync(join(dir, 'specs/crypto/blank.pv'), ' ')
    const diff = changedPaths('base', dir)
    assert.deepEqual(diff.evidence.sort(), [staged, local])
    assert.deepEqual(gaps(diff.changed, diff.evidence), ['state machine'])
    assert.deepEqual(gaps(diff.changed), ['implementation', 'state machine', 'symbolic protocol'])
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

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

test('only the known coverage worker RPC timeout is exempt', () => {
  const error = { message: '[vitest-worker]: Timeout calling "onTaskUpdate"', stack: 'node_modules/vitest/dist/chunks/rpc.a.js' }
  assert.equal(isCoverageUpdateTimeout(error), true)
  assert.equal(isCoverageUpdateTimeout({ ...error, message: 'rejection' }), false)
  assert.equal(isCoverageUpdateTimeout({ ...error, stack: 'application.ts' }), false)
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
