import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { applyMutation, evaluateCargo, evaluateProof, evaluateTests, inventory, isCargoCase, parseCargoTests, theoremLines } from './lib/mutations.mjs'

test('the checked-in inventory contains every group and only unique, applicable edits', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mutation-inventory-'))
  try {
    assert.throws(() => inventory(dir), /Missing mutation group/u)
    cpSync(join(import.meta.dirname, 'mutations'), dir, { recursive: true })
    const cases = inventory(dir)
    assert.ok(cases.length >= 36)
    const path = join(dir, 'reducer.json')
    const entries = JSON.parse(readFileSync(path, 'utf8'))
    writeFileSync(path, JSON.stringify([...entries, { ...entries[0], id: 'reducer-duplicate' }]))
    assert.throws(() => inventory(dir), /Duplicate mutation/u)
    writeFileSync(path, '[]')
    assert.throws(() => inventory(dir), /Below mutation baseline/u)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('edits are literal and fail on stale, ambiguous, or ineffective anchors', () => {
  const edit = { id: 'example', find: 'value', replace: '$&' }
  assert.equal(applyMutation('a value', edit), 'a $&')
  for (const source of ['other', 'value value']) assert.throws(() => applyMutation(source, edit), /unique/u)
  assert.throws(() => applyMutation('value', { ...edit, replace: 'value ' }), /effective/u)
})

const suite = 'packages/verify/src/example.test.ts'
const witness = { test: 'checks state' }
const pass = { title: witness.test, fullName: 'suite > checks state', state: 'passed', errors: [] }
const other = { ...pass, title: 'other', fullName: 'suite > other' }
const fail = { ...pass, state: 'failed', errors: [{ name: 'AssertionError' }] }
const clean = { applied: 0, files: [suite], issues: [], exit: 0, reason: 'passed', tests: [pass, other] }
const caught = { ...clean, applied: 1, exit: 1, reason: 'failed', tests: [fail, other] }
const baseline = evaluateTests(clean, suite)

test('only a failing named assertion on the same suite kills a mutant', () => {
  const check = run => evaluateTests(run, suite, witness, baseline)
  assert.equal(check(caught), 'killed')
  assert.equal(check({ ...clean, applied: 1 }), 'survived')
  assert.throws(() => evaluateTests({ ...caught, applied: 0 }, suite), /Unmodified/u)
  assert.throws(() => check({ ...caught, tests: [pass, { ...other, state: 'failed', errors: fail.errors }] }), /unrelated/u)
  assert.throws(() => evaluateTests(caught, suite, { test: 'absent' }, baseline), /witness/u)
  for (const change of [
    { exit: 0 }, { reason: 'interrupted' }, { issues: ['unhandled error'] }, { files: [] },
    { applied: 0 }, { applied: 2 }, { tests: [fail] }, { tests: [fail, fail] },
    { tests: [fail, { ...other, state: 'skipped' }] },
    { tests: [{ ...fail, errors: [{ name: 'TypeError' }] }, other] },
    { tests: [{ ...fail, errors: [{ name: 'Error', message: 'timeout' }] }, other] },
  ]) assert.throws(() => check({ ...caught, ...change }))
})

test('Lean must reject the mutated definition through the original named proof', () => {
  const edit = { source: 'specs/lean/Fixture.lean', find: 'n := 1', replace: 'n := 2', test: 'holds', diagnostic: 'unsolved goals' }
  const text = 'def n := 1\ntheorem holds : n = 1 := by\n  simp [n]\ntheorem other : True := trivial'
  const lines = theoremLines(text, edit)
  assert.deepEqual(lines, { first: 2, last: 3 })
  assert.throws(() => theoremLines(text, { ...edit, find: 'simp [n]' }), /unchanged theorem/u)
  const error = { severity: 'error', fileName: 'Fixture.lean', data: 'unsolved goals\n⊢ False', pos: { line: 3 } }
  assert.equal(evaluateProof(0, []), 'passed')
  assert.equal(evaluateProof(0, [], edit, lines), 'survived')
  assert.equal(evaluateProof(1, [error], edit, lines), 'killed')
  for (const invalid of [[], [error, error], [{ ...error, data: 'parse error' }],
    [{ ...error, pos: { line: 1 } }], [{ ...error, pos: { line: 4 } }], [{ ...error, fileName: 'Other.lean' }]]) {
    assert.throws(() => evaluateProof(1, invalid, edit, lines), /Unexpected Lean failure/u)
  }
})

test('a Rust case kills a mutant only through an assertion panic in its named cargo test', () => {
  const rust = { suite: 'protocols/tests/step_abi.rs', source: 'protocols/src/raft.rs', test: 'checks_state' }
  assert.equal(isCargoCase(rust), true)
  assert.equal(isCargoCase({ suite }), false)
  const summary = (passed, failed, extra = '0 ignored; 0 measured; 0 filtered out') =>
    `test result: ${failed ? 'FAILED' : 'ok'}. ${passed} passed; ${failed} failed; ${extra}; finished in 0.01s`
  const panic = (name, message) => `---- ${name} stdout ----\n\nthread '${name}' (4242) panicked at protocols/tests/step_abi.rs:9:5:\n${message}\n  left: Null\n`
  const cleanOut = ['running 2 tests', 'test checks_state ... ok', 'test other - should panic ... ok', '', summary(2, 0)].join('\n')
  const failing = (name, message) => ['running 2 tests', `test ${name} ... FAILED`,
    `test ${name === 'other' ? 'checks_state' : 'other'} ... ok`, '', 'failures:', '', panic(name, message), summary(1, 1)].join('\n')
  const caughtOut = failing('checks_state', 'assertion `left == right` failed')
  assert.deepEqual(parseCargoTests(caughtOut).tests.map(t => [t.name, t.state]), [['checks_state', 'failed'], ['other', 'passed']])
  const names = evaluateCargo({ exit: 0, stdout: cleanOut, applied: 0 }, rust.suite)
  assert.deepEqual(names, ['checks_state', 'other'])
  const check = run => evaluateCargo({ exit: 101, applied: 1, ...run }, rust.suite, rust, names)
  assert.equal(check({ stdout: caughtOut }), 'killed')
  assert.equal(check({ stdout: failing('checks_state', 'assertion failed: ok') }), 'killed')
  assert.equal(check({ stdout: cleanOut, exit: 0 }), 'survived')
  assert.throws(() => evaluateCargo({ exit: 101, stdout: caughtOut, applied: 0 }, rust.suite), /Unmodified/u)
  assert.throws(() => check({ stdout: failing('other', 'assertion failed: ok') }), /unrelated/u)
  assert.throws(() => check({ stdout: failing('checks_state', 'called `Option::unwrap()` on a `None` value') }), /Non-assertion/u)
  assert.throws(() => check({ stdout: failing('checks_state', 'custom message') }), /Non-assertion/u)
  assert.throws(() => evaluateCargo({ exit: 101, stdout: caughtOut, applied: 1 }, rust.suite, { test: 'absent' }, names), /witness/u)
  for (const run of [
    { stdout: 'error[E0308]: mismatched types' }, { stdout: caughtOut, exit: 0 }, { stdout: caughtOut, applied: 0 },
    { stdout: caughtOut + '\n' + summary(1, 1) }, { stdout: caughtOut.replace('0 filtered out', '3 filtered out') },
    { stdout: caughtOut.replace('test other ... ok', 'test other ... ignored') },
    { stdout: caughtOut.replace('test other ... ok', 'test renamed ... ok') },
  ]) assert.throws(() => check(run))
})
