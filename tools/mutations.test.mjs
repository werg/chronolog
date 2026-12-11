import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { applyMutation, evaluateProof, evaluateTests, inventory, theoremLines } from './lib/mutations.mjs'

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
