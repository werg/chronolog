import assert from 'node:assert/strict'
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { join } from 'node:path'
import test from 'node:test'
import { planShards, suiteOf } from './check-cache/mutations.mjs'
import { trackedConflictMarkers } from './check-conflict-markers.mjs'
import { mergeMutationReports, applyMutation, evaluateCargo, evaluateProof, evaluateTests, inventory, isCargoCase, mutationCapMs, parseCargoTests, selectCases, spawnFailure, theoremLines } from './lib/mutations.mjs'

test('the checked-in inventory contains every group and only unique, applicable edits', () => {
  const dir = ownedTempDir('mutation-inventory-')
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
  // A fast-check property that an assertion failed kills it; one that failed otherwise does not
  const property = { name: 'Error', message: 'Property failed after 1 tests', cause: 'AssertionError' }
  assert.equal(check({ ...caught, tests: [{ ...fail, errors: [property] }, other] }), 'killed')
  for (const error of [{ ...property, cause: 'TypeError' }, { ...property, cause: undefined }, { ...property, message: 'timeout' }]) {
    assert.throws(() => check({ ...caught, tests: [{ ...fail, errors: [error] }, other] }), /non-assertion/u)
  }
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

test('a mutant may take three times its baseline, never under two minutes, or the configured cap', () => {
  assert.equal(mutationCapMs(undefined, {}), 600_000)
  assert.equal(mutationCapMs(10_000, {}), 120_000)
  assert.equal(mutationCapMs(137_000, {}), 411_000)
  assert.equal(mutationCapMs(40_000.2, {}), 120_003)
  assert.equal(mutationCapMs(137_000, { CHRONOLOG_MUTATION_TIMEOUT_MS: '90000' }), 90_000)
  assert.equal(mutationCapMs(undefined, { CHRONOLOG_MUTATION_TIMEOUT_MS: '' }), 600_000)
  for (const bad of ['0', '-5', '1.5', 'soon']) {
    assert.throws(() => mutationCapMs(1, { CHRONOLOG_MUTATION_TIMEOUT_MS: bad }), /positive integer/u)
  }
})

test('a timed-out process is reported with its cap, apart from crashes and verdicts', () => {
  const timedOut = Object.assign(new Error('spawnSync node ETIMEDOUT'), { code: 'ETIMEDOUT' })
  assert.equal(spawnFailure({ error: timedOut, signal: 'SIGKILL', status: null }, 411_000), 'Timed out after the 411000 ms cap')
  assert.equal(spawnFailure({ error: new Error('spawn lean ENOENT'), status: null }, 1), 'spawn lean ENOENT')
  assert.equal(spawnFailure({ signal: 'SIGSEGV', status: null }, 1), 'Abnormal exit: SIGSEGV')
  assert.equal(spawnFailure({ status: 2 }, 1), 'Abnormal exit: 2')
  assert.equal(spawnFailure({ status: 0 }, 1), null)
  assert.equal(spawnFailure({ status: 1 }, 1), null)
})

test('a run takes every case, one group or the named ids, and refuses an unknown selection', () => {
  const cases = [{ id: 'a', group: 'wasm' }, { id: 'b', group: 'wasm' }, { id: 'c', group: 'proofs' }]
  assert.deepEqual(selectCases(cases).map(c => c.id), ['a', 'b', 'c'])
  assert.deepEqual(selectCases(cases, { group: 'wasm' }).map(c => c.id), ['a', 'b'])
  assert.deepEqual(selectCases(cases, { ids: 'c, a' }).map(c => c.id), ['a', 'c'])
  assert.throws(() => selectCases(cases, { ids: 'a,z' }), /Unknown mutation ids: z/u)
  assert.throws(() => selectCases(cases, { ids: ',' }), /Unknown mutation ids/u)
  assert.throws(() => selectCases(cases, { group: 'lean' }), /Unknown or empty group/u)
  assert.throws(() => selectCases(cases, { group: 'wasm', ids: 'a' }), /not both/u)
})

test('no tracked text file carries a merge conflict marker', () => {
  assert.deepEqual(trackedConflictMarkers(join(import.meta.dirname, '..')), [])
})

test('workers share the cases by measured time, each case on one, and a suite stays whole while it fits', () => {
  const cases = inventory(), minute = 60_000
  assert.deepEqual(planShards([], {}), [])
  const even = planShards(cases, Object.fromEntries(cases.map(c => [c.id, minute / 5])))
  assert.ok(even.length > 1 && even.length <= 12)
  assert.deepEqual(even.flatMap(shard => shard.ids).sort(), cases.map(c => c.id).sort())
  const by = new Map(cases.map(c => [c.id, c])), workers = Map.groupBy(even.flatMap((shard, i) => shard.ids.map(id => ({ i, suite: suiteOf(by.get(id)) }))), x => x.suite)
  for (const [suite, list] of workers) assert.equal(new Set(list.map(x => x.i)).size, 1, suite)
  assert.ok(Math.max(...even.map(s => s.ms)) < 1.5 * Math.min(...even.map(s => s.ms)))
  // A few cases take a few workers, and a suite longer than a worker's share is split
  assert.equal(planShards(cases.slice(0, 3), {}).length, 1)
  const [[suite, long]] = [...Map.groupBy(cases, suiteOf)].sort((a, b) => b[1].length - a[1].length)
  const split = planShards(long, { ['baseline ' + suite]: minute, ...Object.fromEntries(long.map(c => [c.id, 5 * minute])) })
  assert.ok(split.length > 1 && split.every(shard => shard.ms <= 31 * minute))
  assert.deepEqual(split.flatMap(shard => shard.ids).sort(), long.map(c => c.id).sort())
})

test('the merged report holds every mutation once: killed now by its designated witness, or reused', () => {
  const cases = inventory(), reused = new Map(cases.slice(0, 40).map(c => [c.id, { commit: 'c1' }]))
  const by = new Map(cases.map(c => [c.id, c]))
  const reports = planShards(cases.slice(40), {}).map(({ ids }) => ids.map(id => by.get(id))).map(group => ({
    ok: true, killed: group.length, total: group.length, invalid: 0, survived: 0,
    cases: group.map(({ id, suite, source, test }) => ({ id, suite, source, test, status: 'killed' })),
    baselines: Object.fromEntries(group.map(c => [c.suite ?? c.source, { ms: 10 }])),
  }))
  const merged = mergeMutationReports(cases, reports, reused)
  assert.equal(merged.complete, true)
  assert.equal(merged.reused, 40)
  assert.deepEqual(merged.cases.map(c => c.id), cases.map(c => c.id))
  assert.throws(() => mergeMutationReports(cases, reports.slice(1), reused), /neither run nor reused/u)
  assert.throws(() => mergeMutationReports(cases, reports), /neither run nor reused/u)
  assert.throws(() => mergeMutationReports(cases, [...reports, reports[0]], reused), /repeated mutation/u)
  assert.throws(() => mergeMutationReports(cases, reports, new Map([...reused, [reports[0].cases[0].id, {}]])), /repeated mutation/u)
  assert.throws(() => mergeMutationReports(cases, reports, new Map([...reused, ['no-such-mutation', {}]])), /Unknown/u)
  for (const edit of [{ status: 'survived' }, { test: 'unrelated' }, { id: reports[0].cases[1].id }]) {
    const changed = globalThis.structuredClone(reports)
    Object.assign(changed[0].cases[0], edit)
    assert.throws(() => mergeMutationReports(cases, changed, reused), /Missing or invalid witness|repeated mutation/u)
  }
})
