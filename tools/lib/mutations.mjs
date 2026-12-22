import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import process from 'node:process'

const root = resolve(import.meta.dirname, '../..')
const minimum = { authority: 56, checkpoint: 11, domains: 28, ecosystem: 47, engines: 1, finality: 78, guests: 46, hosts: 52, lazy: 122, lean: 6, operations: 27, peers: 225, proofs: 9, quickjs: 16, recovery: 23, reducer: 7, signatures: 19, tools: 2, verifiers: 31, wasm: 257 }
/** @typedef {{ id: string, group: string, source: string, suite?: string, test?: string, find?: string, replace?: string }} MutationCase */

/**
 * The Rust workspaces cases run in: a case's source and its suite (an integration test file) lie in
 * one, whose `package` (when set) holds the test.
 */
export const RUST_WORKSPACES = [
  { root: 'protocols', source: /^protocols\/(?:src|abi\/src)\/(?:[\w-]+\/)*[\w-]+\.rs$/u, suite: /^protocols\/tests\/\w+\.rs$/u, package: null },
  // The proof host's file namespace and its parity vector (proofs/wasi/fixtures/vfs-moves.json)
  { root: 'proofs/wasi', source: /^proofs\/wasi\/core\/src\/(?:[\w-]+\/)*[\w-]+\.rs$/u, suite: /^proofs\/wasi\/core\/tests\/\w+\.rs$/u, package: 'chronolog-wasi-proof-core' },
]

/** The workspace a Rust suite runs in, or null. */
export const rustWorkspaceOf = suite => RUST_WORKSPACES.find(w => w.suite.test(suite)) ?? null

/**
 * The cases a run takes: every case, one group's, or the named ids (comma-separated). An unknown
 * group or id, or both selectors at once, is refused rather than run as an empty or partial set.
 * @template {{ id: string, group?: string }} C
 * @param {C[]} cases
 */
export function selectCases(cases, /** @type {{ group?: string | undefined, ids?: string | undefined }} */ { group, ids } = {}) {
  if (group !== undefined && ids !== undefined) throw new Error('Choose a group or ids, not both')
  if (ids !== undefined) {
    const wanted = ids.split(',').map(id => id.trim()).filter(Boolean)
    const unknown = wanted.filter(id => !cases.some(c => c.id === id))
    if (!wanted.length || unknown.length) throw new Error('Unknown mutation ids: ' + (unknown.join(', ') || '(none given)'))
    return cases.filter(c => wanted.includes(c.id))
  }
  const chosen = cases.filter(c => group === undefined || c.group === group)
  if (!chosen.length) throw new Error('Unknown or empty group: ' + group)
  return chosen
}

/** A case whose suite is a Rust integration test file runs through cargo, its test name the filter. */
export const isCargoCase = c => typeof c.suite === 'string' && c.suite.endsWith('.rs')

export const MUTATION_MIN_CAP_MS = 120_000
export const MUTATION_BASELINE_CAP_MS = 600_000

/**
 * The time one mutant's process may take: `CHRONOLOG_MUTATION_TIMEOUT_MS` when set, else three times
 * its unmodified baseline, never under two minutes. A loaded machine slows the baseline and the
 * mutants alike, so a fixed cap turns slow mutants into timeouts. With no baseline yet (the baseline
 * run itself) the cap is ten minutes.
 */
export function mutationCapMs(baselineMs, env = process.env) {
  const configured = env.CHRONOLOG_MUTATION_TIMEOUT_MS
  if (configured !== undefined && configured !== '') {
    const ms = Number(configured)
    if (!Number.isSafeInteger(ms) || ms <= 0) throw new Error('CHRONOLOG_MUTATION_TIMEOUT_MS must be a positive integer')
    return ms
  }
  return baselineMs === undefined ? MUTATION_BASELINE_CAP_MS : Math.max(MUTATION_MIN_CAP_MS, 3 * Math.ceil(baselineMs))
}

/** Why a finished process gives no verdict, or null: a timeout names its cap, distinct from a crash. */
export function spawnFailure(result, capMs) {
  if (result.error?.code === 'ETIMEDOUT') return 'Timed out after the ' + capMs + ' ms cap'
  if (result.error) return result.error.message
  if (result.signal || ![0, 1].includes(result.status)) return 'Abnormal exit: ' + (result.signal ?? result.status)
  return null
}

export function applyMutation(code, { id, find, replace }) {
  const start = code.indexOf(find)
  if (!find.trim() || find.trim() === replace.trim() || start < 0 || code.indexOf(find, start + 1) !== -1) {
    throw new Error(id + ': expected one unique, effective source edit')
  }
  return code.slice(0, start) + replace + code.slice(start + find.length)
}

export function inventory(directory = join(root, 'tools/mutations')) {
  const entries = [], ids = new Set(), edits = new Set()
  const groups = readdirSync(directory).sort()
  for (const group of Object.keys(minimum)) {
    if (!groups.includes(group + '.json')) throw new Error('Missing mutation group: ' + group)
  }
  for (const name of groups) {
    if (!/^[a-z][a-z0-9-]*\.json$/u.test(name)) throw new Error('Unexpected mutation file: ' + name)
    const group = basename(name, '.json')
    const cases = JSON.parse(readFileSync(join(directory, name), 'utf8'))
    if (!Array.isArray(cases) || cases.length < (minimum[group] ?? 1)) throw new Error('Below mutation baseline: ' + group)
    for (const c of cases) {
      const { source, suite, test, id, find, replace } = c
      const proof = group === 'proofs'
      const validTarget = proof
        ? /^specs\/lean\/\w+\.lean$/u.test(source) && typeof c.diagnostic === 'string' && c.diagnostic.trim()
        : isCargoCase(c) ? rustWorkspaceOf(suite)?.source.test(source) === true
        : ((/^packages\/[\w-]+\/src\/(?:[\w-]+\/)*[\w-]+\.ts$/u.test(source) ||
            source === 'packages/materializer/src/std-programs.generated.ts') &&
          /^packages\/[\w-]+\/src\/(?:[\w-]+\/)*[\w-]+\.test\.ts$/u.test(suite)) ||
          // The repository's own checks and helpers (tools/**/*.mjs) against their vitest suites
          (/^tools\/(?:[\w-]+\/)*[\w-]+\.mjs$/u.test(source) && /^tools\/(?:[\w-]+\/)*[\w-]+\.test\.ts$/u.test(suite))
      if (!validTarget || !/^[a-z][a-z0-9-]+$/u.test(id) || !id.startsWith(group + '-') || ids.has(id) ||
          typeof test !== 'string' || !test.trim() || typeof find !== 'string' || typeof replace !== 'string') {
        throw new Error('Invalid or duplicate mutation in ' + name + ': ' + id)
      }
      ids.add(id)
      const original = readFileSync(join(root, source), 'utf8').replaceAll('\r\n', '\n')
      const changed = applyMutation(original, c)
      const digest = createHash('sha256').update(source).update(changed).digest('hex')
      if (edits.has(digest)) throw new Error('Duplicate mutation: ' + id)
      edits.add(digest)
      entries.push({ ...c, group })
    }
  }
  return entries
}

// Require the same test inventory in the clean and mutated run. An arbitrary
// nonzero exit (including a crash or an unrelated failing test) earns no credit.
// An assertion failed: thrown directly, or by a fast-check property whose run threw it (`Caused by: AssertionError`)
const assertionFailure = e => e.name === 'AssertionError' ||
  (e.name === 'Error' && typeof e.message === 'string' && e.message.startsWith('Property failed') && e.cause === 'AssertionError')

export function evaluateTests(run, suite, mutation, baseline) {
  if (run.applied !== (mutation ? 1 : 0) || run.files.length !== 1 || run.files[0] !== suite ||
      run.issues.length || !run.tests.length || run.reason === 'interrupted') {
    throw new Error('Invalid test run: ' + JSON.stringify(run.issues).slice(0, 500))
  }
  const names = run.tests.map(t => t.fullName).sort()
  if (new Set(names).size !== names.length || names.some(name => !name) ||
      (mutation && JSON.stringify(names) !== JSON.stringify(baseline))) throw new Error('Test inventory changed or duplicated')
  const failures = []
  for (const test of run.tests) {
    if (test.state === 'passed' && test.errors.length === 0) continue
    if (test.state !== 'failed' || !test.errors.length || !test.errors.every(assertionFailure)) {
      throw new Error('Skipped test or non-assertion failure: ' + JSON.stringify(test).slice(0, 500))
    }
    failures.push(test.title)
  }
  if (run.exit !== (failures.length ? 1 : 0) || run.reason !== (failures.length ? 'failed' : 'passed')) {
    throw new Error('Test results disagree with process exit or run status')
  }
  if (!mutation) {
    if (failures.length) throw new Error('Unmodified suite failed: ' + failures.join(', '))
    return names
  }
  if (run.tests.filter(t => t.title === mutation.test).length !== 1) throw new Error('Missing or ambiguous witness: ' + mutation.test)
  if (!failures.length) return 'survived'
  if (!failures.includes(mutation.test)) throw new Error('Only unrelated assertions failed: ' + failures.join(', '))
  return 'killed'
}

// libtest's stable text output: one line per test, one summary line, and the first
// line of each failed test's panic message.
export function parseCargoTests(output) {
  const states = { ok: 'passed', FAILED: 'failed', ignored: 'skipped' }
  const panics = new Map()
  for (const m of output.matchAll(/^thread '([^']+)'(?: \(\d+\))? panicked at [^\n]*:\n([^\n]*)/gmu)) {
    if (!panics.has(m[1])) panics.set(m[1], m[2])
  }
  const tests = [...output.matchAll(/^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)\b/gmu)]
    .map(m => ({ name: m[1], state: states[m[2]], message: panics.get(m[1]) ?? null }))
  const summaries = [...output.matchAll(/^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out/gmu)]
    .map(m => ({ ok: m[1] === 'ok', passed: +m[2], failed: +m[3], ignored: +m[4], measured: +m[5], filtered: +m[6] }))
  return { tests, summaries }
}

// The cargo counterpart of evaluateTests: one test binary, the baseline's inventory, no
// ignored or filtered test, and only an assertion panic (`assert!`, `assert_eq!` or
// `assert_ne!` without a custom message) counts as a failure. A compile error is invalid.
export function evaluateCargo(run, suite, mutation, baseline) {
  const { tests, summaries } = parseCargoTests(run.stdout)
  const failed = tests.filter(t => t.state === 'failed')
  const [summary] = summaries
  if (run.applied !== (mutation ? 1 : 0) || summaries.length !== 1 || !tests.length ||
      summary.passed + summary.failed !== tests.length || summary.ignored || summary.measured || summary.filtered ||
      summary.failed !== failed.length || summary.ok !== !failed.length || run.exit !== (failed.length ? 101 : 0)) {
    throw new Error('Invalid cargo test run: ' + suite)
  }
  const names = tests.map(t => t.name).sort()
  if (new Set(names).size !== names.length || (mutation && JSON.stringify(names) !== JSON.stringify(baseline))) {
    throw new Error('Test inventory changed or duplicated')
  }
  if (tests.some(t => t.state === 'skipped')) throw new Error('Skipped test in ' + suite)
  for (const test of failed) {
    if (!/^assertion(?: `[^`]+`)? failed/u.test(test.message ?? '')) throw new Error('Non-assertion failure: ' + test.name)
  }
  if (!mutation) {
    if (failed.length) throw new Error('Unmodified suite failed: ' + failed.map(t => t.name).join(', '))
    return names
  }
  if (tests.filter(t => t.name === mutation.test).length !== 1) throw new Error('Missing or ambiguous witness: ' + mutation.test)
  if (!failed.length) return 'survived'
  if (!failed.some(t => t.name === mutation.test)) throw new Error('Only unrelated assertions failed: ' + failed.map(t => t.name).join(', '))
  return 'killed'
}

// Restrict Lean mutations to definitions before the named theorem and require a
// proof failure inside that theorem. A syntax error at the edit site is invalid.
export function theoremLines(source, mutation) {
  const lines = source.split('\n')
  const matches = lines.map(line => /^(?:theorem|lemma)\s+(\w+)/u.exec(line)?.[1])
  const start = matches.indexOf(mutation.test)
  const prefix = lines.slice(0, start).join('\n')
  const anchor = prefix.indexOf(mutation.find)
  const declaration = [...prefix.slice(0, anchor).matchAll(/^(def|theorem|lemma|structure|inductive)\s/gmu)].at(-1)
  if (start < 0 || start !== matches.lastIndexOf(mutation.test) || anchor < 0 || declaration?.[1] !== 'def' ||
      mutation.find.includes('\n') || mutation.replace.includes('\n')) {
    throw new Error('Expected a definition edit before one unchanged theorem: ' + mutation.test)
  }
  const end = lines.findIndex((line, i) => i > start && /^(?:theorem|lemma|def|structure|inductive|end)\s/u.test(line))
  return { first: start + 1, last: end < 0 ? lines.length : end }
}

export function evaluateProof(exit, diagnostics, mutation, range) {
  const errors = diagnostics.filter(d => d.severity === 'error')
  if (exit === 0 && !errors.length) return mutation ? 'survived' : 'passed'
  const [error] = errors
  if (!mutation || exit !== 1 || errors.length !== 1 || error.fileName !== basename(mutation.source) ||
      !(error.pos.line >= range.first && error.pos.line <= range.last) ||
      error.data.split('\n')[0] !== mutation.diagnostic) {
    throw new Error('Unexpected Lean failure: ' + JSON.stringify(diagnostics).slice(0, 500))
  }
  return 'killed'
}

// Keep each suite together so its original runs once across all workers.
export function mutationShards(/** @type {MutationCase[]} */ cases, /** @type {number} */ count) {
  const suites = Map.groupBy(cases, c => c.suite ?? c.source)
  if (!Number.isSafeInteger(count) || count < 1 || count > suites.size) throw new Error('Invalid mutation shard count')
  const shards = Array.from({ length: count }, () => /** @type {MutationCase[]} */ ([]))
  for (const suite of [...suites.values()].sort((a, b) => b.length - a.length)) {
    shards.reduce((a, b) => a.length <= b.length ? a : b).push(...suite)
  }
  return shards
}

export function mergeMutationReports(/** @type {MutationCase[]} */ cases, /** @type {any[]} */ reports) {
  const expected = mutationShards(cases, reports.length)
  const baselines = {}, rows = new Map()
  for (const [i, report] of reports.entries()) {
    const size = expected[i].length
    if (report.ok !== true || report.total !== size || report.killed !== size || report.invalid !== 0 ||
        report.survived !== 0 || report.cases.length !== size) throw new Error('Incomplete mutation shard ' + i)
    const actual = new Map(report.cases.map(row => [row.id, row]))
    for (const c of expected[i]) {
      const row = actual.get(c.id)
      if (row?.status !== 'killed' || row.source !== c.source || row.suite !== c.suite || row.test !== c.test ||
          !report.baselines[c.suite ?? c.source]) throw new Error('Missing or invalid witness: ' + c.id)
      rows.set(c.id, row)
    }
    Object.assign(baselines, report.baselines)
  }
  return { ok: true, complete: true, total: cases.length, killed: cases.length, survived: 0, invalid: 0,
    baselines, cases: cases.map(c => rows.get(c.id)) }
}
