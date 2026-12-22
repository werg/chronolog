#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { cpSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { basename, dirname, join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { InputReader } from './check-cache/inputs.mjs'
import { mutationKeys, reusedVerdicts } from './check-cache/mutations.mjs'
import { ResultStore, runKey } from './check-cache/store.mjs'
import { headCommit, traced } from './check-cache/trace-run.mjs'
import { digestInputs, vitestInputs } from './check-cache/traces.mjs'
import { applyMutation, evaluateCargo, evaluateProof, evaluateTests, inventory, isCargoCase, mutationCapMs, rustWorkspaceOf, selectCases, spawnFailure, theoremLines } from './lib/mutations.mjs'

// With --store and --entries (CI) the runs are traced: a suite whose original passed with these very
// inputs is not run again, and each kill goes to --entries. With --audit nothing is taken from the
// store, and a stored kill this run does not repeat is reported. See tools/mutation-shards.mjs.
const { values } = parseArgs({ options: { json: { type: 'string' }, group: { type: 'string' }, ids: { type: 'string' },
  store: { type: 'string' }, entries: { type: 'string' }, audit: { type: 'boolean' } } })
const root = realpathSync(resolve(import.meta.dirname, '..'))
if ((values.store === undefined) !== (values.entries === undefined)) throw new Error('--store and --entries go together')
const cache = values.store === undefined || values.entries === undefined ? null
  : { store: new ResultStore(values.store), entries: new ResultStore(values.entries), keys: mutationKeys(root, runKey(root)), commit: headCommit(root) }
const dir = ownedTempDir('chronolog-mutations-')
const output = values.json === undefined ? null : resolve(root, values.json)
const summary = { ok: false, complete: false, total: 0, killed: 0, survived: 0, invalid: 0, baselines: {}, cases: [] }
const baselines = new Map()
// The last spawn's cap and wall time, recorded with its verdict
let last = { capMs: 0, ms: 0 }

// Each spawn's cap scales from its key's baseline (`mutationCapMs`)
function run(key, command, args, options) {
  const capMs = mutationCapMs(summary.baselines[key]?.ms)
  const started = performance.now()
  const result = spawnSync(command, args, {
    encoding: 'utf8', timeout: capMs, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024, ...options,
  })
  last = { capMs, ms: Math.round(performance.now() - started) }
  const failure = spawnFailure(result, capMs)
  if (failure !== null) throw new Error(failure)
  return result
}

/** The inputs of each traced original, and why there are none. */
const originals = new Map()

async function vitest(suite, mutation) {
  const report = join(dir, (mutation?.id ?? 'baseline-' + baselines.size) + '.json')
  const plan = join(dir, 'plan.json')
  writeFileSync(plan, JSON.stringify({ suite, mutation, report }))
  const start = env => run(suite, process.execPath, ['node_modules/vitest/vitest.mjs', 'run', '--config', 'tools/vitest.mutation.config.mjs'], {
    cwd: root, env: { ...env, CHRONOLOG_MUTATION_PLAN: plan },
  })
  const trace = cache === null ? null : await traced(root, start)
  const result = trace === null ? start(process.env) : trace.result
  try {
    const data = JSON.parse(readFileSync(report, 'utf8'))
    const verdict = evaluateTests({ ...data, exit: result.status }, suite, mutation, baselines.get(suite))
    if (trace !== null) keep(suite, mutation, verdict, vitestInputs(root, trace.traces).get(suite))
    return verdict
  } catch (error) {
    throw new Error(error.message + '\n' + (result.stderr || result.stdout).slice(-700), { cause: error })
  } finally { trace?.dispose() }
}

// Stores a passing original or a kill, with what its runs read: nothing else is ever stored
function keep(suite, mutation, verdict, found) {
  const { reasons, inputs } = found === undefined ? { reasons: ['no trace'], inputs: [] } : digestInputs(new InputReader(root), found)
  if (!mutation) {
    originals.set(suite, { reasons, inputs })
    if (reasons.length) console.log('Never reused:', suite, '→', reasons.slice(0, 3).join('; '))
    else cache.entries.add({ key: cache.keys.baseline(suite), unit: 'baseline ' + suite, inputs, value: { names: verdict, ms: last.ms }, commit: cache.commit })
    return
  }
  const original = originals.get(suite)
  if (verdict !== 'killed' || original.reasons.length || reasons.length) return
  const merged = new Map(original.inputs.map(input => [input[0] + input[1], input]))
  for (const input of inputs) {
    const before = merged.get(input[0] + input[1])
    if (before !== undefined && before[2] !== input[2]) return // it changed between the two runs
    merged.set(input[0] + input[1], input)
  }
  cache.entries.add({ key: cache.keys.verdict(mutation), unit: mutation.id, inputs: [...merged.values()], value: { status: verdict, ms: last.ms }, commit: cache.commit })
}

/** The test names of a suite's original, from the store when it passed with these very inputs. */
async function original(suite) {
  const entry = cache === null || values.audit ? null : cache.store.lookup(cache.keys.baseline(suite), new InputReader(root)).entry
  if (entry === null) return vitest(suite)
  console.log('Reusing the original run of', suite, 'from', entry.commit)
  originals.set(suite, { reasons: [], inputs: entry.inputs })
  last = { capMs: 0, ms: entry.value.ms }
  return entry.value.names
}

// Rust cases run in one copy of their workspace (protocols/, proofs/wasi/) under the temporary
// directory: the checkout is never edited. Each run first restores the file the previous run
// changed. Build output goes to <workspace>/target/mutations, so dependencies compile once across runs.
const crateCopies = new Map()
let changedSource = null
function cargo(suite, mutation) {
  const workspace = rustWorkspaceOf(suite)
  if (workspace === null) throw new Error('No Rust workspace for ' + suite)
  let crateCopy = crateCopies.get(workspace.root)
  if (crateCopy === undefined) {
    crateCopy = join(dir, workspace.root)
    const target = join(root, workspace.root, 'target')
    cpSync(join(root, workspace.root), crateCopy, { recursive: true, filter: path => path !== target && !path.startsWith(target + '/') })
    crateCopies.set(workspace.root, crateCopy)
  }
  if (changedSource !== null) {
    writeFileSync(join(dir, changedSource), readFileSync(join(root, changedSource)))
    changedSource = null
  }
  if (mutation) {
    const original = readFileSync(join(root, mutation.source), 'utf8').replaceAll('\r\n', '\n')
    writeFileSync(join(dir, mutation.source), applyMutation(original, mutation))
    changedSource = mutation.source
  }
  const started = performance.now()
  const result = spawnSync(process.execPath, ['tools/protocol-cargo.mjs', 'test', '--locked', '--manifest-path',
    join(crateCopy, 'Cargo.toml'), ...(workspace.package === null ? [] : ['-p', workspace.package]), '--test', basename(suite, '.rs')], {
    cwd: root, encoding: 'utf8', timeout: 1_800_000, killSignal: 'SIGKILL', maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, CARGO_TARGET_DIR: join(root, workspace.root, 'target/mutations'), RUST_BACKTRACE: '0' },
  })
  last = { capMs: 1_800_000, ms: Math.round(performance.now() - started) }
  if (result.error) throw result.error
  if (result.signal || ![0, 101].includes(result.status)) throw new Error('Abnormal exit: ' + (result.signal ?? result.status))
  try {
    return evaluateCargo({ exit: result.status, stdout: result.stdout, applied: mutation ? 1 : 0 }, suite, mutation, baselines.get(suite))
  } catch (error) {
    throw new Error(error.message + '\n' + (result.stderr || result.stdout).slice(-700), { cause: error })
  }
}

function lean(source, mutation) {
  const original = readFileSync(join(root, source), 'utf8').replaceAll('\r\n', '\n')
  const range = mutation && theoremLines(original, mutation)
  const text = mutation ? applyMutation(original, mutation) : original
  const file = basename(source)
  writeFileSync(join(dir, file), text)
  const result = run(source, 'lean', ['--json', '-Dlinter.deprecated=false', '-DwarningAsError=true', file], { cwd: dir })
  const diagnostics = result.stdout.split(/\r?\n/u).filter(Boolean).map(line => JSON.parse(line))
  return evaluateProof(result.status, diagnostics, mutation, range)
}

try {
  const cases = selectCases(inventory(), { group: values.group, ids: values.ids })
  summary.total = cases.length
  const covered = cache !== null && values.audit ? reusedVerdicts(cases, cache.store, cache.keys, new InputReader(root)) : new Map()
  // An original that fails says nothing of its own mutants, and nothing against the other suites'
  const broken = new Map()
  for (const c of cases) {
    const proof = c.group === 'proofs'
    const key = proof ? c.source : c.suite
    if (!baselines.has(key) && !broken.has(key)) {
      console.log('Checking original', key)
      try {
        baselines.set(key, proof ? lean(key) : isCargoCase(c) ? cargo(key) : await original(key))
        summary.baselines[key] = last
      } catch (error) {
        broken.set(key, error.message)
        console.error(error.message)
      }
    }
  }
  for (const c of cases) {
    const row = { id: c.id, source: c.source, suite: c.suite, test: c.test }
    last = { capMs: 0, ms: 0 }
    try {
      const failure = broken.get(c.suite ?? c.source)
      if (failure !== undefined) throw new Error('No verdict without a passing original: ' + failure)
      row.status = c.group === 'proofs' ? lean(c.source, c) : isCargoCase(c) ? cargo(c.suite, c) : await vitest(c.suite, c)
    } catch (error) {
      row.status = 'invalid'
      row.error = error.message
      console.error(row.error)
    }
    row.capMs = last.capMs
    row.ms = last.ms
    summary.cases.push(row)
    summary[row.status]++
    if (row.status !== 'killed' && covered.has(c.id)) {
      row.stored = covered.get(c.id).commit
      console.error(`The store holds a kill of ${c.id} (${row.stored}) with these very inputs, and it is now ${row.status}: the store is wrong or the suite is not deterministic`)
    }
    if (cache !== null) {
      cache.entries.durations[c.id] = row.ms
      cache.entries.durations['baseline ' + (c.suite ?? c.source)] = summary.baselines[c.suite ?? c.source]?.ms ?? 0
      cache.entries.save() // a cancelled run keeps what it established
    }
    console.log(row.status, c.id, '→', c.test, `(${Math.round(row.ms / 1000)} s, cap ${Math.round(row.capMs / 1000)} s)`)
  }
  summary.ok = summary.killed === summary.total
  summary.complete = summary.ok && values.group === undefined && values.ids === undefined
} catch (error) {
  summary.error = error.message
  console.error(summary.error)
} finally {
  rmSync(dir, { recursive: true, force: true })
  if (output !== null) {
    mkdirSync(dirname(output), { recursive: true })
    writeFileSync(output, JSON.stringify(summary, null, 2) + '\n')
  }
}
console.log(`Mutations: ${summary.killed}/${summary.total} killed, ${summary.survived} survived, ${summary.invalid} invalid`)
if (!summary.ok) process.exitCode = 1
