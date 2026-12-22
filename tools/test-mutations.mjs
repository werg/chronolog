#!/usr/bin/env node
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { basename, dirname, join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { applyMutation, evaluateCargo, evaluateProof, evaluateTests, inventory, isCargoCase, mutationCapMs, rustWorkspaceOf, selectCases, spawnFailure, theoremLines } from './lib/mutations.mjs'

const { values } = parseArgs({ options: { json: { type: 'string' }, group: { type: 'string' }, ids: { type: 'string' } } })
const root = resolve(import.meta.dirname, '..')
const dir = ownedTempDir('chronolog-mutations-')
const output = values.json === undefined ? null : resolve(root, values.json)
const summary = { ok: false, complete: false, total: 0, killed: 0, survived: 0, invalid: 0, baselines: {}, cases: /** @type {object[]} */ ([]) }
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

function vitest(suite, mutation) {
  const report = join(dir, (mutation?.id ?? 'baseline-' + baselines.size) + '.json')
  const plan = join(dir, 'plan.json')
  writeFileSync(plan, JSON.stringify({ suite, mutation, report }))
  const result = run(suite, process.execPath, ['node_modules/vitest/vitest.mjs', 'run', '--config', 'tools/vitest.mutation.config.mjs'], {
    cwd: root, env: { ...process.env, CHRONOLOG_MUTATION_PLAN: plan },
  })
  try {
    const data = JSON.parse(readFileSync(report, 'utf8'))
    return evaluateTests({ ...data, exit: result.status }, suite, mutation, baselines.get(suite))
  } catch (error) {
    throw new Error(error.message + '\n' + (result.stderr || result.stdout).slice(-700), { cause: error })
  }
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
  const result = spawnSync(process.execPath, ['tools/protocol-cargo.mjs', 'test', '--locked', '--manifest-path',
    join(crateCopy, 'Cargo.toml'), ...(workspace.package === null ? [] : ['-p', workspace.package]), '--test', basename(suite, '.rs')], {
    cwd: root, encoding: 'utf8', timeout: 1_800_000, killSignal: 'SIGKILL', maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, CARGO_TARGET_DIR: join(root, workspace.root, 'target/mutations'), RUST_BACKTRACE: '0' },
  })
  if (result.error) throw result.error
  if (result.signal || ![0, 101].includes(/** @type {number} */ (result.status))) throw new Error('Abnormal exit: ' + (result.signal ?? result.status))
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
  for (const c of cases) {
    const proof = c.group === 'proofs'
    const key = proof ? c.source : c.suite
    if (!baselines.has(key)) {
      console.log('Checking original', key)
      baselines.set(key, proof ? lean(key) : isCargoCase(c) ? cargo(key) : vitest(key))
      summary.baselines[key] = last
    }
  }
  for (const c of cases) {
    const row = { id: c.id, source: c.source, suite: c.suite, test: c.test }
    last = { capMs: 0, ms: 0 }
    try {
      row.status = c.group === 'proofs' ? lean(c.source, c) : isCargoCase(c) ? cargo(c.suite, c) : vitest(c.suite, c)
    } catch (error) {
      row.status = 'invalid'
      row.error = error.message
      console.error(row.error)
    }
    row.capMs = last.capMs
    row.ms = last.ms
    summary.cases.push(row)
    summary[row.status]++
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
