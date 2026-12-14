#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import console from 'node:console'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { applyMutation, evaluateCargo, evaluateProof, evaluateTests, inventory, isCargoCase, theoremLines } from './lib/mutations.mjs'

const { values } = parseArgs({ options: { json: { type: 'string' }, group: { type: 'string' } } })
const root = resolve(import.meta.dirname, '..')
const dir = mkdtempSync(join(tmpdir(), 'chronolog-mutations-'))
const output = values.json === undefined ? null : resolve(root, values.json)
const summary = { ok: false, complete: false, total: 0, killed: 0, survived: 0, invalid: 0, cases: [] }
const baselines = new Map()

function run(command, args, options) {
  const result = spawnSync(command, args, {
    encoding: 'utf8', timeout: 120_000, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024, ...options,
  })
  if (result.error) throw result.error
  if (result.signal || ![0, 1].includes(result.status)) throw new Error('Abnormal exit: ' + (result.signal ?? result.status))
  return result
}

function vitest(suite, mutation) {
  const report = join(dir, (mutation?.id ?? 'baseline-' + baselines.size) + '.json')
  const plan = join(dir, 'plan.json')
  writeFileSync(plan, JSON.stringify({ suite, mutation, report }))
  const result = run(process.execPath, ['node_modules/vitest/vitest.mjs', 'run', '--config', 'tools/vitest.mutation.config.mjs'], {
    cwd: root, env: { ...process.env, CHRONOLOG_MUTATION_PLAN: plan },
  })
  try {
    const data = JSON.parse(readFileSync(report, 'utf8'))
    return evaluateTests({ ...data, exit: result.status }, suite, mutation, baselines.get(suite))
  } catch (error) {
    throw new Error(error.message + '\n' + (result.stderr || result.stdout).slice(-700), { cause: error })
  }
}

// Rust cases run in one copy of protocols/ under the temporary directory: the checkout is
// never edited. Each run first restores the file the previous run changed. Build output
// goes to protocols/target/mutations, so dependencies compile once across runs.
let crateCopy = null, changedSource = null
function cargo(suite, mutation) {
  if (crateCopy === null) {
    crateCopy = join(dir, 'protocols')
    const target = join(root, 'protocols/target')
    cpSync(join(root, 'protocols'), crateCopy, { recursive: true, filter: path => path !== target && !path.startsWith(target + '/') })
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
    join(crateCopy, 'Cargo.toml'), '--test', basename(suite, '.rs')], {
    cwd: root, encoding: 'utf8', timeout: 1_800_000, killSignal: 'SIGKILL', maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, CARGO_TARGET_DIR: join(root, 'protocols/target/mutations'), RUST_BACKTRACE: '0' },
  })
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
  const result = run('lean', ['--json', '-Dlinter.deprecated=false', '-DwarningAsError=true', file], { cwd: dir })
  const diagnostics = result.stdout.split(/\r?\n/u).filter(Boolean).map(line => JSON.parse(line))
  return evaluateProof(result.status, diagnostics, mutation, range)
}

try {
  const cases = inventory().filter(c => values.group === undefined || c.group === values.group)
  if (!cases.length) throw new Error('Unknown or empty group: ' + values.group)
  summary.total = cases.length
  for (const c of cases) {
    const proof = c.group === 'proofs'
    const key = proof ? c.source : c.suite
    if (!baselines.has(key)) {
      console.log('Checking original', key)
      baselines.set(key, proof ? lean(key) : isCargoCase(c) ? cargo(key) : vitest(key))
    }
  }
  for (const c of cases) {
    const row = { id: c.id, source: c.source, suite: c.suite, test: c.test }
    try {
      row.status = c.group === 'proofs' ? lean(c.source, c) : isCargoCase(c) ? cargo(c.suite, c) : vitest(c.suite, c)
    } catch (error) {
      row.status = 'invalid'
      row.error = error.message
      console.error(row.error)
    }
    summary.cases.push(row)
    summary[row.status]++
    console.log(row.status, c.id, '→', c.test)
  }
  summary.ok = summary.killed === summary.total
  summary.complete = summary.ok && values.group === undefined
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
