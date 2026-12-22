// Runs one command under the tracer (./tracer.mjs) with only the environment a key covers.
import { execFileSync } from 'node:child_process'
import { mkdirSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'
import { ownedTempDir } from '../lib/owned-temp.mjs'
import { checkEnv } from './store.mjs'

const TRACER = join(import.meta.dirname, 'tracer.mjs')

/**
 * Calls `run` with the environment of a traced command, then `read` with the directory of its traces.
 * @template T
 * @param {string} root
 * @param {(env: Record<string, string>) => T | Promise<T>} run
 * @returns {Promise<{ result: T, traces: string, dispose: () => void }>}
 */
export async function traced(root, run, env = process.env) {
  const dir = ownedTempDir('chronolog-trace-')
  const traces = join(dir, 'traces')
  mkdirSync(traces)
  const base = checkEnv(env)
  const dispose = () => rmSync(dir, { recursive: true, force: true })
  try {
    const result = await run({
      ...base, CHRONOLOG_TRACE_DIR: traces, CHRONOLOG_TRACE_ROOT: realpathSync(root),
      NODE_OPTIONS: [base.NODE_OPTIONS, `--require="${TRACER}"`].filter(Boolean).join(' '),
    })
    return { result, traces, dispose }
  } catch (error) { dispose(); throw error }
}

export function headCommit(root) {
  try { return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() } catch { return null }
}
