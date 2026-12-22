// Which mutation verdicts a stored one covers, and how the rest is split over workers.
//
// Only `killed` is ever stored: the named assertion failed on the mutated source and passed on the
// original. The key holds the whole mutation (its id, source, edit, suite and named test) and the
// code that judges it; the inputs are those of both runs, so the entry stands until the source, the
// suite or anything either run read changes. Rust and Lean cases run compilers the tracer cannot
// follow, so they always run.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isCargoCase } from '../lib/mutations.mjs'
import { sha256 } from './inputs.mjs'
import { keyOf } from './store.mjs'

const JUDGE = ['tools/test-mutations.mjs', 'tools/lib/mutations.mjs', 'tools/vitest.mutation.config.mjs']

/** Whether the tracer can follow this case's runs. */
export const traceable = c => c.group !== 'proofs' && !isCargoCase(c)

/** What a worker runs once per suite before its mutants. */
export const suiteOf = c => c.suite ?? c.source

/**
 * @param {string} root
 * @param {object} run the machine and toolchain (`runKey`)
 */
export function mutationKeys(root, run) {
  const judge = sha256(JUDGE.map(path => sha256(readFileSync(join(root, path)))).join())
  return {
    baseline: suite => keyOf(run, { kind: 'mutation baseline', judge, suite }),
    verdict: mutation => keyOf(run, { kind: 'mutation', judge, mutation }),
  }
}

/** @returns {Map<string, import('./store.mjs').Entry>} the stored kills that still hold, by mutation id */
export function reusedVerdicts(cases, store, keys, reader) {
  const reused = new Map()
  for (const c of cases) {
    const { entry } = traceable(c) ? store.lookup(keys.verdict(c), reader) : { entry: null }
    if (entry?.value.status === 'killed') reused.set(c.id, entry)
  }
  return reused
}

/**
 * Splits cases over workers by measured time. A suite stays on one worker, whose first run of the
 * original serves all its mutants, unless it alone exceeds the target: then its parts each run it.
 * @param {any[]} cases
 * @param {Record<string, number>} durations milliseconds, by mutation id and by `baseline <suite>`
 */
export function planShards(cases, durations, { targetMs = 25 * 60_000, most = 12 } = {}) {
  if (cases.length === 0) return []
  const baselineMs = suite => durations['baseline ' + suite] ?? 10_000
  const caseMs = c => durations[c.id] ?? baselineMs(suiteOf(c)) * 1.5
  const suites = [...Map.groupBy(cases, suiteOf)]
  const total = suites.reduce((sum, [suite, list]) => sum + baselineMs(suite) + list.reduce((n, c) => n + caseMs(c), 0), 0)
  const count = Math.min(most, Math.max(1, Math.ceil(total / targetMs)))
  const limit = Math.max(targetMs, total / count)
  const units = suites.flatMap(([suite, list]) => {
    const parts = []
    for (const c of list) {
      const part = parts.at(-1)
      if (part === undefined || part.ms + caseMs(c) > limit) parts.push({ ids: [c.id], ms: baselineMs(suite) + caseMs(c) })
      else { part.ids.push(c.id); part.ms += caseMs(c) }
    }
    return parts
  })
  const shards = Array.from({ length: count }, () => ({ ids: /** @type {string[]} */ ([]), ms: 0 }))
  for (const unit of units.sort((a, b) => b.ms - a.ms)) {
    let shard = shards.reduce((a, b) => a.ms <= b.ms ? a : b)
    // The parts of a split suite each repeat its original, so they may need one worker more
    if (shard.ms > 0 && shard.ms + unit.ms > limit && shards.length < most) shards.push(shard = { ids: [], ms: 0 })
    shard.ids.push(...unit.ids)
    shard.ms += unit.ms
  }
  return shards.filter(shard => shard.ids.length > 0)
}
