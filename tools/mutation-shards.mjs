// The mutation run in CI: what a stored verdict covers, how the rest is split, and that the parts
// together account for every mutation exactly once (docs/VERIFICATION.md, "Incremental checks").
//
//   plan --store <dir> --plan <file> [--audit]   writes the plan; prints the workers' matrix
//   ids <n> --plan <file>                        the mutations of worker n
//   collect --store <dir> <entries dir>...       adds the workers' new verdicts to the store
//   merge --store <dir> --plan <file>            artifacts/mutations.json from the workers' reports
//                                                and the reused verdicts, which it checks again
import console from 'node:console'
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { InputReader } from './check-cache/inputs.mjs'
import { mutationKeys, planShards, reusedVerdicts } from './check-cache/mutations.mjs'
import { ResultStore, runKey } from './check-cache/store.mjs'
import { inventory, isCargoCase, mergeMutationReports } from './lib/mutations.mjs'

const root = realpathSync(resolve(import.meta.dirname, '..'))
const { values, positionals: [command, ...rest] } = parseArgs({ allowPositionals: true, options: {
  store: { type: 'string' }, plan: { type: 'string' }, audit: { type: 'boolean' },
} })
const required = name => {
  const value = values[name]
  if (typeof value !== 'string') throw new Error(`${command} needs --${name}`)
  return value
}
const readPlan = () => JSON.parse(readFileSync(required('plan'), 'utf8'))

if (command === 'plan') {
  const cases = inventory(), store = new ResultStore(required('store')), run = runKey(root)
  const covered = reusedVerdicts(cases, store, mutationKeys(root, run), new InputReader(root))
  const reused = values.audit ? new Map() : covered
  const shards = planShards(cases.filter(c => !reused.has(c.id)), store.durations)
  mkdirSync(dirname(required('plan')), { recursive: true })
  writeFileSync(required('plan'), JSON.stringify({ run, reused: [...reused.keys()], shards }, null, 1) + '\n')
  const by = new Map(cases.map(c => [c.id, c]))
  store.save() // every job of the run takes this copy, an empty one included
  console.error(`${cases.length} mutations: ${reused.size} verdicts reused, ${cases.length - reused.size} to run on ${shards.length} workers (about ${Math.round(shards.reduce((n, s) => n + s.ms, 0) / 60_000)} minutes)`)
  console.log(JSON.stringify(shards.map(({ ids }, shard) => ({
    shard, lean: ids.some(id => by.get(id).group === 'proofs'), rust: ids.some(id => isCargoCase(by.get(id))),
  }))))
} else if (command === 'ids' && readPlan().shards[Number(rest[0])]) {
  console.log(readPlan().shards[Number(rest[0])].ids.join(','))
} else if (command === 'collect') {
  const store = new ResultStore(required('store'))
  const taken = rest.reduce((n, dir) => n + store.absorb(dir), 0)
  store.save()
  console.log(`${taken} new results; the store holds ${store.size}`)
} else if (command === 'merge') {
  const cases = inventory(), plan = readPlan()
  // The plan names what it reused; this checkout and the store decide again whether it may be
  const covered = reusedVerdicts(cases, new ResultStore(required('store')), mutationKeys(root, plan.run), new InputReader(root))
  const reused = new Map(plan.reused.map(id => {
    const entry = covered.get(id)
    if (entry === undefined) throw new Error('No stored verdict covers ' + id)
    return [id, { ms: entry.value.ms, commit: entry.commit, at: entry.at }]
  }))
  const reports = plan.shards.map((_, i) => JSON.parse(readFileSync('artifacts/mutations-' + i + '.json', 'utf8')))
  const summary = mergeMutationReports(cases, reports, reused)
  mkdirSync('artifacts', { recursive: true })
  writeFileSync('artifacts/mutations.json', JSON.stringify(summary, null, 2) + '\n')
  console.log(`${summary.killed}/${summary.total} mutations killed: ${summary.total - reused.size} run now, ${reused.size} with a stored verdict for the same inputs`)
} else {
  throw new Error('Expected plan, ids <n>, collect or merge')
}
