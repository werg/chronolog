// Separate long-lived runtimes prevent tsconfig/path resolution from sharing either implementation.
// Samples are paired and counterbalanced; fixture setup/warmup and correctness checks are untimed.
import { resolve, join } from 'node:path'
import { writeFile } from 'node:fs/promises'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import process from 'node:process'
import console from 'node:console'
const args = process.argv.slice(2)
const arg = (name, fallback) => { const index = args.indexOf('--' + name); return index < 0 ? fallback : args[index + 1] }
const baseline = resolve(arg('baseline', '')), current = resolve(arg('current', '.'))
const size = Number(arg('size', '64')), rounds = Number(arg('rounds', '9')), layer = arg('layer', 'kernel')
if (!['kernel', 'session'].includes(layer)) throw new Error('BENCH_LAYER_INVALID')
if (!args.includes('--baseline') || baseline === current || !Number.isSafeInteger(rounds) || rounds < 3 || rounds > 100) throw new Error('BENCH_ARGUMENTS_INVALID')
function open(root) {
  const child = spawn(process.execPath, ['--import', 'tsx', join(root, 'bench/no-consensus-worker.mjs'), String(size), layer], {
    cwd: root, env: { ...process.env, TSX_TSCONFIG_PATH: join(root, 'tsconfig.json') }, stdio: ['pipe', 'pipe', 'inherit'],
  })
  const queued = [], waiting = []
  let ended = null
  const receive = () => queued.length ? Promise.resolve(queued.shift()) : ended ? Promise.reject(ended) : new Promise((resolve, reject) => waiting.push({ resolve, reject }))
  createInterface({ input: child.stdout }).on('line', line => {
    const value = JSON.parse(line), waiter = waiting.shift()
    if (waiter) waiter.resolve(value); else queued.push(value)
  })
  const fail = error => { ended = error; for (const waiter of waiting.splice(0)) waiter.reject(error) }
  child.on('error', fail)
  child.on('exit', code => fail(new Error('BENCH_PROCESS_EXIT:' + root + ':' + code)))
  return { ready: receive(), async run(name) { const result = receive(); child.stdin.write(name + '\n'); const value = await result; if (value.name !== name) throw new Error('BENCH_REPLY_MISMATCH'); return value.elapsed }, close() { child.stdin.end() } }
}
const workers = [baseline, current].map(open)
try {
  const ready = await Promise.all(workers.map(worker => worker.ready)), workloads = ready[0].cases
  if (ready[0].implementation.protocol === ready[1].implementation.protocol || JSON.stringify(workloads) !== JSON.stringify(ready[1].cases)) throw new Error('BENCH_IMPLEMENTATIONS_NOT_ISOLATED')
  const samples = {}
  for (let round = 0; round < rounds; round++) for (let offset = 0; offset < workloads.length; offset++) {
    const name = workloads[(round + offset) % workloads.length], values = []
    for (const version of (round + offset) % 2 ? [1, 0] : [0, 1]) values[version] = await workers[version].run(name)
    ;(samples[name] ??= []).push({ before: values[0], after: values[1], ratio: values[1] / values[0] })
  }
  const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]
  const result = { format: 'chronolog-no-consensus-comparison/v1', node: process.version, layer, size, rounds, unit: 'ms',
    implementations: ready.map(value => value.implementation),
    results: Object.fromEntries(Object.entries(samples).map(([name, pairs]) => [name, {
      beforeMedian: median(pairs.map(pair => pair.before)), afterMedian: median(pairs.map(pair => pair.after)),
      pairedMedianRatio: median(pairs.map(pair => pair.ratio)), samples: pairs,
    }])) }
  const output = arg('output', undefined)
  if (output) await writeFile(output, JSON.stringify(result, null, 2) + '\n')
  console.log(JSON.stringify({ ...result, results: Object.fromEntries(Object.entries(result.results).map(([name, value]) => [name, { ...value, samples: undefined }])) }))
} finally { for (const worker of workers) worker.close() }
