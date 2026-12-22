// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { fork } from 'node:child_process'
import { once } from 'node:events'
import { appendFile, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { cpus } from 'node:os'
import { ownedTempDir } from '../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { context } from 'esbuild'
import { chromium } from '@playwright/test'
import { NativeBytesStore } from '@chronolog/peer-session/native'
import { MemoryBytesStore } from '@chronolog/peer-session'
import { replayWorkload } from './replay-workload.mjs'

const positional = process.argv.slice(2).filter(arg => !arg.startsWith('--'))
const checkFlag = process.argv.includes('--check')
const [backend, lengthArg = '128', repeatArg = '5'] = positional
const length = Number(lengthArg), repeats = Number(repeatArg)
if (!['memory', 'sqlite', 'indexeddb'].includes(backend) || ![length, repeats].every(n => Number.isSafeInteger(n) && n > 0))
  throw Error('Usage: replay-ci.mjs memory|sqlite|indexeddb length repeats [--check]')

// Sample Linux resident memory from outside the measured process. Include Chromium's
// renderers and helper processes. Summed RSS can count shared mappings more than once.
async function treeRssKiB(root) {
  const rows = new Map()
  await Promise.all((await readdir('/proc')).filter(name => /^\d+$/.test(name)).map(async name => {
    try {
      const status = await readFile('/proc/' + name + '/status', 'utf8')
      rows.set(Number(name), { parent: Number(/^PPid:\s+(\d+)/m.exec(status)?.[1]), rss: Number(/^VmRSS:\s+(\d+)/m.exec(status)?.[1] ?? 0) })
    } catch (error) { if (!['ENOENT', 'ESRCH', 'EACCES'].includes(error.code)) throw error }
  }))
  if (!rows.get(root)?.rss) throw Error('Could not measure RSS for ' + root)
  let sum = 0
  for (const [pid, row] of rows) {
    let ancestor = pid
    while (ancestor && ancestor !== root) ancestor = rows.get(ancestor)?.parent
    if (ancestor === root) sum += row.rss
  }
  return sum
}
function sampler(pid) {
  let timer, pending, failure, baselineRssKiB, peakSampledRssKiB
  const sample = async () => { peakSampledRssKiB = Math.max(peakSampledRssKiB, await treeRssKiB(pid)) }
  return {
    async begin() {
      baselineRssKiB = peakSampledRssKiB = await treeRssKiB(pid)
      timer = setInterval(() => {
        pending ??= sample().catch(error => { failure = error }).finally(() => { pending = undefined })
      }, 50)
    },
    async end() {
      clearInterval(timer)
      await pending
      if (failure) throw failure
      await sample()
      return { baselineRssKiB, peakSampledRssKiB }
    },
    close() { clearInterval(timer) },
  }
}
async function browserRun() {
  const build = await context({ entryPoints: ['bench/replay-browser.mjs'], bundle: true, format: 'esm',
    outfile: 'artifacts/playground/replay-browser.mjs', platform: 'browser', external: ['module'] })
  const server = await build.serve({ servedir: 'artifacts/playground', host: '127.0.0.1' })
  const browserServer = await chromium.launchServer()
  const meter = sampler(browserServer.process().pid)
  try {
    const browser = await chromium.connect(browserServer.wsEndpoint())
    const page = await browser.newPage()
    await page.exposeFunction('startMemory', meter.begin)
    await page.exposeFunction('stopMemory', meter.end)
    await page.route('**/bench.html', route => route.fulfill({ contentType: 'text/html', body: '<title>Replay benchmark</title>' }))
    await page.goto('http://127.0.0.1:' + server.port + '/bench.html')
    const samples = await page.evaluate(async opts => (await import(/** @type {string} */ ('/replay-browser.mjs'))).run(opts), { length, repeats })
    return { browser: browser.version(), samples }
  } finally { meter.close(); await browserServer.close(); await build.dispose() }
}
async function nodeChild() {
  const dir = ownedTempDir('chronolog-replay-')
  let index = 0
  async function measure(action) {
    const response = once(process, 'message')
    ;/** @type {NonNullable<typeof process.send>} */ (process.send)({ action })
    return (await response)[0]
  }
  try {
    const samples = await replayWorkload({ length, repeats, begin: () => measure('begin'), end: () => measure('end'),
      async makeStore() {
        const store = backend === 'sqlite' ? await NativeBytesStore.open(join(dir, String(++index))) : new MemoryBytesStore()
        return { store, close: () => /** @type {{ close?: () => unknown }} */ (store).close?.() }
      } })
    ;/** @type {NonNullable<typeof process.send>} */ (process.send)({ samples })
  } finally { await rm(dir, { recursive: true, force: true }); process.disconnect() }
}
async function nodeRun() {
  const child = fork(fileURLToPath(import.meta.url), process.argv.slice(2), { env: { ...process.env, REPLAY_CHILD: '1' } })
  const meter = sampler(child.pid)
  let samples, failure
  child.on('message', async (/** @type {any} */ msg) => {
    try {
      if (msg.samples) samples = msg.samples
      else child.send((await meter[msg.action]()) ?? true)
    } catch (err) { failure = err; child.kill() }
  })
  try {
    const [code] = await once(child, 'exit')
    if (failure || code !== 0 || !samples) throw failure ?? Error('Replay process failed')
    return { samples }
  } finally { meter.close() }
}
if (process.env.REPLAY_CHILD === '1') await nodeChild()
else {
  const result = backend === 'indexeddb' ? await browserRun() : await nodeRun()
  const median = values => {
    const sorted = values.slice().sort((a, b) => a - b)
    return (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2
  }
  const summary = [...new Set(result.samples.map(sample => sample.replayDistance))].map(distance => {
    const cases = result.samples.filter(sample => sample.replayDistance === distance)
    return {
      distance,
      medianQueryReadyMs: median(cases.map(s => s.queryReadyMs)),
      medianLogicalBytesWritten: median(cases.map(s => s.logicalBytesWritten)),
      peakRssMiB: Math.max(...cases.map(s => s.peakSampledRssKiB)) / 1024,
    }
  })
  if (process.env.GITHUB_STEP_SUMMARY) {
    const rows = ['## ' + backend + ' · ' + length + ' prior inserts', '',
      '| Later inserts | Median query-ready ms | Median value bytes written | Largest sampled RSS MiB |',
      '| ---: | ---: | ---: | ---: |']
    for (const row of summary) {
      rows.push('| ' + [row.distance, row.medianQueryReadyMs.toFixed(1),
        row.medianLogicalBytesWritten, row.peakRssMiB.toFixed(1)].join(' | ') + ' |')
    }
    await appendFile(process.env.GITHUB_STEP_SUMMARY, rows.join('\n') + '\n')
  }
  const budgets = {
    // Browser process trees (Chromium + GPU + renderer) naturally use higher summed RSS than single-process Node.
    // The Node process holds the writer's session with the whole history and the observer at once:
    // measured about 500 MiB + 1.15 MiB per prior insert on CI runners (2026-12-08), so the ceiling
    // scales with the length and leaves headroom.
    maxPeakRssMiB: backend === 'indexeddb' ? 1536 : 640 + Math.ceil(1.5 * length),
    maxQueryReadyMs: backend === 'indexeddb' ? Math.max(20_000, length * 80) : Math.max(8_000, length * 35),
    maxBytesPerPriorInsert: 64 * 1024,
  }
  const violations = []
  for (const row of summary) {
    if (row.peakRssMiB > budgets.maxPeakRssMiB) {
      violations.push(`distance=${row.distance}: peakRssMiB=${row.peakRssMiB.toFixed(1)} > ${budgets.maxPeakRssMiB}`)
    }
    if (row.medianQueryReadyMs > budgets.maxQueryReadyMs) {
      violations.push(`distance=${row.distance}: medianQueryReadyMs=${row.medianQueryReadyMs.toFixed(1)} > ${budgets.maxQueryReadyMs}`)
    }
    const bytesCeiling = Math.max(512 * 1024, (length + row.distance) * budgets.maxBytesPerPriorInsert)
    if (row.medianLogicalBytesWritten > bytesCeiling) {
      violations.push(`distance=${row.distance}: medianLogicalBytesWritten=${row.medianLogicalBytesWritten} > ${bytesCeiling}`)
    }
  }
  await writeFile('replay-' + backend + '-' + length + '.json', JSON.stringify({ backend, length, repeats, node: process.version,
    cpu: cpus()[0].model, commit: process.env.GITHUB_SHA, budgets, summary, violations, ...result }, null, 2) + '\n')
  if (checkFlag && violations.length > 0) {
    console.error('REPLAY_PERF_REGRESSION:\n' + violations.join('\n'))
    process.exit(1)
  }
}
