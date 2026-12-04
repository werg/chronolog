import { fork } from 'node:child_process'
import { once } from 'node:events'
import { appendFile, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { cpus, tmpdir } from 'node:os'
import { join } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { context } from 'esbuild'
import { chromium } from '@playwright/test'
import { NativeBytesStore } from '@chronolog/peer-session/native'
import { MemoryBytesStore } from '@chronolog/peer-session'
import { replayWorkload } from './replay-workload.mjs'

const [backend, lengthArg = '128', repeatArg = '5'] = process.argv.slice(2)
const length = Number(lengthArg), repeats = Number(repeatArg)
if (!['memory', 'sqlite', 'indexeddb'].includes(backend) || ![length, repeats].every(n => Number.isSafeInteger(n) && n > 0))
  throw Error('Usage: replay-ci.mjs memory|sqlite|indexeddb length repeats')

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
    const samples = await page.evaluate(async opts => (await import('/replay-browser.mjs')).run(opts), { length, repeats })
    return { browser: browser.version(), samples }
  } finally { meter.close(); await browserServer.close(); await build.dispose() }
}
async function nodeChild() {
  const dir = await mkdtemp(join(tmpdir(), 'chronolog-replay-'))
  let index = 0
  async function measure(action) {
    const response = once(process, 'message')
    process.send({ action })
    return (await response)[0]
  }
  try {
    const samples = await replayWorkload({ length, repeats, begin: () => measure('begin'), end: () => measure('end'),
      async makeStore() {
        const store = backend === 'sqlite' ? await NativeBytesStore.open(join(dir, String(++index))) : new MemoryBytesStore()
        return { store, close: () => store.close?.() }
      } })
    process.send({ samples })
  } finally { await rm(dir, { recursive: true, force: true }); process.disconnect() }
}
async function nodeRun() {
  const child = fork(fileURLToPath(import.meta.url), process.argv.slice(2), { env: { ...process.env, REPLAY_CHILD: '1' } })
  const meter = sampler(child.pid)
  let samples, failure
  child.on('message', async msg => {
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
  if (process.env.GITHUB_STEP_SUMMARY) {
    const median = values => {
      const sorted = values.slice().sort((a, b) => a - b)
      return (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2
    }
    const rows = ['## ' + backend + ' · ' + length + ' prior inserts', '',
      '| Later inserts | Median query-ready ms | Median value bytes written | Largest sampled RSS MiB |',
      '| ---: | ---: | ---: | ---: |']
    for (const distance of [...new Set(result.samples.map(sample => sample.replayDistance))]) {
      const cases = result.samples.filter(sample => sample.replayDistance === distance)
      rows.push('| ' + [distance, median(cases.map(s => s.queryReadyMs)).toFixed(1),
        median(cases.map(s => s.logicalBytesWritten)), (Math.max(...cases.map(s => s.peakSampledRssKiB)) / 1024).toFixed(1)].join(' | ') + ' |')
    }
    await appendFile(process.env.GITHUB_STEP_SUMMARY, rows.join('\n') + '\n')
  }
  await writeFile('replay-' + backend + '-' + length + '.json', JSON.stringify({ backend, length, repeats, node: process.version,
    cpu: cpus()[0].model, commit: process.env.GITHUB_SHA, ...result }, null, 2) + '\n')
}
