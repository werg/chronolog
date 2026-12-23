// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global URL, clearInterval, console, process, setInterval, window */
// node browser.mjs <playwright module> <wasm> <jobs as JSON> [first] [<browser>...]: measures in a worker of a tab, in Chromium and Firefox, as fast as it goes and four times slower, and in Node.
import { createServer } from 'node:http'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync, readdirSync } from 'node:fs'
import { cpus, loadavg } from 'node:os'
import { fileURLToPath } from 'node:url'
import { brotliCompressSync } from 'node:zlib'
import { setTimeout as sleep } from 'node:timers/promises'
import { bulk, load, measure, work } from '../web/shown.mjs'
const [playwright, wasm, jobs, ...more] = process.argv.slice(2)
const onlyFirst = more[0] === 'first' && more.shift() !== undefined
const all = (await import(playwright)).default, browsers = (more.length > 0 ? more : ['chromium', 'firefox']).map((name) => all[name])
const list = JSON.parse(jobs)
const types = { html: 'text/html', mjs: 'text/javascript', wasm: 'application/wasm' }
const server = createServer((req, res) => {
  const path = req.url === '/' ? '/index.html' : req.url
  if (!/^\/[a-z]+\.(html|mjs|wasm)$/.test(path)) { res.writeHead(404).end(); return }
  res.writeHead(200, { 'content-type': types[path.split('.')[1]], ...(path.endsWith('wasm') ? { 'cache-control': 'max-age=3600' } : {}) })
  res.end(readFileSync(path === '/shown.wasm' ? wasm : new URL('../web' + path, import.meta.url)))
}).listen(0, '127.0.0.1')
await new Promise((r) => server.on('listening', r))
const print = (where, r) => { console.log(`\n${where}; load ${loadavg()[0].toFixed(0)}`); for (const x of r.results) console.log(JSON.stringify(x)) }
console.log([...new Set(cpus().map((c) => c.model))].join(', '), process.arch)
/** The memory of everything below this process, in MB, shared parts counted once. */
const memory = () => {
  const parent = new Map(), size = (pid) => { try { return +/^Pss:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/smaps_rollup`, 'utf8'))[1] } catch { return 0 } }
  for (const pid of readdirSync('/proc').filter((x) => /^\d+$/.test(x))) try { parent.set(+pid, +readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ')[1]) } catch { /* gone */ }
  const mine = (pid) => { for (let p = parent.get(pid); p; p = parent.get(p)) if (p === process.pid) return true; return false }
  return Math.round([...parent.keys()].filter(mine).reduce((n, pid) => n + size(pid), 0) / 1000)
}
// `first`: what makes the first proof slow, each time in a new browser; and in the same one again, as on the next visit
if (onlyFirst) for (const type of browsers) for (const slower of [1, 4]) for (const [what, how] of [['right after loading', { wait: 0, practice: 0 }], ['3 s after loading', { wait: 3000, practice: 0 }], ['after one small proof', { wait: 0, practice: 1 }], ['after three small proofs', { wait: 0, practice: 3 }]]) {
  const browser = await type.launch()
  const brake = slower > 1 ? spawn('python3', [fileURLToPath(new URL('slow.py', import.meta.url)), String(process.pid), String(slower)], { stdio: 'inherit' }) : undefined
  try {
    const visits = []
    const context = await browser.newContext()
    for (let visit = 0; visit < 3; visit++) {
      const page = await context.newPage()
      await page.goto(`http://127.0.0.1:${server.address().port}/`)
      await page.waitForFunction(() => window.first)
      visits.push(await page.evaluate((h) => window.first(h), how))
      await page.close()
      await sleep(1000)
    }
    console.log(`${type.name()} ${browser.version()}, ${slower}x slower, ${what}: ${visits.map((v) => JSON.stringify(v)).join('  then  ')}; load ${loadavg()[0].toFixed(0)}`)
  } catch (e) { console.log(`${type.name()}, ${slower}x, ${what}: FAILED ${e.message}`); process.exitCode = 1 } finally {
    if (brake) { brake.kill(); await once(brake, 'exit') }
    await browser.close()
  }
}
else for (const type of browsers) for (const slower of [1, 4]) {
  let browser, brake, watch
  try {
    browser = await type.launch()
    const page = await browser.newPage()
    await page.goto(`http://127.0.0.1:${server.address().port}/`)
    await page.waitForFunction(() => window.run)
    // each result as it comes, and an end to waiting
    page.on('console', (m) => { console.log(`  ${type.name()}: ${m.text()}`) })
    const empty = memory()
    let most = empty
    watch = setInterval(() => { most = Math.max(most, memory()) }, 250)
    if (slower > 1) brake = spawn('python3', [fileURLToPath(new URL('slow.py', import.meta.url)), String(process.pid), String(slower)], { stdio: 'inherit' })
    const r = await Promise.race([page.evaluate((l) => window.run(l), list), sleep(900_000, undefined, { ref: false }).then(() => { throw new Error('no answer within 15 minutes') })])
    print(`${type.name()} ${browser.version()}, ${slower}x slower, a worker of a tab: module ready after ${r.ready} ms, the plain work took ${r.workMs.join(' and ')} ms, ` +
      `memory ${empty} MB before, ${most} at most; the page's turns before ${JSON.stringify(r.before)}, during ${JSON.stringify(r.during)}`, r)
  } catch (e) { console.log(`${type.name()}, ${slower}x: FAILED ${e.message}`); process.exitCode = 1 } finally {
    clearInterval(watch)
    if (brake) { brake.kill(); await once(brake, 'exit') }
    await browser?.close()
  }
}
if (onlyFirst) process.exit()
const shown = await load(readFileSync(wasm)), module = readFileSync(wasm)
console.log(`module: ${module.length} bytes, ${brotliCompressSync(module).length} with brotli`)
print(`node ${process.version}, the plain work took ${work()} ms`, { results: [...list.map((a) => measure(shown, ...a)), ...bulk(await load(module))] })
server.close()
