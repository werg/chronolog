// node scripts/browser.ts <playwright module> <wasm> <jobs as JSON> [first] [<browser>...]: measures in a worker of a tab, in Chromium and Firefox, as fast as it goes and four times slower, and in Node.
import { createServer } from 'node:http'
import { spawn, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync, readdirSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { cpus, loadavg } from 'node:os'
import { fileURLToPath } from 'node:url'
import { brotliCompressSync } from 'node:zlib'
import { setTimeout as sleep } from 'node:timers/promises'
import type { Browser, BrowserType } from '@playwright/test'
import { transformSync } from 'esbuild'
import { bulk, load, measure, work } from '../web/shown.ts'

type JobTuple = readonly [kind: number, depth: number, isPrivate: boolean, runs: number]

interface TabRunResult {
  readonly ready: number
  readonly workMs: readonly [number, number]
  readonly results: readonly unknown[]
  readonly before: unknown
  readonly during: unknown
}

interface ShownPageWindow {
  first?: (how: { wait: number; practice: number }) => Promise<unknown>
  run?: (jobs: readonly JobTuple[]) => Promise<TabRunResult>
}

const [playwrightPath, wasmPath, jobsArg, ...more] = process.argv.slice(2)
if (!playwrightPath || !wasmPath || !jobsArg) {
  throw new Error('Usage: node scripts/browser.ts <playwright module> <wasm> <jobs as JSON> [first] [<browser>...]')
}
const onlyFirst = more[0] === 'first' && more.shift() !== undefined
const loadedPlaywright = (await import(playwrightPath)) as { default: Record<string, BrowserType> }
const all = loadedPlaywright.default
const browsers: BrowserType[] = (more.length > 0 ? more : ['chromium', 'firefox']).map(name => {
  const engine = all[name]
  if (!engine) throw new Error(`Unknown browser: ${name}`)
  return engine
})
const list = JSON.parse(jobsArg) as readonly JobTuple[]
const types: Record<string, string> = { html: 'text/html', mjs: 'text/javascript', wasm: 'application/wasm' }
const server = createServer((req, res) => {
  const path = req.url === '/' ? '/index.html' : (req.url ?? '')
  const match = /^\/([a-z]+)\.(html|mjs|wasm)$/.exec(path)
  if (!match) { res.writeHead(404).end(); return }
  const [, stem, ext] = match
  const contentType = ext ? types[ext] : undefined
  if (!contentType || !stem) { res.writeHead(404).end(); return }
  res.writeHead(200, { 'content-type': contentType, ...(ext === 'wasm' ? { 'cache-control': 'max-age=3600' } : {}) })
  if (path === '/shown.wasm') {
    res.end(readFileSync(wasmPath))
    return
  }
  if (ext === 'mjs') {
    const tsSource = readFileSync(new URL(`../web/${stem}.ts`, import.meta.url), 'utf8')
    const { code } = transformSync(tsSource, { loader: 'ts', format: 'esm', target: 'es2022' })
    res.end(code.replaceAll('./shown.ts', './shown.mjs'))
    return
  }
  res.end(readFileSync(new URL('../web' + path, import.meta.url)))
}).listen(0, '127.0.0.1')
await new Promise<void>(r => { server.on('listening', r) })
const serverPort = (server.address() as AddressInfo).port
const print = (where: string, r: { readonly results: readonly unknown[] }): void => {
  console.log(`\n${where}; load ${(loadavg()[0] ?? 0).toFixed(0)}`)
  for (const x of r.results) console.log(JSON.stringify(x))
}
console.log([...new Set(cpus().map(c => c.model))].join(', '), process.arch)

/** The memory of everything below this process, in MB, shared parts counted once. */
const memory = (): number => {
  const parent = new Map<number, number>()
  const size = (pid: number): number => {
    try {
      const m = /^Pss:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/smaps_rollup`, 'utf8'))
      return m ? Number(m[1]) : 0
    } catch { return 0 }
  }
  for (const pid of readdirSync('/proc').filter(x => /^\d+$/.test(x))) {
    try {
      const after = readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1]
      const ppid = after?.split(' ')[1]
      if (ppid !== undefined) parent.set(Number(pid), Number(ppid))
    } catch { /* gone */ }
  }
  const mine = (pid: number): boolean => {
    for (let p = parent.get(pid); p; p = parent.get(p)) if (p === process.pid) return true
    return false
  }
  return Math.round([...parent.keys()].filter(mine).reduce((n, pid) => n + size(pid), 0) / 1000)
}

// `first`: what makes the first proof slow, each time in a new browser; and in the same one again, as on the next visit
if (onlyFirst) {
  const cases: readonly (readonly [string, { wait: number; practice: number }])[] = [
    ['right after loading', { wait: 0, practice: 0 }],
    ['3 s after loading', { wait: 3000, practice: 0 }],
    ['after one small proof', { wait: 0, practice: 1 }],
    ['after three small proofs', { wait: 0, practice: 3 }],
  ]
  for (const type of browsers) {
    for (const slower of [1, 4]) {
      for (const [what, how] of cases) {
        const browser = await type.launch()
        const brake = slower > 1 ? spawn('python3', [fileURLToPath(new URL('slow.py', import.meta.url)), String(process.pid), String(slower)], { stdio: 'inherit' }) : undefined
        try {
          const visits: unknown[] = []
          const context = await browser.newContext()
          for (let visit = 0; visit < 3; visit++) {
            const page = await context.newPage()
            await page.goto(`http://127.0.0.1:${serverPort}/`)
            await page.waitForFunction(() => Boolean((window as unknown as ShownPageWindow).first))
            visits.push(await page.evaluate(h => (window as unknown as ShownPageWindow).first!(h), how))
            await page.close()
            await sleep(1000)
          }
          console.log(`${type.name()} ${browser.version()}, ${slower}x slower, ${what}: ${visits.map(v => JSON.stringify(v)).join('  then  ')}; load ${(loadavg()[0] ?? 0).toFixed(0)}`)
        } catch (e) {
          console.log(`${type.name()}, ${slower}x, ${what}: FAILED ${e instanceof Error ? e.message : String(e)}`)
          process.exitCode = 1
        } finally {
          if (brake) { brake.kill(); await once(brake, 'exit') }
          await browser.close()
        }
      }
    }
  }
} else {
  for (const type of browsers) {
    for (const slower of [1, 4]) {
      let browser: Browser | undefined
      let brake: ChildProcess | undefined
      let watch: ReturnType<typeof setInterval> | undefined
      try {
        browser = await type.launch()
        const page = await browser.newPage()
        await page.goto(`http://127.0.0.1:${serverPort}/`)
        await page.waitForFunction(() => Boolean((window as unknown as ShownPageWindow).run))
        // each result as it comes, and an end to waiting
        page.on('console', m => { console.log(`  ${type.name()}: ${m.text()}`) })
        const empty = memory()
        let most = empty
        watch = setInterval(() => { most = Math.max(most, memory()) }, 250)
        if (slower > 1) brake = spawn('python3', [fileURLToPath(new URL('slow.py', import.meta.url)), String(process.pid), String(slower)], { stdio: 'inherit' })
        const r = await Promise.race([
          page.evaluate(l => (window as unknown as ShownPageWindow).run!(l), list),
          sleep(900_000, undefined, { ref: false }).then((): never => { throw new Error('no answer within 15 minutes') }),
        ])
        print(
          `${type.name()} ${browser.version()}, ${slower}x slower, a worker of a tab: module ready after ${r.ready} ms, the plain work took ${r.workMs.join(' and ')} ms, `
          + `memory ${empty} MB before, ${most} at most; the page's turns before ${JSON.stringify(r.before)}, during ${JSON.stringify(r.during)}`,
          r,
        )
      } catch (e) {
        console.log(`${type.name()}, ${slower}x: FAILED ${e instanceof Error ? e.message : String(e)}`)
        process.exitCode = 1
      } finally {
        clearInterval(watch)
        if (brake) { brake.kill(); await once(brake, 'exit') }
        await browser?.close()
      }
    }
  }
}

if (onlyFirst) process.exit()
const moduleBytes = readFileSync(wasmPath)
const shown = await load(moduleBytes)
console.log(`module: ${moduleBytes.length} bytes, ${brotliCompressSync(moduleBytes).length} with brotli`)
print(`node ${process.version}, the plain work took ${work()} ms`, { results: [...list.map(a => measure(shown, ...a)), ...bulk(await load(moduleBytes))] })
server.close()
