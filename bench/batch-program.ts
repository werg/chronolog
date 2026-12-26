/**
 * The time a batch program takes for an entry and for an instruction, in Node and in browsers. Compare rows of one run only: what else the machine
 * does shows in all of them. The time of an instruction is what `BatchLimits.maxGuard` rests on (docs/BATCH_PROGRAMS.md).
 *
 *   node bench/batch-program.ts [--rounds 5] [--browsers] [--throttle 6]     (`--throttle`: Chromium once more, so many times slower)
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.ts'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { build, type Platform } from 'esbuild'
import type * as BatchWorkModule from './batch-program-work.ts'
import { ownedTempDir } from '../tools/lib/owned-temp.ts'

type SpeedResult = Awaited<ReturnType<typeof BatchWorkModule.speed>>

interface BatchBrowserGlobal {
  ready?: boolean
  wasm: Uint8Array
  work: typeof BatchWorkModule
}

const { values } = parseArgs({ options: { rounds: { type: 'string', default: '5' }, browsers: { type: 'boolean', default: false }, throttle: { type: 'string' } } })
const rounds = Number(values.rounds)
const workspace = resolve(import.meta.dirname, '..')
const wasm = readFileSync(join(workspace, 'packages/materializer/src/fixtures/batch-program/program.wasm'))
const work = JSON.stringify(join(workspace, 'bench/batch-program-work.ts'))

async function bundle(contents: string, platform: Platform): Promise<string> {
  const out = await build({
    stdin: { contents, resolveDir: workspace, loader: 'ts' }, bundle: true, format: 'esm', platform, write: false, logLevel: 'error', mainFields: ['module', 'main'],
  })
  const first = out.outputFiles[0]
  if (!first) throw new Error('esbuild produced no output file')
  return first.text
}

function show(host: string, speed: SpeedResult, rows?: unknown): void {
  console.log(`\n${host}: ${speed.plain} ns for a plain instruction, ${speed.walk} ns for one of a walk through memory`)
  if (rows !== undefined) console.table(rows)
}

// Both at the start, so that all rows are of one state of the code
const inBrowsers = await bundle(`import * as work from ${work}
globalThis.work = work
globalThis.wasm = new Uint8Array(await (await fetch('/program.wasm')).arrayBuffer())
globalThis.ready = true`, 'browser')
const dir = ownedTempDir('batch-bench-')
const file = join(dir, 'work.mjs')
writeFileSync(file, await bundle(`export * from ${work}`, 'node'))
const node = (await import(file)) as typeof BatchWorkModule
const before = process.memoryUsage.rss()
const rows = await node.entries(wasm, rounds, [1_000, 100_000], true)
show('Node', await node.speed(wasm, rounds), rows)
console.log(`Node's memory: ${Math.round(before / 2 ** 20)} MiB before, ${Math.round(process.resourceUsage().maxRSS / 1024)} MiB at most`)
rmSync(dir, { recursive: true, force: true })

if (values.browsers) {
  const engines = await import('@playwright/test')
  for (const name of ['chromium', 'firefox', 'webkit'] as const) {
    const browser = await engines[name].launch()
    const page = await browser.newPage()
    await page.route('https://batch.test/**', route => {
      const url = route.request().url()
      if (url.endsWith('/work.js')) return route.fulfill({ body: inBrowsers, contentType: 'text/javascript' })
      if (url.endsWith('/program.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
      return route.fulfill({ body: '<!doctype html><script type="module" src="/work.js"></script>', contentType: 'text/html' })
    })
    await page.goto('https://batch.test/')
    await page.waitForFunction(() => (globalThis as unknown as BatchBrowserGlobal).ready === true)
    show(
      name,
      await page.evaluate(n => {
        const g = globalThis as unknown as BatchBrowserGlobal
        return g.work.speed(g.wasm, n)
      }, rounds),
      await page.evaluate(n => {
        const g = globalThis as unknown as BatchBrowserGlobal
        return g.work.entries(g.wasm, n, [100_000], false)
      }, rounds),
    )
    if (name === 'chromium' && values.throttle !== undefined) {
      const session = await page.context().newCDPSession(page)
      await session.send('Emulation.setCPUThrottlingRate', { rate: Number(values.throttle) })
      show(
        `${name}, ${values.throttle} times slower`,
        await page.evaluate(n => {
          const g = globalThis as unknown as BatchBrowserGlobal
          return g.work.speed(g.wasm, n)
        }, rounds),
        await page.evaluate(n => {
          const g = globalThis as unknown as BatchBrowserGlobal
          return g.work.entries(g.wasm, n, [100_000], false)
        }, rounds),
      )
    }
    await browser.close()
  }
}
process.exit(0)
