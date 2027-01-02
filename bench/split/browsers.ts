/**
 * The same as a module in the browsers, all seats one after the other on one core. Build it first (README.md).
 *   npx tsx bench/split/browsers.ts [count] [chromium|firefox|webkit ...]
 * With delays a run takes what one seat reckons, and for each round the delay: the last column says that for 50 ms, reckoned and not measured.
 */
import { readFile } from 'node:fs/promises'
import { chromium, firefox, webkit } from '@playwright/test'

const ENGINES = { chromium, firefox, webkit }
const WORK = ['mul64', 'mul32', 'and', 'split64', 'split32', 'join64', 'join32']
const [count = '256', ...names] = process.argv.slice(2)
const wasm = (await readFile(new URL('target/wasm32-unknown-unknown/release/split_bench.wasm', import.meta.url))).toString('base64')

for (const [engine, type] of Object.entries(ENGINES)) {
  if (!(names.length > 0 ? names : ['chromium']).includes(engine)) continue
  const browser = await type.launch()
  try {
    const tab = await browser.newPage()
    console.log(`${engine} ${browser.version()}: ${count} of a gate side by side, ms of one seat's core for all of them\n${'gate'.padEnd(9)}${'seats'.padEnd(10)}${'ahead'.padStart(10)}${'then'.padStart(10)}${'rounds'.padStart(8)}${'s at 50 ms'.padStart(12)}`)
    for (const [work, name] of WORK.entries()) for (const t of [0, 1, 13, 15]) {
      const row = await tab.evaluate(async ([bytes, w, c, t]) => {
        const raw = Uint8Array.from(atob(bytes), (x) => x.charCodeAt(0))
        const { instance } = await WebAssembly.instantiate(raw, {})
        const bench = instance.exports as { bench_new(w: number, c: number, t: number): number; bench_round(): number }
        const first = bench.bench_new(w, c, t)
        if (first < 0) throw new Error('no such work')
        const start = performance.now()
        let ahead = 0, rounds = 0, more = 1
        while ((more = bench.bench_round()) === 1) if (++rounds === first) ahead = performance.now() - start
        return { ahead, all: performance.now() - start, rounds, right: more === 0 }
      }, [wasm, work, Number(count), t] as const)
      if (!row.right) throw new Error(`${name} with t = ${t} is wrong`)
      const n = t === 0 ? 3 : 2 * t + 1
      const [ahead, then] = [row.ahead / n, (row.all - row.ahead) / n]
      console.log(`${name.padEnd(9)}${(t === 0 ? '3 named' : `${n} drawn`).padEnd(10)}${ahead.toFixed(2).padStart(10)}${then.toFixed(2).padStart(10)}${String(row.rounds).padStart(8)}${((ahead + then) / 1000 + row.rounds * 0.05).toFixed(2).padStart(12)}`)
    }
  } finally { await browser.close() }
}
