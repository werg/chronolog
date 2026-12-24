/**
 * The programs of `pass.ts` in the browsers: plain, metered, by Asyncify as now and by the pass, whole and in slices.
 *   npx tsx bench/pausing/browsers.ts [rounds] [chromium|firefox|webkit ...]
 */
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { chromium, firefox, webkit } from '@playwright/test'
import { assemble } from '../../packages/materializer/src/wasm-deep-calls-test-programs.js'
import { compileWasmContinuation } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import type { Row } from './browsers-page.js'
import { PAGES, PROGRAMS } from './programs.js'

const ENGINES = { chromium, firefox, webkit }
const [rounds = '8', ...names] = process.argv.slice(2), text = (b: Uint8Array): string => Buffer.from(b).toString('base64')
const page = await build({ entryPoints: [fileURLToPath(new URL('browsers-page.ts', import.meta.url))], bundle: true, write: false, format: 'iife', platform: 'browser', logLevel: 'error' })
const programs = await Promise.all(Object.entries(PROGRAMS).map(async ([name, wat]) => {
  const plain = assemble(wat), forms: [string, string][] = []
  for (const residency of [true, false]) forms.push([`Asyncify${residency ? ', page checks' : ''}`, text((await compileWasmContinuation(plain, { maxMemoryBytes: PAGES << 16, stackMemoryBytes: 65_536, polls: 'io+fuel', residency })).bytes)])
  return { name, plain: text(plain), forms }
}))
for (const [engine, type] of Object.entries(ENGINES)) {
  if (names.length > 0 && !names.includes(engine)) continue
  const browser = await type.launch()
  try {
    const tab = await browser.newPage()
    await tab.addScriptTag({ content: page.outputFiles[0]!.text })
    console.log(engine, browser.version())
    for (const { name, plain, forms } of programs) {
      const rows = await tab.evaluate(([n, p, f, r]) => (globalThis as unknown as { measure: (...a: unknown[]) => Promise<Row[]> }).measure(n, p, f, r), [name, plain, forms, Number(rounds)] as const)
      for (const row of rows) console.log(' ', name.padEnd(9), row.form.padEnd(24), row.ms.toFixed(1).padStart(8), 'ms  result', row.result, row.fuel === '' ? '' : `fuel ${row.fuel}`)
    }
  } finally { await browser.close() }
}
