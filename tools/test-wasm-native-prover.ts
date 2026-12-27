// Makes the Wasm-native proof of a private run in a browser's worker, as a page does (docs/WASM_NATIVE_PROOFS.md), and checks it there.
//
//   node tools/test-wasm-native-prover.ts [private-balance private-notes …] [--node] [--words=26]
//
// Without a name: private-balance. `--node`: in this process in place of a browser. `--words`: how much is committed to at once, as a power of two of words.
//
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import assert from 'node:assert/strict'
import { mkdir, readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import { build } from 'esbuild'
import { chromium } from '@playwright/test'
import process from 'node:process'
import console from 'node:console'
import type { Asked, Made, make as makeOf } from '../test/wasm-native-prover/probe.js'
import type { ask as askOf } from '../test/wasm-native-prover/ask.js'

const root = fileURLToPath(new URL('../', import.meta.url)), output = `${root}artifacts/wasm-native-prover`
await mkdir(output, { recursive: true })
await build({ entryPoints: [`${root}test/wasm-native-prover/ask.ts`], bundle: true, platform: 'node', format: 'esm', target: 'es2022', outfile: `${output}/ask.mjs` })
await build({ entryPoints: [`${root}test/wasm-native-prover/probe.ts`], bundle: true, platform: 'browser', format: 'esm', target: 'es2022', outfile: `${output}/probe.mjs` })
const { ask } = (await import(pathToFileURL(`${output}/ask.mjs`).href)) as { ask: typeof askOf }

const cases = JSON.parse(await readFile(`${root}proofs/system/cases.json`, 'utf8')) as Parameters<typeof askOf>[0][]
const names = process.argv.slice(2).filter(arg => !arg.startsWith('--')), words = process.argv.find(arg => arg.startsWith('--words='))
const asks = await Promise.all((names.length > 0 ? names : ['private-balance']).map(async name => {
  const of = cases.find(c => c.name === name)
  assert(of !== undefined, `there is no case ${name}`)
  return { ...await ask(of, new Uint8Array(await readFile(`${root}proofs/system/fixtures/${of.scenario.module}`))), ...(words === undefined ? {} : { mostWords: 2 ** Number(words.slice('--words='.length)) }) }
}))
if (process.argv.includes('--node')) {
  const { make } = (await import(pathToFileURL(`${output}/probe.mjs`).href)) as { make: typeof makeOf }
  for (const asked of asks) console.log(JSON.stringify(await make(asked)))
  process.exit()
}

const js = await readFile(`${output}/probe.mjs`)
const server = createServer((req, res) => {
  const worker = req.url === '/probe.mjs'
  res.setHeader('content-type', worker ? 'text/javascript' : 'text/html')
  res.end(worker ? js : '<!doctype html><title>Wasm-native prover</title>')
})
await new Promise<void>(listening => { server.listen(0, '127.0.0.1', listening) })
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH, browser = await chromium.launch(executablePath !== undefined ? { executablePath } : {})
try {
  const page = await browser.newPage()
  await page.goto(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`)
  for (const asked of asks) {
    const made = await page.evaluate((what: Asked) => new Promise<Made>((done, fail) => {
      const worker = new Worker('/probe.mjs', { type: 'module' })
      worker.onerror = event => { fail(new Error(event.message)) }
      worker.onmessage = ({ data }: MessageEvent<{ made?: Made; error?: string }>) => { worker.terminate(); if (data.made !== undefined) done(data.made); else fail(new Error(data.error)) }
      worker.postMessage(what)
    }), asked)
    assert(made.bytes > 0)
    console.log(JSON.stringify(made))
  }
} finally {
  await browser.close()
  await new Promise<void>(closed => { server.close(() => { closed() }) })
}
