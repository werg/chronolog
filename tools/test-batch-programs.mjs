/* global console, performance, process */
/**
 * Batch programs and the signature check in every engine (`batch-program-probe.ts`): the same roots, outcomes and stops on Node, Chromium,
 * Firefox and WebKit (Playwright); and where the device fails, a fault and never another answer:
 *  - the engine's stack ends (from every depth of it);
 *  - the engine gives no instance, since other memories take all the room it has for them;
 *  - the system gives no more memory. For that the data limit of the browser's processes is lowered (`prlimit`, Linux) once the program runs.
 *    WebKit ends its process then, whatever a page does.
 *
 *   node tools/test-batch-programs.mjs                 # every engine found
 *   node tools/test-batch-programs.mjs --require-all   # fails if one is missing
 *   node tools/test-batch-programs.mjs --only webkit   # Node and this one
 *   node tools/test-batch-programs.mjs --times         # how long each step took
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { setTimeout } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'
import { chromium, firefox, webkit } from '@playwright/test'
import { ownedTempDir } from './lib/owned-temp.mjs'

const { values } = parseArgs({ options: { 'require-all': { type: 'boolean', default: false }, only: { type: 'string' }, times: { type: 'boolean', default: false } } })
const workspace = resolve(import.meta.dirname, '..')
const probe = join(workspace, 'packages/materializer/src/batch-program-probe.ts')
const wasm = readFileSync(join(workspace, 'packages/materializer/src/fixtures/batch-program/program.wasm'))
const MiB = 1024 * 1024

async function bundle(contents, platform) {
  const out = await build({
    stdin: { contents, resolveDir: workspace, loader: 'ts' }, bundle: true, format: 'esm', platform, write: false, logLevel: 'error', mainFields: ['module', 'main'],
  })
  return out.outputFiles[0].text
}

/** Every process below `pid`, itself included. */
function family(pid) {
  const children = new Map()
  for (const name of readdirSync('/proc')) {
    if (!/^\d+$/u.test(name)) continue
    try {
      const parent = Number(/^PPid:\s*(\d+)/mu.exec(readFileSync(`/proc/${name}/status`, 'utf8'))?.[1])
      children.set(parent, [...(children.get(parent) ?? []), Number(name)])
    } catch { /* gone meanwhile */ }
  }
  const out = [pid]
  for (const p of out) out.push(...(children.get(p) ?? []))
  return out
}
/** `room` in bytes above what each process has now, or null for no limit. */
function limitMemory(pid, room) {
  let done = 0
  for (const p of family(pid)) {
    try {
      const has = Number(/^VmData:\s*(\d+)/mu.exec(readFileSync(`/proc/${p}/status`, 'utf8'))?.[1]) * 1024
      if (Number.isNaN(has)) continue // A zombie
      const { status } = spawnSync('prlimit', ['--pid', String(p), `--data=${room === null ? 'unlimited' : has + room}:unlimited`])
      if (status === 0) done++
    } catch { /* gone meanwhile */ }
  }
  return done
}

const results = {}
const dir = ownedTempDir('batch-programs-')
{
  const file = join(dir, 'node.mjs')
  writeFileSync(file, await bundle(`export * from ${JSON.stringify(probe)}`, 'node'))
  const { probeOutcomes, probeStack, STACK_PARTS } = await import(file), stack = {}
  for (const part of STACK_PARTS) stack[part] = await probeStack(wasm, part)
  results.node = { outcomes: await probeOutcomes(wasm), stack }
}
const code = await bundle(`import * as probe from ${JSON.stringify(probe)}
globalThis.probe = probe
globalThis.wasm = new Uint8Array(await (await fetch('/program.wasm')).arrayBuffer())
globalThis.ready = true`, 'browser')
/** A page with the probe and the program. */
async function serve(page) {
  await page.route('https://batch.test/**', route => {
    const url = route.request().url()
    if (url.endsWith('/probe.js')) return route.fulfill({ body: code, contentType: 'text/javascript' })
    if (url.endsWith('/program.wasm')) return route.fulfill({ body: wasm, contentType: 'application/wasm' })
    return route.fulfill({ body: '<!doctype html><script type="module" src="/probe.js"></script>', contentType: 'text/html' })
  })
  await page.goto('https://batch.test/')
  await page.waitForFunction(() => globalThis.ready === true, null, { timeout: 60_000 })
}
for (const [name, engine] of Object.entries({ chromium, firefox, webkit })) {
  if (values.only !== undefined && values.only !== name) continue
  let server, step = 'starting', since = performance.now()
  const next = name => { const now = performance.now(); if (values.times) console.error(`${step}: ${((now - since) / 1000).toFixed(1)} s`); step = name; since = now }
  try { server = await engine.launchServer() } catch (e) { results[name] = { skipped: String(e).split('\n')[0] }; continue }
  const browser = await engine.connect(server.wsEndpoint())
  try {
    const page = await browser.newPage()
    const ended = new Promise(resolve => { page.on('crash', resolve); page.on('close', resolve); browser.on('disconnected', resolve) })
    await serve(page)
    next('outcomes')
    const outcomes = await page.evaluate(() => globalThis.probe.probeOutcomes(globalThis.wasm))
    const stack = {}
    for (const part of Object.keys(results.node.stack)) {
      next(`the end of the stack, ${part}`)
      stack[part] = await page.evaluate(p => globalThis.probe.probeStack(globalThis.wasm, p), part)
    }
    next('no instance')
    const other = await browser.newPage()
    await serve(other)
    const noInstance = await other.evaluate(() => globalThis.probe.probeNoInstance(globalThis.wasm))
    await other.close()
    next('memory')
    await page.evaluate(async () => { globalThis.grow = await globalThis.probe.probeMemory(globalThis.wasm) })
    const pid = server.process().pid
    const limited = limitMemory(pid, 100 * MiB)
    next('memory refused')
    // WebKit ends its process if the system refuses memory while a module's grows (`mprotect failed`). A page cannot catch that
    const short = await page.evaluate(() => globalThis.grow()).catch(async e => {
      // The call fails before the browser says that the process is gone
      if (name === 'webkit' && await Promise.race([ended.then(() => true), setTimeout(5_000, false)])) return 'process ended'
      throw e
    })
    limitMemory(pid, null)
    next('memory given again')
    const again = short === 'process ended' ? null : await page.evaluate(() => globalThis.grow())
    next('')
    results[name] = { outcomes, stack, noInstance, memory: { limited, short, again } }
  } catch (e) {
    results[name] = { error: `${step}: ${String(e).slice(0, 600)}` }
  } finally {
    await browser.close().catch(() => undefined)
    await server.close()
  }
}
rmSync(dir, { recursive: true, force: true })

let failed = false
const wrong = (host, what) => { failed = true; console.log(`${host.padEnd(9)} WRONG: ${what}`) }
for (const [host, r] of Object.entries(results)) {
  if (r.skipped !== undefined) { console.log(`${host.padEnd(9)} skipped: ${r.skipped}`); if (values['require-all']) failed = true; continue }
  if (r.error !== undefined) { wrong(host, r.error); continue }
  for (const [name, value] of Object.entries(results.node.outcomes)) if (r.outcomes[name] !== value) wrong(host, `${name} is ${r.outcomes[name]}, and ${value} on Node`)
  // Whatever ended the stack, it is a fault or the engine's own error
  for (const [name, right] of Object.entries({ batch: 'accepted,accepted', signature: 'true', decoding: '8' })) {
    const seen = r.stack[name].split(' ')
    if (!seen.includes(right) || seen.some(s => ![right, 'fault', 'engine'].includes(s))) wrong(host, `at the end of the stack, ${name}: ${r.stack[name]}`)
  }
  // Node has room for thousands of memories, and takes minutes to fill it
  if (host !== 'node' && r.noInstance !== 'accepted fault refused') wrong(host, `no instance: ${r.noInstance}`)
  // If WebKit stops ending its process, this says so, and the sentence in docs/BATCH_PROGRAMS.md goes
  const ends = host === 'webkit' ? r.memory?.short === 'process ended' : r.memory?.short === 'fault' && r.memory.again === 'accepted,accepted'
  if (r.memory !== undefined && !ends) wrong(host, `memory: ${JSON.stringify(r.memory)}`)
  console.log(`${host.padEnd(9)} ${Object.keys(r.outcomes).length} outcomes; stack ${JSON.stringify(r.stack)}; memory ${JSON.stringify(r.memory ?? 'in the tests')}`)
}
console.log('on Node:', results.node.outcomes)
process.exit(failed ? 1 : 0)
