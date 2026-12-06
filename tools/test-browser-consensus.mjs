import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'
import { parseArgs } from 'node:util'
import { execFileSync } from 'node:child_process'
import { build } from 'esbuild'
import { chromium } from '@playwright/test'

const root = fileURLToPath(new URL('../', import.meta.url)), require = createRequire(new URL('../packages/materializer/package.json', import.meta.url))
const { values } = parseArgs({ options: { output: { type: 'string', default: 'artifacts/browser-consensus' } } })
const output = resolve(root, values.output), hash = value => createHash('sha256').update(value).digest('hex')
await mkdir(output, { recursive: true })
const bundle = await build({ absWorkingDir: root, stdin: { contents: `import {probe} from './packages/verify/src/browser-consensus.integration.ts';
self.onmessage=event=>{probe(event.data).then(value=>postMessage({value}),error=>postMessage({error:String(error?.stack??error)}));};`,
  resolveDir: root, loader: 'ts' }, outfile: join(output, 'worker.mjs'), bundle: true, format: 'esm', platform: 'browser', target: 'es2022', metafile: true })
const inputs = Object.fromEntries(await Promise.all(Object.keys(bundle.metafile.inputs).filter(path => path !== '<stdin>').sort().map(async path => [path, hash(await readFile(resolve(root, path)))])))
const assets = new Map([
  ['/worker.mjs', await readFile(join(output, 'worker.mjs'))],
  ['/quickjs.wasm', await readFile(join(dirname(require.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json')), 'dist/emscripten-module.wasm'))],
  ['/engine.wasm', await readFile(join(root, 'packages/materializer/wasm/engine.wasm'))],
])
const git = args => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const report = { format: 'chronolog-browser-consensus-qualification/v1', source: { head: git(['rev-parse', 'HEAD']), tree: git(['rev-parse', 'HEAD^{tree}']), dirty: git(['status', '--porcelain']) !== '' },
  inputs, assets: Object.fromEntries([...assets].map(([path, bytes]) => [path, hash(bytes)])), results: [], errors: [], passed: false }
const server = createServer((request, response) => {
  const path = new URL(request.url, 'http://localhost').pathname
  response.setHeader('Cache-Control', 'no-store')
  if (path === '/') { response.setHeader('Content-Type', 'text/html'); response.end('<!doctype html><meta charset="utf-8"><title>Chronolog browser consensus qualification</title>'); return }
  const asset = assets.get(path)
  if (!asset) { response.writeHead(404); response.end(); return }
  response.setHeader('Content-Type', path.endsWith('.wasm') ? 'application/wasm' : 'text/javascript'); response.end(asset)
})
server.listen(0, '127.0.0.1'); await once(server, 'listening')
const origin = 'http://127.0.0.1:' + server.address().port, profilePath = await mkdtemp(join(tmpdir(), 'chronolog-browser-consensus-'))
const names = Object.fromEntries(['raft-cft', 'tendermint-bft'].map(profile => [profile, 'consensus-' + randomUUID()]))
let context
try {
  for (const phase of ['run', 'resume']) {
    context = await chromium.launchPersistentContext(profilePath, { headless: true,
      ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}) })
    const page = await context.newPage(); page.on('pageerror', error => report.errors.push(String(error)))
    await page.goto(origin)
    for (const profile of ['raft-cft', 'tendermint-bft']) {
      const started = Date.now()
      const result = await page.evaluate(async input => {
        const worker = new globalThis.Worker('/worker.mjs', { type: 'module' })
        try {
          return await new Promise((resolve, reject) => {
            const timer = globalThis.setTimeout(() => reject(new Error('Browser consensus phase timed out')), 120000)
            worker.onerror = event => { globalThis.clearTimeout(timer); reject(new Error(event.message)) }
            worker.onmessage = event => { globalThis.clearTimeout(timer); event.data.error ? reject(new Error(event.data.error)) : resolve(event.data.value) }
            worker.postMessage(input)
          })
        } finally { worker.terminate() }
      }, { name: names[profile], profile, phase })
      report.results.push({ ...result, elapsedMs: Date.now() - started })
      process.stdout.write(profile + ' ' + phase + ' passed\n')
    }
    await context.close(); context = undefined
  }
  for (const profile of ['raft-cft', 'tendermint-bft']) {
    const first = report.results.find(result => result.profile === profile && result.phase === 'run')
    const resumed = report.results.find(result => result.profile === profile && result.phase === 'resume')
    assert.equal(first.logId, resumed.logId); assert.equal(first.identity, resumed.identity); assert.equal(first.engine, resumed.engine)
    assert.ok(resumed.fence > first.fence); assert.notEqual(first.frontier, resumed.frontier)
  }
  assert.deepEqual(report.errors, [])
  for (const [path, digest] of Object.entries(inputs)) assert.equal(hash(await readFile(resolve(root, path))), digest, 'Qualification source changed: ' + path)
  report.passed = true
} catch (error) { report.errors.push(String(error?.stack ?? error)); throw error }
finally {
  await context?.close(); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); await rm(profilePath, { recursive: true, force: true })
  await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n')
}
process.stdout.write(JSON.stringify({ passed: report.passed, phases: report.results.length, report: join(output, 'report.json') }) + '\n')
