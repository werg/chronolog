// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { execNpmSync } from './lib/npm-cli.ts'
// Verify the Chronolog zero-native-build archive as a normal npm consumer (including offline reopen + SQLite-CAS + native RTC).
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { resolve, join } from 'node:path'
import { parseArgs } from 'node:util'
import { build } from 'esbuild'
import { URL } from 'node:url'
import process from 'node:process'
import console from 'node:console'
import { setTimeout, clearTimeout } from 'node:timers'

interface ProbeRunResult {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly timedOut: boolean
  readonly stdout: string
  readonly stderr: string
}

const { values } = parseArgs({ options: { artifact: { type: 'string' }, output: { type: 'string' } } })
assert(values.artifact && values.output, 'Supply --artifact and a new --output directory')
const artifact = resolve(values.artifact), output = resolve(values.output), consumer = join(output, 'consumer')
await mkdir(output, { recursive: true })
await mkdir(consumer, { recursive: true })
await writeFile(join(consumer, 'package.json'), JSON.stringify({
  name: 'chronolog-log-package-consumer',
  private: true,
  type: 'module',
  dependencies: { '@chronolog/peer-session': `file:${artifact}` },
}))
// Zero native builds (--ignore-scripts): npm installs only pure JS/WASM deps!
execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: consumer, timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'] })
const packageRoot = join(consumer, 'node_modules/@chronolog/peer-session')
const metadata = JSON.parse(await readFile(join(packageRoot, 'package.json'), 'utf8')) as {
  readonly dependencies: Readonly<Record<string, string | undefined>>
  readonly exports: Readonly<Record<string, unknown>>
}
assert.equal(metadata.dependencies['better-sqlite3'], undefined, 'package must have zero better-sqlite3 native dependency')
assert.equal(metadata.dependencies['quickjs-emscripten-core'], '0.32.0')
assert.ok(metadata.exports['./sqlite-cas.wasm'])
assert.ok(metadata.exports['./quickjs.wasm'])
assert.ok(metadata.exports['./log-service'])
assert.ok(metadata.exports['./effects'])
assert.ok(metadata.exports['./reducer-types'])
assert.ok(metadata.exports['./reducer-env'])
const proof = JSON.parse(await readFile(join(packageRoot, 'provenance.json'), 'utf8')) as {
  readonly zeroNativeBuild: boolean
  readonly source: string
  readonly dirty: boolean
  readonly nativeRtc: boolean
  readonly sha256: Readonly<Record<string, string>>
}
assert.equal(proof.zeroNativeBuild, true)
const hash = (value: Uint8Array): string => createHash('sha256').update(value).digest('hex')
for (const [file, digest] of Object.entries(proof.sha256)) {
  assert.equal(hash(await readFile(join(packageRoot, file))), digest, file)
}

// Verify browser bundling of passive browser/worker/index entrypoints
const bundle = await build({
  absWorkingDir: consumer,
  entryPoints: ['index', 'browser', 'worker', 'webrtc', 'kernel', 'mirror', 'log-service', 'effects', 'reducer-types'].map(name => join(packageRoot, name + '.mjs')),
  outdir: join(output, 'browser'),
  platform: 'browser',
  bundle: true,
  format: 'esm',
  splitting: true,
  metafile: true,
  write: false,
  external: ['module'],
})
assert.ok(!Object.keys(bundle.metafile.inputs).some(path => /werift|transport-webrtc\/src\/native/u.test(path)))

// A page that only shows a live view loads one small file, and a bundler keeps little of it
const liveView = await readFile(join(packageRoot, 'live-view.mjs'), 'utf8')
assert.ok(liveView.length < 20_000 && !/^\s*import\b/mu.test(liveView), `./live-view takes ${liveView.length} bytes, or more files`)
const { outputFiles: [alone] } = await build({
  stdin: { contents: `export { createLiveView } from '@chronolog/peer-session/live-view'`, resolveDir: consumer },
  platform: 'browser', bundle: true, minify: true, format: 'esm', target: 'es2022', write: false,
})
assert(alone)
assert.ok(alone.contents.length < 6_000, `createLiveView takes ${alone.contents.length} bytes of a page`)

// One that takes both entries holds the live view once: `./browser` has no copy of its own
const both = await build({
  stdin: { contents: `export { createLiveView } from '@chronolog/peer-session/live-view'; export { createLiveView as same, openPictures } from '@chronolog/peer-session/browser'`, resolveDir: consumer },
  platform: 'browser', bundle: true, format: 'esm', target: 'es2022', write: false, metafile: true, tsconfigRaw: '{}',
})
const definesLiveView = Object.keys(both.metafile.inputs).filter(path => path.endsWith('.mjs'))
assert.ok(definesLiveView.some(path => path.endsWith('/live-view.mjs')), '`./browser` and `./live-view` were not both bundled')
assert.equal(both.outputFiles[0]!.text.match(/\bfunction createLiveView\d*\(/gu)?.length, 1, `A page holds the live view twice: ${definesLiveView.join(', ')}`)
assert.match(await readFile(join(packageRoot, 'browser.mjs'), 'utf8'), /from ["']\.\/live-view\.mjs["']/u)
// The connections come later, from a file of their own that needs no other (and never self-imports)
const rtcConnections = await readFile(join(packageRoot, 'rtc-connections.mjs'), 'utf8')
assert.match(await readFile(join(packageRoot, 'browser.mjs'), 'utf8'), /import\(["']\.\/rtc-connections\.mjs["']\)/u)
assert.doesNotMatch(rtcConnections, /^\s*import\b/mu)
assert.doesNotMatch(rtcConnections, /import\(["']\.\/rtc-connections\.mjs["']\)/u)

// One that only asks for a passkey loads one small file too
const passkey = await readFile(join(packageRoot, 'passkey.mjs'), 'utf8')
assert.ok(passkey.length < 12_000 && !/^\s*import\b/mu.test(passkey), `./passkey takes ${passkey.length} bytes, or more files`)

await copyFile(new URL('./lib/log-package-probe.ts', import.meta.url), join(consumer, 'log-probe.ts'))

const runProbe = (file: string, args: readonly string[] = []): Promise<ProbeRunResult> => new Promise((resolveResult, reject) => {
  const child = spawn(process.execPath, [file, ...args], { cwd: consumer, stdio: ['ignore', 'pipe', 'pipe'] })
  let stdout = '', stderr = '', timedOut = false
  const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL') }, 30_000)
  child.stdout.on('data', chunk => { stdout += String(chunk) })
  child.stderr.on('data', chunk => { stderr += String(chunk) })
  child.once('error', error => { clearTimeout(timer); reject(error) })
  child.once('close', (code, signal) => { clearTimeout(timer); resolveResult({ code, signal, timedOut, stdout, stderr }) })
})

const logResult = await runProbe('log-probe.ts')
assert.equal(logResult.timedOut, false, 'log offline probe timed out')
assert.equal(logResult.code, 0, logResult.stderr)
const logOut = JSON.parse(logResult.stdout.trim()) as { passed: boolean; effects: boolean; checkpoints: boolean; isolatedLogs: boolean }
assert.equal(logOut.passed, true)
assert.equal(logOut.effects, true)
assert.equal(logOut.checkpoints, true)
assert.equal(logOut.isolatedLogs, true)

const reducer = await runProbe(join(packageRoot, 'examples/reducer.mjs'))
assert.equal(reducer.code, 0, reducer.stderr)
assert.match(reducer.stdout, /Counter: 3/u)
const interpretation = await runProbe(join(packageRoot, 'examples/interpretation.mjs'))
assert.equal(interpretation.code, 0, interpretation.stderr)
assert.deepEqual((JSON.parse(interpretation.stdout) as { value: unknown }).value, { total: 3, deltas: [1, 2] })
const trace = await runProbe(join(packageRoot, 'examples/admission-trace.mjs'))
assert.equal(trace.code, 0, trace.stderr || trace.stdout)
assert.match(trace.stdout, /final .*"status":"refused"/u)
const betweenExamples: readonly (readonly [string, RegExp])[] = [
  ['people-from-home', /is out with it/u],
  ['row-from-another-log', /no other with the same payment/u],
]
for (const [name, says] of betweenExamples) {
  const between = await runProbe(join(packageRoot, `examples/${name}.mjs`))
  assert.equal(between.code, 0, between.stderr || between.stdout)
  assert.match(between.stdout, says)
}

let nativeRtcOut: { passed: boolean; [key: string]: unknown } | null = null
if (proof.nativeRtc) {
  await copyFile(new URL('./lib/native-rtc-package-probe.ts', import.meta.url), join(consumer, 'probe.ts'))
  const rtcResult = await runProbe('probe.ts')
  assert.equal(rtcResult.timedOut, false, 'Native RTC child retained sockets/timers after cleanup')
  assert.equal(rtcResult.code, 0, rtcResult.stderr)
  nativeRtcOut = JSON.parse(rtcResult.stdout.trim()) as { passed: boolean; [key: string]: unknown }
  assert.equal(nativeRtcOut.passed, true)
}

const report = {
  format: 'chronolog-log-peer-session-package-check/v1',
  passed: true,
  zeroNativeBuild: true,
  source: proof.source,
  dirty: proof.dirty,
  artifact: { path: artifact, sha256: hash(await readFile(artifact)) },
  offlineSqliteCas: logOut,
  standaloneReducer: true,
  nativeRtc: nativeRtcOut,
}
await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n')
console.log(JSON.stringify(report))
