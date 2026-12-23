// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { ownedTempDir } from './lib/owned-temp.mjs'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

import {
  admitAs, bytesToHex, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, MemoryBytesStore,
} from '@chronolog/peer-session'
import {
  connectLogService, createLogServiceHandler, LOG_SERVICE_MAX_BODY_BYTES, openLogServiceHost,
} from '../packages/peer-session/src/log-service.js'
import { NativeBytesStore } from '@chronolog/peer-session/native'
import { createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { chromium } from '@playwright/test'
import { build } from 'esbuild'
import { serveLogSignalSockets } from './lib/log-signal-sockets.js'
import { waitFor } from './lib/wait-for.js'

interface TestWindow { authoredRtcTest(action: string, input: unknown): Promise<unknown> }
interface State { root: string; messages: string[]; facts: string[]; signals: string[] }
interface Saved { id: string; outcome: string }
const workspace = resolve(import.meta.dirname, '..')
const { values } = parseArgs({ options: { output: { type: 'string', default: 'artifacts/peer-session-webrtc' }, 'build-only': { type: 'boolean', default: false }, 'allow-dirty': { type: 'boolean', default: false } } })
const output = resolve(values.output)
const git = (args: readonly string[]) => execFileSync('git', [...args], { cwd: workspace, encoding: 'utf8' }).trim()
const source = { repository: 'werg/chronolog', head: git(['rev-parse', 'HEAD']), tree: git(['rev-parse', 'HEAD^{tree}']), dirty: git(['status', '--porcelain']) !== '' }
const digest = (value: Uint8Array | string) => createHash('sha256').update(value).digest('hex')
await mkdir(output, { recursive: true })
const bundle = await build({ absWorkingDir: workspace, entryPoints: {
  'authored-rtc-page': 'tools/lib/log-rtc-page.mjs', 'authored-rtc-worker': 'tools/lib/log-rtc-worker.mjs',
}, outdir: output, bundle: true, format: 'esm', platform: 'browser', external: ['module'], target: 'es2022', metafile: true })
const forbidden = Object.values(bundle.metafile.outputs).flatMap(value => Object.entries(value.inputs)
  .filter(([name, contribution]) => contribution.bytesInOutput > 0 && /(?:werift|transport-webrtc\/src\/native|materializer-doltlite|agent-service|transport-tendriller|runtime-workerd)/u.test(name))
  .map(([name]) => name))
assert.deepEqual(forbidden, [], 'The Worker data plane must not import native SQL or hosted application paths')
const materializer = createRequire(join(workspace, 'packages/materializer/package.json'))
const quickjs = dirname(materializer.resolve('@jitl/quickjs-ng-wasmfile-release-sync/package.json'))
await copyFile(join(quickjs, 'dist/emscripten-module.wasm'), join(output, 'quickjs.wasm'))
await copyFile(join(workspace, 'packages/sqlite-cas/wasm/sqlite-cas.wasm'), join(output, 'sqlite-cas.wasm'))
const files = await Promise.all(['authored-rtc-page.js', 'authored-rtc-worker.js', 'quickjs.wasm', 'sqlite-cas.wasm'].map(async file => {
  const bytes = await readFile(join(output, file)); return { file, bytes: bytes.length, sha256: digest(bytes) }
}))
const programFile = 'tools/lib/log-rtc-messages.mjs'
const inputs = Object.fromEntries(await Promise.all([...Object.keys(bundle.metafile.inputs), programFile].sort().map(async file => [file, digest(await readFile(resolve(workspace, file)))] as const)))
await writeFile(join(output, 'bundle.json'), JSON.stringify({ format: 'chronolog-peer-session-webrtc-build/v1', source, files, inputs, metafile: bundle.metafile }, null, 2) + '\n')
if (values['build-only']) {
  process.stdout.write(`Built actual browser entrypoints only; WebRTC runtime qualification was not run: ${output}\n`)
  process.exit(0)
}
assert(!source.dirty || values['allow-dirty'], 'Release qualification requires clean source; --allow-dirty runs diagnostic checks only')

const checks: Array<{ id: string; passed: true }> = [], errors: string[] = []
const host = { requests: 0, requestBytes: 0, responseBytes: 0, applicationRequests: 0 }
const service = openLogServiceHost({ origins: at => at === base, identity: createLogIdentity(), store: new MemoryBytesStore() })
const handleRequest = createLogServiceHandler(service)
const browserRequests: Array<{ method: string; path: string }> = []
let phase = 'browser-launch', hostClosed = false, base = ''
let native: LogApplicationSession | undefined, nativeStore: NativeBytesStore | undefined
let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined
let context: Awaited<ReturnType<NonNullable<typeof browser>['newContext']>> | undefined
let page: Awaited<ReturnType<NonNullable<typeof context>['newPage']>> | undefined
const nativeSignals: string[] = []
const directory = ownedTempDir('peer-session-rtc-')
const server = createServer((request, response) => {
  host.requests++; response.setHeader('Cache-Control', 'no-store')
  const path = new URL(request.url ?? '/', 'http://localhost').pathname
  const run = async (): Promise<void> => {
    if (path.startsWith('/log/')) {
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of request) {
        const bytes = Buffer.from(chunk as Uint8Array)
        size += bytes.length
        assert(size <= LOG_SERVICE_MAX_BODY_BYTES)
        chunks.push(bytes)
      }
      host.requestBytes += size
      const headers = new Headers()
      for (const [name, value] of Object.entries(request.headers)) if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(', ') : value)
      const result = await handleRequest(new Request(base + (request.url ?? '/'), {
        method: request.method ?? 'GET', headers, ...(size ? { body: Buffer.concat(chunks) } : {}),
      }))
      assert(result)
      const bytes = new Uint8Array(await result.arrayBuffer()); host.responseBytes += bytes.length
      result.headers.forEach((value, name) => response.setHeader(name, value)); response.writeHead(result.status); response.end(bytes); return
    }
    if (path === '/favicon.ico') { response.writeHead(204); response.end(); return }
    const file = files.find(asset => '/' + asset.file === path)?.file
    const bytes = path === '/' ? Buffer.from('<!doctype html><meta charset="utf-8"><title>Peer authored RTC qualification</title><script type="module" src="/authored-rtc-page.js"></script>')
      : file === undefined ? null : await readFile(join(output, file))
    if (bytes === null) { host.applicationRequests++; response.writeHead(404); response.end(); return }
    response.setHeader('Content-Type', path === '/' ? 'text/html' : path.endsWith('.wasm') ? 'application/wasm' : 'application/javascript')
    host.responseBytes += bytes.length; response.end(bytes)
  }
  void run().catch((error: unknown) => { errors.push(String(error)); response.writeHead(500); response.end('fixture request failed') })
})
// Sessions send their signal frames (the WebRTC introductions among them) on the host's signal stream only
const signalSockets = serveLogSignalSockets(server, '/log/signals', service)
server.listen(0, '127.0.0.1'); await once(server, 'listening')
const address = server.address(); assert(address !== null && typeof address !== 'string')
base = `http://127.0.0.1:${address.port}`
const closeHost = async (): Promise<void> => {
  if (hostClosed) return
  hostClosed = true; signalSockets.close(); server.closeAllConnections()
  await new Promise<void>((resolve, reject) => server.close(error => error === undefined ? resolve() : reject(error)))
}
const passed = (id: string): void => { checks.push({ id, passed: true }); process.stdout.write(`Passed: ${id}\n`) }
try {
  browser = await chromium.launch({ headless: true,
    ...(process.env.CHRONOLOG_CHROMIUM_EXECUTABLE === undefined ? {} : { executablePath: process.env.CHRONOLOG_CHROMIUM_EXECUTABLE }) })
  context = await browser.newContext(); page = await context.newPage()
  page.on('pageerror', error => errors.push(error.message))
  // The page's and its Worker's errors show as they happen, not as a later timeout
  page.on('console', message => {
    if (message.type() === 'error' || message.type() === 'warning') process.stderr.write(`browser ${message.type()}: ${message.text()}\n`)
  })
  context.on('request', request => { browserRequests.push({ method: request.method(), path: new URL(request.url()).pathname }) })
  await page.goto(base); await page.waitForFunction(() => 'authoredRtcTest' in globalThis)
  const workerPage = page
  const call = async <T>(action: string, input: unknown = null): Promise<T> =>
    await workerPage.evaluate(message => (globalThis as unknown as TestWindow).authoredRtcTest(message.action, message.input), { action, input }) as T
  phase = 'explicit-fixture-enrollment'
  const browserKey = await call<string>('identity')
  const owner = createLogIdentity(), key = generateEpochKey(), group = 'c3'.repeat(32)
  const genesis = await createLog(service.service, {
    creator: owner,
    domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['messages'] }],
    // The group's keys go to whoever reads the page: here the owner and the browser
    initialAuthority: admitAs(browserKey, 'writer'),
    initialGroups: [groupEpoch(group, key)],
  })
  nativeStore = await NativeBytesStore.open(join(directory, 'native.sqlite'))
  const owned = await LogApplicationSession.open({
    identity: owner, store: nativeStore, genesis, syncIntervalMs: 0,
    host: connectLogService(base + '/log', {
      signals: class extends WebSocket {
        constructor(url: string, protocols?: string | string[]) {
          if (hostClosed) throw new Error('OFFLINE')
          super(url, protocols)
        }
      },
      fetch(url, init) {
        if (hostClosed) throw new Error('OFFLINE')
        return fetch(url, init)
      },
    }),
    peers: { ice: { iceServers: [] }, createPeerConnection: configuration => createNativePeerConnection(configuration, {
      iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceAdditionalHostAddresses: ['127.0.0.1'], iceUseIpv6: false, iceUseTcp: false,
    }) },
  })
  native = owned
  owned.session.setGroupKey(group, 1, key)
  await owned.sync()
  const program = await readFile(join(workspace, programFile))
  const moduleHash = await owned.cas.put(program, [], 'public')
  await owned.bindTopic({ topic: 'messages', module: 'cas:sha256-' + moduleHash, initialState: [] })
  await owned.sync()
  assert.equal(await call<boolean>('open', { genesis, group, key: bytesToHex(key) }), true)
  void (async () => {
    for await (const signal of owned.signals.subscribe({ topics: ['typing'], signal: owned.signal })) {
      if (signal.via === 'peer') nativeSignals.push(signal.authorId)
    }
  })().catch((error: unknown) => { if (!owned.signal.aborted) errors.push(String(error)) })

  const connect = async () => {
    const [link, peer] = await Promise.all([
      owned.peers.connect(browserKey, { signal: AbortSignal.timeout(45_000) }),
      call<string>('connect', owner.publicKeyHex),
    ])
    assert.equal(link.peer, browserKey)
    assert.equal(peer, owner.publicKeyHex)
    return link
  }
  const publish = async (id: string, text: string) => {
    const result = await call<Saved>('write', { id, text })
    assert.equal(result.outcome, 'accepted')
    return result.id
  }
  phase = 'first-authenticated-connection'
  const first = await connect()
  assert(signalSockets.stats.relayed > 0)
  const original = await publish('first', 'first connection')
  await waitFor(async () => owned.session.peerItems('app').some(item => item.id === original), 'first encrypted fact')
  passed('worker-native-authenticated-webrtc')

  phase = 'authenticated-reconnect'
  await call('reopen')
  await waitFor(async () => first.signal.aborted, 'first connection retires')
  const saved = await publish('offline-original', 'saved without a route')
  assert(!owned.session.peerItems('app').some(item => item.id === saved))
  const began = performance.now()
  await connect()
  const reconnectElapsedMs = performance.now() - began
  assert.equal(await publish('offline-original', 'saved without a route'), saved)
  await waitFor(async () => owned.session.peerItems('app').some(item => item.id === saved), 'reconnected fact exchange')
  passed('immutable-original-operation-survives-rtc-reconnect')

  phase = 'host-offline-data-plane'
  await call('offline')
  owned.setOnline(false)
  await page.waitForLoadState('networkidle')
  await closeHost()
  const hostBefore = structuredClone(host), signalsBefore = structuredClone(signalSockets.stats), requestsBefore = structuredClone(browserRequests)
  const browserId = await publish('browser-offline', 'browser with host stopped')
  const text = 'native with host stopped '.repeat(4096)
  const operation = await owned.write('messages', 'say', text, { operationId: 'native-offline' })
  assert.equal((await operation.materialized()).outcome, 'accepted')
  const current = () => call<State>('state')
  await waitFor(async () => {
    const state = await current()
    return state.messages.length === 4 && state.root === owned.session.computeStateRoot()
  }, 'encrypted histories converge')
  const converged = await current()
  assert.deepEqual(converged.facts, [original, saved, browserId, operation.id].sort())
  assert.deepEqual(converged.messages, await owned.query('messages', null))
  assert(converged.messages.includes(text))
  assert.equal(await publish('browser-offline', 'browser with host stopped'), browserId)
  passed('encrypted-facts-and-retries-converge-after-host-shutdown')

  await call('signal', owner.publicKeyHex)
  await owned.signals.send('typing', 'native live', { to: browserKey })
  await waitFor(async () => nativeSignals.includes(browserKey) && (await current()).signals.includes(owner.publicKeyHex), 'signed peer signals')
  assert.equal((await current()).root, converged.root)
  assert.equal(owned.session.computeStateRoot(), converged.root)
  passed('signed-live-signals-leave-application-history-unchanged')

  phase = 'offline-reopen'
  const reopened = await call<State>('reopen')
  assert.deepEqual(reopened.facts, converged.facts)
  assert.deepEqual(reopened.messages, converged.messages)
  assert.equal(reopened.root, converged.root)
  assert.deepEqual(host, hostBefore)
  assert.deepEqual(signalSockets.stats, signalsBefore)
  assert.deepEqual(browserRequests, requestsBefore)
  assert.deepEqual(errors, [])
  passed('offline-reopen-preserves-history-without-host-or-key-bootstrap')
  await call('close')
  await owned.close()
  native = undefined
  passed('owned-peer-lifetimes-close')
  assert.equal(git(['rev-parse', 'HEAD']), source.head)
  assert(!git(['status', '--porcelain']) || values['allow-dirty'])
  await writeFile(join(output, 'report.json'), JSON.stringify({
    format: 'chronolog-peer-session-webrtc-qualification/v1', passed: true, source, files, checks,
    runtime: { node: process.version, browser: browser.version() },
    topology: { transport: 'WebRTC ICE/DTLS/SCTP', browserStorage: 'IndexedDB', nativeStorage: 'SQLite',
      sessionOwner: 'DedicatedWorker', signaling: 'log service', hostStopped: true, epochProvisioning: 'explicit fixture enrollment' },
    metrics: { host, signals: signalSockets.stats, browserRequests, reconnectElapsedMs, root: reopened.root, facts: reopened.facts, payloadHash: digest(text) },
  }, null, 2) + '\n')
  process.stdout.write(`Browser/native log WebRTC qualification passed: ${join(output, 'report.json')}\n`)
} catch (error) {
  await writeFile(join(output, 'report.json'), JSON.stringify({ format: 'chronolog-peer-session-webrtc-qualification/v1', passed: false,
    source, phase, checks, errors, host, signals: signalSockets.stats, browserRequests, error: error instanceof Error ? error.stack : String(error) }, null, 2) + '\n')
  throw error
} finally {
  await native?.close()
  await nativeStore?.close()
  await context?.close()
  await browser?.close()
  await closeHost()
  await rm(directory, { recursive: true, force: true })
}
