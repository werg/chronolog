/**
 * Chronolog end-to-end page-log benchmark: two devices of one owner on a `LogService` reached over
 * the HTTP wire (`createLogServiceHandler` / `connectLogService`), so byte counts are real.
 *
 *   pnpm bench                 # default sizes
 *   pnpm bench -- --sizes 200,1000 --reducers kv,sql --private true --json out.json
 *
 * Scenarios (each per log size N):
 *   submit      device A writes N facts locally; ms/op for the first and last decile (O(N) growth
 *               shows here), then one sync to the service
 *   reopen      close A and reopen it from its device store
 *   coldSync    device B, empty store, opens and syncs to A's revision; wall time and wire bytes
 *   liveLatency steady state: one write on A until B folded it (median of 20)
 *   reconnect   B closes and reopens from its store with nothing new; wall time and wire bytes
 *
 * Nothing here waits for finality: a device reads its own fold as soon as a write is folded.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { performance } from 'node:perf_hooks'
import { writeFile } from 'node:fs/promises'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'
import { LogApplicationSession } from '../packages/peer-session/src/log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch } from '../packages/peer-session/src/log-session.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from '../packages/peer-session/src/log-service.js'

const KV_REDUCER = `
export default {
  reduce(state, tx) {
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    return { ok: true, state: Object.assign({}, state || {}, { [p.key]: p.value }) };
  },
  query(state, input) { return input && input.key ? (state || {})[input.key] ?? null : Object.keys(state || {}).length; },
};
`

const SQL_REDUCER = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)', [], { mode: 'admin' });
    const p = (tx.payload && tx.payload.arguments) || tx.payload || {};
    db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [p.key, String(p.value)], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").rows.length === 0) return null;
    return db.query('SELECT count(*) FROM kv').rows[0][0];
  },
};
`

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '100,500,1000').split(',').map(Number)
const reducers = arg('reducers', 'kv,sql').split(',')
const jsonOut = process.argv.includes('--json') ? arg('json', 'bench-results.json') : undefined
const privateLog = arg('private', 'true') === 'true'

const debug = (...args: unknown[]): void => { if (process.env.BENCH_DEBUG) console.error('[bench]', ...args) }

type Counters = Record<string, number>
interface Meter { up: number; down: number; calls: number }
interface ScenarioResult {
  reducer: string; n: number; privateLog: boolean
  submit: { totalMs: number; firstDecileMsPerOp: number; lastDecileMsPerOp: number; syncMs: number; counters: Counters }
  reopen: { ms: number; counters: Counters }
  coldSync: { ms: number; bytesDown: number; bytesUp: number; calls: number; counters: Counters }
  liveLatency: { medianMs: number; maxMs: number; bytesDownPerOp: number; counters: Counters }
  reconnect: { ms: number; bytesDown: number; bytesUp: number; calls: number; counters: Counters }
}

function median(values: number[]): number { const s = [...values].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]! }

async function until(predicate: () => boolean | Promise<boolean>, step: () => Promise<void>, timeoutMs = 600_000): Promise<void> {
  const start = performance.now()
  while (!(await predicate())) {
    if (performance.now() - start > timeoutMs) throw new Error('timeout waiting for convergence')
    await step()
  }
}

async function scenario(reducer: string, n: number): Promise<ScenarioResult> {
  const host = openLogServiceHost({ origins: ['http://bench.test'], identity: createLogIdentity(), store: new MemoryBytesStore() })
  const handler = createLogServiceHandler(host, { prefix: '/log' })
  /** One metered HTTP wire per device, so A's and B's traffic are counted apart. */
  const wire = (meter: Meter) => connectLogService('http://bench.test/log', {
    signals: false,
    async fetch(input: string, init: RequestInit) {
      meter.calls++
      const body = init.body
      meter.up += typeof body === 'string' ? utf8(body).byteLength : body instanceof Uint8Array ? body.byteLength : 0
      const res = (await handler(new Request(input, init)))!
      const bytes = new Uint8Array(await res.arrayBuffer())
      meter.down += bytes.byteLength
      return new Response(bytes, { status: res.status, headers: res.headers })
    },
  })
  const owner = createLogIdentity()
  const label = privateLog ? 'ab'.repeat(32) : 'public', key = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'app', privacy: { content: privateLog ? { group: label } : 'public' }, isDefaultDomain: true, topics: ['kv'] }],
    ...(privateLog ? { initialGroups: [groupEpoch(label, key)] } : {}),
  })
  const meterA: Meter = { up: 0, down: 0, calls: 0 }, meterB: Meter = { up: 0, down: 0, calls: 0 }
  const hostA = wire(meterA), hostB = wire(meterB)
  const storeA = new MemoryBytesStore(), storeB = new MemoryBytesStore()
  // Two devices of the one owner (B holds the group key as any second device of a member would)
  const open = async (store: MemoryBytesStore, deviceHost: ReturnType<typeof wire>) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host: deviceHost, store, syncIntervalMs: 0 })
    if (privateLog) app.session.setGroupKey(label, 1, key)
    await app.sync()
    return app
  }
  const result = { reducer, n, privateLog } as ScenarioResult

  let a = await open(storeA, hostA)
  const module = 'cas:sha256-' + await a.cas.put(utf8(reducer === 'sql' ? SQL_REDUCER : KV_REDUCER), [], 'public')
  const bound = await a.session.bindTopic({ domain: 'app', topic: 'kv', module, initialState: reducer === 'sql' ? null : {} })
  if (!bound.ok) throw new Error(`bind failed: ${bound.code}`)
  await a.sync()

  // submit
  resetPerfCounters()
  const perOp: number[] = []
  const submitStart = performance.now()
  for (let i = 0; i < n; i++) {
    const t = performance.now()
    const op = await a.write('kv', 'set', { key: `k${i % 50}`, value: i })
    const materialized = await op.materialized()
    if (materialized.outcome !== 'accepted') throw new Error(`bench op rejected: ${materialized.rejectionCode ?? ''}`)
    perOp.push(performance.now() - t)
  }
  const submitMs = performance.now() - submitStart
  let t = performance.now()
  await a.sync()
  const decile = Math.max(1, Math.floor(n / 10))
  result.submit = {
    totalMs: submitMs,
    firstDecileMsPerOp: perOp.slice(0, decile).reduce((x, y) => x + y, 0) / decile,
    lastDecileMsPerOp: perOp.slice(-decile).reduce((x, y) => x + y, 0) / decile,
    syncMs: performance.now() - t,
    counters: perfCounters(),
  }
  debug('submitted')

  // reopen
  await a.close()
  resetPerfCounters()
  t = performance.now()
  a = await open(storeA, hostA)
  // The digest carries a per-device change counter; equal state roots are the same state
  const target = a.revision.stateRoot
  result.reopen = { ms: performance.now() - t, counters: perfCounters() }
  debug('reopened')

  // cold sync
  Object.assign(meterB, { up: 0, down: 0, calls: 0 })
  resetPerfCounters()
  t = performance.now()
  let b = await open(storeB, hostB)
  await until(() => b.revision.stateRoot === target, () => b.sync())
  result.coldSync = { ms: performance.now() - t, bytesDown: meterB.down, bytesUp: meterB.up, calls: meterB.calls, counters: perfCounters() }
  debug('cold synced')

  // live latency
  const lat: number[] = []
  resetPerfCounters()
  const liveDown = meterB.down
  for (let i = 0; i < 20; i++) {
    t = performance.now()
    const op = await a.write('kv', 'set', { key: 'live', value: i })
    await op.materialized()
    await a.sync()
    const root = a.revision.stateRoot
    await until(() => b.revision.stateRoot === root, () => b.sync(), Number(process.env.BENCH_LIVE_TIMEOUT ?? 600_000))
    lat.push(performance.now() - t)
  }
  result.liveLatency = { medianMs: median(lat), maxMs: Math.max(...lat), bytesDownPerOp: (meterB.down - liveDown) / 20, counters: perfCounters() }
  debug('live done')

  // reconnect with nothing new
  const settled = b.revision.stateRoot
  await b.close()
  Object.assign(meterB, { up: 0, down: 0, calls: 0 })
  resetPerfCounters()
  t = performance.now()
  b = await open(storeB, hostB)
  await until(() => b.revision.stateRoot === settled, () => b.sync())
  result.reconnect = { ms: performance.now() - t, bytesDown: meterB.down, bytesUp: meterB.up, calls: meterB.calls, counters: perfCounters() }

  await Promise.all([a.close(), b.close()])
  return result
}

function fmt(r: ScenarioResult): string {
  const kb = (x: number) => `${(x / 1024).toFixed(1)}KiB`
  return [
    `${r.reducer} N=${r.n}${r.privateLog ? ' private' : ''}`,
    `submit ${r.submit.totalMs.toFixed(0)}ms (${r.submit.firstDecileMsPerOp.toFixed(2)}→${r.submit.lastDecileMsPerOp.toFixed(2)} ms/op, sync ${r.submit.syncMs.toFixed(0)}ms)`,
    `reopen ${r.reopen.ms.toFixed(0)}ms`,
    `coldSync ${r.coldSync.ms.toFixed(0)}ms ${kb(r.coldSync.bytesDown)}↓ ${kb(r.coldSync.bytesUp)}↑ ${r.coldSync.calls} calls`,
    `live p50 ${r.liveLatency.medianMs.toFixed(1)}ms ${kb(r.liveLatency.bytesDownPerOp)}/op`,
    `reconnect ${r.reconnect.ms.toFixed(0)}ms ${kb(r.reconnect.bytesDown + r.reconnect.bytesUp)}`,
  ].join(' | ')
}

const results: ScenarioResult[] = []
for (const reducer of reducers) for (const n of sizes) {
  const r = await scenario(reducer, n)
  results.push(r)
  console.log(fmt(r))
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify(results, null, 2))
