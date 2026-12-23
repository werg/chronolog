/**
 * One device open of `page-load.bench.ts`, in a fresh process (a new tab: no verification memo,
 * compiled programs or caches carried over): open the page from a device store file and sync until
 * every domain shows the state the driver expects, then print one JSON line with the wall time,
 * the perf counters, and the device's requests to the service.
 *
 *   tsx bench/page-load-device.ts <page.bin> <store.sqlite> <cold|warm|catchup> [--trust admins|none] [--profile dir] [--pool N] [--fine-timers]
 *
 * `--pool N`: a reducer host with up to N worker threads as the page's `reducerHost`: its pool runs
 * reducer calls and the signature prewarm (compute tasks). 0 or absent: the default host, in process
 * (no prewarm: a pool without workers would only do the session's checks earlier).
 *
 * `--fine-timers`: time per-call hot paths too (CBOR, SHA-256: `setFinePerfTimers`), at two clock
 * reads per call; without it they are counted only.
 */
import { performance } from 'node:perf_hooks'
import { readFileSync, writeFileSync } from 'node:fs'
import { deserialize } from 'node:v8'
import { Session as InspectorSession } from 'node:inspector/promises'
import { perfCounters, resetPerfCounters, setFinePerfTimers } from '@chronolog/canonical'
import { NativeBytesStore } from '@chronolog/records/native'
import { LogApplicationSession, connectLogService } from '@chronolog/peer-session/log-service'
import { createSourceReducerHost } from '../packages/peer-session/src/test-reducer-host.js'

const [pagePath, storePath, phase] = process.argv.slice(2) as [string, string, string]
const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : undefined
}
const TRUST = (arg('trust') ?? 'admins') as 'admins' | 'none'
const PROFILE = arg('profile')
const POOL = arg('pool') === undefined ? null : Number(arg('pool'))
const reducerHost = POOL === null || POOL === 0 ? null : createSourceReducerHost({ maxWorkers: POOL })
// Workers load before the clock starts, as a page's pool is started with its owner
if (reducerHost !== null) {
  reducerHost.start()
  for (let i = 0; i < 400 && !reducerHost.parallel; i++) await new Promise(resolve => { setTimeout(resolve, 25) })
}
const page = deserialize(readFileSync(pagePath)) as {
  base: string
  genesis: Parameters<typeof LogApplicationSession.open>[0]['genesis']
  identity: Parameters<typeof LogApplicationSession.open>[0]['identity']
  expected: { notes: number; chat: number; team: number }
}

// Every request to the service: count, bytes, and the time at least one was outstanding
const intervals: [number, number][] = []
let calls = 0, up = 0, down = 0
const byMethod: Record<string, number> = {}
const meteredFetch = async (input: string, init: RequestInit): Promise<Response> => {
  calls++
  const method = new URL(input).pathname.split('/').pop() ?? ''
  byMethod[method] = (byMethod[method] ?? 0) + 1
  const body = init.body
  up += typeof body === 'string' ? body.length : body instanceof Uint8Array ? body.byteLength : 0
  const start = performance.now()
  const res = await fetch(input, init)
  const bytes = new Uint8Array(await res.arrayBuffer())
  intervals.push([start, performance.now()])
  down += bytes.byteLength
  return new Response(bytes, { status: res.status, headers: res.headers })
}
const union = (xs: [number, number][]) => {
  let total = 0, end = -Infinity
  for (const [a, b] of [...xs].sort((p, q) => p[0] - q[0])) {
    if (b <= end) continue
    total += b - Math.max(a, end)
    end = b
  }
  return total
}

const store = await NativeBytesStore.open(storePath)
const wire = connectLogService(page.base, { fetch: meteredFetch, signals: false })
setFinePerfTimers(process.argv.includes('--fine-timers'))
resetPerfCounters()
const inspector = PROFILE ? new InspectorSession() : null
if (inspector) { inspector.connect(); await inspector.post('Profiler.enable'); await inspector.post('Profiler.start') }
const t0 = performance.now()
const app = await LogApplicationSession.open({
  genesis: page.genesis, identity: page.identity, host: wire, store, syncIntervalMs: 0,
  checkpoints: { trust: TRUST, publishEvery: 0 },
  ...(reducerHost !== null ? { reducerHost } : {}),
})
const openedMs = performance.now() - t0
const state = async () => {
  const notes = await app.query<{ rows: { n: number }[] }>('notes', { query: 'sql', arguments: { sql: 'SELECT count(*) AS n FROM notes', format: 'objects' } }).catch(() => null)
  const chat = await app.query<{ n: number }>('chat', null).catch(() => null)
  const team = await app.query<{ n: number }>('team', null).catch(() => null)
  return { notes: Number(notes?.rows?.[0]?.n ?? -1), chat: chat?.n ?? -1, team: team?.n ?? -1 }
}
let seen = await state()
let syncs = 0
const done = () => seen.notes === page.expected.notes && seen.chat === page.expected.chat && seen.team === page.expected.team
const LIMIT_MS = Number(arg('limit-ms') ?? 600_000)
while (!done() && performance.now() - t0 < LIMIT_MS) {
  await app.sync()
  syncs++
  seen = await state()
  if (syncs % 10 === 0) console.error(`device ${phase}: sync ${syncs} at ${Math.round(performance.now() - t0)} ms, seen ${JSON.stringify(seen)} of ${JSON.stringify(page.expected)}`)
}
const readyMs = performance.now() - t0
if (inspector) {
  const { profile } = await inspector.post('Profiler.stop')
  writeFileSync(`${PROFILE}/${phase}-${TRUST}.cpuprofile`, JSON.stringify(profile))
  inspector.disconnect()
}
const counters = perfCounters()
// What the fold did not accept, for a page that does not reach the expected state
const notAccepted: Record<string, number> = {}
if (!done()) {
  let cursor: string | undefined
  for (let i = 0; i < 100; i++) {
    const h = await app.history({ limit: 256, ...(cursor !== undefined ? { cursor } : {}) })
    for (const c of h.commands) for (const part of c.parts) if (part.outcome !== 'accepted') {
      const key = `${c.authorHex.slice(0, 8)}:${part.topic}:${part.outcome ?? 'none'}:${String(part.reason ?? '').slice(0, 80)}`
      notAccepted[key] = (notAccepted[key] ?? 0) + 1
    }
    if (!h.more) break
    cursor = h.next
  }
}
const bases = Object.fromEntries(['notes', 'chat', 'team'].map(d => [d, app.session.checkpointBaseOf(d)?.throughMs ?? null]))
await app.close()
await store.close()
const pool = reducerHost === null ? null : { size: POOL, ...reducerHost.poolStats() }
await reducerHost?.close()
const mem = process.memoryUsage()
console.log('RESULT ' + JSON.stringify({
  phase, trust: TRUST, ok: done(), seen, expected: page.expected, openedMs: Math.round(openedMs), readyMs: Math.round(readyMs), syncs,
  network: { calls, byMethod, upBytes: up, downBytes: down, outstandingMs: Math.round(union(intervals)), requestMsSum: Math.round(intervals.reduce((s, [a, b]) => s + b - a, 0)) },
  checkpointBases: bases, notAccepted, pool, counters, rssMB: Math.round(mem.rss / 2 ** 20), heapMB: Math.round(mem.heapUsed / 2 ** 20),
}))
process.exit(0)
