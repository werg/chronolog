/**
 * Server load of a page log's members: how many requests reach the log service, how many sockets
 * each member holds open to it, and how fast the peer mesh forms, for pages of
 * `CHRONOLOG_LOAD_SIZES` members (default `1,6`) over `CHRONOLOG_LOAD_MINUTES` minutes (default 10)
 * of an ordinary page: the peer mesh on, the default sync settings, a write a minute and a signal
 * per member a minute. A page with one member is the idle page: no writes, no signals. With more,
 * one member leaves and comes back at the end.
 *
 * Each member keeps one pushed stream (`watchSignals`): the service pushes it relayed signals for
 * members no link reaches and the log's change notices. Simulated time (fake timers), so minutes run
 * in seconds. A plain call counts as held while it stays unanswered for `HELD_AFTER_MS`; none
 * should. Each size prints a `SERVER_LOAD` JSON line with the counts.
 */
import type { WholeKey } from './log-keys.js'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { DEFAULT_CHECKPOINT_QUIET_MS, LogApplicationSession } from './log-application.js'
import { wantedNeighbours } from './log-peer-mesh.js'
// Loaded now: the mesh imports it lazily at its first dial, in real time, while the simulated clock runs on
import './log-rtc.js'
import { LOG_SERVICE_METHODS, LogSession, admitPrincipal, createLog, createLogIdentity, type LogPrincipalIdentity, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createMemoryRtcNetwork } from './memory-rtc.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const SIZES = (process.env.CHRONOLOG_LOAD_SIZES ?? '1,6').split(',').map(Number)
const MINUTES = Number(process.env.CHRONOLOG_LOAD_MINUTES ?? 10)
const HELD_AFTER_MS = 1_000
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
/** Calls that may store facts. */
const COMMIT_METHODS = new Set(['submitEntries', 'submitTogether', 'selfAdmit', 'publishCheckpoint', 'storeLockboxes'])
/** Requests that serve nothing the member did itself: pulls of others' facts and votes, plain relay reads. */
const BACKGROUND_METHODS = new Set(['pullAfter', 'newsSince', 'compareCopies', 'entriesNamed', 'info'])

/** What one member's connection to the service did. */
interface Meter {
  requests: Map<string, number>
  /** Pushed streams opened (a WebSocket upgrade each), open now, and at most. */
  upgrades: number
  sockets: number
  maxSockets: number
  /** Plain calls left unanswered past `HELD_AFTER_MS` now, and at most. */
  held: number
  maxHeld: number
  wroteAt: number
}

function meter(): Meter {
  return { requests: new Map(), upgrades: 0, sockets: 0, maxSockets: 0, held: 0, maxHeld: 0, wroteAt: -Infinity }
}

type Watchers = Set<{ logId: string; signerHex: string; push: (signals: readonly RelayedSignal[]) => void }>

/** The service's pushed streams, as a deployed host serves them over sockets. */
function pushHub(service: LogService): Watchers {
  const watchers: Watchers = new Set()
  service.signalListener = (logId, signal) => {
    for (const w of watchers) if (w.logId === logId && signal.from !== w.signerHex && (signal.to === null || signal.to === w.signerHex)) w.push([signal])
  }
  return watchers
}

/** A service connection that counts every request, every stream opened and every call held open. */
function meteredHost(service: LogService, watchers: Watchers, m: Meter, now: () => number): LogServiceApi {
  const methods: Record<string, unknown> = Object.fromEntries(LOG_SERVICE_METHODS.map(name => [name, async (...args: unknown[]) => {
    // A writer's pulls right after its write fetch that write's receipt and finality: they count with the write
    if (COMMIT_METHODS.has(name)) m.wroteAt = now()
    const key = name === 'pullAfter' && now() - m.wroteAt < 5_000 ? 'pullAfter(write)' : name
    m.requests.set(key, (m.requests.get(key) ?? 0) + 1)
    let held = false
    const timer = setTimeout(() => { held = true; m.maxHeld = Math.max(m.maxHeld, ++m.held) }, HELD_AFTER_MS)
    try {
      return await (service[name as keyof LogService] as (...a: unknown[]) => unknown).apply(service, args)
    } finally {
      clearTimeout(timer)
      if (held) m.held--
    }
  }]))
  // A frame is a message on the member's socket, counted here as a request (an upper bound)
  methods.relaySignalFrame = async (logId: string, frame: Uint8Array, ...rest: readonly [to?: string | null, keys?: readonly WholeKey[]]) => {
    m.requests.set('relaySignalFrame', (m.requests.get('relaySignalFrame') ?? 0) + 1)
    return service.relaySignalFrame(logId, frame, ...rest)
  }
  methods.watchSignals = async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
    m.upgrades += 1
    const first = await service.authorizeSignalWatch(request)
    m.sockets += 1
    m.maxSockets = Math.max(m.maxSockets, m.sockets)
    try {
      onSignals(first)
      let cursor = first.cursor
      const w = {
        logId: request.logId, signerHex: first.signerHex,
        push: (signals: readonly RelayedSignal[]) => {
          cursor = Math.max(cursor, ...signals.map(x => x.seq))
          setTimeout(() => onSignals({ ring: first.ring, cursor, signals }), 0)
        },
      }
      watchers.add(w)
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
      watchers.delete(w)
    } finally {
      m.sockets -= 1
    }
  }
  return { ...methods, address: service.address } as unknown as LogServiceApi
}

function totals(meters: readonly Meter[], now: () => number, from: number) {
  const byMethod: Record<string, number> = {}
  for (const m of meters) for (const [k, v] of m.requests) byMethod[k] = (byMethod[k] ?? 0) + v
  const minutes = (now() - from) / 60_000
  if (minutes <= 0) throw new Error('no time passed')
  const sum = (entries: [string, number][]) => entries.reduce((n, [, v]) => n + v, 0)
  return {
    requests: sum(Object.entries(byMethod)),
    backgroundPerMemberMinute: sum(Object.entries(byMethod).filter(([k]) => BACKGROUND_METHODS.has(k))) / meters.length / minutes,
    upgrades: meters.reduce((n, m) => n + m.upgrades, 0),
    maxSocketsPerMember: Math.max(...meters.map(m => m.maxSockets)),
    maxHeldConnectionsPerMember: Math.max(...meters.map(m => m.maxHeld)),
    byMethod,
  }
}

afterEach(() => { vi.useRealTimers() })

/** One member alone is the idle page: nobody to write for, no writes, no signals. */
async function scenario(members: number) {
  const idle = members === 1
  const writes = idle ? 0 : MINUTES
  // The service reads the clock each time (the simulated one, once it starts)
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => Date.now() })
  const identities = Array.from({ length: members }, () => createLogIdentity())
  const genesis = await createLog(service, {
    creator: identities[0]!,
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: identities[0]!, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'feed', module, initialState: [] })).ok).toBe(true)
  // Its creator gives a log its interpreter, once: that is no part of what a page costs afterwards
  await setup.carryInterpreter()
  for (let i = 1; i < members; i++) await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: identities[i]!.id, role: 'writer' })
  // Warm up the modules a session loads (in real time) before the simulated clock starts
  const warm = await LogApplicationSession.open({ genesis, identity: identities[0]!, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await warm.close()

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  const now = () => Date.now()
  const network = createMemoryRtcNetwork()
  const watchers = pushHub(service)
  const meters = identities.map(() => meter())
  const advance = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms) }
  const open = async (i: number, identity: LogPrincipalIdentity) => {
    const opening = LogApplicationSession.open({
      genesis, identity, host: meteredHost(service, watchers, meters[i]!, now), store: new MemoryBytesStore(),
      // Dials retry and time out as a deployed page's do
      peers: { createPeerConnection: network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, timeoutMs: 30_000 },
    })
    let app: LogApplicationSession | undefined
    void opening.then(a => { app = a })
    while (app === undefined) await advance(50)
    app.signals.join('cursor')
    return app
  }
  // The links the mesh wants: each member's ring neighbourhood (every pair up to nine members)
  const keys = identities.map(id => id.id)
  const wantedPairs = new Set<string>()
  keys.forEach((k, i) => { for (const n of wantedNeighbours(k, keys)) { const j = keys.indexOf(n); wantedPairs.add(String(i) < String(j) ? `${i}|${j}` : `${j}|${i}`) } })
  // Links beyond these may open too (a topic's neighbourhood, a peer asked for): the mesh is formed when every wanted pair is linked
  const missing = (i?: number) => { const held = new Set(network.links()); return [...wantedPairs].filter(p => !held.has(p) && (i === undefined || p.split('|').includes(String(i)))).length }
  const linksOf = (i: number) => network.links().filter(l => l.split('|').includes(String(i))).length

  const started = now()
  const apps: LogApplicationSession[] = []
  for (let i = 0; i < members; i++) apps.push(await open(i, identities[i]!))
  const lastOpened = now()
  for (let waited = 0; missing() > 0 && waited < 300_000; waited += 250) {
    await advance(250)
  }
  const formedAfterMs = now() - lastOpened
  expect(missing()).toBe(0)
  const opened = totals(meters, now, started)

  // The idle page: once the windows of the facts that made it pass (and the signer closed them), and it was
  // quiet long enough to be published once for whoever opens it next, nothing is owed
  if (idle) {
    // Match log-idle-page: advancing the fake clock in a single jump
    // can put setup's closing statement inside the measured idle period.
    const app = apps[0]!
    let owedAt = now()
    for (let waited = 0; waited < 20 * 60_000; waited += 1_000) {
      if (app.session.nextVoteDueAt() !== null) owedAt = now()
      else if ((app.status.lastSyncAtMs ?? -Infinity) > owedAt) break
      await advance(1_000)
    }
    for (let waited = 0; waited < 2 * DEFAULT_CHECKPOINT_QUIET_MS; waited += 1_000) await advance(1_000)
    expect(await service.getLatestCheckpoint(genesis.logId, AUTHORITY_DOMAIN)).not.toBeNull()
    expect(app.session.nextVoteDueAt()).toBeNull()
    expect(app.status.lastSyncAtMs).toBeGreaterThan(owedAt)
  }
  // Steady state: count from here
  for (const m of meters) { m.requests.clear(); m.upgrades = 0; m.maxHeld = m.held }
  const from = now()
  for (let minute = 0; minute < MINUTES; minute++) {
    if (!idle) {
      void apps[minute % members]!.write('feed', 'add', `minute ${minute}`)
      for (const app of apps) void app.signals.send('cursor', { minute })
    }
    await advance(60_000)
  }
  const steady = totals(meters, now, from)
  // Every member holds every write
  const settled = async (app: LogApplicationSession) => (await app.query<unknown[]>('feed', null)).length >= writes
  const unsettled = async () => { let n = 0; for (const app of apps) if (!await settled(app)) n += 1; return n }
  for (let waited = 0; await unsettled() > 0 && waited < 900_000; waited += 1_000) await advance(1_000)
  expect(await unsettled()).toBe(0)

  // A member leaves and comes back: its first link rendezvoused through the relay, the rest too or over the mesh
  let rejoin: { firstLinkMs: number } | null = null
  if (members > 1) {
    const last = members - 1
    { const closing = apps[last]!.close(); await advance(100); await closing }
    for (let waited = 0; linksOf(last) > 0 && waited < 120_000; waited += 1_000) await advance(1_000)
    await advance(30_000)
    const t0 = now()
    apps[last] = await open(last, identities[last]!)
    let firstLinkMs = -1
    for (let waited = 0; missing(last) > 0 && waited < 300_000; waited += 250) {
      await advance(250)
      if (firstLinkMs < 0 && linksOf(last) > 0) firstLinkMs = now() - t0
    }
    expect(missing(last)).toBe(0)
    rejoin = { firstLinkMs }
  }
  for (const app of apps) { const closing = app.close(); await advance(100); await closing }
  vi.useRealTimers()
  return { formedAfterMs, rejoin, open: opened, steady }
}

describe('server load of a page log', () => {
  it.each(SIZES)('bounds requests and held connections for %i members', async members => {
    const report = await scenario(members)
    console.log(`SERVER_LOAD ${JSON.stringify(report)}`)
    // One pushed stream per member; no plain call is held open
    expect(report.open.maxHeldConnectionsPerMember).toBe(0)
    expect(report.steady.maxHeldConnectionsPerMember).toBe(0)
    expect(report.steady.maxSocketsPerMember).toBe(1)
    if (members === 1) {
      // Idle: nothing but the held socket
      expect(report.steady.requests).toBe(0)
      expect(report.steady.upgrades).toBe(0)
    } else {
      // The mesh forms within seconds of the members opening, and a returning member links within two seconds
      expect(report.formedAfterMs).toBeLessThanOrEqual(10_000)
      expect(report.rejoin!.firstLinkMs).toBeLessThanOrEqual(2_000)
      // A linked member costs at most one request a minute in pulls of others' facts
      expect(report.steady.backgroundPerMemberMinute).toBeLessThanOrEqual(1)
    }
  }, 3_600_000)
})
