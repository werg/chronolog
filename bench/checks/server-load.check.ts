/**
 * Server cost per page-minute (Track Q, 2026-12-13), ported from Track R's `log-server-load.test.ts`
 * (branch `mailbox-rendezvous`) to main: it runs there unchanged, so this is main's equivalent.
 *
 * A page of `BENCH_LOAD_SIZES` members (default `2,6,12`; add 30 for the large page) with the peer
 * mesh on, the default settlement policy and default sync settings, each member holding one pushed
 * stream (`watchSignals`, a hibernating WebSocket in Tendriller). Simulated time (fake timers):
 *  - setup (reported, not gated): from half a minute after opening until the setup window closed (the
 *    owner's closing vote for the setup facts, `quietMs` after them, and each member's one sync
 *    after it): a one-off cost per page, in requests per member, store reads and writes,
 *  - idle: `BENCH_LOAD_MINUTES` minutes (default 15) with nothing written or sent, from then on,
 *  - active: as many minutes with one write a minute (round robin) and one signal per member a minute.
 * Per phase it records requests, HTTP-wire bytes (sent, received, pushed), held sockets and held
 * plain calls, service store reads and writes, and link frames and bytes, each per member-minute,
 * and Track R's Cloudflare cost model (same prices and assumptions).
 *
 * Gated (`BUDGET.serverLoad`): requests and store reads per member-minute, one socket per member,
 * no held plain call.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '../../packages/canonical/src/index.js'
import { ContentAddressedStore, MemoryBytesStore } from '../../packages/records/src/index.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { wantedNeighbours } from '../../packages/peer-session/src/log-peer-mesh.js'
// Loaded now: the mesh imports it lazily at its first dial, in real time, while the simulated clock runs on
import '../../packages/peer-session/src/log-rtc.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, type LogPrincipalIdentity } from '../../packages/peer-session/src/log-session.js'
import { LogService } from '../../packages/peer-session/src/log-service-runtime.js'
import { CountingBytesStore, meteredHost, meteredRtcNetwork, meterTotals, newMeter, pushHub, resetLinks, resetMeter, type Meter } from './page-harness.js'
import { BUDGET } from './budgets.js'
import { createInProcessSandbox } from '../../packages/materializer/src/reducer-host-local.js'

const SIZES = (process.env.BENCH_LOAD_SIZES ?? '2,6,12').split(',').map(Number)
const MINUTES = Number(process.env.BENCH_LOAD_MINUTES ?? 15)
/** `CHANGE_SYNC_LINKED_MS` of `log-application-change-notices.ts`: a linked member fetches what can wait so late at the latest. */
const LINKED_NEWS_MS = 10 * 60_000
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
/** Calls the page Durable Object serves in Tendriller (the relay); the rest are the Worker and R2. */
const DO_METHODS = new Set(['relaySignalFrame', 'sendSignal'])
/** Calls that may store facts (each such commit has the page DO push a change notice). */
const COMMIT_METHODS = new Set(['submitEntries', 'submitTogether', 'selfAdmit', 'publishCheckpoint', 'storeLockboxes'])

/** Track R's prices (Cloudflare Workers Paid list prices, December 2026, included amounts left out). */
const PRICE = { workerRequest: 0.30 / 1e6, doRequest: 0.15 / 1e6, doGbSecond: 12.50 / 1e6, doMemoryGb: 0.128 }
const ASSUME = { doRequestMs: 5, pushMs: 0.1, reconnectsPerMemberHour: 1 }
const MINUTES_PER_MONTH = 30 * 24 * 60

afterEach(() => { vi.useRealTimers() })

interface Phase {
  readonly members: number
  readonly minutes: number
  readonly requestsPerMemberMinute: number
  readonly wireBytesPerMemberMinute: number
  readonly pushedPerMemberMinute: number
  readonly storeReadsPerMemberMinute: number
  readonly storeWritesPerMemberMinute: number
  readonly linkFramesPerMemberMinute: number
  readonly linkBytesPerMemberMinute: number
  readonly maxSocketsPerMember: number
  readonly maxHeldPerMember: number
  readonly doRequestsPerMinute: number
  readonly commitsPerMinute: number
  readonly usdPerMonth: number
  readonly byMethodPerMinute: Record<string, number>
}

function phase(members: number, minutes: number, meters: readonly Meter[], store: CountingBytesStore, links: { frames: number; bytes: number }): Phase {
  const t = meterTotals(meters)
  const pm = (n: number) => Math.round((n / members / minutes) * 100) / 100
  const perMin = (n: number) => Math.round((n / minutes) * 1000) / 1000
  const sum = (set: Set<string>) => Object.entries(t.byMethod).filter(([k]) => set.has(k)).reduce((n, [, v]) => n + v, 0)
  const doRequests = perMin(sum(DO_METHODS)) + perMin(sum(COMMIT_METHODS)) + members * ASSUME.reconnectsPerMemberHour / 60
  const workerRequests = perMin(t.requests) + members * ASSUME.reconnectsPerMemberHour / 60
  const activeSeconds = (doRequests * ASSUME.doRequestMs + perMin(t.pushed) * ASSUME.pushMs) / 1000
  const usd = (workerRequests * PRICE.workerRequest + doRequests * PRICE.doRequest) * MINUTES_PER_MONTH + activeSeconds * PRICE.doMemoryGb * PRICE.doGbSecond * MINUTES_PER_MONTH
  return {
    members, minutes,
    requestsPerMemberMinute: pm(t.requests),
    wireBytesPerMemberMinute: pm(t.sentBytes + t.receivedBytes + t.pushedBytes),
    pushedPerMemberMinute: pm(t.pushed),
    storeReadsPerMemberMinute: pm(store.reads),
    storeWritesPerMemberMinute: pm(store.writes),
    linkFramesPerMemberMinute: pm(links.frames),
    linkBytesPerMemberMinute: pm(links.bytes),
    maxSocketsPerMember: t.maxSockets,
    maxHeldPerMember: t.maxHeld,
    doRequestsPerMinute: Math.round(doRequests * 1000) / 1000,
    commitsPerMinute: perMin(sum(COMMIT_METHODS)),
    usdPerMonth: Math.round(usd * 10_000) / 10_000,
    byMethodPerMinute: Object.fromEntries(Object.entries(t.byMethod).map(([k, v]) => [k, perMin(v)])),
  }
}

async function scenario(members: number) {
  const store = new CountingBytesStore()
  const service = new LogService({ identity: createLogIdentity(), store, now: () => Date.now() })
  const identities = Array.from({ length: members }, () => createLogIdentity())
  const genesis = await createLog(service, { creator: identities[0]! })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: identities[0]!, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'feed', module, initialState: [] })).ok).toBe(true)
  for (let i = 1; i < members; i++) await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: identities[i]!.publicKeyHex, role: 'writer' })
  // Load the modules a session uses in real time, before the simulated clock starts
  const warm = await LogApplicationSession.open({ genesis, identity: identities[0]!, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await warm.close()

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  const { network, links } = meteredRtcNetwork()
  const watchers = pushHub(service)
  const meters = identities.map(() => newMeter())
  const advance = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms) }
  const open = async (i: number, identity: LogPrincipalIdentity) => {
    const opening = LogApplicationSession.open({
      genesis, identity, host: meteredHost(service, watchers, meters[i]!), store: new MemoryBytesStore(),
      peers: { createPeerConnection: network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, timeoutMs: 30_000 },
    })
    let app: LogApplicationSession | undefined
    void opening.then(a => { app = a })
    while (app === undefined) await advance(50)
    app.signals.join('cursor')
    return app
  }
  const keys = identities.map(i => i.id)
  const wanted = new Set<string>()
  keys.forEach((k, i) => { for (const n of wantedNeighbours(k, keys)) { const j = keys.indexOf(n); wanted.add(i < j ? `${i}|${j}` : `${j}|${i}`) } })
  const missing = () => { const held = new Set(network.links()); return [...wanted].filter(p => !held.has(p)).length }
  /** Members no chain of links reaches from member 0 (0: the mesh is connected). */
  const unreached = () => {
    const adj = new Map<string, string[]>()
    for (const l of network.links()) { const [x, y] = l.split('|') as [string, string]; adj.set(x, [...(adj.get(x) ?? []), y]); adj.set(y, [...(adj.get(y) ?? []), x]) }
    const seen = new Set(['0'])
    const queue = ['0']
    while (queue.length > 0) for (const n of adj.get(queue.shift()!) ?? []) if (!seen.has(n)) { seen.add(n); queue.push(n) }
    return members - seen.size
  }

  const apps: LogApplicationSession[] = []
  for (let i = 0; i < members; i++) apps.push(await open(i, identities[i]!))
  const lastOpened = Date.now()
  // Formed: connected, and every pair the ring overlay wants linked up to nine members. Above nine
  // topic-group links take some slots instead and some wanted pairs never link: connectivity counts,
  // and the loop stops once every member is reached rather than waiting out the five minutes
  const formed = () => unreached() === 0 && (members > 9 || missing() === 0)
  let connectedAfterMs = -1
  for (let waited = 0; !formed() && waited < 300_000; waited += 250) {
    await advance(250)
    if (connectedAfterMs < 0 && unreached() === 0) connectedAfterMs = Date.now() - lastOpened
    if (process.env.BENCH_DEBUG === '1' && waited % 30_000 === 0) console.log(`MESH ${members} t=${waited} links=${network.links().length} missing=${missing()} unreached=${unreached()}`)
  }
  if (connectedAfterMs < 0 && unreached() === 0) connectedAfterMs = Date.now() - lastOpened
  const missingLinks = missing()
  const unreachedMembers = unreached()
  const formedAfterMs = missingLinks === 0 ? Date.now() - lastOpened : -1
  const linkCount = network.links().length
  await advance(30_000)
  const linksAfter30s = network.links().length
  const opened = meterTotals(meters)

  const begin = () => { for (const m of meters) resetMeter(m); store.resetCounts(); resetLinks(links) }
  // The setup window, measured and reported apart (`setup`): the opening settles (first votes,
  // presence), and the owner owes a closing vote `quietMs` after the last fact it holds (the
  // setup facts, any opening facts). It hands that in, the service pushes a change notice and each
  // member syncs once (at once, or deferred up to `LINKED_NEWS_MS` while its links carry
  // news). All of that may be over by now, or some of it. So the window has closed once no voter owes a vote and nobody
  // has asked the service for anything for so long. Capped: a page that never settles goes on to the idle minutes as it is.
  begin()
  const setupFrom = Date.now()
  let busyAt = setupFrom, requests = 0, setupSettled = false
  for (let waited = 0; waited < 3 * LINKED_NEWS_MS && !setupSettled; waited += 1_000) {
    await advance(1_000)
    const now = meterTotals(meters).requests
    if (now !== requests || apps.some(app => app.session.nextVoteDueAt() !== null)) { busyAt = Date.now(); requests = now }
    setupSettled = Date.now() - busyAt > LINKED_NEWS_MS
  }
  const setupTotals = meterTotals(meters)
  const setupReport = {
    ms: Date.now() - setupFrom, settled: setupSettled,
    requestsPerMember: Math.round((setupTotals.requests / members) * 100) / 100,
    storeReads: store.reads, storeWrites: store.writes, linkFrames: links.frames,
    byMethod: setupTotals.byMethod,
  }

  // Idle: a page where nothing changes. It costs no request and no store read (budget 0)
  begin()
  await advance(MINUTES * 60_000)
  const idle = phase(members, MINUTES, meters, store, links)

  begin()
  for (let minute = 0; minute < MINUTES; minute++) {
    void apps[minute % members]!.write('feed', 'add', `minute ${minute}`)
    for (const app of apps) void app.signals.send('cursor', { minute })
    await advance(60_000)
  }
  const active = phase(members, MINUTES, meters, store, links)
  // Every member holds every write
  for (let waited = 0; waited < 300_000; waited += 1_000) {
    let behind = 0
    for (const app of apps) if ((await app.query<unknown[]>('feed', null)).length < MINUTES) behind += 1
    if (behind === 0) break
    await advance(1_000)
  }
  for (const app of apps) expect((await app.query<unknown[]>('feed', null)).length).toBe(MINUTES)
  // One more write: simulated time until every member holds it (over the links, the service as fallback)
  const t0 = Date.now()
  void apps[members - 1]!.write('feed', 'add', 'last')
  let visibleAfterMs = -1
  for (let waited = 0; waited < 120_000; waited += 10) {
    await advance(10)
    let all = true
    for (const app of apps) if (!(await app.query<unknown[]>('feed', null)).includes('last')) { all = false; break }
    if (all) { visibleAfterMs = Date.now() - t0; break }
  }
  for (const app of apps) { const closing = app.close(); await advance(100); await closing }
  vi.useRealTimers()
  return { members, formedAfterMs, connectedAfterMs, missingLinks, unreachedMembers, links: linkCount, linksAfter30s, wantedLinks: wanted.size, visibleAfterMs, openRequests: opened.requests, setup: setupReport, idle, active }
}

describe('server cost per page-minute', () => {
  it.each(SIZES)('%i members: requests, bytes, sockets and store reads per member-minute', async members => {
    const report = await scenario(members)
    console.log(`SERVER_LOAD ${JSON.stringify(report)}`)
    for (const p of [report.idle, report.active]) {
      expect(p.maxSocketsPerMember).toBeLessThanOrEqual(1)
      expect(p.maxHeldPerMember).toBe(0)
    }
    // The mesh connects every member within five simulated minutes; the ring overlay's pairs all link up to nine members
    expect(report.unreachedMembers, `${report.unreachedMembers} members unreached after 300 s`).toBe(0)
    if (members <= 9) expect(report.missingLinks, `${report.missingLinks} wanted links missing after 300 s`).toBe(0)
    // The idle minutes start once the setup window has closed (its cost is `report.setup`)
    expect(report.setup.settled, `setup window still open after ${report.setup.ms} ms`).toBe(true)
    const budget = BUDGET.serverLoad[String(members)]
    if (budget !== undefined) {
      const over: string[] = []
      for (const [name, p] of [['idle', report.idle], ['active', report.active]] as const) {
        for (const [k, max] of Object.entries(budget[name])) {
          const v = (p as unknown as Record<string, number>)[k]!
          if (v > max) over.push(`${name}.${k}=${v} > ${max}`)
        }
      }
      expect(over, `server load at ${members} members over budget (bench/checks/budgets.ts)`).toEqual([])
    }
  }, 3_600_000)
})
