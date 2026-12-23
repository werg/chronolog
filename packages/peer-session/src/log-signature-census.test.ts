/**
 * Signature census of a page log (docs/PQC_AT_SCALE.md): how many ML-DSA-65 signatures are made and
 * checked, by protocol purpose and signal topic, for each page operation, at `CHRONOLOG_CENSUS_SIZES`
 * members (default `2`; the doc's numbers come from `2,6,30`). Every member runs the peer mesh on
 * the in-memory WebRTC network, with the service's pushed stream, as `log-peer-mesh-fixture.ts`.
 *
 * Phases: members open and the mesh forms; the page idles (presence refreshes); one member writes
 * one fact; one member sends one group signal; an anchor interval passes (the owner signs); one
 * member leaves and comes back (a rendezvous); a fresh device of a page with `CHRONOLOG_CENSUS_FACTS`
 * facts (default 40) loads it cold from the service, and reopens from its own store.
 *
 * Counts are process-wide (`perfCounters()`), so they cover every member and the service together:
 * `sign` is exact (each device signs for itself); `verify` is a full ML-DSA verification;
 * `memo` is a verification answered from the process's memo. In one process the memo is shared by
 * every simulated device, so `verify + memo` (`checks`) is what separate devices would each run
 * (less the duplicates each one's own memo answers). `ms` is CPU time in ML-DSA (noble, this
 * process). One `CENSUS` JSON line per size.
 */
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
// Loaded now: the mesh imports it lazily, and that import resolves in real time while the fake clock runs on
import './log-rtc.js'
import { wantedNeighbours } from './log-peer-mesh.js'
import { LOG_SERVICE_METHODS, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, type LogPrincipalIdentity, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { createMemoryRtcNetwork } from './memory-rtc.js'

const SIZES = (process.env.CHRONOLOG_CENSUS_SIZES ?? '2').split(',').map(Number)
const COLD_FACTS = Number(process.env.CHRONOLOG_CENSUS_FACTS ?? 40)
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

type Watchers = Set<{ logId: string; signerId: string; push: (signals: readonly RelayedSignal[]) => void }>
function pushHub(service: LogService): Watchers {
  const watchers: Watchers = new Set()
  service.signalListener = (logId, signal) => {
    for (const w of watchers) if (w.logId === logId && signal.from !== w.signerId && (signal.to === null || signal.to === w.signerId)) w.push([signal])
  }
  return watchers
}
/** The service with its pushed stream, as a deployed host serves it; counts the bytes of relayed frames. */
function host(service: LogService, watchers: Watchers, bytes: { relayed: number }): LogServiceApi {
  const methods: Record<string, unknown> = Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown)(...args)]))
  methods.relaySignalFrame = (logId: string, frame: Uint8Array, to: string | null = null) => {
    bytes.relayed += frame.byteLength
    return service.relaySignalFrame(logId, frame, to)
  }
  methods.watchSignals = async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
    const first = await service.authorizeSignalWatch(request)
    onSignals(first)
    let cursor = first.cursor
    const w = {
      logId: request.logId, signerId: first.signerId,
      push: (signals: readonly RelayedSignal[]) => {
        cursor = Math.max(cursor, ...signals.map(x => x.seq))
        setTimeout(() => onSignals({ ring: first.ring, cursor, signals }), 0)
      },
    }
    watchers.add(w)
    await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
    watchers.delete(w)
  }
  return { ...methods, address: service.address } as unknown as LogServiceApi
}

/** The ML-DSA and signal counters since the last reset, grouped. */
function snapshot(wallMs: number, simMs: number, relayedBytes: number) {
  const c = perfCounters()
  const by = (prefix: string) => Object.fromEntries(Object.entries(c).filter(([k]) => k.startsWith(prefix) && !k.endsWith('.ms')).map(([k, v]) => [k.slice(prefix.length), v]))
  const sign = by('mldsa65.sign:'), verify = by('mldsa65.verify:'), memo = by('mldsa65.memo:')
  const purposes = [...new Set([...Object.keys(sign), ...Object.keys(verify), ...Object.keys(memo)])].sort()
  return {
    wallMs: Math.round(wallMs), simMs,
    sign: c['mldsa65.sign'] ?? 0, verify: c['mldsa65.verify'] ?? 0, memo: c['mldsa65.memo'] ?? 0, keygen: c['mldsa65.keygen'] ?? 0,
    mldsaMs: Math.round((c['mldsa65.sign.ms'] ?? 0) + (c['mldsa65.verify.ms'] ?? 0)),
    signMs: Math.round(c['mldsa65.sign.ms'] ?? 0), verifyMs: Math.round(c['mldsa65.verify.ms'] ?? 0),
    byPurpose: Object.fromEntries(purposes.map(p => [p.replace(/^chronolog\//u, ''), { sign: sign[p] ?? 0, verify: verify[p] ?? 0, memo: memo[p] ?? 0 }])),
    signalsSigned: by('signal.sign:'), signalsChecked: by('signal.verify:'), signalBytes: by('signal.bytes:'),
    relayedFrameBytes: relayedBytes,
  }
}

afterEach(() => { vi.useRealTimers() })

async function census(members: number) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => Date.now() })
  const identities = Array.from({ length: members }, () => createLogIdentity())
  const genesis = await createLog(service, { creator: identities[0]!, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: identities[0]!, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'feed', topic: 'feed', module, initialState: [] })).ok).toBe(true)
  for (let i = 1; i < members; i++) await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: identities[i]!.publicKeyHex, role: 'writer' })
  const warm = await LogApplicationSession.open({ genesis, identity: identities[0]!, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await warm.close()

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  const now = () => Date.now()
  const network = createMemoryRtcNetwork()
  const watchers = pushHub(service)
  const relayed = { relayed: 0 }
  const advance = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms) }
  const open = async (i: number, identity: LogPrincipalIdentity, peers = true, store = new MemoryBytesStore()) => {
    const opening = LogApplicationSession.open({
      genesis, identity, host: host(service, watchers, relayed), store,
      ...(peers ? { peers: { createPeerConnection: network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, timeoutMs: 30_000 } } : {}),
    })
    let app: LogApplicationSession | undefined
    let failed: Error | undefined
    void opening.then(a => { app = a }, (e: unknown) => { failed = e instanceof Error ? e : new Error(String(e)) })
    while (app === undefined) { if (failed !== undefined) throw failed; await advance(50) }
    if (peers) app.signals.join('cursor')
    return app
  }
  const keys = identities.map(id => id.publicKeyHex)
  const wantedPairs = new Set<string>()
  // The memory network keys a pair by its member indices in string order
  keys.forEach((k, i) => { for (const n of wantedNeighbours(k, keys)) { const j = keys.indexOf(n); wantedPairs.add(String(i) < String(j) ? `${i}|${j}` : `${j}|${i}`) } })
  const missing = (i?: number) => { const held = new Set(network.links()); return [...wantedPairs].filter(p => !held.has(p) && (i === undefined || p.split('|').includes(String(i)))).length }
  const phases: Record<string, unknown> = {}
  let wall = 0, sim = 0
  const begin = () => { resetPerfCounters(); relayed.relayed = 0; wall = performance.now(); sim = now() }
  const end = (name: string, extra: Record<string, unknown> = {}) => { phases[name] = { ...snapshot(performance.now() - wall, now() - sim, relayed.relayed), ...extra } }

  // 1. Members open; the mesh forms
  begin()
  const apps: LogApplicationSession[] = []
  for (let i = 0; i < members; i++) apps.push(await open(i, identities[i]!))
  const lastOpened = now()
  for (let waited = 0; missing() > 0 && waited < 300_000; waited += 250) await advance(250)
  end('open', { formedAfterMs: now() - lastOpened, missingPairs: missing(), wantedPairs: wantedPairs.size, links: network.links().length })

  // 2. Idle: a minute of presence refreshes, nothing else
  await advance(5_000)
  begin()
  await advance(60_000)
  end('idleMinute')

  // 3. One write by member 1 (or 0 alone), until every member holds it
  const writer = apps[Math.min(1, members - 1)]!
  const holds = async (n: number) => { let k = 0; for (const app of apps) if ((await app.query<unknown[]>('feed', null)).length >= n) k++; return k }
  begin()
  void writer.write('feed', 'add', 'census')
  for (let waited = 0; await holds(1) < members && waited < 60_000; waited += 100) await advance(100)
  end('write', { heldBy: await holds(1) })

  // 4. One group signal on a topic every member joined
  await advance(1_000)
  begin()
  void apps[0]!.signals.send('cursor', { x: 1 })
  await advance(2_000)
  end('signal')

  // 5. An anchor interval (the default settlement: owners and admins, one statement a minute)
  begin()
  await advance(61_000)
  end('anchorInterval', { finalThroughMs: apps.map(a => a.finality('feed').finalThroughMs ?? null).slice(0, 3) })

  // 6. A member leaves and comes back: its rendezvous
  if (members > 1) {
    const last = members - 1
    { const closing = apps[last]!.close(); await advance(100); await closing }
    await advance(40_000)
    begin()
    const t0 = now()
    apps[last] = await open(last, identities[last]!)
    for (let waited = 0; missing(last) > 0 && waited < 300_000; waited += 250) await advance(250)
    end('rejoin', { allLinksMs: now() - t0, missing: missing(last) })
  }

  // 7. Cold load of a page with COLD_FACTS facts by a fresh device without the mesh, then a reopen of it from its store
  const filler = apps[0]!
  for (let i = 0; i < COLD_FACTS - 1; i++) void filler.write('feed', 'add', `fill ${i}`)
  for (let waited = 0; await holds(COLD_FACTS) < members && waited < 600_000; waited += 1_000) await advance(1_000)
  await advance(61_000)
  const reader = createLogIdentity()
  await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: reader.publicKeyHex, role: 'reader' })
  await advance(5_000)
  const coldStore = new MemoryBytesStore()
  clearMLDSA65Memo()
  begin()
  const cold = await open(members, reader, false, coldStore)
  await cold.sync()
  for (let waited = 0; (await cold.query<unknown[]>('feed', null)).length < COLD_FACTS && waited < 120_000; waited += 250) await advance(250)
  end('coldLoad', { facts: (await cold.query<unknown[]>('feed', null)).length })
  { const closing = cold.close(); await advance(100); await closing }
  clearMLDSA65Memo()
  begin()
  const reopened = await open(members, reader, false, coldStore)
  await advance(1_000)
  end('reopen', { facts: (await reopened.query<unknown[]>('feed', null)).length })
  { const closing = reopened.close(); await advance(100); await closing }

  for (const app of apps) { const closing = app.close(); await advance(100); await closing }
  vi.useRealTimers()
  return { members, coldFacts: COLD_FACTS, phases }
}

describe('signature census of a page log', () => {
  it.each(SIZES)('counts ML-DSA-65 signatures per page operation at %i members', async members => {
    const report = await census(members)
    console.log(`CENSUS ${JSON.stringify(report)}`)
    const p = report.phases as Record<string, ReturnType<typeof snapshot> & Record<string, number>>
    expect(p.open!.missingPairs).toBe(0)
    // A write is one fact signature, whoever relays it
    expect(p.write!.byPurpose['fact/v1']?.sign).toBe(1)
    expect(p.coldLoad!.facts).toBe(COLD_FACTS)
  }, 3_600_000)
})
