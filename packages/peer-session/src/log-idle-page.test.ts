/**
 * An idle page costs the log service nothing. Members of a page with the peer mesh on, the default
 * settlement policy and default sync settings, each holding its one pushed stream (`watchSignals`, a
 * hibernating WebSocket in Tendriller, kept only for wake and rendezvous). Once the setup window has
 * closed (the owner's closing statement `slackMs` after the setup facts, and each member's one sync
 * after it), minutes with nothing written or sent bring no request (relay frames and stream
 * upgrades included) and no read or write of the service's store. One write afterwards does reach
 * the service, so the meters count. Simulated time (fake timers).
 */
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LOG_SERVICE_METHODS, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { createMemoryRtcNetwork } from './memory-rtc.js'

const MEMBERS = 3
const IDLE_MINUTES = 10
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

afterEach(() => { vi.useRealTimers() })

const bump = (m: Map<string, number>, k: string) => { m.set(k, (m.get(k) ?? 0) + 1) }

/** A memory store whose every call (reads and writes) is counted by method. */
function countingStore(): { readonly store: MemoryBytesStore; readonly calls: Map<string, number> } {
  const target = new MemoryBytesStore()
  const calls = new Map<string, number>()
  const store = new Proxy(target, {
    get(t, key) {
      const v = Reflect.get(t, key, t) as unknown
      if (typeof v !== 'function' || typeof key !== 'string') return v
      return (...args: unknown[]) => { bump(calls, key); return (v as (...a: unknown[]) => unknown).apply(t, args) }
    },
  })
  return { store, calls }
}

type Watchers = Set<{ logId: string; signerHex: string; push: (signals: readonly RelayedSignal[]) => void }>

/** A member's connection: every call counted (relay frames and stream upgrades too), its pushed stream held open. */
function meteredHost(service: LogService, watchers: Watchers, calls: Map<string, number>, sockets: { open: number }): LogServiceApi {
  const methods: Record<string, unknown> = Object.fromEntries(LOG_SERVICE_METHODS.map(name => [name, (...args: unknown[]) => {
    bump(calls, name)
    return (service[name as keyof LogService] as (...a: unknown[]) => unknown).apply(service, args)
  }]))
  // Frames go up the member's signal stream: counted too (an idle mesh relays none)
  methods.relaySignalFrame = (logId: string, frame: Uint8Array, to: string | null = null) => {
    bump(calls, 'relaySignalFrame')
    return service.relaySignalFrame(logId, frame, to)
  }
  methods.watchSignals = async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
    bump(calls, 'watchSignals')
    const first = await service.authorizeSignalWatch(request)
    sockets.open += 1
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
      sockets.open -= 1
    }
  }
  return methods as unknown as LogServiceApi
}

describe('an idle page', () => {
  it('costs no host request and no store read once the setup window has closed; one write does', async () => {
    const { store, calls: storeCalls } = countingStore()
    const service = new LogService({ identity: createLogIdentity(), store, now: () => Date.now() })
    const identities = Array.from({ length: MEMBERS }, () => createLogIdentity())
    const genesis = await createLog(service, { creator: identities[0]!, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: identities[0]!, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'feed', topic: 'feed', module, initialState: [] })).ok).toBe(true)
    for (let i = 1; i < MEMBERS; i++) await admitPrincipal(service, genesis.logId, { admitter: identities[0]!, principalHex: identities[i]!.publicKeyHex, role: 'writer' })
    // Load the modules a session uses in real time, before the simulated clock starts
    const warm = await LogApplicationSession.open({ genesis, identity: identities[0]!, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await warm.close()

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
    const advance = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms) }
    const network = createMemoryRtcNetwork()
    const watchers: Watchers = new Set()
    service.signalListener = (logId, signal) => {
      for (const w of watchers) if (w.logId === logId && signal.from !== w.signerHex && (signal.to === null || signal.to === w.signerHex)) w.push([signal])
    }
    const hostCalls = new Map<string, number>()
    const sockets = { open: 0 }
    const apps: LogApplicationSession[] = []
    for (let i = 0; i < MEMBERS; i++) {
      const opening = LogApplicationSession.open({
        genesis, identity: identities[i]!, host: meteredHost(service, watchers, hostCalls, sockets), store: new MemoryBytesStore(),
        peers: { createPeerConnection: network.createPeerConnection(String(i)), ice: { iceServers: [{ urls: 'stun:stun.example.test' }] }, retry: { baseMs: 1_000, maxMs: 8_000 }, timeoutMs: 30_000 },
      })
      let app: LogApplicationSession | undefined
      void opening.then(a => { app = a })
      while (app === undefined) await advance(50)
      app.signals.join('cursor')
      apps.push(app)
    }
    // Every pair linked (three members: a full mesh)
    for (let waited = 0; network.links().length < MEMBERS * (MEMBERS - 1) / 2 && waited < 60_000; waited += 250) await advance(250)
    expect(network.links().length).toBe(MEMBERS * (MEMBERS - 1) / 2)

    // The setup window: the owner signs the setup facts' closing statement once their window passed,
    // the service pushes a change notice, each member syncs once. Closed once no signer owes a
    // statement and every member synced after the last moment one was owed.
    hostCalls.clear()
    let owedAt = Date.now()
    let settled = false
    for (let waited = 0; waited < 20 * 60_000; waited += 1_000) {
      if (apps.some(app => app.session.signsAnchors && app.session.nextAnchorDueAt() !== null)) owedAt = Date.now()
      else if (apps.every(app => (app.status.lastSyncAtMs ?? Number.NEGATIVE_INFINITY) > owedAt)) { settled = true; break }
      await advance(1_000)
    }
    expect(settled).toBe(true)
    // The setup window did cost the closing statement (the meter sees it)
    expect(hostCalls.get('putAnchors') ?? 0).toBeGreaterThanOrEqual(1)

    // Idle: nothing written or sent. No request, no store access; each member keeps its one socket
    hostCalls.clear()
    storeCalls.clear()
    await advance(IDLE_MINUTES * 60_000)
    expect(Object.fromEntries(hostCalls)).toEqual({})
    expect(Object.fromEntries(storeCalls)).toEqual({})
    expect(sockets.open).toBe(MEMBERS)

    // One write reaches the service and every member
    void apps[1]!.write('feed', 'add', 'after idle')
    for (let waited = 0; waited < 120_000; waited += 250) {
      let all = true
      for (const app of apps) if (!(await app.query<unknown[]>('feed', null)).includes('after idle')) { all = false; break }
      if (all) break
      await advance(250)
    }
    for (const app of apps) expect(await app.query<unknown[]>('feed', null)).toEqual(['after idle'])
    expect(hostCalls.size).toBeGreaterThan(0)
    expect(storeCalls.size).toBeGreaterThan(0)

    for (const app of apps) { const closing = app.close(); await advance(100); await closing }
  }, 600_000)
})
