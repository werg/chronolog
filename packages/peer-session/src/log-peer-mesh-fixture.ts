/**
 * A page log for peer-mesh tests: a log service in process, `n` member devices on an in-memory
 * WebRTC network (`createMemoryRtcNetwork`), and per-device gates on the service (pause fact pulls,
 * mute relay sends, rewrite what the relay hands a device). The real rendezvous (signed frames
 * through the relay, pushed as a deployed service pushes them), negotiation, lanes and fact
 * protocol run on it.
 */
import type { WholeKey } from './log-keys.js'
import { assertKnownOptions, optionKeys, utf8, type PrincipalId } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, expect } from 'vitest'
import { loadCommitteeEngine } from './native.js'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import { wantedNeighbours } from './log-peer-mesh.js'
import type { SettlementPolicy } from './log-anchors.js'
import { LOG_SERVICE_METHODS, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { createMemoryRtcNetwork } from './memory-rtc.js'
import { serveWorkerWebRtcConnections, type WorkerWebRtcServer } from './worker-transport.js'

export type Identity = ReturnType<typeof createLogIdentity>

/** Service calls that pull facts: a paused device's are refused, so whatever it gets came over links. */
const PULLS = new Set<string>(['pullAfter', 'entriesNamed', 'reconcileUnsequenced', 'boot'])

export interface Gate {
  paused: boolean
  refused: number
  /** Rewrite what the relay hands this device (a forging relay). */
  relay?: (signals: readonly RelayedSignal[]) => readonly RelayedSignal[]
  /** The service is out of reach for this device: every call fails, and its signal stream ends. `but signals`: it answers those and the keys that they are checked with, by which devices find each other. */
  off?: boolean | 'but signals'
  /** So long a call takes to fail while the service is out of reach: one that hangs rather than refuses. */
  failsAfterMs?: number
  /** Fail this device's relay sends (it dropped off the network). */
  muted?: boolean
  /**
   * The device's signal stream is down: open streams end, new ones fail, and frames have nowhere
   * to go (`streams` counts the streams it opened).
   */
  socketDown?: boolean
  streams?: number
  /** Hold each relay send this long before the service takes it (a slow connection). */
  relayDelayMs?: number
  /** What this device sends the service takes so long to get there (a slow line). */
  delayMs?: number
  /** This device's relay sends: frames, their bytes, and the most in flight at once. */
  relayed: { frames: number; bytes: number; inFlight: number; maxInFlight: number }
  /** Every service call this device made, by method, in order (signal streams and relay sends included). */
  requests: string[]
}

/**
 * A host's pushed signal streams (`watchSignals`), as a deployed service serves them over a socket:
 * each signal as its listener may see it (`LogService.signalFor`).
 */
function pushHub(service: LogService) {
  const watchers = new Set<{ logId: string; signerHex: PrincipalId; push: (signals: readonly RelayedSignal[]) => void }>()
  service.signalListener = (logId, signal) => {
    for (const w of watchers) {
      if (w.logId !== logId || signal.from === w.signerHex || (signal.to !== null && signal.to !== w.signerHex)) continue
      void service.signalFor(logId, w.signerHex, signal).then(seen => { if (seen !== null && watchers.has(w)) w.push([seen]) }, () => undefined)
    }
  }
  return watchers
}

const failed = ({ failsAfterMs = 0 }: Gate): Promise<never> => new Promise((_, no) => {
  const fail = () => { no(new Error('OFFLINE')) }
  if (failsAfterMs === 0) fail()
  else setTimeout(fail, failsAfterMs)
})

function gatedHost(service: LogService, watchers: ReturnType<typeof pushHub>, gate: Gate): LogServiceApi {
  const methods: Record<string, unknown> = Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => {
    gate.requests.push(m)
    if (gate.off === true || (gate.off === 'but signals' && !/signal|presence|^keys$/iu.test(m))) return failed(gate)
    if (gate.paused && PULLS.has(m)) {
      gate.refused += 1
      return Promise.reject(new Error('PULL_PAUSED'))
    }
    const call = (): unknown => (service[m] as (...a: unknown[]) => unknown)(...args)
    return (gate.delayMs ?? 0) > 0 ? new Promise(done => setTimeout(done, gate.delayMs)).then(call) : call()
  }]))
  // Frames go on the device's signal stream
  methods.relaySignalFrame = (logId: string, frame: Uint8Array, ...rest: readonly [to?: string | null, keys?: readonly WholeKey[]]) => {
    gate.requests.push('relaySignalFrame')
    if (gate.muted === true || gate.off === true) return failed(gate)
    if (gate.socketDown === true) return Promise.reject(new Error('SIGNAL_STREAM_UNAVAILABLE'))
    const r = gate.relayed
    r.frames += 1
    r.bytes += frame.byteLength
    r.inFlight += 1
    r.maxInFlight = Math.max(r.maxInFlight, r.inFlight)
    const delay = gate.relayDelayMs ?? 0
    return (delay > 0 ? new Promise(resolve => setTimeout(resolve, delay)) : Promise.resolve())
      .then(() => service.relaySignalFrame(logId, frame, ...rest))
      .finally(() => { r.inFlight -= 1 })
  }
  const relayed = (signals: readonly RelayedSignal[]) => gate.relay === undefined ? signals : gate.relay(signals)
  methods.watchSignals = async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
    gate.streams = (gate.streams ?? 0) + 1
    gate.requests.push('watchSignals')
    if (gate.socketDown === true || gate.off === true) throw new Error('SIGNAL_WATCH_UNAVAILABLE')
    const first = await service.authorizeSignalWatch(request)
    onSignals({ ...first, signals: relayed(first.signals) })
    let cursor = first.cursor
    const w = {
      logId: request.logId, signerHex: first.signerHex,
      push: (signals: readonly RelayedSignal[]) => {
        cursor = Math.max(cursor, ...signals.map(x => x.seq))
        // Pushed after the send returns, as over a socket
        setTimeout(() => onSignals({ ring: first.ring, cursor, signals: relayed(signals) }), 0)
      },
    }
    watchers.add(w)
    // Open until the session stops it or the device's stream goes down
    await new Promise<void>(resolve => {
      const done = () => { clearInterval(down); resolve() }
      const down = setInterval(() => { if (gate.socketDown === true || gate.off === true) done() }, 20)
      signal.addEventListener('abort', done, { once: true })
    })
    watchers.delete(w)
  }
  return { ...methods, address: service.address } as unknown as LogServiceApi
}

export const SECRET = 'c3'.repeat(32)
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

export interface Page {
  readonly service: LogService
  readonly identities: readonly Identity[]
  readonly apps: LogApplicationSession[]
  readonly gates: Gate[]
  readonly stores: MemoryBytesStore[]
  readonly network: ReturnType<typeof createMemoryRtcNetwork>
  readonly secretKey: Uint8Array
  /** Times each device's ICE provider was asked (`iceProvider`). */
  readonly iceCalls: readonly number[]
  /** For a device in a Worker (`workers`): the page's end, which holds its connections. */
  readonly served: (WorkerWebRtcServer | undefined)[]
  /** Open device `i` (again); `checkpoints` as `LogApplicationSession.open` takes them. */
  open(i: number, peers?: boolean, checkpoints?: OpenLogApplicationOptions['checkpoints']): Promise<LogApplicationSession>
  /**
   * Another session of device `i` (a second tab or process: the device's key, its own store, gate
   * and connections), named `name` on the network. Closed with the page.
   */
  openSession(i: number, name: string): Promise<LogApplicationSession>
  close(): Promise<void>
}

const opened: Page[] = []
/** Close every page a test opened (call once per test file). */
export function closePagesAfterEach(): void {
  afterEach(async () => {
    for (const page of opened.splice(0)) await page.close()
  })
}

/**
 * A page of `n` devices: the owner (0) and `writers` writers hold the private `secret` domain's key
 * (policy: writers and up); the rest are readers. Every device runs the mesh unless `mesh` is false.
 */
/** `meshPage(n, options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`), as the entry points it opens refuse theirs. */
export interface MeshPageOptions {
  readonly writers?: number
  readonly mesh?: boolean
  readonly presenceTtlMs?: number
  readonly lingerMs?: number
  readonly workers?: readonly number[]
  readonly iceProvider?: boolean
  readonly finality?: (service: LogService, devices: readonly Identity[]) => SettlementPolicy
  /** Those who sign the states others start from, and how many of them it takes; without it the owner alone. */
  readonly roots?: { readonly by: readonly number[]; readonly quorum: number }
  readonly firstQueries?: OpenLogApplicationOptions['firstQueries']
  readonly retry?: { readonly baseMs: number; readonly maxMs: number }
  readonly timeoutMs?: number
  readonly unlinkable?: readonly number[]
  /** Per member, how far its clock is from the others' (ms; a device whose clock is wrong). */
  readonly clockOffsetsMs?: readonly number[]
  /** Nothing of the page is public: only its writers read `feed`, too. */
  readonly closed?: boolean
  /** How far everybody's clock, the service's too, is past the real one: a test moves it on instead of waiting. */
  readonly passed?: { ms: number }
  /** How often sessions look at the service by themselves (default 0: only when told to), as pages do: they then vote and send again on their own. */
  readonly syncIntervalMs?: number
}

const MESH_PAGE_OPTIONS = optionKeys<MeshPageOptions>()(['writers', 'mesh', 'presenceTtlMs', 'lingerMs', 'workers', 'iceProvider', 'finality', 'roots', 'firstQueries', 'retry', 'timeoutMs', 'unlinkable', 'clockOffsetsMs', 'passed', 'closed', 'syncIntervalMs'])

export async function meshPage(n: number, options: MeshPageOptions = {}): Promise<Page> {
  assertKnownOptions(options, MESH_PAGE_OPTIONS, 'meshPage')
  const clock = (offset = 0) => options.passed === undefined && offset === 0 ? {} : { now: () => Date.now() + offset + (options.passed?.ms ?? 0) }
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...clock() })
  const identities = Array.from({ length: n }, () => createLogIdentity())
  const owner = identities[0]!
  const secretKey = generateEpochKey()
  const genesis = await createLog(service, {
    creator: owner,
    ...(options.finality !== undefined ? { finality: options.finality(service, identities) } : {}),
    ...(options.roots !== undefined ? { signers: { roots: { keys: options.roots.by.map(i => identities[i]!.id), quorum: options.roots.quorum } } } : {}),
    domains: [
      { domain: 'feed', ...(options.closed === true ? { privacy: { content: { group: SECRET } } } : {}), isDefaultDomain: true, topics: ['feed'] },
      { domain: 'secret', privacy: { content: { group: SECRET } }, isDefaultDomain: false, topics: ['notes'] },
    ],
    // Only the writers hold the secret group's keys: its inheritance cut limits read, and each writer is granted it
    initialAuthority: [{ relation: 'target_policy', target: `keys:${SECRET}`, inherit: false }],
    initialGroups: [groupEpoch(SECRET, secretKey)],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  setup.setGroupKey(SECRET, secretKey)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  for (const [domain, topic] of [['feed', 'feed'], ['secret', 'notes']] as const) {
    expect((await setup.bindTopic({ domain, topic, module, initialState: [] })).ok).toBe(true)
  }
  const writers = options.writers ?? n - 1
  for (let i = 1; i < n; i++) {
    const writer = i <= writers
    await admitPrincipal(service, genesis.logId, {
      admitter: owner, principalHex: identities[i]!.id, role: writer ? 'writer' : 'reader',
      ...(writer ? { also: [{ role: 'reader', target: `keys:${SECRET}` }] } : {}),
    })
  }
  const network = createMemoryRtcNetwork()
  const watchers = pushHub(service)
  const gates = identities.map((): Gate => ({ paused: false, refused: 0, relayed: { frames: 0, bytes: 0, inFlight: 0, maxInFlight: 0 }, requests: [] }))
  const stores = identities.map(() => new MemoryBytesStore())
  const apps: LogApplicationSession[] = []
  const iceCalls = identities.map(() => 0)
  const served: (WorkerWebRtcServer | undefined)[] = identities.map(() => undefined)
  /** The page's ICE input: a fixed configuration, or (`iceProvider`) one fetched per dial with a fresh TURN credential. */
  const iceFor = (i: number) => options.iceProvider !== true
    ? { iceServers: [{ urls: 'stun:stun.example.test' }] }
    : () => Promise.resolve({ iceServers: [{ urls: 'turn:turn.example.test', username: `device-${i}`, credential: `call-${++iceCalls[i]!}` }], iceTransportPolicy: 'relay' as const })
  const cleanups: (() => Promise<void> | void)[] = []
  const sessions: LogApplicationSession[] = []
  /** How device `i` opens links: natively, or (`workers`) from a Worker through the page that holds the connections. */
  const connector = (i: number) => {
    if (options.workers?.includes(i) !== true) return { createPeerConnection: network.createPeerConnection(String(i)) }
    const channel = new MessageChannel()
    channel.port1.start()
    channel.port2.start()
    // `unlinkable`: a page with no WebRTC (disabled by policy or an extension): every connection it is asked for fails at once
    const createPeerConnection = options.unlinkable?.includes(i) === true
      ? () => { throw Object.assign(new Error('RTCPeerConnection is not defined'), { name: 'ReferenceError' }) }
      : network.createPeerConnection(String(i))
    const server = serveWorkerWebRtcConnections(channel.port2, { createPeerConnection })
    served[i] = server
    cleanups.push(async () => { await server.close(); channel.port1.close(); channel.port2.close() })
    return { endpoint: channel.port1 }
  }
  // Dials retry and time out as a deployed page's do (on the order of seconds): every member runs in
  // this one process, so a rendezvous signal can take seconds under load, and retrying within
  // milliseconds restarts the peer's attempt (LOG_RTC_PEER_RESTARTED) before any can finish
  const clockOf = (i: number) => clock(options.clockOffsetsMs?.[i])
  const page: Page = {
    service, identities, apps, gates, stores, network, secretKey, iceCalls, served,
    async open(i, peers = options.mesh !== false, checkpoints) {
      const app = await LogApplicationSession.open({
        engine: loadCommitteeEngine,
        genesis, identity: identities[i]!, host: gatedHost(service, watchers, gates[i]!), store: stores[i]!, syncIntervalMs: options.syncIntervalMs ?? 0, ...clockOf(i),
        ...(checkpoints !== undefined ? { checkpoints } : {}),
        ...(options.firstQueries !== undefined ? { firstQueries: options.firstQueries } : {}),
        ...(options.presenceTtlMs !== undefined ? { presence: { ttlMs: options.presenceTtlMs } } : {}),
        ...(peers ? { peers: { ...connector(i), ice: iceFor(i), retry: options.retry ?? { baseMs: 1_000, maxMs: 8_000 }, lingerMs: options.lingerMs ?? 500, timeoutMs: options.timeoutMs ?? 30_000 } } : {}),
      })
      if (i <= writers) app.session.setGroupKey(SECRET, secretKey)
      await app.sync()
      apps[i] = app
      return app
    },
    async openSession(i, name) {
      const gate: Gate = { paused: false, refused: 0, relayed: { frames: 0, bytes: 0, inFlight: 0, maxInFlight: 0 }, requests: [] }
      const app = await LogApplicationSession.open({
        engine: loadCommitteeEngine,
        genesis, identity: identities[i]!, host: gatedHost(service, watchers, gate), store: new MemoryBytesStore(), syncIntervalMs: options.syncIntervalMs ?? 0, ...clockOf(i),
        ...(options.presenceTtlMs !== undefined ? { presence: { ttlMs: options.presenceTtlMs } } : {}),
        peers: { createPeerConnection: network.createPeerConnection(name), ice: iceFor(i), retry: options.retry ?? { baseMs: 1_000, maxMs: 8_000 }, lingerMs: options.lingerMs ?? 500, timeoutMs: options.timeoutMs ?? 30_000 },
      })
      if (i <= writers) app.session.setGroupKey(SECRET, secretKey)
      await app.sync()
      sessions.push(app)
      return app
    },
    async close() {
      await Promise.all([...apps, ...sessions.splice(0)].map(app => app?.close().catch(() => undefined)))
      for (const cleanup of cleanups.splice(0)) await cleanup()
    },
  }
  opened.push(page)
  for (let i = 0; i < n; i++) await page.open(i)
  return page
}

/** The network's links as index pairs, and what the ring overlay wants among `members`. */
export function expectedLinks(page: Page, members: readonly number[], max = 8): string[] {
  const keys = members.map(i => page.identities[i]!.id)
  const index = new Map(members.map(i => [page.identities[i]!.id, i]))
  const out = new Set<string>()
  for (const key of keys) {
    for (const peer of wantedNeighbours(key, keys, max)) {
      // As the network names them: owner strings, the lower first
      const [a, b] = [String(index.get(key)!), String(index.get(peer)!)].sort()
      out.add(`${a}|${b}`)
    }
  }
  return [...out].sort()
}

/** The facts of `domain` final at `app`. */
/** The domain's facts the device holds and can pass on (a private domain's only with their ciphertext). */
export const held = (app: LogApplicationSession, domain: string) => new Set(app.session.peerItems(domain).map(i => i.id))
export const query = (app: LogApplicationSession, topic: string) => app.query<unknown[]>(topic, null)

