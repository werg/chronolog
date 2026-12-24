/** A page and the hosts that keep it, each at an address of its own, over the real HTTP handler and client. */
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { onTestFinished } from 'vitest'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import type { ContentHost } from './content-host.js'
import type { LogHost } from './log-hosts.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { createLog, createLogIdentity, groupEpoch, LogSession, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'

export const GROUP = 'c5'.repeat(32), LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const KEY = new Uint8Array(32).fill(5)

/** How a host is out: it refuses the connection, or takes it and says nothing. */
export type Out = 'refuses' | 'hangs'

export interface TestHost {
  readonly name: string
  /** What the page's list says of it. */
  readonly listed: Extract<LogHost, { keeps: 'all' }>
  service: ReturnType<typeof openLogServiceHost>
  out: Out | null
  /** Content it has that belongs to no log, from its next start on. */
  content: readonly ContentHost[]
  /** What it says to another host instead of the truth. */
  lies: Partial<LogServiceApi>
  /** Stops it, and starts it again over its store, or over another. */
  restart(store?: MemoryBytesStore): void
  /** What was asked of it, by method. */
  calls: string[]
  /** The same, by address. */
  asked: URL[]
}

/** `patienceMs` of the devices that open the page here. */
export const PATIENCE_MS = 150

/** `copies`: the hosts that go to the others by themselves and keep their copies equal. `rules`: who votes and signs on the page its owner makes. */
export async function pageWithHosts(names: readonly string[] = ['one', 'two'], copies: readonly string[] = [], rules: (owner: LogPrincipalIdentity) => Pick<Parameters<typeof createLog>[1], 'finality' | 'signers'> = () => ({})) {
  const clock = { t: Date.now() }, now = () => clock.t, stores = new Map<string, MemoryBytesStore>()
  const at = (name: string): TestHost => {
    const store = new MemoryBytesStore(), identity = createLogIdentity(), origin = `https://${name}.test`
    stores.set(name, store)
    let held = store
    const start = () => openLogServiceHost({ origins: [origin], identity, store: held, now, content: host.content, ...(copies.includes(name) ? { copies: { reach: url => live(url, host) } } : {}) })
    const host: TestHost = {
      name, listed: { address: `${origin}/log`, keeps: 'all', key: identity.id }, service: undefined as unknown as TestHost['service'], out: null, calls: [], asked: [], lies: {}, content: [],
      restart(other = held) { host.service.copies?.close(); held = other; stores.set(name, held); host.service = start(); handlers.set(origin, { host, serve: createLogServiceHandler(host.service) }) },
    }
    host.service = start()
    onTestFinished(() => host.service.copies?.close())
    return host
  }
  const handlers = new Map<string, { host: TestHost; serve: ReturnType<typeof createLogServiceHandler> }>()
  /** How `from` reaches another host: its calls as everybody's, and its signals as over a socket, which breaks where either of them is out. */
  const live = (url: string, from: TestHost): LogServiceApi => {
    const { host } = handlers.get(new URL(url).origin)!, api = reach(url, from)
    return { ...api, ...host.lies,
      relaySignalFrame: async (...args) => { if (host.out !== null || from.out !== null) throw new Error('SIGNAL_STREAM_UNAVAILABLE'); return host.service.relaySignalFrame(...args) },
      async watchSignals(request, onSignals, signal) {
        const broken = new AbortController(), timer = setInterval(() => { if (host.out !== null || from.out !== null || signal.aborted) broken.abort() }, 10)
        try { await host.service.watchSignals(request, onSignals, broken.signal) } finally { clearInterval(timer) }
      },
    }
  }
  const hosts = names.map(at)
  for (const host of hosts) handlers.set(new URL(host.listed.address).origin, { host, serve: createLogServiceHandler(host.service) })
  const reach = (url: string, from: TestHost | null = null): LogServiceApi => connectLogService(url, { signals: false, timeoutMs: from === null ? 20_000 : 4_000, fetch: async (input, init) => {
    const { host, serve } = handlers.get(new URL(input).origin)!
    host.calls.push(new URL(input).pathname.split('/').at(-1)!)
    host.asked.push(new URL(input))
    if (host.out === 'refuses' || from?.out != null) throw new TypeError('fetch failed')
    if (host.out === 'hangs') return new Promise<Response>((_, no) => init.signal?.addEventListener('abort', () => { no(new Error('aborted')) }))
    return (await serve(new Request(input, init)))!
  } })
  const owner = createLogIdentity(), genesis = await createLog(hosts[0]!.service, {
    creator: owner, createdAtMs: clock.t, ...rules(owner), initialGroups: [groupEpoch(GROUP, KEY)],
    domains: [{ domain: 'open', isDefaultDomain: true, topics: ['a'] }, { domain: 'team', topics: ['b'], privacy: { content: { group: GROUP } } }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host: hosts[0]!.service, genesis, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  setup.setGroupKey(GROUP, KEY)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  for (const [domain, topic] of [['open', 'a'], ['team', 'b']] as const) if (!(await setup.bindTopic({ domain, topic, module, initialState: [] })).ok) throw new Error(`${topic} isn't bound`)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), options: Partial<OpenLogApplicationOptions> = {}): Promise<LogApplicationSession> => {
    const app = await LogApplicationSession.open({ genesis, identity, host: reach(hosts[0]!.listed.address), store, syncIntervalMs: 0, now, hosts: { patienceMs: PATIENCE_MS }, ...options })
    onTestFinished(() => app.close())
    return app
  }
  return { clock, now, hosts, owner, genesis, reach, open, key: KEY, calls: () => { const out = hosts.map(host => host.calls); for (const host of hosts) host.calls = []; return out } }
}
