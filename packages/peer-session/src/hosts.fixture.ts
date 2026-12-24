/** A page and the hosts that keep it, each at an address of its own, over the real HTTP handler and client. */
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { onTestFinished } from 'vitest'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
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
  readonly service: ReturnType<typeof openLogServiceHost>
  out: Out | null
  /** What was asked of it, by method. */
  calls: string[]
}

/** `patienceMs` of the devices that open the page here. */
export const PATIENCE_MS = 150

export async function pageWithHosts(names: readonly string[] = ['one', 'two']) {
  const clock = { t: Date.now() }, now = () => clock.t, stores = new Map<string, MemoryBytesStore>()
  const at = (name: string): TestHost => {
    const store = new MemoryBytesStore(), identity = createLogIdentity(), origin = `https://${name}.test`
    stores.set(name, store)
    return { name, listed: { address: `${origin}/log`, keeps: 'all', key: identity.id }, service: openLogServiceHost({ origins: [origin], identity, store, now }), out: null, calls: [] }
  }
  const hosts = names.map(at), handlers = new Map(hosts.map(host => [new URL(host.listed.address).origin, { host, serve: createLogServiceHandler(host.service) }]))
  const reach = (url: string): LogServiceApi => connectLogService(url, { signals: false, timeoutMs: 20_000, fetch: async (input, init) => {
    const { host, serve } = handlers.get(new URL(input).origin)!
    host.calls.push(new URL(input).pathname.split('/').at(-1)!)
    if (host.out === 'refuses') throw new TypeError('fetch failed')
    if (host.out === 'hangs') return new Promise<Response>((_, no) => init.signal?.addEventListener('abort', () => { no(new Error('aborted')) }))
    return (await serve(new Request(input, init)))!
  } })
  const owner = createLogIdentity(), genesis = await createLog(hosts[0]!.service, {
    creator: owner, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, KEY)],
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
