import { AUTHORITY_DOMAIN, createBuiltinRuntime, createLog, createLogIdentity, LogApplicationSession, LogService, MemoryBytesStore, sqliteProvider, type DomainLogGenesis, type LogPrincipalIdentity } from '@chronolog/peer-session'
import { provideQuickJsWasm, seedStandardModules } from '@chronolog/peer-session/kernel'
import { reserveSeat } from '../seat-log.ts'
import { admissionQuery, initializePolicy, reservationView, start, type PolicyName, type ReservationRequest } from './policies.ts'

type PeerFacts = Pick<Awaited<ReturnType<LogApplicationSession['session']['peerEntries']>>, 'entries' | 'keys'>
type ReservationLiveView = ReturnType<typeof reservationView>

interface BootstrapInput {
  readonly genesis: DomainLogGenesis
  readonly schemas: Record<PolicyName, PeerFacts>
  readonly authority: PeerFacts
}

type WorkerMessage =
  | { readonly action: 'identity'; readonly input?: undefined }
  | { readonly action: 'create'; readonly input: LogPrincipalIdentity['id'] }
  | { readonly action: 'bootstrap'; readonly input: BootstrapInput }
  | { readonly action: 'reserve'; readonly input: { readonly name: string; readonly time: number } }
  | { readonly action: 'export'; readonly input?: undefined }
  | { readonly action: 'merge'; readonly input: PeerFacts }
  | { readonly action: 'view'; readonly input: PolicyName }

interface WorkerGlobal {
  onmessage: ((event: MessageEvent<WorkerMessage & { readonly port: MessagePort }>) => Promise<void>) | null
  postMessage(message: unknown): void
}

const workerScope = self as unknown as WorkerGlobal
const identity = createLogIdentity()
let clock = 1_000
const now = () => clock
const host = new LogService({ now })
const wasmModule = await WebAssembly.compile(await (await fetch('quickjs.wasm')).arrayBuffer())
provideQuickJsWasm(async () => wasmModule)
const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ url: 'sqlite-cas.wasm' })] })
const sessions: Partial<Record<PolicyName, LogApplicationSession>> = {}
const views: Partial<Record<PolicyName, ReservationLiveView>> = {}
const arrivals: string[] = []
const policies: readonly PolicyName[] = ['strict', 'waitlist']

function requireSession(policy: PolicyName): LogApplicationSession {
  const session = sessions[policy]
  if (!session) throw new Error(`Session not initialized for policy: ${policy}`)
  return session
}

function requireView(policy: PolicyName): ReservationLiveView {
  const view = views[policy]
  if (!view) throw new Error(`View not initialized for policy: ${policy}`)
  return view
}

async function factsOf(app: LogApplicationSession, domain: string, ids: readonly string[]): Promise<PeerFacts> {
  const { entries, keys } = await app.session.peerEntries(domain, [...ids])
  return { entries, keys }
}

async function ingest(app: LogApplicationSession, domain: string, { entries, keys }: PeerFacts): Promise<void> {
  const { rejected } = await app.session.ingestPeerEntries(domain, entries.map(({ entry }) => entry), { keys })
  if (rejected) throw new Error('Invalid signed facts')
}

async function open(genesis: DomainLogGenesis, policy: PolicyName, authority?: PeerFacts): Promise<LogApplicationSession> {
  const app = await LogApplicationSession.open({
    identity,
    genesis,
    host,
    now,
    store: new MemoryBytesStore(),
    builtins,
    syncIntervalMs: 0,
  })
  sessions[policy] = app
  const imports = await seedStandardModules(app.cas)
  await app.sync()
  if (!authority && policy === 'strict') {
    const sqlModule = imports['chronolog/sql']
    if (!sqlModule) throw new Error('chronolog/sql standard module missing')
    await app.bindTopic({ topic: 'seats', module: sqlModule, imports })
  }
  app.setOnline(false)
  if (authority) await ingest(app, AUTHORITY_DOMAIN, authority)
  return app
}

async function exchange(facts: PeerFacts): Promise<void> {
  for (const app of Object.values(sessions)) {
    if (app) await ingest(app, '/', facts)
  }
  for (const { copy } of facts.entries) {
    if (!arrivals.includes(copy)) arrivals.push(copy)
  }
}

async function handle(message: WorkerMessage): Promise<unknown> {
  switch (message.action) {
    case 'identity':
      return identity.id
    case 'create': {
      const genesis = await createLog(host, {
        creator: identity,
        finality: 'none',
        initialAuthority: [{ relation: 'admit', key: message.input, at: '/' }, { relation: 'power', who: `pid:${message.input}`, may: ['role:writer'], at: '/' }],
      })
      const schemas = {} as Record<PolicyName, PeerFacts>
      for (const policy of policies) {
        const app = await open(genesis, policy)
        const schema = await initializePolicy(app, policy)
        schemas[policy] = await factsOf(app, '/', [schema.id])
        const view = reservationView(app)
        views[policy] = view
        await view.ready()
      }
      const strictSession = requireSession('strict')
      const ids = strictSession.session.peerItems(AUTHORITY_DOMAIN).map(item => item.id)
      clock = start + 10_000_000
      return { genesis, schemas, authority: await factsOf(strictSession, AUTHORITY_DOMAIN, ids) }
    }
    case 'bootstrap': {
      await host.openLog({ genesis: message.input.genesis })
      clock = start + 10_000_000
      for (const policy of policies) {
        const app = await open(message.input.genesis, policy, message.input.authority)
        await ingest(app, '/', message.input.schemas[policy])
        const view = reservationView(app)
        views[policy] = view
        await view.ready()
      }
      return
    }
    case 'reserve': {
      const strictSession = requireSession('strict')
      const op = await reserveSeat(strictSession, message.input.name, start + message.input.time)
      return exchange(await factsOf(strictSession, '/', [op.id]))
    }
    case 'export':
      return factsOf(requireSession('strict'), '/', arrivals)
    case 'merge':
      return exchange(message.input)
    case 'view': {
      const { value: { holder, waitlist, root, requests } } = await requireView(message.input).refresh()
      const history = arrivals
        .map(id => requests.find(event => event.id === id))
        .filter((event): event is ReservationRequest => event !== undefined)
      return { holder, waitlist, history, root, rule: admissionQuery[message.input] }
    }
    default:
      throw new Error('Unknown action')
  }
}

workerScope.onmessage = async ({ data: { port, ...message } }) => {
  try {
    port.postMessage({ result: await handle(message) })
  } catch (error) {
    port.postMessage({ error: String(error) })
  } finally {
    port.close()
  }
}
workerScope.postMessage('ready')
