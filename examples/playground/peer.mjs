/* global self, WebAssembly, fetch */
import {
  AUTHORITY_DOMAIN, computeFactId, createBuiltinRuntime, createLog, createLogIdentity,
  LogApplicationSession, LogService, MemoryBytesStore, sqliteProvider,
  admitAs,
} from '@chronolog/peer-session'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/peer-session/kernel'
import { reserveSeat } from '../seat-log.mjs'
import { admissionQuery, initializePolicy, reservationView, start } from './policies.mjs'

const identity = createLogIdentity()
let clock = 1_000
const now = () => clock
const host = new LogService({ now })
const wasmModule = await WebAssembly.compile(await (await fetch('quickjs.wasm')).arrayBuffer())
const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ url: 'sqlite-cas.wasm' })] })
const sessions = {}, views = {}
const arrivals = []
const policies = Object.keys(admissionQuery)

async function factsOf(app, domain, ids) {
  const { entries, keys } = await app.session.peerEntries(domain, ids)
  return { entries, keys }
}
async function ingest(app, domain, { entries, keys }) {
  const { rejected } = await app.session.ingestPeerEntries(domain, entries.map(({ entry }) => entry), { keys })
  if (rejected) throw new Error('Invalid signed facts')
}

async function open(genesis, policy, authority) {
  const sandbox = new QuickJsSandbox({ wasmModule, builtins })
  const app = await LogApplicationSession.open({
    identity, genesis, host, now, store: new MemoryBytesStore(), sandbox, builtins, syncIntervalMs: 0,
  })
  sessions[policy] = app
  const imports = await seedStandardModules(app.cas)
  await app.sync()
  if (!authority && policy === 'strict') {
    await app.bindTopic({ topic: 'seats', module: imports['chronolog/sql'], imports })
  }
  app.setOnline(false)
  if (authority) await ingest(app, AUTHORITY_DOMAIN, authority)
  return app
}

async function exchange(facts) {
  for (const app of Object.values(sessions)) await ingest(app, 'app', facts)
  for (const { copy } of facts.entries) if (!arrivals.includes(copy)) arrivals.push(copy)
}

/** @param {{ action?: string, input?: any }} message */
async function handle({ action, input }) {
  switch (action) {
    case 'identity': return identity.id
    case 'create': {
      const genesis = await createLog(host, {
        creator: identity, finality: 'none',
        domains: [{ domain: 'app', isDefaultDomain: true, topics: ['seats'] }],
        initialAuthority: admitAs(input, 'writer'),
      })
      const schemas = {}
      for (const policy of policies) {
        const app = await open(genesis, policy)
        const schema = await initializePolicy(app, policy)
        schemas[policy] = await factsOf(app, 'app', [schema.id])
        views[policy] = reservationView(app)
        await views[policy].ready()
      }
      const ids = sessions.strict.session.peerItems(AUTHORITY_DOMAIN).map(item => item.id)
      clock = start + 10_000_000
      return { genesis, schemas, authority: await factsOf(sessions.strict, AUTHORITY_DOMAIN, ids) }
    }
    case 'bootstrap': {
      await host.openLog({ genesis: input.genesis })
      clock = start + 10_000_000
      for (const policy of policies) {
        const app = await open(input.genesis, policy, input.authority)
        await ingest(app, 'app', input.schemas[policy])
        views[policy] = reservationView(app)
        await views[policy].ready()
      }
      return
    }
    case 'reserve': {
      const op = await reserveSeat(sessions.strict, input.name, start + input.time)
      return exchange(await factsOf(sessions.strict, 'app', [op.id]))
    }
    case 'export': return factsOf(sessions.strict, 'app', arrivals)
    case 'merge': return exchange(input)
    case 'view': {
      const { value: { holder, waitlist, root, requests } } = await views[input].refresh()
      const history = arrivals.map(id => requests.find(event => event.id === id))
      return { holder, waitlist, history, root, rule: admissionQuery[input] }
    }
    default: throw new Error('Unknown action')
  }
}
self.onmessage = async ({ data: { port, ...message } }) => {
  try { port.postMessage({ result: await handle(message) }) }
  catch (error) { port.postMessage({ error: String(error) }) }
  finally { port.close() }
}
self.postMessage('ready')
