/* global self, WebAssembly, fetch */
import { createApplicationSession, createLogGenesis, openApplicationDevice, MemoryBytesStore } from '@chronolog/peer-session'
import { seatTopics, seatHolder } from '../seat-log.mjs'
import { initializePolicy, requestSeat, admissionQuery } from './policies.mjs'

const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const member = { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true }
const [wasmModule, sqliteWasmModule] = await Promise.all(['quickjs.wasm', 'sqlite-cas.wasm'].map(
  async file => WebAssembly.compile(await (await fetch(file)).arrayBuffer()),
))
const sessions = {}, arrivals = new Map()
const policies = Object.keys(admissionQuery)
async function receive({ id, name, time, facts }) {
  if (arrivals.has(id)) return
  for (const policy of policies) await sessions[policy].mergeFacts(facts)
  arrivals.set(id, { id, name, time })
}
async function handle({ action, input }) {
  switch (action) {
    case 'identity': return member
    case 'genesis': {
      const log = await createLogGenesis({ creator: { ...member, administrator: true }, members: [input], privateLog: false, topics: seatTopics })
      return { genesis: log.genesisBytes, casNodes: log.casNodes }
    }
    case 'open':
      for (const policy of policies) {
        const replica = await openApplicationDevice({ store: new MemoryBytesStore(), create: true,
          managedSigner: device.identity, managedWrapKey: device.wrapKey })
        sessions[policy] = await createApplicationSession({ device: replica, ...input, wasmModule, sqliteWasmModule })
      }
      return
    case 'schema': {
      const facts = {}
      for (const policy of policies) {
        await initializePolicy(sessions[policy], policy)
        facts[policy] = await sessions[policy].exportFacts()
      }
      return facts
    }
    case 'bootstrap':
      for (const policy of policies) await sessions[policy].mergeFacts(input[policy])
      return
    case 'reserve': {
      const op = await requestSeat(sessions.strict, input.name, input.time)
      const facts = await sessions.strict.exportFactsById('public', [op.id])
      await receive({ id: op.id, ...input, facts })
      return
    }
    case 'export': return Promise.all([...arrivals.values()].map(async entry => ({
      ...entry, facts: await sessions.strict.exportFactsById('public', [entry.id]),
    })))
    case 'merge':
      for (const entry of input) await receive(entry)
      return
    case 'view': {
      const session = sessions[input]
      const history = await Promise.all([...arrivals.values()].map(async ({ id, name }) => {
        const op = await session.inspectOperation(id)
        return { id, name, time: String(op.authorTimestampMs), outcome: op.materialized.rejectionCode ?? op.materialized.outcome }
      }))
      const waitlist = await session.query('seats.sql', { sql: 'SELECT name FROM waitlist ORDER BY name', format: 'objects' })
      return { holder: await seatHolder(session), waitlist: waitlist.value.rows.map(row => row.name),
        history, root: session.partitionRoots().public.stateRoot, rule: admissionQuery[input] }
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
