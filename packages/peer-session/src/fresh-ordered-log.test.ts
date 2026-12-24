// How soon the first write of a new ordered log is final: the voters of the authority have to close the admissions before any batch may name an entry by them.
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished } from 'vitest'
import { journalIn } from './committee-network.fixture.js'
import { admitAs } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, sequencerPolicy, type LogPrincipalIdentity } from './index.js'
import { orderingKeyOf } from './ordering-key.fixture.js'

const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...state, tx.payload] } }, query(state) { return state } }'

/** Milliseconds from the first write until it is final. The owner's device closes the authority; `orderer` makes the batches; `writer` writes at once and, with `busy`, goes on without a pause. */
async function first(members: number, busy: boolean): Promise<number> {
  const people = Array.from({ length: members }, () => createLogIdentity()), owner = people[0]!, orderer = people.at(-1)!, writer = people[Math.min(1, members - 1)]!
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKeyOf(orderer).publicKeyHex) }],
    initialAuthority: people.slice(1).flatMap(m => admitAs(m.publicKeyHex, 'writer')),
  })
  const app = async (identity: LogPrincipalIdentity) => {
    const key = orderingKeyOf(identity)
    const a = await LogApplicationSession.open({ genesis, identity, store: new MemoryBytesStore(), checkpoints: { publishEvery: 0 }, cas, sandbox: new QuickJsSandbox(), host, ...(identity === orderer ? { orderingKey: key, signing: await journalIn(new MemoryBytesStore(), key.publicKeyHex, true, genesis.logId) } : {}) })
    onTestFinished(() => a.close())
    return a
  }
  const apps = await Promise.all(people.map(app)), mine = apps[people.indexOf(writer)]!
  expect((await apps[0]!.session.bindTopic({ domain: 'notes', topic: 'list', module: `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`, initialState: [] })).ok).toBe(true)
  void apps[0]!.sync()
  while (!mine.session.topicNames().includes('list')) await new Promise(resolve => setTimeout(resolve, 5))
  const write = async (text: string) => (await mine.session.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text })).factId
  const wroteMs = Date.now(), id = await write('first')
  void mine.sync()
  let last = wroteMs
  while (mine.session.factStatus('notes', id) !== 'final') {
    if (Date.now() - wroteMs > 30_000) throw new Error(`not final after 30 s: ${mine.session.factStatus('notes', id)}`)
    if (busy && Date.now() - last > 150) { last = Date.now(); await write(`at ${last}`); void mine.sync() }
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  return Date.now() - wroteMs
}

it.each([[1, false], [1, true], [3, false], [3, true]] as const)('%i members, writing on without a pause: %s', async (members, busy) => {
  expect(await first(members, busy)).toBeLessThan(2_000)
}, 60_000)
