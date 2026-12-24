/**
 * Writes made offline, handed to links, sent without an answer and settled again on return
 * (docs/FINALITY.md): over random schedules of two devices, two topics and a page opened anew, no
 * reader ever sees one append twice, and in the end each write is in the log once or its author is
 * told. Compared with a replica that replays the log from its start and never took part.
 */
import { handIn, given } from '../../peer-session/src/entries.fixture.js'
import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  LogApplicationSession, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, notaryPolicy, reconcilePeerSessions,
} from '@chronolog/peer-session'

const SLACK = 1_000
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const TOPICS = ['x', 'y'] as const

type Step =
  | { readonly kind: 'write'; readonly by: 0 | 1; readonly topics: readonly ('x' | 'y')[]; readonly dated: boolean }
  | { readonly kind: 'time'; readonly ms: number; readonly sign: boolean }
  | { readonly kind: 'online'; readonly by: 0 | 1; readonly on: boolean }
  | { readonly kind: 'sync'; readonly by: 0 | 1; readonly answer: 'yes' | 'lost' | 'none' }
  | { readonly kind: 'link' }
  /** A device gives the service all it holds, also what it was given over a link. */
  | { readonly kind: 'deliver'; readonly by: 0 | 1 }
  | { readonly kind: 'reopen'; readonly by: 0 | 1 }

const who = fc.constantFrom<0 | 1>(0, 1)
const step: fc.Arbitrary<Step> = fc.oneof(
  { weight: 5, arbitrary: fc.record({ kind: fc.constant('write' as const), by: who, topics: fc.constantFrom<readonly ('x' | 'y')[]>(['x'], ['x'], ['y'], ['x', 'y']), dated: fc.integer({ min: 0, max: 9 }).map(n => n === 0) }) },
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('time' as const), ms: fc.constantFrom(50, 400, 700, 1_200), sign: fc.boolean() }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('online' as const), by: who, on: fc.boolean() }) },
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('sync' as const), by: who, answer: fc.constantFrom<'yes' | 'lost' | 'none'>('yes', 'yes', 'lost', 'none') }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('link' as const) }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('deliver' as const), by: who }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('reopen' as const), by: who }) },
)

async function run(steps: readonly Step[], intervalMs: number): Promise<void> {
  const clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const people = [createLogIdentity(), createLogIdentity()] as const
  const genesis = await createLog(host, {
    creator: people[0], createdAtMs: clock.t, finality: notaryPolicy(host.info().voterId, { quietMs: SLACK, intervalMs }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: [...TOPICS] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: people[0], principalHex: people[1].id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: people[0], host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  for (const topic of TOPICS) expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: [] })).ok).toBe(true)
  await setup.close()

  let answer: 'yes' | 'lost' | 'none' = 'yes'
  const wire = new Proxy(host, { get(target, key) {
    const value = Reflect.get(target, key) as unknown
    if (typeof value !== 'function') return value
    const call = (value as (...a: unknown[]) => unknown).bind(target)
    if (key !== 'submitEntries') return call
    return async (...args: unknown[]) => {
      if (answer === 'yes') return call(...args)
      if (answer === 'lost') await call(...args)
      throw new Error('NETWORK')
    }
  } })
  const stores = [new MemoryBytesStore(), new MemoryBytesStore()] as const
  const open = (by: 0 | 1) => LogApplicationSession.open({ genesis, identity: people[by], host: wire, store: stores[by], syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  const apps = [await open(0), await open(1)]
  const on = [true, true]
  const sync = async (app: LogApplicationSession) => { await app.sync(); await app.session.writeLateAgain() }
  const written: { readonly text: string; readonly by: 0 | 1; readonly topics: readonly string[]; readonly dated: boolean }[] = []
  const lists = async (app: LogApplicationSession) => Object.fromEntries(await Promise.all(TOPICS.map(async t => [t, await app.query<string[]>(t, null)] as const)))
  const replay = async () => {
    const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none', publishEvery: 0 } })
    try { await app.caughtUp(); return await lists(app) } finally { await app.close() }
  }
  const eachOnce = (seen: Record<string, readonly string[]>, where: string) => {
    for (const [topic, list] of Object.entries(seen)) expect(new Set(list).size, `${where}, ${topic}: ${list.join(' ')}`).toBe(list.length)
  }
  try {
    for (const app of apps) await sync(app)
    for (const s of steps) {
      clock.t += 1
      if (s.kind === 'write') {
        // Dates run ahead of a clock that hardly moves, by one for each write: a date asked for is after them all
        if (s.dated) clock.t += 100
        const text = `w${written.length}`
        await apps[s.by]!.submit({ updates: s.topics.map(topic => ({ topic, command: 'add', input: text })), ...(s.dated ? { authorTimeMs: clock.t } : {}) })
        written.push({ text, by: s.by, topics: s.topics, dated: s.dated })
      } else if (s.kind === 'time') {
        clock.t += s.ms
        if (s.sign) await host.vote(genesis.logId)
      } else if (s.kind === 'online') {
        apps[s.by]!.setOnline(on[s.by] = s.on)
      } else if (s.kind === 'sync') {
        answer = s.answer
        await sync(apps[s.by]!)
        answer = 'yes'
      } else if (s.kind === 'link') {
        await reconcilePeerSessions(apps[0]!.session, apps[1]!.session)
      } else if (s.kind === 'deliver') {
        // A write of its own it keeps back is not among them
        const { session } = apps[s.by]!
        const facts = await given(session, 'app', session.peerItems('app').map(i => i.id))
        for (const entry of facts) await handIn(host, genesis.logId, { domain: 'app', ...entry })
      } else {
        await apps[s.by]!.close()
        apps[s.by] = await open(s.by)
        apps[s.by]!.setOnline(on[s.by]!)
      }
      for (const [i, app] of apps.entries()) eachOnce(await lists(app), `device ${i} after ${s.kind}`)
      eachOnce(await replay(), `the log after ${s.kind}`)
    }
    // All are back, and the signers close every window
    for (const app of apps) app.setOnline(true)
    for (let i = 0; i < 5; i++) {
      for (const app of apps) await sync(app)
      clock.t += SLACK + 2 * intervalMs + 100
      await host.vote(genesis.logId)
    }
    for (const app of apps) { await sync(app); await app.recheckOwnWrites() }
    const last = await replay()
    eachOnce(last, 'the log at the end')
    for (const app of apps) expect(await lists(app)).toEqual(last)
    const told = [new Set((await apps[0]!.refusals()).map(r => r.updates[0]!.input)), new Set((await apps[1]!.refusals()).map(r => r.updates[0]!.input))]
    for (const w of written) for (const topic of w.topics) {
      expect([w.text, topic, last[topic]!.includes(w.text)]).toEqual([w.text, topic, !told[w.by]!.has(w.text)])
    }
    // One device's writes on a topic keep the order they were made in
    for (const topic of TOPICS) for (const by of [0, 1] as const) {
      const mine = written.filter(w => w.by === by && w.topics.includes(topic) && last[topic]!.includes(w.text)).map(w => w.text)
      expect(last[topic]!.filter(t => mine.includes(t))).toEqual(mine)
    }
  } finally {
    for (const app of apps) await app.close()
  }
}

/** The later write is kept back, nobody else writes: whoever votes has nothing to close it past unless they are asked. */
const QUIET_PAGE: Step[] = [
  { kind: 'write', by: 1, topics: ['x'], dated: false }, { kind: 'write', by: 0, topics: ['x'], dated: true }, { kind: 'reopen', by: 1 }, { kind: 'deliver', by: 0 },
  { kind: 'time', ms: 700, sign: false }, { kind: 'time', ms: 400, sign: false }, { kind: 'time', ms: 50, sign: true }, { kind: 'write', by: 1, topics: ['x'], dated: false },
  { kind: 'sync', by: 0, answer: 'yes' }, { kind: 'sync', by: 0, answer: 'yes' },
]

it('no write counts twice, and none is lost unseen, whatever the way back', async () => {
  await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 8, maxLength: 24 }), fc.constantFrom(0, 300), run), { examples: [[QUIET_PAGE, 0]], numRuns: 25, plugins: [fc.interruptAfterTimeLimit(400_000)] })
}, 600_000)
