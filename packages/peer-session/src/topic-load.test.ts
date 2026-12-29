// A device whose page is still in the owner's checkpoint, and a connection that drops when a
// program first reads one of its topics: the write waits, the rest of the page works, and the
// device ends in the state every other one has.
import { TopicPage } from '@chronolog/kernel'
import { ContentAddressedStore, decodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { lawId, signLawClaim } from './laws.js'
import { createSourceReducerHost } from './test-reducer-host.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** Keeps what it is given; a write that names a topic also counts what that topic holds and may query `ctx.lawShown`. */
const NOTES = `
export default {
  reduce(state, tx, ctx) {
    const items = state && state.items ? state.items : [];
    let counted = null;
    if (tx.payload.count) {
      if (tx.payload.careful) { try { counted = ctx.topic(tx.payload.count).items.length; } catch (e) { counted = 'nothing'; } }
      else counted = ctx.topic(tx.payload.count).items.length;
    }
    const law = tx.payload.checkLaw
      ? ctx.lawShown(tx.payload.checkLaw.program, tx.payload.checkLaw.law)
      : undefined;
    return {
      ok: true,
      state: {
        items: [...items, { text: tx.payload.text, counted, ...(law === undefined ? {} : { lawBy: law ? law.by : null }) }],
      },
    };
  },
  query(state) { return state; },
};
`
const SLACK = 1_000, LARGE = 10

async function page(onTestFinished: (done: () => unknown) => void) {
  const service = createLogIdentity(), owner = createLogIdentity(), second = createLogIdentity()
  const clock = { ms: 1_700_000_000_000 }
  const now = () => clock.ms
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, signers: { roots: { keys: [owner.id, second.id], quorum: 'any' } }, finality: notaryPolicy(service.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NOTES), [], 'public')}`
  for (const topic of ['notes', 'large', 'small']) expect((await setup.bindTopic({ topic, module, initialState: { items: [] } })).ok).toBe(true)
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: second.id, role: 'writer' })
  const reducerHost = createSourceReducerHost({ maxWorkers: 1 })
  onTestFinished(() => reducerHost.close())
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({
      genesis, identity, host, store, reducerHost, syncIntervalMs: 200, prefetch: false, checkpoints: { publishEvery: 0 },
      residentTopics: [], topicAffinity: { mode: 'focused', always: ['notes', 'small'] }, now,
    })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.vote()
    clock.ms += SLACK + 5_000
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  return { host, owner, second, open, settle }
}

interface Notes { readonly items: readonly { readonly text: string; readonly counted: number | string | null; readonly lawBy?: string | null }[] }

describe('a topic that is loaded when a program first reads it', () => {
  for (const careful of [false, true]) it(`a write that needs it waits for the connection, the rest of the page goes on, and every device ends alike (${careful ? 'the program catches' : 'the program does not catch'})`, async context => {
    const { host, owner, second, open, settle } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const add = async (app: LogApplicationSession, topic: string, input: Record<string, unknown>) => app.submit({ updates: [{ topic, command: 'add', input }] })
    const texts = async (app: LogApplicationSession, topic: string) => (await app.query<Notes>(topic, null)).items.map(i => i.text.slice(0, 20))
    const root = async (app: LogApplicationSession) => {
      const rows = app.session.getEngine().rows()
      for (const topic of rows.states.keys()) for (const held of [rows.states.raw(topic), rows.results.get(topic)]) if (held instanceof TopicPage) await held.hydrate()
      return stateRootOf({ label: 'public', rows: () => rows })
    }

    const desk = await open(owner)
    // More than comes along with a checkpoint, and no piece of a text like another
    for (let i = 0; i < LARGE; i++) await (await add(desk, 'large', { text: `${i} ${Array.from({ length: 2_500 }, (_, n) => String(i * 10_000 + n).padStart(8)).join('')}` })).materialized()
    await (await add(desk, 'notes', { text: 'first' })).materialized()
    await settle(desk)
    const { base, first } = (await desk.session.exportCheckpoint('/'))!
    await desk.publishCheckpoint('/')
    const lost = new Set<string>(), way = [base.state!.hash]
    while (way.length > 0) {
      const hash = way.pop()!, { nodes } = await host.getContent(desk.logId, [hash])
      lost.add(hash)
      way.push(...decodeCasNode(nodes.find(node => node.hash === hash)!.encoded).links.filter(link => !lost.has(link)))
    }
    for (const node of first) lost.delete(hashCasNode(node))
    expect(lost.size).toBeGreaterThan(0)

    // From here the large topic cannot be fetched
    const fetch = host.getContent.bind(host)
    let down = true, asked = 0
    const spy = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      if (down && hashes.some(hash => lost.has(hash))) { asked++; throw new Error('CONNECTION_LOST') }
      return fetch(logId, hashes, options)
    })
    context.onTestFinished(() => spy.mockRestore())
    const store = new MemoryBytesStore()
    const phone = await open(second, store)
    expect(phone.session.checkpointBaseOf('/')).toBeDefined()

    const write = await add(phone, 'notes', { text: 'second', count: 'large', careful })
    let outcome: string | undefined
    const written = write.materialized().then(o => { outcome = o.outcome })
    await vi.waitFor(() => { expect(phone.session.interruptedFolds.get('/')).toMatchObject({ reason: 'missing-content', missing: [expect.any(String)] }) }, { timeout: 10_000 })
    // What is there can be read and written, and the waiting write is no refusal
    await add(phone, 'small', { text: 'a small one' })
    await vi.waitFor(async () => { expect(await texts(phone, 'small')).toEqual(['a small one']) }, { timeout: 10_000 })
    expect(await texts(phone, 'notes')).toEqual(['first'])
    expect(outcome).toBeUndefined()
    // Both are in, and final from the next votes on. It signs nothing while it lacks what the state rests on
    await phone.sync()
    expect(phone.session.pendingCount).toBe(0)
    await settle(desk)
    await phone.sync()
    expect(await phone.publishCheckpoint('/')).toEqual([])
    expect(asked).toBeGreaterThan(1)

    // Back again: it goes on by itself
    down = false
    await written
    expect(outcome).toBe('accepted')
    expect((await phone.query<Notes>('notes', null)).items).toEqual([{ text: 'first', counted: null }, { text: 'second', counted: LARGE }])
    await settle(desk, phone)
    expect(await root(phone)).toBe(await root(desk))

    // And what it keeps and signs is what the others have
    await phone.close()
    const reopened = await open(second, store)
    expect(await root(reopened)).toBe(await root(desk))
    const [published] = await reopened.publishCheckpoint('/')
    const fresh = await open(owner)
    expect(fresh.session.checkpointBaseOf('/')?.throughMs).toBe(published!.throughMs)
    expect(await root(fresh)).toBe(await root(desk))
  }, 60_000)

  it('answers ctx.lawShown via worker host read alongside a topic not loaded yet', async context => {
    const { owner, second, open, settle } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const add = async (app: LogApplicationSession, topic: string, input: Record<string, unknown>) => app.submit({ updates: [{ topic, command: 'add', input }] })
    const root = async (app: LogApplicationSession) => {
      const rows = app.session.getEngine().rows()
      for (const topic of rows.states.keys()) for (const held of [rows.states.raw(topic), rows.results.get(topic)]) if (held instanceof TopicPage) await held.hydrate()
      return stateRootOf({ label: 'public', rows: () => rows })
    }

    const desk = await open(owner)
    // Enroll owner as checker (L = 0) and show a program under a law
    const prog = '11'.repeat(32), proof = '22'.repeat(32), marks = '33'.repeat(32)
    const law = lawId({ checker: '44'.repeat(32), asks: ['a(', ')'], shell: null, of: 'answer' })
    expect((await desk.session.setLawPolicy({ liars: 0, checkers: [owner.publicKeyHex] })).ok).toBe(true)
    expect((await desk.session.commitLawCheck({ program: prog, law, proof, marks })).ok).toBe(true)
    const claim = signLawClaim(desk.logId, owner, { law, program: prog, proof, marks })
    await desk.session.showLaw({ program: prog, law, by: 'claims', from: proof, marks, claims: [claim] })

    for (let i = 0; i < LARGE; i++) await (await add(desk, 'large', { text: `${i} ${Array.from({ length: 2_500 }, (_, n) => String(i * 10_000 + n).padStart(8)).join('')}` })).materialized()
    await (await add(desk, 'notes', { text: 'before-checkpoint' })).materialized()
    await settle(desk)
    await desk.publishCheckpoint('/')

    // Open a second device from checkpoint where `large` is NOT yet loaded
    const phone = await open(second)
    expect(phone.session.checkpointBaseOf('/')).toBeDefined()

    // Submit a write on the worker that reads BOTH the unloaded `large` topic AND `ctx.lawShown` (for both unshown and shown programs)
    const unseenWrite = await (await add(phone, 'notes', { text: 'unshown', count: 'large', checkLaw: { program: '99'.repeat(32), law } })).materialized()
    expect(unseenWrite.outcome).toBe('accepted')
    const shownWrite = await (await add(phone, 'notes', { text: 'shown', count: 'large', checkLaw: { program: prog, law } })).materialized()
    expect(shownWrite.outcome).toBe('accepted')

    expect((await phone.query<Notes>('notes', null)).items).toEqual([
      { text: 'before-checkpoint', counted: null },
      { text: 'unshown', counted: LARGE, lawBy: null },
      { text: 'shown', counted: LARGE, lawBy: 'claims' },
    ])
    await settle(desk, phone)
    expect(await root(phone)).toBe(await root(desk))
  }, 60_000)
})
