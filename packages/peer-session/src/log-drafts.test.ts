import { describe, expect, it } from 'vitest'
import type { PrincipalId } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import { LogDrafts, type LogDraftsHost } from './log-drafts.js'
import { connectLogApplication, serveLogApplication, type LogOwnerAccess } from './log-owner.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'

/** Writes that are still open (`log-drafts.ts`): `feed` is public, `notes` is for the writers alone. */
closePagesAfterEach()

const add = (input: unknown, topic = 'feed') => ({ updates: [{ topic, command: 'add', input }] })
const says = async (app: LogApplicationSession) => (await app.drafts.list()).map(d => [d.author, d.updates[0]!.input])
/** Two who see each other, over the relay alone. */
async function two(n = 2, writers = n - 1) {
  const page = await meshPage(n, { mesh: false, writers })
  for (const app of page.apps) app.presence.start()
  for (const app of page.apps) await expect.poll(() => app.presence.online().length, { timeout: 10_000 }).toBe(n - 1)
  return { page, apps: page.apps as unknown as readonly [LogApplicationSession, LogApplicationSession, LogApplicationSession] }
}

describe('drafts', () => {
  it('the others see what is typed before it is written, and it becomes one entry', async () => {
    const { apps: [a, b] } = await two()
    const draft = a.draft(add('h'))
    await expect.poll(() => says(b), { timeout: 5_000, interval: 5 }).toEqual([[a.id, 'h']])
    expect(await draft.amend(add('he'))).toBe(true)
    expect(await draft.amend(add('hello'))).toBe(true)
    await expect.poll(() => says(b), { timeout: 5_000, interval: 5 }).toEqual([[a.id, 'hello']])
    expect(await b.drafts.list()).toMatchObject([{ operationId: draft.operationId, author: a.id, mine: false, outcome: 'accepted' }])
    expect(await b.drafts.query('feed')).toEqual(['hello'])
    expect(await b.drafts.topic('feed')).toEqual(['hello'])
    // It is no part of the log
    expect(await b.query('feed', null)).toEqual([])
    expect(await a.query('feed', null)).toEqual([])
    const op = await draft.end()
    expect(op.operationId).toBe(draft.operationId)
    expect(await draft.amend(add('late'))).toBe(false)
    expect((await op.materialized()).outcome).toBe('accepted')
    await a.sync()
    await b.sync()
    expect(await b.query('feed', null)).toEqual(['hello'])
    expect([await says(a), await says(b)]).toEqual([[], []])
    expect(await b.drafts.query('feed')).toEqual(['hello'])
  }, 60_000)

  it('a tab whose session is in a worker writes and sees them as well', async () => {
    const { apps: [a, b] } = await two()
    const tab = async (app: LogApplicationSession, access: LogOwnerAccess) => {
      const { port1, port2 } = new MessageChannel(), stop = serveLogApplication(app, port1, { access }), client = await connectLogApplication(port2)
      return { client, close: () => { client.close(); stop(); port1.close(); port2.close() } }
    }
    const mine = await tab(a, 'write'), theirs = await tab(b, 'read')
    let changes = 0
    const stop = theirs.client.drafts.onChange(() => { changes += 1 })
    const draft = mine.client.draft(add('h'))
    expect(await draft.amend(add('hello'))).toBe(true)
    await expect.poll(() => theirs.client.drafts.query('feed'), { timeout: 5_000, interval: 5 }).toEqual(['hello'])
    expect(await theirs.client.drafts.topic('feed')).toEqual(['hello'])
    expect(await theirs.client.drafts.list()).toMatchObject([{ operationId: draft.operationId, author: a.id, mine: false, outcome: 'accepted' }])
    expect(changes).toBeGreaterThan(0)
    // It ends where the session is, and the tab hears that this came too late
    const op = (await draft.ended)!
    expect([op.operationId, await draft.amend(add('late')), (await op.materialized()).outcome]).toEqual([draft.operationId, false, 'accepted'])
    expect((await draft.end()).id).toBe(op.id)
    expect(await a.query('feed', null)).toEqual(['hello'])

    const dropped = mine.client.draft(add('no'))
    dropped.drop()
    expect(await dropped.ended).toBeNull()
    await expect(dropped.end()).rejects.toThrow('DRAFT_DROPPED')
    await expect(theirs.client.draft(add('no')).ended).rejects.toThrow('draft.open is not available here')
    await expect(mine.client.draft(add('no', 'nowhere')).ended).rejects.toThrow('nowhere')
    stop()
    mine.close()
    theirs.close()
  }, 60_000)

  it('ends by itself soon after nobody changes it, and at the latest after a while though somebody does', async () => {
    const { apps: [a] } = await two()
    const began = Date.now(), quiet = a.draft(add('left alone'))
    expect(await (await quiet.ended)!.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(Date.now() - began).toBeGreaterThanOrEqual(1_400)
    const from = Date.now(), busy = a.draft(add(0))
    let n = 0
    while (await busy.amend(add(++n))) await new Promise(resolve => setTimeout(resolve, 100))
    const took = Date.now() - from
    expect(took).toBeGreaterThanOrEqual(4_800)
    await (await busy.ended)!.materialized()
    expect(await a.query('feed', null)).toEqual(['left alone', n - 1])
  }, 60_000)

  it('one that means nothing before its end stays open until then, and is dropped with the tab or session that opened it', async () => {
    const { apps: [a, b] } = await two(), { port1, port2 } = new MessageChannel(), stop = serveLogApplication(a, port1, { access: 'write' }), tab = await connectLogApplication(port2)
    const shape = tab.draft({ ...add('half'), untilEnd: true }), other = tab.draft({ ...add('other'), untilEnd: true })
    // Longer than others show one that says nothing, and than any other is open
    await new Promise(resolve => setTimeout(resolve, 9_000))
    expect((await says(b)).map(([, what]) => what).toSorted()).toEqual(['half', 'other'])
    expect(await a.query('feed', null)).toEqual([])
    await shape.amend(add('whole'))
    const op = await shape.end()
    expect((await op.materialized()).outcome).toBe('accepted')
    tab.close()
    stop()
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([])
    a.draft({ ...add('mine'), untilEnd: true }).ended.catch(() => undefined)
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([[a.id, 'mine']])
    await a.close()
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([])
    await expect.poll(() => b.query('feed', null), { timeout: 5_000 }).toEqual(['whole'])
    void other
  }, 60_000)

  it('one that is dropped is gone for everybody and never written', async () => {
    const { apps: [a, b] } = await two()
    const draft = a.draft(add('no'))
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([[a.id, 'no']])
    draft.drop()
    expect(await draft.ended).toBeNull()
    await expect(draft.end()).rejects.toThrow('DRAFT_DROPPED')
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([])
    expect(await says(a)).toEqual([])
    expect(await a.query('feed', null)).toEqual([])
    expect(a.session.pendingCount).toBe(0)
  }, 60_000)

  it('those of several stand together, and one without the right is left out with the reason', async () => {
    const { apps: [a, b, reader] } = await two(3, 1)
    a.draft(add('one'))
    await new Promise(resolve => setTimeout(resolve, 5))
    b.draft(add('two'))
    await new Promise(resolve => setTimeout(resolve, 5))
    reader.draft(add('three')).ended.catch(() => undefined)
    await expect.poll(() => says(a), { timeout: 1_200, interval: 5 }).toHaveLength(3)
    const drafts = await a.drafts.list()
    expect(await a.drafts.query('feed')).toEqual(['one', 'two'])
    expect(drafts.map(d => [d.author, d.outcome])).toEqual([[a.id, 'accepted'], [b.id, 'accepted'], [reader.id, 'rejected']])
    expect(drafts[2]!.code).toEqual(expect.any(String))
    // One that is no entry at all doesn't take the others along
    const entry = (request: string, notes: unknown) => ({ domain: '/', request, atMs: Date.now(), commands: [{ topic: 'feed', command: 'add', input: request }], notes: notes as never, expects: [], content: [], family: false })
    const made = await a.session.withDrafts('/', [{ by: b.id, says: entry('bad', ['nonsense']) }, { by: b.id, says: entry('good', []) }])
    expect(made.refused).toEqual([expect.any(String), null])
    expect(await made.query('feed', null)).toEqual(['good'])
  }, 60_000)

  it('one that expects what is there holds until somebody else writes, and is refused then', async () => {
    const { apps: [a, b] } = await two(), first = await a.submit(add('first'))
    await first.materialized()
    await a.sync()
    await b.sync()
    const draft = a.draft({ ...add('on the first'), expects: [{ topic: 'feed', entry: first.id }] })
    await expect.poll(() => says(b), { timeout: 1_200, interval: 5 }).toHaveLength(1)
    expect(await b.drafts.list()).toMatchObject([{ outcome: 'accepted' }])
    await (await b.submit(add('between'))).materialized()
    expect(await b.drafts.list()).toMatchObject([{ outcome: 'rejected', code: 'ASSUMPTION_FAILED:feed' }])
    await b.sync()
    await a.sync()
    expect((await (await draft.end()).materialized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:feed' })
    expect(await a.query('feed', null)).toEqual(['first', 'between'])
  }, 60_000)

  it('one of a private topic reaches those who read it, and nobody else', async () => {
    const { apps: [a, b, reader] } = await two(3, 1)
    a.draft(add('secret', 'notes'))
    await expect.poll(() => says(b), { timeout: 5_000 }).toEqual([[a.id, 'secret']])
    expect(await b.drafts.query('notes')).toEqual(['secret'])
    a.draft(add('open'))
    await expect.poll(() => says(reader), { timeout: 5_000 }).toEqual([[a.id, 'open']])
  }, 60_000)

  it('who comes later sees what is open', async () => {
    const page = await meshPage(2, { mesh: false }), a = page.apps[0]!
    await page.apps[1]!.close()
    const draft = a.draft(add('early'))
    a.presence.start()
    const b = await page.open(1)
    b.presence.start()
    const more = setInterval(() => { void draft.amend(add('early')) }, 300)
    await expect.poll(() => says(b), { timeout: 4_000 }).toEqual([[a.id, 'early']])
    clearInterval(more)
  }, 60_000)

  it('a session that closes writes what is open in it; one that is cut off leaves it to the next', async () => {
    const page = await meshPage(2, { mesh: false }), [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    a.draft(add('closed'))
    await a.close()
    const again = await page.open(0)
    expect(await again.query('feed', null)).toEqual(['closed'])
    // As the store is when a tab is killed: the draft in it, and nobody who has it open
    const store = page.stores[1]!, prefix = `la/${b.logId}/draft/`, draft = b.draft(add('killed'))
    await expect.poll(async () => (await store.keys(prefix)).length, { timeout: 1_000, interval: 5 }).toBe(1)
    const key = prefix + draft.operationId, left = (await store.get(key))!
    draft.drop()
    await b.close()
    expect(await store.get(key)).toBeNull()
    await store.put(key, left)
    const next = await page.open(1)
    await expect.poll(() => next.query('feed', null), { timeout: 15_000, interval: 200 }).toContain('killed')
    expect(await next.operations.get(draft.operationId)).not.toBeNull()
    await expect.poll(() => store.get(key), { timeout: 2_000 }).toBeNull()
  }, 60_000)

  it('what is no write, or said so that others than its readers hear it, is refused', async () => {
    const { apps: [a] } = await two()
    await expect(a.signals.send('chronolog:drafts', 'x')).rejects.toThrow()
    await expect(a.draft({ updates: [] }).ended).rejects.toThrow('SUBMIT_EMPTY')
    expect(() => a.draft({ ...add('x'), operationId: '' })).toThrow('OPERATION_ID_INVALID')
  }, 60_000)

  it('takes a private one only if it was sealed for its readers, and keeps the newest of each', async () => {
    const heard: Uint8Array[] = [], ends = new AbortController()
    const host = (id: string): LogDraftsHost<null> => ({
      id: id as PrincipalId, store: new MemoryBytesStore(), prefix: 'd/', lifetime: ends.signal, now: () => 1_000,
      says: ({ updates }, request) => ({ domain: 'notes', request, atMs: 1_000, commands: updates.map(u => ({ command: 'add', ...u })), notes: [], expects: [], content: [], family: false }),
      watched: () => true, show: (_domain, message) => { heard.push(message); return Promise.resolve() }, write: () => Promise.resolve(null),
      withDrafts: (_domain, drafts) => Promise.resolve({ refused: drafts.map(() => null), query: () => Promise.resolve(null), topicState: () => null }), domainOf: topic => topic, groupOf: () => 'writers', query: () => Promise.resolve(null), topicState: () => null,
    })
    const from = new LogDrafts(host('a')), to = new LogDrafts(host('b')), a = 'a' as PrincipalId, seen = async () => (await to.list()).map(d => d.updates[0]!.input)
    const draft = from.open({ ...add('x', 'notes'), operationId: 'r' })
    to.receive(a, heard[0], null)
    to.receive(a, heard[0], 'others')
    to.receive(a, new Uint8Array([1, 2, 3]), 'writers')
    to.receive(a, 'text', 'writers')
    expect(await seen()).toEqual([])
    to.receive(a, heard[0], 'writers')
    expect(await seen()).toEqual(['x'])
    await draft.amend(add('xy', 'notes'))
    from.showAgain()
    to.receive(a, heard[1], 'writers')
    to.receive(a, heard[0], 'writers')
    expect(await seen()).toEqual(['xy'])
    // Nobody ends or changes another's
    draft.drop()
    to.receive('c' as PrincipalId, heard[2], 'writers')
    expect(await seen()).toEqual(['xy'])
    to.receive(a, heard[2], 'writers')
    expect(await seen()).toEqual([])
    // What was sent before that comes after it, or after the entry
    to.receive(a, heard[1], 'writers')
    expect(await seen()).toEqual([])
    to.written(a, 'r2', 1_000)
    from.open({ ...add('z', 'notes'), operationId: 'r2' })
    to.receive(a, heard[3], 'writers')
    expect(await seen()).toEqual([])
    ends.abort()
  })
})
