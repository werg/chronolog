import { describe, expect, it, onTestFinished } from 'vitest'
import { ANYONE, PAGE, SIGNED_IN, placeOfTarget } from '@chronolog/authority'
import type { EntryStatement } from '@chronolog/kernel'
import type { AuthorityAssertion } from './authority-statements.js'
import { createLogIdentity } from './log-session.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'
import { circleOf, rightsFold } from './rights-fold.fixture.js'
import { createSourceReducerHost } from './test-reducer-host.js'
import { admitAs } from './authority-page.fixture.js'

/** Keeps what it is told when it asks for each of its input, and what it hears of the author. Asked itself, it says what it is told in its turn. */
const ASKS = `import { openDb } from 'chronolog:sqlite'
const told = ask => { try { return ask() } catch (error) { return String(error.message).split(':').slice(0, 2).join(':') } }
const one = (ctx, q) => told(() =>
  q.query !== undefined ? ctx.query(q.query, q.ask).said
  : q.sql !== undefined ? JSON.parse(openDb(null).query('SELECT chronolog_topic_query(?, ?)', [q.sql, JSON.stringify(q.ask)]).rows[0][0]).said
  : q.domain !== undefined ? ctx.domain('/').query(q.domain, q.ask).said
  : q.circle !== undefined ? ctx.inCircle(q.circle, q.who)
  : ctx.can(q.can, q.asking))
export default {
  reduce(state, tx, ctx) {
    return { ok: true, state: { said: tx.payload.map(q => one(ctx, q)), agent: tx.agent ?? null, confirmed: tx.confirmed ?? null, account: tx.account ?? null, guest: tx.guest !== undefined } }
  },
  query(state, input, ctx) { return { said: one(ctx, input) } },
}`
const pid = (who: { readonly id: string }): string => `pid:${who.id}`
const grant = (subject: string, role: string, target: string = PAGE): AuthorityAssertion => ({ relation: 'power', who: subject, may: [`role:${role}`], at: placeOfTarget(target) })
const can = (word: string, asking?: { readonly at?: string; readonly who?: string }) => ({ can: word, ...(asking === undefined ? {} : { asking }) })

async function page(options: Partial<Parameters<typeof rightsFold>[0]> = {}) {
  const log = await rightsFold({ source: ASKS, topics: ['crm', 'notes', PAGE], ...options }), device = log.device()
  /** What the program of `topic` is told when `author` writes there. */
  const told = async (author: Parameters<typeof log.write>[0], topic: string, asks: readonly object[], ...notes: EntryStatement[]) => {
    expect(await device.fold(log.write(author, topic, 'ask', asks, notes))).toMatchObject({ status: 'accepted' })
    return device.engine.getTopicState(topic) as { readonly said: readonly unknown[]; readonly agent: true | null; readonly confirmed: true | null; readonly account: string | null; readonly guest: boolean }
  }
  return { ...log, device, told }
}

describe('a right at a place', () => {
  it('is asked where the program runs, or where it says', async () => {
    const { owner, say, told } = await page(), ann = createLogIdentity()
    say(owner, admitAs(ann.publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:crm' }]))
    const asks = [can('bind'), can('bind', { at: 'crm' }), can('bind', { at: 'topic:crm' }), can('bind', { at: '/' }), can('bind', { at: 'notes' })]
    expect((await told(ann, 'crm', asks)).said).toEqual([true, true, true, false, false])
    expect((await told(ann, 'notes', asks)).said).toEqual([false, true, true, false, false])
    // About somebody else at the same places, by the id alone: a key is nobody's id
    expect((await told(owner, 'notes', [can('bind', { who: ann.id }), can('bind', { who: ann.id, at: 'crm' }), can('bind', { who: ann.publicKeyHex, at: 'crm' })])).said).toEqual([false, true, false])
    // One command's word goes with `write`. What the log doesn't know is a mistake, whoever it is asked about
    expect((await told(ann, 'notes', [can('do:post'), can('crm.sales'), can('administrator'), can('crm.sales', { who: 'nobody' })])).said)
      .toEqual([true, 'capability:unknown', 'capability:unknown', 'capability:unknown'])
    say(owner, [{ relation: 'words', at: '/', name: 'seller', may: ['crm.sales'] }])
    expect((await told(ann, 'notes', [can('crm.sales'), can('crm.sales', { who: 'nobody' })])).said).toEqual([false, false])
  }, 60_000)

  it('knows a cut: what was given above doesn\'t reach below it, but for whoever governs the page', async () => {
    const { owner, say, told } = await page(), cem = createLogIdentity()
    say(owner, admitAs(cem.publicKeyHex, 'admin', undefined, [{ role: 'writer', target: 'topic:crm' }]))
    const asks = [can('write'), can('bind'), can('bind', { at: '/' }), can('bind', { at: 'notes' })]
    expect((await told(cem, 'crm', asks)).said).toEqual([true, true, true, true])
    say(owner, [ruleStatement(onlyHere('crm'))])
    expect((await told(cem, 'crm', asks)).said).toEqual([true, false, true, true])
    expect((await told(owner, 'crm', asks)).said).toEqual([true, true, true, true])
  }, 60_000)

  it('is asked at the topic whose query runs, from a program, from SQL and from another domain', async () => {
    const { owner, say, told, device } = await page(), ann = createLogIdentity()
    say(owner, admitAs(ann.publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:crm' }]))
    const ask = can('bind', { who: ann.id })
    expect((await told(ann, 'notes', [ask, { query: 'crm', ask }, { sql: 'crm', ask }, { query: 'crm', ask: can('bind') }])).said).toEqual([false, true, true, false])
    expect((await told(ann, 'crm', [ask, { query: 'notes', ask }, { sql: 'notes', ask }])).said).toEqual([true, false, false])
    expect([await device.ask('notes', { domain: 'crm', ask }), await device.ask('crm', { domain: 'notes', ask }), await device.ask('crm', ask)]).toEqual([{ said: true }, { said: false }, { said: true }])
  }, 60_000)

  it('takes a topic named like the page for a topic', async () => {
    const { owner, say, told } = await page(), ann = createLogIdentity()
    say(owner, admitAs(ann.publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:crm' }]))
    const asks = [can('bind'), can('bind', { at: '/' })]
    expect((await told(ann, PAGE, asks)).said).toEqual([false, false])
    say(owner, [grant(pid(ann), 'admin', `topic:${PAGE}`)])
    expect((await told(ann, PAGE, asks)).said).toEqual([true, false])
  }, 60_000)
})

describe('who writes', () => {
  it('is told beside the rights: an agent, a key that more than a sign-in vouches for, and who is in a circle', async () => {
    const { owner, say, signIn, credential, told } = await page({ topics: ['crm', 'book'] }), [ann, bot, phone, guest] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()], circle = circleOf(ann)
    say(owner, [...admitAs(ann.publicKeyHex, 'writer', 'ben'), ...admitAs(bot.publicKeyHex, 'writer', 'agent:helper'), grant(SIGNED_IN, 'writer', 'topic:book')])
    // Another device of Ben's, of which a sign-in service alone says so
    signIn(phone, 'ben')
    say(ann, [{ relation: 'circle', circle, keepers: [ann.id], members: [bot.id], gone: [] }])
    const asks = [{ circle }, { circle, who: ann.id }, { circle, who: phone.id }, { circle: 'team' }]
    expect(await told(ann, 'crm', asks)).toEqual({ said: [true, true, false, 'capability:circle'], agent: null, confirmed: true, account: 'ben', guest: false })
    expect(await told(bot, 'crm', asks)).toEqual({ said: [true, true, false, 'capability:circle'], agent: true, confirmed: true, account: 'agent:helper', guest: false })
    expect(await told(phone, 'crm', asks)).toEqual({ said: [false, true, false, 'capability:circle'], agent: null, confirmed: null, account: 'ben', guest: false })
    expect(await told(guest, 'book', asks, credential(guest, 'agent:visitor'))).toEqual({ said: [false, true, false, 'capability:circle'], agent: true, confirmed: null, account: 'agent:visitor', guest: true })
  }, 60_000)

  it('gets the same answers and pays the same in a worker, however many are asked about, also before it has joined', async () => {
    const log = await rightsFold({ source: ASKS, topics: ['crm', 'book'], powers: [{ who: ANYONE, may: ['role:writer'], at: 'book' }] }), { owner, say, write } = log
    const people = Array.from({ length: 24 }, () => createLogIdentity()), stranger = createLogIdentity()
    say(owner, people.flatMap((who, i) => admitAs(who.publicKeyHex, i % 2 === 0 ? 'writer' : 'reader')))
    const host = createSourceReducerHost({ maxWorkers: 1 }), there = log.device(host.sandbox({ sqliteDriver: log.sqliteDriver })), here = log.device()
    onTestFinished(() => host.close())
    await expect.poll(() => host.workersReady, { timeout: 30_000 }).toBe(true)
    // The stranger once at the beginning and once at the end, where a worker goes by the list of all
    const everybody = [stranger, ...people, stranger], asks = ['write', 'do:sign'].flatMap(word => everybody.map(({ id }) => can(word, { who: id })))
    for (const [author, at] of [[stranger, 'book'], [people[0]!, 'crm']] as const) {
      // Asked there or elsewhere, by name or as the author
      const entry = write(author, at, 'ask', [...asks, ...everybody.map(({ id }) => can('write', { who: id, at: 'book' })), can('write'), can('write', { at: '/' })])
      const [one, other] = [await there.fold(entry), await here.fold(entry)]
      expect(one).toEqual(other)
      expect(one).toMatchObject({ status: 'accepted' })
      expect(there.engine.getTopicState(at)).toEqual(here.engine.getTopicState(at))
      const mine = author === stranger, atBook = [mine, ...people.map(() => true), mine], atHere = mine ? atBook : [false, ...people.map((_, i) => i % 2 === 0), false]
      expect((here.engine.getTopicState(at) as { said: unknown }).said).toEqual([...atHere, ...atHere, ...atBook, true, !mine])
    }
    expect(host.poolStats()).toMatchObject({ inProcessCalls: 0 })
    expect(host.poolStats().workerCalls).toBeGreaterThanOrEqual(2)
  }, 120_000)
})
