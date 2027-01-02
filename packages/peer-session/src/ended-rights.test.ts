/**
 * Rights that end by the clock, on a page where nothing else happens (docs/AUTHORITY_MODEL.md §2.14): who votes closes the page past the end, so whoever
 * insists on an earlier date gets in nowhere, and what was honestly written before waits on its author's device until they may write again.
 */
import { PAGE } from '@chronolog/authority'
import { utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { END_WAIT_MS } from './authority-ends.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { reconcilePeerSessions } from './index.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { votesBy } from './votes.fixture.js'
import { grant } from './authority-page.fixture.js'

const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR, QUIET = 500
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** A page whose owner is there, and Ann, who may write until a day from now. Its service says what is final, or the owner's device. */
async function page({ voter = 'service', strict = false, account = false }: { readonly voter?: 'service' | 'device'; readonly strict?: boolean; readonly account?: boolean } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), ann = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false }), key = voter === 'service' ? host.identity : owner
  const times = { quietMs: QUIET, intervalMs: 1_000 }
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, trustedIssuers: [host.identity.publicKeyHex], finality: voter === 'service' ? notaryPolicy(host.identity.id, times) : committeePolicy([owner.publicKeyHex], 1, times),
  })
  const device = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    open.push(app)
    await app.sync()
    return app
  }
  const desk = await device(owner), said = async (...assertions: AuthorityAssertion[]) => { clock.t += 5; expect(await desk.session.submitAuthority(assertions)).toMatchObject({ ok: true }); await desk.sync() }
  /** Time goes on, whoever votes does so every few minutes if they owe it, and these are there. */
  const pass = async (ms: number, ...there: LogApplicationSession[]) => {
    const until = clock.t + ms, step = Math.max(QUIET, Math.ceil(ms / 40))
    while (clock.t < until) { clock.t = Math.min(until, clock.t + step); await host.vote(); await desk.sync(); for (const app of there) await app.sync() }
  }
  const module = 'cas:sha256-' + await desk.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...s, tx.payload.text] } }, query(s) { return s } }'), [], 'public')
  await desk.bindTopic({ topic: 'notes', module, initialState: [] })
  if (strict) await said(ruleStatement(approvedFirst('every')))
  const end = clock.t + DAY, subject = account ? 'acct:ann' : `pid:${ann.id}`
  /** She may write until then, or always: what she had before gives way to it. */
  const until = (untilMs?: number): AuthorityAssertion => {
    const had = desk.powers({ who: subject })[0]
    return { ...grant(subject, 'writer', PAGE, untilMs), ...(had === undefined ? {} : { instead: had.id }) }
  }
  if (!account) await said({ relation: 'admit', key: ann.id, at: '/' })
  await said(until(end))
  await pass(5_000)
  return {
    clock, host, genesis, desk, ann, end, said, until, device, pass,
    /** Goes on until `t`. */
    to: (t: number, ...there: LogApplicationSession[]) => pass(t - clock.t, ...there),
    closed: (domain = '/') => desk.session.finality(domain).finalThroughMs!,
    votes: () => ['/', AUTHORITY_DOMAIN].map(d => votesBy(desk.session, d, key.publicKeyHex).length),
    texts: async (app = desk) => app.query<string[]>('notes', null),
  }
}
const write = (app: LogApplicationSession, text: string, authorTimeMs?: number) => app.submit({ updates: [{ topic: 'notes', command: 'add', input: { text } }], ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })

describe.each(['service', 'device'] as const)('a quiet page that the %s closes', voter => {
  it('is closed past the ends of an hour with one vote for each domain, and gives none for the time alone', async () => {
    const p = await page({ voter }), before = p.votes(), ben = createLogIdentity()
    // (without an account, or they would write on as everybody does who signs in)
    await p.said({ relation: 'admit', key: ben.id, at: '/' }, grant(`pid:${ben.id}`, 'writer', PAGE, p.end + 20 * MINUTE))
    await p.pass(5_000)
    const quiet = p.votes()
    expect(quiet.every((n, i) => n <= before[i]! + 1)).toBe(true)
    await p.to(p.end + END_WAIT_MS - MINUTE)
    expect(p.votes()).toEqual(quiet)
    await p.to(p.end + END_WAIT_MS + 5 * MINUTE)
    expect(p.votes()).toEqual(quiet.map(n => n + 1))
    for (const domain of ['/', AUTHORITY_DOMAIN]) expect(p.closed(domain), domain).toBeGreaterThanOrEqual(p.end + 20 * MINUTE)
    await p.pass(20 * DAY)
    expect(p.votes()).toEqual(quiet.map(n => n + 1))
  }, 60_000)

  it('is closed at once where every device is approved', async () => {
    const p = await page({ voter, strict: true })
    await p.to(p.end - MINUTE)
    expect(p.closed()).toBeLessThan(p.end - HOUR)
    await p.pass(2 * MINUTE)
    expect(p.closed()).toBeGreaterThanOrEqual(p.end)
  }, 60_000)

  it('gives no vote for an end that was moved before it came', async () => {
    const p = await page({ voter })
    await p.to(p.end - HOUR)
    await p.said(p.until())
    await p.pass(5_000)
    const quiet = p.votes()
    await p.to(p.end + 2 * DAY)
    expect(p.votes()).toEqual(quiet)
  }, 60_000)

  it('takes nothing with an earlier date from a device that insists on one, from the service, over a link or by a vote', async () => {
    const p = await page({ voter }), changed = await p.device(p.ann), reader = await p.device(createLogIdentity())
    const honest = await write(changed, 'in time')
    await changed.sync()
    await p.to(p.end + END_WAIT_MS + MINUTE, reader)
    expect(await honest.materialized()).toMatchObject({ outcome: 'accepted' })
    const late = await write(changed, 'by the date of yesterday', p.end - HOUR)
    for (const to of [p.desk, reader]) await reconcilePeerSessions(changed.session, to.session)
    await changed.sync()
    await p.pass(MINUTE, changed, reader)
    await p.said({ relation: 'words', at: '/', name: 'guest', may: ['read'] })
    await p.pass(MINUTE, changed, reader)
    for (const app of [p.desk, reader, changed]) expect([await p.texts(app), app.session.factStatus('/', late.id) === 'final']).toEqual([['in time'], false])
    expect((await late.inspect()).materialized).toMatchObject({ outcome: 'rejected' })
  }, 60_000)
})

describe('whoever was away when their right ended', () => {
  it('sees what they wrote waiting, before the end and after it, also once the page was opened anew, and it goes in as soon as they may write again', async () => {
    const p = await page(), store = new MemoryBytesStore(), a = await p.device(p.ann, store)
    a.setOnline(false)
    await p.to(p.end - MINUTE)
    const early = await write(a, 'early')
    await p.to(p.end + 5 * HOUR)
    const after = await write(a, 'after')
    a.setOnline(true)
    await a.sync()
    await p.pass(MINUTE, a)
    for (const op of [early, after]) expect(await op.inspect()).toMatchObject({ pending: { reason: 'right-ended' }, materialized: null, finalized: false })
    expect([a.status.pendingOperations, a.status.syncError, await p.texts()]).toEqual([2, null, []])
    await a.close()
    const again = await p.device(p.ann, store)
    await p.pass(MINUTE, again)
    expect([again.status.pendingOperations, await p.texts()]).toEqual([2, []])
    await p.said(p.until(p.clock.t + DAY))
    await p.pass(MINUTE, again)
    expect([again.status.pendingOperations, again.status.syncError, await p.texts(), await p.texts(again)]).toEqual([0, null, ['early', 'after'], ['early', 'after']])
  }, 60_000)

  it('is told that it is refused where somebody took the right from them', async () => {
    const p = await page(), a = await p.device(p.ann)
    a.setOnline(false)
    const early = await write(a, 'early')
    // (she stays a reader)
    await p.said({ relation: 'power', who: `pid:${p.ann.id}`, may: ['role:reader'], at: '/', instead: p.desk.powers({ who: `pid:${p.ann.id}` })[0]!.id })
    await p.pass(HOUR)
    a.setOnline(true)
    await a.sync()
    await p.pass(MINUTE, a)
    expect((await early.inspect()).materialized).toMatchObject({ outcome: 'rejected' })
    expect([(await early.inspect()).pending, await p.texts()]).toEqual([null, []])
  }, 60_000)

  it('has it in by its own date if they are back before anybody closed that', async () => {
    const p = await page(), a = await p.device(p.ann)
    a.setOnline(false)
    await p.to(p.end - MINUTE)
    const early = await write(a, 'early')
    await p.to(p.end + 30 * MINUTE)
    a.setOnline(true)
    await a.sync()
    await p.pass(2 * HOUR, a)
    expect(a.session.factStatus('/', early.id)).toBe('final')
    expect([a.session.revisedWrite(early.id), await p.texts()]).toEqual([undefined, ['early']])
  }, 60_000)

  it('keeps the date of what they wrote where only their sign-in ran out: the same account may still write', async () => {
    const p = await page({ account: true })
    await p.said(p.until())
    const a = await p.device(p.ann)
    await a.join({ accountId: 'acct:ann', attestation: p.host.issueJoinAttestation(p.genesis.logId, { deviceHex: p.ann.publicKeyHex, accountId: 'acct:ann', issuedAtMs: p.clock.t, ttlMs: HOUR }) })
    await p.pass(5_000, a)
    a.setOnline(false)
    await p.pass(30 * MINUTE)
    const op = await write(a, 'on the way')
    await p.pass(5 * DAY)
    a.setOnline(true)
    await a.sync()
    await p.pass(MINUTE, a)
    expect(a.session.factStatus('/', op.id)).toBe('final')
    expect([a.session.revisedWrite(op.id), await p.texts()]).toEqual([undefined, ['on the way']])
  }, 60_000)
})
