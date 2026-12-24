/** A time limit that a program sets holds on a page where nobody writes any more (docs/FINALITY.md "Deadlines"): the voters close the page past it by themselves. */
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, notaryPolicy, type LogPrincipalIdentity } from './index.js'
import { DEADLINES_EACH, DEADLINES_KEPT, deadlineDates, keepDeadlines, type ToldDeadlines } from './vote-due.js'

const QUIET = 500, INTERVAL = 10_000, DAY = 86_400_000
const OFFER = `export default {
  reduce(state, tx, ctx) {
    const s = state ?? { until: null, by: null }, command = tx.intent, a = tx.payload
    if (command === 'offer') return ctx.before(a.until) ? { ok: true, state: { until: a.until, by: null } } : { ok: false, code: 'OVER' }
    // Forgets to say so
    if (command === 'offerQuietly') return { ok: true, state: { until: a.until, by: null } }
    if (command === 'offerFor') return { ok: true, state: { until: ctx.deadline(tx.authorTimestampMs + a.ms), by: null } }
    if (command === 'offerByHand') return { ok: true, state: { until: a.until, by: null }, deadline: a.until }
    if (!ctx.before(s.until)) return { ok: false, code: 'OVER' }
    return { ok: true, state: { ...s, by: a.who } }
  },
  query(s) { return s },
}`

interface Options { readonly sealed?: boolean; readonly device?: boolean }

async function page({ sealed = false, device = false }: Options = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), guest = createLogIdentity(), group = '7'.repeat(64), key = generateEpochKey()
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, {
    creator: owner, createdAtMs: clock.t, grants: [], finality: notaryPolicy(device ? owner.id : service.info().voterId, { quietMs: QUIET, intervalMs: INTERVAL }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'], ...(sealed ? { privacy: { content: { group } } } : {}) }], ...(sealed ? { initialGroups: [groupEpoch(group, key)] } : {}),
  })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: guest.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(utf8(OFFER), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: null })
  await setup.close()
  clock.t += 100
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    if (sealed) app.session.setGroupKey(group, key)
    await app.sync()
    return app
  }
  /** The service votes whenever it owes something, up to `ms` from now. How often it did. */
  const wait = async (ms: number) => {
    let votes = 0
    for (const end = clock.t + ms; ;) {
      const at = await service.nextVoteAt(genesis.logId)
      if (at === null || at > end) { clock.t = end; return votes }
      clock.t = Math.max(clock.t + 1, at)
      votes += (await service.vote(genesis.logId)).length
    }
  }
  const says = (app: LogApplicationSession) => app.query<{ until: number; by: string | null }>('t', null)
  const settle = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 3; i++) { await wait(QUIET + 100); for (const app of apps) await app.sync() } }
  return { clock, service, genesis, owner, guest, open, wait, says, settle }
}

describe('where the service votes', () => {
  it.each([['a public page', {}], ['a private one, whose entries it can\'t read', { sealed: true }]] as const)('it closes past the deadline when that has passed, though nobody is there: %s', async (_, options) => {
    const p = await page(options), owner = await p.open(p.owner), guest = await p.open(p.guest)
    const until = p.clock.t + 2 * DAY
    await owner.write('t', 'offer', { until })
    await owner.sync(); await p.settle(owner, guest)
    // Nothing to do until then, and then one vote for each domain
    expect(await p.service.nextVoteAt(p.genesis.logId)).toBe(until + QUIET)
    expect(await p.wait(2 * DAY + 60_000)).toBe(2)
    expect(await p.service.nextVoteAt(p.genesis.logId)).toBeNull()
    // Two days after, somebody accepts as if they had been in time
    await p.wait(2 * DAY)
    const late = await guest.write('t', 'accept', { who: 'guest' }, { authorTimeMs: until - 60_000 })
    await guest.sync(); await p.settle(guest, owner)
    expect(await late.inspect()).toMatchObject({ status: 'refused', finalized: true, materialized: { rejectionCode: 'late' } })
    expect([await p.says(owner), await p.says(guest)]).toEqual(Array(2).fill({ until, by: null }))
  }, 60_000)

  it('in time counts, also a moment before the end', async () => {
    const p = await page(), owner = await p.open(p.owner), guest = await p.open(p.guest), until = p.clock.t + DAY
    await owner.write('t', 'offer', { until })
    await owner.sync(); await p.settle(owner, guest)
    p.clock.t = until - 5
    const inTime = await guest.write('t', 'accept', { who: 'guest' })
    await guest.sync(); await p.settle(guest, owner)
    expect(await inTime.inspect()).toMatchObject({ status: 'final', materialized: { outcome: 'accepted' } })
    expect(await p.says(owner)).toEqual({ until, by: 'guest' })
  }, 60_000)

  it('it was away at the deadline: it closes that first, and then takes what is dated before', async () => {
    const p = await page(), owner = await p.open(p.owner), guest = await p.open(p.guest), until = p.clock.t + DAY
    await owner.write('t', 'offer', { until })
    await owner.sync(); await p.settle(owner, guest)
    p.clock.t = until + 2 * DAY
    const late = await guest.write('t', 'accept', { who: 'guest' }, { authorTimeMs: until - 60_000 })
    await guest.sync(); await p.settle(guest, owner)
    expect(await late.inspect()).toMatchObject({ status: 'refused' })
    // What is written now says itself that it is over
    const now = await guest.write('t', 'accept', { who: 'guest' })
    await guest.sync(); await p.settle(guest, owner)
    expect(await now.inspect()).toMatchObject({ materialized: { rejectionCode: 'OVER' } })
    expect(await p.says(owner)).toEqual({ until, by: null })
  }, 60_000)

  it('a deadline that didn\'t reach it goes again with the next sync, and once it has passed whoever has the page open asks for it', async () => {
    const p = await page(), owner = await p.open(p.owner), guest = await p.open(p.guest), ask = p.service.askClosing.bind(p.service), until = p.clock.t + DAY
    p.service.askClosing = () => Promise.reject(new Error('NETWORK'))
    await owner.write('t', 'offer', { until })
    await owner.sync()
    p.service.askClosing = ask
    await owner.sync()
    await expect.poll(async () => { await p.wait(QUIET + 100); return p.service.nextVoteAt(p.genesis.logId) }).toBe(until + QUIET)
    // Never told at all
    p.service.askClosing = () => Promise.resolve()
    await owner.write('t', 'offer', { until: until + DAY })
    await owner.sync(); await p.settle(owner, guest)
    p.service.askClosing = ask
    await p.wait(3 * DAY)
    await guest.sync()
    await expect.poll(async () => { await p.settle(guest); return guest.session.finality('app').finalThroughMs }).toBeGreaterThanOrEqual(until + DAY)
  }, 60_000)

  it('a page without deadlines costs nothing', async () => {
    const p = await page(), owner = await p.open(p.owner), asked: unknown[] = [], ask = p.service.askClosing.bind(p.service)
    p.service.askClosing = (...args) => { asked.push(args); return ask(...args) }
    await owner.write('t', 'offerQuietly', { until: p.clock.t + DAY })
    await owner.sync(); await p.settle(owner)
    expect([asked, await p.service.nextVoteAt(p.genesis.logId), await p.wait(5 * DAY)]).toEqual([[], null, 0])
  }, 60_000)
})

describe('where devices vote', () => {
  it('one that was away closes the deadline first. What it hadn\'t heard of by then is refused, and what it had counts', async () => {
    const p = await page({ device: true }), store = new MemoryBytesStore(), owner = await p.open(p.owner, store), guest = await p.open(p.guest), until = p.clock.t + DAY
    const vote = async (app: LogApplicationSession) => { for (let i = 0; i < 4; i++) { p.clock.t += QUIET + 100; await app.sync(); await app.session.publishVotes(); await app.sync(); await guest.sync() } }
    await owner.write('t', 'offer', { until })
    await vote(owner)
    expect(owner.session.nextVoteDueAt()).toBe(until + QUIET)
    p.clock.t = until + 3 * DAY
    const late = await guest.write('t', 'accept', { who: 'guest' }, { authorTimeMs: until - 60_000 })
    await guest.sync()
    await vote(owner)
    expect(await late.inspect()).toMatchObject({ status: 'refused' })
    // The next one it hears of a moment before the end, and votes on it after that
    const next = p.clock.t + DAY
    await owner.write('t', 'offer', { until: next })
    await vote(owner)
    p.clock.t = next - 200
    const inTime = await guest.write('t', 'accept', { who: 'guest' })
    await guest.sync(); await owner.sync()
    await vote(owner)
    expect(await inTime.inspect()).toMatchObject({ status: 'final', materialized: { outcome: 'accepted' } })
  }, 60_000)
})

describe('what a program says of its deadlines', () => {
  it('a time that nobody named refuses the command that goes by it, and says what is missing', async () => {
    const p = await page(), owner = await p.open(p.owner), until = p.clock.t + DAY
    await owner.write('t', 'offerQuietly', { until })
    const accept = await owner.write('t', 'accept', { who: 'me' })
    expect(await accept.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringContaining('DEADLINE_NOT_SET:t') as string })
    expect(await p.says(owner)).toEqual({ until, by: null })
    // One that has passed needs nobody to name it
    p.clock.t = until + 1
    expect(await (await owner.write('t', 'accept', { who: 'me' })).materialized()).toMatchObject({ rejectionCode: 'OVER' })
  }, 60_000)

  it.each([['offerFor', (now: number) => ({ ms: DAY, until: now })], ['offerByHand', (now: number) => ({ until: now + DAY })], ['offer', (now: number) => ({ until: now + DAY })]] as const)('one worked out, one named in the answer, one from the input: %s', async (command, input) => {
    const p = await page(), owner = await p.open(p.owner)
    await owner.write('t', command, input(p.clock.t))
    expect(await (await owner.write('t', 'accept', { who: 'me' })).materialized()).toMatchObject({ outcome: 'accepted' })
    const { until } = await p.says(owner)
    await owner.sync(); await p.settle(owner)
    expect(await p.service.nextVoteAt(p.genesis.logId)).toBe(until + QUIET)
  }, 60_000)
})

describe('how many a service keeps', () => {
  const told = (n: number, by: string, from: number, every: number, had: ToldDeadlines = { kept: [] }): ToldDeadlines => {
    for (let i = 0; i < n; i += 200) had = keepDeadlines(had, Array.from({ length: Math.min(200, n - i) }, (_, j) => from + (i + j) * every), by)
    return had
  }

  it('a thousand far-off ones of one person share 256 votes among themselves, and nobody else\'s move', () => {
    const other = keepDeadlines({ kept: [] }, [5_000, 7_000_000], 'other'), all = told(1_000, 'one', 1_000_000, 60_000, other)
    expect(all.kept).toHaveLength(DEADLINES_EACH + 2)
    expect(all.kept.filter(k => k[1] === 'other').map(([t]) => t)).toEqual([5_000, 7_000_000])
    expect(all.manyUntilMs).toBeUndefined()
    // None is ever closed before it has passed, and the last one stays
    expect(all.kept.at(-1)![0]).toBe(1_000_000 + 999 * 60_000)
    expect(all.kept.map(([t]) => t)).toEqual([...all.kept.map(([t]) => t)].sort((a, b) => a - b))
  })

  it('a domain with more than it keeps is closed once a minute as long as that lasts', () => {
    let all: ToldDeadlines = { kept: [] }
    for (let i = 0; i < 5; i++) all = told(DEADLINES_EACH, `p${i}`, 10_000_000 + i, 1_000, all)
    expect(all.kept).toHaveLength(DEADLINES_KEPT)
    expect(all.manyUntilMs).toBe(10_000_004 + 255_000)
    const dates = (closed: number, now: number, kept: readonly number[] = []) => deadlineDates(kept, all.manyUntilMs, closed, now).map(({ t }) => t)
    expect(dates(0, 10_050_000)).toEqual([10_020_000, 10_080_000])
    expect(dates(10_020_000, 10_050_000)).toEqual([10_080_000])
    expect(dates(10_020_000, 10_050_000, [10_060_000])).toEqual([10_060_000])
    expect(dates(all.manyUntilMs!, 20_000_000)).toEqual([])
  })

  it('a service that is told a thousand owes one vote at a time, and keeps no more than it may', async () => {
    const p = await page(), owner = await p.open(p.owner), from = p.clock.t + DAY
    for (let i = 0; i < 20; i++) await owner.write('t', 'offer', { until: from + i * 3_600_000 })
    await owner.sync(); await p.settle(owner)
    expect(await p.service.nextVoteAt(p.genesis.logId)).toBe(from + QUIET)
    // Two votes for each, `app` and the authority
    expect(await p.wait(5 * DAY)).toBe(40)
    expect([await p.service.nextVoteAt(p.genesis.logId), owner.session.finality(AUTHORITY_DOMAIN).policy === null]).toEqual([null, false])
  }, 60_000)
})
