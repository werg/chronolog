// A device takes a state that others signed rather than read all it missed, and reads the entries under it when there is time
// (`LogSession.checkBases`, docs/FINALITY.md): the state becomes its own word then, and the log's history is here.
import { nameInKey } from '@chronolog/canonical'
import { BYTES_STORE_BATCH_LIMIT, MemoryBytesStore, type BytesStoreEntry } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { afterEach, expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogApplicationSession } from './log-application.js'
import { pad } from './log-session-store.js'
import type { PullAfterResponse } from './log-session-types.js'
import { SIGNED_AHEAD_ENTRIES } from './log-session-wire-limits.js'
import { setAside } from './own-reading.js'
import { tallyPage } from './tally-page.fixture.js'

type Tally = Readonly<Record<string, number>>
type Page = Awaited<ReturnType<typeof tallyPage>>
const tally = (app: LogApplicationSession) => app.query<Tally>('tally', null)
const FAR = SIGNED_AHEAD_ENTRIES + 6

const refused: string[] = []
/** A store that takes a batch no longer than the browser's and the CLI's do. */
class BoundedStore extends MemoryBytesStore {
  private bound(of: string, many: number): void { if (many > BYTES_STORE_BATCH_LIMIT) { refused.push(`${of} ${many} ${new Error().stack!.split('\n').slice(2, 6).join(' ')}`); throw new Error('BYTES_STORE_BATCH_LIMIT') } }
  async getMany(keys: readonly string[]) { this.bound('get', keys.length); return Promise.all(keys.map(key => this.get(key))) }
  override async putMany(entries: readonly BytesStoreEntry[]) { this.bound('put', entries.length); return super.putMany(entries) }
}

/** The service as one device meets it: `pulls` are the entries of the page's domain that it gave, request by request. */
function link(p: Page) {
  const state = { down: false, pulls: [] as number[], most: Number.POSITIVE_INFINITY }
  const at = (url: string) => new Proxy(p.host, { get(target, name) {
    if (name === 'url') return url
    const value = Reflect.get(target, name, target) as unknown
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      const app = name === 'pullAfter' && args[1] === '/'
      if (state.down || (app && state.pulls.length >= state.most)) throw new Error('OFFLINE')
      const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
      if (app) state.pulls.push((answer as PullAfterResponse).entries.length)
      return answer
    }
  } })
  return { state, host: at('https://one.test/log'), other: at('https://two.test/log') }
}

/** A page with four votes that the voter's device has read, and `missed` more since, under a state that the owner signed. */
async function away(sealed: boolean, missed: number, sign = async (p: Page, owner: LogApplicationSession): Promise<unknown> => { p.clock.t++; return owner.publishCheckpoint('/') }, since = 0, store: BoundedStore | NativeBytesStore = new BoundedStore()) {
  const p = await tallyPage(sealed), owner = await p.open(p.owner), { state, host, other } = link(p)
  const mine = await p.open(p.voter, 60_000, store, { host })
  for (let i = 0; i < 4; i++) await mine.write('tally', 'vote', 'before')
  await p.settle(owner, mine)
  await mine.close()
  for (let i = 0; i < missed; i++) { await owner.write('tally', 'vote', 'after'); if (i % 50 === 49) await new Promise(resolve => setTimeout(resolve)) }
  await p.settle(owner)
  p.clock.t++
  await owner.publishCheckpoint(AUTHORITY_DOMAIN)
  await sign(p, owner)
  for (let i = 0; i < since; i++) await owner.write('tally', 'vote', 'since')
  if (since > 0) await owner.sync()
  state.pulls.length = 0
  const open = (checkAfterMs: number, options: Parameters<Page['open']>[3] = {}) => p.open(p.voter, checkAfterMs, store, { host, ...options })
  const rows = async (prefix: string) => (await store.keys()).filter(key => key.startsWith(prefix))
  return { p, owner, store, state, other, open, rows }
}
afterEach(() => { expect(refused.splice(0)).toEqual([]) })
const checked = (app: LogApplicationSession) => vi.waitFor(() => { expect(app.session.entriesUnchecked()).toBe(0) }, { timeout: 20_000, interval: 20 })

for (const sealed of [false, true]) it(`far behind: it goes over from what it had to the signed state in one step, and has the whole history a while later (${sealed ? 'private' : 'public'})`, async () => {
  const { p, state, open, rows } = await away(sealed, FAR)
  state.down = true
  const app = await open(300)
  expect(await tally(app)).toEqual({ before: 4 })
  // Written before the newer state came, and there all the time
  await app.write('tally', 'vote', 'mine')
  const shown: Tally[] = [await tally(app)], looks: Promise<unknown>[] = []
  app.session.onChange(() => { looks.push(tally(app).then(now => { shown.push(now) })) })
  state.down = false
  await app.caughtUp()
  await Promise.all(looks)
  const now = { before: 4, after: FAR, mine: 1 }
  expect(await tally(app)).toEqual(now)
  expect([...new Set(shown.map(s => JSON.stringify(Object.entries(s).sort())))]).toEqual([{ before: 4, mine: 1 }, now].map(s => JSON.stringify(Object.entries(s).sort())))
  // Nothing under the state was read for that
  expect(app.session.entriesUnchecked()).toBeGreaterThanOrEqual(FAR)
  expect(state.pulls.reduce((sum, n) => sum + n, 0)).toBeLessThan(5)
  await checked(app)
  expect([app.status.wrongRoots, app.session.holdsHistory, await tally(app)]).toEqual([[], true, now])
  expect(await rows('gap/')).toEqual([])
  await p.settle(app)
  expect((await app.session.exportHistory({ domain: '/' })).runs.find(run => run.domain === '/')!.entries).toHaveLength(4 + FAR + 1)
  await app.close()
  // Kept: the next opening reads none of it again, and finds nothing to check
  state.pulls.length = 0
  const again = await open(300)
  expect([await tally(again), again.session.entriesUnchecked(), again.session.holdsHistory]).toEqual([now, 0, true])
  expect(state.pulls.reduce((sum, n) => sum + n, 0)).toBe(0)
}, 60_000)

it('far behind, and much came after the state: nobody sees a part of it', async () => {
  const since = 50, { state, open } = await away(false, FAR, undefined, since)
  state.down = true
  const app = await open(60_000), shown = new Set<string>()
  const look = async () => { shown.add(JSON.stringify(Object.fromEntries(Object.entries(await tally(app)).sort()))) }
  await look()
  let over = false
  const looking = (async () => { while (!over) { await look(); await new Promise(resolve => setTimeout(resolve)) } })()
  state.down = false
  await app.caughtUp()
  await look()
  over = true
  await looking
  expect([...shown]).toEqual([{ before: 4 }, { after: FAR, before: 4, since }].map(s => JSON.stringify(s)))
}, 60_000)

it('not far behind: it reads what it missed, and goes on from its own state', async () => {
  const { state, open } = await away(false, 10)
  const app = await open(60_000)
  expect([await tally(app), app.session.entriesUnchecked(), app.session.holdsHistory]).toEqual([{ before: 4, after: 10 }, 0, true])
  expect(state.down).toBe(false)
}, 60_000)

it('the app is closed while the history comes: it goes on from there the next time, and reads nothing twice', async () => {
  const missed = 300, { state, open } = await away(false, missed)
  const app = await open(300)
  const before = state.pulls.length
  state.most = before + 1
  await vi.waitFor(() => { expect(state.pulls).toHaveLength(before + 1) }, { timeout: 20_000 })
  await app.close()
  state.most = Number.POSITIVE_INFINITY
  const again = await open(300)
  expect(await tally(again)).toEqual({ before: 4, after: missed })
  await checked(again)
  expect([again.status.wrongRoots, again.session.holdsHistory]).toEqual([[], true])
  expect(state.pulls.reduce((sum, n) => sum + n, 0)).toBe(missed)
}, 120_000)

it('what was read at another host of the log is no place to go on from at this one', async () => {
  const missed = 300, { state, other, open } = await away(false, missed), app = await open(1_000)
  app.session.useHost(other)
  await app.sync()
  const before = state.pulls.length
  state.most = before + 1
  await vi.waitFor(() => { expect(state.pulls).toHaveLength(before + 1) }, { timeout: 20_000 })
  await app.close()
  state.most = Number.POSITIVE_INFINITY
  state.pulls.length = 0
  const again = await open(300)
  await checked(again)
  expect([again.status.wrongRoots, again.session.holdsHistory, await tally(again)]).toEqual([[], true, { before: 4, after: missed }])
  expect(state.pulls.reduce((sum, n) => sum + n, 0)).toBeGreaterThanOrEqual(missed)
}, 120_000)

it('a false state is named with who signed it, and the device goes back to what the entries say, with its own writes', async () => {
  let root = ''
  const { p, open } = await away(false, FAR, async (page, owner) => { root = await page.publishLie(owner, { after: 1, lie: 99 }) })
  const app = await open(300)
  await app.write('tally', 'vote', 'mine')
  expect(await tally(app)).toEqual({ after: 1, lie: 99, mine: 1 })
  await vi.waitFor(() => { expect(app.status.wrongRoots).toMatchObject([{ domain: '/', stateRoot: root, signedBy: [p.owner.id] }]) }, { timeout: 20_000 })
  await vi.waitFor(async () => { expect(await tally(app)).toEqual({ before: 4, after: FAR, mine: 1 }) }, { timeout: 20_000 })
  await app.close()
  const again = await open(300)
  expect(await tally(again)).toEqual({ before: 4, after: FAR, mine: 1 })
}, 60_000)

it('a device with little room checks the state all the same, and keeps no history for others', async () => {
  const missed = 600, { p, open, rows } = await away(false, missed)
  const app = await open(300, { idlePrefetch: { storageFree: () => Promise.resolve(1_000_000) } })
  await app.write('tally', 'vote', 'mine')
  await checked(app)
  expect([app.status.wrongRoots, app.session.holdsHistory, await tally(app)]).toEqual([[], false, { before: 4, after: missed, mine: 1 }])
  expect((await rows(`le/${p.genesis.logId}/%2F/`)).filter(key => key.includes('/e/')).length).toBeLessThan(300)
  await app.close()
  const again = await open(60_000)
  expect([await tally(again), again.session.entriesUnchecked(), again.session.pendingCount]).toEqual([{ before: 4, after: missed, mine: 1 }, 0, 0])
}, 120_000)

it('where the device is to save data the history waits, and comes once it isn\'t', async () => {
  let saves = true
  const { state, open } = await away(false, FAR)
  const app = await open(50, { idlePrefetch: { saveData: () => saves } }), before = state.pulls.length
  await new Promise(resolve => setTimeout(resolve, 600))
  expect([state.pulls.length, app.session.entriesUnchecked() > 0]).toEqual([before, true])
  saves = false
  await app.sync()
  await checked(app)
  expect(app.session.holdsHistory).toBe(true)
}, 60_000)

it('on the SQLite store, which does nothing else while a prefix is iterated, the history comes all the same', async () => {
  const missed = 300, { open } = await away(false, missed, undefined, 0, await NativeBytesStore.open(':memory:'))
  const app = await open(300)
  await vi.waitFor(() => { expect([app.session.entriesUnchecked(), app.session.holdsHistory]).toEqual([0, true]) }, { timeout: 20_000, interval: 20 })
  expect(await tally(app)).toEqual({ before: 4, after: missed })
}, 60_000)

it('sets aside more rows than the store takes in one batch', async () => {
  const store = await NativeBytesStore.open(':memory:'), rows = 2 * BYTES_STORE_BATCH_LIMIT + 5
  for (let t = 0; t < rows; t++) await store.put(`le/g/${nameInKey('/')}/t${pad(t)}/v/a`, Uint8Array.of(1))
  await setAside(store, 'g', '/', undefined, rows, 7)
  expect(await store.keys('gap/g/le/')).toHaveLength(rows)
  await store.close()
})
