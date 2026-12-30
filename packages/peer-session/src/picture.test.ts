import { afterEach, describe, expect, it, vi } from 'vitest'
import { createLiveView, createTopicReader, type LiveViewSnapshot, type PagePictures, type ReactiveSession } from './live-view.js'
import { openPictures, picturesInOrder, pictureView, PICTURE_MAX_BYTES, takePictures, type Picture, type PictureSet } from './picture.js'
import { openMessages } from './log-ux.fixture.js'
import type { LogApplicationSession, LogReadView } from './log-application.js'
import type { PictureStore } from './browser-profile.js'

const ends: (() => Promise<void> | void)[] = []
afterEach(async () => { for (const end of ends.splice(0).reverse()) await end() })

const opened = async (): Promise<LogApplicationSession> => {
  const { session } = await openMessages()
  ends.push(() => session.close())
  return session
}
const memory = (): PictureStore & { readonly rows: Map<string, string> } => {
  const rows = new Map<string, string>()
  return { rows, get: key => Promise.resolve(rows.get(key) ?? null), put: (key, value) => { rows.set(key, value); return Promise.resolve() } }
}
interface Said { readonly events: readonly { readonly payload: { readonly text: string } }[] }
const texts = async (view: LogReadView): Promise<string[]> => (await view.query<Said>('messages', { all: true })).events.map(e => e.payload.text)
const until = async (ok: () => boolean): Promise<void> => { for (let i = 0; i < 200 && !ok(); i++) await new Promise(resolve => setTimeout(resolve, 10)); expect(ok()).toBe(true) }
const programOf = async (session: LogApplicationSession): Promise<string> => {
  const view = await session.readView()
  try { return view.topicSource('messages')!.program! } finally { view.release() }
}
/** A session that is not ready before the test says so. */
const later = (session: LogApplicationSession) => {
  let open: () => void = () => {}
  const gate = new Promise<void>(resolve => { open = resolve })
  return {
    open: () => { open() },
    session: { readView: async () => { await gate; return session.readView() }, onChange: session.onChange.bind(session), onStatus: session.onStatus.bind(session) },
  }
}
const picture = (over: Partial<Picture> = {}): Picture => ({
  format: 'chronolog-picture/v1', logId: 'log', domain: '/', root: 'r1', throughMs: 5, without: [],
  answers: [{ topic: 'messages', program: 'p', input: { all: true }, value: { events: [] }, lastOpId: 'op' }], ...over,
})

describe('a page draws from a picture', () => {
  it('draws this device\'s last state before the log is open, then the live one', async () => {
    const session = await opened(), store = memory()
    await session.write('messages', 'say', { text: 'one' })
    const pictures = (): PagePictures => openPictures({ profileId: 'p1', logId: session.logId, account: 'a', store })
    const before = createLiveView(session, texts, { pictures: pictures() })
    expect((await before.ready()).value).toEqual(['one'])
    await until(() => store.rows.size === 1)
    before.close()

    await session.write('messages', 'say', { text: 'two' })
    const gate = later(session), seen: LiveViewSnapshot<string[]>[] = []
    const live = createLiveView(gate.session, texts, { pictures: pictures() })
    ends.push(() => { live.close() })
    live.subscribe(snapshot => { seen.push(snapshot) })
    await until(() => seen.length === 1)
    expect(seen[0]).toMatchObject({ value: ['one'], stale: true, picture: { by: 'device', expects: [{ topic: 'messages' }] } })
    // What somebody writes from the picture is refused where the topic has moved on since
    const { expects } = seen[0]!.picture!
    const late = await session.submit({ updates: [{ topic: 'messages', input: { command: 'say', arguments: { text: 'late' } } }], expects })
    expect(await late.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:messages' })
    gate.open()
    expect(await live.ready()).not.toHaveProperty('stale')
    expect(seen.map(s => s.value)).toEqual([['one'], ['one', 'two']])
  })

  it('never takes "not in the picture" for "empty", also when the page catches the error', async () => {
    const session = await opened()
    await session.write('messages', 'say', { text: 'one' })
    const set: PictureSet = { by: 'device', pictures: [picture({ logId: session.logId })] }
    const pages: ((view: LogReadView) => unknown)[] = [
      view => view.query('messages', { all: false }),
      view => view.query('messages', { all: false }).catch(() => []),
      view => view.topic('messages') ?? [],
      view => view.topics.includes('messages') ? 1 : 0,
      view => view.can('write'),
      async view => (await view.queryMany([{ topic: 'other' }])).length,
      view => { try { return view.topicSource('other') === null } catch { return true } },
      view => createTopicReader<unknown>({ queries: () => [{ topic: 'other', fallback: [], optional: true }], assemble: (_, values) => values.get('other') }).derive(view),
      view => createTopicReader<unknown>({ queries: () => [{ topic: 'messages', input: 1, fallback: [] }], assemble: (_, values) => values.get('messages') }).derive(view),
    ]
    for (const page of pages) {
      const gate = later(session)
      const live = createLiveView(gate.session, page, { pictures: { ...openPictures({ profileId: 'p1', logId: session.logId, account: 'a', store: memory() }), sets: Promise.resolve([set]) } })
      await new Promise(resolve => setTimeout(resolve, 5))
      expect(live.snapshot).toBeNull()
      live.close(); gate.open()
    }
  })

  it('answers a topic the log does not have as the live view does', async () => {
    const session = await opened(), store = memory()
    const page = createTopicReader<unknown>({ queries: () => [{ topic: 'messages' }, { topic: 'other', optional: true, fallback: 'none' }], assemble: (_, values) => values.get('other') })
    const options = { profileId: 'p1', logId: session.logId, account: 'a', store }
    const before = createLiveView(session, view => page.derive(view), { pictures: openPictures(options) })
    await before.ready(); await until(() => store.rows.size === 1); before.close()
    const gate = later(session)
    const live = createLiveView(gate.session, view => page.derive(view), { pictures: openPictures(options) })
    ends.push(() => { live.close(); gate.open() })
    await until(() => live.snapshot !== null)
    expect(live.snapshot).toMatchObject({ value: 'none', stale: true })
  })

  it('asks the questions of the first drawing again, not what somebody typed later', async () => {
    const session = await opened(), store = memory()
    await session.write('messages', 'say', { text: 'one' })
    let typed: string | null = null
    const live = createLiveView(session, async view => {
      if (typed !== null) await view.query('messages', { search: typed })
      return texts(view)
    }, { pictures: openPictures({ profileId: 'p1', logId: session.logId, account: 'a', store }) })
    ends.push(() => { live.close() })
    await live.ready(); await until(() => store.rows.size === 1)
    typed = 'my secret search'
    store.rows.clear()
    await session.write('messages', 'say', { text: 'two' })
    await live.refresh(); await until(() => store.rows.size === 1)
    const [kept] = [...store.rows.values()]
    expect(kept).toContain('two')
    expect(kept).not.toContain('secret')
  })

  it('keeps no picture of a view that asks what a picture cannot answer', async () => {
    const session = await opened(), store = memory()
    const live = createLiveView(session, async view => [await texts(view), view.can('write')], { pictures: openPictures({ profileId: 'p1', logId: session.logId, account: 'a', store }) })
    ends.push(() => { live.close() })
    await live.ready()
    await new Promise(resolve => setTimeout(resolve, 700))
    expect(store.rows.size).toBe(0)
  })
})

describe('which picture', () => {
  const own = (throughMs: number | null, unsent = false): PictureSet => ({ by: 'device', pictures: [picture({ throughMs })], unsent })
  const published = (throughMs: number): PictureSet => ({ by: 'page', pictures: [picture({ throughMs })] })
  const order = (a: PictureSet | null, b: PictureSet | null): string[] => picturesInOrder(a, b).map(s => s.by)
  it('takes the newer by its place in the log, and never one without this device\'s unsent writes', () => {
    expect(order(own(5), published(9))).toEqual(['page', 'device'])
    expect(order(own(9), published(5))).toEqual(['device', 'page'])
    // The same final part: the device's own may have more on top
    expect(order(own(5), published(5))).toEqual(['device', 'page'])
    expect(order(own(null), published(1))).toEqual(['page', 'device'])
    expect(order(own(1, true), published(9))).toEqual(['device'])
    expect(order(null, published(1))).toEqual(['page'])
    expect(order(null, null)).toEqual([])
  })

  it('shows nobody the picture of another account, of another log or by another program', async () => {
    const store = memory(), at = { profileId: 'p1', logId: 'log', account: 'a', store }
    await openPictures(at).keep({ pictures: [picture()], unsent: false })
    const by = async (options: Partial<Parameters<typeof openPictures>[0]>): Promise<string[]> => (await openPictures({ ...at, ...options }).sets).map(s => s.by)
    expect(await by({})).toEqual(['device'])
    expect(await by({ account: 'b' })).toEqual([])
    expect(await by({ logId: 'other' })).toEqual([])
    expect(await by({ programs: new Map([['messages', 'p']]) })).toEqual(['device'])
    expect(await by({ programs: new Map([['messages', 'newer']]) })).toEqual([])
    const set: PictureSet = { by: 'page', pictures: [picture({ throughMs: 9 })] }
    expect(await by({ published: set })).toEqual(['page', 'device'])
    expect(await by({ published: set, programs: new Map([['messages', 'newer']]) })).toEqual([])
    expect(await by({ published: Promise.reject(new Error('unsigned')) })).toEqual(['device'])
    store.rows.set([...store.rows.keys()][0]!, '{')
    expect(await by({})).toEqual([])
  })
})

describe('taking pictures', () => {
  it('names the state, the program and the last write each answer rests on', async () => {
    const session = await opened(), program = await programOf(session)
    await session.write('messages', 'say', { text: 'one' })
    const view = await session.readView()
    ends.push(() => { view.release() })
    const source = view.topicSource('messages')!
    const { pictures, gaps } = await takePictures(view, [{ topic: 'messages', program, input: { all: true } }, { topic: 'messages', program }])
    expect(gaps).toEqual([])
    expect(pictures).toMatchObject([{ logId: session.logId, domain: '/', root: source.root, answers: [{ program, lastOpId: view.topicLastOpId('messages') }, { value: view.topic('messages') }] }])
    const drawn = pictureView(pictures)
    expect(await texts(drawn.view)).toEqual(['one'])
    expect(drawn.view.topic('messages')).toEqual(view.topic('messages'))
    expect(drawn.view.topicLastOpId('messages')).toBe(view.topicLastOpId('messages'))
    expect(drawn.missed()).toBeNull()
  })

  it('leaves a picture out whole and says why: too large, another program, no such topic, a failed query', async () => {
    const session = await opened(), program = await programOf(session), ask = { topic: 'messages', program, input: null }
    await session.write('messages', 'say', { text: 'x'.repeat(PICTURE_MAX_BYTES) })
    const view = await session.readView()
    ends.push(() => { view.release() })
    const large = await takePictures(view, [ask])
    expect(large.pictures).toEqual([])
    expect(large.gaps).toMatchObject([{ topic: 'messages', code: 'PICTURE_TOO_LARGE' }])
    expect(large.gaps[0]!.bytes).toBeGreaterThan(PICTURE_MAX_BYTES)
    expect(await takePictures(view, [{ ...ask, program: 'older' }])).toEqual({ pictures: [], gaps: [{ topic: 'messages', code: 'PICTURE_PROGRAM_CHANGED' }] })
    expect(await takePictures(view, [{ ...ask, topic: 'other' }])).toEqual({ pictures: [], gaps: [{ topic: 'other', code: 'PICTURE_TOPIC_UNKNOWN' }] })
    const failing = { ...view, queryMany: () => Promise.resolve([{ ok: false as const, code: 'FUEL', message: 'FUEL' }]) }
    expect(await takePictures(failing, [ask])).toEqual({ pictures: [], gaps: [{ topic: 'messages', code: 'FUEL' }] })
  })

  it('tracks topicLastOpId and marks sqlJoin unanswerable in askedOf', async () => {
    const session = await opened()
    await session.write('messages', 'say', { text: 'hello' })
    const view = await session.readView()
    ends.push(() => { view.release() })
    const { askedOf } = await import('./picture.js')
    const recOp = askedOf(view)
    expect(recOp.view.topicLastOpId('messages')).toBe(view.topicLastOpId('messages'))
    expect(recOp.asked()?.questions.map(q => q.topic)).toEqual(['messages'])
    const recJoin = askedOf(view)
    void recJoin.view.sqlJoin({}, 'SELECT 1').catch(() => undefined)
    expect(recJoin.asked()).toBeNull()
  })

  it('still paints a late onPictures or slow IndexedDB ownPictures when live readView first ran on an empty keyless state', async () => {
    const session = await opened(), program = await programOf(session)
    await session.write('messages', 'say', { text: 'secret-one' })
    const realView = await session.readView()
    ends.push(() => { realView.release() })
    const { pictures: taken } = await takePictures(realView, [{ topic: 'messages', program, input: { all: true } }])
    expect(taken).toHaveLength(1)

    // Case 1: Keyless private session where readView() runs before the group key arrives (topic missing),
    // and onPictures resolves later once the key arrives from a peer or Home unlock.
    let unlocked = false
    const listeners = new Set<() => void>()
    const keylessView: LogReadView = {
      ...realView,
      revision: { digest: 'keyless-empty', evidence: 'none' },
      topicSource: () => null,
      query: async () => { throw Object.assign(new Error('UNKNOWN_TOPIC:messages'), { code: 'UNKNOWN_TOPIC' }) },
      release: () => {},
    }
    const mockSession: ReactiveSession<LogReadView> = {
      readView: async () => unlocked ? realView : keylessView,
      onChange: l => { const fn = () => l({ kind: 'materialized' }); listeners.add(fn); return () => listeners.delete(fn) },
      onStatus: () => () => {},
    }
    const derive = async (view: LogReadView): Promise<string[]> => {
      try { return await texts(view) } catch { return [] }
    }
    let deliverPublished: (set: PictureSet) => void = () => undefined
    const latePublished = new Promise<PictureSet>(resolve => { deliverPublished = resolve })
    const live = createLiveView(mockSession, derive, {
      pictures: openPictures({ profileId: 'p-keyless', logId: session.logId, account: 'a', published: latePublished, store: memory() }),
    })
    ends.push(() => live.close())
    const seen: { readonly value: string[]; readonly stale: boolean }[] = []
    live.subscribe(({ value, stale }) => seen.push({ value, stale: stale === true }))
    // First live read finishes on the empty keyless view before the picture arrives
    await live.ready()
    expect(seen).toEqual([{ value: [], stale: false }])
    // Late onPictures arrives after the group key unlocks: MUST still paint while live fold catches up
    deliverPublished({ by: 'page', pictures: taken })
    await vi.waitFor(() => { expect(seen.at(-1)).toEqual({ value: ['secret-one'], stale: true }) })
    // Once the live domain finishes materializing, live replaces the stale picture
    unlocked = true
    for (const fn of listeners) fn()
    await vi.waitFor(() => { expect(seen.at(-1)).toEqual({ value: ['secret-one'], stale: false }) })

    // Case 2: Slow IndexedDB store.get() losing the race against an immediate keyless readView()
    const slowStore: PictureStore = {
      get: async () => { await new Promise(r => setTimeout(r, 15)); return JSON.stringify({ pictures: taken, unsent: false }) },
      put: async () => {},
    }
    unlocked = false
    const liveIdb = createLiveView(mockSession, derive, {
      pictures: openPictures({ profileId: 'p-slow-idb', logId: session.logId, account: 'a', store: slowStore }),
    })
    ends.push(() => liveIdb.close())
    const seenIdb: { readonly value: string[]; readonly stale: boolean }[] = []
    liveIdb.subscribe(({ value, stale }) => seenIdb.push({ value, stale: stale === true }))
    await liveIdb.ready()
    expect(seenIdb).toEqual([{ value: [], stale: false }])
    await vi.waitFor(() => { expect(seenIdb.at(-1)).toEqual({ value: ['secret-one'], stale: true }) })
  })
})
