import { afterEach, describe, expect, it } from 'vitest'
import { KEY_SCHEME, authorId, bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { decodeEntry, showPart } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { contentRootOf } from './content-bytes.js'
import { signHostRequest } from './authority-fold.js'
import { notaryPolicy } from './log-anchors.js'
import { createLiveView, type ReactiveSession } from './live-view.js'
import { LogApplicationSession, type LogReadView } from './log-application.js'
import { LogSession, createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { PICTURE_FORMAT, openPictures, type Picture, type PictureQuestion, type PictureSet } from './picture.js'
import { encodePicture, signedPicture } from './published-picture.js'
import { offerSaid, saidBy } from './checkpoint-state-fixture.js'
import type { LogCheckpoint } from './log-session-types.js'
import { signVote } from './own-votes.js'
import { rootNamed, type ShownStep } from './signed-root.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** A page's first answers come with the log's first answer, from whoever publishes its checkpoints. */

const SLACK = 1_000, GROUP = '7'.repeat(64)
// The list is far larger than what goes along with a checkpoint
const LIST = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), { title: tx.payload.title, text: tx.payload.title.repeat(4000) }] } },
  query(state, input) { return input.all ? state : (state ?? []).map(note => note.title) },
}`
const ASKED: readonly PictureQuestion[] = [{ topic: 'notes', input: { all: false } }]
const opened: LogApplicationSession[] = []
const NO_STEP_SAID = { number: 0, hash: new Uint8Array(32) }
/** The hash of the picture that the first vote names. */
const namedIn = ({ votes: [vote] }: LogCheckpoint): unknown => vote!.parts.find(({ part }) => part[0] === 'root')!.part[4]
afterEach(async () => { await Promise.all(opened.splice(0).map(app => app.close())) })

async function page({ sealed = false, asked = ASKED }: { readonly sealed?: boolean; readonly asked?: readonly PictureQuestion[] } = {}) {
  const clock = { t: Date.now() }, now = () => clock.t, key = generateEpochKey()
  const [owner, admin, reader] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const kept = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store: kept, now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    settings: { '/': { ...(sealed ? { readers: { group: GROUP } } : {}) } },
    ...(sealed ? { initialGroups: [groupEpoch(GROUP, key)] } : {}),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ topic: 'notes', module: `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`, initialState: null })).ok).toBe(true)
  await setup.close()
  clock.t += 100
  const open = async (identity: LogPrincipalIdentity, { at = host, onPictures }: { readonly at?: LogServiceApi; readonly onPictures?: (set: PictureSet) => void } = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: at, store: new MemoryBytesStore(), now, syncIntervalMs: 0, firstQueries: asked, ...(onPictures ? { onPictures } : {}) })
    opened.push(app)
    return app
  }
  const a = await open(owner)
  if (sealed) a.session.setGroupKey(GROUP, key)
  for (const [who, role] of [[admin, 'admin'], [reader, 'reader']] as const) await a.admit({ key: who.id, gives: [{ may: [`role:${role}`] }], wrapKeyHex: bytesToHex(who.wrapPublicKey) })
  const settle = async (...apps: LogApplicationSession[]) => {
    for (let i = 0; i < 2; i++) {
      for (const app of [a, ...apps]) await app.sync()
      clock.t += SLACK + 1
      await host.vote()
    }
    for (const app of [a, ...apps]) await app.sync()
  }
  const add = async (title: string) => { const op = await a.write('notes', 'add', { title }); await settle(); return op.id }
  const latest = async () => (await host.getLatestCheckpoint(genesis.logId, '/', { reader: signHostRequest({ action: 'read', to: host.address, logId: genesis.logId, body: null, issuedAtMs: clock.t, signer: owner }) }))!
  return { clock, now, owner, admin, reader, kept, host, genesis, key, a, open, settle, add, latest }
}

/** `host`, and which calls it answered. After its first answer it gives none until `goOn`. */
function slow(host: LogServiceApi) {
  const calls: string[] = []
  let goOn = (): void => undefined
  const held = new Promise<void>(done => { goOn = done })
  const at = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name, target) as unknown
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      if (name !== 'boot') await held
      const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
      calls.push(String(name))
      return answer
    }
  } })
  return { at, calls, goOn }
}

describe('the picture beside a checkpoint', () => {
  it.each([{ sealed: false }, { sealed: true }])('comes with the first answer and costs no request: sealed $sealed', async ({ sealed }) => {
    const p = await page({ sealed })
    // The first time a member opens the page it stores its person's secret, whatever it asks for
    await (await p.open(p.reader)).caughtUp()
    for (const title of ['one', 'two', 'three']) await p.add(title)
    await p.a.publishCheckpoint()
    expect(p.a.pictureGaps.size).toBe(0)

    const { at, calls, goOn } = slow(p.host), sets: PictureSet[] = []
    let shown: (set: PictureSet) => void = () => undefined
    const first = new Promise<PictureSet>(done => { shown = done })
    const opening = p.open(p.reader, { at, onPictures: set => { sets.push(set); shown(set) } })
    const set = await first
    // It waited for nothing else
    expect(calls).toEqual(['boot'])
    expect(set).toMatchObject({ by: 'page', pictures: [{ domain: '/', answers: [{ topic: 'notes', input: { all: false }, value: ['one', 'two', 'three'] }] }] })
    const [best] = await openPictures({ profileId: 'p', logId: p.genesis.logId, account: 'x', published: set, store: { get: () => Promise.resolve(null), put: () => Promise.resolve() } }).sets
    expect(best).toEqual(set)
    goOn()
    const app = await opening
    await app.caughtUp()
    expect(await app.query('notes', { all: false })).toEqual(['one', 'two', 'three'])
    expect(sets).toHaveLength(1)

    // A device that draws from none makes the same requests over a network as slow, and gets none
    const plain = slow(p.host), coming = p.open(p.reader, { at: plain.at })
    await expect.poll(() => plain.calls).toEqual(['boot'])
    plain.goOn()
    const without = await coming
    await without.caughtUp()
    await without.query('notes', { all: false })
    expect(calls).toEqual(plain.calls)
  })

  it('is made of what a page asked first, as its live view says, and a new device draws it before its session is open', async () => {
    // Nobody declares a query
    const p = await page({ sealed: true, asked: [] })
    await (await p.open(p.reader)).caughtUp()
    await p.add('one')
    const titles = (view: LogReadView) => view.query<string[]>('notes', { all: false })
    const store = { get: () => Promise.resolve(null), put: () => Promise.resolve() }
    const pictures = (published: Promise<PictureSet> | PictureSet | null) => openPictures({ profileId: 'p', logId: p.genesis.logId, account: 'x', published, store })
    const own = createLiveView(p.a, titles, { pictures: pictures(null) })
    await own.ready()
    await p.a.publishCheckpoint()
    own.close()

    let shown: (set: PictureSet) => void = () => undefined
    const published = new Promise<PictureSet>(done => { shown = done })
    const { at, goOn } = slow(p.host), opening = p.open(p.reader, { at, onPictures: set => shown(set) })
    // A page's session comes over from its Worker when it is open: here, when the test hands it over
    let hand: (session: ReactiveSession<LogReadView>) => void = () => undefined
    const live = createLiveView(new Promise<ReactiveSession<LogReadView>>(done => { hand = done }), titles, { pictures: pictures(published) })
    const seen: { readonly value: string[]; readonly stale: boolean }[] = []
    live.subscribe(({ value, stale }) => seen.push({ value, stale: stale === true }))
    // The service holds back all but the first answer
    await expect.poll(() => seen).toEqual([{ value: ['one'], stale: true }])
    goOn()
    hand(await opening)
    await live.ready()
    expect(seen.at(-1)).toEqual({ value: ['one'], stale: false })
    live.close()
  })

  it('does not keep a device that has its own waiting for a published one', async () => {
    const picture = { format: PICTURE_FORMAT, logId: 'l', domain: '/', root: 'r', throughMs: 1, answers: [] } as unknown as Picture
    const kept = JSON.stringify({ pictures: [picture] })
    const open = (stored: string | null) => openPictures({ profileId: 'p', published: new Promise<PictureSet>(() => undefined), store: { get: () => Promise.resolve(stored), put: () => Promise.resolve() } })
    expect(await open(kept).sets).toEqual([{ by: 'device', pictures: [picture] }])
    let settled = false
    void open(null).sets.then(() => { settled = true })
    await new Promise(done => setTimeout(done, 20))
    expect(settled).toBe(false)
  })

  it('is sealed like its domain, and whoever does not read the domain gets none', async () => {
    const p = await page({ sealed: true })
    await p.add('the plan')
    await p.a.publishCheckpoint('/')
    const root = contentRootOf((await p.latest()).picture!)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([root])
    const all = await Promise.all((await p.kept.keys('')).map(async key => Buffer.from((await p.kept.get(key))!).toString('latin1')))
    expect(all.filter(text => text.includes('the plan'))).toEqual([])
    await expect(p.host.boot({ logId: p.genesis.logId, pictures: true })).rejects.toThrow(/^LOG_PRIVATE/u)
    expect(await p.host.publishedPictures(p.genesis.logId)).toBeNull()
  })

  it('has the same bytes from every publisher, whatever their role', async () => {
    const p = await page()
    await p.add('one')
    const b = await p.open(p.admin)
    await p.settle(b)
    const [mine, theirs] = await Promise.all([p.a, b].map(async app => (await app.session.exportCheckpoint('/', { firstQueries: ASKED }))!.picture!))
    expect(bytesToHex(encodePicture(theirs!))).toBe(bytesToHex(encodePicture(mine!)))
  })

  it('goes with an entry that is withdrawn, and the service keeps nothing of it', async () => {
    const p = await page()
    const secret = await p.add('a secret')
    await p.a.publishCheckpoint('/')
    const before = await p.latest(), root = contentRootOf(before.picture!)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([root])
    await p.a.withdraw([secret])
    await p.settle()
    // The next checkpoint has one without it
    const after = await p.latest()
    expect(after.picture === undefined ? null : contentRootOf(after.picture)).not.toBe(root)
    expect((await p.host.holdsContent(p.genesis.logId, [root])).held).toEqual([])
    const seen: PictureSet[] = [], app = await p.open(p.reader, { onPictures: set => seen.push(set) })
    await app.caughtUp()
    expect(JSON.stringify(seen)).not.toContain('a secret')
  })

  it('that is too large is left out whole, and the publisher is told', async () => {
    const p = await page({ asked: [{ topic: 'notes', input: { all: true } }] })
    for (const title of ['one', 'two', 'three', 'four']) await p.add(title)
    await p.a.publishCheckpoint('/')
    expect(p.a.pictureGaps.get('/')).toEqual([{ topic: 'notes', code: 'PICTURE_TOO_LARGE', bytes: expect.any(Number) as number }])
    expect([(await p.latest()).picture, namedIn((await p.latest()))]).toEqual([undefined, null])
  })

  it('is taken only for the root whose votes name it', async () => {
    const p = await page()
    await p.add('one')
    await p.a.publishCheckpoint('/')
    const { votes, picture, throughMs } = await p.latest(), bytes = await p.a.content.get(picture!) as Uint8Array, { logId } = p.genesis
    const { stateRoot, cut } = rootNamed(votes)!, said = { root: hexToBytes(stateRoot), picture: hexToBytes(contentRootOf(picture!)), asOf: cut }
    const take = (change: Partial<typeof said> = {}, { log = logId, domain = '/', of = bytes, ref = picture! } = {}) => signedPicture({ ...said, ...change }, log, domain, ref, () => Promise.resolve(of))
    const taken = await take()
    expect(taken).toMatchObject({ domain: '/', root: stateRoot, throughMs, answers: [{ value: ['one'] }] })
    // What the host puts into the page is the same
    expect(await p.host.publishedPictures(logId)).toEqual({ by: 'page', pictures: [taken] })
    // Of another root, log or domain, of a later time than the root, or another one than the votes name
    for (const no of [take({ root: new Uint8Array(32) }), take({ picture: new Uint8Array(32) }), take({ picture: null as never }), take({ asOf: { ...cut, throughMs: throughMs - 1 } }),
      take({}, { log: 'b'.repeat(64) }), take({}, { domain: 'abc' }), take({}, { of: utf8('{}') }), take({}, { of: utf8('no picture') })]) expect(await no).toBeNull()

    // The service checks that the votes, the picture and its content belong together, and who signs
    await p.add('two')
    const { base } = (await p.a.session.exportCheckpoint('/'))!
    await p.a.session.publishState('/', base.state!.hash)
    const give = async (key: LogPrincipalIdentity, named: typeof picture, brought: typeof picture = named) => {
      const { picture: _, ...said } = await saidBy(key, base, named === undefined ? {} : { picture: named })
      return offerSaid(p.host, base, { ...said, ...(brought === undefined ? {} : { picture: brought }) }, key, p.now())
    }
    const nowhere = { ...picture as { hash: string }, hash: 'c'.repeat(64) } as never
    await expect(give(p.owner, nowhere)).rejects.toThrow('CHECKPOINT_PICTURE_UNKNOWN')
    await expect(give(p.owner, undefined, picture)).rejects.toThrow('CHECKPOINT_PICTURE_INVALID')
    await expect(give(p.reader, picture)).rejects.toThrow('CHECKPOINT_UNAUTHORIZED')
  })
})

describe('a service that lies', () => {
  const MADE_UP = 'made up'
  type Boot = Awaited<ReturnType<LogServiceApi['boot']>>
  type Key = LogPrincipalIdentity

  /** A page with a checkpoint and its picture, and a made-up one that the service has too. */
  async function prepared() {
    const p = await page(), service = createLogIdentity()
    await p.add('one')
    const { base } = (await p.a.session.exportCheckpoint('/'))!
    await p.a.publishCheckpoint()
    const right = await p.latest(), picture = JSON.parse(new TextDecoder().decode((await p.a.content.get(right.picture!))!)) as Picture
    const forged = await p.a.content.put(encodePicture({ ...picture, answers: picture.answers.map(a => ({ ...a, value: [MADE_UP] })) }), { visibility: 'public', mediaType: 'application/json' })
    expect((await p.host.holdsContent(p.genesis.logId, [contentRootOf(forged)])).held).toHaveLength(1)
    return { ...p, service, right, forged, base }
  }

  /** What a new device is shown, at any time, by a service that answers its opening with `lie` of the right answer, and what it reads in the end. */
  async function shownBy(p: Awaited<ReturnType<typeof page>>, lie: (right: Boot) => Boot | Promise<Boot>) {
    const shown: PictureSet[] = [], at = new Proxy<LogServiceApi>(p.host, { get(target, name) {
      const value = Reflect.get(target, name, target) as unknown
      if (typeof value !== 'function') return value
      return name === 'boot' ? async (...args: Parameters<LogServiceApi['boot']>) => lie(await target.boot(...args)) : (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
    } })
    const app = await p.open(p.reader, { at, onPictures: set => shown.push(set) })
    await app.caughtUp()
    return { shown, read: await app.query('notes', { all: false }).catch((error: unknown) => error) }
  }
  const beside = (checkpoint: LogCheckpoint, authority?: Partial<LogCheckpoint>, by?: Key) => (right: Boot): Boot => ({ ...right, keys: [...right.keys, ...(by === undefined ? [] : [[KEY_SCHEME, by.publicKey] as const])], bestCheckpoints: {
    ...right.bestCheckpoints, '/': { ...right.bestCheckpoints['/']!, ...checkpoint }, ...(authority === undefined ? {} : { authority: { ...right.bestCheckpoints['authority']!, ...authority } }),
  } })

  /** A step of the log that lets `key` sign its roots, as `key` alone says it. */
  async function ownStep(p: Awaited<ReturnType<typeof prepared>>, key: Key): Promise<ShownStep> {
    const head = { log: hexToBytes(p.genesis.logId), domain: 'authority', by: authorId('ml-dsa-65', key.publicKey), at: p.now() }
    const { entry } = await signVote(key, head, [['say/0', 'signers_ask', { changes: [{ admit: key.id, lists: { roots: 1 } }], step: NO_STEP_SAID }]] as never)
    const { head: said, seed, parts, seal: { signatures } } = decodeEntry(entry)
    return { ask: { head: said, parts: [showPart(seed, parts, 0)], seal: { signatures: [signatures[0]!] } }, words: [], kinds: { [key.id]: 'device' } } as never
  }

  it('shows nobody a picture it made up, not for a moment', async () => {
    const p = await prepared(), { service, right, forged, base } = p
    // The right answer shows the right one: what follows is refused for the lie in it
    expect((await shownBy(p, answer => answer)).shown).toMatchObject([{ pictures: [{ answers: [{ value: ['one'] }] }] }])
    const own = await saidBy(service, base, { picture: forged }), lies: Record<string, (answer: Boot) => Boot> = {
      'beside the right votes': beside({ ...right, picture: forged }),
      'signed with its own key': beside(own, undefined, service),
      'signed with its own key beside the right votes': beside({ ...right, picture: forged, votes: [...own.votes, ...right.votes] }, undefined, service),
      'the other way around': beside({ ...right, picture: forged, votes: [...right.votes, ...own.votes] }, undefined, service),
      'and called itself one who signs': beside(own, { steps: [await ownStep(p, service)] }, service),
      'for a page of its own under this name': answer => ({ ...beside(own, undefined, service)(answer), genesis: { ...answer.genesis, creator: service.id } }),
      'as the picture of another domain': answer => ({ ...answer, bestCheckpoints: { ...answer.bestCheckpoints, '/': { ...answer.bestCheckpoints['/']!, domain: 'authority', votes: answer.bestCheckpoints['authority']!.votes, picture: forged } } }),
    }
    for (const [name, lie] of Object.entries(lies)) {
      const { shown, read } = await shownBy(p, lie)
      expect(shown, name).toEqual([])
      expect(JSON.stringify(read), name).not.toContain(MADE_UP)
      // The page opens all the same, from the state that counts
      if (!name.startsWith('for a page')) expect(read, name).toEqual(['one'])
    }
  }, 120_000)

  it('shows an older one with its age, and never beside a newer root or before what the device knows better', async () => {
    const p = await prepared()
    let earlier: Boot | undefined
    await shownBy(p, answer => earlier = answer)
    await p.add('two')
    await p.a.publishCheckpoint()
    const now = await p.latest()
    expect(now.throughMs).toBeGreaterThan(p.right.throughMs)
    const { shown: [old], read } = await shownBy(p, () => earlier!)
    expect(old).toMatchObject({ by: 'page', pictures: [{ throughMs: p.right.throughMs, answers: [{ value: ['one'] }] }] })
    expect(read).toEqual(['one', 'two'])
    expect((await shownBy(p, beside({ ...now, picture: p.right.picture! }))).shown).toEqual([])

    // A device that has been here draws from its own, which is newer
    const { shown: [newer] } = await shownBy(p, answer => answer), kept = JSON.stringify({ pictures: newer!.pictures, unsent: false })
    const sets = await openPictures({ profileId: 'p', logId: p.genesis.logId, account: 'x', published: old!, store: { get: () => Promise.resolve(kept), put: () => Promise.resolve() } }).sets
    expect(sets.map(set => [set.by, set.pictures[0]!.throughMs])).toEqual([['device', now.throughMs], ['page', p.right.throughMs]])
    // And one that has the state takes no word for an older one
    const there = await p.open(p.reader)
    await there.caughtUp()
    await expect(there.session.signedRoot(p.right)).rejects.toThrow('PATH_OLDER')
  }, 60_000)

  it('opens held peer/selfAdmit lockboxes before beforeCatchUp when authority checkpoint defers pullAuthority', async () => {
    const p = await page({ sealed: true })
    await (await p.open(p.reader)).caughtUp()
    for (const title of ['alpha', 'beta']) await p.add(title)
    // Publish checkpoints for both authority and `/` so cold boot installs an authority checkpoint and defers pullAuthority()
    const published = await p.a.publishCheckpoint()
    expect(published.map(cp => cp.domain).sort()).toEqual(['/', 'authority'])

    // Capture the reader's lockbox from the service (as if delivered via SelfAdmitted.lockboxes or a peer before boot),
    // then strip `boot.lockboxes` on the wire so the ONLY way `#showPictures` has the group key is opening held lockboxes before `beforeCatchUp`.
    const fullBoot = await p.host.boot({
      logId: p.genesis.logId,
      reader: signHostRequest({ action: 'read', to: p.host.address, logId: p.genesis.logId, body: null, issuedAtMs: p.now(), signer: p.reader }),
      pictures: true,
      cursors: {},
    })
    expect(fullBoot.bestCheckpoints['authority']).not.toBeNull()
    expect(fullBoot.lockboxes.length).toBeGreaterThan(0)
    const deliveredBoxes = fullBoot.lockboxes
    const strippedHost = new Proxy<LogServiceApi>(p.host, {
      get(target, name) {
        const value = Reflect.get(target, name, target) as unknown
        if (typeof value !== 'function') return value
        if (name === 'boot') {
          return async (...args: Parameters<LogServiceApi['boot']>) => ({ ...(await target.boot(...args)), lockboxes: [] })
        }
        return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
      },
    })
    const { at, calls, goOn } = slow(strippedHost)
    let shown: (set: PictureSet) => void = () => undefined
    const first = new Promise<PictureSet>(done => { shown = done })
    const opening = LogApplicationSession.open({
      genesis: p.genesis, identity: p.reader, host: at, store: new MemoryBytesStore(), now: p.now,
      syncIntervalMs: 0, firstQueries: ASKED, lockboxes: deliveredBoxes, onPictures: set => shown(set),
    })
    opened.push(await opening)
    const set = await first
    expect(calls).toEqual(['boot'])
    expect(set).toMatchObject({ by: 'page', pictures: [{ domain: '/', answers: [{ topic: 'notes', input: { all: false }, value: ['alpha', 'beta'] }] }] })
    goOn()
    await opened.at(-1)!.caughtUp()
    expect(await opened.at(-1)!.query('notes', { all: false })).toEqual(['alpha', 'beta'])
  }, 60_000)
})
