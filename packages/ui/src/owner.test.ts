import { gunzipSync, gzipSync } from 'node:zlib'
import { admitAs, committeePolicy, createLogIdentity } from '@chronolog/peer-session'
import { casRef, MemoryBytesStore } from '@chronolog/peer-session/kernel'
import { createLog, LogApplicationSession, LogService } from '@chronolog/peer-session/log-service'
import { afterEach, beforeAll, expect, it } from 'vitest'
import { makeApp, type AppModule } from './app.js'
import { bindRules } from './bind.js'
import { bundled, provedApp, type Loaded, type Others } from './device.js'
import { checkers } from './lean.js'
import { ownerOf, type Members } from './owner.js'
import { chosen } from './local-verify.js'
import { bindReleases, handIn, offer, offered, onlyItsWords, release, takeBack, type Asks, type Released } from './release.js'
import { made, madeText } from './made.fixture.js'

let first: Uint8Array, second: Uint8Array, spec: Uint8Array, other: Uint8Array, reducer: string
const changed = (change: (spec: { pins: Record<string, string | null> }) => void): Uint8Array => { const is = JSON.parse(new TextDecoder().decode(spec)) as { pins: Record<string, string | null> }; change(is); return new TextEncoder().encode(JSON.stringify(is)) }
beforeAll(async () => {
  [first, spec] = [await made('Board.release'), await made('Board.spec.json')]
  // The same app under another number, and a spec that asks for less of what is the app's own
  second = new Uint8Array(gzipSync(gunzipSync(first), { level: 1 })); other = changed(({ pins }) => { delete pins['Board.promise'] })
  reducer = makeApp(await madeText('Board.program'), 'Board').reducer!
})
const closing: (() => unknown)[] = []
afterEach(async () => { for (const close of closing.splice(0).reverse()) await close() })
const nobody: Members = { people: () => [], remove: async () => {}, setRole: async () => {}, invitations: () => [], invite: async () => ({ id: '', link: '' }), withdraw: async () => {} }

let n = 0
const id = () => (++n).toString(16).padStart(32, '0'), number = (ref: string) => ref.slice('cas:sha256-'.length)
/** A page that runs the first release, by rules that somebody wrote long ago. */
async function page() {
  const [ann, ben] = [createLogIdentity(), createLogIdentity()], host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ann, finality: committeePolicy([ann.publicKeyHex], 1, { quietMs: 0, intervalMs: 0 }), initialAuthority: admitAs(ben.id, 'writer') })
  const [a, b] = await Promise.all([ann, ben].map(async identity => {
    const app = await LogApplicationSession.open({ genesis, host, identity, store: new MemoryBytesStore(), checkpoints: { trust: 'none', publishEvery: 0 } })
    closing.push(() => app.close())
    return app
  })) as [LogApplicationSession, LogApplicationSession]
  await a.sync(); await bindReleases(a, 'app', await checkers(), spec); await bindRules(a, 'tasks', `// Long ago\n${reducer}`); await release(a, 'app', id(), first); await a.sync(); await b.sync()
  const bound = (topic: string) => a.session.bindings().find(it => it.topics.includes(topic))!
  return { a, b, owner: ownerOf(a, nobody, { module: 'Board', topic: 'tasks', releases: 'app' }), bound, sync: async () => { for (const app of [a, b, a, b]) await app.sync() }, now: async (): Promise<Released> => await a.query('app', null) }
}
type Seen = { readonly release: { readonly admin: boolean; readonly now: string; readonly waits: { readonly release: string; readonly words: string; readonly by_: string; readonly changes: boolean } | null } }
const seenOf = async (owner: ReturnType<typeof ownerOf>): Promise<Seen> => (await owner.known()) as unknown as Seen

it('lets in a release that somebody handed in, under the words that the page has', async () => {
  const { a, b, owner, bound, sync, now } = await page(), rules = bound('tasks').programHash
  const waits = (await handIn(b, 'app', id(), second, spec)).waits!; await sync()
  const { release: seen } = await seenOf(owner)
  expect(seen).toEqual({ admin: true, now: number((await now()).release), waits: { release: number(waits.release), words: number(waits.spec), by_: b.identity.id, name: '', changes: false } })
  // Whoever handed it in can't let it in, and nobody can let in another than the one that waits
  await expect(release(b, 'app', id(), second)).rejects.toMatchObject({ code: 'AUTHORITY_ASK:bind@topic:app', lacks: { word: 'bind', at: 'topic:app' } })
  expect(await owner.send(['release', ['take', seen.now, seen.waits!.words]])).toContain('Another version waits by now')
  expect(await owner.send(['release', ['take', seen.waits!.release, seen.waits!.words]])).toBeNull()
  expect(await now()).toEqual({ release: waits.release, program: expect.any(String), by: a.identity.id, at: expect.any(Number) })
  expect(bound('tasks').programHash).toBe(rules)
}, 60_000)

it('lets in one with other words, and the page goes by them from then on', async () => {
  const { b, owner, bound, sync, now } = await page()
  await handIn(b, 'app', id(), second, other); await sync()
  const { waits } = (await seenOf(owner)).release
  expect(waits!.changes).toBe(true)
  expect(await owner.send(['release', ['take', waits!.release, waits!.words]])).toBeNull()
  expect((await now()).release).toBe(casRef(waits!.release)); expect((await now()).waits).toBeUndefined()
  expect((bound('app').config as Asks).spec).toBe(casRef(waits!.words))
  // Its rules are those of the app that the log checked
  await sync()
  expect(new TextDecoder().decode((await b.content.get(number(bound('tasks').module)))!)).toBe(reducer)
}, 60_000)

it('leaves all as it was if the proof does not hold, and an owner can turn it down', async () => {
  const { b, owner, bound, sync, now } = await page(), before = await now(), was = [bound('app').config, bound('tasks').programHash]
  await handIn(b, 'app', id(), new Uint8Array(gzipSync('hello\n')), other); await sync()
  const { waits } = (await seenOf(owner)).release
  expect(await owner.send(['release', ['take', waits!.release, waits!.words]])).toBe('Its proof does not hold for what it says of itself, so the page stays as it was')
  expect([bound('app').config, bound('tasks').programHash]).toEqual(was)
  expect(await owner.send(['release', ['leave', waits!.release]])).toBeNull()
  expect(await now()).toEqual(before)
}, 60_000)

it('takes no other library with a version, whatever the version says', async () => {
  expect(() => { onlyItsWords(spec, other) }).not.toThrow()
  expect(() => { onlyItsWords(spec, changed(({ pins }) => { pins['Ui.Sentence.unread'] = pins['Ui.Sentence.safe']! })) }).toThrow('Ui.Sentence.unread')
  expect(() => { onlyItsWords(spec, changed(({ pins }) => { delete pins['List.map'] })) }).toThrow('List.map')
  expect(() => { onlyItsWords(spec, changed(is => { Object.assign(is, { closed: [] }) })) }).toThrow('Board.keeps')
  const { b, owner, sync, now } = await page(), before = await now()
  await handIn(b, 'app', id(), second, changed(({ pins }) => { delete pins['Ui.Sentence.unread'] })); await sync()
  const { waits } = (await seenOf(owner)).release
  expect(await owner.send(['release', ['take', waits!.release, waits!.words]])).toContain('another library')
  expect((await now()).release).toBe(before.release)
}, 60_000)

it('has other apps beside its own, and a device runs one only after it checked it by itself', async () => {
  const { a, b, sync, now, bound } = await page(), own = (await now()).release, mine = async () => Object.entries(await offered(a, 'app')).map(([ref, { title, by }]) => [ref, title, by])
  const good = Object.keys((await offer(b, 'app', id(), second, 'Board for small screens')).others!)[0]!
  const bad = Object.keys((await offer(b, 'app', id(), new Uint8Array(gzipSync('hello\n')), 'Better board')).others!).find(ref => ref !== good)!
  await sync()
  expect(await mine()).toEqual([[good, 'Board for small screens', b.identity.id], [bad, 'Better board', b.identity.id]])
  expect((await now()).release).toBe(own)
  // What an offer may be called, and how many one person may have
  for (const title of ['', ' x', 'Pay \u202Emoob', 'a\nb', 'x'.repeat(61)]) await expect(offer(b, 'app', id(), first, title)).rejects.toThrow('app:not_an_offer')
  await expect(offer(a, 'app', id(), second, 'Mine')).rejects.toThrow('app:offered_already')
  for (const more of ['a', 'b']) await offer(b, 'app', id(), new TextEncoder().encode(more), more)
  await expect(offer(b, 'app', id(), first, 'c')).rejects.toThrow('app:too_many_offers')

  const store = new Map<string, string>(), kept = { get: async (key: string) => store.get(key) ?? null, set: async (key: string, value: string | null) => { if (value === null) store.delete(key); else store.set(key, value) } }
  const load = async (code: string) => ({ code }) as unknown as AppModule, source = chosen('app', 'Board', { kept, load }), pageOwn = await source.get(a)
  await expect(source.choose!(a, bad)).rejects.toThrow(); expect(store.size).toBe(0)
  await expect(source.choose!(a, own)).rejects.toThrow('Nobody offers this app')
  await source.choose!(a, good)
  expect(await source.others!(a)).toMatchObject({ chosen: good })
  const is = await source.get(a)
  expect(is).not.toBe(pageOwn); expect(is!.code).toBe(pageOwn!.code); expect(await source.get(a)).toBe(is)
  // The Guard has the same app without shortcuts beside it, and the page says what is known of either
  expect((is!.twin as unknown as { code: string }).code).not.toBe(is!.code)
  const known = async (of: Loaded | null) => { const [app] = await of!.proofs!(); return [app!.hash, app!.gives.map(g => g.theorem), app!.relies.map(x => x.id).filter(id => id.startsWith('app:'))] }
  expect([await known(pageOwn), await known(is)]).toEqual([[own.slice(-64), ['Board.keeps'], ['app:word']], [good.slice(-64), ['Board.keeps'], []]])
  // Opened again it isn't checked again, but taken as it was kept, for just what it was checked for
  const CHECKED = [...store.keys()].find(k => k.endsWith('/checked'))!, was = store.get(CHECKED)!, { of } = JSON.parse(was) as { of: string }, again = async () => (await chosen('app', 'Board', { kept, load }).get(a))!.code
  store.set(CHECKED, JSON.stringify({ of, program: 'nothing' })); await expect(again()).rejects.toThrow('The app that you picked for this page is not used')
  store.set(CHECKED, JSON.stringify({ of: `${of} `, program: 'nothing' })); expect(await again()).toBe(is!.code); expect(store.get(CHECKED)).toBe(was)
  // Somebody's own law counts beside the log's. One that the app has no proof of isn't taken, and what is no spec is none
  const mine_ = changed(it => { Object.assign(it, { theorem: 'Board.mine' }) }), asks = async () => (await source.others!(a)).laws
  await expect(source.ask!(a, mine_)).rejects.toThrow('missing:Board.mine'); await expect(source.ask!(a, first)).rejects.toThrow('This file is no spec'); expect(await asks()).toEqual([])
  await source.ask!(a, spec); expect(await asks()).toEqual(['Board.keeps']); await source.get(a)
  // It holds for the page's own app as well, and says so if that has another version one day
  await source.choose!(a, null); expect((await source.get(a))!.code).toBe(pageOwn!.code)
  const at = [...store.keys()].find(k => k.endsWith('/laws')), had = store.get(at!)!; store.set(at!, JSON.stringify([{ theorem: 'Board.mine', spec: new TextDecoder().decode(mine_) }]))
  await expect(source.get(a)).rejects.toThrow('The app of this page is not used: missing:Board.mine')
  store.set(at!, had); await source.choose!(a, good); await source.ask!(a, 'Board.keeps'); expect(await asks()).toEqual([]); expect(store.size).toBe(2)
  // The log asks for something else by now. Then the app that was picked isn't shown, and nobody gets another one in silence
  await bindReleases(a, 'app', await checkers(), changed(({ pins }) => { pins['Board.promise'] = pins['Ui.Sentence.safe']! }))
  await expect(source.get(a)).rejects.toThrow('The app that you picked for this page is not used: not_as_pinned:Board.promise')
  await source.choose!(a, null); expect(await source.get(a)).toBe(pageOwn); expect(store.size).toBe(0)
  // Nobody has shown of the page's own that it keeps what is asked for now
  expect(await known(pageOwn)).toEqual([own.slice(-64), [], ['app:unchecked']])
  // It stays after a release, and whoever offered it or may release takes it back
  await bindReleases(a, 'app', await checkers(), spec); await release(a, 'app', id(), first); expect((await mine()).length).toBe(4)
  await takeBack(a, 'app', id(), bad); await sync(); await takeBack(b, 'app', id(), good); await sync()
  expect((await mine()).map(([, title]) => title)).toEqual(['a', 'b']); expect(bound('app').config).toMatchObject({ spec: expect.any(String) })
}, 90_000)

it('tells its tab of them', async () => {
  const { a, b, sync } = await page(), ref = Object.keys((await offer(b, 'app', id(), second, 'Other')).others!)[0]!; await sync()
  let picked: string | null = null
  const source = { ...bundled({} as AppModule, ''), others: async () => ({ others: await offered(a, 'app'), chosen: picked }), choose: async (_: unknown, release: string | null) => { picked = release } }
  const world = { known: async () => null, concerns: () => false, send: async () => null, close() {} }
  const served = await provedApp(source, () => world)({ app: a }), call = served.methods as unknown as { 'app.others'(): Promise<Others>; 'app.choose'(release: string | null): Promise<void> }
  expect(await call['app.others']()).toMatchObject({ others: { [ref]: { title: 'Other' } }, chosen: null })
  await call['app.choose'](ref); expect((await call['app.others']()).chosen).toBe(ref); served.close()
  const none = await provedApp(bundled({} as AppModule, ''), () => world)({ app: a })
  expect(await (none.methods as unknown as typeof call)['app.others']()).toEqual({ others: {}, chosen: null })
  await expect((none.methods as unknown as typeof call)['app.choose'](ref)).rejects.toThrow('no other apps')
  await expect((none.methods as unknown as { 'app.ask'(law: string): Promise<void> })['app.ask']('x')).rejects.toThrow('no laws of your own'); none.close()
}, 60_000)
