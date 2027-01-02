// Matching and scoring between devices of a real log (docs/HOMOMORPHIC.md §10.5): the sessions of packages/he/src/match-log.ts, he.wasm and the program
// `match` as they are built (packages/he/wasm), over LogSession with its finality.
import { readFileSync } from 'node:fs'
import { encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { decodeValue, hex } from '../../he/src/codec.js'
import { type He, loadHe } from '../../he/src/he.js'
import { MemoryStore } from '../../he/src/he.test-support.js'
import { MATCH_TOPIC, MatchAnswerer, MatchAsker, matchConfig, type MatchLog } from '../../he/src/match-log.js'
import type { MatchShape } from '../../he/src/records.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

const HOUR = 3_600_000, DAY = 24 * HOUR
const WASM = new Uint8Array(readFileSync(new URL('../../he/wasm/match.wasm', import.meta.url))), sandbox = createInProcessSandbox()
const SHAPE: MatchShape = { t: 65536, d: 4, blocks: 3, most: 7, queryMost: 7 }
/** Bob's three items of four entries, and Ann's query. */
const ITEMS = Int32Array.of(1, 1, 1, 1, 2, 0, -1, 7, -7, 3, 0, 5)
const QUERY = Int32Array.of(1, -2, 3, 7)
const dot = (item: number): bigint => BigInt(QUERY.reduce((sum, q, i) => sum + q * ITEMS[item * 4 + i]!, 0))
const SECRET = new Uint8Array(32).fill(5)
let he: He
const opened: LogSession[] = []
beforeAll(async () => { he = await loadHe() })
afterEach(async () => { for (const s of opened.splice(0)) await s.close() })
afterAll(() => { sandbox.dispose() })

interface Posted { readonly by: string; readonly entry: readonly unknown[]; readonly code: string }

/** A log with the program bound, whose owner says what is final, and four people: Ann, Bob with two devices, and Eve. */
async function makeLog() {
  const clock = { now: 480_000 * HOUR + 60_000 }, cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), owner = createLogIdentity()
  const people = { ann: createLogIdentity(), bob: createLogIdentity(), bob2: createLogIdentity(), eve: createLogIdentity() }
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.now, finality: { signers: { holders: ['govern'] }, quietMs: 100, intervalMs: 0 }, settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: Object.entries(people).flatMap(([name, person]) => admitAs(person.publicKeyHex, 'writer', name)),
  })
  const open = (identity: typeof owner) => LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => clock.now, store: new MemoryBytesStore() })
  const host = await open(owner), sessions = { ann: await open(people.ann), bob: await open(people.bob), bob2: await open(people.bob2), eve: await open(people.eve) }
  opened.push(host, ...Object.values(sessions))
  for (const s of [host, ...Object.values(sessions)]) await give(s, 'authority', entries)
  let seen: { authorTimeMs: number; factId: string } | undefined
  const posted: Posted[] = []
  /** All that was sent gets final on every device. */
  const close = async (): Promise<void> => {
    for (const s of Object.values(sessions)) await reconcilePeerSessions(s, host)
    clock.now += 1000
    await host.publishVotes()
    for (const s of Object.values(sessions)) await reconcilePeerSessions(host, s)
    for (const { factId, authorHex, authorTimeMs, parts: [part] } of host.finalCommands('/', { ...seen === undefined ? {} : { after: seen }, limit: 10_000 })) {
      if (authorTimeMs === null || part?.outcome === undefined) throw new Error('not folded')
      seen = { authorTimeMs, factId }
      // Of the topic `match` alone
      const entry = part.topic === MATCH_TOPIC && part.input instanceof Uint8Array ? decodeValue(part.input) : null
      if (Array.isArray(entry)) posted.push({ by: authorHex, entry, code: part.reason ?? part.outcome })
    }
  }
  const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  clock.now += 1
  const config = batchConfig(matchConfig({ periodMs: HOUR, lifeMs: DAY }))
  expect(await host.bindTopic({ topic: MATCH_TOPIC, module, interpreter: 'batch', config, initialState: await putGenesis(cas, encodeCanonicalCbor(new Map())) })).toMatchObject({ ok: true })
  await close()
  /** The seam that a command line fills in the same way. */
  const logOf = (name: keyof typeof people): MatchLog => ({
    me: hexToBytes(people[name].id),
    async post(entry, content) {
      for (const bytes of content) await putBlobDag(cas, bytes, 'public')
      clock.now += 1
      await sessions[name].authorCommand({ topic: MATCH_TOPIC, command: 'entry', input: entry, content: content.map(computeBlobDagHash) })
    },
    async final(name_, ask) {
      const answer = await sessions[name].queryFinal(MATCH_TOPIC, { name: name_, ask })
      return answer.kind === 'final' ? answer.value as Uint8Array : null
    },
    content: async file => readBlobDag(cas, hex(file), 'public'),
  })
  const id = (name: keyof typeof people): Uint8Array => hexToBytes(people[name].id)
  return { clock, close, logOf, id, posted, idHex: (name: keyof typeof people) => people[name].id }
}

type World = Awaited<ReturnType<typeof makeLog>>
/** Bob offers from his first device, and his second answers too. */
async function offered(cap = 4, all = 6, items = ITEMS) {
  const w = await makeLog()
  const bob = (device: 'bob' | 'bob2' = 'bob') => new MatchAnswerer({ he, log: w.logOf(device), secret: SECRET, offerer: w.id('bob'), shape: SHAPE, items })
  await bob().offer({ cap, all, by: [w.id('bob2')] })
  await w.close()
  return { ...w, bob }
}
/** Passes of both answering devices, and what is final after each, until nothing is open. */
async function serve(w: World, answerers: readonly MatchAnswerer[], most = 6): Promise<void> {
  for (let i = 0; i < most; i++) {
    const did = (await Promise.all(answerers.map(async a => a.serve()))).flat()
    await w.close()
    if (did.length === 0) return
  }
  throw new Error('still open')
}

describe('a match between two devices of a log', () => {
  it('gives the scores of the items asked, and keeps no key', async () => {
    const w = await offered(), store = new MemoryStore(), ann = new MatchAsker({ he, log: w.logOf('ann'), store })
    expect(await ann.offerOf(w.id('bob'))).toMatchObject({ cap: 4, all: 6, shape: SHAPE, by: [w.id('bob2')] })
    const ask = await ann.ask(w.id('bob'), { query: QUERY, asked: [0, 2] })
    await w.close()
    expect(await ann.result(ask)).toEqual({ kind: 'waiting' })
    expect([...store.names()]).toEqual([`match/${hex(ask)}`])
    await serve(w, [w.bob()])
    expect(await ann.result(ask)).toEqual({ kind: 'scores', scores: [dot(0), dot(2)] })
    expect([...store.names()]).toEqual([])
    // Another device of Ann's, or the same after a restart, has nothing more
    expect(await new MatchAsker({ he, log: w.logOf('ann'), store }).result(ask)).toEqual({ kind: 'given' })
    // Nothing that the log keeps is a score
    expect(w.posted.filter(p => p.code !== 'accepted')).toEqual([])
    expect(w.posted.map(p => p.entry[0])).toEqual(['offer', 'ask', 'count', 'answer'])
    await ann.clear(ask)
    await w.close()
    expect(await ann.result(ask)).toEqual({ kind: 'none' })
  }, 120_000)

  it('sends one and the same answer from two devices and after a restart', async () => {
    const w = await offered(), ann = new MatchAsker({ he, log: w.logOf('ann'), store: new MemoryStore() })
    const ask = await ann.ask(w.id('bob'), { query: QUERY, asked: [1] })
    await w.close()
    const first = w.bob(), second = w.bob('bob2')
    expect((await first.serve()).map(s => s.did)).toEqual(['open'])
    expect((await second.serve()).map(s => s.did)).toEqual(['open'])
    expect((await first.serve()).map(s => s.did)).toEqual(['count'])
    expect((await second.serve()).map(s => s.did)).toEqual(['count'])
    // Both were sent; one is taken
    expect((await first.serve()).map(s => s.did)).toEqual(['wait'])
    await w.close()
    // The first forgets all it had; the second answers, and the first does once more before that is final
    const again = w.bob()
    expect((await second.serve()).map(s => s.did)).toEqual(['answer'])
    expect((await again.serve()).map(s => s.did)).toEqual(['open'])
    expect((await again.serve()).map(s => s.did)).toEqual(['answer'])
    await w.close()
    const counts = w.posted.filter(p => p.entry[0] === 'count'), answers = w.posted.filter(p => p.entry[0] === 'answer')
    expect(counts.map(p => p.code).sort()).toEqual(['accepted', 'again'])
    expect(answers.map(p => p.code).sort()).toEqual(['accepted', 'again'])
    expect(hex(answers[0]!.entry[2] as Uint8Array)).toBe(hex(answers[1]!.entry[2] as Uint8Array))
    expect(new Set(answers.map(p => p.by))).toEqual(new Set([w.idHex('bob'), w.idHex('bob2')]))
    expect(await ann.result(ask)).toEqual({ kind: 'scores', scores: [dot(1)] })
  }, 120_000)

  it('counts for each asking device and for all in a period', async () => {
    const w = await offered(), ann = new MatchAsker({ he, log: w.logOf('ann'), store: new MemoryStore() }), eve = new MatchAsker({ he, log: w.logOf('eve'), store: new MemoryStore() })
    const asks = [await ann.ask(w.id('bob'), { query: QUERY, asked: [0, 1, 2] })]
    await w.close()
    await serve(w, [w.bob()])
    // Ann has one of her four left; Eve takes three of the six of all
    asks.push(await ann.ask(w.id('bob'), { query: QUERY, asked: [0, 1] }), await eve.ask(w.id('bob'), { query: QUERY, asked: [0, 1, 2] }))
    await w.close()
    await serve(w, [w.bob()])
    asks.push(await eve.ask(w.id('bob'), { query: QUERY, asked: [2] }))
    await w.close()
    await serve(w, [w.bob()])
    expect(await Promise.all(asks.map(async (ask, i) => (i === 0 || i === 1 ? ann : eve).result(ask)))).toEqual([
      { kind: 'scores', scores: [dot(0), dot(1), dot(2)] }, { kind: 'refused', reason: 'budget' }, { kind: 'scores', scores: [dot(0), dot(1), dot(2)] }, { kind: 'refused', reason: 'budget' },
    ])
    // The next hour counts anew
    w.clock.now += HOUR
    const next = await ann.ask(w.id('bob'), { query: QUERY, asked: [0, 2] })
    await w.close()
    await serve(w, [w.bob()])
    expect(await ann.result(next)).toEqual({ kind: 'scores', scores: [dot(0), dot(2)] })
  }, 240_000)

  it('refuses an ask of items that are offered no more', async () => {
    const w = await offered(), ann = new MatchAsker({ he, log: w.logOf('ann'), store: new MemoryStore() })
    const ask = await ann.ask(w.id('bob'), { query: QUERY, asked: [0] })
    await w.close()
    const other = new MatchAnswerer({ he, log: w.logOf('bob'), secret: SECRET, offerer: w.id('bob'), shape: SHAPE, items: ITEMS.map(x => -x) })
    await other.offer({ cap: 4, all: 6 })
    await w.close()
    expect((await other.serve()).map(s => s.did)).toEqual(['refuse'])
    await w.close()
    expect(await ann.result(ask)).toEqual({ kind: 'refused', reason: 'offer' })
  }, 120_000)

  it('refuses an envelope that somebody else sends again', async () => {
    const w = await offered(), ann = new MatchAsker({ he, log: w.logOf('ann'), store: new MemoryStore() })
    const ask = await ann.ask(w.id('bob'), { query: QUERY, asked: [0] })
    await w.close()
    await serve(w, [w.bob()])
    await ann.clear(ask)
    await w.close()
    // Eve sends Ann's content as her own ask: it is sealed to Ann as the asker
    const eve = w.logOf('eve'), content = await eve.content(ask), offer = await new MatchAsker({ he, log: eve, store: new MemoryStore() }).offerOf(w.id('bob'))
    await eve.post(encodeCanonicalCbor(['ask', w.id('bob'), offer!.nonce, ask]), [content!])
    await w.close()
    await serve(w, [w.bob()])
    expect(await new MatchAsker({ he, log: eve, store: new MemoryStore() }).result(ask)).toEqual({ kind: 'refused', reason: 'unreadable' })
    expect(w.posted.filter(p => p.entry[0] === 'count')).toHaveLength(1)
  }, 120_000)
})
