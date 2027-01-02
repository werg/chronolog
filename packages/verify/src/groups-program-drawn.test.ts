import { readFileSync } from 'node:fs'
import { bytesToHex, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { authorityRoot, batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { canonicalJson } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, beforeAll, expect, it } from 'vitest'
import { saidBy } from '../../peer-session/src/checkpoint-state-fixture.js'
import { AuthorityRegisters } from '../../peer-session/src/authority-registers.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import type { LogCheckpointBase } from '../../peer-session/src/log-session-checkpoint-format.js'
import { afterPresence, afterStanding, askedAt, ownNumber, presenceOf, type PresentVoters, type Validators } from '../../peer-session/src/member-draw.js'
import { nextCall, VOTING_PERIODS } from '../../peer-session/src/periods.js'
import { preloadStateTree } from '../../state-tree/src/index.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

/**
 * A group is drawn by the seed of the log's own members (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.3). The program `groups` as it is built, on a log of six devices: the seeds are those of `member-draw.ts`, they stand in the registers of an
 * authority whose root a signer signed, and each entry shows them as docs/SHOWN.md says. So what the program reads is what such a log really shows. What comes after the draw is in rust/private/groups-program/tests/drawn.rs.
 *
 * The 20 who validate are made up: only their places in the registers are changed, as `present` entries would.
 */
const PROGRAM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/groups.wasm', import.meta.url)))
const HOUR = VOTING_PERIODS.periodMs, MINUTE = 60_000, START = 500_000 * HOUR, MARGIN = 10 * MINUTE
/** Those who stand can be there for this hour first. */
const FIRST = START + 5 * HOUR
const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxArrayItems: 10_000, maxMapItems: 1_000, maxTextBytes: 1 << 16, maxBlobBytes: 1 << 20 }
const encode = encodeCanonicalCbor, decode = (bytes: Uint8Array) => decodeCanonicalCbor(bytes, LIMITS), big = (n: number) => BigInt(n)
const SEATS = ['bob', 'eve', 'fay', 'gus', 'sam'] as const, PEOPLE = ['ann', ...SEATS] as const
type Who = typeof PEOPLE[number]

const before = (number: Uint8Array): Uint8Array => sha256Sync(concatBytes(utf8('chronolog/groups/chain\0'), number))
/** The number of a seat for so many hours after the one before `FIRST`. */
const numberOf = (who: Who, hours: number): Uint8Array => { let at: Uint8Array = new Uint8Array(32).fill(PEOPLE.indexOf(who)); for (let n = hours; n < 20; n++) at = before(at); return at }

/** What those who validate have drawn for each hour, up to `last`. */
function drawnUntil(logId: string, last: number): ReadonlyMap<number, Validators> {
  const people = Array.from({ length: 20 }, (_, i) => ({ key: bytesToHex(sha256Sync(utf8(`validator ${i}`))) as Parameters<typeof afterStanding>[1], secret: new Uint8Array(32).fill(i + 1) }))
  const now: PresentVoters = { from: 0, seed: '0'.repeat(64), groups: [[people[0]!.key]], liars: 0 }, number = (secret: Uint8Array, from: number) => ownNumber(secret, logId, START, from, HOUR)
  const worked = (after: Validators | string): Validators => { if (typeof after === 'string') throw new Error(after); return after }
  let at: Validators = { standing: new Map(), draw: null, voters: [] }
  people.forEach(({ key, secret }, i) => { at = worked(afterStanding(at, key, `person ${i}`, { from: START, number: number(secret, START) }, START, HOUR)) })
  const all = new Map<number, Validators>()
  for (let from = START; from < last; from += HOUR) {
    const numbers = new Map(people.map(({ key, secret }) => [key as string, number(secret, from)]))
    at = worked(afterPresence(at, now, presenceOf(askedAt(at, now, from, HOUR), numbers, HOUR), () => true, { oneLiarIn: 4, groups: 1, periodMs: HOUR }))
    all.set(from + HOUR, at)
  }
  return all
}

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

async function openLog() {
  await preloadStateTree()
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() }), people = new Map(PEOPLE.map(who => [who, createLogIdentity()])), of = (who: Who) => people.get(who)!
  let t = START
  const { genesis, entries } = buildLogGenesis({
    creator: of('ann'), creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: SEATS.flatMap(who => [...admitAs(of(who).publicKeyHex, 'writer', who)]),
  })
  const sessions = new Map<Who, LogSession>()
  for (const who of PEOPLE) {
    const s = await LogSession.open({ logId: genesis.logId, genesis, identity: of(who), modules: { cas: store, sandbox }, now: () => t, store: new MemoryBytesStore() })
    await give(s, 'authority', entries)
    sessions.set(who, s)
  }
  const ann = sessions.get('ann')!, others = SEATS.map(who => sessions.get(who)!)
  t += 1
  const config = batchConfig(encode([big(HOUR), big(HOUR), [], [2n, false, 5n, new Uint8Array(16).fill(0xff)], big(MARGIN)]))
  expect(await ann.bindTopic({ topic: 'groups', module: `cas:sha256-${await store.put(PROGRAM, [], 'public')}`, interpreter: 'batch', config, initialState: await putGenesis(store, encode(new Map())) })).toMatchObject({ ok: true })
  for (const s of others) await reconcilePeerSessions(ann, s)
  const drawn = drawnUntil(genesis.logId, FIRST)

  type Shown = Awaited<ReturnType<LogSession['showRows']>>
  const log = {
    drawn,
    id: (who: Who): Uint8Array => new Uint8Array(hexToBytes(of(who).id)),
    put: (text: string): Promise<string> => store.put(utf8(text), [], 'public'),
    /** Rows of the authority as it is now, with what was drawn for the hour from `from` on. `by`: whoever says so. */
    async shows(paths: readonly (readonly string[])[], from: number | null = null, by: Who = 'ann'): Promise<Shown> {
      const now = ann.authority!.latest().registers, registers = from === null ? now : AuthorityRegisters.fromRecord({ ...now.toRecord(), validators: drawn.get(from)! })
      const base = { logId: genesis.logId, domain: 'authority', throughMs: t, before: [], cut: { throughMs: t, authorityMs: t }, stateRoot: authorityRoot(registers) } as unknown as LogCheckpointBase
      return ann.showRows(await saidBy(of(by), base), { registers }, paths.map(path => ({ path: ['registers', ...path], taker: null })), { self: true })
    },
    draw: (from: number, by?: Who): Promise<Shown> => log.shows(['from', 'seed', 'made'].map(part => ['v/validators', 'draw', part]), from, by),
    account: (who: Who): Promise<Shown> => log.shows([[`m/accounts/${of(who).id}`]]),
    /** What becomes of an entry, which all devices say alike. `at`: not before then. */
    async post(who: Who, entry: CborValue, { at = 0, content = [], shown }: { readonly at?: number; readonly content?: readonly string[]; readonly shown?: () => Promise<Shown> } = {}): Promise<string> {
      t = Math.max(t + 1, at)
      const s = sessions.get(who)!, { factId } = await s.authorCommand({ topic: 'groups', command: 'entry', input: encode(entry), content, ...(shown === undefined ? {} : { shown: await shown() }) })
      if (s !== ann) await reconcilePeerSessions(ann, s)
      for (const other of others) if (other !== s) await reconcilePeerSessions(ann, other)
      const said = [...sessions.values()].map(s => { const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!; return reason ?? outcome ?? 'undecided' })
      expect(new Set(said).size).toBe(1)
      return said[0]!
    },
    async read(who: Who, table: string, ...keys: readonly Uint8Array[]): Promise<CborValue> {
      const bytes = await sessions.get(who)!.query('groups', { name: 'groups/read/1', ask: encode([table, ...keys]) }) as Uint8Array
      return bytes.length === 0 ? null : decode(bytes)
    },
  }
  return log
}

let log: Awaited<ReturnType<typeof openLog>>
beforeAll(async () => { log = await openLog() }, 120_000)

it('the program takes a seed for open from just when the members begin to show its numbers', () => {
  // `HOUR`, `LEAD` and `seed_after` of rules.rs: who is there for an hour is counted until `MARGIN` before this
  const { callMs } = nextCall(VOTING_PERIODS, FIRST - HOUR - VOTING_PERIODS.noticeMs)
  expect(FIRST - HOUR - callMs).toBe(360_000)
  // And each of these seeds has numbers in it
  expect([...log.drawn.values()].map(({ draw }) => draw!.made)).toEqual([1, 2, 3, 4, 5])
  expect(new Set([...log.drawn.values()].map(({ draw }) => draw!.seed)).size).toBe(5)
})

it('a log draws a group by the seed of its own members, and its seats settle what came out', async () => {
  const stand = (who: Who): CborValue => ['stand', 'short', new Uint8Array(1_184).fill(9), new Uint8Array(32).fill(PEOPLE.indexOf(who)), numberOf(who, 0)]
  // Whose device it is stands in the authority. Another's row says nothing, and neither does a word of somebody who doesn't sign for the log
  expect([await log.post('bob', stand('bob')), await log.post('bob', stand('bob'), { shown: () => log.account('eve') })]).toEqual(['person', 'person'])
  expect(await log.post('bob', ['seed'], { shown: () => log.draw(FIRST - HOUR, 'bob') })).toBe('shown:word')
  for (const who of SEATS) expect(await log.post(who, stand(who), { shown: () => log.account(who) })).toBe('accepted')
  const [, person] = await log.read('ann', 'stand', log.id('bob')) as readonly CborValue[]
  expect(person).toEqual(new Uint8Array(sha256Sync(utf8('bob'))))

  const [work, circuit, dealing] = [await log.put('a work'), await log.put('a circuit'), await log.put('a dealing')]
  const json = utf8(canonicalJson({
    circuit: `cas:sha256-${circuit}`, gives: [1], maxFuel: 1_000, reply: `${'A'.repeat(1_579)}=`, run: 'a'.repeat(64), sealed: false, work: `cas:sha256-${work}`,
    runs: { group: { drawn: { c: 2, class: 'short', d: 0, n: 5, when: 'next' } }, mode: 'split', opens: [{ name: 'out', to: 'log' }], owners: [bytesToHex(log.id('ann'))], redos: 0, scheme: 'gr32-v1' },
  })), id = new Uint8Array(sha256Sync(concatBytes(utf8('chronolog-run-request/v1\0'), json)))
  const call = FIRST - 2 * HOUR, open = FIRST - HOUR, files = [work, circuit]
  // In a log that showed no seed yet
  expect(await log.post('ann', ['ask', json], { at: call, content: files })).toBe('no_seed')
  expect(await log.post('sam', ['seed'], { shown: () => log.draw(FIRST - HOUR) })).toBe('accepted')
  expect(await log.post('ann', ['ask', json], { content: files })).toBe('accepted')
  const there: CborValue = ['there', big(FIRST), SEATS.map(who => [log.id(who), numberOf(who, 1)])]
  expect([await log.post('ann', there), await log.post('bob', there), await log.post('bob', ['draw', id])]).toEqual(['accepted', 'again', 'no_seed'])

  // An hour later the members have drawn
  expect([await log.post('sam', ['seed'], { at: open, shown: () => log.draw(FIRST) }), await log.post('sam', ['seed'], { shown: () => log.draw(FIRST) })]).toEqual(['accepted', 'again'])
  const hour = new Uint8Array(8)
  new DataView(hour.buffer).setBigUint64(0, big(FIRST))
  expect(await log.read('eve', 'seed', hour)).toEqual(new Uint8Array(hexToBytes(log.drawn.get(FIRST)!.draw!.seed)))
  expect([await log.post('bob', there), await log.post('fay', ['draw', id]), await log.post('fay', ['draw', id])]).toEqual(['time', 'accepted', 'again'])
  const sits = await log.read('ann', 'sits', id, new Uint8Array(4)) as Uint8Array
  const seats = Array.from({ length: 5 }, (_, i) => SEATS.find(who => bytesToHex(log.id(who)) === bytesToHex(sits.slice(64 * i, 64 * i + 32)))!)
  expect([...seats].sort()).toEqual([...SEATS].sort())

  const outputs = await Promise.all(seats.map((_, i) => log.put(`what seat ${i} gives`)))
  const done: CborValue = ['word', id, 0n, ['done', ...outputs.map(hash => new Uint8Array(hexToBytes(hash)))]]
  expect([await log.post(seats[0]!, done), await log.post('ann', ['share', id, new Uint8Array(hexToBytes(dealing))], { content: [dealing] }), await log.post('ann', done)]).toEqual(['try', 'accepted', 'author'])
  for (const who of seats.slice(1, 4)) expect(await log.post(who, done)).toBe('accepted')
  expect([await log.post(seats[0]!, ['give', id], { content: [outputs[1]!] }), await log.post(seats[0]!, ['give', id], { content: [outputs[0]!] })]).toEqual(['content', 'accepted'])
  for (const who of PEOPLE) expect(await log.read(who, 'given', id, Uint8Array.of(0))).toBe(`cas:sha256-${outputs[0]!}`)
}, 240_000)
