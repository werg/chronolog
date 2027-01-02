import { bytesToHex, type CborValue, concatBytes, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { canonicalJson } from '@chronolog/protocol'
import { afterAll, beforeAll, expect, it } from 'vitest'
import { nextCall, VOTING_PERIODS } from '../../peer-session/src/periods.js'
import { big, FIRST, HOUR, numberOf as numberFor, openDrawnLog } from './groups-drawn-log.fixture.js'

/**
 * A group is drawn by the seed of the log's own members (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.3). The program `groups` as it is built, on a log of six devices: the seeds are those of `member-draw.ts`, they stand in the registers of an
 * authority whose root a signer signed, and each entry shows them as docs/SHOWN.md says (groups-drawn-log.fixture.ts). So what the program reads is what such a log really shows. What comes after the draw is in
 * rust/private/groups-program/tests/drawn.rs, and the seats that compute are in groups-program-drawn-seats.test.ts.
 */
const SEATS = ['bob', 'eve', 'fay', 'gus', 'sam'] as const, PEOPLE = ['ann', ...SEATS] as const
type Who = typeof PEOPLE[number]

/** The number of a seat for so many hours after the one before `FIRST`. */
const numberOf = (who: Who, hours: number): Uint8Array => numberFor(PEOPLE.indexOf(who), hours)

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

let log: Awaited<ReturnType<typeof openDrawnLog<typeof SEATS[number]>>>
beforeAll(async () => { log = await openDrawnLog(SEATS, sandbox) }, 120_000)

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

  const [work, circuit, dealing] = [await log.put(utf8('a work')), await log.put(utf8('a circuit')), await log.put(utf8('a dealing'))]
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

  const outputs = await Promise.all(seats.map((_, i) => log.put(utf8(`what seat ${i} gives`))))
  const done: CborValue = ['word', id, 0n, 0n, ['done', ...outputs.map(hash => new Uint8Array(hexToBytes(hash)))]]
  expect([await log.post(seats[0]!, done), await log.post('ann', ['share', id, new Uint8Array(hexToBytes(dealing))], { content: [dealing] }), await log.post('ann', done)]).toEqual(['try', 'accepted', 'author'])
  for (const who of seats.slice(1, 4)) expect(await log.post(who, done)).toBe('accepted')
  expect([await log.post(seats[0]!, ['give', id], { content: [outputs[1]!] }), await log.post(seats[0]!, ['give', id], { content: [outputs[0]!] })]).toEqual(['content', 'accepted'])
  for (const who of PEOPLE) expect(await log.read(who, 'given', id, Uint8Array.of(0))).toBe(`cas:sha256-${outputs[0]!}`)
}, 240_000)
