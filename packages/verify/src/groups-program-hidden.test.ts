import { bytesToHex, type CborValue, concatBytes, encodeCanonicalCbor as encode, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { ZkShownProof } from '@chronolog/kernel'
import { createInProcessSandbox } from '@chronolog/materializer'
import { canonicalJson } from '@chronolog/protocol'
import { afterAll, beforeAll, expect, it } from 'vitest'
import { askClaim, seasonEnd, type SeatClaim, standClaim } from '../../derivations/src/split/index.js'
import { big, FIRST, HOUR, numberOf as numberFor, openDrawnLog, START } from './groups-drawn-log.fixture.js'

/**
 * A group is asked for and drawn, and nobody who reads the log learns who asked or who computes (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7). The program `groups` as it is built, on a log that checks each proof (`zk-seat.wasm`) before the program
 * hears of it. All who write have a key that the log never saw, and the people are six others who wrote nothing but their secrets. What the program asks of a proof, one thing after the other, is in rust/private/groups-program/tests/names.rs.
 */
const NAMES = ['n1', 'n2', 'n3', 'n4', 'n5'] as const, KEYS = [...NAMES, 'later', 'asks', 'asks2'] as const
const PEOPLE = ['bob', 'eve', 'fay', 'gus', 'sam', 'tom'] as const
type Key = typeof KEYS[number]
type Person = typeof PEOPLE[number]
/** Whose name that is. */
const OF: Readonly<Record<typeof NAMES[number], Person>> = { n1: 'bob', n2: 'eve', n3: 'fay', n4: 'gus', n5: 'sam' }
const numberOf = (who: Key, hours: number): Uint8Array => numberFor(1 + KEYS.indexOf(who), hours)
const DAY = 24 * HOUR

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })
let log: Awaited<ReturnType<typeof openDrawnLog<Key, Person>>>
beforeAll(async () => { log = await openDrawnLog(KEYS, sandbox, { hidden: { members: PEOPLE } }) }, 240_000)

const stand = (who: Key): CborValue => ['stand', 'short', new Uint8Array(1_184).fill(9), new Uint8Array(32).fill(1 + KEYS.indexOf(who)), numberOf(who, 0)]
/** An entry of `who` with a proof of `person`. `change`: what the proof says otherwise. */
const shows = (who: Key, person: string, entry: CborValue, claimOf: (entry: Parameters<typeof standClaim>[1]) => SeatClaim, change: Partial<SeatClaim> = {}) =>
  ({ shown: () => log.proves(person, { ...claimOf({ author: log.id(who), payload: encode(entry), now: log.now() }), ...change }) })
const stands = (who: Key, person: string, entry = stand(who), change?: Partial<SeatClaim>) => log.post(who, entry, shows(who, person, entry, e => standClaim(log.place, e), change))

const requestOf = (who: Key, files: readonly string[], run: string): Uint8Array => utf8(canonicalJson({
  circuit: `cas:sha256-${files[1]!}`, gives: [1], maxFuel: 1_000, reply: `${'A'.repeat(1_579)}=`, run: run.repeat(64), sealed: false, work: `cas:sha256-${files[0]!}`,
  runs: { group: { drawn: { c: 2, class: 'short', d: 0, n: 5, when: 'next' } }, mode: 'split', opens: [{ name: 'out', to: 'reply' }], owners: [bytesToHex(log.id(who))], redos: 0, scheme: 'gr32-v1' },
}))

it('people stand, ask, are drawn and compute, and the log has nothing of who they are', async () => {
  // Nobody stands without a proof, with one for another key, or with their own about something else
  expect(await log.post('n1', stand('n1'))).toBe('person')
  const copied = log.proves('bob', standClaim(log.place, { author: log.id('n2'), payload: encode(stand('n1')), now: log.now() }))
  expect(await log.post('n1', stand('n1'), { shown: () => copied })).toBe('person')
  // That of another statement than it says is refused by the log itself
  const forged = async () => {
    const entry = stand('n1'), { rows: [part], keys } = await log.proves('bob', standClaim(log.place, { author: log.id('n1'), payload: encode(entry), now: log.now() }))
    const [zk, verifier, statement, ...rest] = part!.proof as ZkShownProof, other = statement.slice()
    // A byte of the mark
    other[40]! ^= 1
    return { rows: [{ ...part!, proof: [zk, verifier, other, ...rest] as const }], keys }
  }
  expect(await log.post('n1', stand('n1'), { shown: forged })).toBe('shown:proof')

  // Whoever came today waits, so that nobody is told apart by being new. They can prove when they came, and that isn't taken
  await log.comes('new')
  expect(await stands('later', 'new')).toBe('shown:proof')
  expect(await stands('later', 'new', stand('later'), { memberSinceMaxMinute: Math.ceil(log.now() / 60_000) })).toBe('person')

  for (const name of NAMES) expect(await stands(name, OF[name])).toBe('accepted')
  // A second name of one person takes the place of the first, and the mark is what shows that
  const personOf = async (who: Key) => (await log.read('ann', 'stand', log.id(who)) as readonly CborValue[] | null)?.[1]
  const mark = await personOf('n5')
  expect(await stands('later', 'sam')).toBe('accepted')
  expect([await personOf('n5'), await personOf('later')]).toEqual([undefined, mark])
  expect(await stands('n5', 'sam')).toBe('accepted')
  expect(new Set(await Promise.all(NAMES.map(async who => bytesToHex(await personOf(who) as Uint8Array)))).size).toBe(5)

  const files = [await log.put(utf8('a work')), await log.put(utf8('a circuit'))], dealing = await log.put(utf8('a dealing'))
  const call = FIRST - 2 * HOUR, open = FIRST - HOUR
  expect(await log.post('ann', ['seed'], { at: call, shown: () => log.draw(FIRST - HOUR) })).toBe('accepted')
  // Tom asks twice, with a key for each, and nothing in the log says that it was one person
  const asks = (who: Key, which: number, json: Uint8Array) => { const entry: CborValue = ['ask', json]; return log.post(who, entry, { content: files, ...shows(who, 'tom', entry, e => askClaim(log.place, which, e)) }) }
  const json = requestOf('asks', files, 'a'), id = sha256Sync(concatBytes(utf8('chronolog-run-request/v1\0'), json)), second = requestOf('asks2', files, 'b')
  expect(await log.post('asks', ['ask', json], { content: files })).toBe('person')
  expect([await asks('asks', 0, json), await asks('asks2', 0, second), await asks('asks2', 1, second)]).toEqual(['accepted', 'again', 'accepted'])

  expect(await log.post('n1', ['there', big(FIRST), NAMES.map(who => [log.id(who), numberOf(who, 1)])])).toBe('accepted')
  expect([await log.post('ann', ['seed'], { at: open, shown: () => log.draw(FIRST) }), await log.post('ann', ['draw', id])]).toEqual(['accepted', 'accepted'])
  const sits = await log.read('ann', 'sits', id, new Uint8Array(4)) as Uint8Array
  const seats = Array.from({ length: 5 }, (_, i) => NAMES.find(who => bytesToHex(log.id(who)) === bytesToHex(sits.slice(64 * i, 64 * i + 32)))!)
  expect([...seats].sort()).toEqual([...NAMES].sort())
  // The one key that is good for the request is that of the asker, whoever they are
  expect(await log.post('asks', ['share', id, hexToBytes(dealing)], { content: [dealing] })).toBe('accepted')
  const outputs = await Promise.all(seats.map((_, i) => log.put(utf8(`what seat ${i} gives`)))), done: CborValue = ['word', id, 0n, 0n, ['done', ...outputs.map(hexToBytes)]]
  for (const who of seats.slice(1, 4)) expect(await log.post(who, done)).toBe('accepted')
  expect(await log.post(seats[1]!, ['give', id], { content: [outputs[1]!] })).toBe('accepted')
  expect(await log.read('ann', 'given', id, Uint8Array.of(1))).toBe(`cas:sha256-${outputs[1]!}`)

  // What everybody can read of all that: no device, no account, and nothing that stands in a seat
  const entries = log.entries().map(bytesToHex)
  expect(entries.length).toBeGreaterThan(15)
  for (const person of PEOPLE) for (const told of log.tellsOf(person)) expect(entries.some(entry => entry.includes(bytesToHex(told))), person).toBe(false)
}, 600_000)

it('a name goes on over the end of a season with a new proof, and ends without one', async () => {
  const end = seasonEnd(START), prove: CborValue = ['prove']
  expect(end - START).toBeGreaterThan(7 * DAY)
  const proves = (who: Key, person: Person) => log.post(who, prove, shows(who, person, prove, e => standClaim(log.place, e)))
  const until = async (who: Key) => (await log.read('ann', 'chain', log.id(who)) as readonly CborValue[] | null)?.[6]
  expect([await until('n1'), await proves('n1', 'bob')]).toEqual([big(end), 'again'])
  // In the last week
  expect(await log.post('ann', ['lapsed', log.id('later')], { at: end - 7 * DAY })).toBe('unknown')
  expect([await proves('n1', 'eve'), await proves('n1', 'bob'), await until('n1'), await until('n2')]).toEqual(['person', 'accepted', big(end + 28 * DAY), big(end)])
  // n2 goes, and eve may stand with another name that day, for the next season
  expect([await log.post('ann', ['lapsed', log.id('n2')], { at: end }), await until('n2'), await stands('later', 'eve'), await until('later')]).toEqual(['accepted', undefined, 'accepted', big(end + 28 * DAY)])
}, 300_000)
