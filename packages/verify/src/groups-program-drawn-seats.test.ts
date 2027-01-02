import { bytesToBase64, bytesToHex, type CborValue, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { createInProcessSandbox } from '@chronolog/materializer'
import { MemoryBytesStore } from '@chronolog/records'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  computing, giveSplitOutput, openGroupOutput, parseSplitRequest, sealGroupDealing, seatEntry, splitEngine, splitRequest, splitRequestId, splitRequestText, takeSplitSeat,
  type DrawnSeats, type KeptSeat, type SplitCarrier, type SplitEnd, type SplitEngine, type SplitRun,
} from '../../derivations/src/split/index.js'
import { big, FIRST, HOUR, numberOf, openDrawnLog } from './groups-drawn-log.fixture.js'

/**
 * A run in a drawn group from the ask to what the asker reads (docs/PRIVATE_COMPUTE_PHASE2-4.md §6): people stand in a log, its members' seed draws six of them, the asker deals, five compute with the real engine, three say the same in the
 * log, one gives, and the asker opens. All of it goes through the program `groups` as it is built. Each device knows of the log only what its own session has. Any three of the six could read, so two may lie.
 */
const SEATS = ['bob', 'eve', 'fay', 'gus', 'sam', 'tom'] as const
type Seat = typeof SEATS[number]
type Who = Seat | 'ann'
const N = 6, C = 2

/** Two words of 64 bits and eight bits: the product of the words, the eight bits, and the product of the first two of them. */
const CIRCUIT = concatBytes(utf8('clgmix01'), Uint8Array.of(
  3, 64, 8, 64,
  2, /* wire 10 = 0 · 9 */ 2, 64, 1, 10, 1, /* wire 11 = 1 · 2 */ 2, 1, 1, 10, 9,
  3, 64, 1, 10, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1, 11,
))
type Data = readonly [bigint, bigint, bigint]
const rightOf = ([a, bits, b]: Data): readonly bigint[] => [BigInt.asUintN(64, a * b), bits, bits & bits >> 1n & 1n]

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })
let log: Awaited<ReturnType<typeof openDrawnLog<Seat>>>, engine: SplitEngine
/** Every key that somebody ever stood with. They keep the old ones. */
const keys = new Map<Seat, ReturnType<typeof generateMlKemKeyPair>[]>()

const provider = (who: Seat): Uint8Array => new Uint8Array(32).fill(1 + SEATS.indexOf(who))
/** Stands with a new key. */
async function stands(who: Seat): Promise<void> {
  const pair = generateMlKemKeyPair()
  keys.set(who, [...keys.get(who) ?? [], pair])
  expect(await log.post(who, ['stand', 'short', pair.publicKey, provider(who), numberOf(1 + SEATS.indexOf(who), 0)], { shown: () => log.account(who) })).toBe('accepted')
}

interface Asked { readonly id: Uint8Array; readonly replySecret: Uint8Array }
/** Ann asks for a group of her own data, with a key that is for this request alone. */
async function asks(): Promise<Asked> {
  const reply = generateMlKemKeyPair(), [work, circuit] = [await log.put(utf8('the public part')), await log.put(CIRCUIT)]
  const request = splitRequest({
    run: '77'.repeat(32), sealed: false, maxFuel: 1_000, circuit: `cas:sha256-${circuit}`, gives: [3], reply: bytesToBase64(reply.publicKey),
    runs: {
      mode: 'split', scheme: 'gr32-v1', group: { drawn: { n: N, c: C, d: 1, class: 'short', when: 'next' } }, redos: 0, owners: [bytesToHex(log.id('ann'))],
      opens: ['product', 'bits', 'both'].map(name => ({ name, to: 'reply' as const })),
    },
  }, `cas:sha256-${work}`)
  expect(await log.post('ann', ['ask', splitRequestText(request)], { content: [work, circuit] })).toBe('accepted')
  return { id: hexToBytes(splitRequestId(request)), replySecret: reply.secretKey }
}

const REQUESTS = ['whole', 'quiet', 'lie', 'mask', 'left'] as const
const asked = new Map<typeof REQUESTS[number], Asked>()

/** All of them are asked before anybody can know the seed, and each gets a draw of its own from it. */
beforeAll(async () => {
  engine = await splitEngine()
  log = await openDrawnLog(SEATS, sandbox)
  for (const who of SEATS) await stands(who)
  expect(await log.post('ann', ['seed'], { at: FIRST - 2 * HOUR, shown: () => log.draw(FIRST - HOUR) })).toBe('accepted')
  for (const name of REQUESTS) asked.set(name, await asks())
  expect(await log.post('ann', ['there', big(FIRST), SEATS.map(who => [log.id(who), numberOf(1 + SEATS.indexOf(who), 1)])])).toBe('accepted')
  expect(await log.post('ann', ['seed'], { at: FIRST - HOUR, shown: () => log.draw(FIRST) })).toBe('accepted')
}, 300_000)

const EPOCH = new Uint8Array(4)
/** What one device reads of a request and its group. */
async function found(who: Who, id: Uint8Array): Promise<{ readonly run: SplitRun; readonly names: readonly Seat[]; readonly agreed: readonly (Uint8Array | null)[] | null }> {
  const pieces: Uint8Array[] = []
  for (let n = 0; ; n++) {
    const piece = await log.read(who, 'request', id, Uint8Array.of(n))
    if (piece === null) break
    pieces.push(piece as Uint8Array)
  }
  const request = parseSplitRequest(concatBytes(...pieces)), row = await log.read(who, 'group', id) as readonly CborValue[], sits = await log.read(who, 'sits', id, EPOCH) as Uint8Array
  const ids = Array.from({ length: sits.length / 64 }, (_, i) => bytesToHex(sits.subarray(64 * i, 64 * i + 32)))
  const sealing: (Uint8Array | null)[] = []
  for (const seat of ids.keys()) sealing.push(await log.read(who, 'sealing', id, Uint8Array.of(seat)) as Uint8Array | null)
  const drawn: DrawnSeats = { asker: bytesToHex(row[0] as Uint8Array), names: ids, keys: sealing }
  return {
    run: { request, attempt: Number(row[11]), circuit: await log.file(request.circuit), drawn },
    names: ids.map(name => SEATS.find(seat => bytesToHex(log.id(seat)) === name)!), agreed: await log.read(who, 'outputs', id) as readonly (Uint8Array | null)[] | null,
  }
}

const draws = async ({ id }: Asked): Promise<void> => { expect(await log.post('bob', ['draw', id])).toBe('accepted') }
async function deals({ id }: Asked, data: Data): Promise<void> {
  const { run } = await found('ann', id), file = await log.put(await sealGroupDealing(run, data, engine))
  expect(await log.post('ann', ['share', id, hexToBytes(file)], { content: [file] })).toBe('accepted')
}

interface Sat { readonly who: Seat; readonly kept: KeptSeat; readonly end: SplitEnd }
/** Those who compute do so, each from what its own device has of the log. `with` gives somebody another engine. */
async function compute({ id }: Asked, engines: Partial<Record<number, SplitEngine>> = {}): Promise<readonly Sat[]> {
  const { run: seen, names } = await found('ann', id), places = computing(seen), takers = places.map(() => new Set<(frame: Uint8Array) => void>())
  const carrier = (place: number): SplitCarrier => ({
    send(to, frame) {
      const copy = frame.slice()
      queueMicrotask(() => { for (const take of takers[to]!) take(copy) })
    },
    receive(take) {
      takers[place]!.add(take)
      return () => { takers[place]!.delete(take) }
    },
  })
  const open = await Promise.all(places.map(async (seat, place) => {
    const who = names[seat]!, { run } = await found(who, id), seatKeys = computing(run).map(p => run.drawn!.keys[p]!)
    const { secretKey } = keys.get(who)!.find(pair => bytesToHex(pair.publicKey) === bytesToHex(seatKeys[place]!))!
    const kept: KeptSeat = { run, place, secretKey, store: new MemoryBytesStore() }
    const dealings = [await log.file(await log.read(who, 'shared', id, Uint8Array.of(0)))]
    return { who, kept, seat: takeSplitSeat({ ...kept, seatKeys, dealings, carrier: carrier(place), engine: engines[place] ?? engine, againMs: 50, waitMs: 60_000 }) }
  }))
  const ends = await Promise.all(open.map(({ seat }) => seat.done))
  for (const { seat } of open) seat.close()
  return open.map(({ who, kept }, place) => ({ who, kept, end: ends[place]! }))
}

const says = ({ who, kept, end }: Sat): Promise<string> => log.post(who, seatEntry(kept.run, end))
/** A seat gives what the log has enough seats' word for, and nothing otherwise. */
async function gives({ who, kept }: Sat, { id }: Asked): Promise<string | null> {
  const given = await giveSplitOutput(kept, (await found(who, id)).agreed)
  return given === null ? null : log.post(who, ['give', id], { content: [await log.put(given.output)] })
}
/** The asker takes the first that anybody gave. */
async function reads({ id, replySecret }: Asked): Promise<readonly bigint[] | null> {
  const { run } = await found('ann', id), dealing = await log.file(await log.read('ann', 'shared', id, Uint8Array.of(0)))
  for (let seat = 0; seat < N; seat++) {
    const ref = await log.read('ann', 'given', id, Uint8Array.of(seat))
    if (ref !== null) return openGroupOutput(run, dealing, await log.file(ref), replySecret)
  }
  return null
}

describe('a drawn group and the program `groups`', () => {
  it('bring a run from the draw to its output, which one seat gives after three agreed', async () => {
    const one = asked.get('whole')!, data: Data = [(1n << 63n) + 5n, 0b1010_0011n, 7n]
    await draws(one)
    const { run, names } = await found('ann', one.id)
    expect([...names].sort()).toEqual([...SEATS])
    // Whoever takes another key after the draw computes with that of the draw
    await stands(names[1]!)
    expect((await found('ann', one.id)).run).toEqual(run)
    await deals(one, data)

    const sat = await compute(one), hashes = sat.map(({ end }) => end.ended === 'right' ? end.outputs.map(bytesToHex) : [])
    // All of them have the same file, and the sixth stood by
    expect(new Set(hashes.flat()).size).toBe(1)
    expect(hashes.map(all => all.length)).toEqual([5, 5, 5, 5, 5])
    const by = names.find(who => !sat.some(s => s.who === who))!
    for (const s of sat.slice(0, C)) expect(await says(s)).toBe('accepted')
    // The word of two isn't enough: both may lie
    expect([(await found('ann', one.id)).agreed, await gives(sat[0]!, one), await reads(one)]).toEqual([null, null, null])
    expect(await says(sat[C]!)).toBe('accepted')
    expect((await found(by, one.id)).agreed).toEqual([...names.entries()].map(([seat]) => computing(run).includes(seat) ? hexToBytes(hashes[0]![0]!) : null))
    expect(await log.post(by, ['give', one.id])).toBe('content')

    // One who hadn't said anything gives it
    expect(await gives(sat[4]!, one)).toBe('accepted')
    expect(await reads(one)).toEqual(rightOf(data))

    // The log shows a file that says nothing without the asker's key for this request
    const dealing = await log.file(await log.read('bob', 'shared', one.id, Uint8Array.of(0))), given = (await giveSplitOutput(sat[4]!.kept, (await found('bob', one.id)).agreed))!.output
    await expect(openGroupOutput(run, dealing, given, asked.get('quiet')!.replySecret)).rejects.toThrow('unreadable')
  }, 300_000)

  it('leave the asker with the output where two agree with the others and give nothing, or say that something else came out', async () => {
    const one = asked.get('quiet')!, data: Data = [11n, 0b11n, 13n]
    await draws(one)
    await deals(one, data)
    const sat = await compute(one), other = await log.put(utf8('another output')), { run } = await found('ann', one.id), compute5 = computing(run)
    const lie: CborValue = ['word', one.id, 0n, ['done', ...Array.from({ length: N }, (_, seat) => compute5.includes(seat) ? hexToBytes(other) : null)]]
    for (const { who } of sat.slice(0, C)) expect(await log.post(who, lie)).toBe('accepted')
    for (const s of sat.slice(2, 4)) expect(await says(s)).toBe('accepted')
    expect((await found('ann', one.id)).agreed).toBe(null)
    expect(await says(sat[4]!)).toBe('accepted')
    // What they made up gets nowhere
    for (const { who } of sat.slice(0, C)) expect(await log.post(who, ['give', one.id], { content: [other] })).toBe('content')
    expect(await reads(one)).toBe(null)
    expect(await gives(sat[2]!, one)).toBe('accepted')
    expect(await reads(one)).toEqual(rightOf(data))
  }, 300_000)

  it('give nothing where two lie while they compute, and stop without a word in the log', async () => {
    const one = asked.get('lie')!
    await draws(one)
    await deals(one, [17n, 0b01n, 19n])
    const lies = (from: number): SplitEngine => {
      let round = 0
      return {
        ...engine,
        async step(seat, inbox) {
          const said = await engine.step(seat, inbox)
          return said.says !== 'going' || round++ !== from ? said : { says: 'going', messages: said.messages.map(m => m.map((b, i) => i === 0 ? b ^ 1 : b)) }
        },
      }
    }
    const sat = await compute(one, { 0: lies(1), 3: lies(2) })
    for (const s of [sat[1]!, sat[2]!, sat[4]!]) {
      expect(s.end.ended).toBe('stopped')
      expect(seatEntry(s.kept.run, s.end)).toBe(null)
      expect(await gives(s, one)).toBe(null)
    }
    expect((await found('ann', one.id)).agreed).toBe(null)
  }, 300_000)

  it('give nothing where one shows another share of what came out', async () => {
    const one = asked.get('mask')!
    await draws(one)
    await deals(one, [23n, 0b111n, 29n])
    const liar: SplitEngine = { ...engine, mask: async (circuit, shares, pads) => (await engine.mask(circuit, shares, pads)).map((b, i) => i === 4 ? b ^ 1 : b) }
    const sat = await compute(one, { 2: liar })
    for (const s of sat) expect(s.end).toMatchObject({ ended: 'stopped' })
    // Somebody saw it, and the others may have heard of that first
    expect(sat.some(({ end }) => end.ended === 'stopped' && end.why === 'check')).toBe(true)
    for (const s of sat) expect(await gives(s, one)).toBe(null)
  }, 300_000)

  it('compute without somebody who left before the draw', async () => {
    const one = asked.get('left')!, data: Data = [31n, 0b10n, 37n]
    expect(await log.post('gus', ['leave'])).toBe('accepted')
    await draws(one)
    const { run, names } = await found('ann', one.id), seat = names.indexOf('gus')
    expect(run.drawn!.keys.flatMap((key, i) => key === null ? [i] : [])).toEqual([seat])
    expect(computing(run)).toEqual([0, 1, 2, 3, 4, 5].filter(place => place !== seat))
    await deals(one, data)
    const sat = await compute(one)
    for (const s of sat.slice(0, C + 1)) expect(await says(s)).toBe('accepted')
    expect(await gives(sat[0]!, one)).toBe('accepted')
    expect(await reads(one)).toEqual(rightOf(data))
  }, 300_000)
})
