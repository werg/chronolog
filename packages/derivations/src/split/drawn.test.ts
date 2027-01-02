import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { computeBlobDagHash, MemoryBytesStore } from '@chronolog/records'
import type { DrawnRuns } from '../modes.js'
import { drawnEnding, engineGroup, openGroupDealing, type GroupShares } from './drawn.js'
import { readHead } from './frame.js'
import type { Ending } from './output.js'
import {
  computing, giveSplitOutput, openGroupOutput, readSplitRequest, sealGroupDealing, seatEntry, splitContext, splitDoneLeaf, splitEngine, splitRequest, splitRequestId, takeSplitSeat,
  type DrawnSeats, type SplitCarrier, type SplitEnd, type SplitEngine, type SplitRun,
} from './index.js'

/** Seven seats of which any three can read and five compute. That a log draws them and settles what comes out is in packages/verify/src/groups-program-drawn-seats.test.ts. */
const N = 7, C = 2, ASKER = 'a1'.repeat(32), NAMES = Array.from({ length: N }, (_, i) => `0${i + 1}`.repeat(32))
/** Two words of 64 bits and eight bits: the product of the words, the eight bits, and the product of the first two of them. */
const CIRCUIT = concatBytes(utf8('clgmix01'), Uint8Array.of(
  3, 64, 8, 64,
  2, /* wire 10 = 0 · 9 */ 2, 64, 1, 10, 1, /* wire 11 = 1 · 2 */ 2, 1, 1, 10, 9,
  3, 64, 1, 10, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1, 11,
))
const VALUES = [(1n << 63n) + 5n, 0b1010_0011n, 7n], RIGHT = [BigInt.asUintN(64, VALUES[0]! * 7n), 0b1010_0011n, 1n]

interface Keys { readonly publicKey: Uint8Array; readonly secretKey: Uint8Array }
let seats: Keys[], asker: Keys, engine: SplitEngine, run: SplitRun, dealing: Uint8Array
/** The third one stood no more when it was drawn. So seats 1, 2, 4, 5 and 6 compute, and the last stands by. */
const drawnOf = (without: readonly number[] = [2]): DrawnSeats => ({ asker: ASKER, names: NAMES, keys: seats.map((s, i) => without.includes(i) ? null : s.publicKey) })
const PLACES = [0, 1, 3, 4, 5]
const runs: DrawnRuns = { mode: 'split', scheme: 'gr32-v1', group: { drawn: { n: N, c: C, d: 2, class: 'short', when: 'next' } }, redos: 1, owners: [ASKER], opens: ['product', 'bits', 'both'].map(name => ({ name, to: 'reply' })) }

beforeAll(async () => {
  seats = NAMES.map(() => generateMlKemKeyPair())
  asker = generateMlKemKeyPair()
  engine = await splitEngine()
  const request = splitRequest({ run: '77'.repeat(32), sealed: false, maxFuel: 1_000, circuit: `cas:sha256-${computeBlobDagHash(CIRCUIT)}`, gives: [3], reply: bytesToBase64(asker.publicKey), runs }, `cas:sha256-${'5'.repeat(64)}`)
  run = { request, attempt: 0, circuit: CIRCUIT, drawn: drawnOf() }
  dealing = await sealGroupDealing(run, VALUES, engine)
})
const codeOf = async (what: () => unknown): Promise<unknown> => { try { await what() } catch (error) { return (error as { code?: unknown }).code ?? (error as Error).name } return null }

describe('a drawn group', () => {
  it('has the first seats with a key compute, and is refused where nothing here does it', async () => {
    expect(computing(run)).toEqual(PLACES)
    expect(engineGroup(run)).toEqual({ t: C, seats: [1, 2, 4, 5, 6] })
    expect(await codeOf(() => computing({ ...run, drawn: drawnOf([0, 1, 2]) }))).toBe('unsupported')
    expect(await codeOf(() => computing({ ...run, drawn: { ...drawnOf(), asker: NAMES[0]! } }))).toBe('unsupported')
    expect(await codeOf(() => computing({ request: run.request, attempt: 0, circuit: CIRCUIT }))).toBe('TypeError')
    // In later epochs the shares are others
    expect(await codeOf(() => splitContext({ ...run, attempt: 1 }))).toBe('RangeError')
    expect(await codeOf(() => readSplitRequest({ ...run.request, gives: [2, 1], runs: { ...runs, owners: [ASKER, 'b2'.repeat(32)] } }))).toBe('unsupported')
    // Another group is another run
    expect(splitContext({ ...run, drawn: drawnOf([6]) })).not.toEqual(splitContext(run))
  })

  it('has a dealing that each seat opens with its own key, for this group alone', async () => {
    for (const [place, seat] of PLACES.entries()) {
      await expect(openGroupDealing(run, dealing, place, seats[seat]!.secretKey, engine)).resolves.toBeDefined()
      expect(await codeOf(() => openGroupDealing(run, dealing, place, seats[6]!.secretKey, engine))).toBe('unreadable')
    }
    const names = [...NAMES.slice(0, -1), 'cc'.repeat(32)], secret = seats[5]!.secretKey, other = dealing.slice()
    expect(await codeOf(() => openGroupDealing({ ...run, drawn: { ...drawnOf(), names } }, dealing, 0, seats[0]!.secretKey, engine))).toBe('unreadable')
    expect(await codeOf(() => openGroupDealing(run, dealing.subarray(1), 4, secret, engine))).toBe('unreadable')
    // The last body is that of the seventh seat, and the one before it that of the sixth
    const body = 40 * (3 + 1) + 16
    other[other.length - body - 1]! ^= 1
    expect(await codeOf(() => openGroupDealing(run, other, 4, secret, engine))).toBe('unreadable')
    await expect(openGroupDealing(run, other, 3, seats[4]!.secretKey, engine)).resolves.toBeDefined()
    expect(await codeOf(() => sealGroupDealing(run, [1n, 256n, 1n], engine))).toBe('invalid_input')
  })
})

/** The engine alone, from the dealing to what it gives each seat, and each seat's round after it. */
async function checked(): Promise<{ readonly endings: readonly Ending[]; readonly told: readonly (readonly Uint8Array[])[] }> {
  const group = engineGroup(run)!, context = splitContext(run), empty = PLACES.map(() => new Uint8Array(0))
  const held: GroupShares[] = await Promise.all(PLACES.map((seat, place) => openGroupDealing(run, dealing, place, seats[seat]!.secretKey, engine)))
  const at = await Promise.all(held.map(({ inputs }, place) => engine.start({ group, place, context, seed: new Uint8Array(32).fill(place + 1), circuit: CIRCUIT, shares: inputs })))
  let inboxes: readonly (readonly Uint8Array[])[] = PLACES.map(() => empty)
  for (;;) {
    const said = await Promise.all(at.map((seat, place) => engine.step(seat, inboxes[place]!)))
    const going = said.flatMap(s => s.says === 'going' ? [s.messages] : [])
    if (going.length === PLACES.length) { inboxes = PLACES.map((_, to) => going.map(messages => messages[to]!)); continue }
    const endings = held.map(({ pads }, place) => drawnEnding(run, place, pads, engine))
    return { endings, told: await Promise.all(endings.map((ending, place) => { const s = said[place]!; if (s.says !== 'right') throw new Error(s.says); return ending.tells(s.shares) })) }
  }
}

describe('what comes out of a drawn group', () => {
  it('is the same file at each seat, which only the asker reads', async () => {
    const { endings, told } = await checked(), files: Uint8Array[] = []
    for (const [place, ending] of endings.entries()) {
      expect(await ending.hears(told.map(messages => messages[place]!))).toBe(null)
      files.push(await ending.output())
    }
    expect(new Set(files.map(bytesToHex)).size).toBe(1)
    expect(await openGroupOutput(run, dealing, files[0]!, asker.secretKey)).toEqual(RIGHT)
    expect(await codeOf(() => openGroupOutput(run, dealing, files[0]!, seats[0]!.secretKey))).toBe('unreadable')
    expect(await openGroupOutput(run, dealing, files[0]!.subarray(1), asker.secretKey)).toBe(null)
    // With other pads it is something else, so the file alone says nothing
    const again = await sealGroupDealing(run, VALUES, engine)
    expect(await openGroupOutput(run, again, files[0]!, asker.secretKey)).not.toEqual(RIGHT)
  })

  it('is right or nothing at every seat to which one tells something else, and the others don\'t suffer', async () => {
    const { endings, told } = await checked(), liar = 1, victim = 3
    // Each kind of number, in each of a share's five parts
    const size = told[liar]![victim]!.length, places = [4, 12, 20, 28, 36, size - 9, size - 1]
    for (const at of places) {
      const inbox = told.map(messages => messages[victim]!.slice())
      inbox[liar]![at]! ^= 1
      expect(await endings[victim]!.hears(inbox)).toEqual({ why: 'check', who: [] })
      await expect(endings[victim]!.output()).rejects.toThrow('SPLIT_ENGINE_GONE')
    }
    const short = told.map((messages, from) => from === liar ? new Uint8Array(3) : messages[victim]!)
    expect(await endings[victim]!.hears(short)).toEqual({ why: 'message', who: [liar] })
    for (const place of [0, 2, 4]) {
      expect(await endings[place]!.hears(told.map(messages => messages[place]!))).toBe(null)
      expect(await openGroupOutput(run, dealing, await endings[place]!.output(), asker.secretKey)).toEqual(RIGHT)
    }
  })
})

/** Everybody reaches everybody. */
function network(): SplitCarrier[] {
  const takers = PLACES.map(() => new Set<(frame: Uint8Array) => void>())
  return PLACES.map((_, place) => ({
    send(to, frame) {
      const copy = frame.slice()
      queueMicrotask(() => { for (const take of takers[to]!) take(copy) })
    },
    receive(take) {
      takers[place]!.add(take)
      return () => { takers[place]!.delete(take) }
    },
  }))
}
const sit = (place: number, carrier: SplitCarrier, store: MemoryBytesStore) => takeSplitSeat({
  run, place, secretKey: seats[PLACES[place]!]!.secretKey, seatKeys: PLACES.map(seat => seats[seat]!.publicKey), dealings: [dealing], carrier, engine, store, againMs: 20, waitMs: 30_000,
})
const outputsOf = (end: SplitEnd): readonly Uint8Array[] => { if (end.ended !== 'right') throw new Error(`stopped: ${end.why}`); return end.outputs }

it('a drawn seat says the same again after a crash, and gives only what was agreed on in its place', async () => {
  const rounds = Number((await engine.cost(CIRCUIT, engineGroup(run))).rounds), others = PLACES.length - 1
  // At the first message, in the middle, and as it shows its shares of the outputs
  for (const at of [1, Math.floor(rounds / 2) * others, rounds * others + 1]) {
    const ways = network(), stores = PLACES.map(() => new MemoryBytesStore()), told = new Map<string, string>()
    let sent = 0, first: ReturnType<typeof sit> | null = null
    const carrier: SplitCarrier = {
      receive: take => ways[1]!.receive(take),
      send(to, frame) {
        const head = readHead(frame)!
        if (head.kind === 'message') {
          const place = [to, head.round, head.piece].join(), text = bytesToHex(frame)
          expect(told.get(place) ?? text).toBe(text)
          told.set(place, text)
          if (++sent === at) first?.close()
        }
        ways[1]!.send(to, frame)
      },
    }
    const open = PLACES.flatMap((_, place) => place === 1 ? [] : [sit(place, ways[place]!, stores[place]!)])
    first = sit(1, carrier, stores[1]!)
    await first.done.catch((error: unknown) => { expect(String(error)).toContain('SPLIT_SEAT_CLOSED') })
    first.close()
    expect(sent).toBeGreaterThanOrEqual(at)
    const again = sit(1, carrier, stores[1]!), ends = [await again.done, ...await Promise.all(open.map(s => s.done))], [hash] = outputsOf(ends[0]!)
    for (const end of ends) expect(outputsOf(end)).toEqual(PLACES.map(() => hash))
    again.close()
    for (const s of open) s.close()

    const entry = seatEntry(run, ends[0]!), agreed = NAMES.map((_, seat) => PLACES.includes(seat) ? hash! : null)
    expect(entry).toEqual(['word', hexToBytes(splitRequestId(run.request)), 0n, ['done', ...agreed]])
    const kept = { run, place: 1, secretKey: seats[1]!.secretKey, store: stores[1]! }, given = await giveSplitOutput(kept, agreed)
    expect(given!.leaf).toEqual(splitDoneLeaf(run, agreed))
    expect(await openGroupOutput(run, dealing, given!.output, asker.secretKey)).toEqual(RIGHT)
    expect(await giveSplitOutput(kept, null)).toBe(null)
    expect(await giveSplitOutput(kept, agreed.map(h => h === null ? null : new Uint8Array(32)))).toBe(null)
  }
}, 120_000)
