import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { computeBlobDagHash, MemoryBytesStore } from '@chronolog/records'
import type { DrawnRuns } from '../modes.js'
import { drawnEnding, engineGroup, openGroupDealing, type GroupShares } from './drawn.js'
import { readHead } from './frame.js'
import { SplitJournal } from './journal.js'
import type { Ending } from './output.js'
import {
  computing, giveSplitOutput, nextOfTry, openGroupOutput, readSplitRequest, sealGroupDealing, seatEntry, splitContext, splitDoneLeaf, splitEngine, splitRequest, splitRequestId, takeSplitSeat,
  type DrawnSeats, type GroupTry, type SplitCarrier, type SplitEnd, type SplitEngine, type SplitRun,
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
const drawnOf = (without: readonly number[] = [2], out: readonly number[] = []): DrawnSeats => ({ asker: ASKER, names: NAMES, keys: seats.map((s, i) => without.includes(i) ? null : s.publicKey), out })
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
    // Who is out doesn't compute in the next try, and the last one steps in. The request allows no third one
    expect(computing({ ...run, attempt: 1, drawn: drawnOf([2], [3]) })).toEqual([0, 1, 4, 5, 6])
    expect(await codeOf(() => computing({ ...run, attempt: 1, drawn: drawnOf([2], [3, 4]) }))).toBe('unsupported')
    expect(splitContext({ ...run, attempt: 1 })).not.toEqual(splitContext(run))
    expect(await codeOf(() => splitContext({ ...run, attempt: 2 }))).toBe('RangeError')
    expect(await codeOf(() => readSplitRequest({ ...run.request, gives: [2, 1], runs: { ...runs, owners: [ASKER, 'b2'.repeat(32)] } }))).toBe('unsupported')
    // Another group is another run
    expect(splitContext({ ...run, drawn: drawnOf([6]) })).not.toEqual(splitContext(run))
  })

  it('has a dealing that each seat opens with its own key, for this group alone', async () => {
    for (const seat of PLACES) {
      const first = await openGroupDealing(run, dealing, seat, seats[seat]!.secretKey, engine), second = await openGroupDealing({ ...run, attempt: 1 }, dealing, seat, seats[seat]!.secretKey, engine)
      expect(await codeOf(() => openGroupDealing(run, dealing, seat, seats[6]!.secretKey, engine))).toBe('unreadable')
      // The inputs are the same in each try, and what stands behind them and the pads are not
      expect(second.inputs.subarray(4, 4 + 2 * 40)).toEqual(first.inputs.subarray(4, 4 + 2 * 40))
      expect([second.inputs.length, second.pads.length]).toEqual([first.inputs.length, first.pads.length])
      expect(second.inputs).not.toEqual(first.inputs)
      expect(second.pads).not.toEqual(first.pads)
    }
    const names = [...NAMES.slice(0, -1), 'cc'.repeat(32)], secret = seats[5]!.secretKey, other = dealing.slice()
    expect(await codeOf(() => openGroupDealing({ ...run, drawn: { ...drawnOf(), names } }, dealing, 0, seats[0]!.secretKey, engine))).toBe('unreadable')
    expect(await codeOf(() => openGroupDealing(run, dealing.subarray(1), 5, secret, engine))).toBe('unreadable')
    // The last body is that of the seventh seat, and the one before it that of the sixth
    // Two words and eight bits, and for each of two tries the pads of a word and nine bits, and 45 words and 2,880 bits that cover
    const body = 40 * (2 + 2 * 46 + Math.ceil((8 + 2 * 2_889) / 64)) + 16
    other[other.length - body - 1]! ^= 1
    expect(await codeOf(() => openGroupDealing(run, other, 5, secret, engine))).toBe('unreadable')
    await expect(openGroupDealing(run, other, 4, seats[4]!.secretKey, engine)).resolves.toBeDefined()
    expect(await codeOf(() => sealGroupDealing(run, [1n, 256n, 1n], engine))).toBe('invalid_input')
  })
})

/** The engine alone, from the dealing to what it gives each seat, and each seat's round after it. */
async function checked(): Promise<{ readonly endings: readonly Ending[]; readonly told: readonly (readonly Uint8Array[])[] }> {
  const group = engineGroup(run)!, context = splitContext(run), empty = PLACES.map(() => new Uint8Array(0))
  const held: GroupShares[] = await Promise.all(PLACES.map(seat => openGroupDealing(run, dealing, seat, seats[seat]!.secretKey, engine)))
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

/** All seats stopped after the last round, in which `shown[q][p]` is what place `q` showed place `p`, and say what comes next until nobody has more. Places in `vain` waited for somebody there, who named another one or null. What the group comes to, by three of them alike. */
async function judged(shown: readonly (readonly Uint8Array[])[], vain: Readonly<Record<number, readonly [of: number, named: number | null]>> = {}, files: Readonly<Record<number, Uint8Array>> = {}): Promise<readonly unknown[] | null> {
  const last = Number((await engine.cost(CIRCUIT, engineGroup(run))).rounds) + 1, context = splitContext(run), stores = NAMES.map(() => new MemoryBytesStore())
  for (const [place, seat] of PLACES.entries()) {
    const journal = new SplitJournal(stores[seat]!, context, place, seats[seat]!.secretKey, true), own = shown[place]!, waited = vain[place]
    if (waited === undefined) await journal.keepRound(last - 1, shown.map((to, q) => q === place ? new Uint8Array(0) : to[place]!))
    await journal.close(waited === undefined ? { keys: [], round: last, why: 'check', who: [], last: own, now: [], named: null } : { keys: [], round: last - 1, why: 'gone', who: [waited[0]], last: [], now: own, named: waited[1] })
  }
  const halts: (readonly [number | null] | null)[] = NAMES.map(() => null), told: (Uint8Array | null)[] = NAMES.map(() => null), words = new Map<number, string>(), log: GroupTry = { halts, told }
  for (let round = 0; round < 3; round++) {
    for (const seat of [0, 1, 3, 4, 5, 6]) {
      const move = await nextOfTry({ run, seat, secretKey: seats[seat]!.secretKey, engine, store: stores[seat]!, dealing }, log, false)
      if (move === null) continue
      const { entry } = move
      if (entry[0] === 'halt') halts[seat] = [entry[3] === null ? null : Number(entry[3])]
      else if (entry[0] === 'tell') told[seat] = files[PLACES.indexOf(seat)] ?? move.file
      else words.set(seat, entry[4].join())
    }
  }
  // The one that stood by says the same as those who computed
  expect(new Set(words.values()).size).toBeLessThan(2)
  expect([0, 6]).toContain(words.size)
  return words.get(6)?.split(',') ?? null
}

it('the seats of a drawn group find out who spoiled the last round', async () => {
  const { told } = await checked(), other = (shown: Uint8Array): Uint8Array => shown.map((b, i) => i === 4 ? b ^ 1 : b)
  const but = (liar: number, victims: readonly number[]) => told.map((to, q) => q === liar ? to.map((shown, p) => victims.includes(p) ? other(shown) : shown) : to)
  // Place 1 is seat 1, and place 3 is seat 4
  const [four, one] = ['4', '1']
  // It shows one another share than it says, and nobody can tell which of the two lies. What it says is here what place 0 got
  expect(await judged(but(3, [1]))).toEqual(['pair', one, four])
  // Three were shown another, and one of them at least is honest
  expect(await judged(but(3, [1, 2, 4]))).toEqual(['cheat', four])
  // The same wrong one to all: be it its fault or the asker's
  expect(await judged(but(3, [0, 1, 2, 4]))).toEqual(['gone', four])
  // One waits in vain, or says so. And where three do, it isn't said to have cheated
  expect(await judged(told, { 1: [3, null] })).toEqual(['pair', one, four])
  expect(await judged(told, { 0: [3, null], 1: [3, null], 2: [3, null] })).toEqual(['gone', four])
  // Two that say so of an honest one don't get it out alone
  expect(await judged(told, { 0: [3, null], 1: [3, null] })).toEqual(['pair', '0', four])
  // That one said that it waits for place 4, which is seat 5. One of the three lies. If three say so, an honest one does, and they stay
  expect(await judged(told, { 1: [3, 4] })).toEqual(['gone', one, four, '5'])
  expect(await judged(told, { 0: [3, 4], 1: [3, 4], 2: [3, 4] })).toEqual(['pair', four, '5'])
  // And nobody names somebody else than there are
  expect(await judged(told, { 1: [3, 9] })).toEqual(['cheat', one])
  // No statement at all
  expect(await judged(told, {}, { 3: new Uint8Array(3) })).toEqual(['cheat', four])
  // All fits. So nobody had a reason to stop, and the first one did
  expect(await judged(told)).toEqual(['cheat', '0'])
}, 120_000)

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
const sit = (place: number, carrier: SplitCarrier, store: MemoryBytesStore, waitMs = 30_000) => takeSplitSeat({
  run, place, secretKey: seats[PLACES[place]!]!.secretKey, seatKeys: PLACES.map(seat => seats[seat]!.publicKey), dealings: [dealing], carrier, engine, store, againMs: 20, waitMs,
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
    expect(entry).toEqual(['word', hexToBytes(splitRequestId(run.request)), 0n, 0n, ['done', ...agreed]])
    const kept = { run, place: 1, secretKey: seats[1]!.secretKey, store: stores[1]! }, given = await giveSplitOutput(kept, agreed)
    expect(given!.leaf).toEqual(splitDoneLeaf(run, agreed))
    expect(await openGroupOutput(run, dealing, given!.output, asker.secretKey)).toEqual(RIGHT)
    expect(await giveSplitOutput(kept, null)).toBe(null)
    expect(await giveSplitOutput(kept, agreed.map(h => h === null ? null : new Uint8Array(32)))).toBe(null)
  }
}, 120_000)

it('a drawn seat that waits hears for whom the other one waits', async () => {
  const ways = network(), stores = PLACES.map(() => new MemoryBytesStore()), [liar, victim] = [3, 1]
  // In the second round it sends its message to all but one
  const quiet: SplitCarrier = { receive: take => ways[liar]!.receive(take), send(to, frame) { const { kind, round } = readHead(frame)!; if (kind !== 'message' || to !== victim || round !== 1) ways[liar]!.send(to, frame) } }
  const open = PLACES.map((_, place) => sit(place, place === liar ? quiet : ways[place]!, stores[place]!, 3_000)), ends = await Promise.all(open.map(s => s.done))
  for (const s of open) s.close()
  const kept = (place: number) => new SplitJournal(stores[place]!, splitContext(run), place, seats[PLACES[place]!]!.secretKey, true).end()
  expect(ends[victim]).toMatchObject({ ended: 'stopped', why: 'gone', who: [liar] })
  expect(await kept(victim)).toMatchObject({ round: 1, named: null })
  for (const place of [0, 2, 4]) {
    expect(ends[place]).toMatchObject({ ended: 'stopped', why: 'gone', who: [victim] })
    expect(await kept(place)).toMatchObject({ round: 2, named: liar })
  }
}, 60_000)
