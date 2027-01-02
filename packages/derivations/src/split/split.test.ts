import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker } from 'node:worker_threads'
import { build } from 'esbuild'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { aes256GcmSealSync, generateMlKemKeyPair, mlkemSealBase } from '@chronolog/crypto'
import { computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { ownedTempDir } from '../../../../tools/lib/owned-temp.ts'
import { readRunRequest } from '../runs.js'
import { u32be } from './form.js'
import { readHead, sealFrame } from './frame.js'
import { SplitJournal } from './journal.js'
import { partNames, sealSplitOutput, type SeatShares } from './output.js'
import { PairKeys } from './pairs.js'
import { contentHash } from './request.js'
import {
  circuitShape, dealingNames, forgetSplitSeat, giveSplitOutput, linkWay, openDealing, openSplitOutput, parseSplitRequest, readSplitRequest, reasonOf, sealDealing, seatEntry, SeatWays, splitContext, splitDoneLeaf, splitDraftId,
  splitEngine, SplitFormatError, splitRequest, splitRequestId, splitRequestText, streamWay,
  takeSplitSeat, workerEngine, type HeldParts, type SplitCarrier, type SplitDraft, type SplitEnd, type SplitEngine, type SplitPart, type SplitRun, type SplitSeat,
} from './index.js'

const sha = (bytes: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(bytes).digest())
const ref = (bytes: Uint8Array): string => `cas:sha256-${computeBlobDagHash(bytes)}`
const OWNERS = ['a1'.repeat(32), 'b2'.repeat(32)], NAMED = ['01'.repeat(32), '02'.repeat(32), '03'.repeat(32)]

/** Two words of 64 bits and eight bits: the product of the words, the eight bits, and the product of the first two of them. */
const CIRCUIT = concatBytes(utf8('clgmix01'), Uint8Array.of(
  3, 64, 8, 64,
  2, /* wire 10 = 0 · 9 */ 2, 64, 1, 10, 1, /* wire 11 = 1 · 2 */ 2, 1, 1, 10, 9,
  3, 64, 1, 10, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1, 11,
))
const A = (1n << 63n) + 5n, BITS = 0b1010_0011n, B = 7n
const RIGHT = [BigInt.asUintN(64, A * B), BITS, 1n]

interface Keys { readonly publicKey: Uint8Array; readonly secretKey: Uint8Array }
let seats: Keys[], asker: Keys, engine: SplitEngine, run: SplitRun, dealings: Uint8Array[]
const draftOf = (reply: Uint8Array): SplitDraft => ({
  run: '77'.repeat(32), sealed: false, maxFuel: 1_000, circuit: ref(CIRCUIT), gives: [2, 1], reply: bytesToBase64(reply),
  runs: { mode: 'split', scheme: 'rep3-v1', group: { named: NAMED }, redos: 2, owners: OWNERS, opens: ['product', 'bits', 'both'].map(name => ({ name, to: 'reply' as const })) },
})
async function deal(attempt: number, to: SplitRun = run): Promise<Uint8Array[]> {
  const draft = splitDraftId(to.request), keys = seats.map(s => s.publicKey)
  return [await sealDealing({ draft, owner: OWNERS[0]!, attempt }, [64, 8], [A, BITS], keys), await sealDealing({ draft, owner: OWNERS[1]!, attempt }, [64], [B], keys)]
}

beforeAll(async () => {
  seats = [generateMlKemKeyPair(), generateMlKemKeyPair(), generateMlKemKeyPair()]
  asker = generateMlKemKeyPair()
  engine = await splitEngine()
  run = { request: splitRequest(draftOf(asker.publicKey), `cas:sha256-${'5'.repeat(64)}`), attempt: 0, circuit: CIRCUIT }
  dealings = await deal(0)
})

/** Both ends of a way between two seats. `loses` says which frames don't arrive. */
function pipe(loses: (n: number) => boolean) {
  let count = 0
  const end = () => {
    const waiting: Uint8Array[] = []
    let wake = (): void => undefined
    return {
      put(frame: Uint8Array): void {
        if (loses(count++)) return
        waiting.push(frame.slice())
        wake()
      },
      async *frames(signal?: AbortSignal): AsyncGenerator<Uint8Array> {
        signal?.addEventListener('abort', () => { wake() })
        while (signal?.aborted !== true) {
          const next = waiting.shift()
          if (next !== undefined) yield next
          else await new Promise<void>(resolve => { wake = resolve })
        }
      },
    }
  }
  const a = end(), b = end()
  return [{ out: b, in: a }, { out: a, in: b }] as const
}
/** 0 and 2 reach each other only through 1. One way is a link, the other a data stream. */
function network(loses: (n: number) => boolean = () => false): SeatWays[] {
  const ways = [0, 1, 2].map(place => new SeatWays(place)), [a, b] = pipe(loses), [c, d] = pipe(loses)
  const link = (e: typeof a) => linkWay({ send: async frame => { e.out.put(frame) }, frames: signal => e.in.frames(signal) })
  const stream = (e: typeof a) => streamWay({ send: frame => { e.out.put(frame) }, messages: signal => e.in.frames(signal) })
  ways[0]!.connect(1, link(a))
  ways[1]!.connect(0, link(b))
  ways[1]!.connect(2, stream(c))
  ways[2]!.connect(1, stream(d))
  return ways
}

interface Given { readonly carrier: SplitCarrier; readonly store?: MemoryBytesStore; readonly engine?: SplitEngine; readonly dealings?: readonly Uint8Array[]; readonly waitMs?: number; readonly of?: SplitRun }
const sit = (place: number, { carrier, store = new MemoryBytesStore(), engine: on = engine, dealings: dealt = dealings, waitMs = 30_000, of = run }: Given): SplitSeat => takeSplitSeat({
  run: of, place, secretKey: seats[place]!.secretKey, seatKeys: seats.map(s => s.publicKey), dealings: dealt, carrier, engine: on, store, againMs: 20, waitMs,
})
function hashesOf(end: SplitEnd): readonly Uint8Array[] {
  if (end.ended !== 'right') throw new Error(`stopped: ${end.why} ${end.who.join()}`)
  return end.outputs
}
/** What a seat gives once `agreed` is in the log. */
const gives = (place: number, store: MemoryBytesStore, agreed: readonly Uint8Array[] | null, of = run) => giveSplitOutput({ run: of, place, secretKey: seats[place]!.secretKey, store }, agreed)
/** The outputs of all three, who all heard the same. */
async function outputsOf(ends: readonly SplitEnd[], stores: readonly MemoryBytesStore[], of = run): Promise<Uint8Array[]> {
  const agreed = hashesOf(ends[0]!)
  for (const end of ends) expect(hashesOf(end)).toEqual(agreed)
  return Promise.all(stores.map(async (store, place) => (await gives(place, store, agreed, of))!.output))
}
/** Seat 1, which does as it should but that it sends `to` another message where `put` gives one. It is asked with the seat's disk. */
function lying(way: SplitCarrier, store: MemoryBytesStore, victim: number, put: (round: number, journal: SplitJournal) => Uint8Array | null | Promise<Uint8Array | null>): SplitCarrier {
  const { secretKey } = seats[1]!, context = splitContext(run), journal = new SplitJournal(store, context, 1, secretKey)
  return {
    receive: take => way.receive(take),
    send(to, frame) {
      void (async () => {
        const head = readHead(frame)!, text = to === victim && head.kind === 'message' ? await put(head.round, journal) : null
        if (text === null) { way.send(to, frame); return }
        const pairs = new PairKeys(context, 1, seats.map(s => s.publicKey), secretKey, [])
        // They are overwritten once the attempt ended, and stand in its end then
        pairs.restore(await journal.pairs().catch(() => null) ?? (await journal.end())!.keys)
        way.send(to, sealFrame(pairs.way(victim, 'out')!, context, head, text))
      })()
    },
  }
}
const disks = (): MemoryBytesStore[] => [new MemoryBytesStore(), new MemoryBytesStore(), new MemoryBytesStore()]

describe('a dealing', () => {
  const vectors = (JSON.parse(readFileSync(new URL('../../../../rust/private/shares/ref/vectors.json', import.meta.url), 'utf8')) as {
    split: { keys: string[]; draft: string; owner: string; words: string[]; bits: string[]; rest: string; names: string[]; bodyKey: string; bytes: string; length: string }
  }).split
  const sum = (parts: readonly SplitPart[]) => ({
    words: parts[0]!.words.map((x, i) => x + parts[1]!.words[i]! + parts[2]!.words[i]!),
    lanes: parts[0]!.lanes.map((x, i) => x ^ parts[1]!.lanes[i]! ^ parts[2]!.lanes[i]!),
  })
  const each = <T>(what: (seat: number) => Promise<T>): Promise<T[]> => Promise.all([1, 2, 3].map(what))

  it('is the one of rust/private/shares', async () => {
    const { draft, owner } = vectors, keys = vectors.keys.map(hexToBytes), attempt = 3
    const bound = concatBytes(hexToBytes(draft), hexToBytes(owner), u32be(attempt))
    const made = (boxes: readonly Uint8Array[], body: Uint8Array) => concatBytes(utf8('chronolog-split-dealing/v1\0'), bound, u32be(vectors.words.length), u32be(vectors.bits.length), ...vectors.names.map(hexToBytes), ...boxes, body)
    const blank = made([0xb0, 0xb1, 0xb2].map(b => new Uint8Array(1168).fill(b)), concatBytes(hexToBytes(vectors.rest), new Uint8Array(16).fill(0xee)))
    expect([blank.length, bytesToHex(sha(blank))]).toEqual([parseInt(vectors.length, 16), vectors.bytes])

    const boxes = await Promise.all(seats.map(async (seat, i) => {
      const { encapsulatedKey, ciphertext } = await mlkemSealBase(seat.publicKey, concatBytes(keys[i]!, keys[(i + 1) % 3]!), utf8('chronolog-split-box/v1'), concatBytes(bound, Uint8Array.of(i + 1)))
      return concatBytes(encapsulatedKey, ciphertext)
    }))
    const dealing = made(boxes, aes256GcmSealSync(hexToBytes(vectors.bodyKey), new Uint8Array(12), bound, hexToBytes(vectors.rest)))
    const widths = [...vectors.words.map(() => 64), 63, 63, 2]
    const held = await each(seat => openDealing(dealing, { draft, owner, attempt }, widths, seat, seats[seat - 1]!.secretKey))
    const hidden = sum(held.map(h => h.own))
    expect([...hidden.words]).toEqual(vectors.words.map(w => BigInt(`0x${w}`)))
    expect([...hidden.lanes]).toEqual(vectors.bits.map(w => BigInt(`0x${w}`)))
    held.forEach((h: HeldParts, i) => { expect(h.next).toEqual(held[(i + 1) % 3]!.own) })
  })

  it('opens to what was dealt, and to nobody else', async () => {
    const to = { draft: 'd0'.repeat(32), owner: OWNERS[0]!, attempt: 1 }, widths = [63, 64, 5, 32], values = [(1n << 62n) + 1n, 2n ** 64n - 1n, 0b10110n, 9n]
    const dealing = await sealDealing(to, widths, values, seats.map(s => s.publicKey))
    const held = await each(seat => openDealing(dealing, to, widths, seat, seats[seat - 1]!.secretKey)), { words, lanes } = sum(held.map(h => h.own))
    expect([...words]).toEqual([2n ** 64n - 1n, 9n])
    // 63 bits and the first of five, then the other four
    expect([...lanes]).toEqual([(1n << 62n) + 1n, 0b1011n])

    const unreadable = expect.objectContaining({ code: 'unreadable' }) as unknown
    await expect(openDealing(dealing, { ...to, attempt: 2 }, widths, 1, seats[0]!.secretKey)).rejects.toEqual(unreadable)
    await expect(openDealing(dealing, to, widths, 1, seats[1]!.secretKey)).rejects.toEqual(unreadable)
    await expect(openDealing(dealing, to, [...widths, 64], 1, seats[0]!.secretKey)).rejects.toEqual(unreadable)
    const other = dealing.slice()
    other[27 + 68 + 8]! ^= 1 // the name of the first part, which seats 1 and 3 have
    await expect(openDealing(other, to, widths, 1, seats[0]!.secretKey)).rejects.toEqual(unreadable)
    await expect(openDealing(other, to, widths, 2, seats[1]!.secretKey)).resolves.toBeDefined()
    expect(dealingNames(dealing)[0]).not.toEqual(dealingNames(other)[0])
    expect(dealingNames(dealing).slice(1)).toEqual(dealingNames(other).slice(1))
    expect(() => dealingNames(dealing.subarray(1))).toThrow('unreadable')
    await expect(sealDealing(to, [8], [256n], seats.map(s => s.publicKey))).rejects.toEqual(expect.objectContaining({ code: 'invalid_input' }))
  })
})

describe('a request', () => {
  it('is read as it was made, and not by the reader of trusted runs', () => {
    const { request } = run
    expect(readSplitRequest(JSON.parse(JSON.stringify(request)))).toEqual(request)
    expect(splitDraftId(request)).toBe(splitDraftId(draftOf(asker.publicKey)))
    expect(splitRequestId({ ...request, work: `cas:sha256-${'6'.repeat(64)}` })).not.toBe(splitRequestId(request))
    expect(splitDraftId({ ...request, gives: [1, 2] })).not.toBe(splitDraftId(request))
    expect(() => readRunRequest(request)).toThrow()
  })
  it('has one writing, which its id is the hash of', () => {
    const { request } = run, text = splitRequestText(request), written = new TextDecoder().decode(text)
    expect(parseSplitRequest(text)).toEqual(request)
    expect(splitRequestId(request)).toBe(bytesToHex(sha(concatBytes(utf8('chronolog-run-request/v1\0'), text))))
    expect(splitDraftId(request)).toBe(bytesToHex(sha(utf8(`chronolog-run-draft/v1\0${written.replace(`,"work":"${request.work}"`, '')}`))))
    for (const wrong of ['', 'null', ` ${written}`, written.replace('{', '{"format":"chronolog-run-request/v1",'), written.replace('"gives":[2,1],', ''), written.replace('[2,1]', '[2, 1]'), written.replace('[2,1]', '[2.0,1]')]) {
      expect(() => parseSplitRequest(utf8(wrong))).toThrow('invalid_request')
    }
  })
  it('names its circuit as a log does, also one of more than one piece', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const bytes of [CIRCUIT, new Uint8Array(200_000).fill(3)]) expect(bytesToHex(contentHash(bytes))).toBe((await putBlobDag(cas, bytes, 'public')).hash)
    expect(() => splitContext({ ...run, circuit: CIRCUIT.slice(1) })).toThrow('invalid_circuit')
  })
  it('is refused where something is missing, or nothing here does it', () => {
    const { request } = run, { runs } = request
    const code = (value: unknown): unknown => { try { readSplitRequest(value) } catch (error) { return (error as { code?: unknown }).code } return null }
    for (const wrong of [null, { ...request, more: 1 }, { ...request, sealed: true }, { ...request, gives: [3] }, { ...request, gives: [0, 3] }, { ...request, reply: request.reply.slice(4) }, { ...request, circuit: 'x' }, { ...request, runs: { ...runs, redos: 8 } }]) expect(code(wrong)).toBe('invalid_request')
    expect(code({ ...request, runs: { ...runs, opens: [{ name: 'product', to: 'log' }] } })).toBe('unsupported')
  })
  it('knows what its circuit takes and gives', () => {
    expect(circuitShape(CIRCUIT)).toEqual({ inputs: [64, 8, 64], outputs: [{ width: 64, word: true }, { width: 8, word: false }, { width: 1, word: false }] })
    for (const wrong of [CIRCUIT.subarray(0, -1), concatBytes(CIRCUIT, Uint8Array.of(0)), CIRCUIT.subarray(1)]) expect(() => circuitShape(wrong)).toThrow('invalid_circuit')
  })
})

describe('three seats', () => {
  it('give the output, one through another and with frames lost', async () => {
    const ways = network(n => n % 7 === 3), stores = disks(), open = ways.map((carrier, place) => sit(place, { carrier, store: stores[place]! }))
    const ends = await Promise.all(open.map(s => s.done)), agreed = hashesOf(ends[0]!)
    // Before two agreed there is nothing for the asker
    expect(await Promise.all(stores.map((store, place) => gives(place, store, null)))).toEqual([null, null, null])
    const outputs = await outputsOf(ends, stores)
    expect(outputs.map(contentHash)).toEqual(agreed)
    expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ values: RIGHT, misfits: [] })
    // Any two are enough, and one is not
    for (const missing of [0, 1, 2]) {
      expect(await openSplitOutput(run, outputs.map((o, place) => place === missing ? null : o), asker.secretKey)).toEqual({ values: RIGHT, misfits: [] })
      expect(await openSplitOutput(run, outputs.map((o, place) => place === missing ? o : null), asker.secretKey)).toEqual({ misfits: [0, 1, 2].filter(place => place !== missing) })
    }
    for (const [place, store] of stores.entries()) expect(await gives(place, store, agreed)).toEqual({ output: outputs[place], leaf: splitDoneLeaf(run, agreed) })
    // Nor where something else was agreed on in its place
    expect(await gives(0, stores[0]!, [agreed[1]!, agreed[0]!, agreed[2]!])).toBe(null)
    for (const s of open) s.close()
    for (const w of ways) w.close()
  }, 60_000)

  it('go by what was agreed on, where a liar tells each another hash', async () => {
    const ways = network(), stores = disks(), other = sha(utf8('another output'))
    // Seat 1 computes as it should, and tells seat 2 of an output that it doesn't have
    const liar = lying(ways[1]!, stores[1]!, 2, async (round, journal) => (await journal.end())?.round === round ? other : null)
    const open = ways.map((carrier, place) => sit(place, { carrier: place === 1 ? liar : carrier, store: stores[place]! }))
    const [first, second, third] = (await Promise.all(open.map(s => s.done))).map(hashesOf)
    expect(third).toEqual([first![0], other, first![2]])
    expect(second).toEqual(first)
    // Whichever of the two honest ones the liar agrees with in the log, both give, and say the same of the run
    for (const agreed of [first!, third!]) {
      const [a, c] = [await gives(0, stores[0]!, agreed), await gives(2, stores[2]!, agreed)]
      expect([a!.leaf, c!.leaf]).toEqual([splitDoneLeaf(run, agreed), splitDoneLeaf(run, agreed)])
    }
    // With the hash that it made up it has nothing to give, and the asker doesn't need it
    expect(await gives(1, stores[1]!, third!)).toBe(null)
    expect(await openSplitOutput(run, [(await gives(0, stores[0]!, third!))!.output, null, (await gives(2, stores[2]!, third!))!.output], asker.secretKey)).toEqual({ values: RIGHT, misfits: [] })
    for (const s of open) s.close()
    for (const w of ways) w.close()
  }, 60_000)

  it('seal nothing unless both others call the part that they lack the same', async () => {
    // The names are what the seats say in the last round before the sealed output
    const plain = network(), kept = disks(), all = plain.map((carrier, place) => sit(place, { carrier, store: kept[place]! }))
    await Promise.all(all.map(s => s.done))
    const last = (await new SplitJournal(kept[0]!, splitContext(run), 0, seats[0]!.secretKey).end())!.round - 1
    for (const s of all) s.close()
    for (const w of plain) w.close()
    for (const [text, end] of [[sha(utf8('another part')), { ended: 'stopped', why: 'check', who: [] }], [new Uint8Array(31), { ended: 'stopped', why: 'message', who: [1] }]] as const) {
      const ways = network(), stores = disks(), liar = lying(ways[1]!, stores[1]!, 2, round => round === last ? text : null)
      const open = ways.map((carrier, place) => sit(place, { carrier: place === 1 ? liar : carrier, store: stores[place]! })), ends = await Promise.all(open.map(s => s.done))
      expect(ends[2]).toEqual(end)
      // The other one was told the truth, and hears that somebody stopped
      expect(ends[0]).toMatchObject({ ended: 'stopped', why: 'told' })
      expect(seatEntry(run, ends[2]!)).toEqual(['fail', hexToBytes(splitRequestId(run.request)), 0n, end.why])
      expect(await gives(2, stores[2]!, [0, 1, 2].map(() => sha(utf8('anything'))))).toBe(null)
      for (const s of open) s.close()
      for (const w of ways) w.close()
    }
  }, 60_000)

  it('say the same again after a crash, wherever it comes', async () => {
    const rounds = Number((await engine.cost(CIRCUIT)).rounds)
    for (const at of [1, 2, 5, rounds, 2 * rounds]) {
      const ways = network(), stores = disks(), store = stores[1]!, told = new Map<string, string>()
      let sent = 0, seat: SplitSeat | null = null
      const carrier: SplitCarrier = {
        receive: take => ways[1]!.receive(take),
        send(to, frame) {
          const head = readHead(frame)!
          if (head.kind === 'message') {
            const place = [to, head.round, head.piece].join(), text = bytesToHex(frame)
            expect(told.get(place) ?? text).toBe(text)
            told.set(place, text)
            if (++sent === at) seat?.close()
          }
          ways[1]!.send(to, frame)
        },
      }
      const others = [0, 2].map(place => sit(place, { carrier: ways[place]!, store: stores[place]! }))
      seat = sit(1, { carrier, store })
      // It may have been through already
      await seat.done.catch((error: unknown) => { expect(String(error)).toContain('SPLIT_SEAT_CLOSED') })
      seat.close()
      const again = sit(1, { carrier, store }), [first, third] = await Promise.all(others.map(s => s.done)), second = await again.done
      const outputs = await outputsOf([first!, second, third!], stores)
      expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ values: RIGHT, misfits: [] })
      again.close()

      // Once more, when all is over: from the disk alone
      const last = sit(1, { carrier, store })
      expect(await last.done).toEqual(second)
      last.close()
      expect((await gives(1, store, hashesOf(second)))!.output).toEqual(outputs[1])
      await forgetSplitSeat({ run, place: 1, secretKey: seats[1]!.secretKey, store })
      expect(await store.keys()).toEqual([])
      for (const s of others) s.close()
      for (const w of ways) w.close()
    }
  }, 120_000)

  it('give nothing when one lies, and say nothing of why', async () => {
    const rounds = Number((await engine.cost(CIRCUIT)).rounds)
    for (const from of [1, Math.floor(rounds / 2), rounds - 1]) {
      let round = 0, lied = false
      const liar: SplitEngine = {
        ...engine,
        async step(seat, inbox) {
          const said = await engine.step(seat, inbox)
          if (said.says !== 'going' || lied || round++ < from || said.messages[0]!.length === 0) return said
          lied = true
          return { says: 'going', messages: said.messages.map(m => m.map((b, i) => i === 0 ? b ^ 1 : b)) }
        },
      }
      const ways = network(), stores = disks(), open = ways.map((carrier, place) => sit(place, { carrier, store: stores[place]!, ...place === 1 ? { engine: liar } : {} }))
      const ends = await Promise.all(open.map(s => s.done))
      expect(lied).toBe(true)
      expect([ends[0]!.ended, ends[2]!.ended]).toEqual(['stopped', 'stopped'])
      // Whatever somebody says was agreed on
      for (const place of [0, 2]) expect(await gives(place, stores[place]!, [0, 1, 2].map(() => sha(utf8('anything'))))).toBe(null)
      for (const s of open) s.close()
      for (const w of ways) w.close()
    }
  }, 120_000)

  it('stop for good when one is gone', async () => {
    const ways = network(), store = new MemoryBytesStore(), alone = sit(0, { carrier: ways[0]!, store, waitMs: 100 })
    const end = { ended: 'stopped', why: 'gone', who: [1, 2] }
    expect(await alone.done).toEqual(end)
    alone.close()
    const again = sit(0, { carrier: ways[0]!, store })
    expect(await again.done).toEqual(end)
    again.close()
    for (const w of ways) w.close()
  }, 60_000)

  it('begin an attempt with one dealing, and another attempt with another', async () => {
    const ways = network(), store = new MemoryBytesStore(), seat = sit(0, { carrier: ways[0]!, store })
    await expect.poll(async () => (await store.keys()).length, { timeout: 10_000 }).toBe(1)
    seat.close()
    await expect(seat.done).rejects.toThrow('SPLIT_SEAT_CLOSED')
    await expect(sit(0, { carrier: ways[0]!, store, dealings: await deal(0) }).done).rejects.toThrow('other_dealing')
    await expect(sit(0, { carrier: ways[0]!, store, of: { ...run, attempt: 1 } }).done).rejects.toThrow('unreadable')
    const next = { ...run, attempt: 1 }, dealt = await deal(1), stores = [store, new MemoryBytesStore(), new MemoryBytesStore()], open = ways.map((carrier, place) => sit(place, { carrier, of: next, dealings: dealt, store: stores[place]! }))
    const outputs = await outputsOf(await Promise.all(open.map(s => s.done)), stores, next)
    expect(await openSplitOutput(next, outputs, asker.secretKey)).toEqual({ values: RIGHT, misfits: [] })
    // For another attempt they are nothing
    expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ misfits: [0, 1, 2] })
    for (const s of open) s.close()
    for (const w of ways) w.close()
  }, 60_000)
})

describe('what an asker reads', () => {
  // Zero as the three parts of every output, and a blind for each part
  const shares = (change: (raw: Uint8Array) => void = () => undefined): Uint8Array => {
    const raw = new Uint8Array(4 + 16 + 9)
    raw[0] = 1
    change(raw)
    return raw
  }
  const BLINDS = [7, 8, 9].map(b => new Uint8Array(32).fill(b))
  const held = (place: number, raw: Uint8Array, blinds = BLINDS): SeatShares => ({ shares: raw, blinds: [blinds[place]!, blinds[(place + 1) % 3]!] })
  /** What an honest seat hears of the part that it lacks. */
  const lacked = (place: number): Uint8Array => partNames(run, (place + 1) % 3, held((place + 1) % 3, shares()))[place]!
  const sealed = (place: number, raw = shares(), name = lacked(place), blinds = BLINDS): Promise<Uint8Array> => sealSplitOutput(run, place, held(place, raw, blinds), name)
  const read = async (...all: readonly (Promise<Uint8Array> | null)[]) => openSplitOutput(run, await Promise.all(all.map(a => a ?? Promise.resolve(null))), asker.secretKey)
  const ZERO = [0n, 0n, 0n]

  it('is the same from any two honest seats, and both others call a part the same', async () => {
    for (const place of [0, 1, 2]) {
      const [one, other] = [(place + 1) % 3, (place + 2) % 3].map(p => partNames(run, p, held(p, shares())))
      expect(one![place]).toEqual(other![place])
      expect(one![(place + 1) % 3]).toHaveLength(0)
      expect(await read(...[0, 1, 2].map(p => p === place ? null : sealed(p)))).toEqual({ values: ZERO, misfits: [] })
    }
    expect(await read(sealed(0), sealed(1), sealed(2))).toEqual({ values: ZERO, misfits: [] })
  })

  it('is never what a liar made of it, and it is named once both others gave theirs', async () => {
    const own = shares(raw => { raw[4] = 1 }), next = shares(raw => { raw[12] = 1 }), both = shares(raw => { raw[4] = 1; raw[12] = 1 }), ownBit = shares(raw => { raw[20] = 1 }), nextBit = shares(raw => { raw[20] = 2 })
    for (const liar of [0, 1, 2]) {
      const a = (liar + 1) % 3, b = (liar + 2) % 3
      const lies: (() => Promise<Uint8Array>)[] = [
        ...[own, next, both, ownBit, nextBit].map(raw => () => sealed(liar, raw)),
        // Or another name of what it lacks, or another blind
        () => sealed(liar, shares(), sha(utf8('another part'))),
        () => sealed(liar, shares(), lacked(liar), BLINDS.map(() => new Uint8Array(32))),
      ]
      for (const lie of lies) {
        const all = [0, 1, 2].map(p => p === liar ? lie() : sealed(p))
        expect(await read(...all)).toEqual({ values: ZERO, misfits: [liar] })
        for (const missing of [a, b]) expect(await read(...all.map((o, p) => p === missing ? null : o))).toEqual({ misfits: [0, 1, 2].filter(p => p !== missing) })
      }
      expect(await read(...[0, 1, 2].map(p => p === liar ? Promise.resolve(new Uint8Array(3)) : sealed(p)))).toEqual({ values: ZERO, misfits: [liar] })
      expect(await read(...[0, 1, 2].map(p => p === a ? sealed(p) : null))).toEqual({ misfits: [0, 1, 2].filter(p => p !== a) })
    }
  })

  it('does not hang on bits beyond the width of an output', async () => {
    // The last output has one bit, in the last of the bytes
    expect(await read(sealed(0, shares(raw => { raw[28] = 0b100 })), sealed(1), null)).toEqual({ values: ZERO, misfits: [] })
  })
})

it('a refusal has the reason that the log has a word for', () => {
  const of = (code: ConstructorParameters<typeof SplitFormatError>[0]) => reasonOf(new SplitFormatError(code, 'x'))
  expect([of('invalid_circuit'), of('unreadable'), of('other_dealing'), of('unsupported'), of('invalid_request')]).toEqual(['other_circuit', 'unreadable', 'unreadable', 'terms', 'terms'])
  expect([of('invalid_input'), reasonOf(new Error('SPLIT_ENGINE_GONE')), reasonOf(null)]).toEqual([null, null, null])
  const id = hexToBytes(splitRequestId(run.request))
  expect(seatEntry({ ...run, attempt: 2 }, { ended: 'stopped', why: 'gone', who: [1, 2] })).toEqual(['gone', id, 2n, 1n])
  expect(seatEntry(run, { ended: 'right', outputs: [id] })).toEqual(['done', id, 0n, [id]])
})

it('the engine says the same in a worker, and a worker that ended fails what is asked of it', async () => {
  const file = join(ownedTempDir('chronolog-split-worker-'), 'worker.mjs')
  await build({ entryPoints: [fileURLToPath(new URL('./worker.ts', import.meta.url))], bundle: true, format: 'esm', platform: 'node', outfile: file })
  const thread = new Worker(file), there = workerEngine(thread)
  try {
    expect(await there.cost(CIRCUIT)).toEqual(await engine.cost(CIRCUIT))
    await expect(there.cost(Uint8Array.of(1))).rejects.toThrow('invalid_circuit')
    const start = { place: 0, context: sha(utf8('context')), seed: sha(utf8('seed')), circuit: CIRCUIT, shares: concatBytes(Uint8Array.of(2, 0, 0, 0), new Uint8Array(32 + 8)) }
    const [here, other] = [await engine.start(start), await there.start(start)], none = [0, 1, 2].map(() => new Uint8Array(0))
    expect(await there.step(other, none)).toEqual(await engine.step(here, none))
    engine.drop(here)
    there.drop(other)
    // Around a run of drawn seats: what is dealt comes out again, if all five show their shares in their order
    const group = { t: 2, seats: [1, 2, 3, 4, 5] }, dealt = { t: 2, n: 5, words: new BigUint64Array([7n]), bits: Uint8Array.of(1, 0, 1, 0, 0, 0, 0, 0, 1), keys: [sha(utf8('a')), sha(utf8('b'))] }
    expect(await there.cost(CIRCUIT, group)).toEqual(await engine.cost(CIRCUIT, group))
    const parts = await there.deal(dealt), texts = [...dealt.keys, ...parts], shares = await Promise.all(texts.map(text => there.held(1, 9, text)))
    expect(parts).toEqual(await engine.deal(dealt))
    expect(shares).toEqual(await Promise.all(texts.map(text => engine.held(1, 9, text))))
    expect(await there.held(1, 9, parts[0]!.subarray(1))).toBe(null)
    const none9 = new Uint8Array(4 + 40 + 9), shown = await Promise.all(shares.map(s => there.mask(CIRCUIT, s!, Uint8Array.of(1, ...none9.subarray(1)))))
    expect(await there.open(CIRCUIT, group, shown)).toEqual([7n, 0b101n, 1n])
    expect(await there.open(CIRCUIT, group, [...shown.slice(1), shown[0]!])).toBe(null)
  } finally { await thread.terminate() }
  await expect(there.cost(CIRCUIT)).rejects.toThrow('SPLIT_ENGINE_GONE')
}, 60_000)
