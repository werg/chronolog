import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker } from 'node:worker_threads'
import { build } from 'esbuild'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import { aes256GcmSealSync, generateMlKemKeyPair, mlkemSealBase } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { ownedTempDir } from '../../../../tools/lib/owned-temp.ts'
import { readRunRequest } from '../runs.js'
import { u32be } from './form.js'
import { readHead } from './frame.js'
import { sealSplitOutput } from './output.js'
import {
  circuitShape, forgetSplitSeat, linkWay, openDealing, openSplitOutput, readSplitRequest, sealDealing, SeatWays, splitDoneLeaf, splitDraftId, splitEngine, splitRequest, splitRequestId, streamWay,
  takeSplitSeat, workerEngine, type HeldParts, type SplitCarrier, type SplitDraft, type SplitEnd, type SplitEngine, type SplitPart, type SplitRun, type SplitSeat,
} from './index.js'

const sha = (bytes: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(bytes).digest())
const ref = (bytes: Uint8Array): string => `cas:sha256-${bytesToHex(sha(bytes))}`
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

interface Given { readonly carrier: SplitCarrier; readonly store?: MemoryBytesStore; readonly engine?: SplitEngine; readonly dealings?: readonly Uint8Array[]; readonly waitMs?: number; readonly of?: SplitRun; readonly deliver?: (output: Uint8Array) => void }
const sit = (place: number, { carrier, store = new MemoryBytesStore(), engine: on = engine, dealings: dealt = dealings, waitMs = 30_000, of = run, deliver }: Given): SplitSeat => takeSplitSeat({
  run: of, place, secretKey: seats[place]!.secretKey, seatKeys: seats.map(s => s.publicKey), dealings: dealt, carrier, engine: on, store, againMs: 20, waitMs, ...deliver === undefined ? {} : { deliver },
})
function outputsOf(ends: readonly SplitEnd[]): Uint8Array[] {
  return ends.map(end => {
    if (end.ended !== 'done') throw new Error(`stopped: ${end.why} ${end.who.join()}`)
    return end.output
  })
}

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
    const ways = network(n => n % 7 === 3), delivered: Uint8Array[] = [], open = ways.map((carrier, place) => sit(place, { carrier, deliver: output => { delivered[place] = output } }))
    const ends = await Promise.all(open.map(s => s.done)), outputs = outputsOf(ends)
    expect(delivered).toEqual(outputs)
    expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ values: RIGHT })
    const leaf = splitDoneLeaf(run, outputs.map(sha))
    for (const end of ends) expect(end.ended === 'done' && end.leaf).toEqual(leaf)
    for (const s of open) s.close()
    for (const w of ways) w.close()
  }, 60_000)

  it('say the same again after a crash, wherever it comes', async () => {
    const rounds = Number((await engine.cost(CIRCUIT)).rounds)
    for (const at of [1, 2, 5, rounds, 2 * rounds]) {
      const ways = network(), store = new MemoryBytesStore(), told = new Map<string, string>()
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
      const others = [0, 2].map(place => sit(place, { carrier: ways[place]! }))
      seat = sit(1, { carrier, store })
      // It may have been through already
      await seat.done.catch((error: unknown) => { expect(String(error)).toContain('SPLIT_SEAT_CLOSED') })
      seat.close()
      const again = sit(1, { carrier, store }), [first, third] = await Promise.all(others.map(s => s.done)), second = await again.done
      const outputs = outputsOf([first!, second, third!])
      expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ values: RIGHT })
      again.close()

      // Once more, when all is over: from the disk alone
      const last = sit(1, { carrier, store })
      expect(await last.done).toEqual(second)
      last.close()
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
      const ways = network(), open = ways.map((carrier, place) => sit(place, { carrier, ...place === 1 ? { engine: liar } : {} }))
      const ends = await Promise.all(open.map(s => s.done))
      expect(lied).toBe(true)
      expect([ends[0]!.ended, ends[2]!.ended]).toEqual(['stopped', 'stopped'])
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
    const next = { ...run, attempt: 1 }, dealt = await deal(1), open = ways.map((carrier, place) => sit(place, { carrier, of: next, dealings: dealt, ...place === 0 ? { store } : {} }))
    const outputs = outputsOf(await Promise.all(open.map(s => s.done)))
    expect(await openSplitOutput(next, outputs, asker.secretKey)).toEqual({ values: RIGHT })
    // For another attempt they are nothing
    expect(await openSplitOutput(run, outputs, asker.secretKey)).toEqual({ misfits: [0, 1, 2] })
    for (const s of open) s.close()
    for (const w of ways) w.close()
  }, 60_000)
})

it('an asker sees who sent shares that do not fit', async () => {
  // Zero as the three parts of every output
  const shares = (change: (raw: Uint8Array) => void = () => undefined): Uint8Array => {
    const raw = new Uint8Array(4 + 16 + 9)
    raw[0] = 1
    change(raw)
    return raw
  }
  const read = async (...raw: readonly (Uint8Array | null)[]) => openSplitOutput(run, await Promise.all(raw.map(async (r, place) => r === null ? null : await sealSplitOutput(run, place, r))), asker.secretKey)
  const both = shares(raw => { raw[4] = 1; raw[12] = 1 }), one = shares(raw => { raw[4] = 1 }), bit = shares(raw => { raw[20] = 2 })
  expect(await read(shares(), shares(), shares())).toEqual({ values: [0n, 0n, 0n] })
  expect(await read(shares(), both, shares())).toEqual({ misfits: [1] })
  expect(await read(shares(), one, shares())).toEqual({ misfits: [0, 1] })
  expect(await read(shares(), bit, shares())).toEqual({ misfits: [1, 2] })
  expect(await read(shares(), shares(), null)).toEqual({ misfits: [2] })
  expect(await read(shares(), shares(), new Uint8Array(3))).toEqual({ misfits: [2] })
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
  } finally { await thread.terminate() }
  await expect(there.cost(CIRCUIT)).rejects.toThrow('SPLIT_ENGINE_GONE')
}, 60_000)
