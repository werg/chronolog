import { readFileSync } from 'node:fs'
import { bytesToBase64, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  dealingNames, giveSplitOutput, openSplitOutput, parseSplitRequest, sealDealing, seatEntry, SPLIT_REASONS, splitDraftId, splitEngine, splitRequest, splitRequestId, splitRequestText, takeSplitSeat,
  type KeptSeat, type SplitCarrier, type SplitEnd, type SplitEngine, type SplitRequest, type SplitRun,
} from '../../derivations/src/split/index.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import { preloadStateTree } from '../../state-tree/src/index.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

/**
 * A run on split data from the ask to what the asker reads (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5 and §6.6): the seats of `@chronolog/derivations/split` with their engine, and the program `groups` as it is
 * built, in a log of five devices. The seats know of the log only what stands in it, and say there only what they know. Each half by itself is tested in split.test.ts and groups-program.property.test.ts.
 */
const PROGRAM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/groups.wasm', import.meta.url)))
const HOUR = 3_600_000, START = 500_000 * HOUR
const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxArrayItems: 10_000, maxMapItems: 1_000, maxTextBytes: 1 << 16, maxBlobBytes: 1 << 20 }
const encode = encodeCanonicalCbor, decode = (bytes: Uint8Array) => decodeCanonicalCbor(bytes, LIMITS)

/** An hour for the owners and two for the seats, anybody may ask, and three named seats will do. */
const CONFIG = encode([BigInt(HOUR), BigInt(2 * HOUR), [], [1n, true, 0n, new Uint8Array(16)], 0n, false, []])

/** Two words of 64 bits and eight bits: the product of the words, the eight bits, and the product of the first two of them. */
const CIRCUIT = concatBytes(utf8('clgmix01'), Uint8Array.of(
  3, 64, 8, 64,
  2, /* wire 10 = 0 · 9 */ 2, 64, 1, 10, 1, /* wire 11 = 1 · 2 */ 2, 1, 1, 10, 9,
  3, 64, 1, 10, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1, 11,
))
/** Ann gives a word and eight bits, and Bob a word. */
const OWNERS = [{ who: 'ann', widths: [64, 8] }, { who: 'bob', widths: [64] }] as const
type Data = readonly [readonly [bigint, bigint], readonly [bigint]]
const rightOf = ([[a, bits], [b]]: Data, misfits: readonly number[] = []) => ({ values: [BigInt.asUintN(64, a * b), bits, bits & bits >> 1n & 1n], misfits })

const PEOPLE = ['ann', 'bob', 'eve', 'fay', 'gus'] as const, SEATS = ['eve', 'fay', 'gus'] as const
type Who = typeof PEOPLE[number]
type Seat = typeof SEATS[number]
const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

/** The log, in which the three serve. */
async function openLog() {
  await preloadStateTree()
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const people = new Map(PEOPLE.map(who => [who, { identity: createLogIdentity(), keys: generateMlKemKeyPair() }])), of = (who: Who) => people.get(who)!
  let t = START
  const { genesis, entries } = buildLogGenesis({
    creator: of('ann').identity, creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: PEOPLE.slice(1).flatMap(who => [...admitAs(of(who).identity.publicKeyHex, 'writer', who)]),
  })
  const sessions = new Map<Who, LogSession>()
  for (const who of PEOPLE) {
    const s = await LogSession.open({ logId: genesis.logId, genesis, identity: of(who).identity, modules: { cas: store, sandbox }, now: () => t, store: new MemoryBytesStore() })
    await give(s, 'authority', entries)
    sessions.set(who, s)
  }
  const ann = sessions.get('ann')!, others = PEOPLE.slice(1).map(who => sessions.get(who)!)
  const put = async (bytes: Uint8Array) => (await putBlobDag(store, bytes, 'public')).hash
  t += 1
  const config = batchConfig(CONFIG)
  expect(await ann.bindTopic({ topic: 'groups', module: `cas:sha256-${await store.put(PROGRAM, [], 'public')}`, interpreter: 'batch', config, initialState: await putGenesis(store, encode(new Map())) })).toMatchObject({ ok: true })
  for (const s of others) await reconcilePeerSessions(ann, s)

  const log = {
    put,
    id: (who: Who): string => of(who).identity.id,
    keys: (who: Who) => of(who).keys,
    /** What becomes of an entry, which all devices say alike. */
    async post(who: Who, entry: CborValue, content: readonly string[] = []): Promise<string> {
      t += 1
      const s = sessions.get(who)!, { factId } = await s.authorCommand({ topic: 'groups', command: 'entry', input: encode(entry), content })
      if (s !== ann) await reconcilePeerSessions(ann, s)
      for (const other of others) if (other !== s) await reconcilePeerSessions(ann, other)
      const said = [...sessions.values()].map(s => { const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!; return reason ?? outcome ?? 'undecided' })
      expect(new Set(said).size).toBe(1)
      return said[0]!
    },
    /** A row as this person's device has it. The log has no signers, so what stands there is as final as it gets. */
    async read(who: Who, table: string, ...keys: readonly Uint8Array[]): Promise<CborValue> {
      const bytes = await sessions.get(who)!.query('groups', { name: 'groups/read/1', ask: encode([table, ...keys]) }) as Uint8Array
      return bytes.length === 0 ? null : decode(bytes)
    },
    /** The numbers that the program goes by. */
    config: (who: Who): Promise<Uint8Array> => sessions.get(who)!.query('groups', { name: 'groups/config/1', ask: encode(null) }) as Promise<Uint8Array>,
    async file(ref: CborValue): Promise<Uint8Array> {
      const bytes = await readBlobDag(store, parseCasRef(ref as string), 'public')
      if (bytes === null) throw new Error('the log lacks a file')
      return bytes
    },
  }
  for (const who of SEATS) expect(await log.post(who, ['serve', of(who).keys.publicKey, null])).toBe('accepted')
  return log
}

let log: Awaited<ReturnType<typeof openLog>>, engine: SplitEngine
beforeAll(async () => {
  log = await openLog()
  engine = await splitEngine()
}, 120_000)

/** What one device reads of a request: itself, and the fields of its row `run` that count here. */
async function found(who: Who, id: Uint8Array): Promise<{ readonly request: SplitRequest; readonly attempt: number; readonly agreed: readonly Uint8Array[] | null }> {
  const pieces: Uint8Array[] = []
  for (let n = 0; ; n++) {
    const piece = await log.read(who, 'request', id, Uint8Array.of(n))
    if (piece === null) break
    pieces.push(piece as Uint8Array)
  }
  const row = await log.read(who, 'run', id) as readonly CborValue[]
  return { request: parseSplitRequest(concatBytes(...pieces)), attempt: Number(row[5]), agreed: row[9] as readonly Uint8Array[] | null }
}

/** Ann asks, and gets a key that is for this request alone. */
async function asks(redos: number) {
  const reply = generateMlKemKeyPair(), [work, circuit] = [await log.put(utf8('the public part')), await log.put(CIRCUIT)]
  const request = splitRequest({
    run: '77'.repeat(32), sealed: false, maxFuel: 1_000, circuit: `cas:sha256-${circuit}`, gives: OWNERS.map(o => o.widths.length), reply: bytesToBase64(reply.publicKey),
    runs: { mode: 'split', scheme: 'rep3-v1', group: { named: SEATS.map(log.id) }, redos, owners: OWNERS.map(o => log.id(o.who)), opens: ['product', 'bits', 'both'].map(name => ({ name, to: 'reply' as const })) },
  }, `cas:sha256-${work}`)
  expect(await log.post('ann', ['ask', splitRequestText(request)], [work, circuit])).toBe('accepted')
  // Both have the same name for it, and for what its dealings are bound to
  const id = hexToBytes(splitRequestId(request))
  expect((await found('gus', id)).request).toEqual(request)
  expect(await log.read('gus', 'past', hexToBytes(splitDraftId(request)))).toBe(true)
  return { id, request, reply }
}

/** The keys with which the seats served when the request was asked. Owners seal to them, and the seats know each other by them. */
const seatKeysOf = async (who: Who, id: Uint8Array): Promise<readonly Uint8Array[]> => await log.read(who, 'keys', id) as readonly Uint8Array[]

async function deal(id: Uint8Array, attempt: number, data: Data): Promise<void> {
  const { request } = await found('ann', id), draft = splitDraftId(request)
  const seatKeys = await seatKeysOf('ann', id)
  for (const [i, { who, widths }] of OWNERS.entries()) {
    const dealing = await sealDealing({ draft, owner: log.id(who), attempt }, widths, data[i]!, seatKeys), file = await log.put(dealing)
    expect(await log.post(who, ['deal', id, BigInt(attempt), dealingNames(dealing), hexToBytes(file)], [file])).toBe('accepted')
  }
}

/** The three compute the attempt that runs, each from what its own device has of the log. What they keep is given back with how they ended. */
async function compute(id: Uint8Array): Promise<{ readonly kept: Readonly<Record<Seat, KeptSeat>>; readonly ends: readonly SplitEnd[] }> {
  const takers = SEATS.map(() => new Set<(frame: Uint8Array) => void>())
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
  const open = await Promise.all(SEATS.map(async (who, place) => {
    const { request, attempt } = await found(who, id), run: SplitRun = { request, attempt, circuit: await log.file(request.circuit) }
    const seatKeys = await seatKeysOf(who, id)
    const dealings = await Promise.all(request.runs.owners.map(async (_, owner) => {
      const [ref, names] = await log.read(who, 'dealt', id, Uint8Array.of(attempt, owner)) as readonly CborValue[], dealing = await log.file(ref!)
      expect(dealingNames(dealing)).toEqual(names)
      return dealing
    }))
    const kept: KeptSeat = { run, place, secretKey: log.keys(who).secretKey, store: new MemoryBytesStore() }
    return { who, kept, seat: takeSplitSeat({ ...kept, seatKeys, dealings, carrier: carrier(place), engine, againMs: 50, waitMs: 30_000 }) }
  }))
  const ends = await Promise.all(open.map(({ seat }) => seat.done))
  for (const { seat } of open) seat.close()
  return { kept: Object.fromEntries(open.map(({ who, kept }) => [who, kept])) as Record<Seat, KeptSeat>, ends }
}
const hashesOf = (end: SplitEnd): readonly Uint8Array[] => {
  if (end.ended !== 'right') throw new Error(`stopped: ${end.why} ${end.who.join()}`)
  return end.outputs
}

/** A seat gives what the log has two seats' word for, and nothing otherwise. */
async function gives(who: Seat, id: Uint8Array, kept: KeptSeat): Promise<string | null> {
  const given = await giveSplitOutput(kept, (await found(who, id)).agreed)
  if (given === null) return null
  return log.post(who, ['give', id], [await log.put(given.output)])
}
/** The asker reads what the seats gave. */
async function reads(id: Uint8Array, run: SplitRun, replySecret: Uint8Array) {
  const sealed = await Promise.all(SEATS.map(async (_, place) => {
    const ref = await log.read('ann', 'given', id, Uint8Array.of(place))
    return ref === null ? null : log.file(ref)
  }))
  return openSplitOutput(run, sealed, replySecret)
}

describe('three seats and the program `groups`', () => {
  it('bring a run from the ask to its output', async () => {
    const { id, reply } = await asks(0), data: Data = [[(1n << 63n) + 5n, 0b1010_0011n], [7n]]
    await deal(id, 0, data)
    const { kept, ends } = await compute(id), heard = ends.map(hashesOf)
    expect(heard).toEqual([heard[0], heard[0], heard[0]])

    const done = (place: number): CborValue => seatEntry(kept.eve.run, ends[place]!)
    expect(await gives('eve', id, kept.eve)).toBe(null)
    expect(await log.post('eve', done(0))).toBe('accepted')
    // One seat's word isn't enough
    expect([(await found('eve', id)).agreed, await gives('eve', id, kept.eve)]).toEqual([null, null])
    expect(await log.post('gus', done(2))).toBe('accepted')
    expect((await found('fay', id)).agreed).toEqual(heard[0])

    expect(await gives('eve', id, kept.eve)).toBe('accepted')
    expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual({ misfits: [1, 2] })
    // Two are enough, whether or not the third ever gives
    expect(await gives('fay', id, kept.fay)).toBe('accepted')
    expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual(rightOf(data))
    expect(await gives('gus', id, kept.gus)).toBe('accepted')
    expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual(rightOf(data))
  }, 180_000)

  it('give one output for one request, also where a seat ends an attempt whose checks all passed', async () => {
    const { id, reply } = await asks(1), first: Data = [[11n, 0b11n], [13n]], second: Data = [[17n, 0b01n], [19n]]
    await deal(id, 0, first)
    const one = await compute(id), heard = one.ends.map(hashesOf)

    // The third seat works with the asker. It computed as it should, and now that there is an output it says that it went wrong
    expect(await log.post('eve', ['done', id, 0n, [...heard[0]!]])).toBe('accepted')
    expect(await log.post('gus', ['fail', id, 0n, 'check'])).toBe('accepted')
    expect(await log.post('fay', ['done', id, 0n, [...heard[1]!]])).toBe('over')
    // All that the two have is that seat's own part: the others gave nothing, neither in the log nor beside it
    expect([await gives('eve', id, one.kept.eve), await gives('fay', id, one.kept.fay)]).toEqual([null, null])
    for (const end of one.ends) expect(end).toEqual({ ended: 'right', outputs: heard[0] })
    const own = (await giveSplitOutput(one.kept.gus, heard[2]!))!.output
    expect(await log.post('gus', ['give', id], [await log.put(own)])).toBe('running')
    expect(await openSplitOutput(one.kept.gus.run, [null, null, own], reply.secretKey)).toEqual({ misfits: [0, 1] })

    // The next attempt runs on other data, and its output is the only one there is
    expect(await log.post('ann', ['again', id, 0n])).toBe('accepted')
    await deal(id, 1, second)
    const two = await compute(id)
    for (const [place, who] of (['eve', 'fay'] as const).entries()) expect(await log.post(who, ['done', id, 1n, [...hashesOf(two.ends[place]!)]])).toBe('accepted')
    expect(await log.post('gus', ['fail', id, 1n, 'check'])).toBe('over')
    for (const who of SEATS) {
      // What was agreed on is nothing for the attempt before
      expect(await gives(who, id, one.kept[who])).toBe(null)
      expect(await gives(who, id, two.kept[who])).toBe('accepted')
    }
    expect(await reads(id, two.kept.eve.run, reply.secretKey)).toEqual(rightOf(second))
    expect(await reads(id, one.kept.eve.run, reply.secretKey)).toEqual({ misfits: [0, 1, 2] })
  }, 240_000)

  it.each(SEATS.map((who, place) => [who, place] as const))('leave nobody without an output that was agreed on, where %s keeps its own back or makes up another', async (liar, place) => {
    const { id, reply } = await asks(0), data: Data = [[23n, 0b111n], [29n]], honest = SEATS.filter(who => who !== liar)
    await deal(id, 0, data)
    const { kept, ends } = await compute(id)
    // It agrees with one of the two, and then goes silent
    expect(await log.post(liar, seatEntry(kept[liar].run, ends[place]!))).toBe('accepted')
    expect(await log.post(honest[0]!, seatEntry(kept[honest[0]!].run, ends[SEATS.indexOf(honest[0]!)]!))).toBe('accepted')
    // What it made up doesn't get into the log, and with one that isn't its own it fits nobody
    expect(await log.post(liar, ['give', id], [await log.put(utf8(`anything of ${liar}`))])).not.toBe('accepted')
    expect(await log.read('ann', 'given', id, Uint8Array.of(place))).toBe(null)
    expect(await gives(honest[0]!, id, kept[honest[0]!])).toBe('accepted')
    expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual({ misfits: SEATS.map((_, i) => i).filter(i => i !== SEATS.indexOf(honest[0]!)) })
    expect(await gives(honest[1]!, id, kept[honest[1]!])).toBe('accepted')
    expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual(rightOf(data))
    const agreed = (await found('ann', id)).agreed, sealed = await Promise.all(SEATS.map(async who => who === liar ? utf8('anything') : (await giveSplitOutput(kept[who], agreed))!.output))
    expect(await openSplitOutput(kept.eve.run, sealed, reply.secretKey)).toEqual(rightOf(data, [place]))
  }, 240_000)

  it('go through with the keys of the ask, whoever left or serves with another one since', async () => {
    const { id, reply } = await asks(0), data: Data = [[31n, 0b10n], [37n]], then = await seatKeysOf('ann', id), other = generateMlKemKeyPair()
    expect(then).toEqual(SEATS.map(who => log.keys(who).publicKey))
    expect([await log.post('eve', ['leave']), await log.post('fay', ['serve', other.publicKey, null])]).toEqual(['accepted', 'accepted'])
    try {
      // Before anybody dealt, and everybody still sees the three of then
      for (const who of PEOPLE) expect(await seatKeysOf(who, id)).toEqual(then)
      await deal(id, 0, data)
      const { kept, ends } = await compute(id)
      for (const [place, who] of (['eve', 'fay'] as const).entries()) expect(await log.post(who, seatEntry(kept[who].run, ends[place]!))).toBe('accepted')
      for (const who of SEATS) expect(await gives(who, id, kept[who])).toBe('accepted')
      expect(await reads(id, kept.eve.run, reply.secretKey)).toEqual(rightOf(data))
    } finally {
      for (const who of ['eve', 'fay'] as const) await log.post(who, ['serve', log.keys(who).publicKey, null])
    }
  }, 180_000)

  it('say why they stop in the same words', async () => {
    // One word ends a try, and a request has eight at most
    for (const words of [SPLIT_REASONS.slice(0, 8), SPLIT_REASONS.slice(8)]) {
      const { id } = await asks(words.length - 1)
      for (const [attempt, why] of words.entries()) {
        if (attempt > 0) expect(await log.post('ann', ['again', id, BigInt(attempt - 1)])).toBe('accepted')
        // An entry that doesn't parse names nothing, so the log refuses it before the program runs
        expect(await log.post('eve', ['fail', id, BigInt(attempt), `${why}s`])).toBe('topic:not_named')
        expect(await log.post('eve', ['fail', id, BigInt(attempt), why])).toBe('accepted')
      }
    }
  }, 180_000)

  it('can be told the times that the program goes by', async () => {
    for (const who of PEOPLE) expect(await log.config(who)).toEqual(CONFIG)
  })
})
