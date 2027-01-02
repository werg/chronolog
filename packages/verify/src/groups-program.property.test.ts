import { readFileSync } from 'node:fs'
import { bytesToHex, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { canonicalJson } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import * as fc from 'fast-check'
import { afterAll, describe, expect, it } from 'vitest'
import { give } from '../../peer-session/src/entries.fixture.js'
import { preloadStateTree } from '../../state-tree/src/index.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

/**
 * The program `groups` as it is built (rust/private/groups-program, docs/PRIVATE_COMPUTE_PHASE2-4.md §6.6; `node tools/build-groups-program.ts`). First against a second writing of what its `lib.rs` says, on random entries: that one keeps
 * every dealing and every word of every try, and works out the rest from those each time. Then on a log of four devices. With real seats it runs in groups-program-seats.test.ts. Its rules one by one are tested in rust/private/groups-program/tests.
 */
const WASM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/groups.wasm', import.meta.url)))
const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR, START = 500_000 * HOUR, DEAL = HOUR, RUN = 2 * HOUR, KEPT = 30 * DAY
const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxArrayItems: 10_000, maxMapItems: 1_000, maxTextBytes: 1 << 16, maxBlobBytes: 1 << 20 }
const encode = encodeCanonicalCbor, decode = (bytes: Uint8Array) => decodeCanonicalCbor(bytes, LIMITS)
const fields = (all: Readonly<Record<string, CborValue>>): CborValue => new Map(Object.entries(all))
const big = (n: number) => BigInt(n), fill = (n: number) => new Uint8Array(32).fill(n)
const configOf = (askers: readonly Uint8Array[]) => encode([big(DEAL), big(RUN), [...askers], [1n, true, 0n, new Uint8Array(16)], 0n, false, []])

// ---- What everybody writes ----

const PEOPLE = ['ann', 'bob', 'eve', 'fay', 'gus', 'sam'] as const
type Who = typeof PEOPLE[number]
const SEATS = ['eve', 'fay', 'gus'] as const satisfies readonly Who[]
const idOf = (who: Who) => fill(PEOPLE.indexOf(who) + 1), WORK = fill(0xf0), CIRCUIT = fill(0xf1), FILE = fill(0xe0)
const cas = (hash: Uint8Array) => `cas:sha256-${bytesToHex(hash)}`
const requestOf = (seats: readonly Uint8Array[], owners: readonly Uint8Array[], redos: number, work = WORK, circuit = CIRCUIT): Uint8Array => utf8(canonicalJson({
  circuit: cas(circuit), gives: owners.map(() => 1), maxFuel: 1_000, reply: `${'A'.repeat(1_579)}=`, run: 'a'.repeat(64), sealed: false, work: cas(work),
  runs: { group: { named: seats.map(bytesToHex) }, mode: 'split', opens: [{ name: 'out', to: 'reply' }], owners: owners.map(bytesToHex), redos, scheme: 'rep3-v1' },
}))
const requestId = (json: Uint8Array) => sha256Sync(concatBytes(utf8('chronolog-run-request/v1\0'), json))
const PLANS: readonly { readonly owners: readonly Who[]; readonly redos: number }[] = [{ owners: ['ann'], redos: 2 }, { owners: ['ann', 'bob'], redos: 1 }, { owners: ['ann'], redos: 0 }]
const REQUESTS = PLANS.map(({ owners, redos }) => { const json = requestOf(SEATS.map(idOf), owners.map(idOf), redos); return { json, id: requestId(json) } })
/** What the three give out if all goes well, or as somebody else has it. */
type Kind = 0 | 1
const outputsOf = (kind: Kind) => [0xe1, 0xe2, 0xe3].map(first => fill(first).fill(kind, 1, 2))
/** A seat's key, of which every byte is the same. */
const seatKey = (key: number) => new Uint8Array(1_184).fill(key)
/** The names of a dealing's keys. Two dealings may have some in common. */
const namesOf = (keys: number) => [0, 1, 2].map(i => fill(0x10 + keys + i))

// ---- The module, with a state in memory ----

const built = new WebAssembly.Module(WASM)
class Topic {
  readonly rows = new Map<string, Uint8Array>()
  #message(kind: string, more: Readonly<Record<string, CborValue>>): Map<string, CborValue> {
    const message = encode(fields({ kind, config: configOf([]), place: fields({ log: fill(9), domain: '/', creator: fill(1), module: fill(8) }), ...more }))
    let given: Uint8Array = new Uint8Array()
    const at = (from: number, size: number) => new Uint8Array(exports.memory.buffer).slice(from, from + size)
    /** The steps of a path, each in hex with its kind before it. */
    const path = (from: number, size: number): string => {
      const bytes = at(from, size), view = new DataView(bytes.buffer), steps: string[] = []
      for (let here = 4, left = view.getUint32(0, true); left > 0; left--) { const long = view.getUint32(here, true); steps.push(bytesToHex(bytes.slice(here + 4, here + 4 + long))); here += 4 + long }
      return `${steps.join('/')}/`
    }
    const cut = (where: string) => { for (const key of this.rows.keys()) if (key.startsWith(where)) this.rows.delete(key) }
    const gives = (bytes: Uint8Array | undefined): number => { given = bytes ?? given; return bytes?.length ?? -1 }
    const state = {
      topic: () => 0,
      get: (_: number, from: number, size: number) => gives(this.rows.get(path(from, size))),
      answer: (to: number) => { new Uint8Array(exports.memory.buffer).set(given, to) },
      list: (_: number, from: number, size: number, most: number) => {
        const where = path(from, size), keys = [...new Set([...this.rows.keys()].filter(key => key.startsWith(where)).map(key => key.slice(where.length).split('/')[0]!))].sort().slice(0, most)
        return gives(concatBytes(...keys.map(hexToBytes).flatMap(key => [new Uint8Array(new Uint32Array([key.length]).buffer), key])))
      },
      set: (_: number, from: number, size: number, value: number, long: number) => { const where = path(from, size); cut(where); this.rows.set(where, at(value, long)) },
      drop: (_: number, from: number, size: number) => { cut(path(from, size)) },
      declared: (hash: number) => at(hash, 1)[0]! >= 0xe0 ? 1 : 0,
    }
    const exports = new WebAssembly.Instance(built, { state }).exports as unknown as { readonly memory: WebAssembly.Memory; alloc(size: number): number; call(at: number, size: number): bigint }
    const to = exports.alloc(message.length)
    new Uint8Array(exports.memory.buffer).set(message, to)
    const end = BigInt.asUintN(64, exports.call(to, message.length))
    return decode(at(Number(end >> 32n), Number(end & 0xffff_ffffn))) as Map<string, CborValue>
  }
  run(who: Who, atMs: number, entry: CborValue): string {
    return this.#message('run', { fact: fields({ id: fill(3), author: idOf(who), atMs: big(atMs), payload: encode(entry), seal: new Uint8Array() }) }).get('code') as string
  }
  #query(name: string, ask: CborValue): CborValue {
    const bytes = this.#message('query', { interface: name, ask: encode(ask) }).get('bytes') as Uint8Array
    return bytes.length === 0 ? null : decode(bytes)
  }
  read(table: string, ...keys: readonly Uint8Array[]): CborValue { return this.#query('groups/read/1', [table, ...keys]) }
  all(): CborValue { return this.#query('groups/all/1', null) }
  config(): CborValue { return this.#query('groups/config/1', null) }
}

// ---- The second writing ----

type Said =
  | { readonly kind: 'serve'; readonly key: number }
  | { readonly kind: 'leave' }
  | { readonly kind: 'ask' }
  | { readonly kind: 'give' }
  | { readonly kind: 'clear' }
  | { readonly kind: 'deal'; readonly ahead: number; readonly keys: number }
  | { readonly kind: 'done'; readonly ahead: number; readonly as: Kind }
  | { readonly kind: 'fail'; readonly ahead: number }
  | { readonly kind: 'again'; readonly ahead: number }
  | { readonly kind: 'gone'; readonly ahead: number; readonly seat: number }
/** `ahead`: how many tries after the one that runs it speaks of. `aim`: which of those that could count now it is instead, if any could. */
type Step = Said & { readonly who: Who; readonly request: number; readonly after: number; readonly aim: number | null }

type Word = { readonly seat: number } & ({ readonly done: Kind } | { readonly fail: true } | { readonly gone: number })
interface Asked {
  readonly asker: Who
  /** When each try began. The last one runs. */
  readonly began: number[]
  readonly deals: { readonly try: number; readonly who: Who; readonly at: number; readonly keys: number }[]
  readonly words: (Word & { readonly try: number })[]
  readonly given: Set<number>
  /** Those of the seats when it was asked. */
  readonly seatKeys: readonly number[]
}
class Second {
  /** Each with its key. */
  readonly serving = new Map<Who, number>()
  readonly #past = new Set<number>()
  readonly running = new Map<number, Asked>()

  /** What two seats say alike of a try. */
  done(t: Asked, n: number): Kind | null {
    for (const as of [0, 1] as const) if (t.words.filter(w => w.try === n && 'done' in w && w.done === as).length >= 2) return as
    return null
  }
  failed(t: Asked, n: number): boolean { return this.done(t, n) === null && t.words.some(w => w.try === n && !('done' in w)) }
  /** When the try that runs had all its dealings. */
  dealt(t: Asked, request: number): number | null {
    const n = t.began.length - 1, all = t.deals.filter(d => d.try === n)
    return all.length < PLANS[request]!.owners.length ? null : Math.max(t.began[n]!, ...all.map(d => d.at))
  }
  last(t: Asked, request: number): number {
    const dealt = this.dealt(t, request)
    return dealt === null ? t.began.at(-1)! + DEAL : dealt + RUN
  }
  missed(t: Asked, n: number): number | null {
    return [0, 1, 2].find(seat => t.words.filter(w => w.try === n && 'gone' in w && w.gone === seat).length === 2) ?? null
  }
  /** Whether it counts, and then it does. */
  takes(step: Step, now: number): boolean {
    const { who, request } = step, { owners, redos } = PLANS[request]!
    if (step.kind === 'serve') { this.serving.set(who, step.key); return true }
    if (step.kind === 'leave') return this.serving.delete(who)
    if (step.kind === 'ask') {
      if (owners.length === 1 && who !== owners[0] || this.#past.has(request) || !SEATS.every(seat => this.serving.has(seat))) return false
      this.#past.add(request)
      this.running.set(request, { asker: who, began: [now], deals: [], words: [], given: new Set(), seatKeys: SEATS.map(seat => this.serving.get(seat)!) })
      return true
    }
    const t = this.running.get(request)
    if (t === undefined) return false
    const n = t.began.length - 1, seat = (SEATS as readonly Who[]).indexOf(who), done = this.done(t, n), failed = this.failed(t, n), late = now > this.last(t, request)
    if (step.kind === 'clear') return (who === t.asker || now > this.last(t, request) + KEPT) && this.running.delete(request)
    if (step.kind === 'give') {
      if (seat < 0 || done === null || t.given.has(seat)) return false
      t.given.add(seat)
      return true
    }
    if (done !== null) return false
    if (step.kind === 'deal') {
      const to = n + step.ahead, mine = t.deals.filter(d => d.who === who)
      if (!owners.includes(who) || to < n || to > redos || mine.some(d => d.try === to || Math.abs(d.keys - step.keys) < 3) || to === n && (failed || late)) return false
      t.deals.push({ try: to, who, at: now, keys: step.keys })
      return true
    }
    if (step.ahead !== 0) return false
    if (step.kind === 'again') {
      if (who !== t.asker && !owners.includes(who) && seat < 0 || n === redos || !failed && !late) return false
      t.began.push(now)
      return true
    }
    if (seat < 0 || t.words.some(w => w.try === n && w.seat === seat)) return false
    if (step.kind === 'done') {
      if (failed || late || this.dealt(t, request) === null) return false
      t.words.push({ try: n, seat, done: step.as })
    } else if (step.kind === 'fail') t.words.push({ try: n, seat, fail: true })
    else {
      if (step.seat === seat) return false
      t.words.push({ try: n, seat, gone: step.seat })
    }
    return true
  }
}

// ---- Both on the same entries ----

const who = fc.constantFrom(...PEOPLE), seat = fc.constantFrom<Who>(...SEATS), owner = fc.constantFrom<Who>('ann', 'ann', 'bob'), request = fc.nat(PLANS.length - 1)
const ahead = fc.constantFrom(0, 0, 0, 0, 1, 1, 2, -1), keys = fc.nat(30), aim = fc.option(fc.nat(99), { freq: 2 })
const after = fc.oneof({ weight: 14, arbitrary: fc.constantFrom(0, 1, 5 * MINUTE, 20 * MINUTE) }, { weight: 3, arbitrary: fc.constantFrom(HOUR, HOUR + 1, RUN, RUN + 1) }, { weight: 1, arbitrary: fc.constantFrom(KEPT, KEPT + RUN + 1) })
const base = { request, after, aim }
const steps: fc.Arbitrary<Step> = fc.oneof(
  { weight: 2, arbitrary: fc.record({ ...base, kind: fc.constant('serve' as const), who: seat, key: fc.integer({ min: 1, max: 9 }) }) },
  { weight: 1, arbitrary: fc.record({ ...base, kind: fc.constant('leave' as const), who: seat }) },
  { weight: 2, arbitrary: fc.record({ ...base, kind: fc.constant('ask' as const), who: owner }) },
  { weight: 7, arbitrary: fc.record({ ...base, kind: fc.constant('deal' as const), who: owner, ahead, keys }) },
  { weight: 8, arbitrary: fc.record({ ...base, kind: fc.constant('done' as const), who: seat, ahead, as: fc.constantFrom<Kind>(0, 0, 0, 1) }) },
  { weight: 2, arbitrary: fc.record({ ...base, kind: fc.constant('fail' as const), who: seat, ahead }) },
  { weight: 3, arbitrary: fc.record({ ...base, kind: fc.constant('gone' as const), who: seat, ahead, seat: fc.nat(2) }) },
  { weight: 4, arbitrary: fc.record({ ...base, kind: fc.constant('again' as const), who, ahead }) },
  { weight: 3, arbitrary: fc.record({ ...base, kind: fc.constant('give' as const), who }) },
  { weight: 1, arbitrary: fc.record({ ...base, kind: fc.constant('clear' as const), who }) },
)
/** Another by who may say it now, of a request where that makes sense. */
function aimed(step: Step, second: Second, now: number): Step {
  if (step.aim === null) return step
  const all: Step[] = []
  for (const [request, t] of second.running) {
    const n = t.began.length - 1, done = second.done(t, n) !== null, failed = second.failed(t, n), late = now > second.last(t, request), silent = SEATS.filter((_, seat) => !t.words.some(w => w.try === n && w.seat === seat))
    const dealt = second.dealt(t, request) !== null
    if (step.kind === 'deal' && !done && !failed && !late) for (const who of PLANS[request]!.owners) if (!t.deals.some(d => d.try === n && d.who === who)) all.push({ ...step, request, who, ahead: 0 })
    if (step.kind === 'done' && dealt && !done && !failed && !late) for (const who of silent) all.push({ ...step, request, who, ahead: 0 })
    if ((step.kind === 'fail' || step.kind === 'gone') && !done) for (const who of silent) all.push({ ...step, request, who, ahead: 0 })
    if (step.kind === 'again' && !done && (failed || late)) all.push({ ...step, request, ahead: 0 })
    if (step.kind === 'give' && done) for (const who of SEATS) all.push({ ...step, request, who })
  }
  return all[step.aim % all.length] ?? step
}
const entryOf = (step: Step, n: number): CborValue => {
  const { id, json } = REQUESTS[step.request]!, of = big(n + ('ahead' in step ? step.ahead : 0))
  switch (step.kind) {
    case 'serve': return ['serve', seatKey(step.key), null]
    case 'leave': return ['leave']
    case 'ask': return ['ask', json]
    case 'deal': return ['deal', id, of, namesOf(step.keys), FILE]
    case 'done': return ['done', id, of, outputsOf(step.as)]
    case 'fail': return ['fail', id, of, 'check']
    case 'gone': return ['gone', id, of, big(step.seat)]
    case 'again': return ['again', id, of]
    default: return [step.kind, id]
  }
}

/** What everybody reads of a request is what the second one has of it. */
function same(topic: Topic, second: Second, request: number): void {
  const { id } = REQUESTS[request]!, { owners, redos } = PLANS[request]!, t = second.running.get(request), row = topic.read('run', id)
  expect(topic.read('keys', id)).toEqual(t === undefined ? null : t.seatKeys.map(seatKey))
  if (t === undefined) {
    expect(row).toBe(null)
    for (const table of ['request', 'dealt', 'words', 'given']) expect([...topic.rows.keys()].some(key => key.startsWith(`01${bytesToHex(utf8(table))}/02${bytesToHex(id)}/`))).toBe(false)
    return
  }
  const n = t.began.length - 1, done = second.done(t, n), dealt = second.dealt(t, request), tries = Array.from({ length: redos + 1 }, (_, n) => n)
  expect(row).toEqual([
    idOf(t.asker), SEATS.map(idOf), owners.map(idOf), CIRCUIT, big(redos), big(n), big(t.began[n]!), dealt === null ? null : big(dealt),
    tries.map(n => big(t.deals.filter(d => d.try === n).length)), done === null ? null : outputsOf(done),
  ])
  for (const n of tries) {
    const words = t.words.filter(w => w.try === n), missed = second.missed(t, n)
    expect(topic.read('words', id, Uint8Array.of(n))).toEqual(words.length === 0 ? null : [SEATS.map((_, seat) => {
      const word = words.find(w => w.seat === seat)
      return word === undefined ? null : 'done' in word ? ['done', ...outputsOf(word.done)] : 'gone' in word ? ['gone', big(word.gone)] : ['fail', 'check']
    }), missed === null ? null : big(missed)])
    for (const [i, who] of owners.entries()) {
      const deal = t.deals.find(d => d.try === n && d.who === who)
      expect(topic.read('dealt', id, Uint8Array.of(n, i))).toEqual(deal === undefined ? null : [cas(FILE), namesOf(deal.keys)])
    }
  }
  for (const seat of SEATS.keys()) expect(topic.read('given', id, Uint8Array.of(seat))).toEqual(t.given.has(seat) && done !== null ? cas(outputsOf(done)[seat]!) : null)
}

describe('the program and a second writing of it', () => {
  it('take the same entries and keep the same', async () => {
    const counted = new Map<string, number>()
    const begins: readonly Step[] = [...SEATS.map(who => ({ kind: 'serve' as const, key: 9, who, request: 0, after: 0, aim: null })), ...PLANS.map((_, request) => ({ kind: 'ask' as const, who: 'ann' as const, request, after: 0, aim: null }))]
    const count = (what: string) => counted.set(what, (counted.get(what) ?? 0) + 1)
    await fc.assert(fc.asyncProperty(fc.boolean(), fc.array(steps, { minLength: 20, maxLength: 70 }), async (ready, more) => {
      // A run takes long enough that all of them together would leave the worker deaf to its runner
      await new Promise(resolve => { setImmediate(resolve) })
      const topic = new Topic(), second = new Second()
      let now = START
      for (const said of [...ready ? begins : [], ...more]) {
        now += said.after
        const step = aimed(said, second, now), n = (second.running.get(step.request)?.began.length ?? 1) - 1
        // There is no try before the first, and no way to write one
        if ('ahead' in step && n + step.ahead < 0) continue
        const code = topic.run(step.who, now, entryOf(step, n)), takes = second.takes(step, now)
        expect([step, code, code === 'accepted']).toEqual([step, code, takes])
        if (takes) {
          count(step.kind)
          const t = second.running.get(step.request)
          if (t !== undefined && second.missed(t, n) !== null) count('missed')
          if (t !== undefined && n > 0 && second.done(t, n) !== null) count('done after a redo')
        }
        same(topic, second, step.request)
      }
      for (const request of REQUESTS.keys()) same(topic, second, request)
      expect(topic.config()).toEqual(decode(configOf([])))
      expect(topic.all()).toEqual([...second.running.keys()].map(request => REQUESTS[request]!.id).sort((a, b) => bytesToHex(a) < bytesToHex(b) ? -1 : 1))
    }), { numRuns: 200, seed: 20270102 })
    // None of the rules went untried
    for (const what of ['serve', 'leave', 'ask', 'deal', 'done', 'fail', 'gone', 'again', 'give', 'clear', 'missed', 'done after a redo']) expect(counted.get(what) ?? 0, what).toBeGreaterThan(0)
  }, 300_000)
})

// ---- On a log ----

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

it('on a log four devices see the same: a failed try, the next one, and what the seats give out', async () => {
  await preloadStateTree()
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() }), [ann, eve, fay, gus] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  let t = START
  const { genesis, entries } = buildLogGenesis({
    creator: ann, creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: [...admitAs(eve.publicKeyHex, 'writer', 'eve'), ...admitAs(fay.publicKeyHex, 'writer', 'fay'), ...admitAs(gus.publicKeyHex, 'writer', 'gus')],
  })
  const open = (identity: typeof ann) => LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas: store, sandbox }, now: () => t, store: new MemoryBytesStore() })
  const sessions = { ann: await open(ann), eve: await open(eve), fay: await open(fay), gus: await open(gus) }, others = [sessions.eve, sessions.fay, sessions.gus]
  for (const s of Object.values(sessions)) await give(s, 'authority', entries)
  t += 1
  const program = `cas:sha256-${await store.put(WASM, [], 'public')}`, config = batchConfig(configOf([hexToBytes(ann.id)]))
  expect(await sessions.ann.bindTopic({ topic: 'groups', module: program, interpreter: 'batch', config, initialState: await putGenesis(store, encode(new Map())) })).toMatchObject({ ok: true })
  for (const s of others) await reconcilePeerSessions(sessions.ann, s)

  const post = async (by: keyof typeof sessions, entry: CborValue, content: readonly string[] = []): Promise<string> => {
    t += 1
    const s = sessions[by], { factId } = await s.authorCommand({ topic: 'groups', command: 'entry', input: encode(entry), content })
    if (s !== sessions.ann) await reconcilePeerSessions(sessions.ann, s)
    for (const other of others) if (other !== s) await reconcilePeerSessions(sessions.ann, other)
    const said = Object.values(sessions).map(s => { const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!; return reason ?? outcome ?? 'undecided' })
    expect(new Set(said).size).toBe(1)
    return said[0]!
  }
  const file = async (text: string) => store.put(utf8(text), [], 'public')
  const [work, circuit, dealing] = [await file('a work'), await file('a circuit'), await file('a dealing')], outputs = [await file('part 1'), await file('part 2'), await file('part 3')]
  const bytes = (hex: string) => new Uint8Array(hexToBytes(hex))
  const json = requestOf([eve, fay, gus].map(who => bytes(who.id)), [bytes(ann.id)], 1, bytes(work), bytes(circuit)), id = requestId(json)
  for (const who of ['eve', 'fay', 'gus'] as const) expect(await post(who, ['serve', new Uint8Array(1_184).fill(9), null])).toBe('accepted')
  expect([await post('eve', ['ask', json], [work, circuit]), await post('ann', ['ask', json], [work]), await post('ann', ['ask', json], [work, circuit])]).toEqual(['author', 'content', 'accepted'])
  const deal = (n: bigint, keys: number): CborValue => ['deal', id, n, namesOf(keys), hexToBytes(dealing)], done = (n: bigint): CborValue => ['done', id, n, outputs.map(hexToBytes)]
  expect([await post('ann', deal(0n, 0), [dealing]), await post('ann', deal(1n, 2), [dealing]), await post('ann', deal(1n, 3), [dealing])]).toEqual(['accepted', 'reused', 'accepted'])
  expect([await post('eve', done(0n)), await post('gus', ['fail', id, 0n, 'check']), await post('fay', done(0n)), await post('eve', ['give', id], [outputs[0]!])]).toEqual(['accepted', 'accepted', 'over', 'running'])
  expect([await post('fay', ['again', id, 0n]), await post('eve', done(1n)), await post('fay', done(1n)), await post('gus', ['fail', id, 1n, 'check'])]).toEqual(['accepted', 'accepted', 'accepted', 'over'])
  expect([await post('eve', ['give', id], [outputs[1]!]), await post('eve', ['give', id], [outputs[0]!])]).toEqual(['content', 'accepted'])
  const given = await Promise.all(Object.values(sessions).map(async s => decode(await s.query('groups', { name: 'groups/read/1', ask: encode(['given', id, Uint8Array.of(0)]) }) as Uint8Array)))
  expect(given).toEqual(Array(4).fill(`cas:sha256-${outputs[0]!}`))
  expect([await post('ann', ['clear', id]), await post('ann', ['ask', json], [work, circuit])]).toEqual(['accepted', 'known'])
}, 120_000)
