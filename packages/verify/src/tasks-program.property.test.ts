import { readFileSync } from 'node:fs'
import { bytesToHex, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import * as fc from 'fast-check'
import { afterAll, describe, expect, it } from 'vitest'
import { give } from '../../peer-session/src/entries.fixture.js'
import { actHash, leafOf, noAct, standingTask, taskId, type StandingTask, type TaskActs, type TaskWhen } from '../../derivations/src/standing/index.js'
import { preloadStateTree, Tree } from '../../state-tree/src/index.js'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

/**
 * The program `tasks` as it is built (rust/private/tasks-program, docs/PRIVATE_COMPUTE_PHASE2-4.md §4.7; `node tools/build-tasks-program.ts`). First against a second writing of what its `lib.rs` says, on random entries: that one keeps
 * every beat and every entry for ever, and decides from those. Then on a log of two devices. Its rules one by one are tested in rust/private/tasks-program/tests.
 */
const WASM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/tasks.wasm', import.meta.url)))
const MINUTE = 60_000, HOUR = 60 * MINUTE, START = 500_000 * HOUR, ANSWER = 5 * HOUR, KEPT = 256, GRACE = 10 * MINUTE
const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxArrayItems: 10_000, maxMapItems: 1_000, maxTextBytes: 1 << 16, maxBlobBytes: 1 << 20 }
const encode = encodeCanonicalCbor, decode = (bytes: Uint8Array) => decodeCanonicalCbor(bytes, LIMITS)
const fields = (all: Readonly<Record<string, CborValue>>): CborValue => new Map(Object.entries(all))
const big = (n: number) => BigInt(n), fill = (n: number) => new Uint8Array(32).fill(n), period = (ms: number) => Math.floor(ms / HOUR)

// ---- What everybody writes ----

const PEOPLE = ['ann', 'eve', 'fay', 'gus'] as const
type Who = typeof PEOPLE[number]
const idOf = (who: Who) => fill(PEOPLE.indexOf(who) + 1), PRICES = bytesToHex(fill(0x77)), FILE = fill(0xfe)
const recordOf = (seats: readonly Uint8Array[], when: TaskWhen, act: TaskActs | null, maxFuel = 1_000, untilMs = START + 400 * HOUR): StandingTask => {
  const [executor, ...standby] = seats.map(bytesToHex)
  return standingTask({ base: 'a'.repeat(64), sealed: true, maxFuel, runs: { mode: 'trusted', executor: executor!, standby }, when, reads: [], fetch: [], carry: false, untilMs, graceMs: GRACE, act }, `cas:sha256-${'b'.repeat(64)}`)
}
const jsonOf = ({ format: _, ...task }: StandingTask): Uint8Array => utf8(canonicalJson(task as unknown as JsonValue))
const hourly: TaskWhen = { first: START + 10 * MINUTE, every: HOUR }, ACTS: TaskActs = { most: 64, waitMs: 0, lateMs: 2 * HOUR }
/** What there can be: one that acts, one that says so before, one that doesn't act, and one that goes by a price. */
const PLANS: readonly { readonly seats: readonly Who[]; readonly when: TaskWhen; readonly act: TaskActs | null }[] = [
  { seats: ['eve', 'fay'], when: hourly, act: ACTS },
  { seats: ['fay', 'eve'], when: hourly, act: { ...ACTS, waitMs: 30 * MINUTE } },
  { seats: ['eve'], when: { first: START + 40 * MINUTE, every: 3 * HOUR }, act: null },
  { seats: ['fay', 'eve'], when: { row: { log: PRICES, domain: '/', path: ['price'] }, atMost: 2, per: HOUR }, act: ACTS },
]
const TASKS = PLANS.map(({ seats, when, act }) => { const record = recordOf(seats.map(idOf), when, act); return { record, json: jsonOf(record), id: taskId(record) } })

/** A seat runs each slot so that it asks for nothing (0) or for one of two things. */
type Kind = 0 | 1 | 2
const whatOf = (kind: Kind): JsonValue => ({ pay: kind })
const partsOf = (kind: Kind) => ({ salt: fill(40 + kind), fresh: fill(50 + kind), result: fill(60 + kind), units: 7, output: fill(70 + kind) })
const opening = (kind: Kind): CborValue => { const { salt, fresh, result, units, output } = partsOf(kind); return [salt, fresh, result, big(units), output] }
const actOf = (id: string, n: number, kind: Kind) => kind === 0 ? noAct() : actHash(id, n, whatOf(kind))
const leafAt = (id: string, n: number, kind: Kind) => {
  const { salt, fresh, result, units, output } = partsOf(kind), said = concatBytes(result, hexToBytes(units.toString(16).padStart(16, '0')))
  return leafOf({ salt, task: id, n, fresh, said, output, act: actOf(id, n, kind) })
}
const listOf = (leaves: readonly Uint8Array[]) => leaves.map(bytesToHex).sort().map(hexToBytes)

// ---- The module, with a state in memory ----

const built = new WebAssembly.Module(WASM)
class Topic {
  readonly rows = new Map<string, Uint8Array>()
  #message(kind: string, more: Readonly<Record<string, CborValue>>): Map<string, CborValue> {
    const message = encode(fields({ kind, config: encode([big(HOUR), big(ANSWER), []]), place: fields({ log: fill(9), domain: '/', creator: fill(1), module: fill(8) }), ...more }))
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
      declared: (hash: number) => bytesToHex(at(hash, 32)) === bytesToHex(FILE) ? 1 : 0,
    }
    const exports = new WebAssembly.Instance(built, { state }).exports as unknown as { readonly memory: WebAssembly.Memory; alloc(size: number): number; call(at: number, size: number): bigint }
    const to = exports.alloc(message.length)
    new Uint8Array(exports.memory.buffer).set(message, to)
    const end = BigInt.asUintN(64, exports.call(to, message.length))
    return decode(at(Number(end >> 32n), Number(end & 0xffff_ffffn))) as Map<string, CborValue>
  }
  run(who: Who, atMs: number, entry: CborValue, shown: readonly CborValue[] = []): string {
    return this.#message('run', { fact: fields({ id: fill(3), author: idOf(who), atMs: big(atMs), payload: encode(entry), seal: new Uint8Array(), ...(shown.length === 0 ? {} : { shown }) }) }).get('code') as string
  }
  read(table: string, ...keys: readonly Uint8Array[]): readonly CborValue[] | null {
    const bytes = this.#message('query', { interface: 'tasks/read/1', ask: encode([table, ...keys]) }).get('bytes') as Uint8Array
    return bytes.length === 0 ? null : decode(bytes) as readonly CborValue[]
  }
}
const numberKey = (n: number, ...more: readonly number[]) => concatBytes(hexToBytes(n.toString(16).padStart(16, '0')), Uint8Array.from(more))

// ---- The second writing ----

/** Which of those that could count now it is instead, if any could. Null: as it stands, right or wrong. */
type Aim = number | null
type Said =
  | { readonly kind: 'begin' }
  | { readonly kind: 'end' }
  | { readonly kind: 'clear' }
  | { readonly kind: 'change'; readonly prices: readonly (readonly [agoMs: number, price: number])[] }
  | { readonly kind: 'beat'; readonly back: number; readonly has: Kind | null }
  | { readonly kind: 'question'; readonly n: number; readonly seat: number; readonly aim: Aim }
  | { readonly kind: 'answer'; readonly n: number; readonly as: Kind; readonly aim: Aim }
  | { readonly kind: 'act' | 'announce'; readonly n: number; readonly as: 1 | 2; readonly aim: Aim }
  | { readonly kind: 'stop'; readonly aim: number | null; readonly n: number }
type Step = Said & { readonly who: Who; readonly task: number; readonly after: number }

interface Done { readonly seat: number; readonly as: 1 | 2; readonly at: number; how: 'announced' | 'done' | 'stopped' }
interface Running {
  readonly owner: Who
  readonly began: number
  ended: number
  /** The price of each signed state that was shown, and the slots that came of them. */
  readonly seen: (readonly [at: number, price: number])[]
  readonly slots: { readonly due: number; readonly from: number }[]
  readonly acts: Map<number, Done>
  readonly asked: Map<string, { readonly until: number; shown: Kind | null }>
}
class Second {
  readonly running = new Map<number, Running>()
  readonly #used = new Set<number>()
  /** Every beat that was ever written, by who and period. */
  beats = new Map<string, readonly string[]>()

  slot(task: number, n: number): { readonly due: number; readonly from: number } | null {
    const t = this.running.get(task)!, { when, untilMs } = TASKS[task]!.record
    if ('row' in when) return t.slots[n] ?? null
    const due = when.first + n * when.every
    return due <= untilMs && due > t.began && due < t.ended ? { due, from: due } : null
  }
  missed(task: number): readonly number[] {
    return PLANS[task]!.seats.map((_, seat) => [...this.running.get(task)!.asked].filter(([key, { shown }]) => key.endsWith(`/${seat}`) && shown === null).length)
  }
  /** Whether it counts, and then it does. */
  takes(step: Step, now: number, leaves: readonly string[]): boolean {
    const { who, task } = step, { seats } = PLANS[task]!, { act, graceMs, untilMs, when } = TASKS[task]!.record
    if (step.kind === 'beat') {
      const key = `${who}/${period(now) - step.back}`
      if (step.back !== 1 || this.beats.has(key) || ![...this.running.keys()].some(k => PLANS[k]!.seats.includes(who))) return false
      this.beats.set(key, leaves)
      return true
    }
    if (step.kind === 'begin') {
      if (this.#used.has(task) || untilMs <= now) return false
      this.#used.add(task)
      this.running.set(task, { owner: who, began: now, ended: Infinity, seen: [], slots: [], acts: new Map(), asked: new Map() })
      return true
    }
    const t = this.running.get(task)
    if (t === undefined) return false
    const over = now > untilMs || t.ended < Infinity, mine = seats.indexOf(who), isOwner = t.owner === who
    if (step.kind === 'end') {
      if (!isOwner || over) return false
      t.ended = now
      return true
    }
    if (step.kind === 'clear') {
      if (!over || !isOwner && period(now) <= period(Math.min(t.ended, untilMs)) + KEPT) return false
      this.running.delete(task)
      for (const seat of seats) if (![...this.running.keys()].some(k => PLANS[k]!.seats.includes(seat))) this.beats = new Map([...this.beats].filter(([key]) => !key.startsWith(seat)))
      return true
    }
    if (step.kind === 'change') {
      if (!isOwner && mine < 0 || !('row' in when) || over) return false
      const news = step.prices.map(([ago, price]) => [now - ago, price] as const).filter(([at]) => at <= now && at > (t.seen.at(-1)?.[0] ?? 0)).sort(([a], [b]) => a - b)
      if (news.length === 0) return false
      for (const [at, price] of news) {
        const last = t.seen.at(-1)
        t.seen.push([at, price])
        const others = t.slots.filter(({ due }) => period(due) === period(at)).length
        if (last !== undefined && last[1] !== price && others < when.atMost && at > t.began && at <= untilMs) t.slots.push({ due: at, from: now })
      }
      return true
    }
    const slot = this.slot(task, step.n), done = t.acts.get(step.n)
    if (step.kind === 'stop') {
      if (!isOwner && mine < 0 || done?.how !== 'announced') return false
      t.acts.set(step.n, { ...done, how: 'stopped', at: now })
      return true
    }
    if (slot === null) return false
    const placeOf = (seat: number) => period(slot.from + seat * graceMs), beatOf = (seat: number) => this.beats.get(`${seats[seat]!}/${placeOf(seat)}`)
    if (step.kind === 'question') {
      const { seat } = step, key = `${step.n}/${seat}`
      if (seat >= seats.length || !isOwner && (mine < 0 || mine === seat) || slot.from + seat * graceMs >= t.ended || t.asked.has(key)) return false
      if (period(now) < placeOf(seat) + 2 || period(now + ANSWER) > placeOf(0) + KEPT) return false
      if (seats.slice(0, seat).some((_, before) => beatOf(before) !== undefined)) return false
      t.asked.set(key, { until: now + ANSWER, shown: null })
      return true
    }
    if (step.kind === 'answer') {
      const asked = t.asked.get(`${step.n}/${mine}`)
      if (asked === undefined || asked.shown !== null || now > asked.until || act === null && step.as !== 0) return false
      if (done?.seat === mine && done.as !== step.as) return false
      if (beatOf(mine)?.includes(bytesToHex(leafAt(TASKS[task]!.id, step.n, step.as))) !== true) return false
      asked.shown = step.as
      return true
    }
    if (mine < 0 || act === null || t.ended < Infinity || now < slot.due || now >= slot.due + act.lateMs || done !== undefined && done.how !== 'announced') return false
    const isTurn = now >= slot.from && Math.min(seats.length - 1, Math.floor((now - slot.from) / graceMs)) === mine
    if (step.kind === 'announce') {
      if (act.waitMs === 0 || !isTurn || done?.seat === mine) return false
    } else if (done === undefined ? act.waitMs > 0 || !isTurn : done.seat !== mine || done.as !== step.as || now < done.at + act.waitMs) return false
    t.acts.set(step.n, { seat: mine, as: step.as, at: now, how: step.kind === 'act' ? 'done' : 'announced' })
    return true
  }
}

// ---- Both on the same entries ----

const who = fc.constantFrom(...PEOPLE), seat = fc.constantFrom<Who>('eve', 'fay'), owner = fc.constantFrom<Who>('ann', 'ann', 'ann', 'eve', 'gus')
const task = fc.nat(PLANS.length - 1), n = fc.nat(4), kind = fc.constantFrom<Kind>(0, 1, 2), deed = fc.constantFrom<1 | 2>(1, 1, 2), aim = fc.option(fc.nat(99), { freq: 2 })
// Mostly the next ten minutes, and now and then further than beats are kept
const after = fc.oneof({ weight: 12, arbitrary: fc.constantFrom(0, 1, 5 * MINUTE, 10 * MINUTE, 20 * MINUTE, 30 * MINUTE) }, { weight: 4, arbitrary: fc.constantFrom(HOUR, 2 * HOUR, ANSWER) }, { weight: 1, arbitrary: fc.constantFrom(245 * HOUR, 250 * HOUR, 262 * HOUR) })
const prices = fc.array(fc.tuple(fc.constantFrom(-1, 0, 1, MINUTE, 20 * MINUTE, HOUR), fc.nat(2)), { maxLength: 3 }).map(all => [...new Map(all)])
const steps: fc.Arbitrary<Step> = fc.oneof(
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('begin' as const), who: owner, task, after }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constantFrom('end' as const, 'clear' as const), who: owner, task, after }) },
  { weight: 3, arbitrary: fc.record({ kind: fc.constant('change' as const), who, task: fc.constantFrom(3, 3, 3, 0), after, prices }) },
  { weight: 9, arbitrary: fc.record({ kind: fc.constant('beat' as const), who: seat, task, after, back: fc.constantFrom(1, 1, 1, 1, 0, 2), has: fc.option(kind, { freq: 20 }) }) },
  { weight: 5, arbitrary: fc.record({ kind: fc.constant('question' as const), who, task, after, aim, n, seat: fc.constantFrom(0, 0, 1, 2) }) },
  { weight: 5, arbitrary: fc.record({ kind: fc.constant('answer' as const), who: seat, task, after, aim, n, as: kind }) },
  { weight: 6, arbitrary: fc.record({ kind: fc.constantFrom('act' as const, 'announce' as const), who: seat, task, after, aim, n, as: deed }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('stop' as const), who, task, after, aim, n }) },
)
function aimed(step: Step, second: Second, now: number): Step {
  if (!('aim' in step) || step.aim === null) return step
  const all: Step[] = []
  for (const [task, t] of second.running) for (let n = 0; n < 5; n++) {
    const slot = second.slot(task, n), to = { task, n, after: 0, aim: null }
    if (slot !== null) for (const [seat, who] of PLANS[task]!.seats.entries()) {
      const place = period(slot.from + seat * GRACE), asked = t.asked.get(`${n}/${seat}`), beat = second.beats.get(`${who}/${place}`)
      if (step.kind === 'question') {
        // Mostly of a seat whose beat holds something: only that one can answer, and chance seldom gets there
        if (asked === undefined && period(now) >= place + 2) all.push(...Array<Step>((beat?.length ?? 0) > 1 ? 8 : 1).fill({ ...to, kind: 'question', who: t.owner, seat }))
      } else if (step.kind === 'answer') {
        if (asked?.shown === null && now <= asked.until) all.push({ ...to, kind: 'answer', who, as: ([0, 1, 2] as const).find(as => beat?.includes(bytesToHex(leafAt(TASKS[task]!.id, n, as)))) ?? 0 })
      } else if (step.kind === 'stop') {
        if (t.acts.get(n)?.how === 'announced') all.push({ ...to, kind: 'stop', who: t.owner })
      } else if (now >= slot.due && now < slot.due + ACTS.lateMs) all.push({ ...to, kind: step.kind, who, as: t.acts.get(n)?.as ?? step.as })
    }
  }
  return all[step.aim % all.length] ?? step
}
/** It begins with all tasks there, for most would say nothing otherwise. */
const begins: readonly Step[] = PLANS.map((_, task) => ({ kind: 'begin', who: 'ann', task, after: 0 }))

/** What everybody reads of a task is what the second one has of it. */
function same(topic: Topic, second: Second, task: number): void {
  const { id } = TASKS[task]!, row = topic.read('task', hexToBytes(id)), t = second.running.get(task)
  expect(row === null).toBe(t === undefined)
  if (row === null || t === undefined) return
  expect(row[8]).toEqual(second.missed(task).map(big))
  for (let n = 0; n < 5; n++) {
    const done = t.acts.get(n)
    expect(topic.read('acted', hexToBytes(id), numberKey(n))).toEqual(done === undefined ? null : [big(done.seat), leafAt(id, n, done.as), big(done.at), done.how])
    for (const seat of PLANS[task]!.seats.keys()) {
      const shown = t.asked.get(`${n}/${seat}`)?.shown ?? null, { result, units, output } = partsOf(shown ?? 0)
      expect(topic.read('proved', hexToBytes(id), numberKey(n, seat))).toEqual(shown === null ? null : [result, big(units), output, actOf(id, n, shown)])
    }
  }
}

describe('the program and a second writing of it', () => {
  it('take the same entries and count the same', async () => {
    await preloadStateTree()
    const counted = new Map<string, number>()
    await fc.assert(fc.asyncProperty(fc.boolean(), fc.array(steps, { minLength: 20, maxLength: 70 }), async (ready, more) => {
      // A run takes long enough that all of them together would leave the worker deaf to its runner
      await new Promise(resolve => { setImmediate(resolve) })
      const topic = new Topic(), second = new Second()
      let now = START
      for (const said of [...ready ? begins : [], ...more]) {
        now += said.after
        const step = aimed(said, second, now)
        const { id, json } = TASKS[step.task]!, hash = hexToBytes(id)
        // A beat has the leaf of every slot of any task whose turn came to this seat in its period, or others alone
        const leaves = [bytesToHex(fill(0xee))]
        let entry: CborValue, shown: CborValue[] = []
        switch (step.kind) {
          case 'begin': entry = ['begin', json]; break
          case 'beat': {
            const p = period(now) - step.back
            if (step.has !== null) for (const k of second.running.keys()) {
              const j = PLANS[k]!.seats.indexOf(step.who)
              for (let n = 0; j >= 0 && n < 5; n++) { const slot = second.slot(k, n); if (slot !== null && period(slot.from + j * GRACE) === p) leaves.push(bytesToHex(leafAt(TASKS[k]!.id, n, step.has))) }
            }
            entry = ['beat', big(p), big(leaves.length), Tree.of(listOf(leaves.map(hexToBytes))).root, FILE]
            break
          }
          case 'change':
            entry = ['change', hash]
            shown = step.prices.map(([ago, price]) => fields({
              of: [hexToBytes(PRICES), '/'], root: fill(5), by: fields({ throughMs: big(now - ago) }), rows: [fields({ path: ['price'], found: 'value', value: big(price), taken: null })],
            }))
            break
          case 'question': entry = ['question', hash, big(step.n), big(step.seat)]; break
          case 'answer': {
            const slot = second.running.has(step.task) ? second.slot(step.task, step.n) : null, mine = PLANS[step.task]!.seats.indexOf(step.who)
            // Out of the beat where it should stand, if there is one
            const all = listOf((slot === null || mine < 0 ? undefined : second.beats.get(`${step.who}/${period(slot.from + mine * GRACE)}`))?.map(hexToBytes) ?? [fill(1)])
            const index = Math.max(0, all.findIndex(leaf => bytesToHex(leaf) === bytesToHex(leafAt(id, step.n, step.as))))
            entry = ['answer', hash, big(step.n), opening(step.as), actOf(id, step.n, step.as), big(index), Tree.of(all).prove([index])]
            break
          }
          case 'act': case 'announce': entry = [step.kind, hash, big(step.n), canonicalJson(whatOf(step.as)), opening(step.as)]; break
          case 'stop': entry = ['stop', hash, big(step.n)]; break
          default: entry = [step.kind, hash]
        }
        const code = topic.run(step.who, now, entry, shown)
        expect([step, code, code === 'accepted']).toEqual([step, code, second.takes(step, now, leaves)])
        if (code === 'accepted') counted.set(step.kind, (counted.get(step.kind) ?? 0) + 1)
        same(topic, second, step.task)
      }
      for (const task of TASKS.keys()) same(topic, second, task)
    }), { numRuns: 200, seed: 20270102 })
    // None of the rules went untried
    for (const kind of ['begin', 'end', 'clear', 'change', 'beat', 'question', 'answer', 'act', 'announce', 'stop']) expect(counted.get(kind) ?? 0, kind).toBeGreaterThan(0)
  }, 300_000)
})

// ---- On a log ----

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })

it('on a log two devices count the same: a beat, a question, its answer and one act', async () => {
  await preloadStateTree()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), [ann, eve] = [createLogIdentity(), createLogIdentity()]
  let t = START
  const { genesis, entries } = buildLogGenesis({
    creator: ann, creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } }, initialAuthority: admitAs(eve.publicKeyHex, 'writer', 'eve'),
  })
  const open = (identity: typeof ann) => LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => t, store: new MemoryBytesStore() })
  const sessions = { ann: await open(ann), eve: await open(eve) }
  for (const s of Object.values(sessions)) await give(s, 'authority', entries)
  t += 1
  const program = `cas:sha256-${await cas.put(WASM, [], 'public')}`, config = batchConfig(encode([big(HOUR), big(ANSWER), [hexToBytes(ann.id)]]))
  expect(await sessions.ann.bindTopic({ topic: 'tasks', module: program, interpreter: 'batch', config, initialState: await putGenesis(cas, encode(new Map())) })).toMatchObject({ ok: true })
  await reconcilePeerSessions(sessions.ann, sessions.eve)

  const post = async (by: keyof typeof sessions, entry: CborValue, content: readonly string[] = []): Promise<string> => {
    t += 1
    const s = sessions[by], { factId } = await s.authorCommand({ topic: 'tasks', command: 'entry', input: encode(entry), content })
    await reconcilePeerSessions(sessions.ann, sessions.eve)
    const said = Object.values(sessions).map(s => { const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!; return reason ?? outcome ?? 'undecided' })
    expect(said[0]).toBe(said[1])
    return said[0]!
  }
  const record = recordOf([hexToBytes(eve.id)], hourly, ACTS), id = taskId(record), hash = hexToBytes(id)
  expect(await post('eve', ['begin', jsonOf(record)])).toBe('author')
  expect([await post('ann', ['begin', jsonOf(record)]), await post('ann', ['begin', jsonOf(record)])]).toEqual(['accepted', 'known'])

  const act: CborValue = ['act', hash, 0n, canonicalJson(whatOf(1)), opening(1)]
  expect(await post('eve', act)).toBe('time')
  t = hourly.first
  expect([await post('ann', act), await post('eve', act), await post('eve', act)]).toEqual(['author', 'accepted', 'again'])

  t = START + HOUR
  const leaves = listOf([leafAt(id, 0, 1), fill(0xee)]), tree = Tree.of(leaves), index = leaves.findIndex(leaf => bytesToHex(leaf) === bytesToHex(leafAt(id, 0, 1)))
  // The beat names its file by the id of the content, which is what the command declares
  const file = await cas.put(utf8('the leaves and the sealed outputs'), [], 'public'), beat: CborValue = ['beat', big(period(START)), 2n, tree.root, hexToBytes(file)]
  expect([await post('eve', beat), await post('eve', beat, [file])]).toEqual(['content', 'accepted'])
  t = START + 2 * HOUR
  expect(await post('ann', ['question', hash, 0n, 0n])).toBe('accepted')
  const missed = async () => Promise.all(Object.values(sessions).map(async s => (decode(await s.query('tasks', { name: 'tasks/read/1', ask: encode(['task', hash]) }) as Uint8Array) as readonly CborValue[])[8]))
  expect(await missed()).toEqual([[1n], [1n]])
  expect(await post('eve', ['answer', hash, 0n, opening(1), actOf(id, 0, 1), big(index), tree.prove([index])])).toBe('accepted')
  expect(await missed()).toEqual([[0n], [0n]])
  expect(decode(await sessions.eve.query('tasks', { name: 'tasks/all/1', ask: encode(null) }) as Uint8Array)).toEqual([hash])
  expect([await post('ann', ['end', hash]), await post('ann', ['clear', hash]), await post('ann', ['begin', jsonOf(record)])]).toEqual(['accepted', 'accepted', 'known'])
}, 120_000)
