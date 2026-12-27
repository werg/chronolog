import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, hexToBytes, type CborValue } from '@chronolog/canonical'
import { beforeAll, describe, expect, it } from 'vitest'
import { apart, placeIn } from './batch-below.js'
import { BatchInterruptedError, MissingContentNodesError, type BatchAsk, type BatchContext, type BatchFact, type BatchOutcome, type BatchProgram } from './batch-program.js'
import {
  aboveOf, all, calls, cbor, declaring, fact, get, inCuts, key, load, MODULE, NOW, onto, patched, privately, PUBLIC, random, recorded, rootsOf, run, set, settle, spin, Store, topicOf, topsOf, type Says, type Setting, type World,
} from './batch-program.test-support.js'

const WASM = new Uint8Array(readFileSync(new URL('./fixtures/batch-program/program.wasm', import.meta.url)))
const NONE = new Uint8Array(0)
/** The program that has others below it, the same as it is without, and the version before that. */
const ABOVE = 'b1'.repeat(32), PLAIN = MODULE, BEFORE = '11'.repeat(32)

let above: BatchProgram, programs: ReadonlyMap<string, BatchProgram>
beforeAll(async () => {
  const [plain, before] = await Promise.all([load(WASM, {}, PLAIN), load(WASM, {}, BEFORE)])
  above = await load(aboveOf(WASM), {}, ABOVE)
  programs = new Map([[ABOVE, above], [PLAIN, plain], [BEFORE, before]])
})

interface More { begins?: { notice?: number; config?: Uint8Array }; fuel?: number; uses?: unknown[] | null; config?: Uint8Array }
/** An ask as whoever writes the entry makes it: the program asked says what it needs. */
function ask(topic: string, program: string, input: Uint8Array, { begins, fuel, uses, config = PUBLIC.config }: More = {}): CborValue {
  const [says] = programs.get(program)!.bound({ ...PUBLIC, config, at: topic }, [{ payload: input, seal: NONE }])
  const word = (u: BatchAsk['uses'][number]): string => u.fixed ? 'fixed' : u.spends ? 'spend' : u.how
  const all = uses === null ? undefined : uses ?? says!.uses.map(u => [u.name, word(u), ...u.turn === undefined ? [] : [u.turn]])
  return cbor({
    topic, program: hexToBytes(program), fuel: fuel ?? says!.fuel + 5_000, input, uses: all, begins: begins && { config: begins.config ?? PUBLIC.config, notice: begins.notice ?? 0 },
  })
}
let count = 0
const entry = (payload: Uint8Array, atMs = NOW): BatchFact => declaring([fact(++count, payload, atMs)], ABOVE, PLAIN, BEFORE)[0]!

const fresh = (): { store: Store; world: World } => { const store = new Store(); for (const [module, program] of programs) store.programs.set(module, program); return { store, world: new Map() } }
/** One fact after the other. */
class Here {
  readonly store: Store
  world: World
  readonly done: BatchFact[] = []
  constructor(readonly setting: Setting = PUBLIC) { ({ store: this.store, world: this.world } = fresh()) }
  do(payload: Uint8Array, atMs?: number, change: (fact: BatchFact) => BatchFact = f => f): BatchOutcome {
    const one = change(entry(payload, atMs)), before = this.world
    const ran = settle(above, before, [one], this.store, { ...this.setting, trace: 'evidence', neighbours: true, each: true })
    // Whoever judges it from its evidence comes to the same
    const [bound] = ran.bounds, { witness, keys, editKeys } = ran.traces![0]!
    if (bound != null) {
      const step = { topics: bound.uses.map(({ name }) => { const root = before.get(name)?.root; return { name, ...(root === undefined ? {} : { root }) } }), fact: one, evidence: witness!, ...(keys === undefined ? {} : { editKeys: keys, committed: editKeys! }) }
      expect(above.judge(this.setting, step, this.store)).toEqual({ says: 'outcome', ...ran.outcomes[0]!, roots: bound.uses.map(({ name }) => ran.world.get(name)?.root ?? null) })
    }
    this.world = ran.world
    this.done.push(one)
    return ran.outcomes[0]!
  }
  /** How often each function of the program at `topic` counted. */
  counts(topic: string): string {
    const { program, at } = topic === 'top' ? { program: above, at: undefined } : { program: programs.get(this.held(topic)?.program ?? PLAIN)!, at: topic }
    return ['admit', 'run', 'settle'].map(kind => {
      const row = program.query({ ...this.setting, ...(at === undefined ? {} : { at }) }, [topicOf(this.setting, this.world, `${topic}`)], 'fixture/count/1', key(kind), this.store)
      return row.length === 0 ? 0 : new DataView(row.buffer, row.byteOffset).getUint32(0, true)
    }).join()
  }
  held(topic: string, atMs = NOW) { return above.held(topicOf(this.setting, this.world, topic), atMs, this.store) }
}
const told = (outcome: BatchOutcome): Record<string, unknown> => {
  const plain = (v: CborValue): unknown => v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)])) : Array.isArray(v) ? v.map(plain) : v instanceof Uint8Array ? text(v) : typeof v === 'bigint' ? Number(v) : v
  const text = (bytes: Uint8Array): unknown => { try { return plain(decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)) } catch { const s = Buffer.from(bytes).toString('utf8'); return /^[\x20-\x7e]*$/u.test(s) ? s : bytesToHex(bytes) } }
  return plain(decodeCanonicalCbor(outcome.answer, DEFAULT_DECODE_LIMITS)) as Record<string, unknown>
}
/** The book with a deal below it, whose program is a plain one. */
const deal = (input: Uint8Array, { book = {}, top = {}, begins, topBegins = begins, ...more }: { book?: Says; top?: Says; topBegins?: More['begins'] } & More = {}): Uint8Array =>
  all('top', top, ask('book', ABOVE, all('', book, ask('deal/7', PLAIN, input, { ...more, ...(begins === undefined ? {} : { begins }) })), topBegins === undefined ? {} : { begins: topBegins }))
const HELLO = set(key('hello'), key('you'))

for (const [what, setting] of [['a public', PUBLIC], ['a private', privately(PUBLIC, [1])]] as const) describe(`programs below a program in ${what} log`, () => {
  it('are taken down and up again, and each hears what is meant for it', () => {
    const here = new Here(setting), outcome = here.do(deal(HELLO, { begins: {} }))
    expect(outcome).toMatchObject({ code: 'accepted', stage: 'settle' })
    const answer = told(outcome)
    expect(answer).toMatchObject({
      note: 'note top', ran: { answer: 'ran', up: 'ran top' }, size: 4,
      below: [{ topic: 'book', program: ABOVE, up: 'settled ', answer: { given: { all: 'all top', each: 'book' }, note: 'note ', ran: { answer: 'ran', up: 'ran ' }, size: 4, below: [{ topic: 'deal/7', program: PLAIN, answer: '' }] } }],
    })
    expect(answer).not.toHaveProperty('given')
    expect([here.counts('top'), here.counts('book')]).toEqual(['1,1,1', '1,1,1'])
    expect([...here.world.keys()].sort()).toEqual(['book', 'book/deal/7', 'book/deal/7/t0', 'top'])
    expect(told(here.do(deal(get(key('hello'))))).below).toMatchObject([{ answer: { below: [{ answer: 'you' }] } }])
    expect(here.held('book/deal/7')).toEqual({ program: PLAIN, config: PUBLIC.config, notice: 0, ended: false })
    expect(here.held('top')).toBeNull()
  })

  it('count together or not at all, but for what was admitted before the first no', () => {
    const cases: [string, { top?: Says; book?: Says }, string, string | undefined, string, string][] = []
    for (const how of ['no', 'trap'] as const) for (const [where, at] of [['top', undefined], ['book', 'book']] as const) for (const kind of ['admit', 'run', 'settle']) {
      const admitted = (own: string): number => how === 'trap' && kind === 'admit' && where === own ? 1 : own === 'book' && where === 'top' && kind === 'admit' ? 1 : 2
      cases.push([how, { [where]: { [how]: kind } }, how === 'no' ? 'no' : 'program:work_limit', at, `${admitted('top')},1,1`, `${admitted('book')},1,1`])
    }
    for (const [how, says, code, at, top, book] of cases) {
      const here = new Here(setting)
      expect(here.do(deal(HELLO, { begins: {} })).code).toBe('accepted')
      const deals = here.world.get('book/deal/7/t0')!.root, outcome = here.do(deal(set(key('hello'), key('all')), says))
      expect([how, says, outcome.code, outcome.at, here.counts('top'), here.counts('book')]).toEqual([how, says, code, at, top, book])
      expect(here.world.get('book/deal/7/t0')!.root).toEqual(deals)
    }
  })

  it('see below only what stood there before, and in the end what is left', () => {
    const here = new Here(setting), looks: Says = { looks: [['book/deal/7/t0', key('hello')]] }
    here.do(deal(HELLO, { begins: {} }))
    expect(told(here.do(deal(set(key('hello'), key('all')), { top: looks }))).seen).toEqual([['you'], ['you'], ['all']])
  })

  it('begin once, and nothing stays of one that does not', () => {
    const here = new Here(setting)
    expect(here.do(deal(HELLO))).toMatchObject({ code: 'program:other', at: 'book', stage: 'program' })
    expect([...here.world.keys()]).toEqual(['top'])
    // The book admitted, and would have had a row
    expect(here.do(deal(HELLO, { begins: {}, book: { no: 'settle' } }))).toMatchObject({ code: 'no', at: 'book' })
    expect([...here.world.keys()]).toEqual(['top'])
    expect(here.do(deal(HELLO, { begins: {} })).code).toBe('accepted')
    expect(here.do(deal(HELLO, { begins: {} }))).toMatchObject({ code: 'program:begun', at: 'book' })
    const other = all('top', {}, ask('book', PLAIN, HELLO))
    expect(here.do(other)).toMatchObject({ code: 'program:other', at: 'book' })
  })

  it('are exchanged as it was announced, by the time of the fact that asks', () => {
    const here = new Here(setting), hour = 3_600_000, by = (program: string, input: Uint8Array, begins?: More['begins']) => all('top', {}, ask('deal/1', program, input, begins === undefined ? {} : { begins }))
    const changed = (change: Record<string, unknown>, atMs = NOW): BatchOutcome => here.do(all('top', { changes: [{ topic: 'deal/1', ...change }] }), atMs)
    expect(here.do(by(BEFORE, HELLO, { notice: hour })).code).toBe('accepted')
    const to = { program: hexToBytes(PLAIN), from: NOW + hour }
    expect(changed({ ...to, from: NOW + hour - 1 })).toMatchObject({ code: 'program:early', at: 'deal/1' })
    // Nobody knows a third
    expect(changed({ ...to, program: new Uint8Array(32) })).toMatchObject({ code: 'program:none' })
    expect(here.held('deal/1')).not.toHaveProperty('next')
    expect(changed(to).code).toBe('accepted')
    expect(here.held('deal/1')).toEqual({ program: BEFORE, config: PUBLIC.config, notice: hour, ended: false, next: { fromMs: NOW + hour, program: PLAIN } })
    const read = get(key('hello'))
    expect(here.do(by(PLAIN, read), NOW + hour - 1)).toMatchObject({ code: 'program:other', at: 'deal/1' })
    expect(here.do(by(BEFORE, read), NOW + hour - 1).code).toBe('accepted')
    // Nobody wrote anything meanwhile
    expect(here.do(by(BEFORE, read), NOW + hour)).toMatchObject({ code: 'program:other', at: 'deal/1' })
    expect(told(here.do(by(PLAIN, read), NOW + hour)).below).toMatchObject([{ answer: 'you' }])
    expect(here.held('deal/1', NOW + hour)).toEqual({ program: PLAIN, config: PUBLIC.config, notice: hour, ended: false })
    // There is no way back: the version before doesn't say that it follows this one
    expect(changed({ program: hexToBytes(BEFORE), from: NOW + 2 * hour }, NOW + hour)).toMatchObject({ code: 'program:follows', at: 'deal/1' })
  })

  it('have a notice that nobody shortens at once, and a name that is given once', () => {
    const here = new Here(setting), at = (ms: number) => NOW + ms, changed = (change: Record<string, unknown>, ms: number): BatchOutcome => here.do(all('top', { changes: [{ topic: 'deal/1', ...change }] }), at(ms))
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: { notice: 10 } })))
    expect(changed({ notice: 5 }, 0).code).toBe('program:early')
    expect(changed({ notice: 20 }, 0).code).toBe('accepted')
    expect(changed({ from: at(19), end: true }, 0).code).toBe('program:early')
    expect(changed({ from: at(20), notice: 0 }, 0).code).toBe('accepted')
    expect(changed({ from: at(39), end: true }, 19).code).toBe('accepted')
    expect(changed({ stays: true }, 20).code).toBe('accepted')
    // The end took the place of the shorter notice, and went itself
    expect(here.held('deal/1', at(100))).toMatchObject({ notice: 20, ended: false })
    expect(changed({ from: at(41), end: true }, 21).code).toBe('accepted')
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO)), at(40)).code).toBe('accepted')
    for (const begins of [undefined, {}]) expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, begins === undefined ? {} : { begins })), at(41)).code).toBe(begins === undefined ? 'program:other' : 'program:begun')
    expect(changed({ stays: true }, 41)).toMatchObject({ code: 'program:other', at: 'deal/1' })
  })

  it('have no more notice than what stands above them', () => {
    const here = new Here(setting)
    here.do(deal(HELLO, { begins: { notice: 100 }, topBegins: { notice: 10 } }))
    const end = (ms: number): BatchOutcome => here.do(all('top', {}, ask('book', ABOVE, all('', { changes: [{ topic: 'deal/7', from: NOW + ms, end: true }] }))))
    expect(end(9)).toMatchObject({ code: 'program:early', at: 'book/deal/7' })
    expect(end(10).code).toBe('accepted')
  })

  it('come to the same in any cut, on a device that has nothing in memory, and one that has to fetch each node', () => {
    const here = new Here(setting), next = random(7)
    const some = [0, 1, 2].map(n => all('top', {}, ask(`deal/${n}`, PLAIN, HELLO, { begins: {} })))
    for (let i = 0; i < 40; i++) {
      const says = (): Says => next(6) === 0 ? { [next(2) === 0 ? 'no' : 'trap']: ['admit', 'run', 'settle'][next(3)]! } : {}, input = set(key(`k${next(9)}`), key(`v${i}`))
      some.push(next(3) === 0 ? deal(input, { top: says(), book: says(), ...(next(3) === 0 ? { begins: {} } : {}) })
        : all('top', says(), ...[0, 1, 2].filter(() => next(2) === 0).map(n => ask(`deal/${n}`, PLAIN, input))))
    }
    const outcomes = some.map((payload, i) => here.do(payload, NOW + i)), want = { roots: rootsOf(here.world), outcomes: recorded({ world: here.world, outcomes }).outcomes }
    expect(new Set(outcomes.map(o => o.code)).size).toBeGreaterThan(3)
    for (const [cuts, forget] of [[[], false], [[7, 1, 13], false], [[20], true]] as const) {
      const { store, world } = fresh()
      expect(recorded(inCuts(above, store, world, here.done, cuts, { ...setting, fresh: forget }))).toEqual(want)
    }
    // All that a call lacks is fetched, and it is made again from the start
    const { store, world } = fresh(), half = settle(above, world, here.done.slice(0, 20), store, setting).world, before = store.copy()
    above.forget()
    for (const hash of store.nodes.keys()) store.away.add(hash)
    let state = half
    for (const one of here.done.slice(20)) for (;;) {
      try { state = settle(above, state, [one], store, setting).world; break } catch (error) {
        if (!(error instanceof MissingContentNodesError)) throw error
        for (const hash of error.nodes) expect(store.away.delete(hash)).toBe(true)
      }
    }
    expect(rootsOf(state)).toBe(want.roots)
    expect(before.under(...topsOf(half)).length).toBeGreaterThan(5)
  })
})

it('leaves nothing of a fact at which a call broke off, and gives what came before it', () => {
  const here = new Here()
  here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))
  const payload = all('top', {}, ask('deal/1', PLAIN, get(key('hello')))), other = all('top', {}, ask('deal/2', BEFORE, HELLO, { begins: {} }))
  const first = run(above, here.world, [entry(payload)], here.store), roots = rootsOf(first.world)
  here.store.programs.delete(BEFORE)
  let error: unknown
  try { run(above, here.world, [entry(payload), entry(other), entry(payload)], here.store) } catch (e) { error = e }
  // The second fact was admitted at the top before its program was found to be missing
  expect(error).toBeInstanceOf(BatchInterruptedError)
  const { done, nodes } = error as BatchInterruptedError
  expect(nodes).toEqual([BEFORE])
  expect(done.outcomes.map(o => o.code)).toEqual(['accepted'])
  const names = calls(above, here.world, [entry(payload), entry(other), entry(payload)], { ...here.store, program: module => programs.get(module) ?? null, node: here.store.node.bind(here.store) }).names
  expect(rootsOf(onto(here.world, names, done).world)).toBe(roots)
})

it('begins no topic where something stands already', async () => {
  const here = new Here(), earlier = await load(patched(aboveOf(WASM), 'deal/*', 'dial/*'), {}, 'b2'.repeat(32))
  here.world = settle(earlier, here.world, [entry(all('deal/1', {}))], here.store).world
  expect([...here.world.keys()]).toEqual(['deal/1'])
  expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))).toMatchObject({ code: 'program:begun', at: 'deal/1' })
  // And what kept programs somewhere may not be followed by what doesn't
  expect(earlier.follows(PUBLIC, { module: BEFORE, config: PUBLIC.config }, above.about)).toEqual({ refused: 'below' })
  expect(above.follows(PUBLIC, { module: BEFORE, config: PUBLIC.config }, above.about)).toBe('same')
})

describe('what a fact may touch', () => {
  const bound = (payload: Uint8Array, context: BatchContext = PUBLIC) => above.bound(context, [{ payload, seal: NONE }])[0]

  it('follows from its bytes, with all that is asked below', () => {
    const all = bound(deal(HELLO, { begins: {}, fuel: 9_000 }))!
    expect(all.uses.map(u => [u.name, u.how, u.turn ?? 0])).toEqual([['book', 'write', 1], ['book/deal/7', 'write', 2], ['book/deal/7/t0', 'write', 2], ['top', 'write', 0]])
    expect(all.asks!.map(a => a.topic)).toEqual(['book'])
    expect(all.fuel).toBe(all.own!.fuel + all.asks![0]!.fuel)
    expect(all.asks![0]!.fuel).toBeGreaterThan(9_000)
  })

  it('holds for the one below: more than the ask says is a no, and so is more work', () => {
    const here = new Here()
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))
    // It writes `t0` below its own topic
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { uses: null })))).toMatchObject({ code: 'program:work_limit', at: 'deal/1' })
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { uses: [['t0', 'read']] })))).toMatchObject({ code: 'program:work_limit', at: 'deal/1' })
    const says = bound(all('top', {}, ask('deal/1', PLAIN, spin(100_000, 90_000), { fuel: 500 })))!
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, spin(100_000, 90_000), { fuel: 500 })))).toMatchObject({ code: 'program:work_limit', at: 'deal/1', fuel: says.fuel })
    expect(here.counts('top')).toBe('4,1,1')
  })

  it('has no place where somebody else writes', () => {
    // It asks where it keeps no programs, writes the state of one that it has below, or a topic without a name
    expect(bound(all('top', {}, ask('other', PLAIN, HELLO)))).toBeNull()
    expect(bound(all('deal/1/t0', {}))).toBeNull()
    expect(bound(all('', {}))).toBeNull()
    const here = new Here()
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))
    expect(here.do(all('deal/1', {}))).toMatchObject({ code: 'program:work_limit' })
    expect(here.do(all('top', { quiet: true, changes: [{ topic: 'deal/1', stays: true }] }))).toMatchObject({ code: 'program:work_limit' })
  })

  it('is refused with more than a fact can take', () => {
    expect(bound(all('top', {}, ask('deal/1', PLAIN, HELLO, { fuel: 2 ** 33 })))).toBeNull()
  })

  it('waits for a program that its entry declares, and for no other', () => {
    const here = new Here(), payload = all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} }))
    expect(here.do(payload, NOW, f => ({ ...f, content: [ABOVE] }))).toMatchObject({ code: 'program:none', at: 'deal/1' })
    here.store.programs.delete(PLAIN)
    let error: unknown
    try { run(above, here.world, [entry(payload)], here.store) } catch (e) { error = e }
    expect(error).toMatchObject({ nodes: [PLAIN] })
    // Nothing of the admission before is left of a call that was thrown away
    here.store.programs.set(PLAIN, programs.get(PLAIN)!)
    expect(here.do(payload).code).toBe('accepted')
    expect(here.counts('top')).toBe('2,1,1')
  })
})

it('knows whose a topic is by its name', () => {
  const below = ['book', 'deal/*']
  expect(['book', 'book/x', 'books', 'deal', 'deal/1', 'deal/1/x', 'deal/', 'top'].map(name => placeIn(below, name))).toEqual(['is', 'inside', null, null, 'is', 'inside', null, null])
  expect([below, ['a/*', 'b/*'], []].map(apart)).toEqual([true, true, true])
  expect([['book', 'book/*'], ['a/*', 'a/b'], ['a', 'a'], ['*/a'], ['a*'], ['a//b'], ['*', 'a']].map(apart)).toEqual([false, false, false, false, false, false, false])
})
