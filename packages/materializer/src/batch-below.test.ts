import { readFileSync } from 'node:fs'
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, type CborValue } from '@chronolog/canonical'
import { LEAST_NOTICE_MS } from '@chronolog/kernel'
import { beforeAll, describe, expect, it } from 'vitest'
import { apart, placeIn } from './batch-below.js'
import { judgeMessage, verdictMessage } from './batch-messages.js'
import { PRICE, WAY_BYTES } from './batch-words.js'
import { BatchInterruptedError, MissingContentNodesError, type BatchAsk, type BatchContext, type BatchFact, type BatchOutcome, type BatchProgram, type BatchStep, type BatchJudged, type BatchVerdict } from './batch-program.js'
import {
  aboveOf, all, calls, cbor, config, declaring, fact, get, inCuts, judged, key, load, look, MODULE, NOW, onto, patched, privately, PUBLIC, put, random, recorded, rootsOf, run, set, settle, spin, Store, topicOf, topsOf, type Says, type Setting, type World,
} from './batch-program.test-support.js'

const MINUTE = 60_000, NOTHING = new Uint8Array()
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

/** The top of one topic in the evidence, with its row and the salts and keys of these. */
const TOP_BYTES = 9_300

interface More { begins?: { notice?: number; config?: Uint8Array; laws?: Uint8Array[]; unlessBegun?: unknown }; fuel?: number; uses?: unknown[] | null; config?: Uint8Array }
/** An ask as whoever writes the entry makes it: the program asked says what it needs. */
function ask(topic: string, program: string, input: Uint8Array, { begins, fuel, uses, config: under = PUBLIC.config }: More = {}): CborValue {
  const says = programs.get(program)!.needs({ ...PUBLIC, config: under }, input)
  const word = (u: BatchAsk['uses'][number]): string => u.fixed ? 'fixed' : u.spends ? 'spend' : u.how
  const all = uses === null ? undefined : uses ?? says!.uses.map(u => [u.name, word(u), ...u.turn === undefined ? [] : [u.turn]])
  return cbor({
    topic, program: hexToBytes(program), fuel: fuel ?? says!.fuel, input, uses: all, begins: begins && { config: begins.config ?? PUBLIC.config, notice: begins.notice ?? 0, laws: begins.laws, unlessBegun: begins.unlessBegun },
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
      // Its fuel paid for all that evidence can take below the tops of the topics
      expect(witness!.length + (keys?.length ?? 0)).toBeLessThanOrEqual(bound.uses.length * TOP_BYTES + ran.outcomes[0]!.fuel * 10_000 / PRICE.evidence)
      const step = { topics: bound.uses.map(({ name }) => { const root = before.get(name)?.root; return { name, ...(root === undefined ? {} : { root }) } }), fact: one, evidence: witness!, ...(keys === undefined ? {} : { editKeys: keys, committed: editKeys! }) }
      this.last = step
      const verdict = above.judge(this.setting, step, this.store)
      expect(verdict).toEqual({ says: 'outcome', ...ran.outcomes[0]!, roots: bound.uses.map(({ name }) => ran.world.get(name)?.root ?? null) })
      // So does another log that hears it from this program
      expect(above.verdict(judgeMessage(ABOVE, this.setting, step), this.store)).toEqual(verdictMessage(verdict))
      for (const { topic, program } of ran.outcomes[0]!.code === 'accepted' ? bound.asks ?? [] : []) this.#alone(before, ran.world, one, topic, program)
    }
    this.world = ran.world
    this.done.push(one)
    return ran.outcomes[0]!
  }
  /** Whoever knows nothing of what stands above `topic` comes to the same for it, and for all below. */
  #alone(before: World, after: World, fact: BatchFact, at: string, program: string): void {
    const { traces, bounds } = settle(above, before, [fact], this.store, { ...this.setting, trace: 'evidence', traceAt: at, neighbours: true, each: true }), { witness, keys, editKeys, topics, given } = traces![0]!
    const { input } = bounds[0]!.asks!.find(ask => ask.topic === at)!, whole = (name: string): string => name === '' ? at : `${at}/${name}`
    const held = above.held(topicOf(this.setting, before, at), fact.atMs, this.store)
    const step = {
      topics: topics!.map(name => { const root = before.get(whole(name))?.root; return { name, ...(root === undefined ? {} : { root }) } }), fact: { ...fact, payload: input, seal: NONE }, evidence: witness!, given: given!,
      ...(keys === undefined ? {} : { editKeys: keys, committed: editKeys! }),
    }
    const context = { place: this.setting.place, config: held?.config ?? PUBLIC.config }, judge = programs.get(program)!, verdict = judge.judge(context, step, this.store)
    // It is held to the program that stood there: before it began there was none
    if (held === null) { expect(verdict).toEqual({ says: 'none' }); return }
    expect(verdict).toMatchObject({ says: 'outcome', code: 'accepted', roots: topics!.map(name => after.get(whole(name))?.root ?? null) })
    expect(judge.verdict(judgeMessage(program, context, step), this.store)).toEqual(verdictMessage(verdict))
    expect(judge.judge({ ...context, config: config({ split: 1n }) }, step, this.store)).toEqual({ says: 'none' })
    this.alone++
    this.layer = { program, context, step, roots: topics!.map(name => after.get(whole(name))?.root ?? null) }
  }
  /** How many steps were judged so. */
  alone = 0
  /** The last step as a whole, and of the program that it asked. */
  last: BatchStep | undefined
  layer: { readonly program: string; readonly context: Pick<BatchContext, 'config' | 'place'>; readonly step: BatchStep; readonly roots: readonly (Uint8Array | null)[] } | undefined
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

  it('pay once for the evidence of what they look at in each of their calls', () => {
    const here = new Here(setting), way = 2 * PRICE.evidence * WAY_BYTES / 10_000, at = (looks: [string, Uint8Array][]) => here.do(all('top', { looks })).fuel
    here.do(all('top', {}))
    const none = at([]), one = at([['top', key('x')]])
    // `admit`, `run` and `settle` look at it. Its path has two steps
    expect(one - none).toBeGreaterThan(way)
    expect(one - none).toBeLessThan(2 * way)
  })

  it('each see what the entry is shown of other logs', () => {
    const shown = [{ of: 'bank', root: new Uint8Array(32).fill(7), by: null, rows: [{ path: ['tree', 'x'], found: 'value' as const, value: { amount: 42 }, taken: null }] }]
    const here = new Here(setting), answer = told(here.do(deal(HELLO, { begins: {} }), NOW, fact => ({ ...fact, shown })))
    expect(answer.shown).toMatchObject([{ of: 'bank', rows: [{ path: ['tree', 'x'], value: { amount: 42 } }] }])
    expect(answer.below).toMatchObject([{ answer: { shown: answer.shown } }])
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

  it('go on where they have begun already, if the ask allows for it and they stand as it says', () => {
    const here = new Here(setting), hour = 3_600_000, both = (input: Uint8Array, begins: NonNullable<More['begins']>, more: More = {}) => here.do(all('top', {}, ask('deal/1', PLAIN, input, { ...more, begins: { unlessBegun: true, ...begins } })))
    expect(both(HELLO, { notice: hour }).code).toBe('accepted')
    const row = here.held('deal/1'), judged = here.alone
    // What stood there stays and is read, and others can judge the step as any other
    expect(told(both(get(key('hello')), { notice: hour })).below).toMatchObject([{ answer: 'you' }])
    expect([here.held('deal/1'), here.alone]).toEqual([row, judged + 1])
    // Less notice than there is was asked for, and that is there
    expect(both(HELLO, { notice: 0 }).code).toBe('accepted')
    expect(here.held('deal/1')).toEqual(row)
    for (const begins of [{ notice: hour + 1 }, { notice: hour, config: config({ split: 1n }) }, { notice: hour, laws: [new Uint8Array(32).fill(5)] }, { notice: hour, unlessBegun: undefined }]) {
      expect(both(HELLO, begins)).toMatchObject({ code: 'program:begun', at: 'deal/1' })
    }
    expect(here.do(all('top', {}, ask('deal/1', BEFORE, HELLO, { begins: { notice: hour, unlessBegun: true } })))).toMatchObject({ code: 'program:begun', at: 'deal/1' })
    // What was admitted in one that goes on stays admitted, as in any other ask
    expect(here.do(deal(HELLO, { begins: { unlessBegun: true } })).code).toBe('accepted')
    const admitted = Number(here.counts('book').split(',')[0])
    expect(here.do(deal(HELLO, { begins: { unlessBegun: true }, book: { no: 'run' } })).code).toBe('no')
    expect(Number(here.counts('book').split(',')[0])).toBe(admitted + 1)
    // One that has ended isn't begun again
    expect(here.do(all('top', { changes: [{ topic: 'deal/1', from: NOW + hour, end: true }] })).code).toBe('accepted')
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: { notice: 0, unlessBegun: true } })), NOW + hour)).toMatchObject({ code: 'program:begun' })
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
    const here = new Here(setting), at = (minutes: number) => NOW + minutes * MINUTE, changed = (change: Record<string, unknown>, minutes: number): BatchOutcome => here.do(all('top', { changes: [{ topic: 'deal/1', ...change }] }), at(minutes))
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: { notice: 10 * MINUTE } })))
    expect(changed({ notice: 5 * MINUTE }, 0).code).toBe('program:early')
    expect(changed({ notice: 20 * MINUTE }, 0).code).toBe('accepted')
    expect(changed({ from: at(19), end: true }, 0).code).toBe('program:early')
    expect(changed({ from: at(20), notice: 0 }, 0).code).toBe('accepted')
    expect(changed({ from: at(39), end: true }, 19).code).toBe('accepted')
    expect(changed({ stays: true }, 20).code).toBe('accepted')
    // The end took the place of the shorter notice, and went itself
    expect(here.held('deal/1', at(100))).toMatchObject({ notice: 20 * MINUTE, ended: false })
    expect(changed({ from: at(41), end: true }, 21).code).toBe('accepted')
    expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO)), at(40)).code).toBe('accepted')
    for (const begins of [undefined, {}]) expect(here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, begins === undefined ? {} : { begins })), at(41)).code).toBe(begins === undefined ? 'program:other' : 'program:begun')
    expect(changed({ stays: true }, 41)).toMatchObject({ code: 'program:other', at: 'deal/1' })
  })

  it('stay for ten minutes at least, so that whoever only asks one needn\'t wait for what others write there', () => {
    const here = new Here(setting), end = (from: number): string => here.do(all('top', { changes: [{ topic: 'deal/1', from, end: true }] })).code
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: { notice: 0 } })))
    expect([end(NOW + LEAST_NOTICE_MS - 1), end(NOW + LEAST_NOTICE_MS)]).toEqual(['program:early', 'accepted'])
    // It changes what is there, or reads more of it than which program stands there
    const bound = (payload: Uint8Array) => above.bound(PUBLIC, [{ payload, seal: NOTHING }])[0]!.uses.find(u => u.name === 'deal/1')
    expect(bound(all('top', {}, ask('deal/1', PLAIN, HELLO, { uses: [['t0', 'write']] })))).toEqual({ name: 'deal/1', how: 'read', row: true, turn: 1 })
    expect(bound(all('top', {}, ask('deal/1', PLAIN, HELLO, { uses: [['', 'read'], ['t0', 'write']] })))).not.toHaveProperty('row')
    expect(bound(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))).toMatchObject({ how: 'write' })
  })

  it('have no more notice than what stands above them', () => {
    const here = new Here(setting)
    here.do(deal(HELLO, { begins: { notice: 100 * MINUTE }, topBegins: { notice: 20 * MINUTE } }))
    const end = (minutes: number): BatchOutcome => here.do(all('top', {}, ask('book', ABOVE, all('', { changes: [{ topic: 'deal/7', from: NOW + minutes * MINUTE, end: true }] }))))
    expect(end(19)).toMatchObject({ code: 'program:early', at: 'book/deal/7' })
    expect(end(20).code).toBe('accepted')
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
    expect(here.alone).toBeGreaterThan(5)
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

describe('a verdict on a step in which programs below were asked', () => {
  /** What a fact of another log hears of it, if it declares these modules. */
  const hears = (step: BatchStep, declared: readonly string[], store: Store, home = programs.get(PLAIN)!): string | undefined => {
    const [outcome] = run(home, new Map(), declaring([fact(1, judged(hexToBytes(ABOVE), judgeMessage(ABOVE, PUBLIC, step), 'p1'))], ...declared), store).outcomes
    return outcome!.code === 'accepted' ? (decodeCanonicalCbor(outcome!.answer, DEFAULT_DECODE_LIMITS) as ReadonlyMap<string, string>).get('code') : outcome!.code
  }
  const asked = (): Here => { const here = new Here(); here.do(deal(HELLO, { begins: {} })); expect(here.do(deal(HELLO)).code).toBe('accepted'); return here }

  it('is there if the fact that asks for it declares each program too', () => {
    const { last, store } = asked()
    expect(hears(last!, [ABOVE, PLAIN], store)).toBe('accepted')
    expect(hears(last!, [ABOVE], store)).toBe('no_verdict')
    // One that heard it before changes nothing for another
    expect([hears(last!, [ABOVE, PLAIN], store), hears(last!, [ABOVE], store)]).toEqual(['accepted', 'no_verdict'])
    // One that isn't declared is waited for by nobody, or a name that leads nowhere would hold up the log
    store.programs.delete(PLAIN)
    const other = asked().last!
    expect(hears(other, [ABOVE], store)).toBe('no_verdict')
  })

  it('goes by what the entry of the step declared, and there is none if the question keeps quiet about it', () => {
    const { last, store } = asked(), { content: _content, ...quiet } = last!.fact
    expect(hears({ ...last!, fact: quiet }, [ABOVE, PLAIN], store)).toBe('no_verdict')
    // Its own log refused it, whatever is declared here
    expect(hears({ ...last!, fact: { ...quiet, content: [ABOVE] } }, [ABOVE, PLAIN], store)).toBe('program:none')
    expect(hears({ ...last!, fact: { ...quiet, content: [] } }, [ABOVE, PLAIN], store)).toBe('program:none')
  })

  it('takes no more work for all of them together than for one', async () => {
    const here = new Here(), many = (n: number, input: Uint8Array, begins?: More['begins']) => all('top', {}, ...Array.from({ length: n }, (_, i) => ask(`deal/${i}`, PLAIN, input, begins === undefined ? {} : { begins })))
    here.do(many(4, HELLO, {}))
    const most = async (judgeFuel: number) => new Map([[ABOVE, await load(aboveOf(WASM), { judgeFuel }, ABOVE)], [PLAIN, await load(WASM, { judgeFuel }, PLAIN)]])
    const said = async (n: number, judgeFuel: number) => {
      expect(here.do(many(n, spin(60_000, 50_000))).code).toBe('accepted')
      const some = await most(judgeFuel)
      return some.get(ABOVE)!.verdict(judgeMessage(ABOVE, PUBLIC, here.last!), { ...here.store, node: here.store.node.bind(here.store), program: module => some.get(module) ?? null }) !== null
    }
    const { fuel } = here.do(many(1, spin(60_000, 50_000)))
    expect([await said(1, fuel + 1_000), await said(2, fuel + 1_000), await said(4, fuel + 1_000), await said(4, 4 * fuel + 1_000)]).toEqual([true, false, false, true])
  })

  it('is given on one of them alone, by whoever knows nothing of those above', () => {
    const here = asked(), { store } = here, whole = here.do(deal(HELLO)), { program, context, step, roots } = here.layer!, judge = (change: Partial<BatchStep>, by = program): BatchVerdict => programs.get(by)!.judge(context, { ...step, ...change }, store)
    expect(judge({})).toMatchObject({ says: 'outcome', code: 'accepted', roots })
    // All that it says too, though the row in its topic is there to be seen: nobody but the runner is told of that
    expect(told(judge({}) as BatchOutcome)).toEqual((told(whole) as { below: { answer: unknown }[] }).below[0]!.answer)
    // What it was given is part of it
    expect(told(judge({}) as BatchOutcome).given).toEqual({ all: 'all top', each: 'book' })
    expect(told(judge({ given: {} }) as BatchOutcome).given).toEqual({})
    // Another program didn't stand there
    expect(judge({}, BEFORE)).toEqual({ says: 'none' })
    // Its own topic says which did
    expect(step.topics[0]!.name).toBe('')
    expect(judge({ topics: step.topics.slice(1), evidence: encodeCanonicalCbor((decodeCanonicalCbor(step.evidence, DEFAULT_DECODE_LIMITS) as readonly CborValue[]).slice(1)) })).toEqual({ says: 'none' })
    // Also where it doesn't use that topic itself
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))
    here.do(all('top', {}, ask('deal/1', PLAIN, HELLO)))
    const plain = here.layer!, [own, ...others] = plain.step.topics
    expect([own!.name, others.map(t => t.name)]).toEqual(['', ['t0']])
    expect(programs.get(PLAIN)!.judge(plain.context, { ...plain.step, topics: others, evidence: encodeCanonicalCbor((decodeCanonicalCbor(plain.step.evidence, DEFAULT_DECODE_LIMITS) as readonly CborValue[]).slice(1)) }, store)).toEqual({ says: 'none' })
    // As the topmost one it would have other names
    const { given: _given, ...top } = step
    expect(programs.get(program)!.judge(context, top, store).says).not.toBe('outcome')
  })

  it('leaves nothing of what one did alone and then refused but what it admitted, as in its log', () => {
    const { layer, store } = asked(), { step, context, roots } = layer!
    const [run, settle, yes] = [{ no: 'run' }, { no: 'settle' }, {}].map(says => above.judge(context, { ...step, fact: { ...step.fact, payload: all('', says) } }, store) as BatchJudged)
    expect([run!.code, settle!.code, yes!.code]).toEqual(['no', 'no', 'accepted'])
    // It asked nobody. At the top both would have left what they wrote until then
    expect(run!.roots).toEqual(settle!.roots)
    for (const other of [yes!.roots, roots]) expect(run!.roots).not.toEqual(other)
  })

  it('holds one that is judged alone to its own notice, and to as many layers as its log allows', () => {
    const here = new Here(), end = (minutes: number): Uint8Array => all('', { changes: [{ topic: 'deal/7', from: NOW + minutes * MINUTE, end: true }] })
    here.do(deal(HELLO, { begins: { notice: 100 * MINUTE }, topBegins: { notice: 20 * MINUTE } }))
    here.do(all('top', {}, ask('book', ABOVE, end(20))))
    const { step, context } = here.layer!
    const judge = (payload: Uint8Array): BatchVerdict => above.judge(context, { ...step, fact: { ...step.fact, payload } }, here.store)
    expect(judge(end(20))).toMatchObject({ code: 'accepted' })
    expect(judge(end(19))).toMatchObject({ code: 'program:early', at: 'deal/7' })
    // A deal in a deal in a deal: with the book, and what stands above it, one too many
    const chain = (n: number): Uint8Array => n === 0 ? HELLO : all('', {}, ask('deal/8', n === 1 ? PLAIN : ABOVE, chain(n - 1), { begins: {} }))
    const deep = (n: number): string => {
      const input = chain(n), { fuel, uses } = above.needs(context, input)!, names = new Set(['', ...step.topics.map(t => t.name), ...uses.map(u => u.name)]), shown = decodeCanonicalCbor(step.evidence, DEFAULT_DECODE_LIMITS) as readonly CborValue[]
      const topics = [...names].sort().map(name => step.topics.find(t => t.name === name) ?? { name })
      const verdict = above.judge(context, { ...step, topics, given: { ...step.given, fuel }, fact: { ...step.fact, payload: input }, evidence: encodeCanonicalCbor(topics.map(t => shown[step.topics.indexOf(t)] ?? [null, []])) }, here.store) as BatchJudged
      const whole = here.do(all('top', {}, ask('book', ABOVE, input)))
      expect(whole.at).toBe(verdict.at === undefined ? undefined : `book/${verdict.at}`)
      expect(whole.code).toBe(verdict.code)
      return verdict.code
    }
    expect([deep(3), deep(2)]).toEqual(['program:work_limit', 'accepted'])
  })
})

it('gives a program below what the ask brings, which is at least what it says that it needs', () => {
  const here = new Here(), needs = (input: Uint8Array): number => programs.get(PLAIN)!.needs(PUBLIC, input)!.fuel, by = (input: Uint8Array, fuel: number) => here.do(all('top', {}, ask('deal/1', PLAIN, input, { fuel })))
  here.do(all('top', {}, ask('deal/1', PLAIN, HELLO, { begins: {} })))
  expect([by(HELLO, needs(HELLO) - 1).code, by(HELLO, needs(HELLO)).code]).toEqual(['program:work_limit', 'accepted'])
  // It says 100 and works for 50,000, as one does that is told more than it could know
  const short = spin(100, 50_000), enough = needs(spin(60_000, 50_000))
  expect([by(short, needs(short)), by(short, enough)]).toMatchObject([{ code: 'program:work_limit', at: 'deal/1' }, { code: 'accepted' }])
  // The fuel is part of what it was given, for whoever judges its step alone. Without it the program has what it says itself
  const { program, context, step } = here.layer!, { fuel: gave, ...said } = step.given!, judge = (fuel?: number) => programs.get(program)!.judge(context, { ...step, given: { ...said, ...(fuel === undefined ? {} : { fuel }) } }, here.store)
  expect(gave).toBe(enough)
  expect([judge(enough), judge(needs(short)), judge(needs(short) - 1), judge()].map(v => (v as BatchJudged).code)).toEqual(['accepted', 'program:work_limit', 'program:work_limit', 'program:work_limit'])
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

describe('what a fact pays for evidence', () => {
  const costs = (payload: Uint8Array, before: readonly Uint8Array[] = []): number => {
    const here = new Here()
    for (const p of before) here.do(p)
    const { code, fuel } = here.do(payload)
    expect(code).toBe('accepted')
    return fuel * 10_000
  }

  it('covers the longest way there is to a place, whatever stands around it', () => {
    // docs/STATE_TREE.md §8.7 for one key of a map and one path, and 122 for the key of that place in a private state
    expect(WAY_BYTES).toBe(1 * (41 + 256 * 34 + 66) + 97 + 122)
    const [one, other] = [set(key('a'), key('v')), set(key('b'), key('v'))]
    // The same for the first row and for one beside a hundred others
    const crowd = Array.from({ length: 100 }, (_, i) => set(key(`n${i}`), key('v')))
    expect(costs(other, crowd)).toBe(costs(one))
    expect(costs(one)).toBeGreaterThan(PRICE.evidence * WAY_BYTES)
  })

  const LONG = 4_000, a = key('a'), short = [set(a, key('v'))], long = [set(a, new Uint8Array(LONG).fill(7))]
  it.each([['is read', get(a)], ['is only measured', look(900, 'size', a)]])('covers a value that %s', (_, ask) => {
    expect(costs(ask, short)).toBeGreaterThan(PRICE.evidence * WAY_BYTES)
    expect(costs(ask, long) - costs(ask, short)).toBeGreaterThan(PRICE.evidence * (LONG - 100))
  })

  it('covers a whole table and a list of its names, whose evidence has each of them', () => {
    // `do` compares the evidence with what was paid
    const notes = Array.from({ length: 1_000 }, (_, i) => put(`n${i}`, 'x')), here = new Here(), topic = key('a')
    here.world = settle(above, here.world, declaring(notes.map((p, i) => fact(1_000_000 + i, p)), ABOVE, PLAIN, BEFORE), here.store).world
    const [, all, one] = [look(60_000, 'whole', topic), look(60_000, 'list', topic, 1_000), look(60_000, 'list', topic, 1)].map(ask => {
      const { code, fuel } = here.do(ask)
      expect(code).toBe('accepted')
      return fuel * 10_000
    })
    // One name: the way to the table, and both ends of what was looked through. For each more 256 levels, whose other sides are open
    expect(one!).toBeGreaterThan(3 * PRICE.evidence * WAY_BYTES)
    expect(all! - one!).toBeGreaterThan(999 * PRICE.evidence * 2 * 256)
  })

  it('is the same for a long value that was just written and for one that the tree has', () => {
    const facts = [set(a, new Uint8Array(100_000)), look(900, 'size', a), get(a)].map(p => entry(p)), { store, world } = fresh()
    const fuel = (cuts: readonly number[]): readonly number[] => inCuts(above, store.copy(), world, facts, cuts).outcomes.map(o => o.fuel)
    expect(fuel([1, 1, 1])).toEqual(fuel([3]))
  })
})
