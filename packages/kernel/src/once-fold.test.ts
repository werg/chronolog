import { describe, expect, it } from 'vitest'
import { type AuthorityOracle, type DomainProgram, DomainFoldEngine, type FoldRow, ProgramRejectedError } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import type { EntryDraft, LogEntry } from './log-entry.js'
import { OnceMarks } from './once-marks.js'
import type { ShownRows } from './shown.js'

/** A request with an end counts once, and so does a row that is taken (docs/ENTRY_FORMAT.md §3). */
const LOG = 'b'.repeat(64), PROG = '2'.repeat(64), DAY = 86_400_000, START = 1_000 * DAY
const [phone, laptop, ben] = [33, 34, 35].map(n => new Uint8Array(32).fill(n)) as [Uint8Array, Uint8Array, Uint8Array]
const entry = (at: number, draft: EntryDraft = {}, by = phone): LogEntry => entryBy(by, START + at, { log: LOG, commands: [{ topic: 'a', command: 'add', input: {} }], ...draft })
const asks = (at: number, id: string, ends: number | null | undefined, more: EntryDraft = {}, by = phone): LogEntry => entry(at, { request: { id, ...(ends === undefined ? {} : { ends: ends === null ? null : START + ends }) }, ...more }, by)
const [ann, annToo] = [entry(1).by, entry(1, {}, laptop).by]
const oracle: AuthorityOracle = {
  can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
  account: by => (by === ann || by === annToo ? 'ann' : undefined),
}
function engine(parallel = true) {
  const e = new DomainFoldEngine({
    domain: 'app', label: 'public', topics: ['a', 'b'], logId: LOG,
    shown: { seated: () => false, source: () => null, take: ({ of, root, rows }, record) => ({ given: { of, root, by: null, rows: [] }, record, takes: rows.map(r => ({ place: 'other/app', mark: new Uint8Array(32).fill(Number(r.path[0])), ends: null })), ended: false }) },
  })
  const program: DomainProgram = { hash: PROG, parallel, reduce: async (state, command, _input, ctx) => {
    await new Promise(resolve => setTimeout(resolve, command === 'slow' ? 4 : 0))
    if (command === 'bad') throw new ProgramRejectedError('no')
    return { state: [...state as string[], ctx.request.id] }
  } }
  e.registerProgram(program)
  for (const t of ['a', 'b']) e.bindInitial(t, PROG, [])
  return e
}
const rows = (entries: readonly LogEntry[], more: Partial<FoldRow> = {}): FoldRow[] => entries.map(entry => ({ entry, authority: oracle, authorityPosition: 0, ...more }))
const said = async (e: DomainFoldEngine, entries: readonly LogEntry[], more?: Partial<FoldRow>) => (await e.fold(rows(entries, more))).map(o => o.reason ?? o.status)

describe('a request with an end', () => {
  it('counts once for a person, on whichever device, and each other end or person is another request', async () => {
    const first = asks(1, 'fee', null)
    expect(await said(engine(), [
      first, asks(2, 'fee', null, {}, laptop), asks(3, 'fee', DAY), asks(4, 'fee', null, {}, ben), asks(5, 'fee', DAY, {}, laptop), asks(6, 'fee', undefined), asks(7, 'fee', undefined),
    ])).toEqual(['accepted', `operation:counted:${first.id}`, 'accepted', 'accepted', expect.stringMatching(/^operation:counted:/u), 'accepted', 'accepted'])
  })

  it('stays free while nothing was accepted, also where another command of the entry is refused', async () => {
    const e = engine(), two = (at: number, second: string) => asks(at, 'pay', null, { commands: [{ topic: 'a', command: 'add', input: {} }, { topic: 'b', command: second, input: {} }] })
    expect(await said(e, [two(1, 'bad'), two(2, 'add'), two(3, 'add')])).toEqual(['ATOMIC_FACT_ROLLED_BACK', 'no', 'accepted', 'accepted', expect.stringMatching(/^operation:counted/u), expect.stringMatching(/^operation:counted/u)])
    expect(e.getTopicState('a')).toEqual(['pay'])
  })

  it('is refused by its date: when it is over, and when its end is more than 32 days off', async () => {
    expect(await said(engine(), [asks(9, 'x', 8), asks(9, 'y', 9), asks(10, 'z', 32 * DAY + 10), asks(11, 'z', 32 * DAY + 12)])).toEqual(['operation:over', 'accepted', 'accepted', 'operation:too_far'])
  })

  it('leaves no trace once no entry can come any more that it would stop', async () => {
    const e = engine(), size = () => e.exportState().once?.flatMap(([, marks]) => marks).length ?? 0
    await said(e, [asks(1, 'soon', DAY), asks(2, 'later', 3 * DAY), asks(3, 'ever', null)])
    expect(size()).toBe(3)
    // Its end lies on this day: another of the same day may still come
    await said(e, [entry(DAY + 5)])
    expect(size()).toBe(3)
    await said(e, [asks(2 * DAY, 'soon', DAY)])
    expect(size()).toBe(3)
    await said(e, [entry(2 * DAY + 1)])
    expect(size()).toBe(2)
    // In an agreed order later ones may be dated before
    await said(e, [entry(9 * DAY)], { decidedMs: START + 2 * DAY })
    expect(size()).toBe(2)
    const next = engine()
    next.importState(e.exportState())
    expect(next.exportState()).toEqual(e.exportState())
    expect(await said(next, [asks(9 * DAY + 1, 'ever', null)])).toEqual([expect.stringMatching(/^operation:counted/u)])
  })
})

it('a row that is taken counts for one entry, and two in one entry can\'t take the same', async () => {
  const shows = (...paths: string[]): ShownRows => ({ of: 'shop', root: new Uint8Array(32), word: null, rows: paths.map(p => ({ path: [p], taker: ['topic', 'a'] })), proof: new Uint8Array() })
  expect(await said(engine(), [entry(1, { shown: [shows('1')] }), entry(2, { shown: [shows('2', '1')] }), entry(3, { shown: [shows('2')] }), entry(4, { shown: [shows('3'), shows('3')] }), entry(5, { shown: [shows('3', '3')] })]))
    // In one part a row stands once: two of them are of no form at all
    .toEqual(['accepted', 'shown:taken', 'accepted', 'shown:taken', 'ENTRY_VALUE_WRONG:shown/0'])
})

it('comes to the same whether entries fold side by side or one by one, and where marks are still in storage', async () => {
  let n = 7
  const next = (most: number): number => { n = (n * 1103515245 + 12345) % 2147483648; return n % most }
  for (let round = 0; round < 40; round++) {
    const entries = Array.from({ length: 24 }, (_, i) => asks(i * DAY / 3, `r${next(5)}`, next(3) === 0 ? undefined : next(2) === 0 ? null : (next(4) + Math.floor(i / 3)) * DAY,
      { commands: [{ topic: next(2) === 0 ? 'a' : 'b', command: ['add', 'slow', 'bad'][next(3)]!, input: {} }] }, [phone, laptop, ben][next(3)]))
    const one = engine(false), many = engine(), alone = engine()
    const expected = await one.fold(rows(entries)), singly = []
    expect(await many.fold(rows(entries))).toEqual(expected)
    // As a device that opened the state half way: nothing is there until somebody asks for it
    singly.push(...await alone.fold(rows(entries.slice(0, 12))))
    const held = alone.rows(), all = new Map([...held.once.entries()].flatMap(([, marks]) => [...marks]))
    const maps = [...held.once.entries()].map(([map]) => map), asked: string[] = []
    alone.start({ ...held, once: OnceMarks.of({ maps, find: async name => { asked.push(name); await Promise.resolve(); return all.get(name) ?? null }, all: async () => all }) })
    singly.push(...await alone.fold(rows(entries.slice(12))))
    expect(singly).toEqual(expected)
    expect(new Set(asked).size).toBe(asked.length)
    await alone.hydrate()
    expect([many.exportState(), alone.exportState()]).toEqual([one.exportState(), one.exportState()])
  }
})
