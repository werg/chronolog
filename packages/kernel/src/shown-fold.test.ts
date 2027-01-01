import { openRules } from './log-rules.fixture.js'
import { bytesToHex } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { type DomainProgram, DomainFoldEngine, type FoldRow, ProgramRejectedError, type ShownCheck } from './domain-fold.js'
import type { LogRules } from './log-rules.js'
import { entryBy } from './entry.fixture.js'
import type { EntryDraft, LogEntry } from './log-entry.js'
import type { ShownRows } from './shown.js'

/** What a fold does with rows of another log, whatever checks them. Here a word is good if it is the root itself. */
const LOG = 'b'.repeat(64), PROG = '2'.repeat(64), ann = new Uint8Array(32).fill(33)
const root = (n: number) => new Uint8Array(32).fill(n), hex = (n: number) => bytesToHex(root(n))
interface Held { readonly rule: number; readonly roots: readonly string[]; readonly ended: boolean }
const check: ShownCheck = {
  seated: () => false,
  source: (value, held) => {
    const { name, rule } = value as { readonly name: string; readonly rule: number }
    return { name, record: (held as Held | undefined)?.rule === rule ? held : { rule, roots: [], ended: false } }
  },
  take: ({ of, root, word, rows }, record) => {
    const held = record as Held | undefined, name = bytesToHex(root), given = { of, root, by: null, rows: rows.map(r => ({ path: r.path, found: false as const, value: null, taken: r.taker })) }
    if (held === undefined) return { refused: 'shown:source' }
    if (held.ended) return { refused: 'shown:ended' }
    const takes = rows.flatMap(r => (r.taker === null ? [] : [{ place: 'other/app', mark: new Uint8Array(32).fill(String(r.path[0]).length), ends: null }]))
    if (word === null) return held.roots.includes(name) ? { given, record, takes, ended: false } : { refused: 'shown:root' }
    if (name === hex(99)) return { given, record: { ...held, ended: true }, takes: [], ended: true }
    return { given, record: held.roots.includes(name) ? record : { ...held, roots: [name, ...held.roots].slice(0, 2) }, takes, ended: false }
  },
}
const show = (n: number, word: boolean, more: Partial<ShownRows> = {}): ShownRows => ({ of: 'shop', root: root(n), word: word ? [] : null, rows: [], proof: new Uint8Array(), ...more })
/** From here on the log's authority has this rule for the source; null: none. */
interface Rule { readonly rule: number | null }
const rule = (rule: number | null = 1): Rule => ({ rule })

const oracle = (may: (action: string, resource: string, who: string) => boolean = () => true): LogRules =>
  openRules({ admit: ({ by }, topic) => (may('write', topic, by) ? {} : null), can: (who, action, resource) => may(action, resource, who) })
function engine(parallel = true) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: LOG, shown: check })
  const program: DomainProgram = { hash: PROG, parallel, reduce: async (state, command, _input, ctx) => {
    await new Promise(resolve => setTimeout(resolve, command === 'slow' ? 3 : 0))
    if (command === 'bad') throw new ProgramRejectedError('no')
    return { state: [...state as unknown[], [command, ...ctx.shown.map(s => bytesToHex(s.root).slice(0, 2))]] }
  } }
  e.registerProgram(program)
  for (const t of ['a', 'b']) e.bindInitial(t, PROG, [])
  return e
}
let clock = 1000
const fact = (draft: EntryDraft, by = ann): LogEntry => entryBy(by, ++clock, { log: LOG, ...draft })
const does = (topic: string, command: string, shown: readonly ShownRows[] = []): LogEntry => fact({ commands: [{ topic, command, input: {} }], shown })
/** The rule in force at each entry: that said last before it, also by an earlier fold (`from`). */
function rows(facts: readonly (LogEntry | Rule)[], base = oracle(), from: number | null = null): FoldRow[] {
  let now = from
  return facts.flatMap(f => {
    if ('rule' in f) { now = f.rule; return [] }
    const at = now, authority: LogRules = { ...base, source: name => (at === null || name !== 'shop' ? null : { name, rule: at }) }
    return [{ entry: f, rules: authority }]
  })
}
const said = (outcomes: readonly { readonly topic: string; readonly status: string; readonly reason?: string }[]) => outcomes.map(o => o.reason ?? o.status)

describe('what an entry shows of another log', () => {
  it('goes to its commands, and its root stays in the record for later ones', async () => {
    const e = engine()
    const out = await e.fold(rows([does('a', 'early', [show(1, true)]), rule(), does('a', 'first', [show(1, true)]), does('b', 'held', [show(1, false)]), does('b', 'other', [show(2, false)])]))
    expect(said(out)).toEqual(['shown:source', 'accepted', 'accepted', 'shown:root'])
    expect([e.getTopicState('a'), e.getTopicState('b')]).toEqual([[['first', '01']], [['held', '01']]])
    expect(e.getTopicState('source/shop')).toEqual({ rule: 1, roots: [hex(1)], ended: false })
  })

  it('is refused as a whole, and leaves nothing behind', async () => {
    const e = engine()
    await e.fold(rows([rule(), fact({ commands: [], shown: [show(3, true)] })]))
    const before = e.exportState()
    const out = await e.fold(rows([
      fact({ commands: [{ topic: 'a', command: 'x', input: {} }, { topic: 'b', command: 'y', input: {} }], shown: [show(1, true), show(2, false)] }),
      does('a', 'bad', [show(1, true)]), does('none', 'x', [show(1, true)]),
    ], undefined, 1))
    expect(said(out).slice(0, 2)).toEqual(['shown:root', 'shown:root'])
    expect(out.every(o => o.status === 'rejected')).toBe(true)
    expect(e.exportState().topics).toEqual(before.topics)
  })

  it('that ends a source brings nothing else', async () => {
    const e = engine()
    const out = await e.fold(rows([rule(), does('a', 'x', [show(99, true)]), fact({ commands: [], shown: [show(99, true)] }), does('a', 'y', [show(1, true)]), rule(null), rule(), does('a', 'y', [show(1, true)]), rule(2), does('a', 'z', [show(1, true)])]))
    expect(said(out)).toEqual(['shown:ended', 'accepted', 'shown:ended', 'shown:ended', 'accepted'])
    expect(e.getTopicState('a')).toEqual([['z', '01']])
  })

  it('counts for a guest also where it is refused, since somebody had to check it', async () => {
    const limits = { windowMs: 1_000_000, perKey: 2, perAccount: 2, perDomain: 2, maxEntryBytes: 100_000, perNewKey: 2, newKeyMs: 0 }
    const e = engine(), guests: LogRules = { ...oracle(), admit: () => ({ guest: { account: null, limits } }) }
    const out = await e.fold(rows([rule(), ...[1, 2, 3].map(() => does('a', 'x', [show(1, false)]))], guests))
    expect(said(out)).toEqual(['shown:root', 'shown:root', 'GUEST_LIMIT:1000000'])
    expect(e.getTopicState('a')).toEqual([])
  })

  it('brings a root alone only where its author may write', async () => {
    const e = engine(), only = oracle((action, resource) => action === 'write' && resource === 'a')
    const out = await e.fold(rows([rule(), fact({ commands: [], shown: [show(1, true)] }), does('a', 'x', [show(1, true)])], only))
    expect(said(out)).toEqual(['UNAUTHORIZED_WRITE:source/shop', 'accepted'])
    expect((e.getTopicState('source/shop') as Held).roots).toEqual([hex(1)])
  })

  it('says nothing of the log: whom the domain goes by is for the authority, whoever asks and whatever comes with it', async () => {
    const e = engine(), says = [{ relation: 'source', value: { name: 'shop', rule: 2 } }]
    const out = await e.fold(rows([rule(), does('a', 'x', [show(1, true)]), fact({ commands: [], says }), fact({ commands: [{ topic: 'a', command: 'x', input: {} }], says }), fact({ commands: [], says: [{ relation: 'grant', value: 5 }] })]))
    expect(said(out)).toEqual(['accepted', 'ENTRY_SAYS', 'ENTRY_SAYS', 'ENTRY_SAYS'])
    expect(e.getTopicState('source/shop')).toEqual({ rule: 1, roots: [hex(1)], ended: false })
  })

  it('starts anew by another rule, and forgets nothing by the same', async () => {
    const e = engine(), b = (n: number) => does('a', 'x', [show(n, false)])
    const out = await e.fold(rows([rule(), does('a', 'x', [show(1, true)]), rule(null), b(1), rule(), b(1), rule(2), b(1), does('a', 'x', [show(2, true)]), b(2)]))
    expect(said(out)).toEqual(['accepted', 'shown:source', 'accepted', 'shown:root', 'accepted', 'accepted'])
    expect(e.getTopicState('source/shop')).toEqual({ rule: 2, roots: [hex(2)], ended: false })
  })

  it('no command writes a record', async () => {
    const e = engine()
    const out = await e.fold(rows([rule(), fact({ commands: [], shown: [show(1, true)] }), does('source/shop', 'x')]))
    expect(said(out)[1]).toBe('SOURCE_RECORD')
    expect(e.getTopicState('source/shop')).toEqual({ rule: 1, roots: [hex(1)], ended: false })
  })

  it('a row is taken once, by the entry that is accepted', async () => {
    const e = engine(), taking = (command: string, ...paths: string[]) => does('a', command, [show(1, true, { rows: paths.map(p => ({ path: [p], taker: ['topic', 'a'] })) })])
    // Two of one mark in one entry, refused by its program, taken, and taken before
    expect(said(await e.fold(rows([taking('x', 'one', 'two'), taking('bad', 'one'), taking('y', 'one'), taking('z', 'two'), does('a', 'x')], undefined, 1)))).toEqual(['shown:taken', 'no', 'accepted', 'shown:taken', 'accepted'])
    expect((e.getTopicState('a') as unknown[][]).map(([command]) => command)).toEqual(['y', 'x'])
  })

  it('comes to the same however many facts run at once', async () => {
    let seed = 7
    const next = (n: number) => { seed = Math.imul(seed ^ (seed >>> 15), 2654435761) + 1 >>> 0; return seed % n }
    for (let round = 0; round < 40; round++) {
      const facts = [rule(), ...Array.from({ length: 14 }, () => {
        const parts = Array.from({ length: next(3) }, () => show(1 + next(4), next(2) === 0)), commands = Array.from({ length: next(3) }, () => ({ topic: next(2) === 0 ? 'a' : 'b', command: ['slow', 'x', 'bad'][next(3)]!, input: {} }))
        return [...(next(8) === 0 ? [rule(next(9))] : []), fact({ commands, shown: parts })]
      }).flat()]
      const all = await Promise.all([true, false].map(async parallel => { const e = engine(parallel); return [await e.fold(rows(facts)), e.exportState()] }))
      const single = engine(), one: unknown[] = []
      for (const row of rows(facts)) one.push(...await single.fold([row]))
      expect(all[0]).toEqual(all[1])
      expect(all[0]).toEqual([one, single.exportState()])
    }
  })
})
