import type { SignerChange } from '@chronolog/authority/signers'
import { bytesToHex, NO_STEP } from '@chronolog/canonical'
import { encodeKernelCbor, MAX_SHOWN, MAX_SHOWN_ROWS, onceMark, readShown, shownFits, shownPart, type EntryPart, type ShownRows, type SourceOf } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { Tree } from './index.js'
import { walkSteps, type ShownStep } from './signers.js'
import { A, AT, claimedSteps, code as codeKey, F, fill, idOf, keyOf, KEYS, laptop, madeStep, passkey, person, phone, service, tablet, thief, took, vote, type Person, type VoteSaid } from './path-check.fixture.js'
import { after, AGAIN, at, inDomain, KINDS, other, ROW, RULE, show, type Said, source, src, STATE, stateTree, SWAP, TAKER } from './shown.fixture.js'
import { checkShown, firstRecord, goesOnFrom, MAX_AHEAD_MS, MAX_HELD_ROOTS, readSourceRule, readWord, ShownKeyMissing, sourceValue, takeShown, wordValues, type ShownTaken, type SourceRecord, type SourceRule } from './shown.js'

const word = (of: SourceOf, root: Uint8Array, value: unknown) => readWord(of, root, value, keyOf)
const take = (shown: ShownRows, record: SourceRecord | null = null, at: number | null = F + 50): ShownTaken => takeShown(shown, record, at, word)
const record = (rule: Partial<SourceRule> = {}): SourceRecord => firstRecord({ ...RULE, ...rule })
/** An entry's part as it comes, with the keys beside it. */
const bytes = (shown: ShownRows, keys: readonly unknown[] = KEYS) => encodeKernelCbor([shownPart(0, shown), keys])
const code = (f: () => unknown): string => { try { f(); return 'taken' } catch (error) { return (error as { code?: string }).code ?? String(error) } }

describe('a log that introduces itself', () => {
  it('needs nothing but its id', () => {
    const { given, record: none, takes } = take(show(src.of, src))
    expect(given).toEqual({ of: src.of, root: stateTree().root, by: { throughMs: F, authorityMs: A, step: NO_STEP, weight: 2 }, rows: [{ path: ['notes', 'ann'], found: 'value', value: 'hello', taken: null }] })
    expect([none, takes]).toEqual([null, []])
  })
  it('shows what is not there', () => { expect(take(show(src.of, src, { rows: [{ path: ['notes', 'ben'], taker: null }] })).given.rows[0]).toMatchObject({ found: false, value: null }) })

  it('is refused with a word of another log, another domain or of too few', () => {
    expect(code(() => take({ ...show(src.of, src), of: other.of }))).toBe('shown:word')
    expect(code(() => take({ ...show(src.of, src), of: [src.log, 'bank'] }))).toBe('shown:word')
    expect(code(() => take(show(src.of, src, { by: [phone] })))).toBe('shown:word')
    expect(code(() => take(show(src.of, src, { by: [phone, thief] })))).toBe('shown:word')
    expect(code(() => take({ ...show(src.of, src), root: fill(9) }))).toBe('shown:word')
    expect(code(() => take(show(src.of, src, { vote: { through: null } })))).toBe('shown:word')
  })

  it('nor with lists other than it began with', () => {
    const good = show(src.of, src), [start, steps, said] = good.word as [unknown[], unknown[], unknown[]], [kind, now, lists, part] = start
    const list = (lists as [string, unknown[]][])[0]![1]
    // Weight, need, a signer more, one left out, another place, digests changed
    const [rules, settings, need, least, liars, total, count, members, beside] = list as [string, object, number, number, number, number, number, unknown[][], Uint8Array[]]
    const bent: unknown[][] = [
      [rules, settings, 1, least, liars, total, count, members, beside], [rules, settings, need, least, liars, 2, count, members, beside], [rules, settings, need, least, liars, total, 2, members, beside],
      [rules, settings, need, least, liars, total, count, members.map(m => m.with(2, 9)), beside], [rules, settings, need, least, liars, total, count, members.slice(1), beside],
      [rules, settings, need, least, liars, total, count, members, [fill(1)]], [rules, settings, need, least, liars, total, count, members, []], [rules, settings, need, least, liars, total, count, members, [...beside, fill(1)]],
      [rules, settings, need, least, liars, total, count, [...members].reverse(), beside], [rules, { ...settings, liars: 1 }, need, least, liars, total, count, members, beside],
    ]
    for (const l of bent) expect(code(() => take({ ...good, word: [[kind, now, [['roots', l]], part], steps, said] })), JSON.stringify(l.slice(2, 7))).toBe('shown:word')
    expect(code(() => take({ ...good, word: [['genesis', now, lists, (show(other.of, other).word as unknown[][])[0]![3]], steps, said] }))).toBe('shown:word')
    expect(code(() => take({ ...good, word: [start, steps, said] }))).toBe('taken')
  })

  it('nor with a list that names a signer twice, or out of order: each has one place', () => {
    const good = show(src.of, src), [[kind, now, lists, part], steps, said] = good.word as [unknown[], unknown[], unknown[]], list = (lists as [string, unknown[]][])[0]![1], members = list[7] as unknown[][]
    const why = (twisted: unknown[][]): string => {
      try { take({ ...good, word: [[kind, now, [['roots', list.with(7, twisted)]], part], steps, said] }); return 'taken' } catch (error) { return (error as { reason?: string }).reason ?? String(error) }
    }
    expect(members.length).toBeGreaterThan(1)
    // Refused for its form, so also from a log whose genesis has such a list
    expect(why([members[0]!, members[0]!.with(0, members[1]![0])])).toBe('a signer is wrong')
    expect(why([members[1]!.with(0, members[0]![0]), members[0]!.with(0, members[1]![0])])).toBe('a signer is wrong')
    expect(why(members)).toBe('taken')
  })

  it('says which kinds this version does not know', () => {
    const good = show(src.of, src), [start, steps, said] = good.word as unknown[][]
    expect(code(() => take({ ...good, word: [start, steps, ['sample', ...said!.slice(1)]] }))).toBe('shown:kind')
    expect(code(() => take({ ...good, word: [['later', ...start!.slice(1)], steps, said] }))).toBe('shown:kind')
  })

  it('cannot begin after a step, since nobody here knows that step', () => {
    const one = took(src.from, SWAP), shown = show(src.of, src, { from: after(src.from, SWAP, one), at: one, by: [phone, service] })
    expect(code(() => take(shown))).toBe('shown:step')
  })
})


describe('a source that the domain has a record of', () => {
  it('counts by its name, and its root is sent once', () => {
    const { given, record: held } = take(show('home', src), record())
    expect(given.by).toEqual({ throughMs: F, authorityMs: A, step: NO_STEP, weight: 2 })
    expect(held).toEqual({ ...record(), roots: [{ root: bytesToHex(stateTree().root), throughMs: F, authorityMs: A, step: NO_STEP, weight: 2 }] })
    const again = take({ ...show('home', src), word: null }, held)
    expect(again.given).toEqual(given)
    expect(again.record).toBe(held)
    // The same word once more changes nothing either
    expect(take(show('home', src), held).record).toBe(held)
    expect(code(() => take({ ...show('home', src), word: null }, record()))).toBe('shown:root')
    expect(code(() => take(show('home', src)))).toBe('shown:source')
    expect(code(() => take(show('home', other), record()))).toBe('shown:word')
  })

  it('answers where its rule says, and not when its newest root is too old', () => {
    const paths = (...path: string[]) => code(() => take(show('home', src, { rows: [{ path, taker: null }] }), record()))
    expect([paths('notes', 'ann'), paths('out', 'bank', 'id1'), paths('out', 'other'), paths('out'), paths('log')]).toEqual(['taken', 'taken', 'shown:path', 'shown:path', 'shown:path'])
    expect(code(() => take(show('home', src), record({ age: 50 }), F + 50))).toBe('taken')
    expect(code(() => take(show('home', src), record({ age: 50 }), F + 51))).toBe('shown:old')
  })

  it('may ask for more than its own list does', () => {
    const by = (rule: Partial<SourceRule>, ...who: Person[]) => code(() => take(show('home', src, { by: who }), record(rule)))
    expect([by({ need: [2, 3] }, phone, laptop), by({ need: [2, 3] }, phone, laptop, service)]).toEqual(['shown:few', 'taken'])
    expect([by({ who: [service.id] }, phone, laptop), by({ who: [service.id] }, phone, service)]).toEqual(['shown:few', 'taken'])
    const two = { who: [phone.id, service.id], need: [1, 2] as const }
    expect([by(two, phone, laptop), by(two, phone, service)]).toEqual(['shown:few', 'taken'])
    // It never asks for less
    expect(by({ need: [0, 1] }, phone)).toBe('shown:word')
  })

  it('goes on from step to step, from whichever the record holds', () => {
    const one = took(src.from, SWAP), two = took(one, AGAIN), first = madeStep(SWAP, NO_STEP, { kinds: KINDS, log: src.log }), second = madeStep(AGAIN, one.signers.step, { log: src.log })
    const steps = (record: SourceRecord | null) => record!.steps.map(s => s.number)
    const held = take(show('home', src, { steps: [first], under: one, by: [phone, tablet] }), record()).record
    expect(steps(held)).toEqual([0, 1])
    // Nothing of the genesis any more, and only those who signed
    const under = show('home', src, { from: after(src.from, SWAP, one), at: one, by: [phone, tablet], ...at(1) })
    expect(steps(take(under, held).record)).toEqual([0, 1])
    expect(code(() => take(under, record()))).toBe('shown:step')
    const on = take(show('home', src, { from: after(src.from, SWAP, one), at: one, steps: [second], under: two, by: [service, tablet], ...at(2) }), held).record
    expect(steps(on)).toEqual([0, 1, 2])
    expect(steps(take(show('home', src, { steps: [first, second], under: two, by: [service, tablet] }), record()).record)).toEqual([0, 1, 2])
    // A new root counts under the last step alone, and those who were let go do not
    expect(code(() => take({ ...under }, on))).toBe('shown:step')
    expect(code(() => take(show('home', src, { steps: [first], under: one, by: [laptop, phone], ...at(3) }), on))).toBe('shown:word')
    // One made up for a step that never was
    expect(code(() => take(show('home', src, { from: after(src.from, AGAIN, one), at: one, by: [phone, tablet], ...at(1) }), held))).toBe('shown:word')
  })

  it('goes over to a stronger step, or stops there if its rule says so', () => {
    const thiefs: readonly SignerChange[] = [{ admit: tablet.id, lists: { roots: 5 } }], owners: readonly SignerChange[] = [{ remove: [laptop.id] }]
    const theirs = madeStep(thiefs, NO_STEP, { asks: phone, says: [laptop, passkey], kinds: KINDS, log: src.log }), mine = madeStep(owners, NO_STEP, { log: src.log })
    const bad = took(src.from, thiefs), good = took(src.from, owners)
    const held = (rule: Partial<SourceRule>) => take(show('home', src, { steps: [theirs], under: bad, by: [tablet], ...at(1) }), record(rule)).record!
    // Nobody has to show the one that falls
    const over = show('home', src, { steps: [mine], under: good, by: [phone, service], ...at(2) })
    const follow = take(over, held({})).record!
    expect(follow.steps.map(s => s.hash)).toEqual([NO_STEP.hash, good.signers.step.hash])
    expect(follow.roots.map(r => r.root)).toEqual([bytesToHex(fill(2))])
    expect(code(() => take(show('home', src, { steps: [theirs], under: bad, by: [tablet], ...at(3) }), follow))).toBe('shown:step')
    const stopped = take(over, held({ stronger: 'stop' })).record!
    expect(stopped.ended).toEqual({ step: { number: 1, hash: good.signers.step.hash } })
    expect(stopped.roots.map(r => r.root)).toEqual([bytesToHex(fill(1))])
    for (const next of [over, { ...over, root: fill(1), word: null }]) expect(code(() => take(next, stopped))).toBe('shown:ended')
    // A new rule goes on from the step that stopped the old one, and only for that same log. One that never stopped begins without a step
    const from = goesOnFrom(stopped, stopped.rule.of)
    expect(from).toEqual({ number: 1, hash: good.signers.step.hash })
    expect(take(over, record({ stronger: 'stop', from })).record!.ended).toBe(null)
    expect([goesOnFrom(stopped, [stopped.rule.of[0], 'another']), goesOnFrom(follow, follow.rule.of), goesOnFrom(undefined, stopped.rule.of)]).toEqual([null, null, null])
  })

  it('goes by no step that a sign-in alone made, until a key from before says yes to it or takes it back', () => {
    const { bare, alone, late, back } = claimedSteps(src.from), by = [tablet, phone]
    const under = (...steps: ShownStep[]) => walkSteps(src.from, [bare, ...steps], keyOf, undefined, true)
    const said = (steps: readonly ShownStep[], who: readonly Person[]) => show('home', src, { by: who, steps: [bare, ...steps], under: under(...steps), rows: [], vote: { through: F } })
    expect(() => take(said([alone], by), firstRecord(RULE))).toThrow('nothing but a sign-in stands behind it')
    const confirmed = take(said([late], by), firstRecord(RULE)).record!
    expect(confirmed.steps.map(s => [s.number, s.made?.waitMs])).toEqual([[0, undefined], [1, 0], [2, 0]])
    // The one that was gone back over is shown, and stands in no record
    const returned = take(said([alone, back], [phone, laptop]), firstRecord(RULE)).record!
    expect(returned.steps.map(s => [s.number, s.hash])).toEqual([[0, NO_STEP.hash], [1, under().signers.step.hash], [2, under(alone, back).signers.step.hash]])
    // Neither takes the other's place
    expect(() => take(said([alone, back], [phone, laptop]), confirmed)).toThrow('shown:step')
  })

  it('goes over by the source\'s own rule: not to one with less behind it, nor after its days', () => {
    const DAY = 86_400_000, late = (days: number) => AT + days * DAY
    const owners: readonly SignerChange[] = [{ remove: [laptop.id] }], two = madeStep(owners, NO_STEP, { asks: phone, says: [laptop, passkey], log: src.log }), good = took(src.from, owners)
    const others: readonly SignerChange[] = [{ remove: [phone.id] }], other = took(src.from, others)
    const word = (when: number) => show('home', src, { steps: [madeStep(others, NO_STEP, { log: src.log, at: when })], under: other, by: [laptop, service], ...at(2) })
    const held = take(show('home', src, { steps: [two], under: good, by: [phone, service], ...at(1) }), record()).record!
    expect(held.steps[1]!.made).toEqual({ keys: { passkey: true, code: false, half: true }, at: AT, waitMs: 7 * DAY })
    expect(take(word(late(6)), held).record!.steps[1]!.hash).toBe(other.signers.step.hash)
    for (const when of [late(7), AT - 1]) expect(code(() => take(word(when), held))).toBe('shown:step')
    // Passkey and code stand for good
    const firm = take(word(AT), record()).record!
    expect(firm.steps[1]!.made!.waitMs).toBe(0)
    expect(code(() => take(show('home', src, { steps: [two], under: good, by: [phone, service], ...at(1) }), firm))).toBe('shown:step')
  })

  it('ends when it says two things of one time, and only then', () => {
    const held = take(show('home', src, at(1)), record()).record!
    // The rights as of another time: another state, and no second word for the same one
    expect(take(show('home', src, at(2, { through: F + 1, authority: A })), held).record).toMatchObject({ ended: null, roots: [{}, {}] })
    const split = take(show('home', src, at(2, { through: F + 1, authority: A + 1 })), held)
    expect(split.record).toEqual({ ...held, ended: { split: [bytesToHex(fill(1)), bytesToHex(fill(2))] } })
    expect(code(() => take(show('home', src, at(3)), split.record))).toBe('shown:ended')
  })

  it('a signer that was taken off says nothing more, of whatever time, and it ends the source no more', () => {
    const owners: readonly SignerChange[] = [{ remove: [phone.id] }], step = madeStep(owners, NO_STEP, { log: src.log }), now = took(src.from, owners)
    const on = (n: number, record: SourceRecord) => take(show('home', src, { steps: [step], under: now, by: [laptop, service], ...at(n) }), record).record!
    const theirs = (n: number, more: VoteSaid = {}) => show('home', src, { by: [phone, service], ...at(n, more) })
    const held = on(9, take(theirs(1), record()).record!)
    expect(held.roots.map(r => r.root)).toEqual([bytesToHex(fill(9)), bytesToHex(fill(1))])
    // Also of the time before: it could be dated as they like
    expect([theirs(2), theirs(3, { through: AT }), theirs(4, { through: AT + 100 }), theirs(5, { through: F + 1, authority: A + 1 })].map(s => code(() => take(s, held)))).toEqual(Array(4).fill('shown:step'))
    // What it had said ahead goes with the step
    const ahead = take(theirs(6, { through: AT + 50 }), record({ old: null })).record!
    expect(on(9, ahead).roots.map(r => r.root)).toEqual([bytesToHex(fill(9))])
    // A source that it ended by two roots for one time counts again
    const split = take(theirs(7, { through: F + 1, authority: A + 1 }), take(theirs(1), record()).record).record!
    expect(split.ended).not.toBe(null)
    expect(code(() => take(theirs(8), split))).toBe('shown:ended')
    expect(on(9, split)).toMatchObject({ ended: null, roots: [{ root: bytesToHex(fill(9)) }], steps: [{ number: 0 }, { number: 1 }] })
  })

  it('one key\'s early word is for who takes it alone, and leaves no root in the record', () => {
    const home = inDomain(src, 'authority'), of = { rule: { of: [src.from.log, 'authority'], at: [['notes']] } as const }, over = stateTree().root
    const said = (more: VoteSaid = {}, from = home.first): ShownRows => ({ ...show('home', home), word: wordValues(from, home.from, 'authority', [], { vote: vote(thief, { log: src.log, domain: 'votes/authority', over, through: F, authority: F, ...more }), opens: [] }) })
    const early = (shown: ShownRows, held = record(of.rule), at: number | null = F) => takeShown(shown, held, at, word, { early: true, barred: [] }), why = (f: () => unknown) => code(f)
    const { given, record: after } = early(said())
    expect(given).toMatchObject({ by: { throughMs: F, weight: 0 }, early: { by: thief.id, devices: [phone.id, laptop.id].sort(), proofs: [passkey.id, codeKey.id].sort(), opens: [] } })
    expect(after).toEqual(record(of.rule))
    // No topic, and nobody a log introduces itself to
    expect([why(() => take(said(), record(of.rule))), why(() => take({ ...said(), of: home.of }))]).toEqual(['shown:kind', 'shown:kind'])
    // Not in place of a newer root, not ahead of time, not by other rights, nor for another state
    const enough = take(show('home', home), record(of.rule)).record!
    expect(why(() => early(said(), enough))).toBe('shown:old')
    expect(why(() => early(said({ through: F + 1, authority: F + 1 }), enough))).toBe('taken')
    expect(why(() => early(said({ through: F + 60_001, authority: F + 60_001 })))).toBe('shown:early')
    expect([said({ authority: F - 1 }), said({ over: fill(9) }), said({ domain: 'votes/app' }), said({ log: other.log })].map(s => why(() => early(s)))).toEqual(Array(4).fill('shown:word'))
    // Who was put out signs for nothing here
    expect(why(() => takeShown(show('home', home, { by: [phone, service] }), record(of.rule), F, word, { early: true, barred: [phone.id] }))).toBe('shown:word')
    expect(why(() => takeShown(show('home', home, { by: [laptop, service] }), record(of.rule), F, word, { early: true, barred: [phone.id] }))).toBe('taken')
  })

  it('whom a proof put out makes no step alone, and is heard again after one that two of the owner\'s keys made', () => {
    const home = inDomain(src, 'authority'), of = { rule: { of: [src.from.log, 'authority'], at: [['notes']] } as const }, held = record(of.rule), DAY = 86_400_000
    const changes: readonly SignerChange[] = [{ admit: tablet.id, lists: { roots: 1 } }], now = took(home.from, changes)
    const by = (step: ShownStep, signs: Person, barred = [phone.id]) => takeShown(show('home', home, { steps: [step], under: now, by: [signs, tablet, service], ...at(1) }), held, F, word, { early: true, barred })
    const made = (asks: Person, says: readonly Person[]) => madeStep(changes, NO_STEP, { asks, says, kinds: KINDS, log: src.log })
    /** One key alone, and after its days the word of whoever counts them. */
    const waited = (asks: Person, says: readonly Person[]): ShownStep => {
      const first = made(asks, says), about = idOf(first.ask, first.ask.parts.map(p => p.part))
      return { ...first, words: [...first.words, ...madeStep(changes, NO_STEP, { asks, says: [service], about, word: { from: AT, to: AT + 7 * DAY }, log: src.log, at: AT + 7 * DAY }).words] }
    }
    // More than half of the devices is one key, and the phone is needed for it
    const alone = waited(phone, [laptop])
    expect(by(alone, laptop, []).record!.steps).toHaveLength(2)
    expect(code(() => by(alone, laptop))).toBe('shown:step')
    // Somebody else's one key makes a step, and the phone stays out
    expect(by(waited(passkey, []), laptop)).toMatchObject({ record: { steps: [{ number: 0 }, { number: 1 }] } })
    expect(by(waited(passkey, []), laptop)).not.toHaveProperty('settled')
    expect(code(() => by(waited(passkey, []), phone))).toBe('shown:word')
    // Two of them settle it: without the phone, and with it
    for (const step of [made(passkey, [codeKey]), made(phone, [laptop, codeKey])]) expect(by(step, phone)).toMatchObject({ settled: true, record: { steps: [{ number: 0 }, { number: 1 }] } })
  })

  it('no root is of a time to come', () => {
    const of = (ahead: number) => code(() => take(show('home', src, at(1, { through: F + ahead })), record(), F))
    expect([of(MAX_AHEAD_MS), of(MAX_AHEAD_MS + 1)]).toEqual(['taken', 'shown:early'])
  })

  it('keeps the newest roots, and a word within `old` counts whether they hold it or not', () => {
    let held = record()
    for (let n = 1; n <= 20; n++) held = take(show('home', src, at(n)), held).record!
    expect(held.roots.map(r => r.throughMs - F)).toEqual(Array.from({ length: MAX_HELD_ROOTS }, (_, i) => 20 - i))
    const early = show('home', src, at(2))
    expect(code(() => take({ ...early, word: null }, held))).toBe('shown:root')
    expect(take(early, held).given.by).toMatchObject({ throughMs: F + 2 })
    expect(take(early, held).record!.roots).toHaveLength(MAX_HELD_ROOTS)
    const late = take(show('home', src, at(200, { through: F + 1012 })), held).record!
    expect(late.roots.map(r => r.throughMs - F)).toEqual([1012, 20, 19, 18, 17, 16, 15, 14, 13, 12])
    expect(code(() => take(show('home', src, at(11)), late))).toBe('shown:old')
  }, 60_000)

  it('the same words in any order end in the same roots', () => {
    const words = [3, 1, 4, 2, 5].map(n => show('home', src, at(n))), all = (order: readonly number[]) => order.reduce((held, i) => take(words[i]!, held).record!, record())
    for (const order of [[4, 3, 2, 1, 0], [1, 3, 0, 2, 4], [2, 0, 4, 1, 3]]) expect(all(order)).toEqual(all([0, 1, 2, 3, 4]))
  })
})

describe('a row that is taken', () => {
  const taking = (path: readonly string[], taker: readonly string[] = TAKER): Said => ({ rows: [{ path, taker }] })
  it('leaves a mark that goes by its place, its source and who takes it', () => {
    const { given, takes } = take(show('home', src, taking(ROW)), record())
    const mark = (more: object = {}, taker = TAKER) => onceMark(taker, { log: src.log, domain: 'app', map: ['out', 'bank'], key: 'id1', ...more })
    expect(given.rows[0]).toMatchObject({ found: 'map', value: 1, taken: TAKER })
    expect(takes).toEqual([{ place: `${src.from.log}/app`, mark: mark(), ends: null }])
    // Also where the log introduced itself, and when its state is another one
    const later = Tree.of({ ...STATE, notes: {} })
    expect(take(show(src.of, src, taking(ROW))).takes).toEqual(takes)
    expect(take(show('home', src, { ...taking(ROW), over: later, vote: { through: F + 9 } }), record()).takes).toEqual(takes)
    expect(new Set([mark(), mark({ key: 'id2' }), mark({ map: ['out'] }), mark({ domain: 'b' }), mark({ log: other.log }), mark({}, ['topic', 'other'])].map(bytesToHex)).size).toBe(6)
  })
  it('only while it says so, only where something stands, and only from a log', () => {
    const until = (at: number | null) => take(show('home', src, taking(['out', 'bank', 'id2'])), record(), at)
    expect(until(F + 100).takes[0]!.ends).toBe(F + 100)
    expect(code(() => until(F + 101))).toBe('shown:old')
    expect(code(() => take(show('home', src, taking(['out', 'bank', 'id3'])), record()))).toBe('shown:path')
    expect(code(() => take(show('home', src, taking(['out', 'bank', 'id9'])), record()))).toBe('shown:path')
    // Whoever leaves out that a row has an end is not believed
    const quiet = { ...show('home', src, { rows: [{ path: ['out', 'bank', 'id2', 'amount'], taker: null }] }), rows: [{ path: ['out', 'bank', 'id2'], taker: TAKER }] }
    expect(code(() => take(quiet, record()))).toBe('shown:proof')
    expect(code(() => take({ ...show('home', src, taking(ROW)), of: null, word: null }))).toBe('shown:source')
  })
})

it('nobody\'s word: whoever reads it compares the root', () => {
  expect(take({ ...show('home', src), of: null, word: null }).given).toMatchObject({ of: null, by: null, root: stateTree().root, rows: [{ value: 'hello' }] })
  expect(code(() => take({ ...show('home', src), of: null, word: null, root: fill(1) }))).toBe('shown:proof')
})

it('a proof has to be there, for these rows, and none without rows', () => {
  const good = show('home', src)
  for (const proof of [new Uint8Array(), (good.proof as Uint8Array).slice(0, -1), show('home', src, { rows: [{ path: ROW, taker: null }] }).proof]) expect(code(() => take({ ...good, proof }, record()))).toBe('shown:proof')
  expect(code(() => take({ ...good, rows: [] }, record()))).toBe('shown:form')
})

it('a key that is not here refuses nothing', () => {
  const shown = show('home', src)
  expect(() => takeShown(shown, record(), F, (of, root, value) => readWord(of, root, value, by => (keyOf(by) === keyOf(service.id) ? null : keyOf(by))))).toThrow(ShownKeyMissing)
})

describe('for a program that was handed bytes', () => {
  it('it is the same, from the keys in them', () => {
    const shown = show('home', src), got = checkShown(bytes(shown), record())
    expect(got).toEqual(takeShown(shown, record(), null, word))
    expect(code(() => checkShown(bytes(shown, []), record()))).toBe('shown:word')
    expect(code(() => checkShown(bytes(shown).slice(1), record()))).toBe('shown:form')
    expect(code(() => checkShown(encodeKernelCbor([['shown/0', null], []]), record()))).toBe('shown:form')
  })
})

describe('the part of an entry', () => {
  it('has one form', () => {
    const shown = show('home', src), part = shownPart(3, shown)
    expect(readShown(part)).toEqual(shown)
    const bad: unknown[][] = [part.slice(0, -1), [...part, null], part.with(1, ''), part.with(1, 5), part.with(1, [fill(1)]), part.with(2, new Uint8Array(31)), part.with(3, 'x'), part.with(4, [[[], null]]), part.with(4, [[['a', 1.5], null]]), part.with(4, [[['a', 2n ** 63n], null]]), part.with(4, [[['a', '\ud800'], null]]), part.with(4, [[['a'], ['b', -(2n ** 70n)]]]),
      part.with(4, [[['a']]]), part.with(4, [[['a'], []]]), part.with(4, Array.from({ length: MAX_SHOWN_ROWS + 1 }, (_, i) => [['a', i], null])), part.with(5, null), part.with(1, null), part.with(1, [...src.of]).with(3, null)]
    for (const [i, p] of bad.entries()) expect(readShown(p as unknown as EntryPart), String(i)).toBeNull()
  })
  it('names each row once, so that a program is given no more than the entry has bytes for', () => {
    const row = { path: ['notes', 'ann'], taker: null }, other = { path: ['notes', 'ben'], taker: null }, of = (...rows: ShownRows['rows']) => show(src.of, src, { rows })
    expect(code(() => checkShown(bytes(of(row, other)), null))).toBe('taken')
    for (const twice of [of(row, row), of(row, other, row), { ...of(row), rows: [row, row] }, of({ path: ROW, taker: null }, { path: ROW, taker: TAKER })]) {
      expect(readShown(shownPart(0, twice))).toBeNull()
      expect(code(() => checkShown(bytes(twice), null))).toBe('shown:form')
    }
  })
  it('stays within what an entry may show', () => {
    const small: ShownRows = { of: null, root: fill(1), word: null, rows: [], proof: new Uint8Array() }, parts = (n: number, more: Partial<ShownRows> = {}) => Array.from({ length: n }, (_, i) => shownPart(i, { ...small, ...more }))
    expect([parts(MAX_SHOWN), parts(MAX_SHOWN + 1), parts(1, { proof: new Uint8Array(390_000) }), parts(2, { proof: new Uint8Array(200_000) })].map(shownFits)).toEqual([true, false, true, false])
  })
})

it('a rule is said in one form', () => {
  const rule: SourceRule = { ...RULE, who: [phone.id, service.id], need: [1, 2], from: { number: 3, hash: 'ab'.repeat(32) }, age: 9 }, said = sourceValue('home', rule)
  expect(readSourceRule(said)).toEqual({ name: 'home', rule })
  expect(readSourceRule({ name: 'home' })).toEqual({ name: 'home', rule: null })
  expect(readSourceRule({ name: 'a/b' })).toBeNull()
  const wrong: Record<string, unknown>[] = [{ name: '' }, { name: 'a/b' }, { name: 'x'.repeat(65) }, { of: [src.log] }, { of: [src.from.log, 'app'] }, { at: [] }, { at: [[]] }, { need: [1, 1] }, { need: [2, 1] }, { need: [-1, 2] }, { who: [] },
    { who: [phone.by, phone.by] }, { who: [phone.id] }, { sample: 5 }, { old: -1 }, { age: 1.5 }, { stronger: 'maybe' }, { from: 3 }, { from: { number: 1 } }, { more: 1 }]
  for (const w of wrong) expect(readSourceRule({ ...said, ...w }), JSON.stringify(Object.keys(w))).toBeNull()
  for (const name of Object.keys(said)) expect(readSourceRule(Object.fromEntries(Object.entries(said).filter(([k]) => k !== name)))).toBeNull()
})

it('a word shows only those who signed: its size with one, three and ten of them', () => {
  const people = Array.from({ length: 19 }, (_, i) => person(60 + i)), size = (n: number, all: number) => {
    const log = source(...people.slice(0, all).map(p => [p, 1] as const)), shown = show(log.of, log, { by: people.slice(0, n) })
    return encodeKernelCbor(shown.word).length
  }
  const [one, three, ten] = [size(1, 1), size(3, 5), size(10, 19)]
  console.log(`a word with 1 of 1, 3 of 5 and 10 of 19 signers: ${one}, ${three} and ${ten} bytes`)
  expect(one).toBeLessThan(5_000)
  expect(three).toBeLessThan(13_000)
  expect(ten).toBeLessThan(40_000)
})
