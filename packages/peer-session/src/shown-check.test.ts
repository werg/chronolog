/** What a domain makes of another log's steps, on every device alike: those who saw them in another order, at once, or began at a checkpoint (docs/SHOWN.md §4). */
import type { SignerChange } from '@chronolog/authority/signers'
import { bytesToHex, NO_STEP, type StepName } from '@chronolog/canonical'
import { decodeKernelCbor, DomainFoldEngine, encodeKernelCbor, type AuthorityOracle, type DomainFoldState, type DomainProgram, type LogEntry, type ShownCheck, type ShownRows } from '@chronolog/kernel'
import { sourceValue, type SourceRecord, type SourceRule } from '@chronolog/state-tree/shown'
import { Tree } from '@chronolog/state-tree'
import { describe, expect, it } from 'vitest'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { AT, keyOf, laptop, madeStep, passkey, phone, service, tablet, took } from '../../state-tree/src/path-check.fixture.js'
import { AGAIN, KINDS, RULE, show, src } from '../../state-tree/src/shown.fixture.js'
import { shownCheck } from './shown-check.js'

const LOG = 'b'.repeat(64), PROG = '2'.repeat(64), ann = new Uint8Array(32).fill(33)
const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }) }
/** Keeps under which step each command's rows stood, and what they said. */
const program: DomainProgram = { hash: PROG, parallel: true, reduce: async (state, command, _input, { shown }) => ({ state: [...state as unknown[], [command, ...shown.map(s => [s.by!.step.hash.slice(0, 8), s.rows[0]!.value])]] }) }

/** The log's authority says from here on by which rule the domain goes by `home`. */
interface Says { readonly rule: Readonly<Record<string, unknown>> }
/** An entry with the rule that was in force. */
interface Judged extends Says { readonly entry: LogEntry }
function judged(list: readonly (LogEntry | Says)[]): readonly Judged[] {
  let rule: Says['rule'] | undefined
  return list.flatMap(it => { if ('rule' in it) { rule = it.rule; return [] } return [{ entry: it, rule: rule! }] })
}

function device(check: ShownCheck, from: DomainFoldState | null = null) {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['a'], logId: LOG, shown: check })
  e.registerProgram(program)
  if (from === null) e.bindInitial('a', PROG, [])
  else e.importState(from)
  const fold = async (facts: readonly Judged[]) => (await e.fold(facts.map(({ entry, rule }) => ({ entry, authority: { ...authority, source: () => rule }, authorityPosition: 0 })))).map(o => o.reason ?? o.status)
  return { fold, state: () => decodeKernelCbor(encodeKernelCbor(e.exportState())) as DomainFoldState, a: () => e.getTopicState('a'), record: () => e.getTopicState('source/home') as SourceRecord }
}
let clock = AT
const says = (rule: Partial<SourceRule>): Says => ({ rule: sourceValue('home', { ...RULE, ...rule }) })
const pays = (command: string, shown: ShownRows) => entryBy(ann, ++clock, { log: LOG, commands: [{ topic: 'a', command, input: {} }], shown: [shown] })
/** Nothing but the root with its word. */
const brings = (shown: ShownRows) => entryBy(ann, ++clock, { log: LOG, commands: [], shown: [{ ...shown, rows: [], proof: new Uint8Array() }] })
const held = (shown: ShownRows): ShownRows => ({ ...shown, word: null })

// A thief with the phone and two proofs puts a device of their own on the list; the owner, with passkey and code, takes the laptop off
const thiefs: readonly SignerChange[] = [{ admit: tablet.id, lists: { roots: 5 } }], owners: readonly SignerChange[] = [{ remove: [laptop.id] }]
const bad = took(src.from, thiefs), good = took(src.from, owners), on = took(good, AGAIN)
const theirs = madeStep(thiefs, NO_STEP, { asks: phone, says: [laptop, passkey], kinds: KINDS, log: src.log }), mine = madeStep(owners, NO_STEP, { log: src.log }), next = madeStep(AGAIN, good.signers.step, { log: src.log })
const state = (says: string) => Tree.of({ notes: { ann: says } })
const weak = show('home', src, { steps: [theirs], under: bad, by: [tablet], over: state('stolen') }), strong = show('home', src, { steps: [mine], under: good, over: state('mine') })
const first = show('home', src, { over: state('first') }), last = show('home', src, { steps: [mine, next], under: on, by: [service], over: state('last') })
const name = (step: StepName) => step.hash.slice(0, 8), W = name(bad.signers.step), S = name(good.signers.step)

/** Folds `facts` as each device might, and says what came of them once all agree. */
async function everywhere(list: readonly (LogEntry | Says)[], stronger: ShownRows) {
  const facts = judged(list)
  const one = device(shownCheck(keyOf)), outcomes: string[] = [], states = [one.state()]
  for (const fact of facts) { outcomes.push(...await one.fold([fact])); states.push(one.state()) }
  const all = device(shownCheck(keyOf))
  expect([await all.fold(facts), all.state()]).toEqual([outcomes, one.state()])
  // One that found out about the stronger step before it folded anything
  const knows = shownCheck(keyOf), early = device(knows), late = device(knows)
  await early.fold(judged([list[0]!, pays('early', stronger)]))
  expect([await late.fold(facts), late.state()]).toEqual([outcomes, one.state()])
  for (const [i, from] of states.entries()) {
    if (i === 0) continue
    const joined = device(shownCheck(keyOf), from)
    expect([await joined.fold(facts.slice(i)), joined.state()]).toEqual([outcomes.slice(i), one.state()])
  }
  return { outcomes, a: one.a(), record: one.record() }
}

describe('a stronger step after rows under a weaker one', () => {
  const facts = (rule: Partial<SourceRule>) => [says(rule), pays('one', weak), pays('two', held(weak)), pays('three', strong), pays('four', weak), pays('five', held(weak)), pays('six', held(strong)), pays('seven', last)]

  it('`follow`: what was taken before stays, nothing more counts under the one that fell, and the source goes on', async () => {
    const { outcomes, a, record } = await everywhere(facts({ stronger: 'follow' }), strong)
    expect(outcomes).toEqual(['accepted', 'accepted', 'accepted', 'shown:step', 'shown:root', 'accepted', 'accepted'])
    expect(a).toEqual([['one', [W, 'stolen']], ['two', [W, 'stolen']], ['three', [S, 'mine']], ['six', [S, 'mine']], ['seven', [name(on.signers.step), 'last']]])
    // A log where nobody ever showed the weaker one has the same record
    const without = await everywhere([says({ stronger: 'follow' }), pays('three', strong), pays('four', weak), pays('seven', last)], strong)
    expect(without.outcomes).toEqual(['accepted', 'shown:step', 'accepted'])
    expect(without.record).toEqual(record)
  })

  it('`stop`: what was taken before stays, and nothing counts any more until a rule names the step to go on from', async () => {
    const rule = { stronger: 'stop' } as const, before = [says(rule), pays('one', weak), pays('two', held(weak)), pays('three', strong), pays('four', weak)]
    const { outcomes, a, record } = await everywhere([...before, brings(strong), pays('five', weak), pays('six', held(weak)), pays('seven', strong), pays('eight', held(strong)), says({ ...rule, old: 5 }), says(rule), pays('again', last), says({ ...rule, from: good.signers.step }), pays('nine', last)], strong)
    // An entry that would end the source and does something too is refused, and changes nothing: only one that brings nothing else ends it
    expect(outcomes).toEqual(['accepted', 'accepted', 'shown:ended', 'accepted', 'accepted', 'shown:ended', 'shown:ended', 'shown:ended', 'shown:ended', 'shown:ended', 'accepted'])
    expect(a).toEqual([['one', [W, 'stolen']], ['two', [W, 'stolen']], ['four', [W, 'stolen']], ['nine', [name(on.signers.step), 'last']]])
    expect(record.ended).toBeNull()
    // Where the stronger one came first there is nothing to stop for
    expect((await everywhere([says(rule), pays('three', strong), pays('four', weak), pays('six', held(strong))], strong)).outcomes).toEqual(['accepted', 'shown:step', 'accepted'])
  })

  it('in any order, with both rules', async () => {
    let seed = 11
    const below = (n: number) => { seed = Math.imul(seed ^ (seed >>> 15), 2654435761) + 1 >>> 0; return seed % n }, words = [first, weak, strong, last], ways = new Set<string>()
    for (let round = 0; round < 30; round++) {
      const rule = { stronger: below(2) === 0 ? 'follow' : 'stop' } as const
      const { outcomes } = await everywhere([says(rule), ...Array.from({ length: 9 }, (_, i) => { const word = words[below(4)]!; return below(3) === 0 ? brings(word) : pays(`${i}`, below(3) === 0 ? held(word) : word) })], strong)
      for (const o of outcomes) ways.add(o)
    }
    expect([...ways].sort()).toEqual(['accepted', 'shown:ended', 'shown:root', 'shown:step'])
  }, 60_000)

  it('is named by the record of a source that stopped', async () => {
    const { record } = await everywhere([says({ stronger: 'stop' }), pays('one', weak), brings(strong)], strong)
    expect(record.ended).toEqual({ step: { number: 1, hash: good.signers.step.hash } })
    expect(record.roots.map(r => r.root)).toEqual([bytesToHex(weak.root)])
  })
})
