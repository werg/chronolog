import { written } from '../../peer-session/src/entries.fixture.js'
import { DomainFoldEngine, ProgramRejectedError, type AuthorityOracle, type DomainProgram, type FoldedFact, type FoldRow, type SignedFact } from '@chronolog/kernel'
import { principalIdHexSync } from '@chronolog/canonical'
import { createLogIdentity, stateRootOf } from '@chronolog/peer-session'
import { describe, expect, it } from 'vitest'

// docs/PARALLEL_FOLDS.md "Older facts": an entry that arrives late, or one that goes, runs again only
// what reads something else now, and the state is that of a fold from the start. Checked against a
// small ledger in plain maps, which also says whose reads differ.

const LOG_ID = 'a7'.repeat(32), LEDGER = 'b7'.repeat(32), CAP = 60
const oracle: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }) }
const people = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
const ACCOUNTS = ['account/1', 'account/2', 'account/3', 'account/4', 'account/5', 'account/6'], ASSETS = ['asset/1', 'asset/2'], OBJECTS = ['object/1', 'object/2', 'object/3', 'object/4']

type Step =
  | { readonly do: 'pay'; readonly from: string; readonly to: string; readonly amount: number }
  | { readonly do: 'mint'; readonly asset: string; readonly to: string; readonly amount: number }
  /** An object is used once. */
  | { readonly do: 'use'; readonly object: string; readonly by: string }
  /** Counts only where this device wrote nothing accepted since the entry it names. */
  | { readonly do: 'next'; readonly to: string; readonly after: string | null }
interface Entry { readonly fact: SignedFact; readonly id: string; readonly author: string; readonly step: Step; readonly at: number }

function mulberry(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** The ledger in plain maps: what each entry read, whether it counted, and what is left. */
function ledger(entries: readonly Entry[]) {
  const held = new Map<string, number | string | null>([...ACCOUNTS.map(a => [a, 10] as const), ...ASSETS.map(a => [a, 0] as const), ...OBJECTS.map(o => [o, null] as const)])
  const wrote = new Map<string, string>(), read = new Map<string, string>(), counted = new Map<string, boolean>()
  for (const { id, author, step } of entries) {
    const topics = step.do === 'pay' ? [step.from, step.to] : step.do === 'mint' ? [step.asset, step.to] : step.do === 'use' ? [step.object, step.by] : [step.to]
    const n = (t: string) => held.get(t) as number
    const ok = step.do === 'pay' ? n(step.from) >= step.amount : step.do === 'mint' ? n(step.asset) + step.amount <= CAP
      : step.do === 'use' ? held.get(step.object) === null : (wrote.get(author) ?? null) === step.after
    // A refused one stops at its first part, and never looks at the second
    read.set(id, JSON.stringify([...(ok ? topics : topics.slice(0, 1)).map(t => held.get(t)), ...(step.do === 'next' ? [wrote.get(author) ?? null] : [])]))
    counted.set(id, ok)
    if (!ok) continue
    if (step.do === 'pay') { held.set(step.from, n(step.from) - step.amount); held.set(step.to, n(step.to) + step.amount) }
    else if (step.do === 'mint') { held.set(step.asset, n(step.asset) + step.amount); held.set(step.to, n(step.to) + step.amount) }
    else if (step.do === 'use') { held.set(step.object, step.by); held.set(step.by, n(step.by) + 1) }
    else held.set(step.to, n(step.to) + 1)
    wrote.set(author, id)
  }
  return { held: Object.fromEntries(held), read, counted }
}

function engine(): DomainFoldEngine {
  const topics = [...ACCOUNTS, ...ASSETS, ...OBJECTS]
  const e = new DomainFoldEngine({ domain: 'd', label: 'public', topics, logId: LOG_ID })
  const program: DomainProgram = {
    hash: LEDGER, parallel: true,
    reduce(state, command, input, ctx) {
      const no = (why: string) => { throw new ProgramRejectedError(why) }
      if (command === 'take') return (state as number) >= (input as number) ? { state: (state as number) - (input as number) } : no('poor')
      if (command === 'issue') return (state as number) + (input as number) <= CAP ? { state: (state as number) + (input as number) } : no('cap')
      if (command === 'use') return state === null ? { state: input } : no('used')
      if (command === 'next' && (ctx.foldHeads().authors.get(ctx.authorHex)?.opId ?? null) !== input) no('not next')
      return { state: (state as number) + (command === 'next' ? 1 : input as number) }
    },
  }
  e.registerProgram(program)
  for (const t of topics) e.bindInitial(t, LEDGER, t.startsWith('account') ? 10 : t.startsWith('asset') ? 0 : null)
  return e
}

function entryOf(random: () => number, at: number, before: readonly Entry[]): Entry {
  const pick = <T>(of: readonly T[]): T => of[Math.floor(random() * of.length)]!
  const author = pick(people), id = principalIdHexSync(author.publicKey), amount = 1 + Math.floor(random() * 12), kind = random()
  const step: Step = kind < 0.5 ? { do: 'pay', from: pick(ACCOUNTS.slice(0, 5)), to: ACCOUNTS[5]!, amount }
    : kind < 0.65 ? { do: 'mint', asset: pick(ASSETS), to: pick(ACCOUNTS), amount }
    : kind < 0.8 ? { do: 'use', object: pick(OBJECTS), by: pick(ACCOUNTS) }
    : { do: 'next', to: pick(ACCOUNTS), after: before.findLast(e => e.author === id)?.id ?? null }
  // Someone pays back sometimes: later payments of theirs may become possible
  const turned = step.do === 'pay' && random() < 0.5 ? { ...step, from: step.to, to: step.from } : step
  const cmd = (topic: string, command: string, input: unknown) => ({ kind: 'command' as const, topic, command, input })
  const parts = turned.do === 'pay' ? [cmd(turned.from, 'take', turned.amount), cmd(turned.to, 'give', turned.amount)]
    : turned.do === 'mint' ? [cmd(turned.asset, 'issue', turned.amount), cmd(turned.to, 'give', turned.amount)]
    : turned.do === 'use' ? [cmd(turned.object, 'use', turned.by), cmd(turned.by, 'give', 1)] : [cmd(turned.to, 'next', turned.after)]
  const fact = signFact({ v: 1, author: author.publicKey, authorTime: at, target: { kind: 'log', logId: LOG_ID }, label: 'public', parts }, author.signingSeed)
  return { fact, id: fact.said.id, author: id, step: turned, at }
}

describe('an older entry', () => {
  it('runs again only the entries that read something else now, and gives the state of a fold from the start', async () => {
    let again = 0, left = 0, possible = 0, impossible = 0
    for (let seed = 1; seed <= 60; seed++) {
      const random = mulberry(seed)
      let entries: Entry[] = []
      for (let i = 0; i < 24; i++) entries.push(entryOf(random, 1000 + 10 * i, entries))
      const kept = new Map<string, FoldedFact>()
      const fold = async (list: readonly Entry[]) => {
        const e = engine(), ran: string[] = []
        const outcomes = await e.fold(list.map((x): FoldRow => {
          const folded = kept.get(x.id)
          return { fact: x.fact, authority: oracle, authorityPosition: x.at, timeMs: x.at, ...(folded !== undefined ? { folded } : {}), begin: () => { ran.push(x.id) }, committed: f => { kept.set(x.id, f) } }
        }))
        return { e, ran: new Set(ran), outcomes }
      }
      await fold(entries)
      for (let change = 0; change < 6; change++) {
        const was = ledger(entries)
        const gone = Math.floor(random() * entries.length)
        if (random() < 0.25) entries = entries.filter((_, i) => i !== gone)
        else {
          const at = 1001 + Math.floor(random() * 240), late = entryOf(random, at, entries.filter(x => x.at < at))
          if (entries.some(x => x.at === at)) continue
          entries = [...entries, late].sort((a, b) => a.at - b.at)
        }
        const now = ledger(entries)
        const { e, ran, outcomes } = await fold(entries)
        const where = `seed ${seed}, change ${change}`
        expect(Object.fromEntries(Object.keys(now.held).map(t => [t, e.getTopicState(t)])), where).toEqual(now.held)
        expect(entries.map(x => outcomes.filter(o => o.factId === x.id).every(o => o.status === 'accepted')), where).toEqual(entries.map(x => now.counted.get(x.id)))
        // Whose reads are the same did not run, and nobody else
        expect([...ran].sort(), where).toEqual(entries.filter(x => was.read.get(x.id) !== now.read.get(x.id)).map(x => x.id).sort())
        kept.clear()
        const cold = await fold(entries)
        expect(e.exportState(), where).toEqual(cold.e.exportState())
        expect(stateRootOf(e), where).toBe(stateRootOf(cold.e))
        expect(outcomes, where).toEqual(cold.outcomes)
        again += ran.size - 1
        left += entries.length - ran.size
        for (const x of entries) if (was.counted.has(x.id) && was.counted.get(x.id) !== now.counted.get(x.id)) { if (now.counted.get(x.id) === true) possible++; else impossible++ }
      }
    }
    expect([again > 100, left > again, possible > 20, impossible > 20], JSON.stringify({ again, left, possible, impossible })).toEqual([true, true, true, true])
  }, 120_000)

  it('a fact that comes to the same again changes nothing for those that read it', async () => {
    const sum: DomainProgram = {
      hash: 'c7'.repeat(32), parallel: true,
      reduce(state, command, _input, ctx) {
        if (command === 'round') return { state: { tens: Math.floor((ctx.readTopic('n') as { n: number }).n / 10), list: [new Uint8Array([1, 2])] } }
        if (command === 'look') return { state: { seen: (ctx.readTopic('tens') as { tens: number }).tens } }
        return { state: { n: (state as { n: number }).n + 1 } }
      },
    }
    // As a binding gives it: one object for every fold
    const by = people[0]!, first = { n: 0, tens: 0 }
    const fact = (at: number, topic: string, command: string) => signFact({ v: 1, author: by.publicKey, authorTime: at, target: { kind: 'log', logId: LOG_ID }, label: 'public', parts: [{ kind: 'command', topic, command, input: null }] }, by.signingSeed)
    const add = fact(1, 'n', 'add'), late = fact(2, 'n', 'add'), round = fact(3, 'tens', 'round'), look = fact(4, 'eye', 'look')
    const kept = new Map<SignedFact, FoldedFact>()
    const fold = async (...facts: SignedFact[]) => {
      const e = new DomainFoldEngine({ domain: 'd', label: 'public', topics: ['n', 'tens', 'eye'], logId: LOG_ID }), ran: SignedFact[] = []
      e.registerProgram(sum)
      for (const t of ['n', 'tens', 'eye']) e.bindInitial(t, sum.hash, first)
      await e.fold(facts.map((f): FoldRow => ({ fact: f, authority: oracle, authorityPosition: f.authorTime!, timeMs: f.authorTime!, ...(kept.has(f) ? { folded: kept.get(f)! } : {}), begin: () => { ran.push(f) }, committed: x => { kept.set(f, x) } })))
      // One that ran ahead of its turn may have run twice
      return [...new Set(ran)]
    }
    expect(await fold(add, round, look)).toHaveLength(3)
    // `round` reads another number and comes to the same tens, so `look` has nothing new to read
    expect(await fold(add, late, round, look)).toEqual([late, round])
  })
})
