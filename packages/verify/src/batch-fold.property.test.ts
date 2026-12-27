import { written } from '../../peer-session/src/entries.fixture.js'
import { DomainFoldEngine, ProgramRejectedError, encodeKernelCbor, decodeKernelCbor, FoldInterruptedError, type AuthorityOracle, type BatchCommandBound, type BatchDomainProgram, type FoldedFact, type FoldRow, TopicTree, type TreeMerged, type TreeState, type EntryDraft, type LogEntry } from '@chronolog/kernel'
import { bytesToHex, principalIdHexSync, sha256Sync } from '@chronolog/canonical'
import { createLogIdentity } from '@chronolog/peer-session'
import { describe, expect, it } from 'vitest'

// docs/PARALLEL_FOLDS.md "Batch programs": commands of a program over several topics run many at a
// time, and an older one that arrives runs again only what read something else. State, outcomes and
// fees are those of a small ledger in plain maps that goes through the entries one by one.

/** All a domain holds, as one digest, whatever this device finds its trees by. */
const digestOf = (e: DomainFoldEngine): string => {
  const { trees, ...rest } = e.exportState()
  return bytesToHex(sha256Sync(encodeKernelCbor({ ...rest, trees: trees?.map(([t, state, waiting]) => [t, state?.root ?? null, waiting]) ?? [] })))
}

const LOG_ID = 'a9'.repeat(32), LEDGER = 'b9'.repeat(32), OTHER = 'c9'.repeat(32), FEES = 'account/fees'
const people = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
const banned = principalIdHexSync(createLogIdentity().publicKey)
const oracle: AuthorityOracle = { can: principal => principal !== banned, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000 }) }
const ACCOUNTS = ['account/1', 'account/2', 'account/3', 'account/4', 'account/5'], OBJECTS = ['object/1', 'object/2', 'object/3']

type Step =
  | { readonly do: 'pay'; readonly from: string; readonly to: string; readonly amount: number }
  /** An object is used once, and gone when somebody drops it. */
  | { readonly do: 'use' | 'drop'; readonly object: string; readonly by: string }
  /** Pay out all of an account, by what another one has: it only reads that one. */
  | { readonly do: 'match'; readonly from: string; readonly like: string }
const usesOf = (s: Step): BatchCommandBound['uses'] => {
  const uses: { name: string; how: 'read' | 'write' | 'add' }[] = s.do === 'pay' ? [{ name: s.from, how: 'write' }, { name: s.to, how: 'add' }, { name: FEES, how: 'add' }]
    : s.do === 'match' ? [{ name: s.from, how: 'write' }, { name: s.like, how: 'read' }, { name: FEES, how: 'add' }] : [{ name: s.object, how: 'write' }, { name: s.by, how: 'write' }, { name: FEES, how: 'add' }]
  return uses.filter((u, i) => uses.findIndex(v => v.name === u.name) === i)
}
/** What the program fails to put into a topic, whatever is there. */
const STUCK = 13
/** The rules, over numbers by topic: used by the ledger in maps with all of them, by the program with those it was given. */
function judge(s: Step, get: (t: string) => number, write: (t: string, n: number) => void, add: (t: string, n: number) => void): string {
  const payer = s.do === 'pay' || s.do === 'match' ? s.from : s.by
  if (get(payer) < 1) return 'no_fee'
  write(payer, get(payer) - 1)
  add(FEES, 1)
  switch (s.do) {
    case 'pay': if (get(s.from) < s.amount) return 'poor'; write(s.from, get(s.from) - s.amount); add(s.to, s.amount); return 'accepted'
    case 'match': if (get(s.from) < get(s.like)) return 'poor'; write(s.from, get(s.from) - get(s.like)); add(FEES, get(s.like)); return 'accepted'
    case 'use': if (get(s.object) !== 0) return 'used'; write(s.object, 1); return 'accepted'
    default: if (get(s.object) === 0) return 'nothing'; write(s.object, 0); return 'accepted'
  }
}

interface Entry { readonly fact: LogEntry; readonly id: string; readonly step: Step; readonly at: number; readonly assumes: string | null | undefined; /** A request that counts once for its author. */ readonly once?: string | undefined }

/** The ledger in plain maps. */
function ledger(entries: readonly Entry[], begin: ReadonlyMap<string, number>) {
  const held = new Map(begin), last = new Map<string, string>(), waiting: Record<string, number[]> = {}
  const outcome = new Map<string, string>(), read = new Map<string, string>(), counted = new Map<string, string>()
  for (const { fact, id, step, assumes, once } of entries) {
    const request = `${fact.by} ${once}`, earlier = once === undefined ? undefined : counted.get(request)
    if (earlier !== undefined) { outcome.set(id, `operation:counted:${earlier}`); read.set(id, 'refused'); continue }
    const uses = usesOf(step), first = uses[0]!.name
    const saw = uses.filter(u => u.how !== 'add').map(u => held.get(u.name) ?? 0)
    if (assumes !== undefined && (last.get(first) ?? null) !== assumes) { outcome.set(id, `ASSUMPTION_FAILED:${first}`); read.set(id, 'refused'); continue }
    const code = judge(step, t => held.get(t) ?? 0, (t, n) => { held.set(t, n) }, (t, n) => { if (n === STUCK) (waiting[t] ??= []).push(n); else held.set(t, (held.get(t) ?? 0) + n) })
    outcome.set(id, code)
    read.set(id, JSON.stringify(saw))
    if (code === 'accepted' && once !== undefined) counted.set(request, id)
    if (code === 'accepted') for (const u of uses) if (u.how === 'write') last.set(u.name, id)
  }
  return { held: Object.fromEntries([...held].filter(([, n]) => n !== 0).sort(([a], [b]) => a < b ? -1 : 1)), last: Object.fromEntries([...last].sort(([a], [b]) => a < b ? -1 : 1)), waiting, outcome, read }
}

/** A device's program: its states are numbers in a store of nodes by hash. */
class Program implements BatchDomainProgram {
  readonly hash = LEDGER
  readonly nodes = new Map<string, number>()
  readonly ran: string[] = []
  calls = 0
  merges = 0
  /** Runs stop in front of this many commands, each time once. */
  faults = 0
  constructor(readonly random: () => number) {}
  tree(n: number): TreeState | null {
    if (n === 0) return null
    const root = sha256Sync(encodeKernelCbor(['number', n]))
    this.nodes.set(bytesToHex(root), n)
    // Where a device finds it differs, and counts for nothing
    return { root, top: this.random() }
  }
  number(state: TreeState | null): number { return state === null ? 0 : this.nodes.get(bytesToHex(state.root))! }
  reads = 0
  /** The store fails on this read, once. */
  failAt = 0
  #read(state: TreeState | null): number {
    if (++this.reads === this.failAt) throw new Error('disk: read failed')
    return this.number(state)
  }
  bound(inputs: readonly Uint8Array[]) { return inputs.map(i => { const s = decodeKernelCbor(i) as Step & { fuel?: number }; return s.do === undefined ? null : { fuel: s.fuel ?? 5, uses: usesOf(s), signers: [] } }) }
  async run(commands: Parameters<BatchDomainProgram['run']>[0], topics: Parameters<BatchDomainProgram['run']>[1], _since: number, done: Parameters<BatchDomainProgram['run']>[3]): Promise<void> {
    this.calls++
    const now = new Map([...topics].map(([t, s]) => [t, this.#read(s)]))
    for (const { entry, input } of commands) {
      if (this.random() < 0.2) await new Promise(resolve => setTimeout(resolve, 1))
      if (this.faults > 0 && this.random() < 0.3) { this.faults--; throw new FoldInterruptedError({ reason: 'missing-content', missing: ['d'.repeat(64)] }) }
      this.ran.push(entry.id)
      const step = decodeKernelCbor(input) as Step, wrote = new Set<string>(), adds: [string, Uint8Array][] = [], waiting: [string, Uint8Array][] = []
      const get = (t: string) => { if (!now.has(t)) throw new Error(`not given: ${t}`); return now.get(t)! }
      const code = judge(step, get, (t, n) => { now.set(t, n); wrote.add(t) }, (t, n) => {
        if (n === 0) return
        const add = [t, encodeKernelCbor(n)] as [string, Uint8Array]
        adds.push(add)
        if (now.has(t)) { if (n === STUCK) waiting.push(add); else now.set(t, now.get(t)! + n) }
      })
      done({ code, stage: 'rules', fuel: 5, answer: new Uint8Array(), states: [...wrote].map(t => [t, this.tree(now.get(t)!)] as const), adds, waiting })
    }
  }
  async merge(_topic: string, state: TreeState | null, adds: readonly Uint8Array[]): Promise<TreeMerged> {
    this.merges++
    await Promise.resolve()
    const all = adds.map(add => decodeKernelCbor(add) as number)
    return { state: this.tree(all.reduce((n, add) => add === STUCK ? n : n + add, this.#read(state))), waiting: all.flatMap((n, i) => n === STUCK ? [i] : []) }
  }
}

function mulberry(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const begin = new Map(ACCOUNTS.map(a => [a, 20] as const))
const NAMES = ['account/*', 'object/*']
function device(random: () => number, start: ReadonlyMap<string, number> = begin) {
  const program = new Program(random), e = new DomainFoldEngine({ domain: 'd', label: 'public', topics: [], logId: LOG_ID })
  e.registerProgram(program)
  e.bindBatch(NAMES, LEDGER, [...start].map(([t, n]) => [t, new TopicTree(program.tree(n))] as const))
  return { e, program }
}
const factOf = (at: number, step: unknown, more: Pick<EntryDraft, 'expects' | 'request'> = {}, topic?: string, by = people[at % 3]!): LogEntry => written(by, {
  logId: LOG_ID, domain: 'd', at, commands: [{ topic: topic ?? usesOf(step as Step)[0]!.name, command: 'do', input: encodeKernelCbor(step) }], ...more,
}).said
function entryOf(random: () => number, at: number, before: readonly Entry[]): Entry {
  const pick = <T>(of: readonly T[]): T => of[Math.floor(random() * of.length)]!, kind = random()
  const from = pick(ACCOUNTS), others = [...ACCOUNTS, FEES, 'account/new'].filter(a => a !== from)
  const step: Step = kind < 0.6 ? { do: 'pay', from, to: pick(others), amount: 1 + Math.floor(random() * 14) }
    : kind < 0.7 ? { do: 'match', from, like: pick(others.filter(o => o !== FEES)) } : { do: kind < 0.88 ? 'use' : 'drop', object: pick(OBJECTS), by: from }
  const first = usesOf(step)[0]!.name
  const assumes = random() < 0.15 ? random() < 0.3 ? null : ledger(before, begin).last[first] ?? null : undefined
  const own = mulberry(at * 7919 + [...JSON.stringify(step)].reduce((sum, c) => sum * 31 % 7919 + c.charCodeAt(0), 0)), once = own() < 0.1 ? `r${Math.floor(own() * 3)}` : undefined
  const fact = factOf(at, step, { ...(assumes === undefined ? {} : { expects: [{ topic: first, entry: assumes }] }), ...(once === undefined ? {} : { request: { id: once, ends: once === 'r0' ? null : 1_000_000 } }) })
  return { fact, id: fact.id, step, at, assumes, once }
}
const held = async (e: DomainFoldEngine, program: Program) => Object.fromEntries((await e.batchTopics()).filter(([, tree]) => tree.state !== null).map(([t, tree]) => [t, program.number(tree.state)]))
const waits = async (e: DomainFoldEngine) => Object.fromEntries((await e.batchTopics()).filter(([, tree]) => tree.waiting.length > 0).map(([t, tree]) => [t, tree.waiting.map(add => decodeKernelCbor(add))]))
const row = (entry: LogEntry, folded?: FoldedFact, committed?: (f: FoldedFact) => void): FoldRow => ({ entry, authority: oracle, authorityPosition: entry.head.at!, ...(folded ? { folded } : {}), ...(committed ? { committed } : {}) })

describe('a program over several topics', () => {
  it('folds as the entries one by one, whatever arrives late or goes, and runs again only who read something else', async () => {
    let left = 0, again = 0, needless = 0, possible = 0, waited = 0, counted = 0
    for (let seed = 1; seed <= 80; seed++) {
      const random = mulberry(seed)
      let entries: Entry[] = []
      for (let i = 0; i < 30; i++) entries.push(entryOf(random, 1000 + 10 * i, entries))
      const kept = new Map<string, FoldedFact>(), { e: base, program } = device(random)
      const fold = async (list: readonly Entry[]) => {
        const e = base.clone()
        program.ran.length = 0
        program.faults = random() < 0.3 ? 2 : 0
        const outcomes = await e.fold(list.map(x => row(x.fact, kept.get(x.id), f => { kept.set(x.id, f) })), () => Promise.resolve(true))
        program.faults = 0
        return { e, ran: [...program.ran], outcomes }
      }
      await fold(entries)
      for (let change = 0; change < 6; change++) {
        const was = ledger(entries, begin), where = `seed ${seed}, change ${change}`
        const gone = Math.floor(random() * entries.length)
        if (random() < 0.25) entries = entries.filter((_, i) => i !== gone)
        else {
          const at = 1001 + Math.floor(random() * 300)
          if (entries.some(x => x.at === at)) continue
          entries = [...entries, entryOf(random, at, entries.filter(x => x.at < at))].sort((a, b) => a.at - b.at)
        }
        const now = ledger(entries, begin)
        const { e, ran, outcomes } = await fold(entries)
        expect(await held(e, program), where).toEqual(now.held)
        // Each once and in the order of the log, whenever and with whatever else it was merged
        expect(await waits(e), where).toEqual(now.waiting)
        counted += outcomes.filter(o => o.reason?.startsWith('operation:counted') === true).length
        waited += Object.values(now.waiting).filter(w => w.length > 1).length
        expect(Object.fromEntries([...e.foldHeads().topics].sort(([a], [b]) => a < b ? -1 : 1)), where).toEqual(now.last)
        expect(outcomes.map(o => o.reason ?? o.status), where).toEqual(entries.map(x => now.outcome.get(x.id)))
        const must = entries.filter(x => was.read.get(x.id) !== now.read.get(x.id) && now.read.get(x.id) !== 'refused').map(x => x.id)
        for (const id of must) expect(ran, where).toContain(id)
        needless += [...new Set(ran)].filter(id => !must.includes(id) && was.read.has(id)).length
        left += entries.length - new Set(ran).size
        again += new Set(ran).size
        possible += entries.filter(x => was.outcome.has(x.id) && was.outcome.get(x.id) !== 'accepted' && now.outcome.get(x.id) === 'accepted').length
        const cold = device(random)
        await cold.e.fold(entries.map(x => row(x.fact)))
        await cold.e.mergeAdds()
        expect(digestOf(e), where).toBe(digestOf(cold.e))
      }
    }
    // Most stay, hardly one runs that reads the same (another way to the same sum shows only once it is merged), and some refused ones become possible
    expect([left > 2 * again, needless < again / 20, possible > 20, waited > 20, counted > 100], JSON.stringify({ left, again, needless, possible, waited, counted })).toEqual([true, true, true, true, true])
  }, 240_000)

  it('runs all commands that wait in one call, those that share topics too, and merges what was added once', async () => {
    const { e, program } = device(() => 0.5), pays = Array.from({ length: 40 }, (_, i) => factOf(1000 + i, { do: 'pay', from: ACCOUNTS[i % 5]!, to: 'account/new', amount: 1 }))
    await e.fold(pays.map(f => row(f)))
    expect([program.calls, program.merges]).toEqual([1, 0])
    await e.mergeAdds()
    expect(program.merges).toBe(2)
    expect(await held(e, program)).toEqual({ 'account/1': 4, 'account/2': 4, 'account/3': 4, 'account/4': 4, 'account/5': 4, 'account/new': 40, [FEES]: 40 })
    expect(program.merges).toBe(2)
  })

  it('goes on after a fault with what was done, and runs none of that again', async () => {
    const { e, program } = device(mulberry(3))
    program.faults = 3
    const facts = Array.from({ length: 20 }, (_, i) => factOf(1000 + i, { do: 'pay', from: ACCOUNTS[i % 5]!, to: FEES, amount: 1 }))
    let recovered = 0
    await e.fold(facts.map(f => row(f)), () => { recovered++; return Promise.resolve(true) })
    expect(recovered).toBe(3)
    // Those that rest on nothing the stopped one writes went on before it
    expect([...program.ran].sort()).toEqual(facts.map(f => f.id).sort())
  })

  it('says nothing of a command whose read failed: the call ends, and the next one comes to what it would have', async () => {
    const random = mulberry(21), entries: Entry[] = []
    for (let i = 0; i < 24; i++) entries.push(entryOf(random, 1000 + i, entries))
    const facts = entries.map(x => x.fact), whole = ledger(entries, begin)
    // Two calls, so that adds of the first are merged in the second too
    const parts = [facts.slice(0, 10), facts.slice(10)]
    const calm = device(() => 0.5)
    const right: (string | undefined)[] = []
    for (const part of parts) right.push(...(await calm.e.fold(part.map(f => row(f)))).map(o => o.reason ?? o.status))
    const root = await calm.e.mergeAdds().then(() => digestOf(calm.e)), reads = calm.program.reads
    expect(right).toEqual(entries.map(x => whole.outcome.get(x.id)))
    expect(reads).toBeGreaterThan(10)
    for (let failAt = 1; failAt <= reads; failAt++) {
      const { e, program } = device(() => 0.5), told: (string | undefined)[] = []
      program.failAt = failAt
      let ended = 0
      for (const part of parts) for (let from = 0; from < part.length;) {
        const before = told.length
        try {
          await e.fold(part.slice(from).map(f => ({ ...row(f), committed: (x: FoldedFact) => { told.push(...x.outcomes.map(o => o.reason ?? o.status)) } })))
        } catch (error) {
          expect(error).toMatchObject({ reason: 'host-fault' })
          ended++
        }
        from += told.length - before
      }
      try { await e.mergeAdds() } catch { ended++; await e.mergeAdds() }
      expect([ended, told, digestOf(e)], `read ${failAt}`).toEqual([1, right, root])
    }
  })

  it('refuses before a run what the domain or the bytes alone decide', async () => {
    const { e, program } = device(() => 0.5), pay = { do: 'pay', from: 'account/1', to: 'account/2', amount: 1 } as const
    e.registerProgram({ hash: OTHER, reduce: state => ({ state }) })
    e.bindInitial('page', OTHER, {})
    const outsider = createLogIdentity()
    const alone: AuthorityOracle = { ...oracle, can: p => p !== principalIdHexSync(outsider.publicKey) && p !== bytesToHex(outsider.publicKey) }
    const two = written(people[0]!, { logId: LOG_ID, domain: 'd', at: 1009, commands: [{ topic: 'account/1', command: 'do', input: encodeKernelCbor(pay) }, { topic: 'account/2', command: 'do', input: encodeKernelCbor({ ...pay, from: 'account/2', to: 'account/1' }) }] }).said
    const refused: [LogEntry, string][] = [
      [factOf(1001, { odd: 1 }, {}, 'account/1'), 'program:work_limit'],
      [factOf(1002, pay, {}, 'account/3'), 'topic:not_named'],
      [factOf(1003, { ...pay, to: 'page' }), 'topic:other_program'],
      [factOf(1004, { ...pay, to: 'else/1' }), 'topic:other_program'],
      [factOf(1005, { ...pay, fuel: 1_001 }), 'FACT_FUEL_EXCEEDED'],
      [factOf(1010, pay, { expects: [{ topic: 'account/1', entry: 'e'.repeat(64) }] }), 'ASSUMPTION_FAILED:account/1'],
    ]
    const root = digestOf(e)
    expect((await e.fold(refused.map(([f]) => ({ ...row(f), authority: alone })))).map(o => o.reason)).toEqual(refused.map(([, why]) => why))
    expect((await e.fold([row(two)])).map(o => o.reason)).toEqual(['ATOMIC_FACT_SKIPPED_AFTER_FAILURE', 'topic:one_command'])
    expect([program.calls, digestOf(e), e.foldHeads().authors.size]).toEqual([0, root, 0])
    // Whoever the log lets write nothing: the program judges them
    expect(await e.fold([{ ...row(factOf(1011, pay, {}, undefined, outsider)), authority: alone }])).toMatchObject([{ status: 'accepted' }])
    expect(program.calls).toBe(1)
  })

  /** A page that counts what it was told, and refuses to be told nothing. */
  const beside = (e: DomainFoldEngine) => {
    let runs = 0
    e.registerProgram({ hash: OTHER, reduce: (state, _command, input) => {
      runs++
      if (input === null) throw new ProgramRejectedError('page:nothing')
      return { state: { ...(state as object), [JSON.stringify(input)]: true } }
    } })
    e.bindInitial('page', OTHER, {})
    e.bindInitial('log', OTHER, {})
    return () => runs
  }
  const mixed = (at: number, pay: unknown, said: unknown, payFirst = true, by = people[0]!) => {
    const pays = { topic: usesOf(pay as Step)[0]!.name, command: 'do', input: encodeKernelCbor(pay) }, tells = { topic: 'page', command: 'x', input: said }
    return written(by, { logId: LOG_ID, domain: 'd', at, commands: payFirst ? [pays, tells] : [tells, pays] }).said
  }

  it('a command of it stands beside others in one write: all count, or none', async () => {
    const { e, program } = device(() => 0.5), runs = beside(e), pay = { do: 'pay', from: 'account/1', to: 'account/2', amount: 4 } as const
    const fact = mixed(1000, pay, 'paid')
    expect(await e.fold([row(fact)])).toMatchObject([{ index: 0, topic: 'account/1', status: 'accepted', totalFuel: 5 }, { index: 1, topic: 'page', status: 'accepted' }])
    await e.mergeAdds()
    expect([await held(e, program), e.getTopicState('page')]).toEqual([{ 'account/1': 15, 'account/2': 24, 'account/3': 20, 'account/4': 20, 'account/5': 20, [FEES]: 1 }, { '"paid"': true }])
    expect([e.getTopicLastOp('account/1'), e.getTopicLastOp('page'), e.getTopicLastOp('account/2')]).toEqual([fact.id, fact.id, null])

    // Another part refuses: the program is not even asked, wherever its command stands
    const root = digestOf(e), calls = program.calls
    for (const [i, payFirst] of [true, false].entries()) {
      const reasons = ['ATOMIC_FACT_SKIPPED_AFTER_FAILURE', 'page:nothing']
      expect((await e.fold([row(mixed(1001 + i, pay, null, payFirst))])).map(o => o.reason)).toEqual(payFirst ? reasons : reasons.reverse())
    }
    expect([program.calls - calls, digestOf(e)]).toEqual([0, root])
    // Who may not write the page pays for nothing there either
    const outsider = createLogIdentity(), alone: AuthorityOracle = { ...oracle, can: p => p !== principalIdHexSync(outsider.publicKey) && p !== bytesToHex(outsider.publicKey) }
    expect((await e.fold([{ ...row(mixed(1003, pay, 'x', true, outsider)), authority: alone }])).map(o => o.reason)).toEqual(['ATOMIC_FACT_SKIPPED_AFTER_FAILURE', 'UNAUTHORIZED_WRITE:page'])
    expect([program.calls - calls, digestOf(e)]).toEqual([0, root])

    // The program refuses: it keeps its fee, and nothing else stays
    const before = runs()
    expect((await e.fold([row(mixed(1004, { ...pay, amount: 50 }, 'more', false))])).map(o => [o.status, o.reason])).toEqual([['rejected', 'ATOMIC_FACT_ROLLED_BACK'], ['rejected', 'poor']])
    await e.mergeAdds()
    expect([runs() - before, await held(e, program), e.getTopicState('page')]).toEqual([1, { 'account/1': 14, 'account/2': 24, 'account/3': 20, 'account/4': 20, 'account/5': 20, [FEES]: 2 }, { '"paid"': true }])
    expect([e.getTopicLastOp('account/1'), e.getTopicLastOp('page')]).toEqual([fact.id, fact.id])
  })

  it('writes with and without other parts come to the same in any cut, and an older one runs again only what read something else', async () => {
    for (let seed = 1; seed <= 40; seed++) {
      const random = mulberry(seed), entries = Array.from({ length: 24 }, (_, i) => entryOf(random, 1000 + 10 * i, []))
        .map(x => ({ ...x, fact: random() < 0.5 ? factOf(x.at, x.step) : mixed(x.at, x.step, random() < 0.2 ? null : `${x.at}`, random() < 0.5, people[x.at % 3]) }))
      const whole = device(random)
      beside(whole.e)
      const kept = new Map<string, FoldedFact>(), late = Math.floor(random() * 20), base = whole.e.clone()
      const first = whole.e.clone(), facts = entries.map(x => x.fact)
      await first.fold(facts.filter((_, i) => i !== late).map(f => row(f, undefined, x => { kept.set(f.id, x) })))
      const again = base.clone()
      whole.program.ran.length = 0
      const outcomes = await again.fold(facts.map(f => row(f, kept.get(f.id))))
      expect(whole.program.ran.length, `seed ${seed}`).toBeLessThan(facts.length)
      // One entry at a time, on another device
      const cold = device(random), said: typeof outcomes[number][] = []
      beside(cold.e)
      for (const f of facts) said.push(...await cold.e.fold([row(f)]))
      await again.mergeAdds()
      await cold.e.mergeAdds()
      expect([outcomes.map(o => o.reason ?? o.status), digestOf(again)], `seed ${seed}`).toEqual([said.map(o => o.reason ?? o.status), digestOf(cold.e)])
    }
  }, 60_000)

  it('a program that asks for its author\'s approval runs no command without it, and it costs nothing', async () => {
    const { e, program } = device(() => 0.5), pay = { do: 'pay', from: 'account/1', to: 'account/2', amount: 1 } as const
    Object.assign(program, { approves: true })
    e.registerProgram({ hash: OTHER, reduce: state => ({ state }) })
    e.bindInitial('page', OTHER, {})
    expect([e.approves('account/1'), e.approves('page'), e.approves('unknown')]).toEqual([true, false, false])
    const root = digestOf(e), other = (at: number, approved: boolean) => written(people[0]!, { logId: LOG_ID, domain: 'd', at, approved, commands: [{ topic: 'account/1', command: 'do', input: encodeKernelCbor(pay) }] }).said
    expect((await e.fold([row(other(1000, false))]))[0]).toMatchObject({ status: 'rejected', reason: 'ENTRY_NEEDS_APPROVAL:account/1' })
    expect([program.calls, digestOf(e)]).toEqual([0, root])
    expect((await e.fold([row(other(1001, true))]))[0]).toMatchObject({ status: 'accepted' })
    expect(await held(e, program)).toMatchObject({ 'account/1': 18, [FEES]: 1 })
  })

  it('a refused command takes its fee and is nobody\'s last write', async () => {
    const { e, program } = device(() => 0.5), f = factOf(1000, { do: 'pay', from: 'account/1', to: 'account/2', amount: 50 })
    expect((await e.fold([row(f)]))[0]).toMatchObject({ status: 'rejected', reason: 'poor', totalFuel: 5 })
    expect(await held(e, program)).toMatchObject({ 'account/1': 19, [FEES]: 1 })
    expect([e.foldHeads().authors.size, e.getTopicLastOp('account/1')]).toEqual([0, null])
  })

  it('a topic with nothing in it any more is as one that never was', async () => {
    const { e, program } = device(() => 0.5), before = device(() => 0.5)
    await e.fold([row(factOf(1000, { do: 'use', object: 'object/1', by: 'account/1' })), row(factOf(1001, { do: 'drop', object: 'object/1', by: 'account/1' }))])
    expect(Object.keys(await held(e, program))).toEqual(['account/1', 'account/2', 'account/3', 'account/4', 'account/5', FEES])
    expect(before.e.getTopicState('object/1')).toEqual(e.getTopicState('object/1'))
  })

  it('tells two topics apart that differ only in what waits, and gives none of it to the program again', async () => {
    const { e, program } = device(() => 0.5)
    await e.fold([row(factOf(1000, { do: 'pay', from: 'account/1', to: 'account/new', amount: STUCK }))])
    expect([await held(e, program), await waits(e)]).toEqual([{ 'account/1': 6, 'account/2': 20, 'account/3': 20, 'account/4': 20, 'account/5': 20, [FEES]: 1 }, { 'account/new': [STUCK] }])
    const add = encodeKernelCbor(STUCK), one = new TopicTree(null, [add])
    expect([one.empty, one.same(new TopicTree(null)), one.same(new TopicTree(null, [encodeKernelCbor(STUCK)])), one.same(new TopicTree(null, [add, add]))]).toEqual([false, false, true, false])
    // The next one is merged by itself
    const given: number[] = [], merge = program.merge.bind(program)
    program.merge = (t, state, adds) => { if (t === 'account/new') given.push(adds.length); return merge(t, state, adds) }
    await e.fold([row(factOf(1001, { do: 'pay', from: 'account/2', to: 'account/new', amount: 2 }))])
    expect([(await held(e, program))['account/new'], await waits(e), given]).toEqual([2, { 'account/new': [STUCK] }, [1]])
  })

  it('goes on from an exported state', async () => {
    const random = mulberry(9), { e, program } = device(random), entries: Entry[] = []
    for (let i = 0; i < 20; i++) entries.push(entryOf(random, 1000 + i, entries))
    await e.fold(entries.slice(0, 12).map(x => row(x.fact)))
    await e.mergeAdds()
    const next = device(random, new Map())
    for (const [hash, n] of program.nodes) next.program.nodes.set(hash, n)
    next.e.importState(e.exportState())
    for (const one of [e, next.e]) { await one.fold(entries.slice(12).map(x => row(x.fact))); await one.mergeAdds() }
    expect([await held(next.e, next.program), await waits(next.e)]).toEqual([ledger(entries, begin).held, ledger(entries, begin).waiting])
    expect(digestOf(next.e)).toBe(digestOf(e))
  })
})
