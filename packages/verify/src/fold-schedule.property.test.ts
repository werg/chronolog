import { written } from '../../peer-session/src/entries.fixture.js'
import { DomainFoldEngine, FoldInterruptedError, ProgramRejectedError, type AuthorityOracle, type CommandOutcomeRecord, type DomainProgram, type FoldedFact, type FoldRow, type SignedFact } from '@chronolog/kernel'
import { principalIdHexSync } from '@chronolog/canonical'
import { createLogIdentity, stateRootOf } from '@chronolog/peer-session'
import { describe, expect, it } from 'vitest'

// docs/PARALLEL_FOLDS.md: however runs overlap, a domain folds as its facts one by one, and what it
// shows ahead of its order is the fold of the facts it has finished, as if the others had not
// arrived. Checked against a model that knows nothing of runs.

const LOG_ID = 'a1'.repeat(32)
const PLAIN = 'b1'.repeat(32), ANSWERS = 'b2'.repeat(32), ALONE = 'b3'.repeat(32)
const TOPICS = ['a', 'b', 'c', 's', 'z'] as const
/** What a topic starts with: one object for every engine, as a binding gives it. */
const FIRST = { n: 0, log: [] }
const programOf = (topic: string) => topic === 's' ? ANSWERS : topic === 'z' ? ALONE : PLAIN
const oracle: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }) }
const authors = [createLogIdentity(), createLogIdentity()]

type Op =
  | { readonly op: 'add' } | { readonly op: 'refuse' }
  | { readonly op: 'copy'; readonly from: (typeof TOPICS)[number] }
  | { readonly op: 'head'; readonly of: (typeof TOPICS)[number] }
  | { readonly op: 'mine' }
  | { readonly op: 'apply'; readonly to: (typeof TOPICS)[number] }
  | { readonly op: 'rest' }
interface Part { readonly topic: (typeof TOPICS)[number]; readonly input: Op }
interface Write { readonly fact: SignedFact; readonly id: string; readonly author: string; readonly parts: readonly Part[]; readonly assumes?: { readonly topic: string; readonly lastOpId: string | null } }

function mulberry(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Topic states and heads after `writes` in order, and each write's outcome. */
function model(writes: readonly Write[]) {
  const state = new Map<string, { n: number; log: string[]; rows: string[] }>(TOPICS.map(t => [t, { n: 0, log: [], rows: [] }]))
  const last = new Map<string, string>(), mine = new Map<string, string>()
  const outcome = new Map<string, boolean>()
  for (const w of writes) {
    if (w.assumes !== undefined && (last.get(w.assumes.topic) ?? null) !== w.assumes.lastOpId) { outcome.set(w.id, false); continue }
    if (w.parts.some(p => p.input.op === 'refuse')) { outcome.set(w.id, false); continue }
    const next = structuredClone(state)
    const touched = new Set<string>()
    for (const { topic, input } of w.parts) {
      const s = next.get(topic)!
      touched.add(topic)
      const note = input.op === 'copy' ? `${input.from}=${next.get(input.from)!.n}`
        : input.op === 'head' ? `${input.of}@${last.get(input.of) ?? '-'}` : input.op === 'mine' ? `me@${mine.get(w.author) ?? '-'}` : input.op
      if (topic === 's' && input.op !== 'rest') s.rows = [...s.rows, `${note}/${s.n}`].slice(-4)
      else { s.n++; s.log.push(note) }
      if (input.op === 'apply') {
        const to = next.get(input.to)!
        touched.add(input.to)
        to.n++
        to.log.push(`from ${topic}`)
      }
    }
    for (const [t, s] of next) state.set(t, s)
    for (const t of touched) last.set(t, w.id)
    mine.set(w.author, w.id)
    outcome.set(w.id, true)
  }
  return { state: Object.fromEntries([...state].map(([t, s]) => [t, { n: s.n, log: s.log, rows: s.rows }])), last, outcome }
}

function engine(random: () => number, faults: Map<string, number>) {
  const e = new DomainFoldEngine({ domain: 'd', label: 'public', topics: [...TOPICS], logId: LOG_ID })
  let running = 0, most = 0
  const pause = () => random() < 0.3 ? Promise.resolve() : new Promise(r => setTimeout(r, random() * 3))
  const program = (hash: string): DomainProgram => ({
    hash, parallel: hash !== ALONE, ...(hash === ANSWERS ? { results: 4 } : {}),
    async reduce(state, command, input, ctx) {
      most = Math.max(most, ++running)
      try {
        await pause()
        const s = state as { n: number; log: string[] }
        if (command === 'applyFrom') return { state: { n: s.n + 1, log: [...s.log, `from ${(input as { arguments: { topic: string } }).arguments.topic}`] } }
        const left = faults.get(ctx.factId) ?? 0
        if (left > 0) { faults.set(ctx.factId, left - 1); throw new FoldInterruptedError({ reason: 'missing-content', missing: ['c'.repeat(64)] }) }
        const op = input as Op
        // Enumerated now, read later: the fold may have moved on meanwhile
        const all = op.op === 'copy' ? ctx.readableTopics() : null
        if (all !== null) await pause()
        if (op.op === 'refuse') throw new ProgramRejectedError('NO')
        const read = op.op === 'copy' ? (random() < 0.5 ? ctx.readTopic(op.from) : all![op.from]) as { n: number } : null
        const note = op.op === 'copy' ? `${op.from}=${read!.n}`
          : op.op === 'head' ? `${op.of}@${ctx.foldHeads().topics.get(op.of) ?? '-'}`
          : op.op === 'mine' ? `me@${ctx.foldHeads().authors.get(ctx.authorHex)?.opId ?? '-'}` : op.op
        await pause()
        if (random() < 0.3) ctx.beforeWork()
        const applies = op.op === 'apply' ? { applies: [op.to] } : {}
        if (hash === ANSWERS && op.op !== 'rest') return { state: null, keep: true, result: `${note}/${s.n}`, ...applies }
        return { state: { ...s, n: s.n + 1, log: [...s.log, note] }, ...applies }
      } finally { running-- }
    },
  })
  for (const hash of [PLAIN, ANSWERS, ALONE]) e.registerProgram(program(hash))
  for (const t of TOPICS) e.bindInitial(t, programOf(t), FIRST)
  return { e, most: () => most }
}

function writesOf(random: () => number, count: number): Write[] {
  const pick = <T>(of: readonly T[]): T => of[Math.floor(random() * of.length)]!
  const writes: Write[] = []
  for (let i = 0; i < count; i++) {
    const own = [...TOPICS].sort(() => random() - 0.5).slice(0, random() < 0.25 ? 2 : 1)
    const parts = own.map((topic): Part => {
      const others = TOPICS.filter(t => t !== topic && t !== 's' && !own.includes(t))
      const input: Op = pick<() => Op>([() => ({ op: 'add' }), () => ({ op: 'add' }), () => ({ op: 'refuse' }), () => ({ op: 'copy', from: pick(TOPICS) }),
        () => ({ op: 'head', of: pick(TOPICS) }), () => ({ op: 'mine' }), () => ({ op: 'apply', to: pick(others) }), () => ({ op: 'rest' })])()
      return { topic, input: input.op === 'copy' && own.includes(input.from) ? { op: 'add' } : input }
    })
    const author = pick(authors)
    const before = random() < 0.15 ? { topic: pick(TOPICS), lastOpId: random() < 0.3 ? null : (() => { const m = model(writes); return m.last.get('a') ?? null })() } : undefined
    const assumes = before === undefined ? undefined : { ...before, topic: before.lastOpId === null ? before.topic : 'a' }
    const fact = signFact({ v: 1, author: author.publicKey, authorTime: 1000 + i, target: { kind: 'log', logId: LOG_ID }, label: 'public',
      parts: parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.input.op, input: { ...p.input } })), ...(assumes !== undefined ? { assumes: [assumes] } : {}) }, author.signingSeed)
    writes.push({ fact, id: fact.said.id, author: principalIdHexSync(author.publicKey), parts, ...(assumes !== undefined ? { assumes } : {}) })
  }
  return writes
}

const statesOf = (e: DomainFoldEngine) => Object.fromEntries(TOPICS.map(t => [t, { ...(e.getTopicState(t) as object), rows: e.getTopicResults(t).map(r => r.result) }]))
const rowsOf = (writes: readonly Write[], shown?: (id: string, outcomes: readonly CommandOutcomeRecord[]) => void): FoldRow[] => writes.map(w => ({
  fact: w.fact, authority: oracle, authorityPosition: 0, timeMs: 0, ...(shown !== undefined ? { shown: (o: readonly CommandOutcomeRecord[]) => shown(w.id, o) } : {}) }))

describe('a parallel fold is the fold of its facts one by one', () => {
  it('ends as the model does, shows only folds of what it finished, and gets past faults', async () => {
    let overlapped = 0, aheadSeen = 0, refused = 0
    for (let seed = 1; seed <= 60; seed++) {
      const random = mulberry(seed)
      const writes = writesOf(random, 24)
      const faults = new Map(writes.filter(() => random() < 0.15).map(w => [w.id, 1 + Math.floor(random() * 2)]))
      const { e, most } = engine(random, faults)
      const told = new Map<string, number>()
      const looks: Promise<void>[] = []
      const look = () => {
        const view = e.ahead
        const held = writes.filter(w => view.getOutcome(w.id, 0) !== undefined)
        const inOrder = writes.filter(w => e.getOutcome(w.id, 0) !== undefined)
        // What is folded in order is a prefix of the log; what is shown may skip what still runs
        expect(inOrder).toEqual(writes.slice(0, inOrder.length))
        if (held.length > inOrder.length) aheadSeen++
        expect(statesOf(view), `seed ${seed}`).toEqual(model(held).state)
        expect(statesOf(e), `seed ${seed}`).toEqual(model(inOrder).state)
      }
      const rows = rowsOf(writes, id => { told.set(id, (told.get(id) ?? 0) + 1); looks.push(Promise.resolve().then(look)) })
      // Given in several folds, later ones while earlier ones run
      const folds: Promise<readonly CommandOutcomeRecord[]>[] = []
      for (let at = 0; at < rows.length;) {
        const n = 1 + Math.floor(random() * 9)
        folds.push(e.fold(rows.slice(at, at + n), async () => { await new Promise(r => setTimeout(r, random() * 2)); return true }))
        at += n
        if (random() < 0.7) await new Promise(r => setTimeout(r, random() * 4))
      }
      const outcomes = (await Promise.all(folds)).flat()
      await Promise.all(looks)
      const expected = model(writes)
      expect(statesOf(e), `seed ${seed}`).toEqual(expected.state)
      expect(e.ahead).toBe(e)
      expect(e.folding).toBe(false)
      expect([...e.foldHeads().topics].sort()).toEqual([...expected.last].sort())
      for (const w of writes) expect([w.id, outcomes.filter(o => o.factId === w.id).every(o => o.status === 'accepted')]).toEqual([w.id, expected.outcome.get(w.id)])
      expect(outcomes.map(o => o.factId)).toEqual(writes.flatMap(w => w.parts.map(() => w.id)))
      expect([...told.values()].every(n => n === 1) && told.size === writes.length).toBe(true)
      // The same outcomes, fuel and state root as folding one fact at a time
      const one = engine(random, new Map()).e
      const serial: CommandOutcomeRecord[] = []
      for (const row of rowsOf(writes)) serial.push(...await one.fold([row]))
      expect(outcomes).toEqual(serial)
      expect(e.exportState()).toEqual(one.exportState())
      expect(stateRootOf(e)).toBe(stateRootOf(one))
      if (most() > 1) overlapped++
      refused += [...expected.outcome.values()].filter(ok => !ok).length
    }
    // Not vacuous
    expect(overlapped).toBeGreaterThan(50)
    expect(aheadSeen).toBeGreaterThan(100)
    expect(refused).toBeGreaterThan(50)
  }, 120_000)

  it('a fold that cannot get past a fact keeps a prefix, shows the rest, and goes on from there', async () => {
    let shownPast = 0
    for (let seed = 100; seed < 140; seed++) {
      const random = mulberry(seed)
      const writes = writesOf(random, 16)
      const stop = writes[Math.floor(random() * 10)]!
      const faults = new Map([[stop.id, Infinity]])
      const { e } = engine(random, faults)
      const error = await e.fold(rowsOf(writes), () => Promise.resolve(false)).then(() => null, (x: unknown) => x)
      const refusedBefore = writes.slice(0, writes.indexOf(stop) + 1)
      const reached = error === null
      // A fact an assumption refuses never runs, so never faults
      if (reached) { expect(statesOf(e)).toEqual(model(writes).state); continue }
      expect(error).toBeInstanceOf(FoldInterruptedError)
      const { folded, factId } = error as FoldInterruptedError
      expect(factId).toBe(stop.id)
      expect(folded!.facts).toBe(refusedBefore.length - 1)
      expect(statesOf(e)).toEqual(model(writes.slice(0, folded!.facts)).state)
      const held = writes.filter(w => e.ahead.getOutcome(w.id, 0) !== undefined)
      expect(held).not.toContain(stop)
      expect(statesOf(e.ahead), `seed ${seed}`).toEqual(model(held).state)
      if (held.length > folded!.facts) shownPast++
      faults.clear()
      await e.fold(rowsOf(writes.slice(folded!.facts)))
      expect(statesOf(e)).toEqual(model(writes).state)
    }
    expect(shownPast).toBeGreaterThan(20)
  }, 120_000)

  it('another engine that takes over what facts came to is the one that folded them, wherever it stops taking over', async () => {
    let taken = 0, foldedAgain = 0, all = 0
    for (let seed = 200; seed < 240; seed++) {
      const random = mulberry(seed)
      const writes = writesOf(random, 24)
      // Those it does not have, as a session keeps only some: it folds them itself between the others
      const folded = new Map<string, FoldedFact>(), share = seed % 2 === 0 ? 1 : 0.9
      const first = engine(random, new Map()).e
      const outcomes = await first.fold(rowsOf(writes).map((row, i) => ({ ...row, committed: one => { if (random() < share) folded.set(writes[i]!.id, one) } })))
      const second = engine(random, new Map())
      const ran: string[] = []
      const rows = rowsOf(writes).map((row, i): FoldRow => {
        const { id } = writes[i]!, one = folded.get(id)
        return { ...row, begin: () => { ran.push(id) }, ...(one !== undefined ? { folded: one } : {}) }
      })
      const again: CommandOutcomeRecord[] = []
      for (let at = 0; at < rows.length;) {
        const n = 1 + Math.floor(random() * 9)
        again.push(...await second.e.fold(rows.slice(at, at + n)))
        at += n
        // What it holds in between is the fold of just those: nothing of later facts came along
        expect(statesOf(second.e), `seed ${seed}`).toEqual(model(writes.slice(0, at)).state)
      }
      // One it folded itself made a state of its own: what read that ran again too
      if (share === 1) { expect(ran, `seed ${seed}`).toEqual([]); all += folded.size }
      expect(again).toEqual(outcomes)
      expect(second.e.exportState()).toEqual(first.exportState())
      expect(stateRootOf(second.e)).toBe(stateRootOf(first))
      taken += [...folded.keys()].filter(id => !ran.includes(id)).length
      foldedAgain += ran.length
    }
    expect(all).toBe(20 * 24)
    expect(taken).toBeGreaterThan(all + 100)
    expect(foldedAgain).toBeGreaterThan(40)
  }, 120_000)
})
