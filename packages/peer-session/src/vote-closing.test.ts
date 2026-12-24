import { bytesToHex, hexToBytes, NO_STEP, sha256Sync, utf8 } from '@chronolog/canonical'
import { closingDigest, type ClosingSpan } from '@chronolog/kernel'
import { afterEach, describe, expect, it } from 'vitest'
import type { SignerSegment } from './log-anchors.js'
import { VoteBook, type Vote } from './vote-book.js'
import { closingBy, judgeClosing, proposeClosing, votesToClose, type ClosingProblem, type ClosingQuestion } from './vote-closing.js'
import { decideVotes, type HeldCopy, type Listing } from './vote-decision.js'

const WINDOW = 40
const hash = (what: unknown) => bytesToHex(sha256Sync(utf8(JSON.stringify(what))))
const random = (seed: number) => () => { seed = (Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9) | 0; return ((seed ^ (seed >>> 13)) >>> 0) / 2 ** 32 }
const vote = (by: string, after: Vote | null, atMs: number, lists: readonly Listing[], closed: number | null, also: readonly string[] = []): Vote => {
  const v = { by, after: after?.id ?? null, atMs, lists: [...lists].sort((a, b) => (a[0] < b[0] ? -1 : 1)), also: [...new Set(also)].sort(), closed }
  return { id: hash(v), ...v, under: NO_STEP, root: null }
}

interface Setting {
  readonly honest: number
  readonly liars: number
  /** The liars the voters reckon with. */
  readonly reckoned: number
  /** Word between honest voters takes up to so long. */
  readonly delay: number
  /** Leaves out that the voters before have to be final to their end: when somebody counts a closing, or when an honest voter votes for one. */
  readonly without?: 'counting' | 'voting'
  /** What each weighs, the liars last (left out: one each). `reckoned` is a weight then. */
  readonly weights?: readonly number[]
  /** The voters change at this time: the first honest one votes only from then on, and somebody no longer does. `reckoned` holds before and after. */
  readonly change?: { readonly at: number; readonly leaves: 'honest' | 'liar' }
}

/**
 * Honest voters list what reaches them in time and close each time `WINDOW` after it by their clock;
 * entries come at the very end of their window, to some of them. A liar votes when it likes and says
 * what it likes: that it closed times nobody has reached, entries it lists late, under another date or
 * none, votes it takes over that nobody has seen, and now and then two histories. Each vote it keeps
 * back from each of the others for as long as it likes, or for good.
 *
 * Meanwhile closings are proposed, by honest voters and by liars, who pick the votes they name as they
 * like. One is decided when enough voters come to its answer, the liars to any; the engine sees to it
 * that it is one.
 *
 * Who leaves at a change of voters goes on voting, a liar with histories nobody has seen by then.
 *
 * Whoever holds votes may look at any time. What is final there by votes or by a closing must be so
 * for everybody, whatever comes later.
 */
function run(seed: number, o: Setting) {
  const rnd = random(seed), int = (n: number) => Math.floor(rnd() * n), some = <T>(list: readonly T[], p: number) => list.filter(() => rnd() < p)
  const names = Array.from({ length: o.honest + o.liars }, (_, i) => hash(['voter', i])), honest = names.slice(0, o.honest), liars = names.slice(o.honest)
  const policy = { quorum: 'majority', equivocators: o.reckoned } as const, left = o.change?.leaves === 'liar' ? names.length - 1 : 1
  const but = (from: number, away: number | null): SignerSegment<string> => ({ from, signers: names.filter((_, i) => i !== away), ...(o.weights === undefined ? {} : { weights: o.weights.filter((_, i) => i !== away) }) })
  const segments = o.change === undefined ? [but(Number.NEGATIVE_INFINITY, null)] : [but(Number.NEGATIVE_INFINITY, 0), but(o.change.at, left)]
  const weightOf = (seg: SignerSegment<string>, who: readonly string[]) => seg.signers.reduce((w, by, i) => who.includes(by) ? w + (seg.weights?.[i] ?? 1) : w, 0)
  const facts = Array.from({ length: 5 }, (_, n): HeldCopy => ({ id: hash(['fact', n]), t: 5 + int(60) })), last = 70
  const post = new Map<number, (() => void)[]>()
  const later = (at: number, act: () => void) => { const due = post.get(at); if (due === undefined) post.set(at, [act]); else due.push(act) }

  const count = { two: 0, differ: 0, byVotes: 0, forks: 0, in: 0, closings: 0, after: 0, later: 0, entriesClosed: 0, problems: new Map<ClosingProblem, number>() }
  /** What was final somewhere: an entry is in, or a final cut has passed it without it. */
  const was = new Map<string, 'in' | 'out'>()
  const settle = (id: string, is: 'in' | 'out') => { const before = was.get(id); if (before === undefined) was.set(id, is); else if (before !== is) count.two++ }
  /** Through which time closings went, in each stretch of voters, and all that were decided, in order. */
  const closedTo = segments.map((): number | null => null), closings: { readonly at: number; readonly span: ClosingSpan; readonly votes: readonly string[] }[] = []
  const timeIn = (held: ReadonlySet<string>) => (id: string) => held.has(id) ? facts.find(f => f.id === id)!.t : undefined
  const decide = (book: VoteBook, held: ReadonlySet<string>, floor: number | null) => decideVotes({ votes: book, policy, segments, signersKnownThrough: Number.POSITIVE_INFINITY, facts: facts.filter(f => held.has(f.id) && f.t > (floor ?? -1)), ...(floor === null ? {} : { floor, decidedElsewhere: new Set(facts.filter(f => f.t <= floor).map(f => f.id)) }) })
  /** What somebody holds to be final who takes each closing as soon as it can tell what is in: everything up to it. */
  const taken = (book: VoteBook, held: ReadonlySet<string>) => {
    const to = segments.map((): number | null => null), into: string[] = []
    let floor: number | null = null, votes = decide(book, held, null)
    for (const c of closings) {
      const answer = closingBy({ votes: book, policy, segments, signersKnownThrough: Number.POSITIVE_INFINITY, from: segments[c.at]!.from, afterMs: to[c.at]!, finalThroughMs: o.without === 'counting' ? Number.POSITIVE_INFINITY : votes.finalThroughMs, timeOf: timeIn(held) }, c.span, c.votes)
      if ('problem' in answer) break
      to[c.at] = floor = c.span.throughMs
      into.push(...answer.closing.in, ...[...votes.decisions].flatMap(([id, d]) => d === 'accepted' ? [id] : []))
      votes = decide(book, held, floor)
    }
    return { floor, into, votes }
  }
  const look = (book: VoteBook, held: ReadonlySet<string>) => {
    const { floor, into, votes } = taken(book, held)
    for (const [r, from] of [[decide(book, held, null), null], [votes, floor]] as const) for (const f of facts) {
      if (f.t <= (from ?? -1)) { settle(f.id, into.includes(f.id) ? 'in' : 'out'); continue }
      const decided = r.decisions.get(f.id), passed = (r.finalThroughMs ?? Number.NEGATIVE_INFINITY) >= f.t
      if (decided !== 'accepted' && decided !== 'refused' && !passed) continue
      if (!was.has(f.id)) count.byVotes++
      settle(f.id, decided === 'accepted' ? 'in' : 'out')
    }
  }

  const me = honest.map(name => ({ name, clock: int(4), book: new VoteBook(), votes: new Map<string, Vote>(), facts: new Set<string>(), tip: null as Vote | null, listed: new Set<string>(), closed: -1 }))
  type Honest = (typeof me)[number]
  const take = (m: Honest, votes: readonly Vote[]) => {
    for (const v of votes) {
      if (m.votes.has(v.id)) continue
      m.votes.set(v.id, v)
      m.book.add(v)
      // What a vote lists is fetched from whoever has it
      for (const [id] of v.lists) m.facts.add(id)
    }
  }
  // Some come in good time, and some at the very end, when the liars show them
  const shown = new Map(facts.map(f => [f.id, rnd() < 0.3 ? f.t : f.t + WINDOW - 6 + int(12)]))
  for (const f of facts) for (const m of me) if (rnd() < 0.6) later(shown.get(f.id)! + int(6), () => { m.facts.add(f.id) })

  const tips = new Map(liars.map(x => [x, [null] as (Vote | null)[]])), made: Vote[] = []
  const lie = (x: string, at: number) => {
    const chains = tips.get(x)!
    if (chains.length < 3 && rnd() < 0.15) { chains.push(chains[int(chains.length)]!); count.forks++ }
    const c = int(chains.length), after = chains[c]!, seen = me.flatMap(m => [...m.votes.values()])
    const lists = some(facts.filter(f => shown.get(f.id)! <= at), 0.5).map((f): Listing => [f.id, rnd() < 0.85 ? f.t : rnd() < 0.5 ? null : f.t + int(9)])
    const also = [...some(made, 0.1), ...(seen.length > 0 && rnd() < 0.2 ? [seen[int(seen.length)]!] : [])].map(v => v.id)
    const v = vote(x, after, Math.max(at, (after?.atMs ?? 0) + 1), lists, rnd() < 0.3 ? null : rnd() < 0.5 ? 1_000_000 : int(90), also)
    chains[c] = v
    made.push(v)
    for (const m of me) if (rnd() < 0.8) later(at + 1 + (rnd() < 0.5 ? int(20) : int(900)), () => { take(m, [v]) })
  }
  for (const x of liars) for (let n = int(7); n >= 0; n--) { const at = rnd() < 0.7 ? int(120) : 60 + int(300); later(at, () => { lie(x, at) }) }

  const finalHere = (m: Honest) => o.without === 'voting' ? Number.POSITIVE_INFINITY : ((t) => t.votes.finalThroughMs ?? t.floor)(taken(m.book, m.facts))
  const question = (m: Honest, at: number): ClosingQuestion => ({ votes: m.book, policy, segments, signersKnownThrough: Number.POSITIVE_INFINITY, from: segments[at]!.from, afterMs: closedTo[at]!, finalThroughMs: finalHere(m), timeOf: timeIn(m.facts) })
  const propose = () => {
    const m = me[int(me.length)]!, lying = rnd() < liars.length / names.length
    const at = o.change !== undefined && (lying ? rnd() < 0.5 : (finalHere(m) ?? -1) >= o.change.at - 1) ? 1 : 0, seg = segments[at]!, end = Math.min(last, (segments[at + 1]?.from ?? Number.POSITIVE_INFINITY) - 1), before = closedTo[at] ?? (at === 0 ? -1 : seg.from - 1)
    // An honest one begins where the domain is final for it, a liar anywhere
    const final = finalHere(m) ?? -1, afterMs = lying || !Number.isFinite(final) ? before + int(12) : Math.max(before, final)
    if (afterMs >= end) return
    const span = { afterMs, throughMs: Math.min(end, afterMs + 1 + int(60)) }, { throughMs } = span
    // A liar names of each voter any vote that closes the time, and none of some
    const any = () => names.flatMap(by => { const all = [...m.votes.values(), ...made].filter(v => v.by === by && (v.closed ?? 0) >= throughMs); return all.length === 0 || rnd() < 0.2 ? [] : [all[int(all.length)]!.id] }).sort()
    const votes = lying ? any() : votesToClose(question(m, at), throughMs)
    if (votes === null) return
    let came = 0
    const answers = me.map(other => closingBy(question(other, at), span, votes)), ids = answers.flatMap((a, i) => {
      if ('problem' in a) { count.problems.set(a.problem, (count.problems.get(a.problem) ?? 0) + 1); return [] }
      came += weightOf(seg, [honest[i]!])
      return [a.closing.in]
    })
    if (new Set(ids.map(x => x.join())).size > 1) count.differ++
    if (ids.length === 0 || came + weightOf(seg, liars) < Math.floor((weightOf(seg, names) + o.reckoned) / 2) + 1) return
    for (const f of facts) if (f.t > afterMs && f.t <= throughMs) { settle(f.id, ids[0]!.includes(f.id) ? 'in' : 'out'); count.entriesClosed++ }
    closedTo[at] = throughMs
    closings.push({ at, span, votes })
    if (afterMs > before) count.later++
    count.closings++
    if (at > 0) count.after++
  }

  let now = 0
  for (; now < 1_400; now++) {
    for (const act of post.get(now) ?? []) act()
    if (now % 8 === 0 && me.some(m => m.closed < last)) for (const m of me) {
      if (rnd() < 0.3) continue
      const closes = now + m.clock - WINDOW, lists = facts.filter(f => m.facts.has(f.id) && !m.listed.has(f.id) && f.t > m.closed)
      for (const f of lists) m.listed.add(f.id)
      m.closed = Math.max(m.closed, closes)
      const v = vote(m.name, m.tip, now + m.clock + 1, lists.map(f => [f.id, f.t]), m.closed >= 0 ? m.closed : null)
      m.tip = v
      take(m, [v])
      const all = [...m.votes.values()]
      for (const other of me) if (other !== m) later(now + 1 + int(o.delay), () => { take(other, all) })
    }
    if (rnd() < 0.1) { const m = me[int(me.length)]!; look(m.book, m.facts) }
    if ((closedTo.at(-1) ?? 0) < last && rnd() < 0.05) propose()
  }
  // At last people who hold all honest votes, and of the liars' what they were shown
  for (let n = 0; n < 4; n++) {
    const book = new VoteBook(), held = new Set(some(facts, 0.7).map(f => f.id))
    for (const v of [...me.flatMap(m => [...m.votes.values()].filter(x => x.by === m.name)), ...some(made, 0.8)].sort(() => rnd() - 0.5)) { book.add(v); for (const [id] of v.lists) held.add(id) }
    look(book, held)
  }
  count.in = [...was.values()].filter(x => x === 'in').length
  return { ...count, open: facts.length - was.size }
}
const RUNS = 150
function tally(o: Setting, runs = RUNS) {
  const sum = { two: 0, differ: 0, byVotes: 0, forks: 0, in: 0, closings: 0, after: 0, later: 0, entriesClosed: 0, open: 0 }, problems: Partial<Record<ClosingProblem, number>> = {}
  for (let seed = 1; seed <= runs; seed++) {
    const r = run(seed, o)
    for (const k of Object.keys(sum) as (keyof typeof sum)[]) sum[k] += r[k]
    for (const [why, n] of r.problems) problems[why] = (problems[why] ?? 0) + n
  }
  return { ...sum, problems }
}

describe('voters that lie, vote ahead and keep votes back', () => {
  // These run for seconds without a pause, and the test runner has to hear from its worker
  afterEach(() => new Promise(done => { setImmediate(done) }))
  it.each<Setting>([
    { honest: 3, liars: 1, reckoned: 1, delay: 10 }, { honest: 5, liars: 2, reckoned: 2, delay: 10 }, { honest: 5, liars: 1, reckoned: 1, delay: 300 }, { honest: 7, liars: 3, reckoned: 3, delay: 300 },
    { honest: 4, liars: 2, reckoned: 5, delay: 10, weights: [5, 1, 4, 1, 3, 2] }, { honest: 5, liars: 1, reckoned: 3, delay: 300, weights: [2, 1, 2, 1, 1, 3] },
  ])('what is final anywhere, by votes or a closing, stays so everywhere: $honest honest, $liars lying, word takes up to $delay', o => {
    const r = tally(o)
    expect([r.two, r.differ]).toEqual([0, 0])
    // Settled by votes and by closings, some in and some out, with voters who showed two histories
    expect(r.byVotes, JSON.stringify(r)).toBeGreaterThan(10)
    for (const n of [r.closings, r.later, r.entriesClosed, r.in, 5 * RUNS - r.in - r.open, r.forks]) expect(n, JSON.stringify(r)).toBeGreaterThan(20)
  })
  it.each<Setting & Required<Pick<Setting, 'change'>>>([
    { honest: 5, liars: 1, reckoned: 1, delay: 10, change: { at: 35, leaves: 'honest' } }, { honest: 5, liars: 1, reckoned: 1, delay: 300, change: { at: 35, leaves: 'liar' } },
    { honest: 8, liars: 2, reckoned: 2, delay: 300, change: { at: 35, leaves: 'liar' } }, { honest: 5, liars: 1, reckoned: 2, delay: 10, change: { at: 35, leaves: 'honest' }, weights: [1, 1, 2, 1, 2, 2] },
  ])('nor when the voters change: $honest honest, $liars lying, word takes up to $delay, one $change.leaves leaves', o => {
    const r = tally(o)
    expect([r.two, r.differ]).toEqual([0, 0])
    for (const n of [r.byVotes, r.closings, r.after, r.entriesClosed, r.in, 5 * RUNS - r.in - r.open, r.forks, r.problems.before ?? 0]) expect(n, JSON.stringify(r)).toBeGreaterThan(20)
  })
  it('whoever counts a closing after a change needs all before it to be final, and whoever votes for one does not', () => {
    // The check that keeps it one result is where a closing is counted, not where one is voted for
    const o: Setting = { honest: 5, liars: 1, reckoned: 1, delay: 300, change: { at: 35, leaves: 'liar' } }
    expect(tally({ ...o, without: 'counting' }).two).toBeGreaterThan(0)
    const early = tally({ ...o, without: 'voting' })
    expect([early.two, early.differ]).toEqual([0, 0])
    expect(early.after, JSON.stringify(early)).toBeGreaterThan(20)
  })
  it('one more that lies than reckoned with can make it two', () => {
    const [a, b, x, y] = Array.from({ length: 4 }, (_, i) => hash(['voter', i])) as [string, string, string, string], id = hash('entry'), t = 10
    const says = (by: string, lists: boolean) => vote(by, null, 60, lists ? [[id, t]] : [], 20)
    const book = (votes: readonly Vote[]) => { const made = new VoteBook(); for (const v of votes) made.add(v); return made }
    const q = { policy: { quorum: 'majority', equivocators: 1 } as const, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [a, b, x, y].sort() }], signersKnownThrough: Number.POSITIVE_INFINITY }
    const settled = (liars: readonly string[]) => {
      const votes = book([a, b, x, y].map(by => says(by, true)))
      // The liars among those named here show that they left it out; b is away
      const others = book([a, x, y].map(by => says(by, !liars.includes(by)))), named = votesToClose({ ...q, votes: others, from: 0, afterMs: null, finalThroughMs: null, timeOf: () => t }, 20)!
      const closed = closingBy({ ...q, votes: others, from: 0, afterMs: null, finalThroughMs: null, timeOf: () => t }, { afterMs: -1, throughMs: 20 }, named)
      return [decideVotes({ ...q, votes, facts: [{ id, t }] }).decisions.get(id), 'closing' in closed && closed.closing.in.includes(id)]
    }
    expect(settled([x])).toEqual(['accepted', true])
    expect(settled([x, y])).toEqual(['accepted', false])
  })
})

describe('a closing', () => {
  const voters = ['a', 'b', 'c', 'd'].map(n => hash(n)).sort(), [a, b, c, d] = voters as [string, string, string, string], X = hash('x'), T = 100, all: ClosingSpan = { afterMs: -1, throughMs: T }, seg: SignerSegment<string> = { from: Number.NEGATIVE_INFINITY, signers: voters }
  const says = (by: string, lists: readonly Listing[], closed: number | null = T) => vote(by, null, 200, lists, closed), yes: Listing[] = [[X, 40]]
  const ask = (votes: readonly Vote[], more: Partial<ClosingQuestion> = {}): ClosingQuestion => {
    const book = new VoteBook()
    for (const v of votes) book.add(v)
    return { votes: book, policy: { quorum: 'majority', equivocators: 1 }, segments: [seg], signersKnownThrough: Number.POSITIVE_INFINITY, from: 0, afterMs: null, finalThroughMs: null, timeOf: id => (id === X ? 40 : undefined), ...more }
  }
  const ids = (...votes: Vote[]) => votes.map(v => v.id).sort()
  const is = (votes: readonly Vote[], more?: Partial<ClosingQuestion>, named = ids(...votes), span: Partial<ClosingSpan> = {}) => closingBy(ask(votes, more), { ...all, ...span }, named)
  const into = (...taken: string[]) => ({ closing: { span: all, in: taken } }), no = (problem: ClosingProblem, ...missing: string[]) => (missing.length > 0 ? { problem, missing } : { problem })

  it('takes in what more voters listed than may lie, unless somebody may hold it to be refused', () => {
    // How many of three or four listed it
    expect([0, 1, 2, 3].map(n => is([a, b, c].map((by, i) => says(by, i < n ? yes : []))))).toEqual([into(), into(), into(X), into(X)])
    expect([1, 2, 4].map(n => is([a, b, c, d].map((by, i) => says(by, i < n ? yes : []))))).toEqual([into(), into(X), into(X)])
    // With nobody lying all votes are needed, and it is as by votes
    const none = { policy: { quorum: 'majority', equivocators: null } } as const
    expect([is([a, b, c].map(by => says(by, yes)), none), is([a, b, c, d].map((by, i) => says(by, i < 2 ? yes : [])), none)]).toEqual([no('few'), into()])
  })
  it('goes by the votes named and nothing else, also of a voter that lied', () => {
    const [x, y, z] = [says(a, yes), says(b, yes), says(c, [])], lie = says(b, []), next = vote(b, lie, 210, [], T + 5), named = ids(x, y, z)
    const orders = [[x, y, z], [lie, next, x, y, z], [y, lie, next, z, x], [says(d, []), z, lie, y, next, x]]
    for (const votes of orders) expect(is(votes, {}, named)).toEqual(into(X))
    for (const votes of orders.slice(1)) for (const other of [lie, next]) expect(is(votes, {}, ids(x, other, z))).toEqual(into())
    // The first vote of each that closes it is named, and none of one shown to have lied before
    expect(votesToClose(ask([x, y, z, vote(a, x, 220, [], T + 9)]), T)).toEqual(named)
    expect(votesToClose(ask([x, y, z, lie]), T)).toBeNull()
  })
  it('waits for a vote, an entry that may be in, and who votes', () => {
    const votes = [says(a, yes), says(b, yes), says(c, yes)], unheld = { timeOf: () => undefined }
    expect(is(votes.slice(1), {}, ids(...votes))).toEqual(no('votes', votes[0]!.id))
    const next = vote(a, votes[0]!, 210, [], T + 1)
    expect(is([next, votes[1]!, votes[2]!], {}, ids(next, votes[1]!, votes[2]!))).toEqual(no('votes', votes[0]!.id))
    expect(is([votes[0]!, votes[1]!, vote(c, null, 210, [], T, [hash('no vote')])])).toEqual(no('votes', hash('no vote')))
    expect(is(votes, unheld)).toEqual(no('entries', X))
    expect(is(votes, { signersKnownThrough: T - 1 })).toEqual(no('voters'))
    // One that hides its time may belong here. What only one voter lists is out, held by anybody or not
    const hidden: Listing[] = [[hash('y'), null]]
    expect(is([says(a, hidden), says(b, hidden), says(c, [])])).toEqual(no('entries', hash('y')))
    expect([is([says(a, hidden), says(b, []), says(c, [])]), is([says(a, yes), says(b, []), says(c, [])], unheld)]).toEqual([into(), into()])
    expect(is([says(a, hidden), says(b, hidden), says(c, [])], { timeOf: () => T + 1 })).toEqual(into())
    // Nobody hands out one that was withdrawn. It says the same without it, if its voters gave its date
    const gone = { ...unheld, withdrawn: () => true }
    expect([is(votes, gone), is([says(a, yes), says(b, []), says(c, [])], gone), is([says(a, hidden), says(b, hidden), says(c, [])], gone)]).toEqual([into(X), into(), no('entries', hash('y'))])
  })
  it('needs the votes of all but the weight that may lie, one each', () => {
    const votes = [says(a, yes), says(b, yes), says(c, yes)], back = vote(c, votes[2]!, 200, [], T)
    expect(is(votes.slice(1))).toEqual(no('few'))
    expect(is([...votes.slice(1), says(a, yes, T - 1)])).toEqual(no('few'))
    expect(is([...votes.slice(1), says(a, yes, null)])).toEqual(no('few'))
    expect(is(votes, { segments: [{ ...seg, stopped: [a] }] })).toEqual(no('few'))
    expect(is(votes, {}, ids(...votes).reverse())).toEqual(no('invalid'))
    expect(is([...votes, says(a, [])])).toEqual(no('invalid'))
    // A vote dated no later than the one before it speaks for itself alone, and one that follows another voter's for nobody
    expect(is([...votes, back], {}, ids(votes[0]!, votes[1]!, back))).toEqual(into(X))
    expect(is([votes[0]!, back, vote(c, votes[2]!, 210, [], null), votes[2]!], {}, ids(votes[0]!, back))).toEqual(no('few'))
    const strange = vote(c, votes[1]!, 210, [], T)
    expect(is([votes[0]!, votes[1]!, strange], {}, ids(votes[0]!, votes[1]!, strange))).toEqual(no('invalid'))
  })
  it('is the same for a device that started at a cut before it, and one that holds everything, also of voters that lied', () => {
    let seed = 0x51ed270b, closings = 0, lied = 0
    const int = (n: number) => { seed = Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) ^ (seed << 7); return (seed >>> 3) % n }
    const entries = Array.from({ length: 8 }, (_, i) => ({ id: hash(['e', i]), t: 10 + i * 12 }))
    for (let round = 0; round < 1500; round++) {
      const all: Vote[] = [], F = 20 + int(50), from = F + 1
      for (const by of voters) for (let i = 0, own: Vote[] = []; i < 6; i++) {
        const before = own.length === 0 ? null : int(8) > 0 ? own.at(-1)! : own[int(own.length)]!, at = before === null ? 1 + int(30) : Math.max(1, before.atMs + (int(12) > 0 ? 1 + int(40) : -int(20)))
        const v = vote(by, before, at, entries.filter(e => e.t <= at && int(3) === 0).map(e => [e.id, int(6) > 0 ? e.t : null] as const).sort((x, y) => (x[0] < y[0] ? -1 : 1)), int(3) === 0 ? null : Math.max(0, at - 5))
        if (all.some(w => w.id === v.id)) continue
        own.push(v)
        all.push(v)
      }
      const book = new VoteBook()
      for (const v of all) book.add(v)
      const whole = ask([], { votes: book, from, afterMs: F, finalThroughMs: F, startedAt: F, timeOf: id => entries.find(e => e.id === id)?.t }), begun = new VoteBook({ from: F })
      const given = new Set(book.startAt(F))
      for (const v of all.filter(v => v.atMs > F || given.has(v.id))) begun.add(v)
      // Any vote of each that is dated after the cut may be named, of whichever of its histories
      for (let k = 0; k < 6; k++) {
        const span = { afterMs: F, throughMs: F + 1 + int(40) }, named = ids(...voters.flatMap(by => { const mine = all.filter(v => v.by === by && v.atMs > F); return mine.length === 0 || int(5) === 0 ? [] : [mine[int(mine.length)]!] }))
        const made = closingBy(whole, span, named), here = closingBy({ ...whole, votes: begun }, span, named)
        // What is missing before the cut it asks for, and nothing else sets them apart
        if ('problem' in here && here.problem === 'votes') { expect(here.missing!.every(id => all.find(v => v.id === id)!.atMs <= F)).toBe(true); continue }
        expect(here).toEqual(made)
        if ('closing' in made) { closings++; if (book.forks.length > 0) lied++ }
      }
    }
    expect([closings > 200, lied > 100]).toEqual([true, true])
  })
  it('lies in one stretch of voters, after the closing before, and begins where the domain is final', () => {
    const votes = [says(a, yes), says(b, yes), says(c, yes)], two = [seg, { ...seg, from: 50 }], after = (afterMs: number, ...taken: string[]) => ({ closing: { span: { afterMs, throughMs: T }, in: taken } })
    expect(is(votes, { segments: two })).toEqual(no('span'))
    const second = { segments: two, from: 50 }
    expect([is(votes, { ...second, finalThroughMs: 49 }, undefined, { afterMs: 49 }), is(votes, { ...second, finalThroughMs: 49 }, undefined, { afterMs: 48 })]).toEqual([after(49), no('span')])
    // Who voted before the change counts until then, a stolen device too. So that time comes first
    expect([null, 48].map(finalThroughMs => is(votes, { ...second, finalThroughMs }, undefined, { afterMs: 49 }))).toEqual([no('before'), no('before')])
    expect([48, 49].map(finalThroughMs => proposeClosing(ask(votes, { ...second, finalThroughMs }), T)?.span ?? null)).toEqual([null, { afterMs: 49, throughMs: T }])
    expect(is(votes, { segments: two }, undefined, { throughMs: 49 })).toEqual({ closing: { span: { afterMs: -1, throughMs: 49 }, in: [X] } })
    // Behind the closing before and up to where the domain is final here, it begins where it says
    const from = (afterMs: number, more: Partial<ClosingQuestion>) => is(votes, { finalThroughMs: 60, ...more }, undefined, { afterMs })
    expect([from(39, { afterMs: 39 }), from(40, { afterMs: 39 }), from(38, { afterMs: 39 }), from(61, { afterMs: 39 }), from(T, { finalThroughMs: T })]).toEqual([after(39, X), after(40), no('span'), no('before'), no('span')])
    // Before its cut a device doesn't hold everything
    expect([39, 40].map(startedAt => from(39, { startedAt }))).toEqual([after(39, X), no('cut')])
    expect(is(votes, { genesisMs: 40 }, undefined, { afterMs: 39 })).toEqual(after(39, X))
    expect(is(votes, { genesisMs: 40 }, undefined, { afterMs: 38 })).toEqual(no('span'))
  })
  it('is agreed on by its digest: what is proposed all others judge alike, or wait for what they lack', () => {
    const votes = [says(a, yes), says(b, yes), says(c, [])], q = ask(votes), made = proposeClosing(q, T)!
    expect(made).toEqual({ answer: closingDigest(all, [hexToBytes(X)]), votes: ids(...votes).map(hexToBytes), span: all })
    expect(proposeClosing(ask([says(a, yes), says(b, yes), says(c, [])], { timeOf: () => undefined }), T)).toBeNull()
    expect(proposeClosing(ask(votes.slice(1)), T)).toBeNull()
    const judged = (proposal = made, held: readonly Vote[] = votes, more: Partial<ClosingQuestion> = {}) => judgeClosing(ask(held, more), proposal), waits = (missing: { readonly votes?: readonly string[]; readonly copies?: readonly string[] } = {}) => ({ verdict: 'wait', missing: { votes: [], copies: [], ...missing } })
    expect(judged()).toEqual({ verdict: 'valid' })
    for (const other of [{ answer: closingDigest(all, []) }, { span: { ...all, throughMs: T - 1 } }, { span: null }, { votes: made.votes.slice(1) }]) expect(judged({ ...made, ...other })).toEqual({ verdict: 'invalid' })
    expect(judged(made, votes, { segments: [seg, { ...seg, from: 50 }] })).toEqual({ verdict: 'invalid' })
    expect([0, null].map(finalThroughMs => judged({ ...made, span: { ...all, afterMs: 0 } }, votes, { finalThroughMs }))).toEqual([{ verdict: 'invalid' }, waits()])
    expect(judged(made, votes.slice(1))).toEqual(waits({ votes: [votes[0]!.id] }))
    expect(judged(made, votes, { timeOf: () => undefined })).toEqual(waits({ copies: [X] }))
    expect(judged(made, votes, { signersKnownThrough: T - 1 })).toEqual(waits())
    expect(judged({ ...made, span: { afterMs: 9, throughMs: T } }, votes, { finalThroughMs: 8 })).toEqual(waits())
    expect(judged(made, votes, { startedAt: 0, finalThroughMs: 0 })).toEqual({ verdict: 'invalid' })
  })
  it('goes past an entry that everybody holds and nobody has named, and whoever lacks it says the same', () => {
    // It may be much work, so nobody names it for a while past its date (`workMs`), and T lies in that while
    const big = hash('big'), holds = { timeOf: (id: string) => (id === X ? 40 : id === big ? 90 : undefined) }
    const votes = [says(a, yes), says(b, yes), says(c, yes), says(d, yes)], made = proposeClosing(ask(votes, holds), T)!
    expect(made.answer).toEqual(closingDigest(all, [hexToBytes(X)]))
    for (const more of [holds, {}]) expect([proposeClosing(ask(votes, more), T), judgeClosing(ask(votes, more), made)]).toEqual([made, { verdict: 'valid' }])
    // It is refused as late, under its new date it is another entry
    const again = hash('big, dated anew'), after = decideVotes({ ...ask(votes, holds), facts: [{ id: big, t: 90 }, { id: again, t: 120 }], floor: T, decidedElsewhere: new Set([X]) })
    expect([...after.decisions]).toEqual([[big, 'refused'], [again, 'undecided']])
    // One voter that named it early doesn't bring it in, and then those who lack it wait for it no more than the others
    const early = [says(a, [...yes, [big, 90]]), ...votes.slice(1)], with1 = proposeClosing(ask(early, holds), T)!
    expect([with1.answer, judgeClosing(ask(early), with1)]).toEqual([made.answer, { verdict: 'valid' }])
  })
  it('settles its time: votes about it decide nothing more, and the cut goes on from there', () => {
    const facts: HeldCopy[] = [], settled = { floor: T, decidedElsewhere: new Set([X]), facts }
    expect(decideVotes({ ...ask([a, b, c, d].map(by => says(by, by === a ? yes : [], 300))), ...settled }).finalThroughMs).toBe(300)
    expect(decideVotes({ ...ask([says(a, yes)]), ...settled }).finalThroughMs).toBe(T)
  })
})
