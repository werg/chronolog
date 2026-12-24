import { describe, expect, it } from 'vitest'
import type { SignerSegment } from './log-anchors.js'
import { comesBefore, comesNext, finalByVotes, inHistories, placeSettled, placeVote, placeWeight, type TopicEntry } from './topic-histories.js'

const random = (seed: number) => () => { seed = (Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9) | 0; return ((seed ^ (seed >>> 13)) >>> 0) / 2 ** 32 }
const names = (n: number, p: string) => Array.from({ length: n }, (_, i) => p + i)
const segment = (n: number, liars: number): SignerSegment<string> => ({ from: 0, signers: names(n, 's'), liars })
const POLICY = { quorum: 'majority', equivocators: null } as const
const next = (after: string, id: string) => `${after}>${id}`
/** The votes of those who named something. */
const given = (votes: Iterable<readonly [string, string | null]>) => new Map([...votes].flatMap(([s, id]) => id === null ? [] : [[s, id] as const]))

interface Setting {
  readonly honest: number
  readonly liars: number
  readonly reckoned: number
  readonly entries?: number
  /** Somebody closes at this time, with an entry that writes every topic. */
  readonly closeAt?: number
  /** Every entry writes the same two topics. */
  readonly pairs?: boolean
  /** What liars vote for: any entry at all, only what cannot come next if there is such a one, or always none. */
  readonly lie?: 'passed' | 'none'
  /** Some entries change who may write, and the signers' clocks differ and reach the dates one by one. */
  readonly changes?: boolean
}

interface Vote { readonly signer: string; readonly topic: string; readonly after: string; readonly entry: string | null }
interface Letter { readonly to: string; readonly vote?: Vote; readonly entry?: string; readonly settled?: { readonly place: string; readonly entry: string } }

/**
 * Entries over one to three of four topics, votes and settled places reach the signers in any order.
 * Liars vote ahead or at the very end, for anything, and tell each something else. At any time after
 * enough have voted, a place may be settled, and a liar chooses by which votes. Then every honest signer and two onlookers say what is final.
 */
function run(seed: number, o: Setting) {
  const rnd = random(seed), pick = <T>(of: readonly T[]): T => of[Math.floor(rnd() * of.length)]!
  const seg: SignerSegment<string> = { from: 0, signers: [...names(o.honest, 'h'), ...names(o.liars, 'x')], liars: o.reckoned }
  const topics = ['A', 'B', 'C', 'D'], honest = names(o.honest, 'h'), liars = names(o.liars, 'x')
  const entries: TopicEntry[] = names(5, 'e').map(id => ({ id, atMs: Math.floor(rnd() * 6), writes: topics.filter(() => rnd() < 0.4).slice(0, 3) })).map(e => o.pairs ? { ...e, writes: ['A', 'B'] } : e.writes.length > 0 ? e : { ...e, writes: ['A'] })
  if (o.changes) entries.forEach((e, i) => { const keys = Math.floor(rnd() * 3); if (keys > 0) entries[i] = { ...e, changes: { [e.writes[0]!]: keys as 1 | 2 } } })
  if (o.closeAt !== undefined) entries.push({ id: 'z', atMs: o.closeAt, writes: topics })
  let time = o.changes ? 0 : 10
  const fast = new Map(honest.map(h => [h, o.changes && rnd() < 0.5 ? 1 : 0])), clock = (h: string) => ({ nowMs: time + fast.get(h)!, aheadMs: 2 })
  const byId = new Map(entries.map(e => [e.id, e])), lastOf = (after: string) => byId.get(after.split('>').at(-1)!) ?? null
  const seers = [...honest, 'onlooker 1', 'onlooker 2'], held = new Map(honest.map(h => [h, new Set<string>()]))
  const seen = new Map(seers.map(s => [s, { votes: new Map<string, Map<string, string | null>>(), settled: new Map<string, string>() }]))
  const post: Letter[] = honest.flatMap(to => entries.map(e => ({ to, entry: e.id }))), late: Letter[] = []
  // What the honest voted for in each place, and what was settled
  const cast = new Map<string, Map<string, string | null>>(), settled = new Set<string>()
  const take = (l: Letter): void => {
    if (l.entry !== undefined) held.get(l.to)!.add(l.entry)
    const mine = seen.get(l.to)!
    if (l.settled !== undefined) mine.settled.set(l.settled.place, l.settled.entry)
    if (l.vote === undefined) return
    const place = `${l.vote.topic}|${l.vote.after}`, votes = mine.votes.get(place) ?? new Map<string, string | null>()
    if (!votes.has(l.vote.signer)) votes.set(l.vote.signer, l.vote.entry)
    mine.votes.set(place, votes)
  }
  // What is final stays so, so each goes on from where it was
  const done = new Map<string, { readonly entries: readonly string[]; readonly after: string }>()
  const history = (who: string, topic: string) => {
    const so = done.get(`${who}|${topic}`) ?? { entries: [], after: '' }, mine = seen.get(who)!
    const more = { entries: [] as string[], after: so.after }, final = () => mine.settled.get(`${topic}|${more.after}`) ?? finalByVotes(POLICY, seg, given(mine.votes.get(`${topic}|${more.after}`) ?? []))
    for (let id = final(); id !== null; id = final()) { more.entries.push(id); more.after = next(more.after, id) }
    const now = more.entries.length === 0 ? so : { entries: [...so.entries, ...more.entries], after: more.after }
    done.set(`${who}|${topic}`, now)
    // An honest signer hands on what made a place final: a liar may have shown its vote to some only
    if (who.startsWith('h')) more.entries.reduce((after, id) => { for (const to of seers) if (to !== who) post.push({ to, settled: { place: `${topic}|${after}`, entry: id } }); return next(after, id) }, so.after)
    return now
  }
  const lie = (topic: string, after: string): string | null => {
    const never = entries.filter(e => !comesNext(e, topic, lastOf(after))).map(e => e.id)
    return o.lie === 'none' ? null : o.lie === 'passed' && never.length > 0 ? pick(never) : pick([...entries.map(e => e.id), null])
  }
  const opened = new Set<string>()
  const open = (topic: string, after: string): void => {
    if (opened.has(`${topic}|${after}`)) return
    opened.add(`${topic}|${after}`)
    for (const x of liars) {
      const when = rnd()
      for (const to of seers) { const l = { to, vote: { signer: x, topic, after, entry: lie(topic, after) } }; if (when < 0.4) take(l); else (when < 0.7 ? post : late).push(l) }
    }
  }
  for (const t of topics) if (rnd() < 0.7) open(t, '')
  const settle = (place: string): boolean => {
    const votes = cast.get(place)!, [topic, after] = place.split('|') as [string, string]
    if (settled.has(place) || votes.size + liars.length < seg.signers.length - o.reckoned) return false
    // A liar shows whichever votes suit it, its own for anything
    for (let tries = 0; tries < 200; tries++) {
      const all = [...[...votes].map(v => ({ v, by: rnd() })), ...liars.map(x => ({ v: [x, lie(topic, after)] as const, by: rnd() }))].sort((a, b) => a.by - b.by)
      const entry = placeSettled({ policy: POLICY, segment: seg, topic, last: lastOf(after), entryOf: id => byId.get(id), mayComeNext: () => ({ waitMs: 0 }), clock: clock(pick(honest)), votes: given(all.slice(0, seg.signers.length - o.reckoned).map(a => a.v)) })
      if (typeof entry !== 'string') continue
      settled.add(place)
      for (const to of seers) post.push({ to, settled: { place, entry } })
      return true
    }
    return false
  }
  const act = (me: string): boolean => {
    let any = false
    for (const topic of topics) {
      const { entries: past, after } = history(me, topic), place = `${topic}|${after}`, votes = cast.get(place) ?? new Map<string, string | null>()
      const mine = placeVote({ topic, last: lastOf(after), held: [...held.get(me)!].filter(id => !past.includes(id)).map(id => byId.get(id)!), mayComeNext: () => ({ waitMs: 0 }), clock: clock(me), sinceMs: () => 0, unknownMs: 0 }).entry
      if (votes.has(me) || mine === null) continue
      any = true
      cast.set(place, votes.set(me, mine.id))
      open(topic, after)
      for (const to of seers) { const l = { to, vote: { signer: me, topic, after, entry: mine.id } }; if (to === me) take(l); else post.push(l) }
      if (rnd() < 0.3) settle(place)
    }
    return any
  }
  for (;;) {
    if (post.length === 0) {
      if (honest.map(act).includes(true)) continue
      // Nothing moves any more: what is still open gets settled, and at last the liars' late votes come
      const stuck = honest.flatMap(h => topics.map(t => `${t}|${history(h, t).after}`)).filter(p => cast.has(p))
      if (stuck.map(settle).includes(true)) continue
      if (time < 10) { time++; continue }
      if (late.length === 0) break
      post.push(...late.splice(0))
      continue
    }
    const at = Math.floor(rnd() * post.length), letter = post[at]!
    post[at] = post.at(-1)!
    post.pop()
    take(letter)
    if (letter.to.startsWith('h') && rnd() < 0.5) act(letter.to)
  }
  const views = seers.map(who => Object.fromEntries(topics.map(t => [t, history(who, t).entries])))
  return { topics, entries, byId, views, settled: settled.size }
}
const check = async (o: Setting, runs: number) => {
  let split = 0, circles = 0, open = 0, unclosed = 0, places = 0, voided = 0, settled = 0
  for (let seed = 1; seed <= runs; seed++) {
    // Lets the test runner speak in between
    if (seed % 20 === 0) await new Promise(resolve => setImmediate(resolve))
    const r = run(seed, o)
    settled += r.settled
    for (const t of r.topics) {
      const long = r.views.map(v => v[t]!).reduce((a, b) => b.length > a.length ? b : a)
      places += long.length
      // One history, of which each has seen a beginning, in the order of the dates
      if (r.views.some(v => v[t]!.some((id, i) => id !== long[i]))) split++
      if (long.some((id, i) => i > 0 && !comesBefore(r.byId.get(long[i - 1]!)!, r.byId.get(id)!))) split++
    }
    const at = (v: Record<string, readonly string[]>) => (t: string) => v[t]!.map(id => r.byId.get(id)!)
    for (const e of r.entries) {
      const says = new Set(r.views.map(v => inHistories(e, at(v))))
      if (says.has('in') && says.has('out')) circles++
      if (says.has('open')) open++
      // Whoever sees the closing final knows of every earlier entry whether it is in
      const close = r.byId.get('z')
      if (close !== undefined && comesBefore(e, close) && r.views.some(v => inHistories(close, at(v)) === 'in' && inHistories(e, at(v)) === 'open')) unclosed++
      if (says.has('out')) voided++
    }
  }
  return { split, circles, open, unclosed, places, voided, settled }
}

describe('the histories of topics', () => {
  it.each<Setting>([
    { honest: 5, liars: 1, reckoned: 1 }, { honest: 5, liars: 1, reckoned: 1, closeAt: 3, pairs: true, lie: 'passed' }, { honest: 5, liars: 1, reckoned: 1, closeAt: 3, lie: 'none' },
    // Too few there for one exchange without the liars' help
    { honest: 3, liars: 1, reckoned: 1, closeAt: 3 }, { honest: 5, liars: 2, reckoned: 2, pairs: true, closeAt: 3 },
    { honest: 9, liars: 2, reckoned: 2, closeAt: 4 }, { honest: 5, liars: 1, reckoned: 1, closeAt: 4, changes: true }, { honest: 3, liars: 1, reckoned: 1, pairs: true, changes: true }, { honest: 3, liars: 0, reckoned: 0 },
  ])('decide every entry, the same for everybody and in one order: %o', async o => {
    const r = await check(o, 400)
    expect(r).toMatchObject({ split: 0, circles: 0, unclosed: 0, open: 0 })
    // Both kinds of finality and both results come about, or the runs show nothing
    expect(r.places).toBeGreaterThan(o.honest + o.liars > 5 * o.reckoned ? r.settled : 20)
    expect(r.settled).toBeGreaterThan(20)
    expect(r.voided).toBeGreaterThan(20)
  })
  it('split when more lie than are reckoned with', async () => {
    expect((await check({ honest: 4, liars: 2, reckoned: 0 }, 250)).split).toBeGreaterThan(0)
  })

  it('need more than half of the signers and three times the liars', () => {
    expect([[4, 1], [6, 1], [20, 2], [100, 10]].map(([n, l]) => placeWeight(POLICY, segment(n!, l!)))).toEqual([4, 5, 14, 66])
    // The honest alone are enough exactly where there are more than five times as many signers as liars
    for (let l = 0; l < 20; l++) for (let n = 3 * l + 1; n < 150; n++) expect(placeWeight(POLICY, segment(n, l)) <= n - l).toBe(n > 5 * l)
  })
  it('leave a settlement no choice: what may be final, else the earliest named', () => {
    const at = (id: string, atMs: number, ...writes: string[]): TopicEntry => ({ id, atMs, writes })
    const all = new Map([at('q', 1, 'A'), at('p', 2, 'A'), at('b', 0, 'B')].map(e => [e.id, e]))
    let may: Record<string, false | null> = {}
    const mayComeNext = (e: TopicEntry) => e.id in may ? may[e.id]! : { waitMs: 0 }
    const of = (votes: readonly (string | null)[], last: TopicEntry | null = null, weights?: readonly number[]) =>
      placeSettled({ policy: POLICY, segment: { ...segment(6, 1), ...weights === undefined ? {} : { weights } }, topic: 'A', last, entryOf: id => all.get(id), mayComeNext, clock: { nowMs: 9, aheadMs: 0 }, votes: given(votes.map((v, i) => ['s' + i, v])) })
    expect([of(['p', 'p', 'p', 'q', 'q']), of(['p', 'p', 'q', 'q', 'b']), of(['p', 'p', 'b', 'b', 'q'])]).toEqual(['p', 'q', 'q'])
    // Four of six leave out more than may lie, and all six may be named
    expect([of(['p', 'p', 'p', 'p']), of(['p', 'p', 'p', 'p', null]), of(['p', 'p', 'p', 'p', 'p', 'q']), of(['p', 'p', 'p', 'q', 'q', 'q'])]).toEqual([null, null, 'p', 'q'])
    // What was passed or writes another topic never, and none by votes that name an entry nobody shows
    expect([of(['q', 'q', 'p', 'b', 'b'], at('z', 1, 'A')), of(['b', 'b', 'q', 'q', 'q'], at('z', 1, 'A')), of(['p', 'p', 'q', 'q', 'unknown'])]).toEqual(['p', 'q', { missing: 'unknown' }])
    // With weights: s0 has three of eight, and one may lie
    expect([of(['p', 'p', 'q', 'q', 'q'], null, [3, 1, 1, 1, 1, 1]), of(['p', 'q', 'q', 'q', 'q'], null, [3, 1, 1, 1, 1, 1])]).toEqual(['p', 'q'])
    // One whose author may not write there counts as none named, and nobody can say while that is unknown for one named
    may = { q: false }
    expect(of(['p', 'p', 'q', 'q', 'b'])).toBe('p')
    may = { q: null }
    expect([of(['p', 'p', 'q', 'q', 'b']), of(['p', 'p', 'b', 'b', 'b'])]).toEqual([{ unjudged: 'q' }, 'b'])
    // Once more than half name another, it doesn't matter, in whatever order they stand
    expect([of(['q', 'q', 'p', 'p', 'p']), of(['p', 'p', 'p', 'unknown', 'q'])]).toEqual(['p', 'p'])
  })
  it('are cast for the earliest entry, once the wait for it is over, and past one that nobody can judge', () => {
    const at = (id: string, atMs: number): TopicEntry => ({ id, atMs, writes: ['A'] }), held = [at('later', 9), at('own', 5), at('strange', 1)]
    const vote = (nowMs: number, may: Record<string, { waitMs: number } | false | null>) => {
      const { entry, againMs } = placeVote({ topic: 'A', last: null, held, mayComeNext: e => may[e.id]!, clock: { nowMs, aheadMs: 0 }, sinceMs: () => 100, unknownMs: 50 })
      return [entry?.id ?? null, againMs]
    }
    const none = { waitMs: 0 }
    expect(vote(100, { later: none, own: none, strange: none })).toEqual(['strange', null])
    expect(vote(100, { later: none, own: none, strange: false })).toEqual(['own', null])
    // It names no later one while it waits, though nothing keeps it from that one
    expect(vote(100, { later: none, own: { waitMs: 125 }, strange: false })).toEqual([null, 130])
    expect(vote(130, { later: none, own: { waitMs: 125 }, strange: false })).toEqual(['own', null])
    expect(vote(149, { later: none, own: none, strange: null })).toEqual([null, 150])
    expect(vote(150, { later: none, own: none, strange: null })).toEqual(['own', null])
    expect(vote(100, { later: false, own: false, strange: false })).toEqual([null, null])
  })
  it('are cast for small entries as if one that may be much work were not there, until its time is over', () => {
    const START = 1_000, waitMs = 100, workMs = 20_000
    const at = (id: string, atMs: number): TopicEntry => ({ id, atMs, writes: ['A'] }), big = at('big', START)
    const named = (held: readonly TopicEntry[], nowMs: number, last: TopicEntry | null = null) => {
      const { entry, againMs } = placeVote({ topic: 'A', last, held, mayComeNext: e => ({ waitMs, ...e.id === 'big' ? { workMs } : {} }), clock: { nowMs, aheadMs: 0 }, sinceMs: () => START, unknownMs: 50 })
      return [entry?.id ?? null, againMs]
    }
    const small = Array.from({ length: 30 }, (_, i) => at(`small${i}`, START + 1 + i * 500))
    small.forEach((e, i) => {
      // Once a small one is in, the big one is out by its date, and its sender dates it anew
      for (const held of [[at('big', e.atMs - 1), e], [e]]) {
        const last = small[i - 1] ?? null
        expect(named(held, e.atMs + waitMs - 1, last), e.id).toEqual([null, e.atMs + waitMs])
        expect(named(held, e.atMs + waitMs, last), e.id).toEqual([e.id, null])
      }
    })
    // Alone it has its turn after that, and the usual wait still holds
    expect(named([big], START)).toEqual([null, START + workMs])
    expect(named([big], START + workMs)).toEqual([null, START + workMs + waitMs])
    expect(named([big], START + workMs + waitMs)).toEqual(['big', null])
    // From then on it is the earliest again
    expect(named([big, at('late', START + workMs)], START + workMs + waitMs)).toEqual(['big', null])
  })
  it('are cast in time however many entries somebody sends, each dated before the last one', () => {
    const START = 1_000_000, unknownMs = 2_000, waitMs = 1_100
    const namedAfter = (kinds: (n: number) => readonly ('judged' | 'unknown')[], change?: 1 | 2): number | null => {
      const held: TopicEntry[] = [{ id: 'honest', atMs: START, writes: ['A'] }], since = new Map([['honest', START]]), unknown = new Set<string>()
      for (let nowMs = START, n = 0; nowMs < START + 60_000; nowMs += 100) {
        if (nowMs > START && (nowMs - START) % 1_000 === 0) {
          for (const kind of kinds(n++)) {
            const id = `${kind}${n}`
            held.push({ id, atMs: START - n, writes: ['A'], ...change === undefined ? {} : { changes: { A: change } } })
            since.set(id, nowMs)
            if (kind === 'unknown') unknown.add(id)
          }
        }
        const { entry } = placeVote({ topic: 'A', last: null, held, mayComeNext: e => unknown.has(e.id) ? null : { waitMs }, clock: { nowMs, aheadMs: 5_000 }, sinceMs: id => since.get(id)!, unknownMs })
        // Somebody who may write there may come first. What counts is that the place goes on
        if (entry !== null) return nowMs - START
      }
      return null
    }
    for (const change of [undefined, 2] as const) {
      const after = [() => ['judged'], () => ['unknown'], (n: number) => [n % 2 === 0 ? 'unknown' : 'judged'], () => ['judged', 'unknown'], () => ['unknown', 'judged']]
        .map(kinds => namedAfter(kinds as (n: number) => ('judged' | 'unknown')[], change))
      expect(after).not.toContain(null)
      expect(Math.max(...after as number[])).toBeLessThanOrEqual(Math.max(waitMs, unknownMs))
    }
  })
  it('go on when two devices with one key wrote at the same moment', () => {
    // Both name the same entry of theirs as the one before, with the same number. The program lets one count
    const one: TopicEntry = { id: 'one', atMs: 100, writes: ['A'] }, two: TopicEntry = { id: 'two', atMs: 100, writes: ['A'] }, next: TopicEntry = { id: 'next', atMs: 101, writes: ['A'] }
    const name = (last: TopicEntry | null, refused: boolean) => placeVote({ topic: 'A', last, held: [two, next, one], mayComeNext: e => refused && e === two ? false : { waitMs: 0 }, clock: { nowMs: 1_000, aheadMs: 5_000 }, sinceMs: () => 100, unknownMs: 2_000 }).entry?.id
    expect(name(null, true)).toBe('one')
    // It is passed over, or takes a place and changes nothing there
    expect(name(one, true)).toBe('next')
    expect([name(one, false), name(two, false)]).toEqual(['two', 'next'])
  })
  it('take a change of who may write first, but none that is dated too far ahead', () => {
    const at = (id: string, atMs: number, keys?: 1 | 2): TopicEntry => ({ id, atMs, writes: ['A', 'B'], ...keys === undefined ? {} : { changes: { A: keys } } })
    const clock = { nowMs: 100, aheadMs: 5 }, pay = at('pay', 90), one = at('one', 105, 1), two = at('two', 110, 2), far = [at('far1', 106, 1), at('far2', 111, 2), at('soon', 101)]
    const mayComeNext = () => ({ waitMs: 0 })
    const vote = (topic: string, last: TopicEntry | null, ...held: TopicEntry[]) => placeVote({ topic, last, held, mayComeNext, clock, sinceMs: () => 0, unknownMs: 0 }).entry?.id ?? null
    expect([vote('A', null, pay, one, two), vote('A', null, pay, one), vote('A', null, pay, ...far), vote('A', null, ...far)]).toEqual(['two', 'one', 'pay', null])
    // In the other topic it changes nobody, so it has to wait for its date there
    expect(vote('B', null, pay, one, two)).toBe('pay')
    // Right after a change that was dated ahead, and no later
    expect([vote('A', two, at('next', 111)), vote('A', two, at('later', 112))]).toEqual(['next', null])
    // Without a vote so far it looks again as soon as the first of them is in time
    expect(placeVote({ topic: 'A', last: null, held: far, mayComeNext, clock, sinceMs: () => 0, unknownMs: 0 })).toEqual({ entry: null, againMs: 101 })
    // One liar names a change in a year. It counts for nothing, unless enough named it
    const all = new Map([pay, one, ...far].map(e => [e.id, e]))
    const proposal = (...votes: string[]) => placeSettled({ policy: POLICY, segment: segment(6, 1), topic: 'A', last: null, entryOf: id => all.get(id), mayComeNext, clock, votes: new Map(votes.map((v, i) => ['s' + i, v])) })
    expect([proposal('pay', 'pay', 'soon', 'soon', 'far2'), proposal('pay', 'pay', 'one', 'soon', 'far2'), proposal('far2', 'far2', 'far2', 'pay', 'pay')]).toEqual(['pay', 'one', 'far2'])
  })
  describe('where a thing is sold, whole or in parts', () => {
    const e = (id: string, atMs: number): TopicEntry => ({ id, atMs, writes: ['row'] }), may = { waitMs: 0 }
    const seg = segment(4, 1), byId = (all: readonly TopicEntry[]) => (id: string) => all.find(x => x.id === id)
    /** What a voter names of `held`, which came at the given times. */
    const naming = (nowMs: number, held: readonly (readonly [TopicEntry, number])[], over: Partial<Parameters<typeof placeVote>[0]>) => {
      const { entry, againMs } = placeVote({ topic: 'row', last: null, held: held.map(h => h[0]), mayComeNext: () => may, clock: { nowMs, aheadMs: 5_000 }, sinceMs: id => held.find(h => h[0].id === id)![1], unknownMs: 0, ...over })
      return [entry?.id ?? null, againMs]
    }

    it('are cast at once, also beside one that nobody can judge', () => {
      const buy = e('buy', 100), odd = e('odd', 50)
      expect(naming(100, [[buy, 100], [odd, 60]], { mayComeNext: x => x === odd ? null : may })).toEqual(['buy', null])
    })

    it('are cast for the watched buyer, whose payment this voter named and that is not decided yet', () => {
      const buyer = e('buyer', 100), rival = e('rival', 150)
      const seen = { deciding: (x: TopicEntry) => x === buyer, decidingMs: 300, mayComeNext: (x: TopicEntry) => x === buyer ? null : may }
      expect(naming(160, [[buyer, 110], [rival, 160]], seen)).toEqual([null, 410])
      // Decided in between: it is named, and the rival comes after it
      expect(naming(300, [[buyer, 110], [rival, 160]], { ...seen, mayComeNext: () => may })).toEqual(['buyer', null])
      expect(naming(410, [[buyer, 110], [rival, 160]], seen)).toEqual(['rival', null])
    })

    it('wait once for however many of those come one after another, each dated earlier', () => {
      const real = e('real', 1_000), stream = Array.from({ length: 20 }, (_, i) => [e(`s${i}`, 999 - i), 1_050 + 50 * i] as const)
      const held = (nowMs: number) => [[real, 1_000] as const, ...stream.filter(s => s[1] <= nowMs)]
      const over = { deciding: (x: TopicEntry) => x !== real, decidingMs: 300, mayComeNext: (x: TopicEntry) => x === real ? may : null }
      const at = Array.from({ length: 200 }, (_, i) => 1_000 + 10 * i).find(ms => ms > 1_050 && naming(ms, held(ms), over)[0] === 'real')
      expect(at).toBe(1_300)
    })

    it('go to whoever wants it alone, once somebody who wanted it with others came to nothing, but a change goes before', () => {
      const several = Array.from({ length: 5 }, (_, i) => e(`many${i}`, 100 + i)), alone = e('alone', 200), change: TopicEntry = { ...e('change', 300), changes: { row: 1 } }
      const held = [...several, alone].map(x => [x, x.atMs] as const), first = { mayComeNext: (x: TopicEntry) => x === alone ? { waitMs: 0, first: true as const } : may }
      expect(naming(200, held, {})).toEqual(['many0', null])
      expect(naming(200, held, first)).toEqual(['alone', null])
      expect(naming(200, [...held, [change, 200]], first)).toEqual(['change', null])
      // A proposal goes by the same order, unless more than half have named another one
      const propose = (...votes: string[]) => placeSettled({ policy: POLICY, segment: seg, topic: 'row', last: null, votes: new Map(votes.map((v, i) => [`s${i}`, v])), entryOf: byId([...several, alone]), clock: { nowMs: 200, aheadMs: 5_000 }, ...first })
      expect(propose('many0', 'alone', 'many1')).toBe('alone')
      expect(propose('many0', 'alone', 'many0')).toBe('many0')
    })

    it('are cast for nothing that this voter knows to be pointless, and it still takes a proposal of it', () => {
      const gone = e('gone', 100), other = e('other', 200), pointless = (x: TopicEntry) => x === gone
      expect(naming(200, [[gone, 100]], { pointless })).toEqual([null, null])
      expect(naming(200, [[gone, 100], [other, 200]], { pointless })).toEqual(['other', null])
      const propose = (...votes: string[]) => placeSettled({ policy: POLICY, segment: seg, topic: 'row', last: null, votes: new Map(votes.map((v, i) => [`s${i}`, v])), entryOf: byId([gone, other]), clock: { nowMs: 200, aheadMs: 5_000 }, mayComeNext: () => may })
      expect(propose('gone', 'gone', 'other')).toBe('gone')
      expect(propose('gone', 'other', 'nothing')).toEqual({ missing: 'nothing' })
    })

    it('leave a topic out of a closing while a payment for it is being decided, and never for one that nobody can judge', () => {
      const pay = e('pay', 100), late = e('late', 201), closing: TopicEntry = { ...e('closing', 200), closes: true }, held = [[pay, 110], [closing, 200]] as const
      const over = (being: boolean) => ({ deciding: (x: TopicEntry) => being && x === pay, decidingMs: 300, unknownMs: 300, mayComeNext: (x: TopicEntry) => x === pay ? null : may })
      expect(naming(200, held, over(true))).toEqual([null, null])
      expect(naming(1_000_000, held, over(true))).toEqual([null, null])
      expect(naming(410, held, over(false))).toEqual(['closing', null])
      expect(naming(1_000_000, held, {})).toEqual(['pay', null])
      // One dated after the closing keeps nothing out
      expect(naming(500, [[closing, 200], [late, 210]], { deciding: x => x === late, mayComeNext: x => x === late ? null : may })).toEqual(['closing', null])
    })
  })

  it('leave an entry without effect that is in one topic and out in another, and hold up nobody', () => {
    const e = (id: string, atMs: number, ...writes: string[]): TopicEntry => ({ id, atMs, writes })
    // Each came first in one of two topics, and they write both
    const one = e('one', 2, 'A', 'B'), two = e('two', 1, 'A', 'B'), h = { A: [one], B: [two, one] } as Record<string, TopicEntry[]>
    expect([one, two].map(x => inHistories(x, t => h[t]!))).toEqual(['in', 'out'])
    expect(inHistories(e('three', 3, 'A', 'B'), t => h[t]!)).toBe('open')
  })
})
