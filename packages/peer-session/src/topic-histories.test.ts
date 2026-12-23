import { describe, expect, it } from 'vitest'
import type { SignerSegment } from './log-anchors.js'
import { comesBefore, finalHistory, finalInPlace, inHistories, nextPlaceVote, placeWeight, type PlaceVotes, type TopicEntry } from './topic-histories.js'

const random = (seed: number) => () => { seed = (Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9) | 0; return ((seed ^ (seed >>> 13)) >>> 0) / 2 ** 32 }
const names = (n: number, p: string) => Array.from({ length: n }, (_, i) => p + i)
const segment = (n: number, liars: number): SignerSegment => ({ from: 0, signers: names(n, 's'), liars })
const POLICY = { quorum: 'majority', equivocators: null } as const
const next = (after: string, id: string) => `${after}>${id}`

interface Setting {
  readonly honest: number
  readonly liars: number
  readonly reckoned: number
  /** Votes are handed on before anybody goes to a next round. */
  readonly timely?: boolean
  readonly entries?: number
  /** Somebody closes at this time, with an entry that writes every topic. */
  readonly closeAt?: number
}

interface Vote { readonly signer: string; readonly topic: string; readonly after: string; readonly round: number; readonly entry: string | null }

/**
 * Entries over one to three of four topics reach the signers in any order, and votes arrive in any
 * order too. Liars vote for anything, and tell each something else unless votes are handed on. Then
 * every honest signer and some onlookers say what is final.
 */
function run(seed: number, o: Setting) {
  const rnd = random(seed), pick = <T>(of: readonly T[]): T => of[Math.floor(rnd() * of.length)]!
  const seg: SignerSegment = { from: 0, signers: [...names(o.honest, 'h'), ...names(o.liars, 'x')], liars: o.reckoned }
  const topics = ['A', 'B', 'C', 'D'], honest = names(o.honest, 'h'), liars = names(o.liars, 'x')
  const entries: TopicEntry[] = names(o.entries ?? 5, 'e').map(id => ({ id, atMs: Math.floor(rnd() * 6), writes: topics.filter(() => rnd() < 0.4).slice(0, 3) })).map(e => e.writes.length > 0 ? e : { ...e, writes: ['A'] })
  if (o.closeAt !== undefined) entries.push({ id: 'z', atMs: o.closeAt, writes: topics })
  const byId = new Map(entries.map(e => [e.id, e]))
  const seers = [...honest, 'onlooker 1', 'onlooker 2'], seen = new Map(seers.map(s => [s, new Map<string, Map<string, (string | null)[]>>()]))
  const held = new Map(honest.map(h => [h, new Set<string>()]))
  const take = (who: string, v: Vote): void => {
    const places = seen.get(who)!, key = `${v.topic}|${v.after}`
    let place = places.get(key)
    if (place === undefined) places.set(key, place = new Map())
    let votes = place.get(v.signer)
    if (votes === undefined) place.set(v.signer, votes = [])
    if (votes[v.round] === undefined) votes[v.round] = v.entry
  }
  const history = (who: string, topic: string) => finalHistory({ policy: POLICY, segment: seg, after: '', next, votes: after => seen.get(who)!.get(`${topic}|${after}`) })
  const post: { readonly to: string; readonly vote?: Vote; readonly entry?: string }[] = honest.flatMap(to => entries.map(e => ({ to, entry: e.id })))
  const lied = new Map<string, string | null>()
  const lies = (topic: string, after: string, round: number): void => {
    for (const x of liars) for (const to of seers) {
      const key = `${x}|${topic}|${after}|${round}`, own = pick([...entries.filter(e => e.writes.includes(topic)).map(e => e.id), null])
      if (o.timely && !lied.has(key)) lied.set(key, own)
      post.push({ to, vote: { signer: x, topic, after, round, entry: o.timely ? lied.get(key)! : own } })
    }
  }
  const opened = new Set<string>()
  let most = 0
  const act = (me: string, quiet: boolean): boolean => {
    let any = false
    for (const topic of topics) {
      const done = history(me, topic), places = seen.get(me)!, votes: PlaceVotes = places.get(`${topic}|${done.after}`) ?? new Map<string, never[]>()
      const last = byId.get(done.entries.at(-1) ?? '')
      const candidates = [...held.get(me)!].map(id => byId.get(id)!).filter(e => e.writes.includes(topic) && !done.entries.includes(e.id) && (last === undefined || comesBefore(last, e)))
      const vote = nextPlaceVote({ policy: POLICY, segment: seg, me, votes, candidates, entry: id => held.get(me)!.has(id) ? byId.get(id) : undefined, handedOn: quiet || !o.timely })
      if (vote === null || vote.round > 6) continue
      any = true
      most = Math.max(most, vote.round + 1)
      const v: Vote = { signer: me, topic, after: done.after, ...vote }
      take(me, v)
      for (const to of seers) if (to !== me) post.push({ to, vote: v })
      const key = `${topic}|${done.after}|${vote.round}`
      if (!opened.has(key)) { opened.add(key); lies(topic, done.after, vote.round) }
    }
    return any
  }
  for (let steps = 0; steps < 20_000; steps++) {
    // Handed on is only what everybody has voted
    if (post.length === 0) { if (!honest.map(h => act(h, false)).includes(true) && !honest.map(h => act(h, true)).includes(true)) break; continue }
    const at = Math.floor(rnd() * post.length), letter = post[at]!
    post[at] = post.at(-1)!
    post.pop()
    if (letter.entry !== undefined) held.get(letter.to)!.add(letter.entry)
    if (letter.vote !== undefined) take(letter.to, letter.vote)
    if (letter.to.startsWith('h') && rnd() < 0.5) act(letter.to, false)
  }
  const views = seers.map(who => Object.fromEntries(topics.map(t => [t, history(who, t).entries])))
  return { seg, topics, entries, byId, views, most }
}
const check = (o: Setting, runs: number) => {
  let split = 0, circles = 0, open = 0, unclosed = 0, places = 0, voided = 0, most = 0
  for (let seed = 1; seed <= runs; seed++) {
    const r = run(seed, o)
    most = Math.max(most, r.most)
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
  return { split, circles, open, unclosed, places, voided, most }
}

describe('the histories of topics', () => {
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1 }, { honest: 9, liars: 2, reckoned: 2 }, { honest: 3, liars: 0, reckoned: 0 }])('are the same for everybody, however late votes are: $honest honest, $liars lying', o => {
    const r = check(o, 250)
    expect(r).toMatchObject({ split: 0, circles: 0 })
    expect(r.places).toBeGreaterThan(250)
    expect(r.voided).toBeGreaterThan(25)
  })
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1, timely: true }, { honest: 9, liars: 2, reckoned: 2, timely: true }])('decide every entry in two rounds when votes are handed on: $honest honest, $liars lying', o => {
    expect(check(o, 250)).toMatchObject({ split: 0, circles: 0, open: 0, most: 2 })
  })
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1, closeAt: 3 }, { honest: 5, liars: 1, reckoned: 1, closeAt: 3, timely: true }])('close with an entry over all topics: whatever is dated before it is in or out, handed on: $timely', o => {
    const r = check(o, 250)
    expect(r).toMatchObject({ split: 0, circles: 0, unclosed: 0, ...o.timely ? { open: 0 } : {} })
    expect(r.voided).toBeGreaterThan(25)
  })
  it('split when more lie than are reckoned with', () => {
    expect(check({ honest: 4, liars: 2, reckoned: 0 }, 250).split).toBeGreaterThan(0)
  })

  it('need more than half of the signers and three times the liars', () => {
    expect([[4, 1], [6, 1], [20, 2], [100, 10]].map(([n, l]) => placeWeight(POLICY, segment(n!, l!)))).toEqual([4, 5, 14, 66])
    // The honest alone are enough exactly where there are more than five times as many signers as liars
    for (let l = 0; l < 20; l++) for (let n = 3 * l + 1; n < 150; n++) expect(placeWeight(POLICY, segment(n, l)) <= n - l).toBe(n > 5 * l)
  })
  it('take the entry that may be final already, and else the first with enough up to its date', () => {
    const seg = segment(6, 1), early: TopicEntry = { id: 'q', atMs: 1, writes: ['A'] }, late: TopicEntry = { id: 'p', atMs: 2, writes: ['A'] }
    const vote = (first: readonly (string | null)[]) => {
      const votes = new Map(first.map((v, i) => ['s' + i, [v]]))
      return { final: finalInPlace(POLICY, seg, votes), next: nextPlaceVote({ policy: POLICY, segment: seg, me: 's0', votes, candidates: [], entry: id => id === 'q' ? early : late, handedOn: true }) }
    }
    expect(vote(['p', 'p', 'p', 'p', 'p', 'q'])).toEqual({ final: 'p', next: null })
    expect(vote(['p', 'p', 'p', 'p', 'q', 'q'])).toEqual({ final: null, next: { round: 1, entry: 'p' } })
    expect(vote(['p', 'p', 'q', 'q', null, null])).toEqual({ final: null, next: { round: 1, entry: 'p' } })
    expect(vote(['p', 'p', 'q', 'q', 'q', null])).toEqual({ final: null, next: { round: 1, entry: 'q' } })
    expect(vote(['p', 'p', 'p', 'p', 'q', null])).toEqual({ final: null, next: { round: 1, entry: 'p' } })
    expect(vote(['p', 'p', 'q', 'q'])).toEqual({ final: null, next: null })
  })
  it('leave an entry without effect that is in one topic and out in another, and hold up nobody', () => {
    const e = (id: string, atMs: number, ...writes: string[]): TopicEntry => ({ id, atMs, writes })
    // Each came first in one of two topics, and they write both
    const one = e('one', 2, 'A', 'B'), two = e('two', 1, 'A', 'B'), h = { A: [one], B: [two, one] } as Record<string, TopicEntry[]>
    expect([one, two].map(x => inHistories(x, t => h[t]!))).toEqual(['in', 'out'])
    expect(inHistories(e('three', 3, 'A', 'B'), t => h[t]!)).toBe('open')
  })
})
