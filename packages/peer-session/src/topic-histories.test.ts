import { describe, expect, it } from 'vitest'
import type { SignerSegment } from './log-anchors.js'
import { comesBefore, finalHistory, inHistories, nextPlaceVote, placeWeight, type PlaceVotes, type TopicEntry } from './topic-histories.js'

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
  /** Every entry writes the same two topics. */
  readonly pairs?: boolean
  /** What liars vote for: any entry at all, only what cannot come next if there is such a one, or always none. */
  readonly lie?: 'passed' | 'none'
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
  const entries: TopicEntry[] = names(o.entries ?? 5, 'e').map(id => ({ id, atMs: Math.floor(rnd() * 6), writes: topics.filter(() => rnd() < 0.4).slice(0, 3) })).map(e => o.pairs ? { ...e, writes: ['A', 'B'] } : e.writes.length > 0 ? e : { ...e, writes: ['A'] })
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
  // What is final stays so, so each goes on from where it was
  const done = new Map<string, { readonly entries: readonly string[]; readonly after: string }>()
  const history = (who: string, topic: string) => {
    const so = done.get(`${who}|${topic}`) ?? { entries: [], after: '' }
    const more = finalHistory({ policy: POLICY, segment: seg, after: so.after, next, votes: after => seen.get(who)!.get(`${topic}|${after}`) })
    const now = more.entries.length === 0 ? so : { entries: [...so.entries, ...more.entries], after: more.after }
    done.set(`${who}|${topic}`, now)
    return now
  }
  const post: { readonly to: string; readonly vote?: Vote; readonly entry?: string }[] = honest.flatMap(to => entries.map(e => ({ to, entry: e.id })))
  const lied = new Map<string, string | null>()
  // Liars may vote ahead of everybody, for several rounds at once and for anything at all, or hold their votes back to the end
  const late: { readonly to: string; readonly vote: Vote }[] = []
  const lies = (topic: string, after: string): void => {
    const last = byId.get(after.split('>').at(-1)!), never = entries.filter(e => !e.writes.includes(topic) || (last !== undefined && !comesBefore(last, e))).map(e => e.id)
    for (const x of liars) {
      const when = rnd()
      for (let round = 0; round < 4; round++) for (const to of seers) {
        const key = `${x}|${topic}|${after}|${round}`, own = o.lie === 'none' ? null : o.lie === 'passed' && never.length > 0 ? pick(never) : pick([...entries.map(e => e.id), null])
        if (o.timely && !lied.has(key)) lied.set(key, own)
        const vote = { signer: x, topic, after, round, entry: o.timely ? lied.get(key)! : own }
        if (when < 0.5) take(to, vote)
        else if (when < 0.8 || o.timely) post.push({ to, vote })
        else late.push({ to, vote })
      }
    }
  }
  const opened = new Set<string>()
  for (const t of topics) if (rnd() < 0.7) { opened.add(`${t}|`); lies(t, '') }
  let most = 0
  const act = (me: string, quiet: boolean): boolean => {
    let any = false
    for (const topic of topics) {
      const done = history(me, topic), places = seen.get(me)!, votes: PlaceVotes = places.get(`${topic}|${done.after}`) ?? new Map<string, never[]>()
      const last = byId.get(done.entries.at(-1) ?? '')
      const mine = new Map([...held.get(me)!].filter(id => !done.entries.includes(id)).map(id => [id, byId.get(id)!]))
      const vote = nextPlaceVote({ policy: POLICY, segment: seg, me, topic, votes, last: last ?? null, held: mine, handedOn: quiet || !o.timely })
      if (vote === null || vote.round > 6) continue
      any = true
      most = Math.max(most, vote.round + 1)
      const v: Vote = { signer: me, topic, after: done.after, ...vote }
      take(me, v)
      for (const to of seers) if (to !== me) post.push({ to, vote: v })
      const key = `${topic}|${done.after}`
      if (!opened.has(key)) { opened.add(key); lies(topic, done.after) }
    }
    return any
  }
  for (let steps = 0; steps < 20_000; steps++) {
    // Handed on is only what everybody has voted
    if (post.length === 0) { if (!honest.map(h => act(h, false)).includes(true) && !honest.map(h => act(h, true)).includes(true)) { if (late.length === 0) break; post.push(...late.splice(0)) } continue }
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
const check = async (o: Setting, runs: number) => {
  let split = 0, circles = 0, open = 0, unclosed = 0, places = 0, voided = 0, most = 0
  for (let seed = 1; seed <= runs; seed++) {
    // Lets the test runner speak in between
    if (seed % 20 === 0) await new Promise(resolve => setImmediate(resolve))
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
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1 }, { honest: 9, liars: 2, reckoned: 2 }, { honest: 3, liars: 0, reckoned: 0 }])('are the same for everybody, however late votes are: $honest honest, $liars lying', async o => {
    const r = await check(o, 250)
    expect(r).toMatchObject({ split: 0, circles: 0 })
    expect(r.places).toBeGreaterThan(250)
    expect(r.voided).toBeGreaterThan(25)
  })
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1, timely: true }, { honest: 9, liars: 2, reckoned: 2, timely: true }])('decide every entry in two rounds when votes are handed on: $honest honest, $liars lying', async o => {
    expect(await check(o, 250)).toMatchObject({ split: 0, circles: 0, open: 0, most: 2 })
  })
  it.each<Setting>([{ honest: 5, liars: 1, reckoned: 1, closeAt: 3 }, { honest: 5, liars: 1, reckoned: 1, closeAt: 3, timely: true }])('close with an entry over all topics: whatever is dated before it is in or out, handed on: $timely', async o => {
    const r = await check(o, 250)
    expect(r).toMatchObject({ split: 0, circles: 0, unclosed: 0, ...o.timely ? { open: 0 } : {} })
    expect(r.voided).toBeGreaterThan(25)
  })
  it.each<Setting>([
    { honest: 5, liars: 1, reckoned: 1, pairs: true, closeAt: 3, lie: 'passed' }, { honest: 5, liars: 1, reckoned: 1, closeAt: 3, lie: 'passed', timely: true },
    { honest: 5, liars: 1, reckoned: 1, pairs: true, closeAt: 3, lie: 'none', timely: true }, { honest: 9, liars: 2, reckoned: 2, pairs: true, lie: 'none' },
  ])('have one order that fits all topics, though liars vote for $lie: $honest honest, $liars lying', async o => {
    // `check` finds the dates rising in every history, so the order by date is that order
    const r = await check(o, 200)
    expect(r).toMatchObject({ split: 0, circles: 0, unclosed: 0, ...o.timely ? { open: 0, most: 2 } : {} })
    expect(r.places).toBeGreaterThan(200)
  })
  it('split when more lie than are reckoned with', async () => {
    expect((await check({ honest: 4, liars: 2, reckoned: 0 }, 250)).split).toBeGreaterThan(0)
  })

  it('need more than half of the signers and three times the liars', () => {
    expect([[4, 1], [6, 1], [20, 2], [100, 10]].map(([n, l]) => placeWeight(POLICY, segment(n!, l!)))).toEqual([4, 5, 14, 66])
    // The honest alone are enough exactly where there are more than five times as many signers as liars
    for (let l = 0; l < 20; l++) for (let n = 3 * l + 1; n < 150; n++) expect(placeWeight(POLICY, segment(n, l)) <= n - l).toBe(n > 5 * l)
  })
  it('go on with the entry that may be final already, and with the earliest if none may be', () => {
    const at = (id: string, atMs: number, ...writes: string[]): TopicEntry => ({ id, atMs, writes })
    const held = new Map([at('q', 1, 'A'), at('p', 2, 'A'), at('b', 1, 'B')].map(e => [e.id, e])), policy = POLICY, seg = segment(6, 1)
    const vote = (first: readonly (string | null)[], o: { last?: TopicEntry; handedOn?: boolean; mine?: readonly string[] } = {}) =>
      nextPlaceVote({ policy, segment: seg, me: 's0', topic: 'A', votes: new Map(first.map((v, i) => ['s' + i, [v]])), last: o.last ?? null, held: new Map([...held].filter(([id]) => o.mine?.includes(id) ?? true)), handedOn: o.handedOn ?? true })
    const next = (entry: string | null) => ({ round: 1, entry })
    expect(vote(['p', 'p', 'p', 'p', 'p', 'q'])).toBeNull()
    expect(vote(['p', 'p', 'p', 'q', 'q', null])).toEqual(next('p'))
    expect(vote(['p', 'p', 'q', 'q', null, null])).toEqual(next('q'))
    expect(vote(['p', 'p', 'q', 'q'])).toBeNull()
    // It waits for an entry that an honest signer must have voted for
    expect(vote(['q', 'p', 'p', 'p', null, null], { mine: ['q'] })).toBeNull()
    // What was passed, and what writes another topic, cannot come next, whoever votes for it
    expect(vote([null, null, null, null, null, 'q'], { last: at('z', 1, 'A') })).toEqual(next('p'))
    expect(vote([null, null, null, null, null, 'b'], { last: at('z', 1, 'A'), mine: ['q', 'b'] })).toEqual(next(null))
    // A liar that goes ahead with votes for none makes nobody follow, and one that votes for none stops nobody
    expect(nextPlaceVote({ policy, segment: seg, me: 's0', topic: 'A', votes: new Map([['s5', [null, null, null]]]), last: null, held: new Map(), handedOn: true })).toBeNull()
    expect(vote([null, null, null, null, null, null])).toEqual(next('q'))
  })
  it('leave an entry without effect that is in one topic and out in another, and hold up nobody', () => {
    const e = (id: string, atMs: number, ...writes: string[]): TopicEntry => ({ id, atMs, writes })
    // Each came first in one of two topics, and they write both
    const one = e('one', 2, 'A', 'B'), two = e('two', 1, 'A', 'B'), h = { A: [one], B: [two, one] } as Record<string, TopicEntry[]>
    expect([one, two].map(x => inHistories(x, t => h[t]!))).toEqual(['in', 'out'])
    expect(inHistories(e('three', 3, 'A', 'B'), t => h[t]!)).toBe('open')
  })
})
