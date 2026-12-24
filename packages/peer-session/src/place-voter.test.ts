import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { closingDigest, NEXT_CLOSING, settlementDigest, type AgreementStep } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { GENESIS, PlaceNetwork, type Device } from './place-network.fixture.js'
import type { TopicEntry } from './topic-histories.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
})
const network = (count: number, liars: number) => new PlaceNetwork(() => Promise.resolve(engine), count, liars)
const at = (e: TopicEntry, who: readonly Device[]) => who.map(d => d.decided.get(e.id)?.is)

describe('members settle what comes next in each topic', () => {
  it('four who are all there: a payment is in after one exchange, and the time closes by itself', async () => {
    const net = network(4, 1), [a] = net.devices as [Device]
    net.start()
    await net.run(1_000)
    const e = net.write(a, ['account/ada'])
    await net.run(300)
    expect(at(e, net.devices)).toEqual(['in', 'in', 'in', 'in'])
    expect(net.made.steps).toBe(0)
    await net.run(70_000)
    expect(net.devices.map(d => d.histories.closedMs)).toEqual(net.devices.map(() => GENESIS + 59_999))
    expect(net.made).toMatchObject({ votes: 8, steps: 0, closings: 4 })
    // Nothing more is said while nothing happens
    await net.run(3_600_000)
    expect(net.made.votes).toBe(8)
    const more = await payments(net, net.devices, 3)
    expect(more.took).toEqual([200, 200, 200])
    if (process.env['PLACE_COST'] !== undefined) console.log(JSON.stringify(more))
    net.stop()
  })

  it('an entry that lost in a topic of others by now holds back no closing of those who named it elsewhere', async () => {
    const net = network(8, 1), [away, ada, ben, dora, ...others] = net.devices as [Device, Device, Device, Device, ...Device[]], NEXT = GENESIS + 60_000, first = [away, ada, ben, dora]
    const groups = (then: readonly Device[]) => { const rest = (g: readonly Device[]) => net.devices.filter(d => !g.includes(d)); net.voters([GENESIS, net.devices, [first, rest(first)]], [NEXT, net.devices, [then, rest(then)]]) }
    // Two topics of one group, of which one goes to the others in the next period
    groups([away, ada, others[0]!, others[1]!])
    const groupOf = (topic: string, ms: number) => net.groupsAt(ms)!.of(topic).group
    const topics = Array.from({ length: 200 }, (_, i) => `row/${i}`).filter(t => groupOf(t, GENESIS) === 0), gone = topics.find(t => groupOf(t, NEXT) === 0)!, stays = topics.find(t => groupOf(t, NEXT) === 1)!
    net.start(...net.devices.filter(d => d !== away))
    await net.run(57_500)
    // Only dora has x, which has to come in the one topic before it can in the other. She names it there, and the others close that topic
    const x = net.write(dora, [gone, stays], { turns: [[gone]] }, [])
    await net.run(60_000)
    // Dora, who named x there, closes as well, though nobody else has x yet
    expect([gone, stays].map(t => ada.histories.closedIn(t) >= NEXT - 1)).toEqual([true, true])
    net.send(dora, { entry: x })
    await net.run(120_000)
    const honest = net.devices.filter(d => d !== away)
    expect(at(x, honest)).toEqual(honest.map(() => 'out'))
    expect(honest.map(d => d.histories.closedMs >= NEXT - 1)).toEqual(honest.map(() => true))
    net.stop()
  })

  it('says the same of what came in, whenever it is asked: also once the next voters have gone on in the same topics', async () => {
    const net = network(4, 1), [a, ...rest] = net.devices as [Device, ...Device[]], NEXT = GENESIS + 60_000
    net.saysCame = true
    net.voters([GENESIS, net.devices], [NEXT, net.devices])
    net.start(a, ...rest)
    await net.run(20_000)
    const before = net.write(a, ['account/ada'])
    await net.run(45_000)
    const after = net.write(a, ['account/ada'])
    await net.run(1_000)
    expect([at(before, net.devices), at(after, net.devices)]).toEqual([rest, rest].map(() => net.devices.map(() => 'in')))
    // Somebody who reads all of it at once has the list of the ones who said it as soon as they could
    const stretch = net.groupsAt(GENESIS)!.all[0]!, late = a.startedAt(GENESIS - 1)
    expect(late.cameIn(stretch).map(c => late.listOf(bytesToHex(c.digest)))).toEqual([[before.id]])
    expect(late.cameIn(stretch)).toEqual(a.histories.cameIn(stretch))
    net.stop()
  })

  /** `count` payments, one each 90 s by whoever is next: how long each took, and what all of it cost. */
  async function payments(net: PlaceNetwork, awake: readonly Device[], count: number) {
    const took: number[] = [], cost: (typeof net.made)[] = []
    for (let i = 0; i < count; i++) {
      const from = net.clock.time, before = { ...net.made }, e = net.write(awake[i % awake.length]!, [`account/${i % awake.length}`])
      await net.run(30_000, () => awake.every(d => d.decided.has(e.id)))
      expect(at(e, awake)).toEqual(awake.map(() => 'in'))
      took.push(net.clock.time - from)
      await net.run(90_000 - (net.clock.time - from))
      cost.push(Object.fromEntries(Object.entries(net.made).map(([k, v]) => [k, v - before[k as keyof typeof before]])) as typeof net.made)
    }
    return { took, cost }
  }

  it.each([[0, 1, 20, 0], [2, 1, 20, 0], [0, 3, 20, 2_000], [2, 3, 20, 2_000]])('by tag, with %i asleep and %i topics each, only the closings are signed', async (asleep, topics, count, everyMs) => {
    const net = network(16, 2)
    net.tags = true
    net.delayMs = () => 60
    const awake = net.devices.slice(asleep)
    for (const d of net.devices.slice(0, asleep)) d.awake = false
    net.start(...awake)
    const made: { readonly entry: TopicEntry; readonly atMs: number }[] = []
    for (let i = 0; i < count; i++) {
      made.push({ entry: net.write(awake[i % awake.length]!, Array.from({ length: topics }, (_, t) => `account/${(i + 7 * t) % 20}`)), atMs: net.clock.now() })
      await net.run(everyMs || 3_000)
    }
    await net.run(70_000)
    for (const { entry, atMs } of made) for (const d of awake) expect(d.decided.get(entry.id), `${entry.writes.join()} on ${d.index}`).toEqual({ is: 'in', atMs: atMs + 120 })
    // Every payment is in after one exchange. Each voter signs once, when it closes the minute, and that stands for all it said before
    expect(net.made).toMatchObject({ bare: count * awake.length, shown: 0, steps: 0, closings: awake.length, votes: (count + 1) * awake.length })
    expect(awake.map(d => d.book.shownOnly() === d.book)).toEqual(awake.map(() => true))
    net.stop()
  }, 120_000)

  it('settles what a liar left open at the very end of a period, though its other topics are all closed', async () => {
    const net = network(4, 1), next = GENESIS + 60 * 60_000, [a, , , liar] = net.devices as [Device, Device, Device, Device], honest = net.devices.slice(0, 3)
    net.voters([GENESIS, net.devices], [next, net.devices])
    net.start(...honest)
    await net.run(next - 60_000 - net.clock.time + 5_000)
    const e = net.write(a, ['account/ada']), place = liar.histories.placeAhead(liar.histories.place('account/bob')!, next - 60_001)!
    await liar.vote({ places: [{ ...place.question, entry: hexToBytes('ab'.repeat(32)) }] })
    await net.run(next - net.clock.time + 1_500)
    await liar.vote({ closed: next - 1 })
    await net.run(20_000)
    expect(at(e, honest)).toEqual(['in', 'in', 'in'])
    expect(honest.map(d => d.histories.closedMs)).toEqual(honest.map(() => next - 1))
    const later = net.write(a, ['account/bob'])
    await net.run(20_000)
    expect(at(later, honest)).toEqual(['in', 'in', 'in'])
    net.stop()
  })

  it.each([0, 1_000, 1_999, 2_500])('what is written %i ms after other voters began, and nothing for long before that, waits no longer than for what may still be dated before', async ms => {
    const net = network(4, 1), next = GENESIS + 30 * 60_000
    net.voters([GENESIS, net.devices], [next, net.devices])
    net.start()
    await net.run(next - net.clock.time + ms)
    const e = net.write(net.devices[1]!, ['account/ada'])
    await net.run(2_600 - Math.min(ms, 2_000))
    expect(at(e, net.devices)).toEqual(['in', 'in', 'in', 'in'])
    net.stop()
  })

  it.each([0, 1, 1_000, 1_999, 2_500])('what is written %i ms after a closing, while the voters before are still being settled without one who left, doesn\'t wait for the next closing', async ms => {
    const net = new PlaceNetwork(() => Promise.resolve(engine), 5, 1), next = GENESIS + 30 * 60_000, [a, b, c, gone, came] = net.devices as [Device, Device, Device, Device, Device], there = [a, b, c, came]
    net.voters([GENESIS, [a, b, c, gone]], [next, there])
    gone.awake = false
    // An exchange takes so long that the first closing of the new voters is due before they reach their first place
    net.delayMs = () => 700
    net.start(...there)
    await net.run(next + 60_000 - net.clock.time + ms)
    const e = net.write(came, ['account/ada']), from = net.clock.time
    await net.run(20_000)
    expect(at(e, there)).toEqual(['in', 'in', 'in', 'in'])
    expect(Math.max(...there.map(d => d.decided.get(e.id)!.atMs)) - from).toBeLessThan(15_000)
    net.stop()
  })

  it('waits hardly at all for a proposal of one who left, whoever is the first to propose', async () => {
    const took: number[] = []
    for (let i = 0; i < 5; i++) {
      const net = network(5, 1), next = GENESIS + 30 * 60_000, gone = net.devices[i]!, there = net.devices.filter(d => d !== gone)
      net.voters([GENESIS, net.devices], [next, there])
      gone.awake = false
      net.start(...there)
      await net.run(next + 30_000 - net.clock.time)
      const e = net.write(there[0]!, ['account/ada']), from = net.clock.time
      await net.run(20_000)
      expect(at(e, there)).toEqual(['in', 'in', 'in', 'in'])
      took.push(Math.max(...there.map(d => d.decided.get(e.id)!.atMs)) - from)
      net.stop()
    }
    if (process.env['PLACE_COST'] !== undefined) console.log('left', JSON.stringify(took))
    expect(Math.max(...took)).toBeLessThan(3_000)
  })

  it.each([0, 1_000, 1_999, 2_500])('what is written %i ms after a closing is decided, also where nobody knows for minutes who votes', async ms => {
    const net = network(4, 1), known = GENESIS + 4 * 60_000, groupsAt = net.groupsAt.bind(net)
    net.groupsAt = at => net.clock.time < known ? null : groupsAt(at)
    net.start()
    await net.run(60_000 + ms)
    const e = net.write(net.devices[1]!, ['account/ada'])
    await net.run(known - net.clock.time)
    for (const d of net.devices) { d.read(); await d.voter!.look() }
    await net.run(1_000)
    expect(at(e, net.devices)).toEqual(['in', 'in', 'in', 'in'])
    net.stop()
  })

  it('four of whom one sleeps for half an hour: only the first payment waits for it', async () => {
    const net = network(4, 1), awake = net.devices.slice(0, 3)
    net.devices[3]!.awake = false
    net.start(...awake)
    await net.run(1_000)
    const { took, cost } = await payments(net, awake, 20)
    if (process.env['PLACE_COST'] !== undefined) console.log(JSON.stringify({ took, cost: cost.slice(0, 3).concat(cost.slice(-1)), total: net.made }))
    // The way there, the wait of an exchange, a proposal and two votes: 100 ms each way
    expect(Math.max(...took.slice(1))).toBeLessThanOrEqual(1_200)
    expect(took[0]).toBeLessThanOrEqual(5_000)
    expect(awake.map(x => x.voter!.error)).toEqual([null, null, null])
    // It wakes, hears what it missed, and has its say
    const late = net.devices[3]!
    late.awake = true
    net.meet(late, awake[0]!)
    late.start()
    await net.run(1_000)
    expect(late.histories.closedMs).toBe(awake[0]!.histories.closedMs)
    const all = await payments(net, net.devices, 4)
    expect(Math.max(...all.took)).toBeLessThanOrEqual(1_200)
    net.stop()
  })

  it('and all at once share one settlement', async () => {
    const net = network(4, 1), awake = net.devices.slice(0, 3)
    net.devices[3]!.awake = false
    net.start(...awake)
    const entries = awake.flatMap((d, i) => Array.from({ length: 10 }, (_, k) => net.write(d, [`account/${i}/${k}`])))
    await net.run(10_000)
    for (const e of entries) expect(at(e, awake)).toEqual(['in', 'in', 'in'])
    expect(awake[0]!.histories.settlements.length).toBeLessThanOrEqual(2)
    net.stop()
  })
})

/** Numbers that follow from `seed` alone. */
function numbers(seed: number): (below: number) => number {
  let x = seed * 2_654_435_761 >>> 0 || 1
  return below => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x % below }
}
const TOPICS = ['account/ada', 'account/ben', 'shop', 'row/1']

/** Says anything: words on any place, also on one that nobody has come to yet, a second history to some, steps on any settlement, a time closed early or before it has come. */
async function lie(net: PlaceNetwork, liar: Device, random: (below: number) => number): Promise<void> {
  const other = net.devices[random(net.devices.length)]!, entries = [...liar.entries.keys()], anyId = () => entries.length === 0 || random(3) === 0 ? NEXT_CLOSING : hexToBytes(entries[random(entries.length)]!)
  const { all } = net.groupsAt(net.clock.time)!, stretch = all[random(all.length)]!, { question, number } = other.histories.question(stretch), votes = [...liar.votes.keys()]
  const places = TOPICS.filter(() => random(2) === 0).flatMap(topic => { const place = other.histories.place(topic); const of = place !== null && random(4) === 0 ? other.histories.placeAhead(place, place.closesMs) ?? place : place; return of === null ? [] : [{ ...of.question, entry: anyId() }] })
  const agreements: AgreementStep[] = []
  if (random(2) === 0) {
    const named = net.devices.filter(d => d !== liar || random(2) === 0).flatMap(d => { const tip = liar.book.tip(d.id); return tip === undefined ? [] : [hexToBytes(tip.id)] }).sort((a, b) => bytesToHex(a) < bytesToHex(b) ? -1 : 1)
    const settles = { number, places: places.filter(() => random(2) === 0).map(p => ({ topic: p.topic, after: p.after, answer: anyId() })).sort((a, b) => a.topic < b.topic ? -1 : 1) }
    const round = random(3), heard = net.devices.flatMap(d => d.agreeing.flatMap(v => v.agreements)).filter(s => s.answer !== null && bytesToHex(s.after) === bytesToHex(question.after))
    if (named.length > 0 && random(2) === 0) agreements.push({ ...question, try: round, step: 'propose', answer: settlementDigest(named, settles), backed: null, votes: named, span: null, settles })
    const answer = heard.length === 0 || random(3) === 0 ? null : heard[random(heard.length)]!.answer
    for (const step of ['prevote', 'precommit'] as const) if (random(2) === 0) agreements.push({ ...question, try: round, step, answer })
  }
  // Something else than what came in, also where it hasn't closed yet
  const due = other.histories.cameIn(stretch).at(-1), at = due?.span.throughMs ?? stretch.from + 59_999
  const came = random(3) === 0 && at <= liar.now() ? { came: { from: stretch.from, group: stretch.group ?? 0, span: due?.span ?? { afterMs: stretch.from - 1, throughMs: at }, digest: closingDigest({ afterMs: 1, throughMs: at }, []) } } : {}
  const closed = random(6) === 0 ? { closed: net.clock.time + 100_000 - random(200_000) } : {}
  // Now and then from an earlier vote: a second history
  const after = votes.length > 0 && random(8) === 0 ? hexToBytes(votes[random(votes.length)]!) : liar.last
  // Shown to all or some as it is, or only told to them, and shown to somebody later or never
  const some = () => random(3) === 0 ? net.devices.filter(() => random(2) === 0) : net.devices
  if (net.tags && random(2) === 0) {
    const { bytes } = await liar.sign({ places }, after, false)
    liar.bare.push(bytes)
    liar.take(bytes)
    net.send(liar, { vote: bytes }, some())
    return
  }
  const { bytes } = await liar.sign({ places, agreements, ...closed, ...came }, after), before = net.tags && random(4) !== 0 ? { before: liar.bare.splice(0).reverse() } : {}
  liar.take(bytes)
  net.send(liar, { vote: bytes, ...before }, some())
}

describe('whatever liars, lines and clocks do', () => {
  // Each a run of its own: members, how many may lie, how many do, and how many are away
  const RUNS = Number(process.env['PLACE_RUNS'] ?? 20)
  it.each([['all together', RUNS], ['in two groups that are drawn anew after a minute', Math.ceil(RUNS / 2)], ['all together, by tag', RUNS], ['in two groups, by tag', Math.ceil(RUNS / 2)]] as const)('nothing is in for one and out for another, and all is decided: %s (%i runs)', async (how, runs) => {
    const grouped = how.startsWith('in two groups'), tags = how.endsWith('by tag')
    let bare = 0, shown = 0
    let contested = 0, settled = 0, out = 0, starts = 0, whole = 0, heard = 0, asked = 0, behind = 0
    // By tag, groups seldom dispute anything: the tenth of the runs that does is among these
    for (let seed = Number(process.env['PLACE_SEED'] ?? (grouped && tags ? 11 : 1)), end = seed + runs; seed < end; seed++) {
      // The clock is made up, so without this the test's worker never answers its runner
      await new Promise(resolve => setImmediate(resolve))
      const random = numbers(seed), [n, l] = grouped ? [8, 2] as const : ([[4, 1], [6, 1], [7, 2], [5, 1]] as const)[random(4)]!, net = network(n, grouped ? 1 : l)
      if (grouped) {
        // One liar in each, before and after
        const of = (...groups: readonly (readonly number[])[]) => groups.map(g => g.map(i => net.devices[i]!))
        net.voters([GENESIS, net.devices, of([0, 2, 4, 6], [1, 3, 5, 7])], [GENESIS + 60_000, net.devices, of([0, 3, 4, 7], [1, 2, 5, 6])])
      }
      const liars = net.devices.slice(0, random(l + 1)), asleep = net.devices.slice(liars.length, l), honest = net.devices.slice(l)
      net.saysCame = true
      net.tags = tags
      const slow = net.devices.map(() => 20 + random(400))
      net.delayMs = (a, b) => slow[a.index]! + slow[b.index]! + random(200)
      for (const d of honest) d.aheadMs = random(1_000) - 500
      for (const d of asleep) d.awake = false
      net.mayComeNext = e => ({ waitMs: e.writes.length > 1 || e.writes[0] === 'shop' ? 600 : 0 })
      net.start(...honest)
      const made: TopicEntry[] = []
      const split = random(3) === 0 ? random(honest.length) : 0
      for (let i = 0; i < 25; i++) {
        net.cut = split > 0 && i > 8 && i < 14 ? (a, b) => a.index < l + split !== b.index < l + split : () => false
        if (random(3) > 0) {
          const by = net.devices[random(net.devices.length)]!, writes = TOPICS.filter(() => random(3) === 0), own = writes.length === 0 ? ['shop'] : writes
          // Some date theirs back, or show it to some only
          if (by.awake) made.push(net.write(by, own, { ...random(4) === 0 ? { atMs: by.now() - random(3_000) } : {}, ...own.length > 1 ? { turns: [own.slice(0, 1), own.slice(1)] } : {} }, liars.includes(by) && random(2) === 0 ? net.devices.filter(() => random(2) === 0) : undefined))
        }
        for (const liar of liars) if (random(2) === 0) await lie(net, liar, random)
        await net.run(random(6_000))
      }
      net.cut = () => false
      // Whoever lacked something gets it from the others, as every log does
      const meet = () => { for (const a of honest) for (const b of honest) if (a.index < b.index) net.meet(a, b) }
      const done = () => honest.every(d => made.every(e => d.decided.has(e.id) || !honest.some(x => x.entries.has(e.id))))
      for (let i = 0; i < 60 && !done(); i++) { meet(); await net.run(10_000, done) }
      // And on past the next closing, so that all of it is closed for everybody
      const throughMs = net.clock.time - (net.clock.time - GENESIS) % 60_000 + 59_999, closed = () => honest.every(d => d.histories.closedMs >= throughMs)
      net.write(honest[0]!, ['shop'])
      for (let i = 0; i < 30 && !closed(); i++) { await net.run(10_000, closed); meet() }
      await net.run(2_000)
      const why = `seed ${seed}: ${n} members, ${l} may lie, ${liars.length} do, ${asleep.length} away`
      expect(honest.map(d => d.voter!.error), why).toEqual(honest.map(() => null))
      for (const e of made) {
        const is = new Set(honest.map(d => d.decided.get(e.id)?.is))
        if (!honest.some(d => d.entries.has(e.id))) continue
        expect([...is], `${why}, ${e.id.slice(0, 4)} on ${e.writes.join()}`).toHaveLength(1)
        expect(is.has(undefined), `${why}, ${e.id.slice(0, 4)} on ${e.writes.join()} is open`).toBe(false)
        if (is.has('out')) out++
      }
      for (const topic of TOPICS) {
        const histories = honest.map(d => d.histories.history(topic).filter(e => e.closes !== true).map(e => e.id.slice(0, 4)).join())
        // One is the beginning of the other
        const longest = histories.reduce((a, b) => b.length > a.length ? b : a)
        for (const h of histories) expect(longest.startsWith(h), `${why}, ${topic}: ${histories.join(' | ')}`).toBe(true)
      }
      // Whoever starts at a closing comes to nothing else than who was there before. Of a liar found out since it may know a little less for now
      const [first] = honest as [Device]
      for (let at = GENESIS + 59_999; at <= first.histories.closedMs; at += 60_000) {
        const started = first.startedAt(at)
        starts++
        let same = started.closedMs === first.histories.closedMs
        for (const topic of TOPICS) {
          const [theirs, ours] = [first.histories.history(topic), started.history(topic)].map(h => h.filter(e => e.closes !== true && e.atMs > at).map(e => e.id.slice(0, 4)).join()) as [string, string]
          expect(theirs.startsWith(ours), `${why}, ${topic} from ${at - GENESIS}: ${theirs} | ${ours}`).toBe(true)
          same &&= theirs === ours
        }
        if (same) for (const stretch of net.groupsAt(net.clock.time)!.all) expect(started.question(stretch), `${why}, from ${at - GENESIS}`).toEqual(first.histories.question(stretch))
        if (same) whole++
      }
      // Whoever only hears what came in goes by one more than may lie, and never by the liars, whom it hears as well. In each group two that are honest say it here
      const speak = [...new Set([GENESIS, net.clock.time].flatMap(ms => net.groupsAt(ms)!.all.flatMap(({ voters }) => honest.filter(d => voters.signers.includes(d.id)).slice(0, (grouped ? 1 : l) + 1))))]
      const { histories: outside, lists } = first.listening(new Set([...liars, ...speak].map(d => d.id)))
      for (const e of made) if (first.entries.has(e.id) && e.atMs <= outside.closedMs) { expect(outside.standing(e), `${why}, ${e.id.slice(0, 4)} on ${e.writes.join()} from outside`).toBe(first.decided.get(e.id)?.is); heard++ }
      asked += lists
      if (outside.closedMs < Math.min(...speak.map(d => d.histories.closedMs))) behind++
      settled += first.histories.settlements.length
      contested += first.histories.settlements.filter(s => s.listed.size > 0).length
      bare += net.made.bare
      shown += net.made.shown
      net.stop()
    }
    console.log({ bare, shown, settled, contested, out, starts, whole, heard, asked, behind })
    expect(heard).toBeGreaterThan(runs)
    expect(behind).toBe(0)
    expect(settled).toBeGreaterThan(runs)
    expect(contested).toBeGreaterThan(0)
    expect(whole).toBeGreaterThan(starts / 2)
  }, 280_000)
})
