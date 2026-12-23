import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex as hex } from '@chronolog/canonical'
import type { AgreementStep, VoteQuestion } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import type { SignerSegment } from './log-anchors.js'
import { agreedBy, questionKey } from './vote-agreements.js'
import { DOMAIN, filled, place, START, VoteNetwork } from './vote-network.fixture.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
})
const A = filled(0xa1), B = filled(0xb1), DAY = 86_400_000
const network = (count: number) => new VoteNetwork(() => Promise.resolve(engine), count)

/** Everybody in `live` runs, and the first votes are `entries`, by voter. */
async function split(net: VoteNetwork, question: VoteQuestion, voters: SignerSegment, entries: readonly (Uint8Array | null)[], live = entries.map((_, i) => i), turn = 0): Promise<void> {
  for (const i of live) if (net.voters[i]!.driver === null) await net.start(i)
  for (const [i, entry] of entries.entries()) if (entry !== null) net.say(net.voters[i]!, { places: [{ ...question, topic: question.topic!, entry }] })
  net.ask(question, voters, turn)
}
const everyone = (net: VoteNetwork, question: VoteQuestion, who: readonly number[]) => () => who.every(i => net.answer(i, question) !== null)
const answers = (net: VoteNetwork, question: VoteQuestion, who: readonly number[]) => who.map(i => net.answer(i, question))

describe('voters agree on what their first votes left open', () => {
  it('in one try, by ordinary votes, and anybody can check the answer without the engine', async () => {
    const net = network(5), question = place('account/ada'), voters = net.of(0, 1, 2, 3)
    // The fifth only looks on
    await net.start(4)
    await split(net, question, voters, [A, A, B, B])
    await net.run(60_000, everyone(net, question, [0, 1, 2, 3, 4]))
    const [answer] = answers(net, question, [0])
    expect([hex(A), hex(B)]).toContain(answer)
    expect(answers(net, question, [0, 1, 2, 3, 4])).toEqual(Array(5).fill(answer))
    // Nothing had to time out
    expect(net.clock.time).toBe(1_000_000)
    expect(net.voters.map(v => v.engines)).toEqual([1, 1, 1, 1, 0])
    const agreed = [...net.voters[4]!.agreed.values()][0]!, proof = agreed.votes.map(id => net.voters[4]!.log.get(hex(id))!)
    expect(proof.length).toBe(3)
    // Read again from their bytes, each signature checked
    expect(agreedBy(question, voters, proof.map(v => net.read(v.bytes)!))).toMatchObject({ answer: agreed.answer, try: 0 })
    expect(agreedBy(question, voters, proof.slice(1))).toBeNull()
    expect(agreedBy(place('account/ben'), voters, proof)).toBeNull()
    expect(agreedBy(place('account/ada', START + DAY), net.since(START + DAY, 0, 1, 2, 3), proof)).toBeNull()
    // Another set of voters did not agree on anything: only two of these are among them
    const by = proof.map(v => net.voters.findIndex(w => hex(w.id) === hex(v.by)))
    expect(agreedBy(question, net.of(...[0, 1, 2, 3, 4].filter(i => i !== by[0])), proof)).toBeNull()
    net.close()
  })

  it('with one of four away, whoever proposes first', async () => {
    for (const away of [0, 1, 2, 3]) {
      const net = network(4), voters = net.of(0, 1, 2, 3), live = [0, 1, 2, 3].filter(i => i !== away)
      // The one that is away has the first turn
      const question = net.placeWhere(away, voters), entries = [0, 1, 2, 3].map(i => i === away ? null : i === live[0] ? A : B)
      await split(net, question, voters, entries, live)
      await net.run(60_000, everyone(net, question, live))
      // Two of the three votes shown are for the later one, so that might be final somewhere
      expect(answers(net, question, live)).toEqual([hex(B), hex(B), hex(B)])
      expect([...net.voters[live[0]!]!.agreed.values()][0]!.try).toBe(1)
      net.close()
    }
  })

  it('never against what somebody may already hold as final, though a liar proposes it', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(3, voters)
    await split(net, question, voters, [A, A, A, null], [0, 1, 2])
    // One device sees all four vote for A, so it is final there; the others see the liar vote for B
    net.say(liar, { places: [{ ...question, entry: A }] }, [net.voters[0]!])
    const second = net.read(net.say(liar, { places: [{ ...question, entry: B }] }, [net.voters[1]!, net.voters[2]!]))!.id
    await net.quiet()
    const own = [...net.voters[1]!.log.values()].find(v => hex(v.by) === hex(net.voters[1]!.id))!.id, own2 = [...net.voters[2]!.log.values()].find(v => hex(v.by) === hex(net.voters[2]!.id))!.id
    for (const votes of [[second], [second, own], [second, own, own2]]) expect(net.host(net.voters[1]!).judge(question, { answer: B, votes, throughMs: null }, liar.id)).toBe('invalid')
    net.say(liar, { agreements: [{ ...question, try: 0, step: 'propose', answer: B, backed: null, votes: [second, own, own2], throughMs: null }, { ...question, try: 0, step: 'prevote', answer: B }, { ...question, try: 0, step: 'precommit', answer: B }] })
    await net.run(60_000, everyone(net, question, [0, 1, 2]))
    expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
    net.close()
  })

  it('though a liar proposes one thing to some and another to the rest, and both show', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(3, voters)
    await split(net, question, voters, [A, B, A, null], [0, 1, 2])
    net.say(liar, { places: [{ ...question, entry: B }] })
    await net.quiet()
    const first = (i: number) => [...net.voters[0]!.log.values()].find(v => hex(v.by) === hex(net.voters[i]!.id) && v.places.length > 0)!.id
    const step = (answer: Uint8Array, votes: Uint8Array[]): AgreementStep[] => [{ ...question, try: 0, step: 'propose', answer, backed: null, votes, throughMs: null }, { ...question, try: 0, step: 'prevote', answer }, { ...question, try: 0, step: 'precommit', answer }]
    net.say(liar, { agreements: step(A, [first(0), first(1), first(2)]) }, [net.voters[0]!])
    net.say(liar, { agreements: step(B, [first(0), first(1), first(3)]) }, [net.voters[1]!, net.voters[2]!])
    await net.quiet()
    net.exchange()
    await net.run(60_000, everyone(net, question, [0, 1, 2]))
    expect(new Set(answers(net, question, [0, 1, 2])).size).toBe(1)
    expect(answers(net, question, [0, 1, 2])).not.toContain(null)
    const lies = [0, 1, 2].flatMap(i => net.voters[i]!.lies)
    expect(lies.length).toBeGreaterThan(0)
    expect(new Set(lies.map(l => l.by))).toEqual(new Set([3]))
    expect(net.saidTwice(3).length).toBeGreaterThan(0)
    for (const i of [0, 1, 2]) expect(net.saidTwice(i)).toEqual([])
    net.close()
  })

  it('though a liar helped two to lock on one answer, told the third another, and says nothing more', async () => {
    // The third may hold the liar's other word before it needs it, or get it with the proposal that rests on it
    for (const before of [false, true]) {
      const net = network(4), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(3, voters)
      await split(net, question, voters, [A, B, A, null], [0, 1, 2])
      net.say(liar, { places: [{ ...question, entry: B }] })
      await net.quiet()
      const first = (i: number) => [...net.voters[0]!.log.values()].find(v => hex(v.by) === hex(net.voters[i]!.id) && v.places.length > 0)!.id
      const said = (answer: Uint8Array, votes: Uint8Array[]): AgreementStep[] => [{ ...question, try: 0, step: 'propose', answer, backed: null, votes, throughMs: null }, { ...question, try: 0, step: 'prevote', answer }]
      net.say(liar, { agreements: said(A, [first(0), first(1), first(2)]) }, [net.voters[0]!])
      const other = net.say(liar, { agreements: said(B, [first(0), first(1), first(3)]) }, [net.voters[1]!, net.voters[2]!])
      await net.quiet()
      if (before) net.give(net.voters[0]!, other)
      await net.run(120_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(B), hex(B), hex(B)])
      net.close()
    }
  })

  it('however much a liar says besides', async () => {
    const net = network(5), question = place('account/ada'), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, watcher = net.voters[4]!
    await net.start(4)
    net.ask(question, voters)
    const precommit = (n: number, answer: Uint8Array): AgreementStep => ({ ...question, try: n, step: 'precommit', answer })
    net.say(liar, { agreements: [precommit(0, B)] }, [watcher])
    for (let i = 0; i < 5; i++) net.say(liar, { agreements: Array.from({ length: 256 }, (_, n) => precommit(1 + i * 256 + n, A)) }, [watcher])
    await net.quiet()
    for (const i of [0, 1]) {
      expect(net.answer(4, question)).toBeNull()
      net.say(net.voters[i]!, { agreements: [precommit(0, B)] }, [watcher])
      await net.quiet()
    }
    expect(net.answer(4, question)).toBe(hex(B))
    expect([...watcher.agreed.values()][0]!.votes).toHaveLength(3)
    net.close()
  })

  it('not while the network is split in halves, and then once it is whole again', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada'), all = [0, 1, 2, 3]
    for (const i of all) await net.start(i)
    for (const i of all) net.say(net.voters[i]!, { places: [{ ...question, entry: i < 2 ? A : B }] })
    // Everybody has the first votes; from now on the halves hear nothing of each other
    await net.quiet()
    net.cut = (a, b) => (a < 2) !== (b < 2)
    net.ask(question, voters)
    await net.run(120_000)
    expect(answers(net, question, all)).toEqual([null, null, null, null])
    net.cut = () => false
    net.exchange()
    await net.run(120_000, everyone(net, question, all))
    expect(new Set(answers(net, question, all)).size).toBe(1)
    expect(answers(net, question, [0])).not.toEqual([null])
    for (const i of all) expect(net.saidTwice(i)).toEqual([])
    net.close()
  })

  it.each(['before', 'after'] as const)('through a crash right %s a vote is stored: it says nothing else afterwards', async crash => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters)
    for (const i of [0, 1, 2, 3]) await net.start(i)
    net.voters[0]!.crash = crash
    await split(net, question, voters, [A, A, B, B])
    // It proposes, and is gone in the middle of saying so
    for (let i = 0; i < 20; i++) { await new Promise(resolve => setTimeout(resolve, 10)); await net.quiet() }
    expect(net.signed.filter(v => v.by === 0 && v.agreements.length > 0).length).toBe(crash === 'before' ? 0 : 1)
    net.voters[0]!.driver!.close()
    await net.start(0, {})
    await net.run(60_000, everyone(net, question, [0, 1, 2, 3]))
    expect(new Set(answers(net, question, [0, 1, 2, 3])).size).toBe(1)
    const steps = net.signed.filter(v => v.by === 0).flatMap(v => v.agreements).map(a => `${a.try}/${a.step}`)
    // Said once and heard from the log afterwards, not made a second time
    expect(steps).toEqual([...new Set(steps)])
    expect(net.saidTwice(0)).toEqual([])
    net.close()
  })

  it.each([
    ['before it opens the question', true],
    ['while it is on it', false],
  ])('stops for good when its key spoke somewhere else %s', async (_, before) => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters)
    for (const i of [0, 1, 2, 3]) await net.start(i)
    const elsewhere = () => net.say(net.voters[0]!, { agreements: [{ ...question, try: 0, step: 'prevote', answer: B }] })
    if (before) elsewhere()
    // Without the others' first votes it has nothing to say yet
    else net.cut = () => true
    await split(net, question, voters, [A, A, B, B])
    if (!before) { await net.quiet(); net.cut = () => false; elsewhere(); net.exchange() }
    await net.run(60_000, everyone(net, question, [1, 2, 3]))
    expect(net.voters[0]!.driver!.status(question)).toMatchObject({ error: 'CONSENSUS_SIGNED_ELSEWHERE' })
    expect(net.signed.filter(v => v.by === 0).flatMap(v => v.agreements).length).toBe(1)
    expect(answers(net, question, [1, 2, 3])).not.toContain(null)
    net.close()
  })

  it('with the turn to propose moving on by one with every place, whatever the entries are', () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), at = (turn: number, after: Uint8Array) => net.first({ ...place('account/ada'), after }, voters, turn)
    const four = [0, 1, 2, 3].map(turn => at(turn, filled(turn)))
    expect([...four].sort()).toEqual([0, 1, 2, 3])
    // Whoever writes there can choose what the history is, and changes nothing by it
    for (let n = 0; n < 40; n++) expect(at(n, filled(n + 7))).toBe(four[n % 4])
    net.close()
  })

  it('at the pace of its voters: one on a slow line gets its proposal through once the others know it', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), all = [0, 1, 2, 3]
    net.slow.set(3, 2_000)
    const tries: number[] = []
    for (let turn = 0; turn < 16; turn++) {
      const here = { ...place('account/ada'), after: filled(turn + 1) }
      await split(net, here, voters, [A, A, B, B], all, turn)
      await net.run(60_000, everyone(net, here, all))
      expect(new Set(answers(net, here, all)).size).toBe(1)
      expect(answers(net, here, [0])).not.toEqual([null])
      if (net.first(here, voters, turn) === 3) tries.push(net.voters[0]!.agreed.get(questionKey(DOMAIN, here))!.try)
      // What was under way arrives, also a proposal that came too late
      await net.run(5_000)
    }
    // Its first proposal takes 4 s, and nobody knows that yet
    expect(tries).toEqual([1, 0, 0, 0])
    net.close()
  })

  it('waits less and less for one that says nothing, but never gives it no chance', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), live = [0, 1, 2], took: number[] = []
    for (let turn = 0; turn < 24; turn++) {
      const question = { ...place('account/ada'), after: filled(turn + 1) }
      await split(net, question, voters, [A, A, B, null], live, turn)
      const from = net.clock.time
      await net.run(60_000, everyone(net, question, live))
      if (net.first(question, voters, turn) === 3) took.push(net.clock.time - from)
    }
    // The vote that follows takes a second more
    expect(took[0]).toBeGreaterThanOrEqual(3_000)
    expect(took.at(-1)).toBeLessThan(took[0]! - 2_000)
    expect(took.at(-1)).toBeGreaterThanOrEqual(500)
    net.close()
  })

  it('on two questions at once with other voters in each, and nobody votes where they have no say', async () => {
    const net = network(6), today = place('account/ada', START + DAY), before = place('account/ben')
    // 2 and 3 vote in both, 0 and 1 only in the older stretch, 4 and 5 only in the newer one
    const old = net.of(0, 1, 2, 3), now = net.since(START + DAY, 2, 3, 4, 5)
    for (const i of [0, 1, 2, 3, 4, 5]) await net.start(i)
    for (const [i, entry] of [A, A, B, B].entries()) net.say(net.voters[i]!, { places: [{ ...before, entry }] })
    for (const [i, entry] of [[2, B], [3, B], [4, A], [5, A]] as const) net.say(net.voters[i]!, { places: [{ ...today, entry }] })
    // Yesterday's voters would decide today's question for a third entry
    for (const i of [0, 1]) net.say(net.voters[i]!, { agreements: [{ ...today, try: 0, step: 'prevote', answer: filled(0xc1) }, { ...today, try: 0, step: 'precommit', answer: filled(0xc1) }] })
    await net.quiet()
    net.ask(before, old)
    net.ask(today, now)
    await net.run(60_000, () => everyone(net, before, [0, 1, 2, 3, 4, 5])() && everyone(net, today, [0, 1, 2, 3, 4, 5])())
    for (const q of [before, today]) {
      const all = answers(net, q, [0, 1, 2, 3, 4, 5])
      expect(new Set(all).size).toBe(1)
      expect([hex(A), hex(B)]).toContain(all[0])
    }
    for (const i of [0, 1, 2, 3, 4, 5]) expect(net.saidTwice(i)).toEqual([])
    net.close()
  })

  it('without a voter that was stopped, whose weight still counts in what is needed', async () => {
    const net = network(5), all = net.of(0, 1, 2, 3, 4), stopped = [hex(net.voters[4]!.id)], question = net.placeWhere(4, all)
    for (const [live, answer] of [[[0, 1, 2, 3], hex(A)], [[0, 1, 2], null]] as const) {
      const again = network(5)
      await again.start(4)
      await split(again, question, { ...all, stopped }, [A, A, A, A, B], [...live])
      // It votes along, and nobody counts it
      const at = { ...question, try: 1, answer: A }
      again.say(again.voters[4]!, { agreements: [{ ...at, step: 'prevote' }, { ...at, step: 'precommit' }] })
      await again.run(60_000, everyone(again, question, live))
      expect(answers(again, question, live)).toEqual(live.map(() => answer))
      expect(again.voters[4]!.engines).toBe(0)
      again.close()
    }
    net.close()
  })

  it('a voter whose word came last to one device alone: that one hands on what made it final', async () => {
    const decide = async (handsOn: boolean): Promise<(string | null)[]> => {
      const net = network(5), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(0, voters)
      net.handsOn = handsOn
      await net.start(4)
      // One of four is away, so the liar's word is needed
      await split(net, question, voters, [A, A, null, null], [0, 1])
      net.say(liar, { places: [{ ...question, entry: A }] })
      await net.quiet()
      const at = { ...question, try: 0, answer: A }
      net.say(liar, { agreements: [{ ...at, step: 'prevote' }] })
      net.say(liar, { agreements: [{ ...at, step: 'precommit' }] }, [net.voters[0]!])
      await net.run(120_000, everyone(net, question, [0, 1, 4]))
      net.close()
      return answers(net, question, [0, 1, 4])
    }
    expect(await decide(true)).toEqual([hex(A), hex(A), hex(A)])
    // What the rule is for: without it the others wait for good
    expect(await decide(false)).toEqual([hex(A), null, null])
  })

  it('on ten questions with one vote for all of them at each step', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), questions = Array.from({ length: 10 }, (_, i) => place(`account/${i}`))
    for (const i of [0, 1, 2, 3]) await net.start(i)
    for (const [i, entry] of [A, A, B, B].entries()) net.say(net.voters[i]!, { places: questions.map(q => ({ ...q, entry })) })
    await net.quiet()
    const before = net.signed.length
    for (const q of questions) net.ask(q, voters)
    await net.run(60_000, () => questions.every(q => everyone(net, q, [0, 1, 2, 3])()))
    for (const q of questions) expect(new Set(answers(net, q, [0, 1, 2, 3])).size).toBe(1)
    // One question alone takes each voter two votes, and the proposer three
    expect(net.signed.length - before).toBeLessThan(60)
    net.close()
  })

  it('on a closing and its time, which a liar can name wrongly beside the right answer', async () => {
    const net = network(5), voters = net.of(0, 1, 2, 3), throughMs = START + DAY
    net.closing = { answer: A, throughMs }
    const question: VoteQuestion = { topic: null, after: filled(0), from: START }
    let turn = 0
    while (net.first(question, voters, turn) !== 3) turn++
    for (const i of [0, 1, 2, 4]) await net.start(i)
    net.say(net.voters[0]!, { places: [{ ...place('account/ada'), entry: A }] })
    await net.quiet()
    const some = net.voters[0]!.log.values().next().value!.id
    net.say(net.voters[3]!, { agreements: [{ ...question, try: 0, step: 'propose', answer: A, backed: null, votes: [some], throughMs: throughMs + 1 }] })
    net.ask(question, voters, turn)
    await net.run(60_000, everyone(net, question, [0, 1, 2, 4]))
    // The onlooker too, though it heard the wrong time first
    for (const i of [0, 1, 2, 4]) expect([...net.voters[i]!.agreed.values()]).toMatchObject([{ answer: A, throughMs }])
    net.close()
  })

  it('keeps nothing of a question once it is forgotten', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada')
    await split(net, question, voters, [A, A, B, B])
    await net.run(60_000, everyone(net, question, [0, 1, 2, 3]))
    const records = async () => (await net.voters[0]!.journal!.entries('agree/')).length
    expect(await records()).toBe(1)
    await net.voters[0]!.driver!.forget(question)
    expect(await records()).toBe(0)
    expect(net.voters[0]!.driver!.status(question)).toBeNull()
    net.close()
  })

  describe('where the application has to say whether an entry may come next', () => {
    /** Three run and one is away, so each is needed. The first proposes A, which `v` can't judge or lacks. */
    async function asked(lack: (v: VoteNetwork['voters'][number]) => Set<number>) {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters), v = net.voters[1]!
      lack(v).add(0xa1)
      await split(net, question, voters, [A, A, A, null], [0, 1, 2])
      await net.quiet()
      expect(answers(net, question, [0, 1, 2])).toEqual([null, null, null])
      return { net, question, v }
    }

    it.each([['cannotJudge', 'unjudged'], ['lacks', 'entries']] as const)('asks whoever proposed for what is missing (%s), and goes on as soon as it is there', async (lack, missing) => {
      const { net, question, v } = await asked(x => x[lack]), began = net.clock.time
      expect(v.asked[0]).toMatchObject({ of: 0, missing: { [missing]: [hex(A)] } })
      expect(net.signed.filter(s => s.by === 1).flatMap(s => s.agreements)).toEqual([])
      // State came in, and nothing else: no entry and no vote
      v[lack].clear()
      v.driver!.poke()
      await net.run(10_000, everyone(net, question, [0, 1, 2]))
      expect(net.clock.time).toBe(began)
      expect([...v.agreed.values()][0]).toMatchObject({ answer: A, try: 0 })
      net.close()
    })

    it('looks again by itself, in case nobody told it', async () => {
      const { net, question, v } = await asked(x => x.cannotJudge), began = net.clock.time
      v.cannotJudge.clear()
      await net.run(10_000, everyone(net, question, [0, 1, 2]))
      expect(net.clock.time).toBe(began + 1_000)
      expect([...v.agreed.values()][0]).toMatchObject({ answer: A, try: 0 })
      net.close()
    })

    it('gives a try up when it never comes, and says so, and answers in a later one', async () => {
      const { net, question, v } = await asked(x => x.cannotJudge)
      await net.run(15_000)
      expect(answers(net, question, [0, 1, 2])).toEqual([null, null, null])
      const said = net.signed.filter(s => s.by === 1).flatMap(s => s.agreements)
      expect(said.length).toBeGreaterThan(1)
      expect(said.every(a => a.answer === null)).toBe(true)
      // Asked about once a second, not in a loop
      expect(v.asked.length).toBeLessThan(40)
      v.cannotJudge.clear()
      await net.run(60_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
      expect([...v.agreed.values()][0]!.try).toBeGreaterThan(0)
      net.close()
    })

    it('waits for weeks, and answers as soon as it can', async () => {
      const { net, question, v } = await asked(x => x.cannotJudge)
      await net.run(30 * DAY)
      expect(v.driver!.status(question)).toMatchObject({ phase: 'deciding', error: null })
      expect(v.driver!.status(question)!.try).toBeLessThan(60)
      const now = net.clock.time
      for (const i of [0, 1, 2]) { net.voters[i]!.cannotJudge.clear(); net.voters[i]!.driver!.poke() }
      await net.run(5 * 60_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
      expect(net.clock.time - now).toBeLessThan(5 * 60_000)
      net.close()
    })

    it('puts a change of who may write first, but none that a liar dates a year ahead', async () => {
      const net = network(7), voters = net.of(0, 1, 2, 3, 4, 5, 6), live = [0, 1, 2, 3, 4, 5], question = net.placeWhere(6, voters), change = filled(0xc1), far = filled(0xf0)
      net.dated.set(0xf0, START + 365 * DAY).set(0xc1, START + 1)
      net.changes.add(0xf0).add(0xc1)
      net.clock.time = START
      // Five of seven are named, so the change is always among them
      await split(net, question, voters, [change, change, change, A, B, filled(0xa2), far], live)
      await net.quiet()
      // The liar proposes first, and names what it dated itself
      const named = [0, 3, 4, 5, 6].map(i => [...net.voters[0]!.log.values()].find(v => v.places.length > 0 && hex(v.by) === hex(net.voters[i]!.id))!.id)
      net.say(net.voters[6]!, { agreements: [{ ...question, try: 0, step: 'propose', answer: far, backed: null, votes: named.sort((a, b) => hex(a) < hex(b) ? -1 : 1), throughMs: null }] })
      await net.run(60_000, everyone(net, question, live))
      expect(answers(net, question, live)).toEqual(Array(6).fill(hex(change)))
      net.close()
    })

    it('takes a change dated ahead as soon as enough clocks let it stand there, however often it was refused before', async () => {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters), change = filled(0xc1)
      net.clock.time = START
      // Two keys may date it 10 s ahead: in time for the first at once, for the others in 8 s
      net.dated.set(0xc1, START + 18_000)
      net.changes.add(0xc1)
      net.ahead.set(0, 8_000)
      net.strangers.add(0xa1).add(0xb1)
      await split(net, question, voters, [change, A, B, null], [0, 1, 2, 3])
      await net.run(120_000, everyone(net, question, [0, 1, 2, 3]))
      expect(answers(net, question, [0, 1, 2, 3])).toEqual(Array(4).fill(hex(change)))
      expect(net.voters[0]!.agreed.get(questionKey(DOMAIN, question))!.try).toBeGreaterThan(0)
      expect(net.clock.time).toBeGreaterThanOrEqual(START + 8_000)
      expect(net.clock.time).toBeLessThan(START + 60_000)
      net.close()
    })

    it('never takes one whose author may not write there, though it comes first', async () => {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada'), stranger = filled(0x01)
      net.strangers.add(0x01)
      await split(net, question, voters, [A, B, stranger, null], [0, 1, 2])
      await net.run(60_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
      net.close()
    })
  })
})
