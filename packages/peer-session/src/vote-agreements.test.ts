import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex as hex, hexToBytes, NO_STEP, type StepName } from '@chronolog/canonical'
import { HISTORY_START, overClosing, type AgreementStep, type VoteQuestion } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import type { SignerSegment } from './log-anchors.js'
import { agreedBy, questionKey } from './vote-agreements.js'
import { DOMAIN, filled, goesOn, place, START, VoteNetwork } from './vote-network.fixture.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
})
const A = filled(0xa1), B = filled(0xb1), DAY = 86_400_000
const network = (count: number) => new VoteNetwork(() => Promise.resolve(engine), count)

/** Everybody in `live` runs, and the first votes are `entries`, by voter. */
async function split(net: VoteNetwork, question: VoteQuestion, voters: SignerSegment<string>, entries: readonly (Uint8Array | null)[], live = entries.map((_, i) => i), turn = 0): Promise<void> {
  for (const i of live) if (net.voters[i]!.journal === null) await net.start(i)
  for (const [i, entry] of entries.entries()) {
    if (entry === null) continue
    const voter = net.voters[i]!, topic = question.topic!
    if (live.includes(i)) void net.drive(voter, voters).first({ ...question, topic }, voters, () => entry)
    else net.say(voter, { places: [{ ...question, topic, entry }] })
  }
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
    net.stop()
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
      net.stop()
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
    for (const votes of [[second], [second, own], [second, own, own2]]) expect(net.host(net.voters[1]!).judge(question, { answer: B, votes, span: null }, liar.id)).toBe('invalid')
    net.say(liar, { agreements: [{ ...question, try: 0, step: 'propose', answer: B, backed: null, votes: [second, own, own2], span: null }, { ...question, try: 0, step: 'prevote', answer: B }, { ...question, try: 0, step: 'precommit', answer: B }] })
    await net.run(60_000, everyone(net, question, [0, 1, 2]))
    expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
    net.stop()
  })

  it('though a liar proposes one thing to some and another to the rest, and both show', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(3, voters)
    await split(net, question, voters, [A, B, A, null], [0, 1, 2])
    net.say(liar, { places: [{ ...question, entry: B }] })
    await net.quiet()
    const first = (i: number) => [...net.voters[0]!.log.values()].find(v => hex(v.by) === hex(net.voters[i]!.id) && v.places.length > 0)!.id
    const step = (answer: Uint8Array, votes: Uint8Array[]): AgreementStep[] => [{ ...question, try: 0, step: 'propose', answer, backed: null, votes, span: null }, { ...question, try: 0, step: 'prevote', answer }, { ...question, try: 0, step: 'precommit', answer }]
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
    net.stop()
  })

  it('though a liar helped two to lock on one answer, told the third another, and says nothing more', async () => {
    // The third may hold the liar's other word before it needs it, or get it with the proposal that rests on it
    for (const before of [false, true]) {
      const net = network(4), voters = net.of(0, 1, 2, 3), liar = net.voters[3]!, question = net.placeWhere(3, voters)
      await split(net, question, voters, [A, B, A, null], [0, 1, 2])
      net.say(liar, { places: [{ ...question, entry: B }] })
      await net.quiet()
      const first = (i: number) => [...net.voters[0]!.log.values()].find(v => hex(v.by) === hex(net.voters[i]!.id) && v.places.length > 0)!.id
      const said = (answer: Uint8Array, votes: Uint8Array[]): AgreementStep[] => [{ ...question, try: 0, step: 'propose', answer, backed: null, votes, span: null }, { ...question, try: 0, step: 'prevote', answer }]
      net.say(liar, { agreements: said(A, [first(0), first(1), first(2)]) }, [net.voters[0]!])
      const other = net.say(liar, { agreements: said(B, [first(0), first(1), first(3)]) }, [net.voters[1]!, net.voters[2]!])
      await net.quiet()
      if (before) net.give(net.voters[0]!, other)
      await net.run(120_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(B), hex(B), hex(B)])
      net.stop()
    }
  })

  it.each([4, 7])('within one turn of %i proposers, though a liar tells each something else in every step, and votes were lost', async size => {
    for (let seed = 1; seed <= 6; seed++) {
      const net = network(size), all = [...net.voters.keys()], voters = net.of(...all), question = place(`account/${seed}`), liar = seed % size, live = all.filter(i => i !== liar)
      let n = seed, lossy = true, highest = 0
      const random = () => { n = (n * 1_103_515_245 + 12_345) % 2 ** 31; return n / 2 ** 31 }
      net.cut = () => lossy && random() < 0.4
      await split(net, question, voters, all.map(i => i === liar ? null : i % 2 === 0 ? A : B), live)
      const lied = net.say(net.voters[liar]!, { places: [{ ...question, entry: B }] })
      const told = new Set<string>()
      // The logs of all come to hold the same, once a second
      let due = net.clock.time
      const lie = () => {
        if (net.clock.time >= due) { due = net.clock.time + 1_000; net.exchange(); net.clock.after(1_000, () => undefined) }
        const named = [...net.voters[live[0]!]!.log.values()].filter(v => v.places.length > 0).map(v => v.id)
        for (const { by, agreements } of [...net.signed]) if (by !== liar) for (const { try: round } of agreements) {
          highest = Math.max(highest, round)
          for (const to of live) for (const step of ['propose', 'prevote', 'precommit'] as const) {
            if (told.has(`${round}/${to}/${step}`)) continue
            told.add(`${round}/${to}/${step}`)
            const answer = random() < 0.5 ? A : B
            net.say(net.voters[liar]!, { agreements: [step === 'propose' ? { ...question, try: round, step, answer, backed: null, votes: named, span: null } : { ...question, try: round, step, answer: random() < 0.3 ? null : answer }] }, [net.voters[to]!])
          }
        }
        return everyone(net, question, live)()
      }
      expect(lied.length).toBeGreaterThan(0)
      await net.run(5_000, lie)
      lossy = false
      const atHeal = highest
      await net.run(600_000, lie)
      expect(new Set(answers(net, question, live)).size, `seed ${seed}`).toBe(1)
      expect(answers(net, question, live)).not.toContain(null)
      expect(Math.max(...live.map(i => net.voters[i]!.agreed.get(questionKey(DOMAIN, question))!.try)), `seed ${seed}`).toBeLessThanOrEqual(atHeal + size)
      for (const i of live) expect(net.saidTwice(i)).toEqual([])
      net.stop()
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
    net.stop()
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
    net.stop()
  })

  it.each(['before', 'after'] as const)('through a crash right %s a vote is stored: it says nothing else afterwards', async crash => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters)
    for (const i of [0, 1, 2, 3]) await net.start(i)
    net.voters[0]!.crash = crash
    for (const [i, entry] of [A, A, B, B].entries()) net.say(net.voters[i]!, { places: [{ ...question, entry }] })
    net.ask(question, voters)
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
    net.stop()
  })

  it.each([[0, 'before it opens the question'], [500, 'before it opens the question'], [0, 'before it says anything'], [70, 'before it says anything'], [500, 'before it says anything'], [0, 'while it votes'], [500, 'while it votes']])('says nothing more on what its key spoke on somewhere else, in try %i, %s', async (n, when) => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(0, voters), next = net.placeWhere(1, voters, 'account/ben'), me = net.voters[0]!
    for (const i of [0, 1, 2, 3]) await net.start(i)
    const elsewhere = () => net.say(me, { agreements: [{ ...question, try: n, step: 'prevote', answer: B }] })
    if (when === 'before it opens the question') elsewhere()
    else {
      // Without first votes it has nothing to say yet
      net.ask(question, voters)
      await net.quiet()
      expect(me.driver!.status(question)).toMatchObject({ phase: 'deciding', error: null })
      if (when === 'before it says anything') elsewhere()
      // Nobody hears it, so nothing is agreed yet
      else net.cut = (a, b) => a === 0 && b !== 0
    }
    await split(net, question, voters, [A, A, B, B])
    if (when === 'while it votes') {
      await net.run(100, () => net.signed.some(v => v.by === 0 && v.agreements.length > 0))
      expect(net.signed.some(v => v.by === 0 && v.agreements.length > 0)).toBe(true)
      net.cut = () => false
      elsewhere()
    }
    const said = () => net.signed.filter(v => v.by === 0).flatMap(v => v.agreements)
    await net.quiet()
    const before = said().length
    await net.run(60_000, everyone(net, question, [1, 2, 3]))
    expect(said().length).toBe(before)
    expect(answers(net, question, [0, 1, 2, 3])).not.toContain(null)
    // Its journal was an old copy, and on what comes after its new entry it may vote. If it spoke since the start, somebody else has its key
    expect(me.driver!.error?.slice(0, 26) ?? null).toBe(when === 'while it votes' ? 'CONSENSUS_SIGNED_ELSEWHERE' : null)
    me.afterLoss.add(next.topic)
    await split(net, next, voters, [null, A, B, B])
    await net.run(60_000, everyone(net, next, [0, 1, 2, 3]))
    expect(said().some(a => a.topic === next.topic)).toBe(when !== 'while it votes')
    net.stop()
  })

  it('and tells the application, though what it is asked for fails a few times', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada'), all = [0, 1, 2, 3]
    for (const i of all) for (const call of ['agreed', 'handOn', 'propose', 'judge']) net.failing.set(`${call}/${i}`, 2)
    await split(net, question, voters, [A, A, B, B])
    await net.run(120_000, everyone(net, question, all))
    expect(new Set(answers(net, question, all)).size).toBe(1)
    expect(answers(net, question, [0])).not.toEqual([null])
    // Then also what the others may lack goes out
    await net.run(60_000)
    for (const i of all) expect(net.failing.get(`handOn/${i}`)).toBe(0)
    for (const i of all) expect(net.voters[i]!.driver!.status(question)).toMatchObject({ phase: 'agreed', error: null })
    net.stop()
  })

  describe('says one thing only', () => {
    const named = (net: VoteNetwork, by: number, question: VoteQuestion) => net.signed.filter(v => v.by === by).flatMap(v => v.places).filter(p => questionKey(DOMAIN, p) === questionKey(DOMAIN, question)).map(p => hex(p.entry))

    it.each(['before', 'after'] as const)('as its first word, through a crash right %s that vote is stored', async crash => {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada'), me = net.voters[0]!
      for (const i of [0, 1, 2, 3]) await net.start(i)
      const old = net.drive(me, voters)
      me.crash = crash
      expect(await old.first(question, voters, () => A)).toEqual(A)
      for (let i = 0; i < 10; i++) await new Promise(resolve => setTimeout(resolve, 5))
      expect(named(net, 0, question)).toEqual(crash === 'before' ? [] : [hex(A)])
      old.close()
      await net.start(0, {})
      // Something earlier came meanwhile
      expect(await net.drive(me, voters).first(question, voters, () => filled(0x01))).toEqual(A)
      await net.quiet()
      expect(named(net, 0, question)).toEqual([hex(A)])
      // Nor does it say it again
      expect(await me.driver!.first(question, voters, () => B)).toEqual(A)
      await net.quiet()
      expect(named(net, 0, question)).toEqual([hex(A)])
      net.stop()
    })

    it.each([['an old copy of its journal', false], ['no journal any more', true]])('and with %s nothing, until something comes after an entry it wrote since', async (_, lost) => {
      const net = network(4), voters = net.of(0, 1, 2, 3), all = [0, 1, 2, 3], question = net.placeWhere(0, voters), next = net.placeWhere(1, voters, 'account/ben'), later = net.placeWhere(2, voters, 'account/cleo'), me = net.voters[0]!
      for (const i of all) await net.start(i)
      const old = new MemoryBytesStore()
      for (const key of await me.store.keys('')) await old.put(key, (await me.store.get(key))!)
      for (const i of all) await net.drive(net.voters[i]!, voters).first(question, voters, () => i < 2 ? A : B)
      // It stops in the middle of the question, and nobody can settle that without it
      net.cut = (a, b) => a === 3 || b === 3
      net.ask(question, voters)
      await net.run(2_000)
      me.driver!.close()
      const said = () => net.signed.filter(v => v.by === 0).length, before = said()
      expect(before).toBeGreaterThan(1)
      me.store = lost ? new MemoryBytesStore() : old
      me.log.clear()
      me.last = null
      me.agreed.clear()
      await net.start(0, lost ? { create: 'lost' } : {})
      net.cut = () => false
      net.exchange()
      expect(await me.driver!.first(question, voters, () => B)).toBeNull()
      const number = me.number
      expect(number).toMatch(/^[0-9a-f]{64}$/u)
      // The others go on without it, also on what it can't have seen: nothing shows that yet
      net.ask(next, voters)
      await me.driver!.settled()
      expect(me.driver!.status(next)).toMatchObject({ phase: 'lost', error: null })
      await split(net, next, voters, [null, A, B, B])
      await net.run(120_000, () => everyone(net, question, all)() && everyone(net, next, all)())
      for (const q of [question, next]) {
        expect(answers(net, q, all)).not.toContain(null)
        expect(new Set(answers(net, q, all)).size).toBe(1)
      }
      expect(said()).toBe(before)
      // Another start changes nothing in that
      me.driver!.close()
      await net.start(0, {})
      me.afterLoss.add(later.topic)
      expect(await net.drive(me, voters).first(next, voters, () => A)).toBeNull()
      expect(await me.driver!.first(later, voters, () => A)).toEqual(A)
      await split(net, later, voters, [null, A, B, B])
      await net.run(60_000, everyone(net, later, all))
      expect(me.number).toBe(number)
      expect(net.signed.filter(v => v.by === 0).slice(before).flatMap(v => [...v.places, ...v.agreements]).map(q => q.topic)).not.toEqual([])
      expect(net.signed.filter(v => v.by === 0).slice(before).flatMap(v => [...v.places, ...v.agreements]).every(q => q.topic === later.topic)).toBe(true)
      expect(net.saidTwice(0)).toEqual([])
      net.stop()
    })

    it.each([
      ['at once when enough answer', 4, [], 0],
      ['not while too few of them answer', 4, [2, 3], null],
      ['after half a minute with one of three away', 3, [2], 30_000],
      ['not when the only other one is away', 2, [1], null],
      ['not with only four of seven, however long it waits', 7, [4, 5, 6], null],
      ['after five seconds when nobody else votes or answers', 1, [], 5_000],
    ])('after a start %s', async (_, count, silent, after) => {
      const net = network(count), voters = net.of(...net.voters.keys()), question = place('account/ada'), began = net.clock.time
      for (const i of silent) net.silent.add(i)
      for (const v of net.voters) await net.start(v.index)
      let at: number | null = null
      const word = net.drive(net.voters[0]!, voters).first(question, voters, () => { at = net.clock.time - began; return A })
      net.ask(question, voters)
      await net.quiet()
      expect(net.voters[0]!.driver!.status(question)!.phase).toBe(after === 0 ? 'deciding' : 'asking')
      await net.run(10 * 60_000, () => at !== null)
      expect(at).toBe(after)
      if (after !== null) expect(await word).toEqual(A)
      expect(net.signed.filter(v => v.by === 0).length).toBe(after === null ? 0 : 1)
      // Two of three are enough for a first word, which nobody counts as an answer, and never for an agreement
      await net.run(10 * 60_000)
      expect(net.voters[0]!.driver!.status(question)!.phase === 'asking').toBe(after === null || after === 30_000)
      net.stop()
      if (after === null) return
      // Whoever holds the log can answer the one that votes alone
      if (count === 1) {
        const two = network(2), alone = two.of(0)
        for (const v of two.voters) await two.start(v.index)
        expect(await two.drive(two.voters[0]!, alone).first(question, alone, () => A)).toEqual(A)
        expect(two.clock.time).toBe(began)
        two.stop()
      }
    })
  })

  it('and new voters have no say until a closing by the ones before is shown, up to where they begin', async () => {
    const net = network(6), old = net.of(0, 1, 2, 3), now = net.since(START + DAY, 2, 3, 4, 5), later = net.since(START + 2 * DAY, 0, 1), question = place('account/ada', now.from)
    await net.start(2)
    const driver = net.drive(net.voters[2]!, old), shown = net.close(old, now.from)
    expect(() => { driver.open(question, now, 0) }).toThrow('AGREEMENT_SEGMENT')
    expect(() => driver.first(question, now, () => A)).toThrow('AGREEMENT_SEGMENT')
    const refused: [SignerSegment<string>, typeof shown][] = [
      // Too few of the old ones, up to another time than agreed, or up to where nobody begins
      [now, { ...shown, votes: shown.votes.slice(1, 3) }],
      [now, { ...shown, closing: { ...shown.closing!, count: 1 } }],
      [now, net.close(old, now.from - 1)],
      [{ ...now, from: now.from + 1 }, shown],
      // By the new ones themselves, or by some nobody knows here
      [now, net.close({ ...now, from: START }, now.from)],
      [later, net.close(now, later.from)],
    ]
    for (const [voters, by] of refused) expect(() => { driver.follow(voters, by) }).toThrow('AGREEMENT_SEGMENT')
    driver.follow(now, shown)
    driver.open(question, now, 0)
    driver.follow(later, net.close(now, later.from))
    driver.open(place('account/ada', later.from), later, 0)
    // Nor others for the same time
    expect(() => { driver.open(place('account/ben', now.from), net.since(now.from, 0, 1), 0) }).toThrow('AGREEMENT_SEGMENT')
    net.stop()
  })

  describe('across a step of the log', () => {
    const second: StepName = { number: 2, hash: '9a'.repeat(32) }, other: StepName = { number: 2, hash: '9d'.repeat(32) }

    it('whom the step names agree where everything goes on, without first words, and then have the say from there', async () => {
      const net = network(6), firstDay = { afterMs: START - 1, throughMs: START + DAY - 1 }, old = net.of(0, 1, 2, 3), named = net.since(0, 2, 3, 4, 5), question = goesOn(second)
      const digest = overClosing(firstDay, 0, HISTORY_START)
      net.closing = { answer: digest, span: firstDay }
      for (const v of net.voters) { await net.start(v.index); net.drive(v, old) }
      const now = { ...named, from: START + DAY }, next = place('account/ada', now.from, second)
      for (const v of net.voters) {
        // Not before the step is known, and nothing else before that is settled
        expect(() => { v.driver!.open(question, named, 0) }).toThrow('AGREEMENT_SEGMENT')
        v.driver!.named(second, named)
        v.driver!.named(second, named)
        expect(() => { v.driver!.named(second, net.since(0, 0, 1)) }).toThrow('AGREEMENT_SEGMENT')
        expect(() => { v.driver!.open(next, now, 0) }).toThrow('AGREEMENT_SEGMENT')
        expect(() => v.driver!.first({ ...question, topic: 'steps' }, named, () => A)).toThrow('AGREEMENT_FIRST')
      }
      net.ask(question, named)
      await net.run(60_000, () => net.voters.every(v => net.answer(v.index, question) !== null))
      expect(net.voters.map(v => net.answer(v.index, question))).toEqual(net.voters.map(() => hex(digest)))
      expect(net.signed.every(v => v.places.length === 0)).toBe(true)
      expect(net.signed.flatMap(v => v.agreements.map(a => a.step === 'propose' ? a.votes.length : 0)).every(n => n === 0)).toBe(true)
      // The answer shows from where they have the say, under their own step alone
      const d = net.voters[2]!.driver!, agreed = net.voters[2]!.agreed.get(questionKey(DOMAIN, question))!
      const shown = { voters: named, question, closing: { span: firstDay, count: 0, root: HISTORY_START }, votes: agreed.votes.map(id => net.voters[2]!.log.get(hex(id))!) }
      for (const wrong of [{ ...now, from: now.from + 1 }, { ...net.since(now.from, 0, 1) }]) expect(() => { d.follow(wrong, shown) }).toThrow('AGREEMENT_SEGMENT')
      expect(() => { d.follow(now, { ...shown, question: { ...question, under: other, after: hexToBytes(other.hash) } }) }).toThrow('AGREEMENT_SEGMENT')
      d.follow(now, shown)
      d.open(next, now, 0)
      expect(() => { d.open(place('account/ada', now.from), now, 0) }).toThrow('AGREEMENT_SEGMENT')
      expect(() => { d.open(place('account/ada', now.from, other), now, 0) }).toThrow('AGREEMENT_SEGMENT')
      net.stop()
    })

    it('goes on from the start where nothing is closed yet, and only from there', () => {
      const net = network(4), old = net.of(0, 1, 2, 3), named = net.since(0, 0, 1, 2), d = net.drive(net.voters[0]!, old), question = goesOn(second)
      d.named(second, named)
      const votes = [0, 1, 2].map(i => net.read(net.sign(net.voters[i]!, { agreements: [{ ...question, try: 0, step: 'precommit', answer: HISTORY_START }] }))!), shown = { voters: named, question, closing: null, votes }
      expect(() => { d.follow({ ...named, from: START + 1 }, shown) }).toThrow('AGREEMENT_SEGMENT')
      d.follow({ ...named, from: START }, shown)
      d.open(place('account/ada', START, second), { ...named, from: START }, 0)
      net.stop()
    })

    it('a voter on both sides gives another word on the same place, in a vote of its own, and doesn\'t lie', async () => {
      const net = network(4), old = net.of(0, 1, 2, 3), named = net.since(0, 0, 1, 2, 3), before = place('account/ada'), after = place('account/ada', START, second)
      for (const v of net.voters) {
        await net.start(v.index)
        const d = net.drive(v, old), question = goesOn(second)
        d.named(second, named)
        d.follow(old, { voters: named, question, closing: null, votes: net.voters.slice(0, 3).map(o => net.read(net.sign(o, { agreements: [{ ...question, try: 0, step: 'precommit', answer: HISTORY_START }] }))!) })
      }
      // Both at once: two votes, since one is given under one step
      const words = net.voters.flatMap(v => [v.driver!.first(before, old, () => v.index < 2 ? A : B), v.driver!.first(after, old, () => B)])
      net.ask(before, old)
      net.ask(after, old)
      await net.run(60_000, () => net.voters.every(v => net.answer(v.index, before) !== null && net.answer(v.index, after) !== null))
      expect((await Promise.all(words)).map(w => hex(w!).slice(0, 2))).toEqual(net.voters.flatMap(v => [v.index < 2 ? 'a1' : 'b1', 'b1']))
      expect(new Set(net.voters.map(v => net.answer(v.index, before))).size).toBe(1)
      expect(net.voters.map(v => net.answer(v.index, after))).toEqual(net.voters.map(() => hex(B)))
      for (const v of net.voters) { expect(v.lies).toEqual([]); expect(net.saidTwice(v.index)).toEqual([]) }
      for (const v of net.signed) expect(new Set([...v.places, ...v.agreements].map(q => q.under.number)).size).toBeLessThanOrEqual(1)
      net.stop()
    })

    it('one that leaves a question says nothing more on it, and goes on where it was when it comes back', async () => {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(3, voters)
      for (const i of [0, 1, 2]) { await net.start(i); net.say(net.voters[i]!, { places: [{ ...question, entry: i === 0 ? A : B }] }) }
      net.ask(question, voters)
      await net.run(100)
      net.voters[0]!.driver!.leave(question)
      const said = net.signed.filter(v => v.by === 0).length
      await net.run(60_000)
      expect(net.signed.filter(v => v.by === 0).length).toBe(said)
      expect(net.answer(1, question)).toBeNull()
      net.voters[0]!.driver!.open(question, voters, 0)
      await net.run(10 * 60_000, () => net.answer(0, question) !== null)
      expect([0, 1, 2].map(i => net.answer(i, question))).toEqual([0, 1, 2].map(() => net.answer(0, question)))
      expect(net.answer(0, question)).not.toBeNull()
      expect(net.saidTwice(0)).toEqual([])
      net.stop()
    })
  })

  it('with the turn to propose moving on by one with every place, whatever the entries are', () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), at = (turn: number, after: Uint8Array) => net.first({ ...place('account/ada'), after }, voters, turn)
    const four = [0, 1, 2, 3].map(turn => at(turn, filled(turn)))
    expect([...four].sort()).toEqual([0, 1, 2, 3])
    // Whoever writes there can choose what the history is, and changes nothing by it
    for (let n = 0; n < 40; n++) expect(at(n, filled(n + 7))).toBe(four[n % 4])
    net.stop()
  })

  describe('at the pace of its voters', () => {
    /** Places in turn. Voters give their first words through the driver, and `liar` its own `late` ms later, with a proposal if it `proposes`. How long each took, and its try. */
    async function places(net: VoteNetwork, count: number, liar: number | null = null, late: (n: number) => number | null = () => null, proposes = false, before: (n: number) => void = () => undefined) {
      const voters = net.of(0, 1, 2, 3), honest = [0, 1, 2, 3].filter(i => i !== liar), took: { by: number; ms: number; try: number }[] = []
      for (const i of honest) await net.start(i)
      for (let n = 0; n < count; n++) {
        before(n)
        const here = { ...place('account/ada'), after: filled(n + 1) }, from = net.clock.time, wait = late(n)
        for (const i of honest) void net.drive(net.voters[i]!, voters).first(here, voters, () => i < 2 ? A : B)
        if (wait !== null) net.clock.after(wait, () => { net.say(net.voters[liar!]!, { places: [{ ...here, entry: B }], ...proposes ? { agreements: [{ ...here, try: 0, step: 'propose' as const, answer: B, backed: null, votes: [filled(1)], span: null }] } : {} }) })
        await net.quiet()
        net.ask(here, voters, n)
        await net.run(120_000, everyone(net, here, honest))
        expect(new Set(answers(net, here, honest)).size).toBe(1)
        expect(answers(net, here, [honest[0]!])).not.toEqual([null])
        took.push({ by: net.first(here, voters, n), ms: net.clock.time - from, try: net.voters[honest[0]!]!.agreed.get(questionKey(DOMAIN, here))!.try })
        // What is still under way
        await net.run(8_000)
      }
      net.stop()
      return took
    }

    it('one on a slower line gets its proposal through, one on a far slower line leaves it to the others', async () => {
      for (const [ms, tries] of [[1_000, 0], [2_500, 1]] as const) {
        const net = network(4)
        for (const i of [0, 1, 2]) net.slow.set(i, 400)
        net.slow.set(3, ms)
        const took = (await places(net, 12)).slice(4)
        expect(took.filter(t => t.by === 3).map(t => t.try)).toEqual([tries, tries])
        expect(took.filter(t => t.by !== 3).map(t => t.try)).toEqual([0, 0, 0, 0, 0, 0])
      }
    })

    it.each([
      ['speaks as late as it can', () => 7_000, true, 1_200],
      ['is late every other time', (n: number) => n % 8 < 4 ? 7_000 : 0, true, 1_200],
      ['is silent every other time', (n: number) => n % 8 < 4 ? null : 7_000, true, 1_200],
      // Its votes say 1.2 s, and each silent turn halves that
      ['votes in time and never proposes', () => 400, false, 600],
    ])('a liar that %s holds up a place for a while that the others set', async (_, late, proposes, most) => {
      const net = network(4)
      for (const i of [0, 1, 2]) net.slow.set(i, 200)
      const all = await places(net, 24, 3, late, proposes)
      const held = all.slice(4).filter(t => t.by === 3).map(t => t.ms)
      expect(held).toHaveLength(5)
      // The others need 400 ms there and back, so nobody gets more than 1.2 s. On top come 1 s until all give up the try, and 0.6 s for the next one
      for (const ms of held) expect(ms).toBeLessThanOrEqual(most + 1_600)
      for (const t of all.slice(4)) if (t.by !== 3) expect(t.ms).toBe(800)
    })

    it('and when all lines are ten times slower at once, an answer still comes, and the next one in the first try', async () => {
      const net = network(4), pace = (ms: number) => { for (const i of [0, 1, 2, 3]) net.slow.set(i, ms) }
      const took = await places(net, 8, null, undefined, false, n => { pace(n < 5 ? 200 : 2_000) })
      expect(took.slice(0, 5).map(t => t.try)).toEqual([0, 0, 0, 0, 0])
      expect(took.slice(6).map(t => t.try)).toEqual([0, 0])
    })
  })

  it('waits less and less for one that says nothing, never gives it no chance, and waits for it as before once it proposes', async () => {
    const net = network(4), voters = net.of(0, 1, 2, 3), live = [0, 1, 2], took: number[] = []
    let turn = 0
    for (const i of live) net.slow.set(i, 500)
    const next = async () => {
      const question = { ...place('account/ada'), after: filled(++turn) }, from = net.clock.time
      await split(net, question, voters, [A, A, B, null], live, turn)
      return { question, from, by: net.first(question, voters, turn) }
    }
    const silent = async (turns: number) => {
      for (let n = 0; n < turns; n++) {
        const { question, from, by } = await next()
        await net.run(60_000, everyone(net, question, live))
        if (by === 3) took.push(net.clock.time - from)
      }
    }
    await silent(24)
    // Votes take as long as before, only the wait for a proposal gets shorter
    expect(took[0]).toBeGreaterThanOrEqual(3_000)
    expect(took.at(-1)).toBe(took[0]! - 2_500)
    expect(took.length).toBeGreaterThan(4)
    const { question } = await next(), most = took[0]!
    net.say(net.voters[3]!, { agreements: [{ ...question, try: 40, step: 'propose', answer: A, backed: null, votes: [filled(1)], span: null }] })
    await net.run(60_000, everyone(net, question, live))
    took.length = 0
    await silent(4)
    expect(took).toEqual([most])
    net.stop()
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
    net.follow(old, now)
    net.ask(today, now)
    await net.run(60_000, () => everyone(net, before, [0, 1, 2, 3, 4, 5])() && everyone(net, today, [0, 1, 2, 3, 4, 5])())
    for (const q of [before, today]) {
      const all = answers(net, q, [0, 1, 2, 3, 4, 5])
      expect(new Set(all).size).toBe(1)
      expect([hex(A), hex(B)]).toContain(all[0])
    }
    for (const i of [0, 1, 2, 3, 4, 5]) expect(net.saidTwice(i)).toEqual([])
    net.stop()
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
      again.stop()
    }
    net.stop()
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
      net.stop()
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
    net.stop()
  })

  it('on a closing and its time, which a liar can name wrongly beside the right answer', async () => {
    const net = network(5), voters = net.of(0, 1, 2, 3), span = { afterMs: START - 1, throughMs: START + DAY }
    net.closing = { answer: A, span }
    const question: VoteQuestion = { under: NO_STEP, topic: null, after: filled(0), from: START }
    let turn = 0
    while (net.first(question, voters, turn) !== 3) turn++
    for (const i of [0, 1, 2, 4]) await net.start(i)
    net.say(net.voters[0]!, { places: [{ ...place('account/ada'), entry: A }] })
    await net.quiet()
    const some = net.voters[0]!.log.values().next().value!.id
    net.say(net.voters[3]!, { agreements: [{ ...question, try: 0, step: 'propose', answer: A, backed: null, votes: [some], span: { ...span, throughMs: span.throughMs + 1 } }] })
    net.ask(question, voters, turn)
    await net.run(60_000, everyone(net, question, [0, 1, 2, 4]))
    // The onlooker too, though it heard the wrong time first
    for (const i of [0, 1, 2, 4]) expect([...net.voters[i]!.agreed.values()]).toMatchObject([{ answer: A, span }])
    net.stop()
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
    net.stop()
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
      net.stop()
    })

    it('looks again by itself, in case nobody told it', async () => {
      const { net, question, v } = await asked(x => x.cannotJudge), began = net.clock.time
      v.cannotJudge.clear()
      await net.run(10_000, everyone(net, question, [0, 1, 2]))
      expect(net.clock.time).toBe(began + 1_000)
      expect([...v.agreed.values()][0]).toMatchObject({ answer: A, try: 0 })
      net.stop()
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
      net.stop()
    })

    // One is away, or a liar that says no at once in every try. The engine's record has room for a limited number of them
    it.each([[[1], false], [[0, 1, 2], false], [[1], true], [[0, 1, 2], true]])('waits for a week, and answers as soon as it can, whoever proposes by then: %j can\'t judge, with a liar: %s', async (lacking, lies) => {
      for (const first of [0, 1, 2, 3]) {
        const net = network(4), voters = net.of(0, 1, 2, 3), question = net.placeWhere(first, voters), live = [0, 1, 2]
        for (const i of lacking) net.voters[i]!.cannotJudge.add(0xa1)
        if (lies) net.naysayers.add(3)
        await split(net, question, voters, [A, A, A, null], live)
        await net.run(7 * DAY)
        for (const i of live) {
          expect(net.voters[i]!.driver!.status(question)).toMatchObject({ phase: 'deciding', error: null })
          expect(net.voters[i]!.driver!.status(question)!.try).toBeLessThan(64)
        }
        for (const i of lacking) { net.voters[i]!.cannotJudge.clear(); net.voters[i]!.driver!.poke() }
        // One try with a proposer who is away takes over a minute by then
        await net.run(5 * 60_000, everyone(net, question, live))
        expect(answers(net, question, live)).toEqual([hex(A), hex(A), hex(A)])
        net.stop()
      }
    }, 120_000)

    it('keeps its tries for a week when two of seven can\'t judge and two lie, and answers within a day after that', async () => {
      const net = network(7), voters = net.of(0, 1, 2, 3, 4, 5, 6), question = net.placeWhere(0, voters), live = [0, 1, 2, 3, 4]
      for (const i of [3, 4]) net.voters[i]!.cannotJudge.add(0xa1)
      for (const i of [5, 6]) net.naysayers.add(i)
      await split(net, question, voters, [A, A, A, A, A, null, null], live)
      await net.run(7 * DAY)
      for (const i of live) expect(net.voters[i]!.driver!.status(question)).toMatchObject({ phase: 'deciding', error: null })
      expect(net.voters[0]!.driver!.status(question)!.try).toBeLessThan(64)
      for (const i of [3, 4]) { net.voters[i]!.cannotJudge.clear(); net.voters[i]!.driver!.poke() }
      await net.run(DAY + 60 * 60_000, everyone(net, question, live))
      expect(answers(net, question, live)).toEqual(live.map(() => hex(A)))
      net.stop()
    }, 120_000)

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
      net.say(net.voters[6]!, { agreements: [{ ...question, try: 0, step: 'propose', answer: far, backed: null, votes: named.sort((a, b) => hex(a) < hex(b) ? -1 : 1), span: null }] })
      await net.run(60_000, everyone(net, question, live))
      expect(answers(net, question, live)).toEqual(Array(6).fill(hex(change)))
      net.stop()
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
      net.stop()
    })

    it('never takes one whose author may not write there, though it comes first', async () => {
      const net = network(4), voters = net.of(0, 1, 2, 3), question = place('account/ada'), stranger = filled(0x01)
      net.strangers.add(0x01)
      await split(net, question, voters, [A, B, stranger, null], [0, 1, 2])
      await net.run(60_000, everyone(net, question, [0, 1, 2]))
      expect(answers(net, question, [0, 1, 2])).toEqual([hex(A), hex(A), hex(A)])
      net.stop()
    })
  })
})
