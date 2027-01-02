import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, NO_STEP } from '@chronolog/canonical'
import { historyClosed, type AgreementStep } from '@chronolog/kernel'
import { committeePolicy, resolveSettlement, type Stretch } from '../../peer-session/src/log-anchors.js'
import { oneGroup } from '../../peer-session/src/member-groups.js'
import { PlaceHistories } from '../../peer-session/src/place-histories.js'
import { closingFrom, closingUpTo } from '../../peer-session/src/periods.js'
import { judgeSettlement, proposeSettlement } from '../../peer-session/src/place-voter.js'
import type { TopicEntry } from '../../peer-session/src/topic-histories.js'
import type { AgreeingVote } from '../../peer-session/src/vote-agreements.js'
import { placeKey, VoteBook, type Vote } from '../../peer-session/src/vote-book.js'

const id = (kind: number, n: number) => kind.toString(16).padStart(2, '0').repeat(4) + n.toString(16).padStart(8, '0').repeat(7)
const FROM = 60_000, TIMES = { everyMs: 60_000, waitMs: 2_000, aheadMs: 5_000, unknownMs: 1_000, decidingMs: 300, exchangeMs: 400 }, TOPIC = 'account/ada'
const entries = [1, 2, 3].map((n): TopicEntry => ({ id: id(0xe0, n), atMs: FROM + 10_000 * n, writes: [TOPIC] }))
const entryOf = (is: string) => entries.find(e => e.id === is)
const members = (n: number) => Array.from({ length: n }, (_, i) => id(0xa0, i))
// Who votes is said beside it, so whose key this is doesn't matter
const POLICY = resolveSettlement(committeePolicy(['ab'.repeat(1952)], 'majority', { equivocators: 0 }))!
const stretchOf = (n: number, liars: number): Stretch => ({
  from: FROM, untilMs: Number.POSITIVE_INFINITY, policy: POLICY, voters: { from: FROM, signers: members(n), liars },
})
const reader = (stretch: Stretch) => new PlaceHistories({ times: TIMES, startsMs: FROM, groupsAt: ms => ms >= FROM ? oneGroup(stretch) : null, entryOf })
const place = { under: NO_STEP, topic: TOPIC, after: historyClosed(FROM - 1), from: FROM }
/** A voter's only vote: `word` is an entry's number, 0 for having closed. `story` tells apart what a liar shows to different people. */
const vote = (by: string, word: number, story: number): Vote => ({
  id: id(0xb0 + story, Number.parseInt(by.slice(-8), 16)), by, after: null, atMs: FROM + 90_000, under: NO_STEP, lists: [], also: [], root: null, closed: word === 0 ? FROM + 59_999 : null,
  ...word === 0 ? {} : { places: [{ key: placeKey(place), topic: TOPIC, entry: entries[word - 1]!.id }] },
})
const bookOf = (votes: readonly Vote[]) => { const book = new VoteBook(); for (const v of votes) book.add(v); return book }

const setting = fc.record({
  size: fc.constantFrom(...[[4, 1], [5, 1], [6, 1], [7, 2], [8, 2], [11, 2], [13, 4]].map(([n, l]) => ({ n: n!, l: l! }))),
  // Mostly for one of two, or no run would come near an answer
  words: fc.array(fc.oneof({ weight: 6, arbitrary: fc.integer({ min: 0, max: 1 }) }, { weight: 1, arbitrary: fc.integer({ min: 2, max: 3 }) }), { minLength: 13, maxLength: 13 }),
  lies: fc.array(fc.tuple(fc.integer({ min: 0, max: 3 }), fc.integer({ min: 0, max: 3 })), { minLength: 4, maxLength: 4 }),
  // Who proposes and who reads: whose votes each has, and which story of each liar
  holds: fc.array(fc.record({ has: fc.array(fc.integer({ min: 0, max: 5 }), { minLength: 13, maxLength: 13 }), story: fc.array(fc.nat({ max: 1 }), { minLength: 4, maxLength: 4 }) }), { minLength: 5, maxLength: 5 }),
})

describe('the histories that votes show', () => {
  it('have one answer in each place, by votes or settled, whatever a reader lacks and whatever liars showed it', async () => {
    let byVotes = 0, bySettlement = 0, listed = 0, runs = 0
    await fc.assert(fc.asyncProperty(setting, async ({ size: { n, l }, words, lies, holds }) => {
      if (++runs % 100 === 0) await new Promise(resolve => { setImmediate(resolve) })
      const stretch = stretchOf(n, l), who = members(n)
      const votesOf = ({ has, story }: (typeof holds)[number]) => who.flatMap((by, i) => has[i] === 0 ? [] : [i < l ? vote(by, lies[i]![story[i]!]!, story[i]!) : vote(by, words[i]!, 0)])
      const [proposer, ...readers] = holds, first = bookOf(votesOf(proposer!)), own = reader(stretch)
      own.read(first, [])
      const answers = new Set<string>(), note = (h: PlaceHistories): string | null => {
        const { last } = h.place(TOPIC)!, [entry] = h.history(TOPIC)
        const answer = entry === undefined || entry.closes === true ? last.atMs >= FROM ? 'closes' : null : entry.id
        if (answer !== null) answers.add(answer)
        return answer
      }
      if (note(own) !== null) byVotes++
      const at = own.answered(placeKey(place)) === undefined ? own.place(TOPIC)! : { ...own.place(TOPIC)!, question: place, key: placeKey(place), last: { id: '~', atMs: FROM - 1, writes: [TOPIC], closes: true as const }, closesMs: FROM + 59_999, sinceMs: FROM - 1 }
      const host = { histories: own, times: TIMES, entryOf, mayComeNext: () => ({ waitMs: 0 }) }
      const { question, number } = own.question(stretch), proposal = proposeSettlement(host, first, stretch, number, [at], null)
      let agreed: AgreeingVote[] = []
      if (proposal !== null) {
        expect(judgeSettlement(host, first, stretch, number, proposal)).toEqual({ verdict: 'valid' })
        const steps: AgreementStep[] = [{ ...question, try: 0, step: 'propose', backed: null, ...proposal }, { ...question, try: 0, step: 'precommit', answer: proposal.answer }]
        agreed = who.map((by, i) => ({ id: hexToBytes(id(0xc0, i)), by: hexToBytes(by), places: [], agreements: i === n - 1 ? steps : steps.slice(1) }))
        bySettlement++
        listed += proposal.settles!.places.length
      }
      for (const [i, r] of readers.entries()) {
        const named = proposal === null ? [] : proposal.votes.map(v => bytesToHex(v)), all = votesOf(r), h = reader(stretch)
        h.read(bookOf(all), [])
        if (note(h) !== null) byVotes++
        if (i % 2 === 0) continue
        // With the settlement it also gets the votes that one names
        const full = bookOf([...all, ...votesOf(proposer!).filter(v => named.includes(v.id) && !all.some(a => a.id === v.id))])
        h.read(full, agreed)
        const answer = note(h)
        if (proposal !== null) expect(answer).not.toBeNull()
      }
      expect([...answers].length, [...answers].join(' and ')).toBeLessThanOrEqual(1)
    }), { numRuns: 10_000 })
    expect(byVotes).toBeGreaterThan(300)
    expect(bySettlement).toBeGreaterThan(2_000)
    expect(listed).toBeGreaterThan(100)
  })

  it('go by a calendar that everybody works out alike', () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 1e6 }), fc.nat({ max: 1e13 }), (everyMs, ms) => {
      const times = { everyMs, waitMs: 0 }, next = closingFrom(times, ms), last = closingUpTo(times, ms)
      expect((next + 1) % everyMs).toBe(0)
      expect(next).toBeGreaterThanOrEqual(ms)
      expect(next - last).toBe(last === ms ? 0 : everyMs)
    }))
  })
})
