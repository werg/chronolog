import { written } from '../../peer-session/src/entries.fixture.js'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  createLogIdentity,
  DomainFoldEngine,
  ProgramRejectedError,
  type AuthorityOracle,
  type DomainProgram,
  type AuthoredEntry,
  stateRootOf,
} from '@chronolog/peer-session'

/**
 * Layer 3: optimistic concurrency on page-log writes. A write that assumes topics' last writes
 * (`UnsignedFact.assumes`) is refused whole exactly when one of them moved: whatever the order of
 * writes, the assumptions (the true last write, a stale one, `null`) and the parts (several topics
 * in one write, a part the program refuses), each write is accepted iff every assumption names the
 * topic's last accepted write in the reference model and its parts succeed, and a topic moves only
 * by an accepted write. A checkpoint (`exportState` into a fresh engine) carries the last writes,
 * so a reader starting from it decides every later write as a full replay does.
 */
const TOPICS = ['a', 'b', 'c'] as const
type Topic = (typeof TOPICS)[number]

interface Step {
  readonly topics: readonly Topic[]
  /** Per assumed topic: the true last write, an earlier stale one, or never written. */
  readonly assumes: readonly { readonly topic: Topic; readonly kind: 'current' | 'stale' | 'null' }[]
  /** The program refuses the write's first part. */
  readonly refused: boolean
}

const stepArb: fc.Arbitrary<Step> = fc.record({
  topics: fc.uniqueArray(fc.constantFrom(...TOPICS), { minLength: 1, maxLength: 2 }),
  assumes: fc.uniqueArray(
    fc.record({ topic: fc.constantFrom(...TOPICS), kind: fc.constantFrom('current' as const, 'stale' as const, 'null' as const) }),
    { maxLength: 2, selector: a => a.topic },
  ),
  refused: fc.boolean(),
})

const program: DomainProgram = {
  hash: 'f'.repeat(64),
  reduce(state, _command, input) {
    if ((input as { refuse?: boolean }).refuse === true) throw new ProgramRejectedError('refused')
    return { state: [...((state as unknown[] | null) ?? []), (input as { n: number }).n] }
  },
}
const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'unmetered' }) }
const logId = bytesToHex(sha256Sync(utf8('verify:page-log-assumptions')))
const author = createLogIdentity()

function engine(): DomainFoldEngine {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: [...TOPICS], logId })
  e.registerProgram(program)
  for (const t of TOPICS) e.bindInitial(t, program.hash, [])
  return e
}

const apply = (e: DomainFoldEngine, fact: AuthoredEntry) =>
  e.fold([{ entry: fact.said, authority, authorityPosition: 0 }])

describe('page-log assumptions refuse a write exactly when its topic moved', () => {
  it('matches the reference model, and a checkpoint carries the last writes', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(stepArb, { minLength: 1, maxLength: 12 }), fc.nat(), async (steps, cutSeed) => {
        const full = engine()
        const cut = cutSeed % (steps.length + 1)
        let resumed: DomainFoldEngine | null = cut === 0 ? engine() : null
        // The reference model: each topic's last accepted write, and every write ever accepted per topic
        const last = new Map<Topic, string>()
        const history = new Map<Topic, string[]>()
        const facts: AuthoredEntry[] = []
        for (const [i, step] of steps.entries()) {
          const expects = step.assumes.map(a => {
            const seen = history.get(a.topic) ?? []
            const entry = a.kind === 'null' ? null
              : a.kind === 'current' ? (last.get(a.topic) ?? null)
              // A stale assumption: a write the topic had before its last one, else one it never had
              : (seen.length >= 2 ? seen[seen.length - 2]! : bytesToHex(sha256Sync(utf8(`never:${i}`))))
            return { topic: a.topic, entry }
          })
          const fact = written(author, {
            logId, domain: 'app', at: i,
            commands: step.topics.map((topic, p) => ({ topic, command: 'add', input: { n: i, refuse: step.refused && p === 0 } })), expects,
          })
          facts.push(fact)
          const factId = fact.said.id
          const holds = expects.every(e => (last.get(e.topic) ?? null) === e.entry)
          const expected = holds && !step.refused
          const outcomes = await apply(full, fact)
          expect(outcomes.every(o => o.status === 'accepted')).toBe(expected)
          if (!holds) expect(outcomes.every(o => o.reason?.startsWith('ASSUMPTION_FAILED:') === true)).toBe(true)
          if (expected) {
            for (const t of step.topics) {
              last.set(t, factId)
              history.set(t, [...(history.get(t) ?? []), factId])
            }
          }
          for (const t of TOPICS) expect(full.getTopicLastOp(t)).toBe(last.get(t) ?? null)
          // A reader starting from a checkpoint taken after `cut` writes
          if (resumed !== null) await apply(resumed, fact)
          if (i + 1 === cut) {
            resumed = engine()
            resumed.importState(full.exportState())
          }
        }
        expect(stateRootOf(resumed!)).toBe(stateRootOf(full))
        for (const fact of facts.slice(cut)) {
          const id = fact.said.id
          for (let p = 0; p < fact.said.commands.length; p++) expect(resumed!.getOutcome(id, p)?.status).toBe(full.getOutcome(id, p)?.status)
        }
      }),
      { numRuns: 60 },
    )
  }, 300_000)

  it('commits the last writes in the state root, so replicas that disagree on them disagree on the root', async () => {
    const one = engine()
    const two = engine()
    const write = (n: number) => written(author, { logId, domain: 'app', at: n, commands: [{ topic: 'a', command: 'add', input: { n: 0 } }] })
    await apply(one, write(1))
    await apply(two, write(2))
    // The same state, written by different writes
    expect(one.getTopicState('a')).toEqual(two.getTopicState('a'))
    expect(stateRootOf(one)).not.toBe(stateRootOf(two))
  })
})
