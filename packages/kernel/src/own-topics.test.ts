import { openRules } from './log-rules.fixture.js'
import { expect, it } from 'vitest'
import { DomainFoldEngine, type DomainProgram, type FoldedFact, type FoldRow } from './domain-fold.js'
import type { LogRules } from './log-rules.js'
import { entryBy } from './entry.fixture.js'
import { SET_REDUCER, type TopicIntroducer } from './own-topics.js'

const PROGRAM = '3'.repeat(64)
const oracle: LogRules = openRules({}, 10_000)
const counter: DomainProgram = { hash: PROGRAM, reduce: state => ({ state: (state as number) + 1 }) }
const introducer: TopicIntroducer = {
  decide: () => ({ own: { programHash: PROGRAM, program: null, owner: 'ada', with: null, revision: 0, sealed: false, below: 'owner' }, state: 0 }),
  program: () => counter,
}
const engine = () => new DomainFoldEngine({ domain: 'app', label: 'public', logId: 'b'.repeat(64), introducer })
const seed = new Uint8Array(32).fill(21)
const row = (n: number, command: string): FoldRow => ({ entry: entryBy(seed, 1000 + n, { commands: [{ topic: 'duel', command, input: {} }] }), rules: oracle })

it('an engine that takes over what introduced a topic, without running it, has the topic\'s program for the next command', async () => {
  const introduces = row(1, SET_REDUCER), first = engine()
  let kept: FoldedFact | undefined
  await first.fold([{ ...introduces, committed: folded => { kept = folded } }])
  expect(kept?.outcomes.map(o => o.status)).toEqual(['accepted'])

  const second = engine()
  await second.fold([{ ...introduces, folded: kept! }, row(2, 'add')])
  expect([second.getTopicState('duel'), second.ownTopic('duel')?.owner]).toEqual([1, 'ada'])
})
