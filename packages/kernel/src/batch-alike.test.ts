import { expect, it } from 'vitest'
import { DomainFoldEngine, type DomainProgram, type FoldRow } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import type { EntryDraft } from './log-entry.js'
import type { GuestStanding, LogRules } from './log-rules.js'
import { openRules } from './log-rules.fixture.js'
import { SET_REDUCER, type TopicIntroducer } from './own-topics.js'
import type { BatchCommand, BatchDomainProgram } from './topic-tree.js'

/** A command of a batch program comes to the same on every device: run with its neighbours, or beside the other commands of its entry. */
const REDUCER = '3'.repeat(64), BATCH = '5'.repeat(64), LAW = '7'.repeat(64)
const counter: DomainProgram = { hash: REDUCER, reduce: state => ({ state: (state as number) + 1 }) }
const introducer: TopicIntroducer = {
  decide: () => ({ own: { programHash: REDUCER, program: null, owner: 'ada', with: null, revision: 0, sealed: false, below: 'writers' }, state: 0 }),
  program: () => counter,
}
const adder = (ran: BatchCommand[] = []): BatchDomainProgram => ({
  hash: BATCH,
  bound: inputs => inputs.map(() => ({ fuel: 1, uses: [{ name: 'duel/vault', how: 'add' as const }], signers: [] })),
  run: (commands, _states, _sinceMs, done) => {
    for (const command of commands) {
      ran.push(command)
      done({ code: 'accepted', stage: 'program', fuel: 1, answer: new Uint8Array(), states: [], adds: [['duel/vault', command.input]] })
    }
    return Promise.resolve()
  },
  merge: (_topic, state, adds) => ({ root: new Uint8Array(32).fill((state?.root[0] ?? 0) + adds.length), top: null }),
})
const limits = { windowMs: 60_000, perKey: 1, perAccount: 1, perDomain: 1, maxEntryBytes: 10_000, perNewKey: 1, newKeyMs: 0 }
const guest: GuestStanding = { account: null, limits }
const ann = new Uint8Array(32).fill(33)
const engine = (batch = adder()) => {
  const e = new DomainFoldEngine({ domain: 'app', label: 'public', logId: 'b'.repeat(64), introducer })
  e.registerProgram(batch)
  return e
}
const row = (n: number, draft: EntryDraft, rules: LogRules): FoldRow => ({ entry: entryBy(ann, 1000 + n, draft), rules })
const put = (n: number): NonNullable<EntryDraft['commands']> => [{ topic: 'duel/vault', command: 'put', input: Uint8Array.of(n) }]

it('whether the program of a topic above it is loaded yet changes nothing', async () => {
  const first = engine()
  await first.fold([row(1, { commands: [{ topic: 'duel', command: SET_REDUCER, input: {} }] }, openRules())])
  first.bindBatch(['duel/vault'], BATCH)
  // It took the state over, and with it a topic whose program it hasn't run
  const second = engine()
  second.start(first.rows())
  expect([first.hasProgram(REDUCER), second.hasProgram(REDUCER)]).toEqual([true, false])

  // A guest's, which such a program counts by itself, and one that says and expects what it can't: of two refusals both name the same
  const asGuest = openRules({ admit: () => ({ guest }) })
  const rows = [row(2, { commands: put(1) }, asGuest), row(3, { commands: put(2) }, asGuest),
    row(4, { commands: put(3), says: [{ relation: 'grant', value: 5 }], expects: [{ topic: 'duel', entry: 'c'.repeat(64) }] }, asGuest)]
  const [a, b] = await Promise.all([first, second].map(async e => { const out = await e.fold(rows); await e.mergeAdds(); return { out, state: e.exportState() } }))
  expect(a!.out.map(o => o.reason ?? o.status)).toEqual(['accepted', 'accepted', 'ENTRY_SAYS'])
  expect(b).toEqual(a)
  expect(a!.state.guests).toBeUndefined()
  expect(a!.state.authorLastOps.map(([, entry]) => entry)).toEqual([rows[1]!.entry.id])
})

it('beside other commands it is told of shown laws by the entry\'s place too', async () => {
  const ran: BatchCommand[] = [], e = engine(adder(ran)), asked: string[][] = []
  e.registerProgram(counter)
  e.bindInitial('notes', REDUCER, 0)
  e.bindBatch(['duel/vault'], BATCH)
  const rules = openRules({ lawShown: (program, law, topic) => { asked.push([program, law, topic]); return null } })
  const out = await e.fold([row(1, { commands: [{ topic: 'notes', command: 'add', input: {} }, ...put(1)] }, rules), row(2, { commands: put(2) }, rules)])
  expect(out.map(o => o.reason ?? o.status)).toEqual(['accepted', 'accepted', 'accepted'])
  expect(ran.map(command => command.lawShown?.(BATCH, LAW))).toEqual([false, false])
  expect(asked).toEqual([[BATCH, LAW, 'duel/vault'], [BATCH, LAW, 'duel/vault']])
})
