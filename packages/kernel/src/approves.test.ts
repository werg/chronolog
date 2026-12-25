import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { describe, expect, it } from 'vitest'
import { DomainFoldEngine, type AuthorityOracle, type DomainProgram, type FoldRow } from './domain-fold.js'
import { entryBy } from './entry.fixture.js'
import { readEntry, signDrafts, type LogEntry } from './log-entry.js'

const LOG = 'a1'.repeat(32), OTHER = 'a2'.repeat(32), PLAIN = 'b1'.repeat(32), ASKS = 'b2'.repeat(32), seed = new Uint8Array(32).fill(7)
const authority: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }) }
/** Counts its commands. `send` sends one to `asks`. */
const counts = (hash: string, calls: string[], more: Partial<DomainProgram> = {}): DomainProgram => ({
  hash, ...more,
  reduce(state, command, _, { topic }) {
    calls.push(`${topic}:${command}`)
    return { state: { n: ((state as { n?: number }).n ?? 0) + 1 }, ...(command === 'send' ? { applies: [{ topic: 'asks', commands: [{ command: 'add', arguments: {} }] }] } : {}) }
  },
})
function device() {
  const calls: string[] = [], e = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['plain', 'asks'], logId: LOG })
  e.registerProgram(counts(PLAIN, calls)); e.registerProgram(counts(ASKS, calls, { approves: true, takesFrom: ['plain'], instanceCommands: ['add'] }))
  e.bindInitial('plain', PLAIN, {}); e.bindInitial('asks', ASKS, {}); e.bindTemplate('each/*', ASKS)
  let at = 1_000
  const fold = async (...entries: LogEntry[]) => (await e.fold(entries.map((entry): FoldRow => ({ entry, authority, authorityPosition: entry.head.at! })))).map(o => o.reason ?? o.status)
  const says = (approved: boolean, ...of: [string, string][]) => entryBy(seed, at++, { log: LOG, approved, commands: of.map(([topic, command]) => ({ topic, command, input: {} })) })
  return { e, calls, fold, says }
}

describe('a topic that takes only what its author was asked about', () => {
  it('is changed by an approved entry, and by no other', async () => {
    const { e, calls, fold, says } = device()
    expect(['plain', 'asks', 'each/one', 'nothing'].map(t => e.approves(t))).toEqual([false, true, true, false])
    expect(await fold(says(false, ['asks', 'add']), says(false, ['each/one', 'add']))).toEqual(['ENTRY_NEEDS_APPROVAL:asks', 'ENTRY_NEEDS_APPROVAL:each/one'])
    expect([calls, e.getTopicState('asks'), e.topics.has('each/one')]).toEqual([[], {}, false])
    expect(await fold(says(true, ['asks', 'add']), says(true, ['each/one', 'add']), says(false, ['plain', 'add']))).toEqual(['accepted', 'accepted', 'accepted'])
    expect([e.getTopicState('asks'), e.getTopicState('each/one'), e.getTopicState('plain')]).toEqual([{ n: 1 }, { n: 1 }, { n: 1 }])
  })
  it('is not reached through another topic, and then nothing of the entry counts', async () => {
    const { e, fold, says } = device()
    expect(await fold(says(false, ['plain', 'send']))).toEqual(['ENTRY_NEEDS_APPROVAL:asks'])
    expect(await fold(says(false, ['plain', 'add'], ['asks', 'add']))).toContain('ENTRY_NEEDS_APPROVAL:asks')
    expect([e.getTopicState('plain'), e.getTopicState('asks')]).toEqual([{}, {}])
    expect(await fold(says(true, ['plain', 'send']))).toEqual(['accepted'])
    expect(e.getTopicState('asks')).toEqual({ n: 1 })
  })
  it('takes no approval from another log', async () => {
    const { e, fold } = device(), me = { signingSeed: seed, publicKey: mldsa65PublicKeyFromSeedSync(seed) }
    const [there] = signDrafts(me, [{ log: hexToBytes(OTHER), domain: 'app', at: 1_000, request: { id: 'r' }, commands: [{ topic: 'asks', command: 'add', input: {} }], family: bytesToHex(hexToBytes(OTHER)), approved: true }])
    const here = readEntry(signDrafts(me, [{ log: hexToBytes(LOG), domain: 'app', at: 1_001, takes: there!, approved: true }])[0]!)
    expect(here.takes?.entry.approved).toBe(true)
    expect(await fold(here)).toEqual(['ENTRY_NEEDS_APPROVAL:asks'])
    expect(e.getTopicState('asks')).toEqual({})
  })
})
