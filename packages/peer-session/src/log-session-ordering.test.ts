import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { give } from './entries.fixture.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { withPasskey } from './ordering-step.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'
import { admitAs, ending } from './authority-page.fixture.js'

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const SLACK = 200, WINDOW = 1_000

/** A log whose sequencer orders `list`, with a writer and one more, both admins of that topic alone, and nothing on its way. */
async function log() {
  const clock = { t: 1_000_000 }, [owner, writer, other, sequencer] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const here = [{ role: 'admin', target: 'topic:list' }]
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 }, signers: withPasskey(owner),
    settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, { windowMs: WINDOW, intervalMs: 0, quietMs: 0 }) } },
    initialAuthority: [...admitAs(writer.publicKeyHex, 'writer', undefined, here), ...admitAs(other.publicKeyHex, 'writer', undefined, here), ...admitAs(sequencer.publicKeyHex, 'reader')],
  })
  const [a, w, q] = [owner, writer, sequencer].map(identity => new LogSession({
    logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), gatherMs: 0, programs: [LIST],
    initialBindings: [{ topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t,
  })) as [LogSession, LogSession, LogSession], all = [a, w, q]
  const gossip = async () => { for (const [i, one] of all.entries()) for (const two of all.slice(i + 1)) await reconcilePeerSessions(one, two) }
  /** `ms` pass and the sequencer does what is due. `votes`: so do those who close the authority. */
  const pass = async (ms: number, votes: boolean) => {
    clock.t += ms
    await gossip()
    if (votes) { for (const s of all) await s.publishVotes(); await gossip() }
    for (const s of all) await s.publishBatches()
    await gossip()
  }
  const write = (text: string) => w.authorCommand({ topic: 'list', command: 'add', input: text })
  const accepted = () => q.finalCommands('/', { limit: 100 }).filter(c => c.parts.every(p => p.outcome === 'accepted')).map(c => (c.parts[0] as { input: unknown }).input)
  await give(a, AUTHORITY_DOMAIN, entries)
  await gossip()
  clock.t += 10
  await write('first')
  for (let i = 0; i < 2; i++) await pass(SLACK + 10, true)
  expect(accepted()).toEqual(['first'])
  return { clock, a, q, writer, other, pass, write, accepted }
}

describe('whether entries go alike before and after a change of the authority', () => {
  // A program may ask for the rights of its author at its topic, and for anybody's anywhere
  it.each([['its author', 'writer'], ['somebody else', 'other']] as const)('they don\'t where %s loses a right at the topic and nothing on the page: they wait until the change is final', async (_, who) => {
    const { clock, a, q, pass, write, accepted, ...people } = await log()
    clock.t += 5
    expect(await a.submitAuthority(ending(a.authority!.latest().registers, `pid:${people[who].id}`, 'admin', 'topic:list'))).toMatchObject({ ok: true })
    const changedMs = a.authority!.latestTimeMs, { height } = q.finality().sequence!
    clock.t += 5
    await write('x')
    await pass(1, false)
    expect([q.finality().sequence!.height, accepted()]).toEqual([height, ['first']])
    for (let i = 0; i < 2; i++) await pass(SLACK + 10, true)
    expect(accepted()).toEqual(['first', 'x'])
    expect(q.sequenceCertificates().at(-1)!.batch.authorityMs).toBeGreaterThanOrEqual(changedMs)
  }, 120_000)

  it('they do where nobody loses or gains one, or only somebody the log didn\'t know', async () => {
    const { clock, a, pass, write, accepted } = await log()
    clock.t += 5
    expect(await a.submitAuthority([{ relation: 'display_name', displayName: 'somebody' }])).toMatchObject({ ok: true })
    expect(await a.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'writer', undefined, [{ role: 'admin', target: 'topic:list' }]))).toMatchObject({ ok: true })
    clock.t += 5
    await write('x')
    await pass(1, false)
    expect(accepted()).toEqual(['first', 'x'])
  }, 120_000)
})
