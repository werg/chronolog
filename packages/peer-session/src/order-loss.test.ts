import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, admitAs, type AuthorityAssertion } from './datalog-authority.js'
import { anchorBinding, finalityBinding } from './domain-records.js'
import { committeePolicy, notaryPolicy, type SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'

/** What is left of a log when the one machine that orders it is gone or stolen, by who makes its authority final. */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const TIMES = { slackMs: 200, intervalMs: 0 } as const
const BATCHES = { windowMs: 10_000, intervalMs: 0 } as const

interface Keys { readonly orderer: string; readonly owner: string; readonly second: string }
/** An owner, a writer, an orderer (a device that also holds the key that orders) and a second machine that only closes; `authority` names who makes the authority final. */
async function orderedLog(authority: (keys: Keys) => SettlementPolicy) {
  const clock = { t: 1_000_000 }
  const [owner, writer, orderer, next, second] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const { genesis, facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: authority({ orderer: orderer.publicKeyHex, owner: owner.publicKeyHex, second: second.publicKeyHex }),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKeyOf(orderer).publicKeyHex, BATCHES) }],
    initialAuthority: [writer, orderer, next, second].flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const open = (identity: ReturnType<typeof createLogIdentity>) => new LogSession({
    logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), domains: genesis.domains, programs: [LIST],
    initialBindings: [{ domain: 'notes', topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t,
  })
  const [a, w, q, n, s2] = [open(owner), open(writer), open(orderer), open(next), open(second)]
  await a.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
  const write = async (s: LogSession, text: string) => (await s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text })).factId
  clock.t += 10
  const gossip = async (...on: LogSession[]) => { for (const [i, x] of on.entries()) for (const y of on.slice(i + 1)) await reconcilePeerSessions(x, y) }
  const settle = async (...on: LogSession[]) => {
    for (let round = 0; round < 4; round++) {
      clock.t += TIMES.slackMs + 10
      for (const s of on) await s.publishAnchors()
      await gossip(...on)
      for (const s of on) await s.publishBatches()
      await gossip(...on)
    }
  }
  await gossip(a, w, q, n, s2)
  /** The owner puts `next` in for the batches, from where the owner's chain stands, and with `closes` for the authority. */
  const replace = async (closes: boolean) => {
    const { height, head } = a.finality('notes').sequence!
    clock.t += 10
    const change: AuthorityAssertion[] = [
      ...(closes ? [{ relation: 'domain_finality' as const, domain: AUTHORITY_DOMAIN, verifier: anchorBinding(notaryPolicy(next.publicKeyHex, TIMES)) }] : []),
      { relation: 'domain_finality', domain: 'notes', verifier: finalityBinding(sequencerPolicy(orderingKeyOf(next).publicKeyHex, { ...BATCHES, start: { height, head } })) },
    ]
    return a.submitAuthority(change)
  }
  return { clock, a, w, q, n, s2, write, gossip, settle, replace }
}

describe('the one machine that orders a log is gone', () => {
  it('and made the authority final too: the owner can name another, and nothing turns final any more', async () => {
    const { clock, a, w, q, n, write, gossip, settle, replace } = await orderedLog(({ orderer }) => notaryPolicy(orderer, TIMES))
    const before = await write(w, 'before')
    await gossip(a, w, q, n)
    await settle(a, w, q, n)
    expect([a, w, n].map(s => s.factStatus('notes', before))).toEqual(['final', 'final', 'final'])

    // The orderer is lost here
    const cut = a.finality(AUTHORITY_DOMAIN).finalThroughMs, { height } = a.finality('notes').sequence!
    expect(await replace(true)).toMatchObject({ ok: true })
    const after = await write(w, 'after')
    await gossip(a, w, n)
    await settle(a, w, n)
    clock.t += 30 * 86_400_000
    await settle(a, w, n)
    for (const s of [a, w, n]) {
      expect(s.finality(AUTHORITY_DOMAIN).finalThroughMs).toBe(cut)
      expect(s.finality('notes').sequence!.height).toBe(height)
      expect(s.factStatus('notes', after)).toBe('provisional')
    }
  }, 120_000)

  it('and the owner makes the authority final: the next orderer goes on', async () => {
    const { a, w, q, n, write, gossip, settle, replace } = await orderedLog(({ owner }) => committeePolicy([owner], 1, TIMES))
    const before = await write(w, 'before')
    await gossip(a, w, q, n)
    await settle(a, w, q, n)
    expect(a.factStatus('notes', before)).toBe('final')
    expect(await replace(false)).toMatchObject({ ok: true })
    const after = await write(w, 'after')
    await gossip(a, w, n)
    await settle(a, w, n)
    expect([a, w, n].map(s => s.factStatus('notes', after))).toEqual(['final', 'final', 'final'])
  }, 120_000)

  it('and the owner alone makes the authority final: while the owner is away, nothing turns final', async () => {
    const { a, w, q, write, gossip, settle } = await orderedLog(({ owner }) => notaryPolicy(owner, TIMES))
    const payment = await write(w, 'payment')
    await gossip(w, q)
    await settle(w, q)
    expect(q.factStatus('notes', payment)).toBe('provisional')
    await gossip(a, w, q)
    await settle(a, w, q)
    expect([a, w, q].map(s => s.factStatus('notes', payment))).toEqual(['final', 'final', 'final'])
  }, 120_000)

  it('and two of three close the authority: it runs without the owner, and is saved without the orderer', async () => {
    const { a, w, q, n, s2, write, gossip, settle, replace } = await orderedLog(({ orderer, second, owner }) => committeePolicy([orderer, second, owner], 2, TIMES))
    const before = await write(w, 'before')
    await gossip(w, q, s2)
    await settle(w, q, s2)
    expect([w, q, s2].map(s => s.factStatus('notes', before))).toEqual(['final', 'final', 'final'])

    // The orderer is lost here; the owner comes back
    await gossip(a, w, n, s2)
    await settle(a, w, n, s2)
    expect(await replace(false)).toMatchObject({ ok: true })
    const after = await write(w, 'after')
    await gossip(a, w, n, s2)
    await settle(a, w, n, s2)
    expect([a, w, n, s2].map(s => s.factStatus('notes', after))).toEqual(['final', 'final', 'final', 'final'])
  }, 120_000)

  it('and a thief went on with it: nobody can go back below the thief\'s batches, not even the owner', async () => {
    const { a, w, q, n, s2, write, gossip, settle, replace } = await orderedLog(({ orderer, second, owner }) => committeePolicy([orderer, second, owner], 2, TIMES))
    await write(w, 'before')
    await gossip(a, w, q, n, s2)
    await settle(a, w, q, n, s2)
    const { height } = a.finality('notes').sequence!

    // Only the writer and the second machine see what the stolen key orders now
    const stolen = await write(w, 'stolen')
    await gossip(w, q, s2)
    await settle(w, q, s2)
    expect(w.factStatus('notes', stolen)).toBe('final')
    expect(w.finality('notes').sequence!.height).toBeGreaterThan(height)

    // The owner names the next orderer from the last batch the owner knows. Until that is final, the
    // others' devices show the thief's batch to the owner's too, and it follows
    expect(await replace(false)).toMatchObject({ ok: true })
    const after = await write(w, 'after')
    await gossip(a, w, n, s2)
    await settle(a, w, n, s2)
    for (const s of [a, w, n, s2]) {
      expect(s.finality('notes').sequence!.waiting).toEqual({ kind: 'start', height })
      expect(s.factStatus('notes', after)).toBe('provisional')
    }
  }, 120_000)
})
