import { give } from './entries.fixture.js'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { finalTexts, orderedLog, TIMES } from './ordered-log.fixture.js'
import { giveVotes } from './votes.fixture.js'

/** What is left of a log when the one machine that orders it is gone or stolen, by who makes its authority final. */

describe('the one machine that orders a log is gone', () => {
  it('and made the authority final too: the owner can name another, and nothing turns final any more', async () => {
    const { clock, a, w, q, n, write, gossip, settle, replace } = await orderedLog(({ orderer }) => notaryPolicy(orderer, TIMES))
    const before = await write(w, 'before')
    await gossip(a, w, q, n)
    await settle(a, w, q, n)
    expect([a, w, n].map(s => s.factStatus('notes', before))).toEqual(['final', 'final', 'final'])

    // The orderer is lost here
    const cut = a.finality(AUTHORITY_DOMAIN).finalThroughMs, { height } = a.finality('notes').sequence!
    await replace(true)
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
    await replace(false)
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
    await replace(false)
    const after = await write(w, 'after')
    await gossip(a, w, n, s2)
    await settle(a, w, n, s2)
    expect([a, w, n, s2].map(s => s.factStatus('notes', after))).toEqual(['final', 'final', 'final', 'final'])
  }, 120_000)

  it('and a thief went on with it: the next orderer goes on from the newest batch it is shown, and whoever holds a later one goes back', async () => {
    for (const shown of [true, false]) {
      const { clock, a, w, q, n, write, gossip, settle, replace } = await orderedLog(({ owner }) => notaryPolicy(owner, TIMES))
      await write(w, 'before')
      await gossip(a, w, q, n)
      await settle(a, w, q, n)
      const { height } = a.finality('notes').sequence!

      // Only the writer sees what the stolen key orders now; from the owner both have the closings alone
      const stolen = await write(w, 'stolen')
      await write(a, 'after')
      clock.t += TIMES.slackMs + 10
      await a.publishVotes()
      for (const s of [w, q]) await giveVotes(a, s)
      await gossip(w, q)
      await q.publishBatches()
      await gossip(w, q)
      expect(w.factStatus('notes', stolen)).toBe('final')
      expect(w.finality('notes').sequence!.height).toBeGreaterThan(height)

      if (shown) await gossip(w, n)
      await replace(false)
      await settle(a, n)
      await gossip(a, w, n)
      await settle(a, w, n)
      for (const s of [a, w, n]) expect(finalTexts(s)).toEqual(shown ? ['before', 'stolen', 'after'] : ['before', 'after', 'stolen'])
    }
  }, 120_000)
})
