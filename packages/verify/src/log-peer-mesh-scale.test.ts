import { describe, expect, it } from 'vitest'
import { closePagesAfterEach, expectedLinks, meshPage, held } from '../../peer-session/src/log-peer-mesh-fixture.js'

/**
 * The peer mesh at a size where it is not a full mesh: twelve members, each linked to its ring
 * neighbourhood (at most eight), and a fact crossing the ring in several hops while every other
 * member's service pull is paused. Compared against the overlay the members compute.
 */
closePagesAfterEach()

describe('the peer mesh of twelve members', () => {
  it('links each of twelve members to at most eight others, and facts cross the ring in several hops', async () => {
    const n = 12
    const page = await meshPage(n)
    const members = Array.from({ length: n }, (_, i) => i)
    const wanted = expectedLinks(page, members)
    await expect.poll(() => page.network.links(), { timeout: 90_000, interval: 250 }).toEqual(wanted)
    const degree = new Map<number, number>()
    for (const pair of page.network.links()) for (const end of pair.split('|')) degree.set(Number(end), (degree.get(Number(end)) ?? 0) + 1)
    expect(Math.max(...degree.values())).toBeLessThanOrEqual(8)
    expect(wanted.length).toBeLessThan((n * (n - 1)) / 2) // Not a full mesh
    for (const app of page.apps) expect(app.peers.list().length).toBeLessThanOrEqual(8)
    for (let i = 1; i < n; i++) page.gates[i]!.paused = true
    await page.apps[0]!.write('feed', 'add', 'ring')
    await page.apps[0]!.sync()
    const ids = held(page.apps[0]!, 'feed')
    for (let i = 1; i < n; i++) await expect.poll(() => [...ids].every(id => held(page.apps[i]!, 'feed').has(id)), { timeout: 30_000 }).toBe(true)
  }, 240_000)

})

it('bounds unanswered node requests across cancellations and restores capacity on replies', async () => {
  const { PeerFactLink, memoryFrameLanePair, encodePeerFactMessage, PEER_NODE_WANT_HASHES } =
    await import('../../peer-session/src/log-peer-facts.js')
  const page = await meshPage(2, { mesh: false })
  const [lane, remote] = memoryFrameLanePair()
  const stop = new AbortController()
  const link = new PeerFactLink({
    session: page.apps[0]!.session, lane, peerMayRead: () => true, selfReads: () => true,
    initiator: false, signal: stop.signal, peerKey: page.apps[1]!.identity.publicKeyHex,
  })
  const batch = (n: number) => Array.from({ length: PEER_NODE_WANT_HASHES }, (_, i) =>
    (n * PEER_NODE_WANT_HASHES + i).toString(16).padStart(64, '0'))
  link.start()
  try {
    for (let i = 0; i < 33; i++) {
      const cancel = new AbortController()
      const answer = link.fetchNodes(batch(i), { signal: cancel.signal })
      cancel.abort()
      expect(await answer).toEqual([])
    }
    await expect.poll(() => link.stats.sentMessages).toBeGreaterThanOrEqual(32)
    expect(link.stats.sentMessages).toBe(32)
    const joined = link.fetchNodes(batch(0))
    const refill = batch(33).slice(0, 4)
    const queued = refill.map(hash => link.fetchNodes([hash]))
    await remote.send(encodePeerFactMessage({ v: 2, t: 'node-none', hashes: batch(0) }))
    expect(await joined).toEqual([])
    await expect.poll(() => link.stats.sentMessages).toBe(36)
    await remote.send(encodePeerFactMessage({ v: 2, t: 'node-none', hashes: refill }))
    expect(await Promise.all(queued)).toEqual([[], [], [], []])
  } finally { stop.abort() }
})
