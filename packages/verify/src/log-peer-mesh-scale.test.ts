import { describe, expect, it } from 'vitest'
import { closePagesAfterEach, expectedLinks, meshPage, receipted } from '../../peer-session/src/log-peer-mesh-fixture.js'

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
    const ids = receipted(page.apps[0]!, 'feed')
    for (let i = 1; i < n; i++) await expect.poll(() => [...ids].every(id => receipted(page.apps[i]!, 'feed').has(id)), { timeout: 30_000 }).toBe(true)
  }, 240_000)

})
