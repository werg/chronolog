import { describe, expect, it } from 'vitest'
import { closePagesAfterEach, meshPage, query } from './log-peer-mesh-fixture.js'

/** Members whose page has no WebRTC: the mesh must back off, not keep the relay busy. */
closePagesAfterEach()

describe('a page mesh where no link can open', () => {
  it('keeps rendezvous signals bounded by the redial backoff, and facts still arrive from the service', async () => {
    const page = await meshPage(3, { workers: [0, 1, 2], unlinkable: [0, 1, 2] })
    const relayed: { topic: string; at: number }[] = []
    const previous = page.service.signalListener
    page.service.signalListener = (logId, signal) => { relayed.push({ topic: signal.topic, at: Date.now() }); previous?.(logId, signal) }
    const started = Date.now()
    await new Promise(resolve => setTimeout(resolve, 20_000))
    const elapsedMs = Date.now() - started
    const rendezvous = relayed.filter(signal => signal.topic !== 'chronolog:presence').length
    console.log(`unlinkable mesh: ${rendezvous} rendezvous signals in ${elapsedMs} ms (${(rendezvous / 3 / (elapsedMs / 60_000)).toFixed(1)} per member-minute)`)
    expect(page.network.links()).toEqual([])
    await page.apps[0]!.write('feed', 'add', 'hello')
    await page.apps[0]!.sync()
    await page.apps[2]!.sync()
    expect(await query(page.apps[2]!, 'feed')).toEqual(['hello'])
    // Redial backoff 1 s doubling to 8 s (the fixture's): over 20 s each of the 6 ordered pairs dials
    // and answers at most ~6 times each, a hello per attempt (before the fix: ~1,000, a hello ping-pong)
    expect(rendezvous).toBeLessThan(6 * 6 * 4)
  }, 120_000)
})
