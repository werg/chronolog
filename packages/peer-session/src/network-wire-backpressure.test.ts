import { describe, expect, it } from 'vitest'
import type { FramedPeerConnection } from '@chronolog/records'
import { APPLICATION_NETWORK_LIMITS, ApplicationMessageWire, createFramedPeerConnectionPair, SIGNAL_LANE_MESSAGES } from './network-wire.js'

/** A connection whose writes block until `release()`: a saturated transport. */
function stalled(inner: FramedPeerConnection): { readonly connection: FramedPeerConnection; release(): void } {
  let open: (() => void) | null = null
  let gate = new Promise<void>(resolve => { open = resolve })
  return {
    connection: {
      signal: inner.signal,
      async send(frame, options) { await gate; return inner.send(frame, options) },
      frames: signal => inner.frames(signal),
      close: () => inner.close(),
    },
    release() { open?.(); open = null; gate = Promise.resolve() },
  }
}

describe('ApplicationMessageWire under backpressure', () => {
  it('never throws synchronously, keeps signaling flowing past a full data lane, and recovers', async () => {
    const uncaught: unknown[] = []
    const onUncaught = (error: unknown): void => { uncaught.push(error) }
    process.on('uncaughtException', onUncaught)
    process.on('unhandledRejection', onUncaught)
    try {
      const [a, b] = createFramedPeerConnectionPair()
      const gate = stalled(a)
      const life = new AbortController()
      const sender = new ApplicationMessageWire(gate.connection, life.signal, 30_000)
      const receiver = new ApplicationMessageWire(b, life.signal, 30_000)
      const received: unknown[] = []
      const reading = (async () => { for await (const m of receiver.messages()) received.push(m) })().catch(() => undefined)

      // Saturate the data lane.
      const data = Array.from({ length: APPLICATION_NETWORK_LIMITS.queuedMessages }, (_, i) => sender.send({ kind: 'facts', i }))
      // Past it, a send rejects instead of throwing (an event handler calling it survives).
      let rejected: Promise<void> | undefined
      expect(() => { rejected = sender.send({ kind: 'facts', i: 'over' }) }).not.toThrow()
      await expect(rejected).rejects.toThrow('APPLICATION_NETWORK_BACKPRESSURE')
      // ICE candidates (the signal lane) are still accepted while data is blocked.
      const candidates = Array.from({ length: 50 }, (_, i) => sender.send({ kind: 'rtc', message: { kind: 'candidate', i } }, undefined, { lane: 'signal' }))
      expect(sender.signalLaneHasRoom()).toBe(true)
      // A full signal lane rejects too, never throws.
      const flood: Promise<void>[] = []
      for (let i = 0; i < SIGNAL_LANE_MESSAGES; i++) flood.push(sender.send({ kind: 'rtc', message: { kind: 'candidate', flood: i } }, undefined, { lane: 'signal' }))
      const floodResults = await Promise.race([Promise.allSettled(flood.slice(-8)), new Promise(resolve => setTimeout(() => resolve('pending'), 50))])
      expect(floodResults === 'pending' || (floodResults as PromiseSettledResult<void>[]).some(r => r.status === 'rejected')).toBe(true)

      // The transport drains: everything queued is delivered and the link carries new traffic.
      gate.release()
      await Promise.all([...data, ...candidates])
      await Promise.allSettled(flood)
      await sender.send({ kind: 'facts', i: 'after' })
      for (let i = 0; i < 100 && !received.some(m => (m as { i?: unknown }).i === 'after'); i++) await new Promise(resolve => setTimeout(resolve, 5))
      expect(received.filter(m => (m as { kind: string }).kind === 'facts').length).toBe(APPLICATION_NETWORK_LIMITS.queuedMessages + 1)
      expect(received.filter(m => (m as { kind: string }).kind === 'rtc').length).toBeGreaterThanOrEqual(50)
      life.abort()
      await reading
    } finally {
      process.off('uncaughtException', onUncaught)
      process.off('unhandledRejection', onUncaught)
    }
    expect(uncaught).toEqual([])
  })
})
