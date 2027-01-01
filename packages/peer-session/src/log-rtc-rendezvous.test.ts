import type { PrincipalId } from '@chronolog/canonical'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { LOG_RTC_SIGNAL_TOPIC, logPeerSignaling } from './log-rtc.js'
import type { LogApplicationSession } from './log-application.js'

const LOG_ID = '11'.repeat(32)
const A = 'aa'.repeat(32) as PrincipalId
const B = 'bb'.repeat(32) as PrincipalId
const SESS_A = '0'.repeat(31) + 'a'
const SESS_B = '0'.repeat(31) + 'b'

type WireEvent = { authorId: PrincipalId; session: string; payload: unknown; sentAtMs: number; to: PrincipalId }

/** In-memory signal bus delivering frames between A and B after `rttHalfMs`. */
function bus(rttHalfMs: number) {
  const listeners = new Map<PrincipalId, Array<(event: WireEvent) => void>>()
  const frames: WireEvent[] = []
  function appFor(id: PrincipalId, session: string): LogApplicationSession {
    const life = new AbortController()
    return {
      id,
      logId: LOG_ID,
      signal: life.signal,
      canPeerLink: () => true,
      signals: {
        session,
        async send(topic: string, payload: unknown, opts?: { to?: PrincipalId }) {
          if (topic !== LOG_RTC_SIGNAL_TOPIC || !opts?.to) return { seq: 1 }
          const event: WireEvent = { authorId: id, session, payload, sentAtMs: Date.now(), to: opts.to }
          frames.push(event)
          setTimeout(() => {
            for (const fn of listeners.get(opts.to!) ?? []) fn(event)
          }, rttHalfMs)
          return { seq: frames.length }
        },
        subscribe(opts?: { signal?: AbortSignal }) {
          const queue: WireEvent[] = []
          let wake: (() => void) | null = null
          const onEvent = (e: WireEvent) => { queue.push(e); const w = wake; wake = null; w?.() }
          const list = listeners.get(id) ?? []
          list.push(onEvent)
          listeners.set(id, list)
          const cleanup = () => {
            const cur = listeners.get(id)
            if (cur) listeners.set(id, cur.filter(fn => fn !== onEvent))
            const w = wake; wake = null; w?.()
          }
          opts?.signal?.addEventListener('abort', cleanup, { once: true })
          return {
            async *[Symbol.asyncIterator]() {
              try {
                for (;;) {
                  while (queue.length > 0) yield queue.shift()!
                  if (opts?.signal?.aborted) return
                  await new Promise<void>(resolve => { wake = resolve; if (opts?.signal?.aborted || queue.length > 0) resolve() })
                  wake = null
                }
              } finally { cleanup() }
            },
          }
        },
      },
    } as unknown as LogApplicationSession
  }
  return { appA: appFor(A, SESS_A), appB: appFor(B, SESS_B), frames }
}

afterEach(() => { vi.useRealTimers() })

describe('logPeerSignaling fast rendezvous', () => {
  it('completes simultaneous hello(peerNonce: null) rendezvous without sleeping for the 1,000 ms retry timer', async () => {
    vi.useFakeTimers()
    const { appA, appB } = bus(10)
    const stop = new AbortController()
    const sigA = logPeerSignaling(appA, B, stop.signal, SESS_B, { kem: false })
    const sigB = logPeerSignaling(appB, A, stop.signal, SESS_A, { kem: false })
    let sentAt = -1
    const start = Date.now()
    const sending = sigA.send({ type: 'offer', sdp: 'v=0' }).then(() => { sentAt = Date.now() - start })
    // Previously, simultaneous hellos stalled until the 1,000 ms retry timer fired.
    await vi.advanceTimersByTimeAsync(150)
    await sending
    expect(sentAt).toBeGreaterThanOrEqual(0)
    expect(sentAt).toBeLessThan(150)
    void sigA.close()
    void sigB.close()
    stop.abort()
  })

  it('fixes the dialer in 1 RTT when the answerer passes initialPeerNonce from the triggering hello', async () => {
    vi.useFakeTimers()
    const { appA, appB, frames } = bus(10)
    const stop = new AbortController()
    const sigA = logPeerSignaling(appA, B, stop.signal, SESS_B, { kem: false })
    // Let A's first hello reach the bus, then answer with A's nonce.
    await vi.advanceTimersByTimeAsync(10)
    const helloNonce = (frames[0]!.payload as { nonce: string }).nonce
    const sigB = logPeerSignaling(appB, A, stop.signal, SESS_A, { kem: false }, helloNonce)
    let sentAt = -1
    const start = Date.now()
    const sending = sigA.send({ type: 'offer', sdp: 'v=0' }).then(() => { sentAt = Date.now() - start })
    await vi.advanceTimersByTimeAsync(50)
    await sending
    // B's very first hello carries peerNonce === helloNonce -> A fixes in 10 ms (half-RTT)!
    expect(sentAt).toBeGreaterThanOrEqual(0)
    expect(sentAt).toBeLessThan(50)
    void sigA.close()
    void sigB.close()
    stop.abort()
  })
})
