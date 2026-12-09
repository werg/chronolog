/**
 * Layer 3: page-log WebRTC signalling (`logPeerSignaling`, under `connectLogPeer` and
 * `connectWorkerLogPeer`) over an untrusted relay.
 *
 * The log service relays the `rtc` signals and may drop, duplicate, delay, reorder, rewrite or
 * inject them, and name any author. Whatever it does, what one member's signalling yields to the
 * WebRTC negotiation is an in-order subsequence, without repeats, of what the other member sent in
 * this attempt: never a message of an earlier attempt, a rewritten one, one claimed in the
 * member's name and signed by someone else, or one from a device the log does not let read.
 * A relay that only duplicates and delays (and keeps each sender's order) loses nothing: every
 * message arrives, in order. That is what makes the SDP, and the DTLS fingerprints in it, come from
 * the named member in this attempt, whichever process (a page's Worker or a native agent) signs.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { createLogIdentity } from '@chronolog/peer-session'
import { logPeerSignaling } from '@chronolog/peer-session/webrtc'
import type { LogApplicationSession } from '@chronolog/peer-session'

type Identity = ReturnType<typeof createLogIdentity>
interface Frame { readonly to: string; readonly authorId: string; readonly payload: unknown }
type Action = 'deliver' | 'drop' | 'duplicate' | 'delay' | 'rewrite' | 'impersonate' | 'replay'

const LOG_ID = 'ab'.repeat(32)
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** A relay that applies the adversary's actions in turn (then delivers), and remembers what it saw. */
function relay(actions: readonly Action[], mallory: Identity) {
  const inboxes = new Map<string, { push(frame: Frame): void }>()
  const seen: Frame[] = []
  let next = 0
  const deliver = (frame: Frame) => { inboxes.get(frame.to)?.push(frame) }
  const send = (frame: Frame) => {
    const action = actions[next++] ?? 'deliver'
    const wire = frame.payload as Record<string, unknown>
    seen.push(frame)
    switch (action) {
      case 'drop': return
      case 'duplicate': deliver(frame); deliver(frame); return
      case 'delay': setTimeout(() => deliver(frame), 30); return
      case 'rewrite': {
        // The same signature over another body, sequence number or nonce
        deliver({ ...frame, payload: { ...wire, seq: Number(wire.seq) + 1, body: { kind: 'rtc', message: { type: 'offer', sdp: 'forged' } } } })
        deliver(frame); return
      }
      case 'impersonate': {
        // Named as the sender, signed by a device the log does not let read
        deliver({ ...frame, payload: { ...wire, body: { kind: 'rtc', message: { type: 'offer', sdp: 'forged' } }, sig: 'aa'.repeat(3309) } })
        deliver({ ...frame, authorId: mallory.publicKeyHex, payload: { ...wire, from: mallory.publicKeyHex } })
        deliver(frame); return
      }
      case 'replay': {
        // Everything the relay saw before, again (earlier attempts included)
        for (const old of seen.slice(0, -1)) deliver(old)
        deliver(frame); return
      }
      default: deliver(frame)
    }
  }
  return {
    app(identity: Identity, readers: ReadonlySet<string>, lifetime: AbortSignal): LogApplicationSession {
      const queue: Frame[] = []
      let wake: (() => void) | null = null
      inboxes.set(identity.publicKeyHex, { push(frame) { queue.push(frame); wake?.() } })
      return {
        publicKeyHex: identity.publicKeyHex,
        identity,
        logId: LOG_ID,
        signal: lifetime,
        isReader: (key: string) => readers.has(key),
        signals: {
          async send(_topic: string, payload: unknown, options: { to: string }) {
            send({ to: options.to, authorId: identity.publicKeyHex, payload: JSON.parse(JSON.stringify(payload)) })
          },
          subscribe({ signal }: { signal: AbortSignal }) {
            return {
              async *[Symbol.asyncIterator]() {
                while (!signal.aborted) {
                  while (queue.length > 0) yield queue.shift()!
                  await new Promise<void>(resolve => { wake = resolve; signal.addEventListener('abort', () => resolve(), { once: true }) })
                  wake = null
                }
              },
            }
          },
        },
      } as unknown as LogApplicationSession
    },
  }
}

/** One attempt: Alice sends `count` messages to Bob; returns what Bob's signalling yielded. */
async function attempt(net: ReturnType<typeof relay>, alice: Identity, bob: Identity, readers: ReadonlySet<string>, tag: string, count: number) {
  const lifetime = new AbortController()
  const a = logPeerSignaling(net.app(alice, readers, lifetime.signal), bob.publicKeyHex, lifetime.signal)
  const b = logPeerSignaling(net.app(bob, readers, lifetime.signal), alice.publicKeyHex, lifetime.signal)
  const received: string[] = []
  const reading = (async () => {
    for await (const message of b.messages) received.push((message as { sdp: string }).sdp)
  })()
  // Bob answers once, so Alice's hellos stop (she heard back) as in a negotiation
  const answering = (async () => {
    for (;;) {
      if (received.length > 0) { await b.send({ type: 'answer', sdp: `${tag}-answer` }); return }
      if (lifetime.signal.aborted) return
      await sleep(20)
    }
  })()
  const sending = (async () => { for (let i = 0; i < count; i++) await a.send({ type: 'offer', sdp: `${tag}-${i}` }) })()
  await Promise.race([sending.then(() => answering), sleep(8_000)])
  await sleep(120)
  void a.close(); void b.close(); lifetime.abort()
  await reading
  await sending.catch(() => undefined)
  return received
}

/** What one attempt yielded: messages of this attempt (`tag`), in order, without repeats. */
function expectOwn(received: readonly string[], tag: string) {
  const indices = received.map(sdp => {
    const match = new RegExp(`^${tag}-(\\d+)$`, 'u').exec(sdp)
    expect(match, `unexpected message ${sdp} in attempt ${tag}`).not.toBeNull()
    return Number(match![1])
  })
  for (let i = 1; i < indices.length; i++) expect(indices[i]!).toBeGreaterThan(indices[i - 1]!)
}

const action = fc.constantFrom<Action>('deliver', 'drop', 'duplicate', 'delay', 'rewrite', 'impersonate', 'replay')

describe('page-log WebRTC signalling over an untrusted relay', () => {
  const alice = createLogIdentity(), bob = createLogIdentity(), mallory = createLogIdentity()
  const readers = new Set([alice.publicKeyHex, bob.publicKeyHex])

  it('yields only this attempt\'s messages from the named member, in order, without repeats', async () => {
    await fc.assert(fc.asyncProperty(fc.array(action, { maxLength: 40 }), fc.integer({ min: 1, max: 4 }), async (actions, count) => {
      const net = relay(actions, mallory)
      // An earlier attempt between the same members, whose messages the relay can replay
      expectOwn(await attempt(net, alice, bob, readers, 'old', 2), 'old')
      expectOwn(await attempt(net, alice, bob, readers, 'now', count), 'now')
    }), { numRuns: 12 })
  }, 300_000)

  it('loses nothing over a relay that only duplicates and delays in order', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.constantFrom<Action>('deliver', 'duplicate'), { maxLength: 30 }), fc.integer({ min: 1, max: 4 }), async (actions, count) => {
      const received = await attempt(relay(actions, mallory), alice, bob, readers, 'now', count)
      expect(received).toEqual(Array.from({ length: count }, (_, i) => `now-${i}`))
    }), { numRuns: 8 })
  }, 300_000)

  it('a device the log does not let read gets no rendezvous', () => {
    const lifetime = new AbortController()
    const app = relay([], mallory).app(alice, readers, lifetime.signal)
    expect(() => logPeerSignaling(app, mallory.publicKeyHex, lifetime.signal)).toThrow('LOG_RTC_NOT_A_MEMBER')
    expect(() => logPeerSignaling(app, alice.publicKeyHex, lifetime.signal)).toThrow('LOG_RTC_SELF')
    lifetime.abort()
  })
})
