import { afterEach, describe, expect, it, vi } from 'vitest'
import { LogPeerMesh, type LogPeerLinkConnection, type LogPeerMeshHost } from './log-peer-mesh.js'

/**
 * A peer that breaks the fact protocol loses its link for a while (`onViolation`): the mesh holds
 * it with the violation's penalty rather than redialing it after the first backoff step, which a
 * successful dial had reset (a reconnect storm with a misbehaving peer).
 */

const SELF = 'a1'.repeat(32)
const PEER = 'b2'.repeat(32)
const SELF_SESSION = '0'.repeat(31) + '1'
const PEER_SESSION = '0'.repeat(31) + '2'

/** Resolves when `signal` aborts (never without one). */
function aborted(signal?: AbortSignal): Promise<void> {
  return new Promise(resolve => {
    if (signal === undefined) return
    if (signal.aborted) resolve()
    else signal.addEventListener('abort', () => resolve(), { once: true })
  })
}

/** An iterable that yields `first` and then nothing until `signal` aborts. */
function lane(first: readonly Uint8Array[]) {
  return (signal?: AbortSignal): AsyncIterable<Uint8Array> => ({
    async *[Symbol.asyncIterator]() {
      for (const frame of first) yield frame
      await aborted(signal)
    },
  })
}

/** A link whose fact lane carries `frames` first; `closeAfterMs` closes it from the far end. */
function connection(frames: readonly Uint8Array[], closeAfterMs: number | null = null): LogPeerLinkConnection {
  const life = new AbortController()
  if (closeAfterMs !== null) setTimeout(() => life.abort(), closeAfterMs)
  return {
    peer: PEER,
    peerSession: PEER_SESSION,
    facts: { send: async () => undefined, frames: lane(frames) } as unknown as LogPeerLinkConnection['facts'],
    live: { trySend: async () => true, frames: lane([]) } as unknown as LogPeerLinkConnection['live'],
    signal: life.signal,
    close: async () => { life.abort() },
  }
}

function host(connect: () => LogPeerLinkConnection, lifetime: AbortSignal): LogPeerMeshHost {
  const off = () => () => undefined
  const session = {
    identity: { publicKeyHex: SELF },
    onPeerFacts: off, onAnchors: off, onPeerKeys: off, attachBodyPeer: off, onOperationHint: off,
    interests: { onChange: off, joined: () => [], mode: 'all', wireTopics: () => '*' },
    peerDomains: () => [],
  }
  const signals = {
    session: SELF_SESSION,
    canSend: true,
    presence: {
      onChange: off, start: () => undefined, changed: () => undefined, frames: () => [],
      members: () => [{ device: PEER, session: PEER_SESSION, online: true, topics: [] }],
    },
    joined: () => [],
    subscribe: (options: { readonly signal?: AbortSignal }) => lane([])(options.signal),
    attachRoute: off,
    receiveFromLink: async () => false,
  }
  return {
    publicKeyHex: SELF,
    session: session as unknown as LogPeerMeshHost['session'],
    signals: signals as unknown as LogPeerMeshHost['signals'],
    lifetime,
    isReader: () => true,
    peerMayRead: () => true,
    selfReads: () => true,
    connect: async () => connect(),
    now: () => Date.now(),
  }
}

afterEach(() => { vi.useRealTimers() })

describe('the peer mesh and a peer that breaks the fact protocol', () => {
  it('holds a violating peer for the violation penalty, not the first backoff step', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const life = new AbortController()
    let dials = 0
    // Not CBOR: the fact lane's first message is malformed (`PEER_FACT_MESSAGE_MALFORMED`)
    const mesh = new LogPeerMesh(host(() => { dials += 1; return connection([new Uint8Array([0xff])]) }, life.signal), { retry: { baseMs: 1_000, maxMs: 60_000 } })
    await vi.advanceTimersByTimeAsync(10)
    expect(dials).toBe(1)
    expect(mesh.list()).toEqual([])
    // Penalty: 2^5 s less at most a quarter (24..32 s). Before the fix the peer was redialed within ~1 s
    await vi.advanceTimersByTimeAsync(20_000)
    expect(dials).toBe(1)
    await vi.advanceTimersByTimeAsync(15_000)
    expect(dials).toBe(2)
    life.abort()
    await mesh.close()
  })

  it('redials a link that merely closed after the first backoff step', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const life = new AbortController()
    let dials = 0
    const mesh = new LogPeerMesh(host(() => { dials += 1; return connection([], 5) }, life.signal), { retry: { baseMs: 1_000, maxMs: 60_000 } })
    await vi.advanceTimersByTimeAsync(10)
    expect(dials).toBe(1)
    // A closed link (no violation) is held 0.75..1 s, then dialed again
    await vi.advanceTimersByTimeAsync(1_100)
    expect(dials).toBe(2)
    life.abort()
    await mesh.close()
  })
})
