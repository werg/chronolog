// Runs from an independent npm consumer; no source/workspace imports.
import assert from 'node:assert/strict'
import console from 'node:console'
import { createNativePeerConnection } from '@chronolog/peer-session/webrtc-native'
import { openWebRtcConnection } from '@chronolog/peer-session/webrtc'

type WebRtcOpenOptions = Parameters<typeof openWebRtcConnection>[0]
type SignalMessage = Parameters<WebRtcOpenOptions['signaling']['send']>[0]
type NativePeerConnection = ReturnType<typeof createNativePeerConnection>

function inbox(): AsyncIterable<SignalMessage> & { push(value: SignalMessage): void; close(): void } {
  const queue: SignalMessage[] = []
  const waiters: ((result: IteratorResult<SignalMessage>) => void)[] = []
  let closed = false
  return {
    push(value) {
      if (closed) return
      const next = waiters.shift()
      if (next) next({ value, done: false })
      else queue.push(value)
    },
    close() {
      closed = true
      for (const next of waiters.splice(0)) next({ value: undefined, done: true })
    },
    [Symbol.asyncIterator]() {
      return {
        next: () => {
          if (queue.length > 0) return Promise.resolve({ value: queue.shift()!, done: false })
          if (closed) return Promise.resolve({ value: undefined, done: true })
          return new Promise<IteratorResult<SignalMessage>>(resolve => { waiters.push(resolve) })
        },
      }
    },
  }
}

const queues = [inbox(), inbox()] as const
const peers: NativePeerConnection[] = []
const signaling: readonly WebRtcOpenOptions['signaling'][] = queues.map((messages, i) => ({
  messages,
  async send(value) { queues[1 - i]!.push(value) },
  close() { messages.close() },
}))
const stop = new globalThis.AbortController()
const opening = ([0, 1] as const).map(i => openWebRtcConnection({
  role: i ? 'answerer' : 'offerer',
  signaling: signaling[i]!,
  signal: stop.signal,
  timeoutMs: 5000,
  configuration: { iceServers: [] },
  createPeerConnection(configuration) {
    const peer = createNativePeerConnection(configuration, { iceUseIpv6: false, iceAdditionalHostAddresses: ['127.0.0.1'] })
    peers.push(peer)
    return peer
  },
}))

try {
  const pair = await Promise.all(opening)
  const [first, second] = pair
  assert(first && second)
  await Promise.all(pair.map(connection => connection.ready))
  const payload = Uint8Array.from({ length: 600_003 }, (_, i) => i % 251)
  const reads = [first.frames()[Symbol.asyncIterator](), second.frames()[Symbol.asyncIterator]()] as const
  await Promise.all([first.send(payload), second.send(new Uint8Array([7, 8, 9]))])
  assert.deepEqual((await reads[1].next()).value, payload)
  assert.deepEqual((await reads[0].next()).value, new Uint8Array([7, 8, 9]))
  const live = [first.live.frames()[Symbol.asyncIterator](), second.live.frames()[Symbol.asyncIterator]()] as const
  assert.equal(await first.live.trySend(new Uint8Array([4, 5])), true)
  assert.deepEqual((await live[1].next()).value, new Uint8Array([4, 5]))
  await Promise.all(pair.map(connection => connection.close()))
  await Promise.all([...reads, ...live].map(async reader => { await reader.return?.() }))
  assert.ok(pair.every(connection => connection.signal.aborted))
  assert.ok(peers.every(peer => peer.connectionState === 'closed'))
  console.log(JSON.stringify({ passed: true, reliableBytes: payload.length, bidirectional: true, liveLane: true, peersClosed: peers.length }))
} finally {
  stop.abort()
  const settled = await Promise.allSettled(opening)
  await Promise.allSettled(settled.filter((value): value is PromiseFulfilledResult<Awaited<typeof opening[number]>> => value.status === 'fulfilled').map(value => value.value.close()))
  await Promise.allSettled(peers.map(async peer => { await peer.close() }))
}
// No forced exit: the parent requires this child to exit naturally.
