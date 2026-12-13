import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
import { MemoryBytesStore } from '@chronolog/records'
import { createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { connectLogPeer, connectWorkerLogPeer, LOG_RTC_SIGNAL_TOPIC } from './log-rtc.js'
import { serveWorkerWebRtcConnections, type ApplicationWorkerEndpoint } from './worker-transport.js'
import { LogService, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

const loopback = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })

async function twoMembers() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['notes'] }] })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const open = (who: typeof owner) => LogApplicationSession.open({ genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const [a, b] = [await open(owner), await open(writer)]
  await Promise.all([a.sync(), b.sync()])
  return { owner, writer, a, b }
}

/** Loopback ICE only (no host interfaces), for the duration of `run`. */
async function onLoopback<T>(run: () => Promise<T>): Promise<T> {
  const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
  syncBuiltinESMExports()
  try { return await run() } finally { interfaces.mockRestore(); syncBuiltinESMExports() }
}

/** The two ends of a Worker <-> page channel. */
function workerChannel(): { worker: ApplicationWorkerEndpoint; page: ApplicationWorkerEndpoint; close(): void } {
  const channel = new MessageChannel()
  channel.port1.start(); channel.port2.start()
  return {
    worker: channel.port1,
    page: channel.port2,
    close: () => { channel.port1.close(); channel.port2.close() },
  }
}

describe('direct WebRTC between page-log members', () => {
  it('rendezvous over signed log signals, then app streams flow peer to peer', async () => {
    const { owner, writer, a, b } = await twoMembers()

    // Not a member of the log: no rendezvous at all
    await expect(connectLogPeer(a, { peer: createLogIdentity().publicKeyHex, createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')

    // A rendezvous message in a frame addressed to nobody in particular is ignored: the rendezvous still completes
    const dropped = b.signals.diagnostics().dropped.invalid
    await a.signals.send(LOG_RTC_SIGNAL_TOPIC, { v: 3, nonce: '0'.repeat(32), peerNonce: null, seq: 0, body: { kind: 'hello' } })

    const [left, right] = await onLoopback(() => Promise.all([
      connectLogPeer(a, { peer: writer.publicKeyHex, createPeerConnection: loopback }),
      connectLogPeer(b, { peer: owner.publicKeyHex, createPeerConnection: loopback }),
    ]))
    try {
      expect(b.signals.diagnostics().dropped.invalid).toBe(dropped + 1)
      expect(left.peer).toBe(writer.publicKeyHex)
      expect(right.peer).toBe(owner.publicKeyHex)
      expect(await left.session.getRoute()).toMatchObject({ route: 'direct' })
      const incoming = new Promise<ReturnType<typeof left.session.streams.open>>(resolve => { right.session.streams.onStream(resolve) })
      const outbound = left.session.streams.open('chat')
      const inbound = await incoming
      await vi.waitFor(() => expect(outbound.readyState).toBe('open'))
      const reader = inbound.messages()[Symbol.asyncIterator]()
      outbound.send(new TextEncoder().encode('hello, peer'))
      expect(new TextDecoder().decode((await reader.next()).value as Uint8Array)).toBe('hello, peer')
      const liveRead = right.live.frames()[Symbol.asyncIterator]()
      await left.live.trySend(new Uint8Array([1, 2, 3]))
      expect((await liveRead.next()).value).toEqual(new Uint8Array([1, 2, 3]))
      // The reliable facts lane (id 2), separate from the in-band renegotiation lane
      const factsRead = right.facts.frames()[Symbol.asyncIterator]()
      const big = new Uint8Array(200_000).map((_, i) => i % 251)
      await left.facts.send(new Uint8Array([7, 8]))
      await left.facts.send(big)
      expect((await factsRead.next()).value).toEqual(new Uint8Array([7, 8]))
      expect((await factsRead.next()).value).toEqual(big)
    } finally {
      await Promise.all([left.close(), right.close()])
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)

  it('a session in a Worker signals and the page connects: the page lists the peer with its streams', async () => {
    const { owner, writer, a, b } = await twoMembers()
    const channel = workerChannel()
    const page = serveWorkerWebRtcConnections(channel.page, { createPeerConnection: loopback })
    const events: string[] = []
    page.onPeer(({ type, peer }) => { events.push(`${type}:${peer.peerId === writer.publicKeyHex}`) })

    // The same membership rules as connectLogPeer, before anything reaches the page
    await expect(connectWorkerLogPeer(a, channel.worker, { peer: createLogIdentity().publicKeyHex })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')
    await expect(connectWorkerLogPeer(a, channel.worker, { peer: owner.publicKeyHex })).rejects.toThrow('LOG_RTC_SELF')

    // The owner's session is the Worker's; the writer connects natively, as an agent would
    const [left, right] = await onLoopback(() => Promise.all([
      connectWorkerLogPeer(a, channel.worker, { peer: writer.publicKeyHex }),
      connectLogPeer(b, { peer: owner.publicKeyHex, createPeerConnection: loopback }),
    ]))
    try {
      expect(left.peer).toBe(writer.publicKeyHex)
      expect(await left.getRoute()).toMatchObject({ route: 'direct' })
      await vi.waitFor(() => expect(page.getPeer(writer.publicKeyHex)).toBeDefined())
      const handle = page.getPeer(writer.publicKeyHex)!
      expect(handle.transportKind).toBe('direct')
      // The page's data channel reaches the other member directly
      const incoming = new Promise<ReturnType<typeof right.session.streams.open>>(resolve => { right.session.streams.onStream(resolve) })
      const outbound = handle.streams.open('chat')
      const inbound = await incoming
      await vi.waitFor(() => expect(outbound.readyState).toBe('open'))
      const reader = inbound.messages()[Symbol.asyncIterator]()
      outbound.send(new TextEncoder().encode('from the page'))
      expect(new TextDecoder().decode((await reader.next()).value as Uint8Array)).toBe('from the page')
      // The Worker's live lane is the connection's
      const liveRead = right.live.frames()[Symbol.asyncIterator]()
      await left.live.trySend(new Uint8Array([4, 5, 6]))
      expect((await liveRead.next()).value).toEqual(new Uint8Array([4, 5, 6]))
      // Closing from the Worker takes the peer off the page
      await left.close()
      await vi.waitFor(() => expect(page.getPeer(writer.publicKeyHex)).toBeUndefined())
      expect(events).toEqual(['connected:true', 'disconnected:true'])
    } finally {
      await Promise.all([left.close(), right.close()])
      await page.close()
      channel.close()
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)
})
