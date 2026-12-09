import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
import { MemoryBytesStore } from '@chronolog/records'
import { createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { connectLogPeer, LOG_RTC_SIGNAL_TOPIC } from './log-rtc.js'
import { LogService, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

const loopback = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })

describe('direct WebRTC between page-log members', () => {
  it('rendezvous over signed log signals, then app streams flow peer to peer', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const open = (who: typeof owner) => LogApplicationSession.open({ genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const [a, b] = [await open(owner), await open(writer)]
    await Promise.all([a.sync(), b.sync()])

    // Not a member of the log: no rendezvous at all
    await expect(connectLogPeer(a, { peer: createLogIdentity().publicKeyHex, createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')

    // An unsigned (or forged) signal naming the writer is ignored: the rendezvous still completes with the real one
    await a.signals.send(LOG_RTC_SIGNAL_TOPIC, { v: 1, from: writer.publicKeyHex, to: b.publicKeyHex, nonce: '0'.repeat(32), peerNonce: null, seq: 0, body: { kind: 'hello' }, sig: '00' }, { to: b.publicKeyHex })

    const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
    syncBuiltinESMExports()
    const [left, right] = await Promise.all([
      connectLogPeer(a, { peer: writer.publicKeyHex, createPeerConnection: loopback }),
      connectLogPeer(b, { peer: owner.publicKeyHex, createPeerConnection: loopback }),
    ]).finally(() => { interfaces.mockRestore(); syncBuiltinESMExports() })
    try {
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
    } finally {
      await Promise.all([left.close(), right.close()])
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)
})
