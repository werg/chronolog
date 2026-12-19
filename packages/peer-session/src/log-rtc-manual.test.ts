import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import {
  MANUAL_RTC_TOKEN_PREFIX,
  acceptManualPeerOffer,
  completeManualPeerAnswer,
  createManualPeerOffer,
} from './log-rtc-manual.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

const loopback = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })

const NOTES_PROGRAM = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state?.items) ? state.items : [];
    return { ok: true, state: { items: [...items, tx.payload] } };
  },
  query(state) { return state ?? { items: [] }; },
};
`

async function onLoopback<T>(run: () => Promise<T>): Promise<T> {
  const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
  syncBuiltinESMExports()
  try { return await run() } finally { interfaces.mockRestore(); syncBuiltinESMExports() }
}

describe('serverless out-of-band WebRTC handshake & peer mesh attach', () => {
  it('syncs facts and CAS content directly between two hostless (host: null) peers over signed ML-KEM manual tokens', async context => {
    const bootstrapHost = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(bootstrapHost, {
      creator: owner,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(bootstrapHost, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host: bootstrapHost,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox: new QuickJsSandbox() },
    })
    await setup.bootFromHost()
    const modRef = `cas:sha256-${await setupCas.put(new TextEncoder().encode(NOTES_PROGRAM), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'notes', module: modRef, initialState: { items: [] } })).ok).toBe(true)

    const storeA = new MemoryBytesStore()
    const storeB = new MemoryBytesStore()

    // Initial bootstrap of membership & binding, then close and reopen BOTH peers completely serverless (`host: null`).
    const bootA = await LogApplicationSession.open({ genesis, identity: owner, host: bootstrapHost, store: storeA, syncIntervalMs: 0 })
    const bootB = await LogApplicationSession.open({ genesis, identity: writer, host: bootstrapHost, store: storeB, syncIntervalMs: 0 })
    await Promise.all([bootA.caughtUp(), bootB.caughtUp()])
    await Promise.all([bootA.close(), bootB.close()])

    // Reopen with host: null — no server, no signaling relay, no peers option needed!
    const a = await LogApplicationSession.open({ genesis, identity: owner, host: null, store: storeA, syncIntervalMs: 0 })
    const b = await LogApplicationSession.open({ genesis, identity: writer, host: null, store: storeB, syncIntervalMs: 0 })
    context.onTestFinished(async () => { await Promise.all([a.close(), b.close()]) })

    const { left, right } = await onLoopback(async () => {
      const pending = await createManualPeerOffer(a, {
        createPeerConnection: loopback,
        gatheringTimeoutMs: 1_500,
      })
      expect(pending.token.startsWith(MANUAL_RTC_TOKEN_PREFIX)).toBe(true)

      const answered = await acceptManualPeerOffer(b, pending.token, {
        createPeerConnection: loopback,
        gatheringTimeoutMs: 1_500,
      })
      expect(answered.token.startsWith(MANUAL_RTC_TOKEN_PREFIX)).toBe(true)
      expect(answered.peer).toBe(owner.publicKeyHex)

      const [leftConn, rightConn] = await Promise.all([
        completeManualPeerAnswer(pending, answered.token),
        answered.connected,
      ])
      return { left: leftConn, right: rightConn }
    })

    const detachA = a.peers.attach(left)
    const detachB = b.peers.attach(right)
    context.onTestFinished(async () => { await Promise.all([detachA(), detachB()]) })

    expect(a.peers.list().some(p => p.peer === writer.publicKeyHex && p.reasons.includes('manual'))).toBe(true)
    expect(b.peers.list().some(p => p.peer === owner.publicKeyHex && p.reasons.includes('manual'))).toBe(true)

    // Author a fact + public CAS blob on peer A with ZERO server involvement!
    const blobBytes = new TextEncoder().encode('hello from offline serverless peer A')
    const blobHash = await a.cas.put(blobBytes, [], 'public')
    const op = await a.submit({
      updates: [{ topic: 'notes', command: 'add', input: { text: 'serverless', blobRef: `cas:sha256-${blobHash}` } }],
      content: [blobHash],
    })
    expect((await op.materialized()).outcome).toBe('accepted')

    // Wait for direct P2P fact sync to peer B (no host!).
    const deadline = Date.now() + 8_000
    let seenOnB: { items?: Array<{ text: string; blobRef: string }> } | null = null
    while (Date.now() < deadline) {
      const q = await b.query<{ items?: Array<{ text: string; blobRef: string }> }>('notes', {})
      if (q?.items?.some(x => x.text === 'serverless')) {
        seenOnB = q
        break
      }
      await new Promise(r => setTimeout(r, 50))
    }
    expect(seenOnB?.items?.map(x => x.text)).toContain('serverless')

    // Inline small CAS node was piggybacked directly over the serverless WebRTC link!
    const inlineNode = await b.cas.get(blobHash, 'public')
    expect(inlineNode).not.toBeNull()
    expect(new TextDecoder().decode(inlineNode!.bytes)).toBe('hello from offline serverless peer A')

    // Also verify explicit on-demand fetchContent over serverless WebRTC (`host: null`) for a cold CAS node!
    const coldBytes = new TextEncoder().encode('cold demand-fetched blob over serverless webrtc')
    const coldHash = await a.cas.put(coldBytes, [], 'public')
    expect(await b.cas.get(coldHash, 'public')).toBeNull()
    const fetched = await b.session.fetchContent([coldHash])
    expect(fetched).toBeGreaterThanOrEqual(1)
    const coldNode = await b.cas.get(coldHash, 'public')
    expect(coldNode).not.toBeNull()
    expect(new TextDecoder().decode(coldNode!.bytes)).toBe('cold demand-fetched blob over serverless webrtc')
  }, 25_000)

  it('rejects tampered, malformed, self, wrong-log, non-member, and reused manual tokens', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const genesis1 = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }] })
    const genesis2 = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }] })
    await admitPrincipal(host, genesis1.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })

    const a = await LogApplicationSession.open({ genesis: genesis1, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const b = await LogApplicationSession.open({ genesis: genesis1, identity: writer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const otherLog = await LogApplicationSession.open({ genesis: genesis2, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await Promise.all([a.sync(), b.sync(), otherLog.sync()])
    context.onTestFinished(async () => { await Promise.all([a.close(), b.close(), otherLog.close()]) })

    // Invalid peer target on offer creation
    await expect(createManualPeerOffer(a, { peer: owner.publicKeyHex, createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_SELF')
    await expect(createManualPeerOffer(a, { peer: outsider.publicKeyHex, createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')

    // Malformed token
    await expect(acceptManualPeerOffer(b, 'not-a-token', { createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_MANUAL_TOKEN_INVALID')

    await onLoopback(async () => {
      const pending = await createManualPeerOffer(a, { createPeerConnection: loopback, gatheringTimeoutMs: 500 })
      try {
        // Self-accept rejected
        await expect(acceptManualPeerOffer(a, pending.token, { createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_SELF')
        // Wrong log rejected
        await expect(acceptManualPeerOffer(otherLog, pending.token, { createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_MANUAL_WRONG_LOG')
        // Tampered token rejected
        const lastChar = pending.token.at(-1) === 'A' ? 'B' : 'A'
        const tampered = pending.token.slice(0, -1) + lastChar
        await expect(acceptManualPeerOffer(b, tampered, { createPeerConnection: loopback })).rejects.toThrow(/LOG_RTC_MANUAL_(?:BAD_SIGNATURE|TOKEN_INVALID)/u)
      } finally {
        await pending.cancel()
      }
      // Reusing cancelled offer fails cleanly
      await expect(completeManualPeerAnswer(pending, 'clrtc1.AA')).rejects.toThrow('LOG_RTC_MANUAL_ALREADY_CONSUMED')
    })
  }, 20_000)
})
