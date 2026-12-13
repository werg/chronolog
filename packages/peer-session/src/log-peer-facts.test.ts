import { describe, expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { encodePeerFactMessage, memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { closePagesAfterEach, meshPage, receipted } from './log-peer-mesh-fixture.js'

/** The fact protocol of a peer link (`log-peer-facts.ts`), spoken by hand by a peer. */
closePagesAfterEach()

describe('the fact protocol on a link', () => {
  it('rejects a forged receipted entry and an unsigned fact from a peer, and reports the violation', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.write('feed', 'add', 'real')
    await a.sync()
    const [held] = a.session.peerReceiptedEntries('feed', [...receipted(a, 'feed')])
    expect(held).toBeDefined()
    const entry = held!.entry
    const [mine, theirs] = memoryFrameLanePair()
    const stop = new AbortController()
    const violations: string[] = []
    const link = new PeerFactLink({ session: b.session, lane: mine, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
    link.start()
    // A receipt the notary never signed (its time moved)
    const forged = { ...entry, receipt: { ...entry.receipt, receivedAtMs: entry.receipt.receivedAtMs + 1 } }
    await theirs.send(encodePeerFactMessage({ v: 1, t: 'entries', d: 'feed', entries: [forged] }))
    await expect.poll(() => link.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await link.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID'])
    expect(link.stats.rejected).toBe(1)
    expect(receipted(b, 'feed').size).toBe(0)
    stop.abort()

    // An unreceipted fact whose author signature does not cover its payload
    const [mine2, theirs2] = memoryFrameLanePair()
    const stop2 = new AbortController()
    const link2 = new PeerFactLink({ session: b.session, lane: mine2, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop2.signal, onViolation: e => violations.push(e.message) })
    link2.start()
    const fact = entry.publicFact!
    const tampered: typeof fact = { ...fact, authorTime: (fact.authorTime ?? 0) + 1 }
    await theirs2.send(encodePeerFactMessage({ v: 1, t: 'facts', d: 'feed', facts: [tampered] }))
    await expect.poll(() => link2.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await link2.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID', 'PEER_FACT_INVALID'])
    expect(b.session.peerUnreceiptedItems('feed')).toEqual([])
    stop2.abort()

    // The genuine entry is accepted
    const [mine3, theirs3] = memoryFrameLanePair()
    const stop3 = new AbortController()
    const link3 = new PeerFactLink({ session: b.session, lane: mine3, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop3.signal })
    link3.start()
    await theirs3.send(encodePeerFactMessage({ v: 1, t: 'entries', d: 'feed', entries: [entry] }))
    await expect.poll(() => receipted(b, 'feed').size, { timeout: 5_000 }).toBe(1)
    expect(link3.stats.factsReceived).toBe(1)
    stop3.abort()
  }, 120_000)

  it('sends a private domain only to a peer that may read it', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.write('notes', 'add', { text: 'secret' })
    await a.write('feed', 'add', 'open')
    await a.sync()
    const [mine, theirs] = memoryFrameLanePair()
    const stop = new AbortController()
    const sent: string[] = []
    const tap = { send: (frame: Uint8Array) => { sent.push(new TextDecoder().decode(frame)); return mine.send(frame) }, frames: (s?: AbortSignal) => mine.frames(s) }
    const link = new PeerFactLink({ session: a.session, lane: tap, peerMayRead: d => d !== 'secret', selfReads: () => true, initiator: false, signal: stop.signal })
    link.start()
    link.push('secret', [...receipted(a, 'secret')], true)
    link.push('feed', [...receipted(a, 'feed')], true)
    await link.settled()
    expect(sent.length).toBeGreaterThan(0)
    expect(sent.some(s => s.includes('"d":"feed"'))).toBe(true)
    expect(sent.some(s => s.includes('"d":"secret"'))).toBe(false)
    stop.abort()
    void b
    void theirs
  }, 120_000)
})

