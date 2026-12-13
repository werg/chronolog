import { describe, expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { encodePeerFactMessage, memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { computeFactId } from '@chronolog/kernel'
import { signAnchorStatement } from './log-anchors.js'
import { createLogIdentity } from './log-session-identity.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'

/** The fact protocol of a peer link (`log-peer-facts.ts`), spoken by hand by a peer. */
closePagesAfterEach()

describe('the fact protocol on a link', () => {
  it('rejects a forged fact and a forged anchor statement from a peer, and reports the violation', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.write('feed', 'add', 'real')
    await a.sync()
    const ids = a.session.peerItems('feed').map(i => i.id)
    const { facts: [fact] } = await a.session.peerFacts('feed', ids)
    expect(fact).toBeDefined()
    const violations: string[] = []
    const linkTo = (session: typeof b.session) => {
      const [mine, theirs] = memoryFrameLanePair()
      const stop = new AbortController()
      const link = new PeerFactLink({ session, lane: mine, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
      link.start()
      return { link, theirs, stop }
    }
    // A fact whose author signature does not cover its payload
    const one = linkTo(b.session)
    const tampered: typeof fact = { ...fact!, authorTime: (fact!.authorTime ?? 0) + 1 }
    await one.theirs.send(encodePeerFactMessage({ v: 2, t: 'facts', d: 'feed', facts: [tampered] }))
    await expect.poll(() => one.link.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await one.link.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID'])
    expect(one.link.stats.rejected).toBe(1)
    expect(b.session.peerItems('feed').map(i => i.id)).not.toContain(computeFactId(tampered))
    one.stop.abort()

    // An anchor statement signed by someone else than the key it names
    const two = linkTo(b.session)
    const stranger = createLogIdentity()
    const statement = signAnchorStatement(stranger, { logId: a.logId, domain: 'feed', seq: 0, prev: null, atMs: Date.now(), covers: [[ids[0]!, fact!.authorTime ?? 0]] })
    await two.theirs.send(encodePeerFactMessage({ v: 2, t: 'anchors', d: 'feed', statements: [{ ...statement, signer: a.publicKeyHex }] }))
    await expect.poll(() => two.link.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await two.link.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID', 'PEER_FACT_INVALID'])
    expect(b.session.anchorStatements('feed').some(s => s.signer === a.publicKeyHex)).toBe(false)
    two.stop.abort()

    // The genuine fact is taken
    const three = linkTo(b.session)
    await three.theirs.send(encodePeerFactMessage({ v: 2, t: 'facts', d: 'feed', facts: [fact!] }))
    await expect.poll(() => b.session.peerItems('feed').some(i => i.id === ids[0]), { timeout: 5_000 }).toBe(true)
    expect(three.link.stats.factsReceived).toBe(1)
    three.stop.abort()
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
    link.push('secret', a.session.peerItems('secret').map(i => i.id))
    link.push('feed', a.session.peerItems('feed').map(i => i.id))
    await link.settled()
    expect(sent.length).toBeGreaterThan(0)
    expect(sent.some(s => s.includes('"d":"feed"'))).toBe(true)
    expect(sent.some(s => s.includes('"d":"secret"'))).toBe(false)
    stop.abort()
    void b
    void theirs
  }, 120_000)
})

