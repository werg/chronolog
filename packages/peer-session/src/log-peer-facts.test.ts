import { describe, expect, it, vi } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { decodePeerFactMessage, encodePeerFactMessage, memoryFrameLanePair, PEER_BODY_MAX_BYTES, PeerFactLink } from './log-peer-facts.js'
import { programRef } from './program-bodies.js'
import { computeFactId } from '@chronolog/kernel'
import { notaryPolicy, signAnchorStatement } from './log-anchors.js'
import { buildLogGenesis } from './log-session-authority-commands.js'
import { admitAs } from './datalog-authority.js'
import { LogSession } from './log-session.js'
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
    const sent: ReturnType<typeof decodePeerFactMessage>[] = []
    const tap = { send: (frame: Uint8Array) => { sent.push(decodePeerFactMessage(frame)); return mine.send(frame) }, frames: (s?: AbortSignal) => mine.frames(s) }
    const link = new PeerFactLink({ session: a.session, lane: tap, peerMayRead: d => d !== 'secret', selfReads: () => true, initiator: false, signal: stop.signal })
    link.start()
    link.push('secret', a.session.peerItems('secret').map(i => i.id))
    link.push('feed', a.session.peerItems('feed').map(i => i.id))
    await link.settled()
    expect(sent.length).toBeGreaterThan(0)
    expect(sent.some(m => 'd' in m && m.d === 'feed')).toBe(true)
    expect(sent.some(m => 'd' in m && m.d === 'secret')).toBe(false)
    stop.abort()
    void b
    void theirs
  }, 120_000)
  it('sends a peer no anchor statement it signed itself', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.write('feed', 'add', 'anchored')
    await a.sync()
    await b.sync()
    // The owner signs the domain's statements; the other member took them from the service
    const signed = a.session.anchorStatements('feed').filter(s => s.signer === a.publicKeyHex)
    expect(signed.length).toBeGreaterThan(0)
    expect(b.session.anchorStatements('feed').filter(s => s.signer === a.publicKeyHex).length).toBe(signed.length)
    const sentTo = async (peerKey: string) => {
      const [mine] = memoryFrameLanePair()
      const stop = new AbortController()
      const sent: ReturnType<typeof decodePeerFactMessage>[] = []
      const tap = { send: (frame: Uint8Array) => { sent.push(decodePeerFactMessage(frame)); return mine.send(frame) }, frames: (s?: AbortSignal) => mine.frames(s) }
      const link = new PeerFactLink({ session: b.session, lane: tap, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, peerKey })
      link.start()
      link.pushAnchors('feed')
      await link.settled()
      stop.abort()
      return sent.filter(m => m.t === 'anchors').length
    }
    expect(await sentTo(a.publicKeyHex)).toBe(0)
    // Another peer gets them
    expect(await sentTo(createLogIdentity().publicKeyHex)).toBeGreaterThan(0)
  }, 120_000)

  it('looks at each anchor statement once a link, however many came before', async () => {
    const clock = { t: 1_000_000 }, owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, { slackMs: 10, intervalMs: 0 }), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }] })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, now: () => clock.t })
    await session.ingestPeerFacts('authority', facts)
    const read: number[] = [], since = session.peerAnchorsSince.bind(session)
    session.peerAnchorsSince = (domain, after) => { const r = since(domain, after); read.push(r?.ids.length ?? 0); return r }
    const stop = new AbortController()
    const linkTo = () => {
      const [mine] = memoryFrameLanePair(), sent: string[] = []
      const lane = { send: (frame: Uint8Array) => { const m = decodePeerFactMessage(frame); if (m.t === 'anchors') sent.push(...m.statements.map(s => `${s.signer}:${s.seq}`)); return mine.send(frame) }, frames: (s?: AbortSignal) => mine.frames(s) }
      const link = new PeerFactLink({ session, lane, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, peerKey: createLogIdentity().publicKeyHex })
      link.start()
      return { link, sent }
    }
    const first = linkTo()
    for (let i = 0; i < 12; i++) {
      clock.t += 20
      await session.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'reader'))
      clock.t += 20
      await session.publishAnchors()
      first.link.pushAnchors('authority')
      first.link.pushAnchors('authority')
    }
    const held = session.anchorStatements('authority').length
    expect(held).toBeGreaterThanOrEqual(12)
    expect(read.reduce((a, b) => a + b, 0)).toBe(held)
    // A link that opens later gets them all
    const second = linkTo()
    second.link.pushAnchors('authority')
    await first.link.settled()
    await second.link.settled()
    for (const { sent } of [first, second]) expect([sent.length, new Set(sent).size]).toEqual([held, held])
    stop.abort()
  }, 120_000)
})

describe('program bodies on a link', () => {
  /** A page whose owner registered a proof entry with an inline body (so it holds the bytes). */
  async function pageWithBody() {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    const body = globalThis.crypto.getRandomValues(new Uint8Array(1000))
    const ref = programRef(body)
    expect(await a.session.submitAuthority([{ relation: 'registry_entry', registry: 'proof', name: 'test-verifier', ref, profile: 'test/v1', body }])).toMatchObject({ ok: true })
    return { a, b, body, ref }
  }
  const link = (session: LogApplicationSession['session'], lane: ReturnType<typeof memoryFrameLanePair>[0], options: { bodyBudgetBytes?: number } = {}) => {
    const stop = new AbortController()
    const violations: string[] = []
    const l = new PeerFactLink({ session, lane, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message), ...options })
    l.start()
    return { link: l, stop, violations }
  }
  /** Read the next message a hand-driven peer receives. */
  const next = async (lane: ReturnType<typeof memoryFrameLanePair>[1], signal: AbortSignal) => {
    for await (const frame of lane.frames(signal)) return decodePeerFactMessage(frame)
    throw new Error('lane closed')
  }
  /** What a fetch gave within `ms`, or 'waiting': an answer owed at once never waits out a timeout. */
  const within = <T>(fetched: Promise<T>, ms = 2_000) => Promise.race([fetched, new Promise<'waiting'>(resolve => setTimeout(() => resolve('waiting'), ms))])
  /** The violations a link has reported, waiting at most `ms` for the first, for a plain assertion. */
  const reported = async (client: { readonly violations: readonly string[] }, ms = 2_000) => {
    for (const end = Date.now() + ms; client.violations.length === 0 && Date.now() < end;) await new Promise(resolve => setTimeout(resolve, 10))
    return [...client.violations]
  }

  it('a peer serves a body its registry names, checked against the ref, within the budget only', async () => {
    const { a, b, body, ref } = await pageWithBody()
    const [left, right] = memoryFrameLanePair()
    const server = link(a.session, left, { bodyBudgetBytes: 1500 })
    const client = link(b.session, right)
    expect(await client.link.fetchBody(ref)).toEqual(body)
    expect(client.link.stats.bodyBytesReceived).toBe(1000)
    expect(server.link.stats.bodyBytesSent).toBe(1000)
    // The budget is spent: the peer answers that it has none, at once
    expect(await within(client.link.fetchBody(ref, { timeoutMs: 600_000 }))).toBeNull()
    // A ref the registry does not name is not served
    expect(await within(client.link.fetchBody(programRef(new Uint8Array([1, 2, 3])), { timeoutMs: 600_000 }))).toBeNull()
    expect([...server.violations, ...client.violations]).toEqual([])
    server.stop.abort()
    client.stop.abort()
  }, 120_000)

  it('refuses a wrong body and an oversized one as violations, and takes a peer with none as unavailable at once', async () => {
    const { b, body, ref } = await pageWithBody()
    const stop = new AbortController()
    // A wrong body: the bytes do not hash to the ref asked for
    {
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(b.session, mine)
      const fetched = client.link.fetchBody(ref)
      expect(await next(theirs, stop.signal)).toEqual({ v: 2, t: 'body-want', ref })
      const wrong = body.slice()
      wrong[0] = wrong[0]! ^ 1
      await theirs.send(encodePeerFactMessage({ v: 2, t: 'body', ref, at: 0, total: wrong.byteLength, bytes: wrong }))
      expect(await within(fetched)).toBeNull()
      expect(await reported(client)).toEqual(['PEER_FACT_BODY_MISMATCH'])
      client.stop.abort()
    }
    // A body larger than a link carries
    {
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(b.session, mine)
      const fetched = client.link.fetchBody(ref)
      await next(theirs, stop.signal)
      await theirs.send(encodePeerFactMessage({ v: 2, t: 'body', ref, at: 0, total: PEER_BODY_MAX_BYTES + 1, bytes: body }))
      expect(await within(fetched)).toBeNull()
      expect(await reported(client)).toEqual(['PEER_FACT_BODY_INVALID'])
      client.stop.abort()
    }
    // A peer without the body: unavailable as soon as it says so (no wait for the timeout)
    {
      const [mine, theirs] = memoryFrameLanePair()
      const client = link(b.session, mine)
      const fetched = client.link.fetchBody(ref, { timeoutMs: 600_000 })
      await next(theirs, stop.signal)
      await theirs.send(encodePeerFactMessage({ v: 2, t: 'body-none', ref }))
      expect(await within(fetched)).toBeNull()
      expect(client.violations).toEqual([])
      client.stop.abort()
    }
    stop.abort()
  }, 120_000)
})


it('a fold can receive a missing node on the very link delivering the fact', async () => {
  const page = await meshPage(2, { mesh: false })
  const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
  const [left, right] = memoryFrameLanePair()
  const stop = new AbortController()
  const opts = { peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal }
  const sender = new PeerFactLink({ ...opts, session: a.session, lane: left })
  const reader = new PeerFactLink({ ...opts, session: b.session, lane: right })
  const { encodeCasNode, hashCasNode } = await import('@chronolog/records')
  const encoded = encodeCasNode(new Uint8Array([19, 23]))
  const hash = hashCasNode(encoded)
  vi.spyOn(a.session, 'peerContentNode').mockImplementation(async id => id === hash ? encoded : null)
  const ingest = b.session.ingestPeerFacts.bind(b.session)
  let response
  vi.spyOn(b.session, 'ingestPeerFacts').mockImplementation(async (...args) => {
    response = await reader.fetchNodes([hash], { timeoutMs: 500 })
    return ingest(...args)
  })
  sender.start()
  reader.start()
  try {
    await a.write('feed', 'add', 'data')
    sender.push('feed', a.session.peerItems('feed').map(i => i.id))
    await expect.poll(() => reader.stats.factsReceived, { timeout: 5000 }).toBe(1)
    expect(response).toEqual([{ hash, encoded }])
  } finally { stop.abort() }
})

it('aborting or overlapping fetchNodes does not violate the link when honest replies arrive', async () => {
  const page = await meshPage(2, { mesh: false })
  const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
  const [mine, theirs] = memoryFrameLanePair()
  const stop = new AbortController()
  const violations: string[] = []
  const link = new PeerFactLink({
    session: b.session, lane: mine, peerMayRead: () => true, selfReads: () => true,
    initiator: false, signal: stop.signal, peerKey: a.identity.publicKeyHex,
    onViolation: err => { violations.push(err.message) },
  })
  const { encodeCasNode, hashCasNode } = await import('@chronolog/records')
  const enc1 = encodeCasNode(new Uint8Array([1, 2, 3]))
  const hash1 = hashCasNode(enc1)
  const enc2 = encodeCasNode(new Uint8Array([4, 5, 6]))
  const hash2 = hashCasNode(enc2)
  const encUnasked = encodeCasNode(new Uint8Array([7, 8, 9]))
  const hashUnasked = hashCasNode(encUnasked)
  const nextFrame = async () => {
    for await (const frame of theirs.frames(stop.signal)) return decodePeerFactMessage(frame)
    throw new Error('closed')
  }
  link.start()
  try {
    // 1. Aborted ask (e.g. idle prefetch preempted): late honest reply must NOT trigger PEER_FACT_NODE_UNASKED
    const ac = new AbortController()
    const aborted = link.fetchNodes([hash1], { signal: ac.signal, timeoutMs: 5000 })
    const ask1 = await nextFrame()
    expect(ask1).toEqual({ v: 2, t: 'node-want', hashes: [hash1] })
    ac.abort()
    expect(await aborted).toEqual([])
    await theirs.send(encodePeerFactMessage({ v: 2, t: 'nodes', nodes: [{ hash: hash1, bytes: enc1 }] }))
    await new Promise(r => setTimeout(r, 20))
    expect(violations).toEqual([])

    // 2. Overlapping concurrent asks for the same hash: both callers receive the node with zero violation
    const r1 = link.fetchNodes([hash2], { timeoutMs: 5000 })
    const r2 = link.fetchNodes([hash2], { timeoutMs: 5000 })
    const ask2 = await nextFrame()
    expect(ask2).toEqual({ v: 2, t: 'node-want', hashes: [hash2] })
    await theirs.send(encodePeerFactMessage({ v: 2, t: 'nodes', nodes: [{ hash: hash2, bytes: enc2 }] }))
    expect(await r1).toEqual([{ hash: hash2, encoded: enc2 }])
    expect(await r2).toEqual([{ hash: hash2, encoded: enc2 }])
    expect(violations).toEqual([])

    // 3. Truly unasked node STILL violates the link
    await theirs.send(encodePeerFactMessage({ v: 2, t: 'nodes', nodes: [{ hash: hashUnasked, bytes: encUnasked }] }))
    await expect.poll(() => violations, { timeout: 2000 }).toEqual(['PEER_FACT_NODE_UNASKED'])
  } finally { stop.abort() }
})

it('queues concurrent fetchNodes calls past the per-link concurrency cap instead of dropping them', async () => {
  const page = await meshPage(2, { mesh: false })
  const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
  const [left, right] = memoryFrameLanePair()
  const stop = new AbortController()
  const violations: string[] = []
  const opts = { peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: (e: Error) => { violations.push(e.message) } }
  const server = new PeerFactLink({ ...opts, session: a.session, lane: left })
  const client = new PeerFactLink({ ...opts, session: b.session, lane: right })
  const { encodeCasNode, hashCasNode } = await import('@chronolog/records')
  const items = Array.from({ length: 40 }, (_, i) => {
    const encoded = encodeCasNode(new Uint8Array([i, i ^ 0x55, 0xaa]))
    return { hash: hashCasNode(encoded), encoded }
  })
  const byHash = new Map(items.map(it => [it.hash, it.encoded]))
  vi.spyOn(a.session, 'peerContentNode').mockImplementation(async id => {
    await new Promise(r => setTimeout(r, 2))
    return byHash.get(id) ?? null
  })
  server.start()
  client.start()
  try {
    const results = await Promise.all(items.map(it => client.fetchNodes([it.hash], { timeoutMs: 5000 })))
    for (let i = 0; i < items.length; i++) {
      expect(results[i]).toEqual([items[i]])
    }
    expect(violations).toEqual([])
  } finally { stop.abort() }
})
