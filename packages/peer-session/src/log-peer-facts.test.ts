import { give, badlySigned, given } from './entries.fixture.js'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it, vi } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { decodePeerFactMessage, encodePeerFactMessage, memoryFrameLanePair, PEER_BODY_MAX_BYTES, PEER_FACT_MAX_MESSAGE_BYTES, PeerFactLink, reconcilePeerSessions } from './log-peer-facts.js'
import { programRef } from './program-bodies.js'
import { notaryPolicy } from './log-anchors.js'
import { buildLogGenesis } from './log-session-authority-commands.js'
import { admitAs } from './datalog-authority.js'
import { LogSession } from './log-session.js'
import { LOG_BATCH_BYTES } from './log-session-wire-limits.js'
import { createLogIdentity } from './log-session-identity.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'
import { signedVote, votesBy } from './votes.fixture.js'

/** The fact protocol of a peer link (`log-peer-facts.ts`), spoken by hand by a peer. */
closePagesAfterEach()

describe('the fact protocol on a link', () => {
  it('rejects a forged fact and a forged vote from a peer, and reports the violation', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.write('feed', 'add', 'real')
    await a.sync()
    const ids = a.session.peerItems('feed').map(i => i.id)
    const [fact] = await given(a.session, 'feed', ids)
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
    const tampered = badlySigned(fact!)
    await one.theirs.send(encodePeerFactMessage({ t: 'entries', d: 'feed', entries: [tampered.entry], keys: tampered.keys }))
    await expect.poll(() => one.link.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await one.link.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID'])
    expect(one.link.stats.rejected).toBe(1)
    expect(b.session.peerItems('feed')).toEqual([])
    one.stop.abort()

    // A vote signed by someone else than the voter it names
    const two = linkTo(b.session)
    const stranger = createLogIdentity()
    const { entry } = await signedVote({ publicKey: a.session.identity.publicKey, signingSeed: stranger.signingSeed }, { logId: a.logId, domain: 'feed', at: Date.now(), list: [[ids[0]!, fact!.said.head.at!]] })
    await two.theirs.send(encodePeerFactMessage({ t: 'votes', d: 'feed', votes: [entry] }))
    await expect.poll(() => two.link.stats.receivedMessages, { timeout: 5_000 }).toBe(1)
    await two.link.settled()
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(violations).toEqual(['PEER_FACT_INVALID', 'PEER_FACT_INVALID'])
    expect(votesBy(b.session, 'feed', a.publicKeyHex)).toHaveLength(0)
    two.stop.abort()

    // The genuine fact is taken
    const three = linkTo(b.session)
    await three.theirs.send(encodePeerFactMessage({ t: 'entries', d: 'feed', entries: [fact!.entry], keys: fact!.keys }))
    await expect.poll(() => b.session.peerItems('feed').some(i => i.id === ids[0]), { timeout: 5_000 }).toBe(true)
    expect(three.link.stats.factsReceived).toBe(1)
    three.stop.abort()
  }, 120_000)

  it('brings the largest entry there can be, in parts, and takes no part of anything else', async () => {
    const page = await meshPage(2, { mesh: false }), [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await a.sync()
    // Text that no lane could make smaller, up to what one write may have
    const large = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(65_536))).repeat(15) + 'x'.repeat(100_000)
    await a.write('feed', 'add', large)
    await a.write('feed', 'add', 'small')
    await reconcilePeerSessions(a.session, b.session)
    expect(b.session.peerItems('feed').map(i => i.id).sort()).toEqual(a.session.peerItems('feed').map(i => i.id).sort())
    await expect.poll(() => b.query('feed', null)).toEqual(await a.query('feed', null))

    const refused = async (...frames: Uint8Array[]) => {
      const [mine, theirs] = memoryFrameLanePair(), stop = new AbortController(), violations: string[] = []
      const link = new PeerFactLink({ session: b.session, lane: mine, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
      link.start()
      for (const frame of frames) await theirs.send(frame)
      await expect.poll(() => violations.length, { timeout: 5_000 }).toBe(1)
      stop.abort()
      return violations[0]
    }
    const part = (total: number, length: number) => encodeKernelCbor({ t: 'part', total, bytes: new Uint8Array(length) })
    // More than can be, something between two parts, and what is nothing once it is whole
    expect([await refused(part(5 * 2 ** 20, 1)), await refused(part(100, 1), encodePeerFactMessage({ t: 'key-want', ids: [] })), await refused(part(2, 1), part(2, 1))]).toEqual(['PEER_FACT_PART_INVALID', 'PEER_FACT_PART_INVALID', 'PEER_FACT_MESSAGE_MALFORMED'])
  }, 120_000)

  it('says what it can\'t carry, with its size, and once', async () => {
    const page = await meshPage(1, { mesh: false }), { session } = page.apps[0] as LogApplicationSession, faults: string[] = [], stop = new AbortController()
    vi.stubGlobal('reportError', (error: Error) => { faults.push(error.message) })
    try {
      const [mine] = memoryFrameLanePair(), link = new PeerFactLink({ session, lane: mine, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, peer: createLogIdentity().id })
      for (let i = 0; i < 2; i++) link.sendPresence([new Uint8Array(PEER_FACT_MAX_MESSAGE_BYTES)])
      expect(faults).toEqual([expect.stringMatching(/^PEER_FACT_MESSAGE_TOO_LARGE:10486\d\d>1048576: 'presence' can't go to [0-9a-f]{64} over their link$/u)])
    } finally { stop.abort(); vi.unstubAllGlobals() }
    // A change of the authority is refused where it is made, like any other entry
    const before = session.peerItems('authority').length
    await expect(session.submitAuthority([{ relation: 'route', key: 'x'.repeat(LOG_BATCH_BYTES), branch: 'main' }])).rejects.toThrow(/^ENTRY_TOO_LARGE:2\d{6}>2097152/u)
    expect(session.peerItems('authority')).toHaveLength(before)
  }, 60_000)

  it('sends each vote once a link, however many came before', async () => {
    const clock = { t: 1_000_000 }, owner = createLogIdentity()
    const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, { quietMs: 10, intervalMs: 0 }), domains: [{ domain: 'd', topics: ['list'], isDefaultDomain: true }] })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, now: () => clock.t })
    await give(session, 'authority', facts)
    const stop = new AbortController()
    const linkTo = () => {
      const [mine] = memoryFrameLanePair(), sent: string[] = []
      const lane = { send: (frame: Uint8Array) => { const m = decodePeerFactMessage(frame); if (m.t === 'votes') sent.push(...m.votes.map(v => bytesToHex(sha256Sync(v)))); return mine.send(frame) }, frames: (s?: AbortSignal) => mine.frames(s) }
      const link = new PeerFactLink({ session, lane, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, peer: createLogIdentity().id })
      link.start()
      return { link, sent }
    }
    const copies = () => session.votesOn('authority').map(v => v.copy)
    const first = linkTo()
    for (let i = 0; i < 12; i++) {
      clock.t += 20
      await session.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'reader'))
      clock.t += 20
      await session.publishVotes()
      first.link.pushVotes('authority', copies())
      first.link.pushVotes('authority', copies())
    }
    const held = session.votesOn('authority').length
    expect(held).toBeGreaterThanOrEqual(12)
    // A link that opens later gets them all
    const second = linkTo()
    second.link.pushVotes('authority', copies())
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
      expect(await next(theirs, stop.signal)).toEqual({ t: 'body-want', ref })
      const wrong = body.slice()
      wrong[0] = wrong[0]! ^ 1
      await theirs.send(encodePeerFactMessage({ t: 'body', ref, at: 0, total: wrong.byteLength, bytes: wrong }))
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
      await theirs.send(encodePeerFactMessage({ t: 'body', ref, at: 0, total: PEER_BODY_MAX_BYTES + 1, bytes: body }))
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
      await theirs.send(encodePeerFactMessage({ t: 'body-none', ref }))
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
  const ingest = b.session.ingestPeerEntries.bind(b.session)
  let response
  vi.spyOn(b.session, 'ingestPeerEntries').mockImplementation(async (...args) => {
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
    initiator: false, signal: stop.signal, peer: a.identity.id,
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
    expect(ask1).toEqual({ t: 'node-want', hashes: [hash1] })
    ac.abort()
    expect(await aborted).toEqual([])
    await theirs.send(encodePeerFactMessage({ t: 'nodes', nodes: [{ hash: hash1, bytes: enc1 }] }))
    await new Promise(r => setTimeout(r, 20))
    expect(violations).toEqual([])

    // 2. Overlapping concurrent asks for the same hash: both callers receive the node with zero violation
    const r1 = link.fetchNodes([hash2], { timeoutMs: 5000 })
    const r2 = link.fetchNodes([hash2], { timeoutMs: 5000 })
    const ask2 = await nextFrame()
    expect(ask2).toEqual({ t: 'node-want', hashes: [hash2] })
    await theirs.send(encodePeerFactMessage({ t: 'nodes', nodes: [{ hash: hash2, bytes: enc2 }] }))
    expect(await r1).toEqual([{ hash: hash2, encoded: enc2 }])
    expect(await r2).toEqual([{ hash: hash2, encoded: enc2 }])
    expect(violations).toEqual([])

    // 3. Truly unasked node STILL violates the link
    await theirs.send(encodePeerFactMessage({ t: 'nodes', nodes: [{ hash: hashUnasked, bytes: encUnasked }] }))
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
