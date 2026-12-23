import { isDeepStrictEqual } from 'node:util'
import { describe, expect, it, vi } from 'vitest'
import { ANYONE, PAGE } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { LOG_CHANGED_SIGNAL, createLogIdentity, type RelayedSignal } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { admitAs, deviceSubjectOf } from './datalog-authority.js'
import { closePagesAfterEach, expectedLinks, meshPage, query, held, SECRET } from './log-peer-mesh-fixture.js'

/** The peer mesh of a page log (`peers` option) over an in-memory WebRTC network. */
closePagesAfterEach()

describe('the peer mesh of a page log', () => {
  it('links every pair of five members, carries facts over the links while the service pull is paused, and agrees after reopening', async () => {
    // The service anchors the log alone, with a short window, so the writes become final within the test
    const page = await meshPage(5, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(expectedLinks(page, [0, 1, 2, 3, 4]))
    // The page's ICE input reaches every connection
    for (let i = 0; i < 5; i++) expect(page.network.configurations.get(String(i))?.[0]?.iceServers).toEqual([{ urls: 'stun:stun.example.test' }])
    for (const app of page.apps) await expect.poll(() => app.peers.list().length, { timeout: 10_000 }).toBe(4)
    expect(page.apps[0]!.peers.list()[0]!.reasons).toContain('neighbour')

    // Members 1..4 cannot pull from the service (and drop host publicBatch hints): whatever they get came from a peer
    const dropPublicBatch = (signals: readonly RelayedSignal[]) =>
      signals.map(s => (s.publicBatch === undefined ? s : (() => { const { publicBatch: _drop, ...rest } = s; return rest })()))
    for (let i = 1; i < 5; i++) {
      page.gates[i]!.paused = true
      page.gates[i]!.relay = dropPublicBatch
    }
    const owner = page.apps[0]!
    const writes = []
    for (const text of ['one', 'two', 'three']) writes.push(await owner.write('feed', 'add', text))
    await owner.sync()
    const settled = held(owner, 'feed')
    expect(settled.size).toBe(3)
    for (let i = 1; i < 5; i++) {
      await expect.poll(() => [...settled].every(id => held(page.apps[i]!, 'feed').has(id)), { timeout: 20_000 }).toBe(true)
    }
    // A member's own write reaches the others the same way (live push, then the copy the service holds)
    page.gates[2]!.paused = false
    await page.apps[2]!.write('feed', 'add', 'from two')
    await page.apps[2]!.sync()
    page.gates[2]!.paused = true
    const all = held(page.apps[2]!, 'feed')
    expect(all.size).toBe(4)
    for (const i of [0, 1, 3, 4]) await expect.poll(() => [...all].every(id => held(page.apps[i]!, 'feed').has(id)), { timeout: 20_000 }).toBe(true)
    const viaPeers = page.apps.slice(1).reduce((sum, app) => sum + app.peers.list().reduce((s, p) => s + p.facts.factsReceived, 0), 0)
    expect(viaPeers).toBeGreaterThanOrEqual(4 * 3)

    // Finality comes with the service's anchor statements: pull again, then every member agrees, and again after reopening
    for (let i = 1; i < 5; i++) page.gates[i]!.paused = false
    for (const app of page.apps) await app.sync()
    for (const w of writes) expect((await w.finalized()).outcome).toBe('accepted')
    const expected = await query(owner, 'feed')
    expect([...expected].sort()).toEqual(['from two', 'one', 'three', 'two'])
    const roots = page.apps.map(app => stateRootOf(app.session.getEngine('feed')))
    expect(new Set(roots).size).toBe(1)
    for (let i = 0; i < 5; i++) await page.apps[i]!.close()
    for (let i = 0; i < 5; i++) await page.open(i, false)
    for (const app of page.apps) {
      expect(stateRootOf(app.session.getEngine('feed'))).toBe(roots[0])
      expect(await query(app, 'feed')).toEqual(expected)
    }
  }, 180_000)

  it('runs from a Worker through the page that holds its connections, like a native member', async () => {
    const page = await meshPage(3, { workers: [1], iceProvider: true })
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    // The ICE input is asked per dial (a fresh TURN credential) and reaches the page holding the Worker's connections
    expect(page.iceCalls[1]).toBeGreaterThanOrEqual(2)
    const pageSide = page.network.configurations.get('1') ?? []
    expect(pageSide.length).toBeGreaterThanOrEqual(2)
    expect(pageSide.every(c => c.iceTransportPolicy === 'relay' && (c.iceServers?.[0] as RTCIceServer).urls === 'turn:turn.example.test')).toBe(true)
    expect(new Set(pageSide.map(c => (c.iceServers?.[0] as RTCIceServer).credential)).size).toBe(pageSide.length)
    page.gates[1]!.paused = true
    page.gates[2]!.paused = true
    await page.apps[0]!.write('feed', 'add', 'to the worker')
    await page.apps[0]!.sync()
    const ids = held(page.apps[0]!, 'feed')
    for (const i of [1, 2]) await expect.poll(() => [...ids].every(id => held(page.apps[i]!, 'feed').has(id)), { timeout: 20_000 }).toBe(true)
    // The Worker's own write reaches the others over its links (pushed live, then from the service it submitted to)
    await page.apps[1]!.write('feed', 'add', 'from the worker')
    await expect.poll(() => held(page.apps[2]!, 'feed').size, { timeout: 20_000 }).toBe(2)
    expect(page.apps[1]!.peers.list().map(p => p.peer).sort()).toEqual([page.identities[0]!.publicKeyHex, page.identities[2]!.publicKeyHex].sort())
  }, 120_000)

  it('a member sends no fact back over the link it came by', async () => {
    const page = await meshPage(2)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    const [writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession]
    // Only the link brings the reader these facts: each is new to it when the link's frame arrives
    page.gates[1]!.paused = true
    const sent = (app: LogApplicationSession) => app.peers.list()[0]!.facts.factsSent
    // A connected transport can still be reconciling its opening history. A
    // concurrent write then travels both as a push and as a reconciliation reply.
    await Promise.all([writer.peers.settled(), reader.peers.settled()])
    const before = { writer: sent(writer), reader: sent(reader) }
    for (const text of ['one', 'two', 'three']) await writer.write('feed', 'add', text)
    await expect.poll(() => query(reader, 'feed'), { timeout: 10_000 }).toEqual(['one', 'two', 'three'])
    await Promise.all([writer.peers.settled(), reader.peers.settled()])
    expect(sent(writer) - before.writer).toBe(3)
    expect(sent(reader) - before.reader).toBe(0)
  }, 120_000)

  it('a member that got a fact over a link sends it nowhere back, though the member there did not write it', async () => {
    const page = await meshPage(3)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    // A chain 0 - 1 - 2: what member 0 writes reaches member 2 only through member 1
    page.network.block('0', '2')
    page.network.cut('0', '2')
    const [writer, middle, end] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    await expect.poll(() => [writer, middle, end].map(app => app.peers.list().length), { timeout: 30_000 }).toEqual([1, 2, 1])
    for (const i of [1, 2]) {
      page.gates[i]!.paused = true
      page.gates[i]!.relay = signals => signals.map(s => (s.publicBatch === undefined ? s : (() => { const { publicBatch: _drop, ...rest } = s; return rest })()))
    }
    await Promise.all([writer.peers.settled(), middle.peers.settled(), end.peers.settled()])
    const sent = () => end.peers.list()[0]!.facts.factsSent
    const before = sent()
    for (const text of ['one', 'two', 'three']) await writer.write('feed', 'add', text)
    await expect.poll(() => query(end, 'feed'), { timeout: 10_000 }).toEqual(['one', 'two', 'three'])
    await Promise.all([writer.peers.settled(), middle.peers.settled(), end.peers.settled()])
    expect(sent() - before).toBe(0)
  }, 120_000)

  it('a member sends no anchor statement back over the link it came by', async () => {
    // The service signs the statements: neither member is their signer
    const page = await meshPage(2, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    const [owner, reader] = page.apps as [LogApplicationSession, LogApplicationSession]
    // The transport can report a link before both peer sessions register it.
    await expect.poll(() => [owner.peers.list().length, reader.peers.list().length], { timeout: 30_000 }).toEqual([1, 1])
    await Promise.all([owner.peers.settled(), reader.peers.settled()])
    // Only the link brings the reader statements
    page.gates[1]!.paused = true
    const sent = (app: LogApplicationSession) => app.peers.list()[0]!.facts.statementsSent
    const before = { owner: sent(owner), reader: sent(reader) }
    const statements = (app: LogApplicationSession) => app.session.anchorStatements('feed').length
    const held = statements(owner)
    await owner.write('feed', 'add', 'anchored')
    await owner.sync()
    await expect.poll(async () => { await owner.sync(); return statements(owner) }, { timeout: 10_000 }).toBeGreaterThan(held)
    await expect.poll(() => statements(reader), { timeout: 10_000 }).toBe(statements(owner))
    await Promise.all([owner.peers.settled(), reader.peers.settled()])
    expect(sent(owner) - before.owner).toBeGreaterThan(0)
    expect(sent(reader) - before.reader).toBe(0)
  }, 120_000)

  it('a member no peer can reach still gets every fact from the service', async () => {
    const page = await meshPage(3)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    // Member 2's routes drop and stay unreachable
    page.network.block('0', '2')
    page.network.block('1', '2')
    page.network.cut('0', '2')
    page.network.cut('1', '2')
    await expect.poll(() => page.apps[2]!.peers.list().length, { timeout: 10_000 }).toBe(0)
    const sources: string[] = []
    page.apps[2]!.session.onPeerFacts(e => { if (e.domain === 'feed') sources.push(e.source) })
    await page.apps[0]!.write('feed', 'add', 'hello')
    await page.apps[0]!.sync()
    await page.apps[2]!.sync()
    expect(await query(page.apps[2]!, 'feed')).toEqual(['hello'])
    expect(sources).toEqual(['service'])
    expect(page.network.links()).toEqual(['0|1'])
  }, 120_000)

  it('never sends a private domain to a member outside its key group, and the group members exchange it', async () => {
    // 0 owner, 1 writer (both hold the secret group), 2 reader (no key, outside the policy)
    const page = await meshPage(3, { writers: 1 })
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    const [owner, writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    expect(owner.holdsGroup(SECRET, reader.publicKeyHex)).toBe(false)
    expect(owner.holdsGroup(SECRET, writer.publicKeyHex)).toBe(true)
    const touched: string[] = []
    for (const method of ['ingestPeerFacts', 'ingestPeerEnvelopes'] as const) {
      const original = reader.session[method].bind(reader.session) as (domain: string, items: never) => Promise<unknown>
      ;(reader.session as unknown as Record<string, unknown>)[method] = (domain: string, items: never) => { touched.push(domain); return original(domain, items) }
    }
    page.gates[1]!.paused = true
    page.gates[2]!.paused = true
    await owner.write('notes', 'add', { text: 'private' })
    await owner.write('feed', 'add', 'public')
    await owner.sync()
    const secret = held(owner, 'secret')
    expect(secret.size).toBe(1)
    await expect.poll(() => [...secret].every(id => held(writer, 'secret').has(id)), { timeout: 20_000 }).toBe(true)
    await expect.poll(() => held(reader, 'feed').size, { timeout: 20_000 }).toBe(1)
    await owner.peers.settled()
    await writer.peers.settled()
    expect(touched.length).toBeGreaterThan(0)
    expect(touched.every(d => d === 'feed')).toBe(true)
    expect(held(reader, 'secret').size).toBe(0)
  }, 120_000)

  it('a member a link makes a writer hears it at once and takes its key group\'s key over the link, with no service request on any side', async () => {
    // 0 owner (holds the secret group), 1 reader, 2 an admin the owner admits: the three link
    // The service anchors the log, so no member owes it a sync for its statements
    const page = await meshPage(3, { writers: 0, finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    expect(page.apps.some(app => app.session.signsAnchors)).toBe(false)
    const [owner, member, admin] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    await owner.admitMember({ principalHex: admin.publicKeyHex, role: 'admin' })
    // The admin admits to the secret group too (its keys are granted, not inherited)
    expect(await owner.session.submitAuthority([{ relation: 'grant', subject: deviceSubjectOf(admin.publicKeyHex), role: 'admin', target: `keys:${SECRET}` }])).toMatchObject({ ok: true })
    await owner.sync()
    await admin.sync()
    await member.sync()
    await owner.write('notes', 'add', 'for writers')
    await owner.sync()
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    for (const app of page.apps) await expect.poll(() => app.peers.list().length, { timeout: 10_000 }).toBe(2)
    expect(member.status.canAuthor).toBe(false)
    expect(member.session.getGroupKey(SECRET, 1)).toBeNull()
    const heard: boolean[] = []
    member.onStatus(status => heard.push(status.canAuthor))
    page.gates[0]!.paused = true
    page.gates[1]!.paused = true
    // The service's change notices are held back: a device whose links take longer than a moment to
    // bring what a notice names asks the service, as it should, and on a busy machine they do. What
    // arrives below came over a link alone. Then every request a notice heard before still causes is let pass
    for (const gate of page.gates) gate.relay = signals => signals.filter(s => s.topic !== LOG_CHANGED_SIGNAL)
    const asked = () => page.gates.reduce((n, gate) => n + gate.requests.length, 0)
    for (let last = -1; last !== asked();) {
      last = asked()
      await new Promise(resolve => setTimeout(resolve, 1_000))
    }
    const before = page.gates.map(gate => gate.requests.length)

    // The admin's device makes the member a writer of the page, and delivers nothing itself (a bare
    // authority write). The fact reaches the member over a link: its page hears it may write now
    const [writer, keys] = admitAs(member.publicKeyHex, 'writer', undefined, [{ role: 'reader', target: `keys:${SECRET}` }]).filter(a => a.relation === 'grant')
    expect(await admin.session.submitAuthority([writer!])).toMatchObject({ ok: true })
    let submitted = page.gates[2]!.requests.length
    await expect.poll(() => heard.includes(true), { timeout: 15_000 }).toBe(true)
    expect(member.session.getGroupKey(SECRET, 1)).toBeNull()
    expect(page.gates[2]!.requests.slice(submitted)).toEqual([])

    // Then a reader of the secret group's keys: the owner learns it over its link, seals the member
    // the group's key and hands it over their link
    expect(await admin.session.submitAuthority([keys!])).toMatchObject({ ok: true })
    submitted = page.gates[2]!.requests.length
    await vi.waitFor(() => expect(member.session.getGroupKey(SECRET, 1)?.epoch).toBe(1), { timeout: 15_000 })
    // None of it took a request to the service
    expect(page.gates[0]!.requests.slice(before[0])).toEqual([])
    expect(page.gates[1]!.requests.slice(before[1])).toEqual([])
    expect(page.gates[2]!.requests.slice(submitted)).toEqual([])

    // The key is the group's: the member's note under it reaches the owner. (The owner's earlier
    // note comes with the domain's checkpoint, which an empty domain starts from: the service's)
    for (const gate of page.gates) delete gate.relay
    page.gates[0]!.paused = false
    page.gates[1]!.paused = false
    await member.write('notes', 'add', 'from the member')
    await member.sync()
    await owner.sync()
    // The link may bring the note while the owner syncs: the sync then ends before the note is shown
    await expect.poll(() => query(owner, 'notes'), { timeout: 10_000 }).toEqual(['for writers', 'from the member'])
  }, 120_000)

  it('redials a dropped link and the retried write (same operation id) arrives once', async () => {
    const page = await meshPage(2)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    page.gates[1]!.paused = true
    const first = await a.write('feed', 'add', 'once', { operationId: 'click-1' })
    // The host renewed its ICE credentials: dials from now on use them
    a.peers.setIce({ iceServers: [{ urls: 'stun:renewed.example.test' }] })
    page.network.cut('0', '1')
    await expect.poll(() => a.peers.list().length, { timeout: 10_000 }).toBe(0)
    // The page retries the same operation while the link is down
    const again = await a.write('feed', 'add', 'once', { operationId: 'click-1' })
    expect(again.id).toBe(first.id)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    expect(page.network.configurations.get('0')!.at(-1)!.iceServers).toEqual([{ urls: 'stun:renewed.example.test' }])
    await a.sync()
    await expect.poll(() => held(b, 'feed').size, { timeout: 20_000 }).toBe(1)
    await b.peers.settled()
    expect(held(b, 'feed')).toEqual(new Set([first.id]))
    page.gates[1]!.paused = false
    await b.sync()
    expect(await query(b, 'feed')).toEqual(['once'])
    expect(await query(a, 'feed')).toEqual(['once'])
  }, 120_000)

  it('drops the link to a member removed from the log at once', async () => {
    // Links nobody wants linger a minute here: only the removal can close this one
    const page = await meshPage(3, { lingerMs: 60_000 })
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '1|2'])
    await page.apps[0]!.removeMember(page.identities[2]!.publicKeyHex)
    await page.apps[1]!.sync()
    expect(page.apps[0]!.isReader(page.identities[2]!.publicKeyHex)).toBe(false)
    expect(page.apps[1]!.isReader(page.identities[2]!.publicKeyHex)).toBe(false)
    // Both members close their links as soon as their authority shows the removal
    await new Promise(resolve => setTimeout(resolve, 1_500))
    expect(page.network.links()).toEqual(['0|1'])
    expect(page.apps[0]!.peers.list().map(p => p.peer)).toEqual([page.identities[1]!.publicKeyHex])
  }, 120_000)

  it('backs off dialing a peer it can never reach: dial attempts grow with the log of the time, and so do relayed bytes', async () => {
    const baseMs = 500
    const page = await meshPage(2, { retry: { baseMs, maxMs: 600_000 }, timeoutMs: 3_000, presenceTtlMs: 60_000 })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await expect.poll(() => page.network.links(), { timeout: 10_000 }).toEqual(['0|1'])
    // From now on their connections never come up (no route between them); the relay still works
    page.network.block('0', '1')
    const start = Date.now()
    const before = [a, b].map(app => app.peers.diagnostics())
    const bytesBefore = page.gates.map(g => g.relayed.bytes)
    page.network.cut('0', '1')
    const windowMs = 45_000
    await new Promise(resolve => setTimeout(resolve, windowMs))
    expect(page.network.links()).toEqual([])
    const elapsed = Date.now() - start
    // Each side's own dials: one per doubling of the wait (plus the first redial and one in flight)
    const bound = Math.ceil(Math.log2(elapsed / baseMs)) + 2
    const attempts = [a, b].map((app, i) => {
      const d = app.peers.diagnostics()
      return { dials: d.dials - before[i]!.dials, answered: d.answered - before[i]!.answered }
    })
    for (const { dials, answered } of attempts) {
      // It keeps trying: its own dials and its answers to the peer's (whichever side's redial comes
      // first, the other answers it rather than dial too, so either count alone may stay at 1)
      expect(dials + answered).toBeGreaterThan(2)
      expect(dials).toBeLessThanOrEqual(bound)
      // It answers only the peer's attempts
      expect(answered).toBeLessThanOrEqual(bound)
    }
    // Relayed bytes follow the attempts: a few signed frames each (hellos, an offer, an answer), no flood
    const relayedBytes = page.gates.reduce((n, g, i) => n + g.relayed.bytes - bytesBefore[i]!, 0)
    const totalAttempts = attempts.reduce((n, x) => n + x.dials + x.answered, 0)
    console.log(`MESH_BACKOFF ${JSON.stringify({ elapsed, bound, attempts, relayedBytes, frames: page.gates.map(g => g.relayed.frames) })}`)
    expect(relayedBytes).toBeLessThanOrEqual(totalAttempts * 8 * 8_192)
  }, 120_000)

  /**
   * Wait until `read()` equals `expected` or `timeoutMs` passes, then assert it (a miss fails as an
   * assertion, not a poll timeout).
   */
  async function settle(read: () => unknown, expected: unknown, timeoutMs: number): Promise<void> {
    const end = Date.now() + timeoutMs
    while (Date.now() < end && !isDeepStrictEqual(read(), expected)) await new Promise(resolve => setTimeout(resolve, 100))
    expect(read()).toEqual(expected)
  }

  /** Two sessions of device 1 (tabs of one browser profile) subscribed to `topic`, collecting `[payload, via]`. */
  async function twoSessions(page: Awaited<ReturnType<typeof meshPage>>, topic: string, stop: AbortSignal) {
    const second = await page.openSession(1, '1b')
    const sessions = [page.apps[1]!, second] as const
    const got = sessions.map(() => [] as unknown[])
    sessions.forEach((app, i) => {
      void (async () => { for await (const s of app.signals.subscribe({ topics: [topic], signal: stop })) got[i]!.push([s.payload, s.via]) })()
    })
    const third = page.apps[0]!
    // Presence lists the device once, and each of its sessions as a member in the group
    await settle(() => third.presence.members().filter(e => e.device === second.publicKeyHex && e.topics.includes(topic)).map(e => e.session).sort(), sessions.map(app => app.signals.session).sort(), 20_000)
    expect(third.presence.online().map(e => e.device)).toEqual([second.publicKeyHex])
    return { sessions, got, third }
  }

  it('links each session of a device on its own: two sessions sharing one key both receive a third member\'s signals over their links', async () => {
    const page = await meshPage(2)
    const stop = new AbortController()
    const { sessions, got, third } = await twoSessions(page, 'tunnel', stop.signal)
    await settle(() => page.network.links(), ['0|1', '0|1b'], 30_000)
    await settle(() => third.peers.list().map(p => p.session).sort(), sessions.map(app => app.signals.session).sort(), 10_000)
    const linked = Date.now()
    const since = third.peers.list().map(p => [p.session, p.since])
    // The two sessions never link each other (the relay never hands a device its own frames)
    expect(sessions.map(app => app.peers.list().map(p => p.peer))).toEqual([[third.publicKeyHex], [third.publicKeyHex]])
    await third.signals.send('tunnel', 'announce')
    await settle(() => got, [[['announce', 'peer']], [['announce', 'peer']]], 10_000)
    await third.signals.send('tunnel', 'to the device', { to: sessions[0].publicKeyHex })
    await settle(() => got.map(list => list.length), [2, 2], 10_000)
    expect(got.map(list => list[1])).toEqual([['to the device', 'peer'], ['to the device', 'peer']])
    // Both links stay: each session is wanted, not one per device (an unwanted link the peer
    // dialed would close within a presence round and three lingers)
    await new Promise(resolve => setTimeout(resolve, Math.max(0, linked + 5_000 - Date.now())))
    expect(third.peers.list().map(p => [p.session, p.since])).toEqual(since)
    stop.abort()
  }, 120_000)

  it('a page holding a Worker\'s connections lists each session of a device, and a link can be asked for one session', async () => {
    const page = await meshPage(2, { workers: [0] })
    const stop = new AbortController()
    const { sessions, third } = await twoSessions(page, 'tunnel', stop.signal)
    const device = sessions[0].publicKeyHex
    const ids = sessions.map(app => app.signals.session)
    const server = page.served[0]!
    // The page lists both connections to the device, one per session, and finds each by session
    await settle(() => server.peers().filter(p => p.peerId === device).map(p => p.peerSession).sort(), [...ids].sort(), 30_000)
    for (const id of ids) expect(server.getPeer(device, id)?.peerSession).toBe(id)
    expect(ids).toContain(server.getPeer(device)?.peerSession)
    expect(new Set(server.peers().map(p => p.connectionId)).size).toBe(server.peers().length)
    // A call asks for the session in it, and gets the link to that session
    const held = new AbortController()
    const link = await third.peers.connect(device, { session: ids[1]!, signal: held.signal })
    expect(link.peerSession).toBe(ids[1])
    expect(third.peers.connection(device, ids[1])).toBe(link)
    await expect(third.peers.connect(device, { session: 'not a session' })).rejects.toMatchObject({ code: 'LOG_RTC_SESSION_INVALID' })
    held.abort()
    stop.abort()
  }, 120_000)

  it('relays a third member\'s signal to a session no link reaches, though another session of its device is linked', async () => {
    const page = await meshPage(2)
    page.network.block('0', '1b')
    const stop = new AbortController()
    const { got, third } = await twoSessions(page, 'tunnel', stop.signal)
    await settle(() => page.network.links(), ['0|1'], 30_000)
    await settle(() => third.presence.get(page.identities[1]!.publicKeyHex)?.links.length ?? 0, 1, 10_000)
    await third.signals.send('tunnel', 'announce')
    await settle(() => got, [[['announce', 'peer']], [['announce', 'relay']]], 10_000)
    await third.signals.send('tunnel', 'to the device', { to: page.identities[1]!.publicKeyHex })
    await settle(() => got.map(list => list[1]), [['to the device', 'peer'], ['to the device', 'relay']], 10_000)
    stop.abort()
  }, 120_000)

  it('an addressed signal a link took resolves with the relay down, though another session of the device is unreachable', async () => {
    // The WebRTC qualification at 990d950a: a browser's closed session stays online in presence
    // until it lapses, the host has stopped, and the signal to the browser failed on the relay copy
    const page = await meshPage(2)
    page.network.block('0', '1b')
    const stop = new AbortController()
    const { got, third } = await twoSessions(page, 'tunnel', stop.signal)
    await settle(() => page.network.links(), ['0|1'], 30_000)
    // The transport opens before the session has installed its signal route.
    await settle(() => third.peers.list().map(peer => peer.session), [page.apps[1]!.signals.session], 30_000)
    page.gates[0]!.socketDown = true
    await expect(third.signals.send('tunnel', 'host down', { to: page.identities[1]!.publicKeyHex })).resolves.toMatchObject({ seq: expect.any(Number) })
    await settle(() => got[0]!.at(-1), ['host down', 'peer'], 10_000)
    // With no link to the device, the relay is the only way, and its failure is the send's
    page.network.block('0', '1')
    page.network.cut('0', '1')
    await settle(() => page.network.links(), [], 30_000)
    await settle(() => third.peers.list(), [], 30_000)
    await expect(third.signals.send('tunnel', 'nowhere', { to: page.identities[1]!.publicKeyHex })).rejects.toThrow('SIGNAL_STREAM_UNAVAILABLE')
    stop.abort()
  }, 120_000)

  it('links anonymous guests on an open-write public log over WebRTC for public domains only', async () => {
    const page = await meshPage(1)
    const owner = page.apps[0]!
    // Grant @anyone read + write on the public domain (like a public shared Chronolog OS room)
    expect((await owner.session.submitAuthority([{ relation: 'grant', subject: ANYONE, role: 'writer', target: PAGE }])).ok).toBe(true)
    await owner.write('notes', 'add', { text: 'owner-private' })
    await owner.sync()
    const genesis = await page.service.genesisOf(owner.logId)
    const guestA = createLogIdentity()
    const guestB = createLogIdentity()
    let pausedB = false
    const dropPublicBatch = (signals: readonly RelayedSignal[]) =>
      signals.map(s => (s.publicBatch === undefined ? s : (() => { const { publicBatch: _drop, ...rest } = s; return rest })()))
    const makeGuestHost = (pauseReads: () => boolean) => new Proxy(page.service, {
      get(target, key) {
        if (key === 'pullAfter' || key === 'boot' || key === 'getEntriesByFactIds') {
          return (...args: unknown[]) => pauseReads()
            ? Promise.reject(new Error('PULL_PAUSED'))
            : (target[key as keyof typeof target] as (...a: unknown[]) => unknown)(...args)
        }
        if (key === 'watchSignals') {
          return (req: Parameters<typeof target.watchSignals>[0], onSignals: Parameters<typeof target.watchSignals>[1], sig: AbortSignal) =>
            target.watchSignals(req, batch => onSignals({ ...batch, signals: pauseReads() ? dropPublicBatch(batch.signals) : batch.signals }), sig)
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      },
    })
    const appA = await LogApplicationSession.open({
      genesis, identity: guestA, host: makeGuestHost(() => false), store: new MemoryBytesStore(), syncIntervalMs: 0,
      peers: { createPeerConnection: page.network.createPeerConnection('guestA'), retry: { baseMs: 200, maxMs: 1_000 }, timeoutMs: 15_000 },
    })
    const appB = await LogApplicationSession.open({
      genesis, identity: guestB, host: makeGuestHost(() => pausedB), store: new MemoryBytesStore(), syncIntervalMs: 0,
      peers: { createPeerConnection: page.network.createPeerConnection('guestB'), retry: { baseMs: 200, maxMs: 1_000 }, timeoutMs: 15_000 },
    })
    try {
      await Promise.all([appA.sync(), appB.sync()])
      appA.presence.start()
      appB.presence.start()
      expect(appA.isMember()).toBe(false)
      expect(appB.isMember()).toBe(false)
      expect(appA.canPeerLink(guestB.publicKeyHex)).toBe(true)
      expect(appB.canPeerLink(guestA.publicKeyHex)).toBe(true)
      // Direct WebRTC link forms between the two anonymous guests!
      await expect.poll(() => appA.peers.list().map(p => p.peer), { timeout: 20_000 }).toContain(guestB.publicKeyHex)
      await expect.poll(() => appB.peers.list().map(p => p.peer), { timeout: 20_000 }).toContain(guestA.publicKeyHex)
      await Promise.all([appA.peers.settled(), appB.peers.settled()])
      // Block service pulls & publicBatch for Guest B: Guest A's write MUST arrive directly over WebRTC!
      pausedB = true
      await appA.write('feed', 'add', 'direct-guest-webrtc')
      await expect.poll(() => query(appB, 'feed'), { timeout: 10_000 }).toEqual(['direct-guest-webrtc'])
      expect(appB.peers.list().some(p => p.peer === guestA.publicKeyHex && p.facts.factsReceived >= 1)).toBe(true)
      // Private domain facts are never sent to anonymous guests.
      expect(appB.session.peerItems('secret')).toEqual([])
    } finally {
      await Promise.all([appA.close(), appB.close()])
    }
  }, 60_000)
})
