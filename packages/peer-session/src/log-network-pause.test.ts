import { isDeepStrictEqual } from 'node:util'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage, query } from './log-peer-mesh-fixture.js'
import { signLogSignalFrame } from './log-signal-frame.js'
import { siblingChannelName } from './log-signals.js'
import { encodeLogWire } from './log-wire.js'

/** A device's tabs hearing each other on the machine (`LogSignalSiblings`), and `app.network.pause()`/`resume()`. */
closePagesAfterEach()

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** Wait until `read()` equals `expected` or `timeoutMs` passes, then assert it (a miss fails as an assertion, not a poll timeout). */
async function settle(read: () => unknown, expected: unknown, timeoutMs: number): Promise<void> {
  const end = Date.now() + timeoutMs
  while (Date.now() < end && !isDeepStrictEqual(read(), expected)) await sleep(50)
  expect(read()).toEqual(expected)
}

function collect(app: LogApplicationSession, topic: string, stop: AbortSignal): unknown[][] {
  const got: unknown[][] = []
  void (async () => { for await (const s of app.signals.subscribe({ topics: [topic], signal: stop })) got.push([s.payload, s.via]) })()
  return got
}

describe('a device\'s tabs on one machine', () => {
  it('hear each other\'s signals and presence over the sibling channel, which a tab never forwards to its links', async () => {
    const page = await meshPage(2)
    // The owner reaches the first tab through the relay alone, and links the second
    page.network.block('0', '1')
    const owner = page.apps[0]!
    const first = page.apps[1]!
    const second = await page.openSession(1, '1b')
    const stop = new AbortController()
    const [toOwner, toFirst, toSecond] = [owner, first, second].map(app => collect(app, 'cursor', stop.signal)) as [unknown[][], unknown[][], unknown[][]]
    await settle(() => owner.presence.members().filter(m => m.topics.includes('cursor')).map(m => m.session).sort(), [first.signals.session, second.signals.session].sort(), 20_000)
    await settle(() => page.network.links(), ['0|1b'], 30_000)

    await first.signals.send('cursor', { x: 1 })
    await settle(() => toSecond, [[{ x: 1 }, 'tab']], 10_000)
    await settle(() => toOwner, [[{ x: 1 }, 'relay']], 10_000)
    await sleep(300)
    // Never its own frame, and the sibling took it without passing it on to its link to the owner
    expect(toFirst).toEqual([])
    expect(second.signals.diagnostics()).toMatchObject({ viaTab: 1, forwarded: 0 })

    // Presence: each tab sees the other, and this device is online for it
    await first.presence.set({ name: 'left tab' })
    await settle(() => second.presence.members().find(m => m.session === first.signals.session)?.state, { name: 'left tab' }, 5_000)
    expect(second.presence.online().map(e => e.device)).toContain(first.id)

    // A tab opened later asks its siblings: it hears the first tab's presence long before a refresh (ttl / 3 = 10 s)
    // Blocked from the owner too, whose link would hand it the presence it holds: only the first tab's answer can bring it
    page.network.block('0', '1c')
    const opened = Date.now()
    const third = await page.openSession(1, '1c')
    await settle(() => third.presence.members().find(m => m.session === first.signals.session)?.state, { name: 'left tab' }, 5_000)
    expect(Date.now() - opened).toBeLessThan(8_000)
    stop.abort()
  }, 120_000)

  it('a frame altered on the sibling channel is dropped as forged, and a genuine one delivered', async () => {
    const page = await meshPage(1, { mesh: false })
    const app = page.apps[0]!
    const identity = page.identities[0]!
    const stop = new AbortController()
    const got = collect(app, 'cursor', stop.signal)
    await sleep(100)
    const channel = new BroadcastChannel(siblingChannelName(app.logId, app.id))
    try {
      const now = Date.now()
      const frame = signLogSignalFrame(identity.signingSeed, {
        logId: app.logId, author: app.id, session: 'ab'.repeat(16), seq: 1,
        issuedAtMs: now, expiresAtMs: now + 10_000, topic: 'cursor', to: null, body: { kind: 'clear', text: encodeLogWire('from a tab') },
      })
      const altered = frame.bytes.slice()
      altered[altered.length - 100]! ^= 1
      channel.postMessage({ protocol: CHRONOLOG_PROTOCOL, f: altered })
      await settle(() => app.signals.diagnostics().dropped.forged, 1, 5_000)
      channel.postMessage({ protocol: CHRONOLOG_PROTOCOL, f: frame.bytes })
      await settle(() => got, [['from a tab', 'tab']], 5_000)
    } finally {
      channel.close()
      stop.abort()
    }
  }, 60_000)
})

describe('app.network.pause() and resume()', () => {
  it('pause closes the links, dials no one and keeps writes and signals off the network, and the status says so; resume links, syncs and signals again', async () => {
    const page = await meshPage(2)
    const [owner, member] = page.apps as [LogApplicationSession, LogApplicationSession]
    const stop = new AbortController()
    const toOwner = collect(owner, 'room', stop.signal)
    const toMember = collect(member, 'room', stop.signal)
    await settle(() => page.network.links(), ['0|1'], 30_000)
    // The transport can report its connection before the session has attached
    // the peer. Wait for the same complete status before pause and after resume.
    const connected = (timeoutMs: number) => settle(() => {
      const { network, online, links, signalStream } = member.status
      return { network, online, links, signalStream }
    }, { network: 'online', online: true, links: 1, signalStream: true }, timeoutMs)
    await connected(10_000)

    const pausing = member.network.pause()
    // At once, and not when the stream's request has ended
    expect(member.status).toMatchObject({ network: 'paused', signalStream: false })
    await pausing
    expect(member.network.paused).toBe(true)
    expect(member.peers.list()).toEqual([])
    await settle(() => page.network.links(), [], 5_000)
    expect(member.status).toMatchObject({ network: 'paused', online: false, links: 0, signalStream: false })
    await expect(member.peers.connect(owner.id)).rejects.toMatchObject({ code: 'LOG_NETWORK_PAUSED' })

    // A write stays queued; signals go neither way
    await member.write('feed', 'add', 'while paused')
    await member.sync()
    expect(member.status.pendingOperations).toBe(1)
    await member.signals.send('room', 'from the paused member')
    await owner.signals.send('room', 'to the paused member', { ttlMs: 1_000 })
    // The nearest refused case: going online while paused syncs nothing and keeps the pause
    member.setOnline(true)
    await member.sync()
    expect(member.status).toMatchObject({ network: 'paused', online: false, pendingOperations: 1 })
    // The owner keeps dialing the member it still sees in presence, and gets no link
    await sleep(3_000)
    expect(page.network.links()).toEqual([])
    expect(member.status.pendingOperations).toBe(1)
    expect(toOwner).toEqual([])
    expect(toMember).toEqual([])
    await owner.sync()
    expect(await query(owner, 'feed')).not.toContain('while paused')

    member.network.resume()
    expect(member.network.paused).toBe(false)
    await settle(() => member.status.pendingOperations, 0, 20_000)
    await settle(() => page.network.links(), ['0|1'], 60_000)
    await connected(20_000)
    await owner.sync()
    expect(await query(owner, 'feed')).toContain('while paused')
    await member.signals.send('room', 'back')
    await settle(() => toOwner.map(([payload]) => payload), ['back'], 10_000)
    // The frame sent to it while paused had expired: it is not delivered late
    expect(toMember).toEqual([])
    stop.abort()
  }, 180_000)
})

describe('app.network on an owner port', () => {
  it('a page with write access pauses and resumes the owner\'s session, and its paused follows the status; a read-only page may not', async () => {
    const page = await meshPage(1, { mesh: false })
    const app = page.apps[0]!
    const { serveLogApplication, connectLogApplication } = await import('./log-owner.js')
    const writer = new MessageChannel()
    const reader = new MessageChannel()
    const stops = [serveLogApplication(app, writer.port1, { access: 'write' }), serveLogApplication(app, reader.port1, { access: 'read' })]
    const [remote, readOnly] = await Promise.all([connectLogApplication(writer.port2), connectLogApplication(reader.port2)])
    try {
      await expect(readOnly.network.pause()).rejects.toThrow()
      expect(app.network.paused).toBe(false)
      await remote.network.pause()
      expect(app.network.paused).toBe(true)
      await settle(() => remote.network.paused, true, 5_000)
      expect(remote.status.network).toBe('paused')
      await remote.network.resume()
      expect(app.network.paused).toBe(false)
      await settle(() => remote.network.paused, false, 5_000)
    } finally {
      remote.close()
      readOnly.close()
      for (const stop of stops) stop()
      writer.port1.close(); writer.port2.close(); reader.port1.close(); reader.port2.close()
    }
  }, 60_000)
})
