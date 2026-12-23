import { perfCounters } from '@chronolog/canonical'
import { describe, expect, it, vi } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, expectedLinks, meshPage } from './log-peer-mesh-fixture.js'
import { notaryPolicy } from './log-anchors.js'
import { LOG_CHANGED_SIGNAL, LOG_SERVICE_METHODS, LogService, createLog, createLogIdentity, noticeTag, type LogChangeNotice, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { authorityEvaluationCounters, signHostRequest } from './datalog-authority.js'
import { LOG_SIGNAL_MAX_CLOCK_OFFSET_MS, atReceiverClock, decodeLinkSignalFrame, decodeLogSignalFrame, isLinkSignalFrame, signalClockOffset, signalKeyId, signalRecipientDigest, verifyLogSignalFrame } from './log-signal-frame.js'
import { LogSignals, linkDigestOf } from './log-signals.js'
import { decodeLogWire } from './log-wire.js'

/** Signed signals and presence (`log-signals.ts`) over peer links and the service relay. */
closePagesAfterEach()

/** Wait until `check` holds or `timeoutMs` passes (the caller then asserts, so a miss fails as an assertion). */
async function until(check: () => boolean | Promise<boolean>, timeoutMs: number): Promise<void> {
  const end = Date.now() + timeoutMs
  while (Date.now() < end && !(await check())) await new Promise(resolve => setTimeout(resolve, 50))
}

/** A session's signals on a host of its own with one link, recording the presence frames it sends; `hold` keeps seals waiting in `seals`. */
function fakeLeaver() {
  const self = createLogIdentity()
  const logId = 'ab'.repeat(32)
  const lifetime = new AbortController()
  const frames: Uint8Array[] = []
  const state = { seals: [] as (() => void)[], hold: true }
  const signals = new LogSignals({
    logId, publicKeyHex: self.publicKeyHex, signingSeed: self.signingSeed, lifetime: lifetime.signal,
    now: () => Date.now(), mayUseSignals: () => true, resolveKey: () => null, isReader: () => true,
    seal: (_topic, text) => new Promise(resolve => {
      const done = () => { resolve({ kind: 'clear', text }) }
      if (state.hold) state.seals.push(done)
      else done()
    }),
    open: async () => null, relay: async () => undefined, wakeRelay: () => undefined,
  }, { siblings: null })
  signals.attachRoute({ peer: createLogIdentity().publicKeyHex, session: 'cd'.repeat(16), trySend: async bytes => { frames.push(bytes); return true } })
  const sent = () => frames.map(bytes => {
    // Signed when it announces the session, else a link frame
    const frame = isLinkSignalFrame(bytes)
      ? decodeLinkSignalFrame(bytes, logId, self.publicKeyHex, signals.session)
      : decodeLogSignalFrame(bytes, logId, () => self.publicKeyHex).frame
    const body = frame.body as { readonly text: string }
    return { seq: frame.seq, online: (decodeLogWire(body.text) as { readonly online: boolean }).online }
  })
  return Object.assign(state, { signals, sent })
}

describe('signals on the mesh and the relay', () => {
  it('reuses the recipient digest across frames without aliasing distinct device keys', () => {
    const first = createLogIdentity().publicKeyHex
    const second = createLogIdentity().publicKeyHex
    const digest = signalRecipientDigest(first), id = signalKeyId(first)
    expect(id).not.toBe(digest)
    expect(signalRecipientDigest(second)).not.toBe(digest)
    const calls = perfCounters().sha256Sync
    for (let i = 0; i < 13; i++) {
      expect(signalRecipientDigest(first)).toBe(digest)
      expect(signalKeyId(first)).toBe(id)
    }
    expect(perfCounters().sha256Sync).toBe(calls)
  })

  it('rejects frames a relay forged or altered, and delivers the genuine ones', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    let tamper = true
    page.gates[1]!.relay = signals => signals.map(s => {
      if (!tamper || s.topic !== 'chat') return s
      const f = (s.payload as { f: Uint8Array }).f.slice()
      f[f.length - 100]! ^= 1
      return { ...s, payload: { f } }
    })
    const got: unknown[] = []
    const stop = new AbortController()
    void (async () => { for await (const s of b.signals.subscribe({ topics: ['chat'], signal: stop.signal })) got.push(s.payload) })()
    await new Promise(resolve => setTimeout(resolve, 200))
    await a.signals.send('chat', 'altered')
    const handled = () => { const d = b.signals.diagnostics(); return d.delivered + d.dropped.forged + d.dropped.invalid }
    await expect.poll(handled, { timeout: 10_000 }).toBe(1)
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(got).toEqual([])
    expect(b.signals.diagnostics().dropped.forged).toBe(1)
    // A relay inventing a frame of its own (no member's signature at all)
    page.gates[1]!.relay = signals => [...signals, { ...signals[0]!, topic: 'chat', payload: { f: new Uint8Array(64) } } as RelayedSignal].slice(0, signals.length + (signals.length > 0 ? 1 : 0))
    tamper = false
    await a.signals.send('chat', 'genuine')
    await expect.poll(() => got, { timeout: 10_000 }).toEqual(['genuine'])
    expect(b.signals.diagnostics().delivered).toBe(1)
    stop.abort()
  }, 60_000)

  it('a forged copy ahead of the genuine frame does not shadow it, and a replay is dropped before its signature is checked', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    // The relay sends each chat frame three times: a forged copy (same id, altered bytes), the genuine frame, the genuine frame again
    page.gates[1]!.relay = signals => signals.flatMap(s => {
      if (s.topic !== 'chat') return [s]
      const f = (s.payload as { f: Uint8Array }).f.slice()
      f[f.length - 100]! ^= 1
      return [{ ...s, payload: { f } }, s, s]
    })
    const got: unknown[] = []
    const stop = new AbortController()
    void (async () => { for await (const s of b.signals.subscribe({ topics: ['chat'], signal: stop.signal })) got.push(s.payload) })()
    await new Promise(resolve => setTimeout(resolve, 200))
    const checks = () => perfCounters()['signal.verify:chat'] ?? 0
    const before = checks()
    await a.signals.send('chat', 'genuine')
    // Wait for all three copies to be handled, then judge (an assertion, not a timeout, when they were handled wrongly)
    const handled = () => { const d = b.signals.diagnostics(); return d.delivered + d.dropped.forged + d.dropped.duplicate }
    for (const end = Date.now() + 10_000; handled() < 3 && Date.now() < end;) await new Promise(resolve => setTimeout(resolve, 20))
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(got).toEqual(['genuine'])
    expect(b.signals.diagnostics().dropped.duplicate).toBe(1)
    expect(b.signals.diagnostics().dropped.forged).toBe(1)
    // The service checked the frame it relayed once; b checked the forged copy and the genuine frame, not the replay
    expect(checks() - before).toBe(3)
    stop.abort()
  }, 60_000)

  it('delivers group frames over the links to the group members only, and over the relay to a member no link reaches', async () => {
    const page = await meshPage(5)
    // Member 3 (in the group) reaches nobody directly
    for (const other of ['0', '1', '2', '4']) page.network.block('3', other)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '0|4', '1|2', '1|4', '2|4'])
    const [a, b, c, unlinked, d] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession, LogApplicationSession, LogApplicationSession]
    const got = new Map<string, unknown[]>()
    const stop = new AbortController()
    for (const [name, app] of [['b', b], ['c', c], ['unlinked', unlinked]] as const) {
      got.set(name, [])
      void (async () => { for await (const s of app.signals.subscribe({ topics: ['call'], signal: stop.signal })) got.get(name)!.push([s.payload, s.via]) })()
    }
    a.signals.join('call')
    d.signals.join('lobby')
    // Everyone sees who joined what
    for (const member of [b, c, unlinked]) await expect.poll(() => a.presence.get(member.publicKeyHex)?.topics ?? [], { timeout: 10_000 }).toContain('call')
    await expect.poll(() => a.presence.get(d.publicKeyHex)?.topics ?? [], { timeout: 10_000 }).toEqual(['lobby'])
    // The mesh links group members for the group's sake too
    await expect.poll(() => a.peers.list().find(p => p.peer === b.publicKeyHex)?.reasons ?? [], { timeout: 10_000 }).toContain('group:call')
    await new Promise(resolve => setTimeout(resolve, 300))
    const before = d.signals.diagnostics()
    await a.signals.send('call', 'hi group')
    await expect.poll(() => got.get('b'), { timeout: 10_000 }).toEqual([['hi group', 'peer']])
    await expect.poll(() => got.get('c'), { timeout: 10_000 }).toEqual([['hi group', 'peer']])
    await expect.poll(() => got.get('unlinked'), { timeout: 10_000 }).toEqual([['hi group', 'relay']])
    await new Promise(resolve => setTimeout(resolve, 300))
    // The non-member never even received it (nothing dropped as not joined, nothing delivered)
    expect(d.signals.diagnostics().delivered).toBe(before.delivered)
    expect(d.signals.diagnostics().dropped.notJoined).toBe(0)
    stop.abort()
  }, 120_000)

  it('forwards nothing in a full mesh: each member gets each frame once, from its author', async () => {
    const page = await meshPage(4)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '0|2', '0|3', '1|2', '1|3', '2|3'])
    const apps = page.apps
    for (const app of apps) app.presence.start()
    // Every member's presence lists its three links
    for (const app of apps) for (const other of apps) if (other !== app) await expect.poll(() => app.presence.get(other.publicKeyHex)?.links.length ?? 0, { timeout: 15_000 }).toBe(3)
    const got = apps.map(() => 0)
    const stop = new AbortController()
    for (const [i, app] of apps.entries()) if (i > 0) void (async () => { for await (const _ of app.signals.subscribe({ topics: ['room'], signal: stop.signal })) got[i]! += 1 })()
    for (const app of apps) await expect.poll(() => apps[0]!.presence.get(app.publicKeyHex)?.topics ?? ['room'], { timeout: 10_000 }).toContain('room')
    const before = apps.map(app => ({ ...app.signals.diagnostics(), dropped: { ...app.signals.diagnostics().dropped } }))
    for (let k = 0; k < 3; k++) await apps[0]!.signals.send('room', k)
    await expect.poll(() => got.slice(1), { timeout: 10_000 }).toEqual([3, 3, 3])
    await new Promise(resolve => setTimeout(resolve, 300))
    // Each member got each frame once, straight from its author: nobody forwarded, nothing came twice
    for (const [i, app] of apps.entries()) {
      expect(app.signals.diagnostics().forwarded - before[i]!.forwarded).toBe(0)
      expect(app.signals.diagnostics().dropped.duplicate - before[i]!.dropped.duplicate).toBe(0)
    }
    expect(got.slice(1)).toEqual([3, 3, 3])
    stop.abort()
  }, 120_000)

  it('reads a frame on the receiver\'s clock: as sent while the clocks agree, as issued on arrival from a clock off by up to the request freshness, and not at all past it or once old', () => {
    const now = 1_800_000_000_000
    const at = (ahead: number, ttl = 30_000) => signalClockOffset({ issuedAtMs: now + ahead, expiresAtMs: now + ahead + ttl }, now)
    expect(at(0)).toBe(0)
    expect(at(20_000)).toBe(0)
    expect(at(-20_000)).toBe(0)
    // Clocks that agree: a frame past its time is old
    expect(at(-20_000, 10_000)).toBeNull()
    expect(at(47_000)).toBe(47_000)
    expect(at(-47_000)).toBe(-47_000)
    expect(at(LOG_SIGNAL_MAX_CLOCK_OFFSET_MS)).toBe(LOG_SIGNAL_MAX_CLOCK_OFFSET_MS)
    expect(at(LOG_SIGNAL_MAX_CLOCK_OFFSET_MS + 1)).toBeNull()
    expect(at(-LOG_SIGNAL_MAX_CLOCK_OFFSET_MS - 1)).toBeNull()
    // Read as issued on arrival, living as long as its sender gave it
    const frame = { issuedAtMs: now - 47_000, expiresAtMs: now - 17_000 }
    expect(atReceiverClock(frame, signalClockOffset(frame, now)!)).toEqual({ issuedAtMs: now, expiresAtMs: now + 30_000 })
  })

  it('devices whose clocks are up to the request freshness apart link, see each other\'s presence and take each other\'s signals, over the relay and the links', async () => {
    // 1 runs 47 s ahead and 2 runs 47 s behind (as a device with a wrong clock): beyond the 30 s
    // a frame may be issued ahead of its receiver, and beyond the 30 s a frame lives
    const page = await meshPage(3, { clockOffsetsMs: [0, 47_000, -47_000] })
    await vi.waitFor(() => expect(page.network.links()).toEqual(['0|1', '0|2', '1|2']), { timeout: 60_000, interval: 100 })
    const apps = page.apps
    // The mesh already started presence. Send a fresh frame across the established
    // links so a cached announcement from the relay cannot satisfy this check.
    await Promise.all(apps.map(app => app.presence.set('linked')))
    for (const app of apps) for (const other of apps) if (other !== app) {
      await vi.waitFor(() => expect(app.presence.get(other.publicKeyHex)).toMatchObject({ online: true, state: 'linked' }), { timeout: 15_000 })
    }
    const got = apps.map(() => [] as unknown[])
    const stop = new AbortController()
    for (const [i, app] of apps.entries()) void (async () => { for await (const s of app.signals.subscribe({ topics: ['room'], signal: stop.signal })) got[i]!.push(s.payload) })()
    for (const app of apps) for (const other of apps) await vi.waitFor(() => expect(app.presence.get(other.publicKeyHex)?.topics ?? ['room']).toContain('room'), { timeout: 10_000 })
    for (const [i, app] of apps.entries()) await app.signals.send('room', `from ${i}`)
    await vi.waitFor(() => expect(got.map(list => [...list].sort())).toEqual([['from 1', 'from 2'], ['from 0', 'from 2'], ['from 0', 'from 1']]), { timeout: 10_000 })
    // None of their frames was dropped as expired
    expect(apps.every(app => app.signals.diagnostics().dropped.expired === 0)).toBe(true)
    stop.abort()
  }, 120_000)

  it('forwards along a chain to the member its author does not link', async () => {
    const page = await meshPage(3)
    // Waits, then assertions: a frame or presence that never arrives fails an assertion, not a timeout
    page.network.block('0', '2')
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1', '1|2'])
    const [a, b, c] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    for (const app of page.apps) app.presence.start()
    // b is in the group too: frames travel between group members
    b.signals.join('room')
    await until(() => (a.presence.get(c.publicKeyHex)?.links.length ?? 0) === 1, 15_000)
    expect(a.presence.get(c.publicKeyHex)?.links.length ?? 0).toBe(1)
    await until(() => (b.presence.get(a.publicKeyHex)?.links.length ?? 0) === 1, 15_000)
    expect(b.presence.get(a.publicKeyHex)?.links.length ?? 0).toBe(1)
    await until(() => (a.presence.get(b.publicKeyHex)?.links.length ?? 0) === 2, 15_000)
    expect(a.presence.get(b.publicKeyHex)?.links.length ?? 0).toBe(2)
    await until(() => (c.presence.get(b.publicKeyHex)?.links.length ?? 0) === 2, 15_000)
    expect(c.presence.get(b.publicKeyHex)?.links.length ?? 0).toBe(2)
    const got: [unknown, string][] = []
    const stop = new AbortController()
    void (async () => { for await (const s of c.signals.subscribe({ topics: ['room'], signal: stop.signal })) got.push([s.payload, s.via]) })()
    await until(() => (a.presence.get(c.publicKeyHex)?.topics ?? []).includes('room'), 10_000)
    expect(a.presence.get(c.publicKeyHex)?.topics ?? []).toContain('room')
    await until(() => (a.presence.get(b.publicKeyHex)?.topics ?? []).includes('room'), 10_000)
    expect(a.presence.get(b.publicKeyHex)?.topics ?? []).toContain('room')
    const forwarded = b.signals.diagnostics().forwarded
    await a.signals.send('room', 'over b')
    // Waited for, then asserted: a frame that never arrives fails the assertion, not a timeout
    await until(() => got.length > 0, 10_000)
    expect(got).toEqual([['over b', 'peer']])
    expect(b.signals.diagnostics().forwarded - forwarded).toBe(1)
    stop.abort()
  }, 120_000)

  it('presence: joins and state reach the others, a silent device expires, a closing one leaves', async () => {
    const page = await meshPage(3, { mesh: false, presenceTtlMs: 1_500 })
    const [a, b, c] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    const changes: number[] = []
    a.presence.onChange(entries => changes.push(entries.length))
    await b.presence.set({ name: 'bea' })
    c.signals.join('room')
    await a.presence.set(null)
    await expect.poll(() => a.presence.get(b.publicKeyHex)?.state, { timeout: 10_000 }).toEqual({ name: 'bea' })
    await expect.poll(() => a.presence.get(c.publicKeyHex)?.topics, { timeout: 10_000 }).toEqual(['room'])
    expect(a.presence.online().map(e => e.device).sort()).toEqual([b.publicKeyHex, c.publicKeyHex].sort())
    await expect(b.presence.set({ blob: 'x'.repeat(2_000) })).rejects.toThrow('PRESENCE_STATE_TOO_LARGE')
    // b goes silent (its sends fail): its entry expires after the TTL
    page.gates[1]!.muted = true
    await expect.poll(() => a.presence.get(b.publicKeyHex), { timeout: 10_000 }).toBeUndefined()
    // c closes: it says it left, at once
    await c.close()
    await expect.poll(() => a.presence.get(c.publicKeyHex)?.online ?? false, { timeout: 5_000 }).toBe(false)
    expect(a.presence.online()).toEqual([])
    expect(changes.length).toBeGreaterThan(2)
  }, 60_000)

  it('presence through the relay: a member alone sends nothing after announcing, and answers a newcomer\'s announcement', async () => {
    const page = await meshPage(2, { mesh: false, presenceTtlMs: 1_500 })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    a.presence.start()
    b.presence.start()
    await vi.waitFor(() => expect(a.presence.get(b.publicKeyHex)?.online ?? false).toBe(true), { timeout: 10_000 })
    await b.close()
    await vi.waitFor(() => expect(a.presence.list().filter(e => e.device !== a.publicKeyHex)).toEqual([]), { timeout: 10_000 })
    // Alone: refreshes (every 500 ms here) go nowhere, the relay included
    const alone = a.signals.diagnostics().relayed
    await new Promise(resolve => setTimeout(resolve, 3_000))
    expect(a.signals.diagnostics().relayed).toBe(alone)
    // A newcomer announces itself through the relay and hears the member answer
    const c = await page.open(1, false)
    c.presence.start()
    await vi.waitFor(() => expect(c.presence.get(a.publicKeyHex)?.online ?? false).toBe(true), { timeout: 5_000 })
    await vi.waitFor(() => expect(a.presence.get(c.publicKeyHex)?.online ?? false).toBe(true), { timeout: 5_000 })
    expect(a.signals.diagnostics().relayed).toBeGreaterThan(alone)
  }, 60_000)

  it('presence through the relay: a newcomer hears of a member at once, long before the member\'s next refresh', async () => {
    const page = await meshPage(2, { mesh: false, presenceTtlMs: 60_000 })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await b.close()
    a.presence.start()
    await vi.waitFor(() => expect(a.signals.diagnostics().relayed).toBe(1), { timeout: 5_000 })
    // The member refreshes every 20 s, and its announcement left the relay's ring long ago (here:
    // the newcomer is handed nothing sent before it came); the newcomer's announcement brings its answer now
    const since = Date.now()
    page.gates[1]!.relay = signals => signals.filter(s => s.sentAtMs >= since)
    const c = await page.open(1, false)
    c.presence.start()
    await until(() => c.presence.get(a.publicKeyHex)?.online ?? false, 5_000)
    expect(c.presence.get(a.publicKeyHex)?.online ?? false).toBe(true)
  }, 60_000)

  it('a signer closes a window once it passes, though nothing is written after it', async () => {
    const page = await meshPage(2, { mesh: false, finality: () => ({ signers: { roles: ['owner'] }, quorum: 'majority', slackMs: 1_500, intervalMs: 0 }) })
    const [signer, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    const before = Date.now()
    void writer.write('feed', 'add', 'the last write')
    await writer.sync()
    // The signer's last sync comes before the window has passed (it signs no closing statement)
    await signer.sync()
    expect(await signer.query<string[]>('feed', null)).toHaveLength(1)
    // No write, notice or sync follows: the signer's own timer brings the closing statement, and
    // the service holds it for anyone who pulls
    await until(() => (signer.finality('feed').finalThroughMs ?? 0) >= before, 10_000)
    expect(signer.finality('feed').finalThroughMs ?? 0).toBeGreaterThanOrEqual(before)
    await writer.sync()
    expect(writer.finality('feed').finalThroughMs ?? 0).toBeGreaterThanOrEqual(before)
  }, 60_000)

  it('sends a burst through the relay one request at a time, so it never takes the connections a sync needs', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    const got: unknown[] = []
    const stop = new AbortController()
    void (async () => { for await (const s of b.signals.subscribe({ topics: ['burst'], signal: stop.signal })) got.push(s.payload) })()
    await new Promise(resolve => setTimeout(resolve, 300))
    page.gates[0]!.relayDelayMs = 100
    const sent = page.gates[0]!.relayed.frames
    await Promise.all(Array.from({ length: 8 }, (_, i) => a.signals.send('burst', i)))
    expect(page.gates[0]!.relayed.frames - sent).toBe(8)
    expect(page.gates[0]!.relayed.maxInFlight).toBe(1)
    await expect.poll(() => got.length, { timeout: 10_000 }).toBe(8)
    stop.abort()
  }, 60_000)

  it('a linked member skips the sync a change notice asks for when links carried the change, not when the writer is outside the mesh', async () => {
    const page = await meshPage(4)
    await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(6)
    const reader = page.apps[2]!
    const feed = async () => (await reader.query<string[]>('feed', null)).length
    // The reader cannot pull: each sync it tries is counted as refused
    page.gates[2]!.paused = true
    await page.apps[1]!.write('feed', 'add', 'over the links')
    await vi.waitFor(async () => expect(await feed()).toBe(1), { timeout: 10_000 })
    await new Promise(resolve => setTimeout(resolve, 4_000))
    expect(page.gates[2]!.refused).toBe(0)
    // A writer with no links: bounded public writes arrive directly in the change notice's publicBatch
    // (0 extra pull round trips), and an unbatched notice still falls back to syncWithHost.
    page.gates[2]!.paused = false
    await page.apps[3]!.close()
    const outside = await page.open(3, false)
    const syncs = vi.spyOn(reader.session, 'syncWithHost')
    await outside.write('feed', 'add', 'from outside the mesh')
    await outside.sync()
    await vi.waitFor(async () => expect(await feed()).toBe(2), { timeout: 10_000 })
    // Strip publicBatch across the mesh to verify fallback pull via syncWithHost when unbatched
    const prevRelays = page.gates.slice(0, 3).map(g => g.relay)
    for (const gate of page.gates.slice(0, 3)) {
      gate.relay = signals => signals.map(s => {
        if (s.topic !== LOG_CHANGED_SIGNAL) return s
        const { publicBatch: _drop, ...rest } = s
        return rest
      })
    }
    try {
      await outside.write('feed', 'add', 'unbatched from outside the mesh')
      await outside.sync()
      await vi.waitFor(async () => expect(await feed()).toBe(3), { timeout: 10_000 })
      expect(syncs).toHaveBeenCalled()
    } finally {
      page.gates.slice(0, 3).forEach((gate, i) => {
        if (prevRelays[i] === undefined) delete gate.relay
        else gate.relay = prevRelays[i]!
      })
    }
  }, 120_000)

  it('a linked member skips the sync a notice of a private write asks for when its links carried it: the writer uploads the envelope its links carry', async () => {
    const page = await meshPage(3)
    await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(3)
    const reader = page.apps[2]!
    expect(reader.session.signsAnchors).toBe(false)
    // The reader cannot pull: each sync it tries is counted as refused
    page.gates[2]!.paused = true
    // The writer's upload is slow: its links carry the write meanwhile, wrapped while the upload is
    const submit = page.service.submitEntries.bind(page.service)
    vi.spyOn(page.service, 'submitEntries').mockImplementation(async (...args) => {
      await new Promise(resolve => setTimeout(resolve, 1_000))
      return submit(...args)
    })
    await page.apps[1]!.write('notes', 'add', { text: 'over the links' })
    await vi.waitFor(async () => expect((await reader.query<unknown[]>('notes', null)).length).toBe(1), { timeout: 10_000 })
    await new Promise(resolve => setTimeout(resolve, 4_000))
    expect(page.gates[2]!.refused).toBe(0)
  }, 120_000)

  it('linked members that sign no statements take the service\'s statements: a write on a page the service anchors becomes final on both', async () => {
    const page = await meshPage(2, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(1)
    const [writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession]
    expect(writer.session.signsAnchors || reader.session.signsAnchors).toBe(false)
    const op = await writer.write('feed', 'add', 'settles')
    expect((await op.materialized()).outcome).toBe('accepted')
    // Nobody awaits the outcome (an app reads it as it shows it): only the service's notices bring
    // its statements. A statement names no entry, and no link brings one neither member pulled:
    // the notice must still bring them, not a sync ten minutes on
    await vi.waitFor(async () => expect((await op.inspect()).finalized).toBe(true), { timeout: 10_000, interval: 200 })
    await vi.waitFor(() => expect(reader.session.finality('feed').finalCount).toBeGreaterThanOrEqual(1), { timeout: 10_000, interval: 200 })
  }, 120_000)

  it('a member whose link is busy still fetches at once a fact only the service has: it defers only for what it holds', async () => {
    // The service anchors the log, so no member owes it a sync for its statements
    const page = await meshPage(3, { finality: service => notaryPolicy(service.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }) })
    await page.apps[2]!.close()
    // A writer outside the mesh (the agentic case: a member no link of the reader reaches)
    const outside = await page.open(2, false)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    const [reader, linked] = page.apps as [LogApplicationSession, LogApplicationSession]
    await expect.poll(() => reader.peers.list().length, { timeout: 10_000 }).toBe(1)
    const feed = async () => reader.query<string[]>('feed', null)
    // Its link brings a fact, and the notice of the outside write comes with the notice of that one
    await linked.write('feed', 'add', 'over the link')
    await outside.write('feed', 'add', 'only on the service')
    // The link carried the first; the second is named by the notice and held by no link: fetched
    // now, not at a sync ten minutes on
    await vi.waitFor(async () => expect(await feed()).toEqual(expect.arrayContaining(['over the link', 'only on the service'])), { timeout: 8_000 })
  }, 120_000)

  it('observes a public command over the service stream during a blocked pull and repairs corrupt deliveries', async () => {
    const page = await meshPage(2, { mesh: false })
    const [writer, reader] = page.apps as [LogApplicationSession, LogApplicationSession]
    const gate = page.gates[1]!
    reader.presence.start()
    await until(() => (gate.streams ?? 0) > 0, 5000)
    await reader.caughtUp()
    const feed = () => reader.query<string[]>('feed', null)
    gate.paused = true
    try {
      await writer.write('feed', 'add', 'first')
      await writer.sync()
      await until(async () => (await feed()).length === 1, 2000)
      expect(await feed()).toEqual(['first'])
      gate.relay = signals => signals.map(s => s.topic === LOG_CHANGED_SIGNAL
        ? { ...s, publicBatch: { domain: 'feed', facts: [{}] } } as unknown as RelayedSignal : s)
      await writer.write('feed', 'add', 'second')
      await writer.sync()
      await until(() => gate.refused > 0, 2000)
      expect(await feed()).toEqual(['first'])
    } finally { gate.paused = false }
    await reader.caughtUp()
    expect(await feed()).toEqual(['first', 'second'])
  }, 30_000)

  it('a change notice names entries by opaque tags: a guest learns no private domain, entry id or private write count, and a member holds the tags of what it took', async () => {
    const page = await meshPage(2, { mesh: false })
    const [owner, writer] = page.apps as [LogApplicationSession, LogApplicationSession]
    const logId = owner.session.logId
    const guest = createLogIdentity()
    // The notices as the service reports them to its host, as the host pushes them to the guest
    // (`signalFor`), and as an in-process stream hears them, the guest's and a member's
    const reported: RelayedSignal[] = []
    const prior = page.service.signalListener
    page.service.signalListener = (id, signal) => { prior?.(id, signal); if (signal.topic === LOG_CHANGED_SIGNAL) reported.push(signal) }
    const heard = { guest: [] as LogChangeNotice[], member: [] as LogChangeNotice[] }
    const stop = new AbortController()
    for (const [who, identity] of [['guest', guest], ['member', page.identities[1]!]] as const) {
      const poll = signHostRequest({ to: page.service.address, action: 'signal_poll', logId, signer: identity, issuedAtMs: Date.now(), body: {} })
      void page.service.watchSignals(poll, batch => { for (const s of batch.signals) if (s.topic === LOG_CHANGED_SIGNAL && s.payload !== null) heard[who].push(s.payload as LogChangeNotice) }, stop.signal)
    }
    await new Promise(resolve => setTimeout(resolve, 100))
    reported.length = 0
    const published = await writer.write('feed', 'add', 'public')
    await writer.write('notes', 'add', { text: 'private 1' })
    await writer.write('notes', 'add', { text: 'private 2' })
    await writer.sync()
    await expect.poll(() => heard.member.flatMap(n => n.sealed ?? []).flatMap(([, tags]) => tags).length, { timeout: 10_000 }).toBe(2)
    stop.abort()
    const pushed = await Promise.all(reported.map(s => page.service.signalFor(logId, guest.publicKeyHex, s)))
    const guestViews = [...heard.guest, ...pushed.map(s => s!.payload as LogChangeNotice)]
    expect(guestViews.length).toBeGreaterThan(1)
    for (const notice of guestViews) {
      // A mark and public tags only: no private part, no lockbox news
      expect(Object.keys(notice).sort()).toEqual(['entries', 'mark'])
      for (const tag of notice.entries ?? []) expect(tag).toMatch(/^[0-9a-f]{32}$/u)
      const text = JSON.stringify(notice)
      expect(text).not.toMatch(/[0-9a-f]{64}/u)
      expect(text).not.toContain('secret')
    }
    // Two private writes and one public: the guest hears of the public one alone
    const guestTags = heard.guest.flatMap(n => n.entries ?? [])
    expect(guestTags).toEqual([noticeTag(logId, 'feed', published.id)])
    expect(pushed.flatMap(s => (s!.payload as LogChangeNotice).entries ?? [])).toEqual(guestTags)
    // A member hears the private ones as tags of their domain, and the writer holds every tag
    const sealed = heard.member.flatMap(n => n.sealed ?? [])
    expect(sealed.map(([domain]) => domain)).toEqual(['secret'])
    const memberTags = [...heard.member.flatMap(n => n.entries ?? []), ...sealed.flatMap(([, tags]) => tags)]
    expect(JSON.stringify(heard.member)).not.toMatch(/[0-9a-f]{64}/u)
    expect(memberTags).toHaveLength(3)
    expect(memberTags.every(tag => writer.session.holdsTag(tag))).toBe(true)
    // The owner takes them from the service, and then holds them too
    await owner.sync()
    expect(memberTags.every(tag => owner.session.holdsTag(tag))).toBe(true)
    // Reopened with the service refusing its pulls, it holds them again from its own store
    const held = owner.session.heldTagCount
    await owner.close()
    page.gates[0]!.paused = true
    const reopened = await page.open(0, false)
    expect(memberTags.every(tag => reopened.session.holdsTag(tag))).toBe(true)
    expect(reopened.session.heldTagCount).toBe(held)
  }, 60_000)

  it('a linked member syncs on a notice of a fact it does not hold, though a link brought other news at the same time', async () => {
    // News a link brings around a notice (another member's write, anchor statements) never stands
    // in for what the notice names. Tendriller's commons E2E (CI run 49380445482): the owner,
    // linked to a guest, heard the guest's write and pulled nothing for a minute.
    const page = await meshPage(4)
    await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(6)
    const reader = page.apps[2]!
    const feed = async () => (await reader.query<string[]>('feed', null)).length
    await page.apps[3]!.close()
    const outside = await page.open(3, false)
    // The notices only name what the service stored: a notice that carries the write itself needs no sync
    for (const gate of page.gates.slice(0, 3)) {
      gate.relay = signals => signals.map(s => {
        if (s.topic !== LOG_CHANGED_SIGNAL) return s
        const { publicBatch: _drop, ...rest } = s
        return rest
      })
    }
    await Promise.all([page.apps[1]!.write('feed', 'add', 'over the links'), outside.write('feed', 'add', 'from outside the mesh')])
    await outside.sync()
    await vi.waitFor(async () => expect(await feed()).toBe(2), { timeout: 10_000 })
  }, 120_000)

  it('announces its presence again through the relay when the stream comes back after a drop, and not while it stays up', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    let relayed = 0
    let streams = 0
    let drop: (() => void) | null = null
    const host = {
      address: service.address, ...Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown)(...args)])),
      relaySignalFrame: (...args: unknown[]) => { relayed += 1; return (service.relaySignalFrame as (...a: unknown[]) => unknown)(...args) },
      watchSignals: async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
        streams += 1
        onSignals(await service.authorizeSignalWatch(request))
        await new Promise<void>(resolve => { drop = resolve; signal.addEventListener('abort', () => resolve(), { once: true }) })
      },
    } as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, presence: { ttlMs: 1_500 } })
    try {
      app.presence.start()
      await vi.waitFor(() => expect(relayed).toBe(1))
      await vi.waitFor(() => expect(streams).toBe(1))
      // Alone with the stream up: refreshes (every 500 ms) stay off the relay
      await new Promise(resolve => setTimeout(resolve, 1_200))
      expect(relayed).toBe(1)
      drop!()
      await vi.waitFor(() => expect(streams).toBe(2), { timeout: 5_000 })
      await vi.waitFor(() => expect(relayed).toBe(2), { timeout: 5_000 })
    } finally { await app.close() }
  }, 30_000)

  it('keeps exchanging presence over its links while every signal stream is down, and opens them again', async () => {
    const page = await meshPage(2)
    await expect.poll(() => page.network.links(), { timeout: 30_000, interval: 100 }).toEqual(['0|1'])
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    a.presence.start()
    b.presence.start()
    await until(() => b.presence.get(a.publicKeyHex)?.online === true, 15_000)
    // The host goes away for signals: streams end, new ones fail, frames have nowhere to go
    for (const gate of page.gates) gate.socketDown = true
    const relayedBefore = page.gates.map(gate => gate.relayed.frames)
    const streamsBefore = page.gates.map(gate => gate.streams ?? 0)
    await a.presence.set({ name: 'ada' })
    await until(() => JSON.stringify(b.presence.get(a.publicKeyHex)?.state) === '{"name":"ada"}', 10_000)
    expect(b.presence.get(a.publicKeyHex)?.state).toEqual({ name: 'ada' })
    expect(page.gates.map(gate => gate.relayed.frames)).toEqual(relayedBefore)
    // Each session keeps trying its stream, soon (within the 4 s cap)
    await until(() => page.gates.every((gate, i) => (gate.streams ?? 0) >= streamsBefore[i]! + 2), 10_000)
    expect(page.gates.every((gate, i) => (gate.streams ?? 0) >= streamsBefore[i]! + 2)).toBe(true)
    for (const gate of page.gates) gate.socketDown = false
    await b.presence.set({ name: 'bea' })
    await until(() => JSON.stringify(a.presence.get(b.publicKeyHex)?.state) === '{"name":"bea"}', 10_000)
    expect(a.presence.get(b.publicKeyHex)?.state).toEqual({ name: 'bea' })
  }, 120_000)

  it('a visitor on a page it only reads hears signals and sends none: no frame, no refusal', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const sent = new Map<string, number>()
    const refused = new Map<string, number>()
    const host = {
      address: service.address, ...Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown)(...args)])),
      relaySignalFrame: async (logId: string, frame: Uint8Array, to: string | null = null) => {
        const devices = (await service.authorityRegisters(logId)).devices
        const author = verifyLogSignalFrame(frame, logId, keyId => devices.get(`pid:${keyId}`) ?? null).author
        sent.set(author, (sent.get(author) ?? 0) + 1)
        try { return await service.relaySignalFrame(logId, frame, to) } catch (err) { refused.set(author, (refused.get(author) ?? 0) + 1); throw err }
      },
      watchSignals: service.watchSignals.bind(service),
    } as unknown as LogServiceApi
    const owner = createLogIdentity(), visitor = createLogIdentity()
    // A page anyone may read and only members write: no guest writes
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, presence: { ttlMs: 1_500 }, peers: { createPeerConnection: () => { throw new Error('no WebRTC in this test') } } })
    const member = await open(owner)
    const guest = await open(visitor)
    try {
      await member.sync()
      await guest.sync()
      expect(guest.signals.canSend).toBe(false)
      // The visitor's page does what a member's does: presence, a topic, the mesh
      guest.presence.start()
      guest.signals.join('feed')
      const heard: unknown[] = []
      const stop = new AbortController()
      void (async () => { for await (const s of guest.signals.subscribe({ topics: ['feed'], signal: stop.signal })) heard.push(s.payload) })()
      member.presence.start()
      member.signals.join('feed')
      await until(() => guest.presence.get(owner.publicKeyHex)?.online === true, 10_000)
      await member.signals.send('feed', 'news')
      await until(() => heard.length > 0, 5_000)
      expect(heard).toEqual(['news'])
      // Refreshes come and go (every 500 ms): the visitor still sends nothing
      await new Promise(resolve => setTimeout(resolve, 2_000))
      await expect(guest.signals.send('feed', 'hi')).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      expect(sent.get(visitor.publicKeyHex) ?? 0).toBe(0)
      expect(refused.get(visitor.publicKeyHex) ?? 0).toBe(0)
      expect([...refused.values()].reduce((x, y) => x + y, 0)).toBe(0)
      expect(sent.get(owner.publicKeyHex) ?? 0).toBeGreaterThan(0)
      stop.abort()
    } finally {
      await guest.close()
      await member.close()
    }
  }, 60_000)

  it('presence: a member republishes a burst of opening links as one frame, and no member forwards a frame to a neighbour linked to its author', async () => {
    const page = await meshPage(5, { presenceTtlMs: 60_000 })
    const apps = page.apps
    const keys = page.identities.map(id => id.publicKeyHex)
    // Distinct presence frames of member 1 that any member hears (each frame reaches at least the
    // members linked to 1 when it goes out)
    const heard = new Set<number>()
    for (const [i, app] of apps.entries()) if (i !== 1) app.presence.onChange(entries => {
      for (const e of entries) if (e.device === keys[1]) heard.add(e.issuedAtMs)
    })
    const want = expectedLinks(page, [0, 1, 2, 3, 4])
    await until(() => JSON.stringify(page.network.links()) === JSON.stringify(want), 30_000)
    expect(page.network.links()).toEqual(want)
    // The links settle, and their republish goes out
    await new Promise(resolve => setTimeout(resolve, 3_000))
    // Member 1 loses its four links one after another, half a second apart, and redials each about
    // a second after it closed: closes and reopens interleave over some 2.5 s, each reopen well
    // apart from the next. Coalesced, that churn is two frames (one per window); a frame per
    // opened link would be four or more
    const heardBefore = heard.size
    for (const i of [0, 2, 3, 4]) {
      page.network.cut('1', String(i))
      await new Promise(resolve => setTimeout(resolve, 500))
    }
    await until(() => JSON.stringify(page.network.links()) === JSON.stringify(want), 30_000)
    expect(page.network.links()).toEqual(want)
    await new Promise(resolve => setTimeout(resolve, 3_000))
    expect(heard.size - heardBefore).toBeLessThanOrEqual(2)
    // A full mesh: every neighbour hears each frame from its author, so nobody forwards
    const forwarded = () => apps.reduce((n, a) => n + a.signals.diagnostics().forwarded, 0)
    const before = forwarded()
    await apps[1]!.presence.set({ status: 'away' })
    await until(() => apps.every((a, i) => i === 1 || (a.presence.get(keys[1]!)?.state as { status?: string } | null)?.status === 'away'), 10_000)
    for (const [i, a] of apps.entries()) if (i !== 1) expect((a.presence.get(keys[1]!)?.state as { status?: string } | null)?.status).toBe('away')
    expect(forwarded() - before).toBe(0)
  }, 60_000)

  it('presence reaches every member over the links of a partial mesh, though forwarders skip neighbours linked to the author', async () => {
    const members = [...Array(10).keys()]
    const page = await meshPage(10, { presenceTtlMs: 60_000 })
    const keys = page.identities.map(id => id.publicKeyHex)
    // The neighbour ring, and the group rings of the topics members join as their presence shows
    // them (more links, which may link one member to all): wait until the links stop changing
    const want = expectedLinks(page, members)
    // A stable link graph does not imply the devices know whom to
    // reach. A sender that sees only its own neighbours can legitimately
    // send an unsigned link-only frame, which nobody can forward.
    const allPresent = () => members.every(i => members.every(j =>
      i === j || page.apps[i]!.presence.get(keys[j]!)?.online === true))
    // Forwarders use the neighbours' last advertised links, which can still describe
    // a previous graph after the transport has settled. Keep the relay until every
    // member has the same view of the links that this test is about to exercise.
    const digests = page.apps.map((app, i) => linkDigestOf(keys[i]!, app.signals.session))
    const linksAdvertised = () => {
      const current = new Set(page.network.links())
      return members.every(of => {
        const neighbours = members.filter(i => current.has([String(i), String(of)].sort().join('|')))
        return members.every(by => {
          if (by === of) return true
          const advertised = page.apps[by]!.presence.get(keys[of]!)?.links
          return advertised?.length === neighbours.length && neighbours.every(i => advertised.includes(digests[i]!))
        })
      })
    }
    let seen = '', since = Date.now()
    const settled = () => {
      const now = JSON.stringify(page.network.links())
      if (now !== seen) { seen = now; since = Date.now() }
      return Date.now() - since >= 3_000 && want.every(l => page.network.links().includes(l))
    }
    const deadline = Date.now() + 60_000
    await until(settled, 60_000)
    expect(settled()).toBe(true)
    // Initial announcements can predate the final links. A chain tick refreshes
    // an existing announcement but cannot teach a peer a missing anchor.
    await Promise.all(page.apps.map(app => app.presence.set('linked')))
    await until(() => settled() && allPresent() && linksAdvertised(), deadline - Date.now())
    expect(settled()).toBe(true)
    expect(page.network.links()).toEqual(expect.arrayContaining(want))
    expect(allPresent()).toBe(true)
    expect(linksAdvertised()).toBe(true)
    // Links only from now on
    for (const gate of page.gates) gate.muted = true
    // An author some member has no link to: that member can hear it only from a forwarder
    const links = new Set(page.network.links())
    const linked = (i: number, j: number) => links.has([String(i), String(j)].sort().join('|'))
    const author = members.find(i => members.some(j => j !== i && !linked(i, j)))!
    const others = members.filter(i => i !== author)
    expect(others.filter(j => !linked(author, j)).length).toBeGreaterThan(0)
    const forwarded = () => page.apps.reduce((n, a) => n + a.signals.diagnostics().forwarded, 0)
    const before = forwarded()
    await page.apps[author]!.presence.set({ status: 'away' })
    const away = (i: number) => (page.apps[i]!.presence.get(keys[author]!)?.state as { status?: string } | null)?.status === 'away'
    await until(() => others.every(away), 15_000)
    expect(others.filter(i => !away(i))).toEqual([])
    // Some heard it forwarded
    expect(forwarded() - before).toBeGreaterThan(0)
  }, 120_000)

  it('a member whose link to the author just closed hears its presence from the others, though its presence still declares that link', async () => {
    const members = [0, 1, 2, 3]
    const page = await meshPage(4, { presenceTtlMs: 60_000 })
    const keys = page.identities.map(id => id.publicKeyHex)
    const digests = page.apps.map((a, i) => linkDigestOf(keys[i]!, a.signals.session))
    const linked = (i: number) => page.apps[i]!.peers.list().map(p => keys.indexOf(p.peer)).sort()
    const declared = (by: number, of: number) => (page.apps[by]!.presence.get(keys[of]!)?.links ?? []).map(d => digests.indexOf(d)).sort()
    // A full mesh, every member's presence declaring the links it holds, as every other member sees it
    await until(() => JSON.stringify(page.network.links()) === JSON.stringify(expectedLinks(page, members)) &&
      members.every(of => members.every(by => by === of || JSON.stringify(declared(by, of)) === JSON.stringify(linked(of)))), 60_000)
    expect(page.network.links()).toEqual(expectedLinks(page, members))
    // The link 0-3 closes; 3 republishes its links only once its changes settle
    page.network.block('0', '3')
    page.network.cut('0', '3')
    await until(() => !linked(0).includes(3) && !linked(3).includes(0), 10_000)
    expect([linked(0), linked(3)]).toEqual([[1, 2], [1, 2]])
    expect(declared(1, 3)).toContain(0)
    for (const gate of page.gates) gate.muted = true
    const forwarded = () => page.apps.reduce((n, a) => n + a.signals.diagnostics().forwarded, 0)
    const before = forwarded()
    await page.apps[0]!.presence.set({ status: 'away' })
    const away = (i: number) => (page.apps[i]!.presence.get(keys[0]!)?.state as { status?: string } | null)?.status === 'away'
    // 1 and 2 hold the frame back from 3 while 3 declares the link to 0, and send it once 3 no longer does
    await until(() => members.slice(1).every(away), 10_000)
    expect(members.slice(1).filter(i => !away(i))).toEqual([])
    expect(declared(1, 3)).toEqual([1, 2])
    expect(forwarded() - before).toBeGreaterThan(0)
  }, 120_000)

  it('a closing session\'s offline presence reaches every linked member at once, though its links still held the frame when it closed them and its process exits right after', async () => {
    const members = [0, 1, 2]
    const page = await meshPage(3, { presenceTtlMs: 60_000 })
    const keys = page.identities.map(id => id.publicKeyHex)
    const online = (by: number, of: number) => page.apps[by]!.presence.get(keys[of]!)?.online === true
    // Attached at both ends, not merely connected: the network lists a link while its handshake
    // still runs, and presence shows online over the relay by then
    const attached = () => page.apps.map(a => a.peers.list().length)
    await until(() => JSON.stringify(page.network.links()) === JSON.stringify(expectedLinks(page, members)) &&
      attached().every(n => n === 2) && members.every(by => members.every(of => by === of || online(by, of))), 60_000)
    expect(page.network.links()).toEqual(expectedLinks(page, members))
    expect(attached()).toEqual([2, 2, 2])
    // Links only from now on, and what 1 sends leaves its links 100 ms later: a connection closed
    // sooner drops it (as closing an RTCPeerConnection drops what SCTP has not sent)
    for (const gate of page.gates) gate.muted = true
    page.network.delay('1', 100)
    await page.apps[1]!.close()
    // Its process exits once the close resolves: whatever a connection of it still holds is lost
    page.network.cut('1', '0')
    page.network.cut('1', '2')
    // Well before its presence (60 s) expires
    await until(() => !online(0, 1) && !online(2, 1), 1_000)
    expect([page.apps[0]!.presence.get(keys[1]!)?.online, page.apps[2]!.presence.get(keys[1]!)?.online]).toEqual([false, false])
  }, 120_000)

  it('a publication waiting when a session leaves sends nothing after the offline presence', async () => {
    const leaver = fakeLeaver()
    leaver.hold = false
    const waiting = leaver.signals.presence.set('busy')
    await Promise.all([leaver.signals.presence.leave(), waiting])
    expect(leaver.sent().map(f => f.online)).toEqual([false])
  })

  it('a publication still sealing when a session leaves is numbered before the offline presence, however late its seal finishes', async () => {
    const leaver = fakeLeaver()
    const publishing = leaver.signals.presence.set('busy')
    await until(() => leaver.seals.length === 1, 5_000)
    expect(leaver.seals.length).toBe(1)
    leaver.hold = false
    await leaver.signals.presence.leave()
    leaver.seals[0]!()
    await publishing
    const [offline, online] = leaver.sent()
    expect([offline!.online, online!.online]).toEqual([false, true])
    expect(offline!.seq).toBeGreaterThan(online!.seq)
  })

  it('a closing session waits a bounded while for a stuck link to send its offline presence', async () => {
    const page = await meshPage(2, { presenceTtlMs: 60_000 })
    const keys = page.identities.map(id => id.publicKeyHex)
    await until(() => JSON.stringify(page.network.links()) === JSON.stringify(expectedLinks(page, [0, 1])) && page.apps[0]!.presence.get(keys[1]!)?.online === true, 60_000)
    expect(page.network.links()).toEqual(expectedLinks(page, [0, 1]))
    // 1's link holds what it sends for 10 s: the close gives up on it (250 ms) and does not wait
    page.network.delay('1', 10_000)
    const started = Date.now()
    const outcome = await Promise.race([
      page.apps[1]!.close().then(() => 'closed'),
      new Promise(resolve => setTimeout(() => resolve('still closing'), 3_000)),
    ])
    expect(outcome).toBe('closed')
    expect(Date.now() - started).toBeLessThan(3_000)
  }, 120_000)
})

it('pushes one signal with one authority evaluation, isolating listener failures', async () => {
  let suspend = false
  const host = new LogService({
    identity: createLogIdentity(), store: new MemoryBytesStore(),
    suspendedAccount: (_id, account) => {
      if (suspend && account === 'owner') throw new Error('Account lookup unavailable')
      return false
    },
  })
  const owner = createLogIdentity()
  const guest = createLogIdentity()
  const { logId } = await createLog(host, { creator: owner, creatorAccountId: 'owner', grants: [] })
  const signal: RelayedSignal = { topic: LOG_CHANGED_SIGNAL, from: 'host', to: null, seq: 1, sentAtMs: 1,
    payload: { mark: 'mark', entries: ['public'], sealed: [['private', ['hidden']]], lockboxes: true } }
  const filtered = { ...signal, payload: { mark: 'mark', entries: ['public'] } }
  const listeners = [guest.publicKeyHex, owner.publicKeyHex, guest.publicKeyHex]
  const before = authorityEvaluationCounters.evaluations
  const views = await host.signalForMany(logId, listeners, signal)
  expect(views).toEqual([filtered, signal, filtered])
  expect(await host.signalForMany(logId, [], signal)).toEqual([])
  expect(authorityEvaluationCounters.evaluations - before).toBeLessThanOrEqual(1)
  suspend = true
  expect(await host.signalForMany(logId, listeners, signal)).toEqual([filtered, null, filtered])
  suspend = false
  expect(await host.signalForMany(logId, listeners, signal)).toEqual(views)
})
