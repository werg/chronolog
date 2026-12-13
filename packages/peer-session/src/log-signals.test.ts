import { describe, expect, it, vi } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'
import type { RelayedSignal } from './log-session.js'

/** Signed signals and presence (`log-signals.ts`) over peer links and the service relay. */
closePagesAfterEach()

describe('signals on the mesh and the relay', () => {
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
    await expect.poll(() => a.presence.get(b.publicKeyHex)?.online ?? false, { timeout: 10_000 }).toBe(true)
    await b.close()
    await expect.poll(() => a.presence.list().filter(e => e.device !== a.publicKeyHex), { timeout: 10_000 }).toEqual([])
    // Alone: refreshes (every 500 ms here) go nowhere, the relay included
    const alone = a.signals.diagnostics().relayed
    await new Promise(resolve => setTimeout(resolve, 3_000))
    expect(a.signals.diagnostics().relayed).toBe(alone)
    // A newcomer announces itself through the relay and hears the member answer
    const c = await page.open(1, false)
    c.presence.start()
    await expect.poll(() => c.presence.get(a.publicKeyHex)?.online ?? false, { timeout: 5_000 }).toBe(true)
    await expect.poll(() => a.presence.get(c.publicKeyHex)?.online ?? false, { timeout: 5_000 }).toBe(true)
    expect(a.signals.diagnostics().relayed).toBeGreaterThan(alone)
  }, 60_000)

  it('presence through the relay: a newcomer hears of a member at once, long before the member\'s next refresh', async () => {
    const page = await meshPage(2, { mesh: false, presenceTtlMs: 60_000 })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await b.close()
    a.presence.start()
    await expect.poll(() => a.signals.diagnostics().relayed, { timeout: 5_000 }).toBe(1)
    // The member refreshes every 20 s, and its announcement left the relay's ring long ago (here:
    // the newcomer is handed nothing sent before it came); the newcomer's announcement brings its answer now
    const since = Date.now()
    page.gates[1]!.relay = signals => signals.filter(s => s.sentAtMs >= since)
    const c = await page.open(1, false)
    c.presence.start()
    await expect.poll(() => c.presence.get(a.publicKeyHex)?.online ?? false, { timeout: 5_000 }).toBe(true)
  }, 60_000)

  it('a linked member skips the sync a change notice asks for when links carried the change, not when the writer is outside the mesh', async () => {
    const page = await meshPage(4)
    await expect.poll(() => page.network.links().length, { timeout: 30_000, interval: 100 }).toBe(6)
    const reader = page.apps[2]!
    const feed = async () => (await reader.query<string[]>('feed', null)).length
    // The reader cannot pull: each sync it tries is counted as refused
    page.gates[2]!.paused = true
    await page.apps[1]!.write('feed', 'add', 'over the links')
    await expect.poll(feed, { timeout: 10_000 }).toBe(1)
    await new Promise(resolve => setTimeout(resolve, 4_000))
    expect(page.gates[2]!.refused).toBe(0)
    // A writer with no links: only the service has its write, and the notice is the reader's one news of it
    page.gates[2]!.paused = false
    await page.apps[3]!.close()
    const outside = await page.open(3, false)
    const syncs = vi.spyOn(reader.session, 'syncWithHost')
    await outside.write('feed', 'add', 'from outside the mesh')
    await outside.sync()
    await expect.poll(feed, { timeout: 10_000 }).toBe(2)
    expect(syncs).toHaveBeenCalled()
  }, 120_000)
})
