import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import {
  LOG_SIGNAL_MAX_TTL_MS, checkPresenceChain, createPresenceChain, decodePresenceTick, encodeLinkSignalFrame, encodePresenceTick, isPresenceTick, signLogSignalFrame, signalKeyId,
  type PresenceChain,
} from './log-signal-frame.js'
import { LOG_PRESENCE_TOPIC, LogSignals, type LogSignalsHost } from './log-signals.js'
import { encodeLogWire } from './log-wire.js'

/**
 * Presence hash chains (docs/PQC_AT_SCALE.md, item 4): a signed presence frame anchors a chain,
 * and each unchanged refresh through the relay reveals its next step instead of signing again.
 */

const LOG_ID = '2'.repeat(64)
const until = async (check: () => boolean, ms: number) => {
  const end = Date.now() + ms
  while (!check() && Date.now() < end) await new Promise(resolve => setTimeout(resolve, 25))
}

/** Two sessions whose only path is a relay that runs `filter` over each frame; `skew` sets each one's clock off. */
function pair(filter: (bytes: Uint8Array, to: 'a' | 'b') => Uint8Array[] = bytes => [bytes], skew: Record<'a' | 'b', number> = { a: 0, b: 0 }, presenceTtlMs = 1_500) {
  const ids = { a: createLogIdentity(), b: createLogIdentity() }
  const keys = new Map(Object.values(ids).map(id => [signalKeyId(id.publicKeyHex), id.publicKeyHex]))
  const lifetime = new AbortController()
  const engines = {} as Record<'a' | 'b', LogSignals>
  const relayed: Record<'a' | 'b', Uint8Array[]> = { a: [], b: [] }
  for (const name of ['a', 'b'] as const) {
    const other = name === 'a' ? 'b' : 'a'
    const host: LogSignalsHost = {
      logId: LOG_ID, publicKeyHex: ids[name].publicKeyHex, signingSeed: ids[name].signingSeed, lifetime: lifetime.signal, now: () => Date.now() + skew[name],
      mayUseSignals: () => true, isReader: () => true, resolveKey: keyId => keys.get(keyId) ?? null,
      seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
      relay: async (_topic, bytes) => {
        relayed[name].push(bytes)
        for (const copy of filter(bytes, other)) void engines[other].receiveRelayed({ f: copy })
      },
      wakeRelay: () => undefined,
    }
    engines[name] = new LogSignals(host, { presenceTtlMs })
  }
  return { ids, engines, relayed, stop: () => lifetime.abort() }
}

describe('presence hash chains', () => {
  it('a chain checks lost and reordered steps, and nothing revealed early, out of range or made up', () => {
    const values = createPresenceChain(8)
    expect(checkPresenceChain(values[0]!, 0, values[1]!, 1)).toBe(true)
    // Steps 2 to 4 lost: step 5 hashes back to step 1
    expect(checkPresenceChain(values[1]!, 1, values[5]!, 5)).toBe(true)
    // An older or repeated step is not news
    expect(checkPresenceChain(values[5]!, 5, values[3]!, 3)).toBe(false)
    expect(checkPresenceChain(values[5]!, 5, values[5]!, 5)).toBe(false)
    // A value at the wrong step, and a made-up one
    expect(checkPresenceChain(values[0]!, 0, values[4]!, 3)).toBe(false)
    expect(checkPresenceChain(values[0]!, 0, globalThis.crypto.getRandomValues(new Uint8Array(32)), 2)).toBe(false)
    const author = createLogIdentity()
    const tick = encodePresenceTick(LOG_ID, author.publicKeyHex, 'cd'.repeat(16), 3, values[3]!)
    expect(isPresenceTick(tick)).toBe(true)
    expect(tick.byteLength).toBeLessThan(200)
    expect(decodePresenceTick(tick, LOG_ID)).toMatchObject({ authorKeyId: signalKeyId(author.publicKeyHex), session: 'cd'.repeat(16), step: 3 })
    expect(() => decodePresenceTick(tick, '3'.repeat(64))).toThrow('SIGNAL_FRAME_FOREIGN')
  })

  it('unchanged refreshes through the relay are ticks: one signature keeps a member present far past its time to live', async () => {
    const p = pair()
    p.engines.a.presence.start()
    p.engines.b.presence.start()
    await until(() => p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online === true && p.engines.a.presence.get(p.ids.b.publicKeyHex)?.online === true, 5_000)
    // Each answered the other's announcement with a new anchor: settled from here
    await new Promise(resolve => setTimeout(resolve, 300))
    const signed = p.engines.a.diagnostics().signed
    // Four times the time to live, nothing changing
    await new Promise(resolve => setTimeout(resolve, 6_000))
    const a = p.engines.a.diagnostics()
    expect(a.signed - signed).toBe(0)
    expect(a.ticks).toBeGreaterThanOrEqual(8)
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online).toBe(true)
    expect(p.engines.b.diagnostics().dropped.forged).toBe(0)
    // A change is signed again, and the chain starts over
    await p.engines.a.presence.set({ name: 'ada' })
    expect(p.engines.a.diagnostics().signed - signed).toBe(1)
    await until(() => JSON.stringify(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.state) === '{"name":"ada"}', 2_000)
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.state).toEqual({ name: 'ada' })
    p.stop()
  }, 30_000)

  it('a member answers a newcomer with a new anchor, not a tick of a chain the newcomer never saw', async () => {
    // b hears nothing until it comes online: a's chain is under way before b exists for it
    let joined = false
    const p = pair((bytes, to) => (to === 'b' && !joined ? [] : [bytes]))
    p.engines.a.presence.start()
    await until(() => p.engines.a.diagnostics().ticks >= 2, 5_000)
    const signed = p.engines.a.diagnostics().signed
    joined = true
    p.engines.b.presence.start()
    await until(() => p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online === true, 1_500)
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online).toBe(true)
    expect(p.engines.a.diagnostics().signed).toBe(signed + 1)
    p.stop()
  }, 30_000)

  it('lost and reordered ticks, made-up ones and steps revealed before their time change nothing', async () => {
    let n = 0
    let previous: Uint8Array | null = null
    // Toward b: every third tick lost, and each tick that arrives followed by the one before it
    const p = pair((bytes, to) => {
      if (to !== 'b' || !isPresenceTick(bytes)) return [bytes]
      n += 1
      if (n % 3 === 0) return []
      const out = previous === null ? [bytes] : [bytes, previous]
      previous = bytes
      return out
    })
    p.engines.a.presence.start()
    p.engines.b.presence.start()
    await until(() => p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online === true, 5_000)
    await new Promise(resolve => setTimeout(resolve, 5_000))
    const b = p.engines.b.diagnostics()
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.online).toBe(true)
    expect(b.dropped.duplicate).toBeGreaterThan(0)
    expect(b.dropped.forged).toBe(0)
    // A made-up value, and the anchor's last step before its time: both forged, presence unchanged
    const tick = decodePresenceTick(p.relayed.a.filter(isPresenceTick).at(-1)!, LOG_ID)
    const before = p.engines.b.presence.get(p.ids.a.publicKeyHex)?.expiresAtMs
    await p.engines.b.receiveRelayed({ f: encodePresenceTick(LOG_ID, p.ids.a.publicKeyHex, tick.session, tick.step + 1, globalThis.crypto.getRandomValues(new Uint8Array(32))) })
    expect(p.engines.b.diagnostics().dropped.forged).toBe(1)
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.expiresAtMs).toBe(before)
    // Genuine steps of another device's chain: one due within the clock skew is taken, one due
    // 40 s from now (beyond the 30 s skew) is not, though it hashes back
    const d = createLogIdentity(), session = '12'.repeat(16)
    const values = createPresenceChain(64)
    const issuedAtMs = Date.now()
    const anchor = signLogSignalFrame(d.signingSeed, {
      logId: LOG_ID, author: d.publicKeyHex, session, seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 64_000 + 1_500, topic: LOG_PRESENCE_TOPIC, to: null,
      body: { kind: 'clear', text: encodeLogWire({ v: 1, online: true, state: null, topics: [], links: [] }) },
      chain: { head: Buffer.from(values[0]!).toString('hex'), steps: 64, stepMs: 1_000 },
    })
    expect(await p.engines.b.receiveRelayed({ f: anchor.bytes })).toBe(true)
    expect(p.engines.b.presence.get(d.publicKeyHex)?.expiresAtMs).toBe(issuedAtMs + 1_500)
    expect(await p.engines.b.receiveRelayed({ f: encodePresenceTick(LOG_ID, d.publicKeyHex, session, 40, values[40]!) })).toBe(false)
    expect(p.engines.b.diagnostics().dropped.forged).toBe(2)
    expect(await p.engines.b.receiveRelayed({ f: encodePresenceTick(LOG_ID, d.publicKeyHex, session, 20, values[20]!) })).toBe(true)
    expect(p.engines.b.presence.get(d.publicKeyHex)?.expiresAtMs).toBe(issuedAtMs + 20_000 + 1_500)
    p.stop()
  }, 30_000)

  it('a tick of a chain the receiver never saw is dropped; the presence snapshot carries the anchor with its newest tick', async () => {
    const p = pair()
    p.engines.a.presence.start()
    p.engines.b.presence.start()
    await until(() => p.engines.a.diagnostics().ticks >= 2, 5_000)
    // A third session that saw nothing: a tick alone tells it nothing
    const c = createLogIdentity()
    const lifetime = new AbortController()
    const keys = new Map([p.ids.a, p.ids.b, c].map(id => [signalKeyId(id.publicKeyHex), id.publicKeyHex]))
    const third = new LogSignals({
      logId: LOG_ID, publicKeyHex: c.publicKeyHex, signingSeed: c.signingSeed, lifetime: lifetime.signal, now: () => Date.now(),
      mayUseSignals: () => true, isReader: () => true, resolveKey: keyId => keys.get(keyId) ?? null,
      seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
      relay: async () => undefined, wakeRelay: () => undefined,
    }, { presenceTtlMs: 1_500 })
    expect(await third.receiveRelayed({ f: p.relayed.a.filter(isPresenceTick).at(-1)! })).toBe(false)
    expect(third.diagnostics().dropped.unknownChain).toBe(1)
    expect(third.presence.get(p.ids.a.publicKeyHex)).toBeUndefined()
    // b's snapshot for a new link: a's anchor and newest tick, which c checks
    const snapshot = p.engines.b.presence.frames()
    expect(snapshot.some(isPresenceTick)).toBe(true)
    for (const frame of snapshot) await third.receiveFromLink(frame, p.ids.b.publicKeyHex, 'ef'.repeat(16))
    expect(third.presence.get(p.ids.a.publicKeyHex)?.online).toBe(true)
    expect(third.diagnostics().dropped.forged).toBe(0)
    lifetime.abort()
    p.stop()
  }, 30_000)

  it('the service relay takes a tick only for a chain it carried, once, at its time, hashing back', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(service, { creator: owner })
    const session = 'ab'.repeat(16)
    const values = createPresenceChain(4)
    const stepMs = 1_000
    const issuedAtMs = Date.now() - 2_500
    const chain: PresenceChain = { head: Buffer.from(values[0]!).toString('hex'), steps: 4, stepMs }
    const tick = (step: number, value = values[step]!) => encodePresenceTick(logId, owner.publicKeyHex, session, step, value)
    // No anchor yet: the relay knows no chain
    await expect(service.relaySignalFrame(logId, tick(1))).rejects.toThrow('SIGNAL_CHAIN_UNKNOWN')
    const anchor = signLogSignalFrame(owner.signingSeed, {
      logId, author: owner.publicKeyHex, session, seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 4 * stepMs + 1_500,
      topic: LOG_PRESENCE_TOPIC, to: null, body: { kind: 'clear', text: encodeLogWire({ v: 1, online: true, state: null, topics: [], links: [] }) }, chain,
    }, { byKeyId: true })
    await service.relaySignalFrame(logId, anchor.bytes)
    await expect(service.relaySignalFrame(logId, tick(2, values[3]))).rejects.toThrow('SIGNAL_REQUEST_INVALID')
    await expect(service.relaySignalFrame(logId, tick(2))).resolves.toMatchObject({ seq: 2 })
    await expect(service.relaySignalFrame(logId, tick(2))).rejects.toThrow('SIGNAL_REQUEST_REPLAYED')
    await expect(service.relaySignalFrame(logId, tick(1))).rejects.toThrow('SIGNAL_REQUEST_REPLAYED')
    // Step 4 is due 1.5 s from now: inside the freshness window; step 5 is past the chain
    await expect(service.relaySignalFrame(logId, tick(4))).resolves.toMatchObject({ seq: 3 })
    await expect(service.relaySignalFrame(logId, tick(2), owner.publicKeyHex)).rejects.toThrow('SIGNAL_RECIPIENT_INVALID')
  })

  it('an older presence frame of a session, held back by the relay and read on the receiver\'s clock, does not replace a newer one', async () => {
    let hold = true
    const heldBack: Uint8Array[] = []
    const skew = { a: 0, b: 0 }
    const p = pair((bytes, to) => {
      if (to === 'b' && hold) { if (!isPresenceTick(bytes)) heldBack.push(bytes); return [] }
      return [bytes]
    }, skew, 20_000)
    p.engines.b.presence.start()
    await p.engines.a.presence.set({ v: 1 })
    await until(() => heldBack.length > 0, 5_000)
    const old = heldBack[heldBack.length - 1]!
    hold = false
    await p.engines.a.presence.set({ v: 2 })
    await until(() => (p.engines.b.presence.get(p.ids.a.publicKeyHex)?.state as { v?: number } | undefined)?.v === 2, 5_000)
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.state).toEqual({ v: 2 })
    // The relay hands b the old frame once it is past its longest life (as b reads time; an anchor
    // lives on for its chain): it is read as from a clock that is behind, issued on arrival, so its
    // time says newest. Its session number is older: refused
    skew.b = LOG_SIGNAL_MAX_TTL_MS + 10_000
    expect(await p.engines.b.receiveRelayed({ f: old })).toBe(false)
    skew.b = 0
    expect(p.engines.b.presence.get(p.ids.a.publicKeyHex)?.state).toEqual({ v: 2 })
    p.stop()
  })
})

describe('signal replay', () => {
  it('a signal taken once is dropped when the relay hands it over again, for as long as any clock offset would still take it; a fresh one is delivered', async () => {
    // a's clock two minutes behind b's: b reads a's frames on its own clock (`signalClockOffset`)
    const skew = { a: -120_000, b: 0 }
    const p = pair(undefined, skew)
    const got: unknown[] = []
    const stop = new AbortController()
    void (async () => { for await (const s of p.engines.b.subscribe({ topics: ['chat'], signal: stop.signal })) got.push(s.payload) })()
    await new Promise(resolve => setTimeout(resolve, 50))
    await p.engines.a.send('chat', 'first')
    await until(() => got.length === 1, 5_000)
    expect(got).toEqual(['first'])
    const first = p.relayed.a.at(-1)!
    // Handed over again at once: a duplicate
    const duplicates = p.engines.b.diagnostics().dropped.duplicate
    expect(await p.engines.b.receiveRelayed({ f: first })).toBe(false)
    // Two and a half minutes on (as b reads time): long past the frame's time to live, read on b's
    // clock or a's, but a copy would still be read as from a clock 4.5 minutes behind. The fresh
    // signal is delivered, and the cache forgets what it no longer needs, not this frame
    skew.b = 150_000
    await p.engines.a.send('chat', 'second')
    await until(() => got.length === 2, 5_000)
    expect(got).toEqual(['first', 'second'])
    expect(await p.engines.b.receiveRelayed({ f: first })).toBe(false)
    expect(p.engines.b.diagnostics().dropped.duplicate - duplicates).toBe(2)
    // Past the largest clock offset it would be read with: too old to take at all
    skew.b = 230_000
    const expired = p.engines.b.diagnostics().dropped.expired
    expect(await p.engines.b.receiveRelayed({ f: first })).toBe(false)
    expect(p.engines.b.diagnostics().dropped.expired - expired).toBe(1)
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(got).toEqual(['first', 'second'])
    stop.abort()
    p.stop()
  })

  it('a fast sender\'s frames are each taken once, however many and however reordered on the way, and a copy of any is dropped', async () => {
    const skew = { a: 0, b: 0 }
    const p = pair(undefined, skew)
    p.engines.b.join('cursor')
    const author = p.ids.a.publicKeyHex
    const session = 'ab'.repeat(16)
    const start = Date.now()
    // A 60 Hz cursor over its link: five times the replay window, past the cache's time-based pruning
    const count = 5 * 4096
    const bytes = (seq: number) => encodeLinkSignalFrame({
      logId: LOG_ID, author, session, seq, issuedAtMs: start + seq * 16, expiresAtMs: start + seq * 16 + 10_000, topic: 'cursor', to: null,
      body: { kind: 'clear', text: encodeLogWire({ seq }) },
    }).bytes
    const frames = Array.from({ length: count }, (_, seq) => bytes(seq))
    // Each four frames overtake each other: the newest so far skips one, which comes after it
    const order = Array.from({ length: count }, (_, i) => i - (i % 4) + [1, 3, 0, 2][i % 4]!)
    let taken = 0
    for (const seq of order) {
      skew.b = start + seq * 16 + 5 - Date.now()
      if (await p.engines.b.receiveFromLink(frames[seq]!, author, session)) taken += 1
    }
    expect(taken).toBe(count)
    const d = p.engines.b.diagnostics()
    expect(d.delivered).toBe(count)
    expect(d.dropped.duplicate).toBe(0)
    expect(d.dropped.late).toBe(0)
    // A copy of each of the last 100 frames, and of one further behind than the window (its time
    // still one a clock off could have): all dropped
    for (const seq of [...Array.from({ length: 100 }, (_, i) => count - 1 - i), count - 1 - 5_000]) {
      expect(await p.engines.b.receiveFromLink(frames[seq]!, author, session)).toBe(false)
    }
    expect(p.engines.b.diagnostics().dropped.duplicate).toBe(101)
    expect(p.engines.b.diagnostics().delivered).toBe(count)
    p.stop()
  }, 60_000)

  it('a frame the relay held back is refused once a newer frame of its session came by more than the clock allowance sooner; one reordered by less is taken', async () => {
    const skew = { a: 0, b: 0 }
    let hold = false
    const held: Uint8Array[] = []
    const p = pair((bytes, to) => {
      if (to === 'b' && hold) { held.push(bytes); return [] }
      return [bytes]
    }, skew)
    const got: unknown[] = []
    const stop = new AbortController()
    void (async () => { for await (const s of p.engines.b.subscribe({ topics: ['chat'], signal: stop.signal })) got.push(s.payload) })()
    await new Promise(resolve => setTimeout(resolve, 50))
    hold = true
    await p.engines.a.send('chat', 'one')
    hold = false
    await p.engines.a.send('chat', 'two')
    await until(() => got.length === 1, 5_000)
    // Overtaken by moments: taken after the newer one
    hold = true
    await p.engines.a.send('chat', 'three')
    hold = false
    await p.engines.a.send('chat', 'four')
    await until(() => got.length === 2, 5_000)
    expect(held).toHaveLength(2)
    expect(await p.engines.b.receiveRelayed({ f: held[1] })).toBe(true)
    await until(() => got.length === 3, 5_000)
    expect(got).toEqual(['two', 'four', 'three'])
    // 'one' handed over 45 s later: past its time to live, but within the allowance for a clock that
    // is off. 'four' came 45 s sooner on the same sender clock: held back, refused
    skew.b = 45_000
    const before = p.engines.b.diagnostics().dropped
    expect(await p.engines.b.receiveRelayed({ f: held[0] })).toBe(false)
    expect(p.engines.b.diagnostics().dropped.late - before.late).toBe(1)
    expect(p.engines.b.diagnostics().dropped.duplicate - before.duplicate).toBe(0)
    // The sender's clock now reads 45 s behind: its next frame is taken, as issued on arrival
    await p.engines.a.send('chat', 'five')
    await until(() => got.length === 4, 5_000)
    expect(got).toEqual(['two', 'four', 'three', 'five'])
    stop.abort()
    p.stop()
  })
})
