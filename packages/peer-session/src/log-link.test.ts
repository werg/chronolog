import { perfCounters, type PrincipalId } from '@chronolog/canonical'
import type { PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import { openWebRtcConnection } from '@chronolog/transport-webrtc'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { LinkKemOffer, LinkOpener, LinkSealer, answerLinkKem, sealFrameLane, sealLiveLane, sealStreams, type LinkCarrier, type LinkKeys, type LinkParty } from './log-link.js'
import { closePagesAfterEach, meshPage } from './log-peer-mesh-fixture.js'
import { connectLogPeer, logPeerSignaling } from './log-rtc.js'
import * as signalFrames from './log-signal-frame.js'
import { encodeLinkSignalFrame, isLinkSignalFrame, signLogSignalFrame } from './log-signal-frame.js'
import { LOG_PRESENCE_TOPIC, LogSignals, type LogSignal, type LogSignalSiblings, type LogSignalSiblingsFactory } from './log-signals.js'
import { createLogIdentity } from './log-session.js'
import { encodeLogWire } from './log-wire.js'
import type { LogApplicationSession } from './log-application.js'

/** The post-quantum link layer (`log-link.ts`): the KEM in the rendezvous, sealed lanes, link frames. */
closePagesAfterEach()

const party = (tag: string): LinkParty => ({ key: tag.repeat(64) as PrincipalId, session: tag.repeat(32), nonce: `${tag}f`.repeat(16) })
const base = { logId: '1'.repeat(64), offerer: party('a'), answerer: party('b'), carrier: { kind: 'rtc', offerSdp: 'v=0 offer', answerSdp: 'v=0 answer' } as LinkCarrier }

/** Both ends of one exchange; `answererView` changes what the answerer binds (a spliced transcript). */
function handshake(answererView: Partial<typeof base> = {}): { readonly offerer: LinkKeys; readonly answerer: LinkKeys } {
  const offer = new LinkKemOffer()
  const answer = answerLinkKem({ ...base, ...answererView, encapsulationKey: offer.encapsulationKey })
  return { offerer: offer.finish({ ...base, ciphertext: answer.ciphertext }), answerer: answer.keys }
}

/** A reliable lane pair in memory whose wire the test can rewrite (`tap`). */
function framePipe(): { readonly a: PeerFrameLane; readonly b: PeerFrameLane; tap: ((record: Uint8Array) => Uint8Array[]) | null; readonly sent: Uint8Array[] } {
  const queue: Uint8Array[] = []
  let wake: (() => void) | null = null
  let closed = false
  const pipe = {
    tap: null as ((record: Uint8Array) => Uint8Array[]) | null,
    sent: [] as Uint8Array[],
    a: {
      async send(frame: Uint8Array) {
        pipe.sent.push(frame)
        queue.push(...(pipe.tap === null ? [frame] : pipe.tap(frame)))
        wake?.()
      },
      frames: () => (async function* () { /* nothing comes back */ })(),
      async close() { closed = true; wake?.() },
    } satisfies PeerFrameLane,
    b: {
      async send() { /* one direction */ },
      frames: () => (async function* () {
        for (;;) {
          while (queue.length > 0) yield queue.shift()!
          if (closed) return
          await new Promise<void>(resolve => { wake = resolve })
        }
      })(),
      async close() { closed = true; wake?.() },
    } satisfies PeerFrameLane,
  }
  return pipe
}

async function read(lane: PeerFrameLane, n: number): Promise<{ readonly frames: Uint8Array[]; readonly error: string | null }> {
  const frames: Uint8Array[] = []
  try {
    for await (const frame of lane.frames()) {
      frames.push(frame)
      if (frames.length >= n) break
    }
  } catch (error) { return { frames, error: (error as { code?: string }).code ?? String(error) } }
  return { frames, error: null }
}

const bytes = (...values: number[]) => new Uint8Array(values)

describe('link keys', () => {
  it('both ends of one exchange derive the same lane keys, per direction and lane', () => {
    const { offerer, answerer } = handshake()
    const o = offerer.lane('facts'), a = answerer.lane('facts')
    expect(o.send).toEqual(a.receive)
    expect(o.receive).toEqual(a.send)
    expect(o.send).not.toEqual(o.receive)
    expect(offerer.lane('live').send).not.toEqual(o.send)
    expect(offerer.transcript).toEqual(answerer.transcript)
  })

  it('binds both parties, both sessions, both SDPs and the log: a spliced transcript yields keys that open nothing', async () => {
    for (const view of [{ offerer: { ...party('a'), session: 'c'.repeat(32) } }, { carrier: { kind: 'rtc', offerSdp: 'v=0 offer', answerSdp: 'v=0 other answer' } as const }, { carrier: { kind: 'stream' } as const }, { logId: '2'.repeat(64) }, { offerer: { ...party('a'), key: 'd'.repeat(64) as PrincipalId } }]) {
      const { offerer, answerer } = handshake(view)
      const sealer = new LinkSealer(answerer.lane('facts').send)
      const opener = new LinkOpener(offerer.lane('facts').receive, 'strict')
      await expect(opener.open(await sealer.seal(bytes(1, 2, 3)))).rejects.toMatchObject({ code: 'LINK_RECORD_FORGED' })
    }
  })
})

describe('sealed lanes', () => {
  it('the fact lane: records flow in order; a tampered record, a replay or another link\'s record closes the lane', async () => {
    const { offerer, answerer } = handshake()
    // Genuine records
    {
      const pipe = framePipe()
      const tx = sealFrameLane(pipe.a, offerer.lane('facts')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
      for (const n of [1, 2, 3]) await tx.send(bytes(n, n))
      expect((await read(rx, 3)).frames).toEqual([bytes(1, 1), bytes(2, 2), bytes(3, 3)])
    }
    // Tamper: one bit of the ciphertext
    {
      const pipe = framePipe()
      pipe.tap = r => { const t = r.slice(); t[t.length - 1]! ^= 1; return [t] }
      const tx = sealFrameLane(pipe.a, offerer.lane('facts')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
      await tx.send(bytes(9))
      expect(await read(rx, 1)).toEqual({ frames: [], error: 'LINK_RECORD_FORGED' })
    }
    // Replay: the same record twice
    {
      const pipe = framePipe()
      pipe.tap = r => [r, r]
      const tx = sealFrameLane(pipe.a, offerer.lane('facts')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
      await tx.send(bytes(7))
      expect(await read(rx, 2)).toEqual({ frames: [bytes(7)], error: 'LINK_RECORD_REPLAYED' })
    }
    // Another link's keys (a record spliced in from a second link between the same devices)
    {
      const other = handshake()
      const pipe = framePipe()
      const tx = sealFrameLane(pipe.a, other.offerer.lane('facts')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
      await tx.send(bytes(5))
      expect(await read(rx, 1)).toEqual({ frames: [], error: 'LINK_RECORD_FORGED' })
    }
    // Another lane of the same link (a live record replayed into the fact lane)
    {
      const pipe = framePipe()
      const tx = sealFrameLane(pipe.a, offerer.lane('live')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
      await tx.send(bytes(5))
      expect(await read(rx, 1)).toEqual({ frames: [], error: 'LINK_RECORD_FORGED' })
    }
  })

  it('the live lane: drops forged and replayed records, takes reordered ones inside the window and none behind it', async () => {
    const { offerer, answerer } = handshake()
    const sealer = new LinkSealer(offerer.lane('live').send)
    const opener = new LinkOpener(answerer.lane('live').receive, 'window')
    const records = await Promise.all(Array.from({ length: 1030 }, (_, i) => sealer.seal(bytes(i % 256))))
    expect(await opener.open(records[5]!)).toEqual(bytes(5))
    // Out of order inside the window
    expect(await opener.open(records[2]!)).toEqual(bytes(2))
    // A replay
    expect(await opener.open(records[2]!)).toBeNull()
    expect(await opener.open(records[5]!)).toBeNull()
    // Forged
    const forged = records[6]!.slice()
    forged[12]! ^= 1
    await expect(opener.open(forged)).rejects.toMatchObject({ code: 'LINK_RECORD_FORGED' })
    // The genuine one after the forgery still opens
    expect(await opener.open(records[6]!)).toEqual(bytes(6))
    // Far ahead, then one more than the window behind it
    expect(await opener.open(records[1029]!)).toEqual(bytes(1029 % 256))
    expect(await opener.open(records[3]!)).toBeNull()

    // As a lane: a forged record is dropped without closing it
    const live = livePipe()
    const tx = sealLiveLane(live.a, offerer.lane('live')), rx = sealLiveLane(live.b, answerer.lane('live'))
    live.tap = r => { const t = r.slice(); t[t.length - 1]! ^= 1; return [t, r, r] }
    expect(await tx.trySend(bytes(42))).toBe(true)
    live.tap = null
    expect(await tx.trySend(bytes(43))).toBe(true)
    const got: Uint8Array[] = []
    for await (const frame of rx.frames()) { got.push(frame); if (got.length === 2) break }
    expect(got).toEqual([bytes(42), bytes(43)])
  })

  it('rekeys after its bound: both ends move to the next key, and a record of an erased key is refused', async () => {
    const { offerer, answerer } = handshake()
    // The fact lane: ten records at four per key cross two rekeys
    const pipe = framePipe()
    const tx = sealFrameLane(pipe.a, offerer.lane('facts'), { rekeyAfterRecords: 4 }), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
    for (let i = 0; i < 10; i++) await tx.send(bytes(i))
    expect((await read(rx, 10)).frames).toEqual(Array.from({ length: 10 }, (_, i) => bytes(i)))
    const epochs = pipe.sent.map(r => new DataView(r.buffer, r.byteOffset).getUint32(1))
    expect(epochs).toEqual([0, 0, 0, 0, 1, 1, 1, 1, 2, 2])
    // The live lane keeps the previous key for stragglers, not the one before it. It seals in the
    // calling thread: its records are the bytes WebCrypto gives and opens, across rekeys
    const sealer = new LinkSealer(offerer.lane('live').send, { rekeyAfterRecords: 2, inline: true })
    const opener = new LinkOpener(answerer.lane('live').receive, 'window')
    const webCrypto = new LinkSealer(offerer.lane('live').send, { rekeyAfterRecords: 2 })
    const inlineOpener = new LinkOpener(answerer.lane('live').receive, 'window', Uint8Array.of(1), { inline: true })
    for (let i = 0; i < 5; i++) {
      const record = await webCrypto.seal(bytes(i))
      expect(await inlineOpener.open(record)).toEqual(bytes(i))
    }
    await expect(inlineOpener.open(Uint8Array.from(await webCrypto.seal(bytes(5)), (b, i) => i === 20 ? b ^ 1 : b))).rejects.toMatchObject({ code: 'LINK_RECORD_FORGED' })
    const records = await Promise.all(Array.from({ length: 6 }, (_, i) => sealer.seal(bytes(i))))
    expect(await opener.open(records[2]!)).toEqual(bytes(2))
    expect(await opener.open(records[0]!)).toEqual(bytes(0))
    expect(await opener.open(records[4]!)).toEqual(bytes(4))
    expect(await opener.open(records[3]!)).toEqual(bytes(3))
    expect(await opener.open(records[1]!)).toBeNull()
  })
})

/** A live lane pair in memory. */
function livePipe(): { readonly a: PeerLiveLane; readonly b: PeerLiveLane; tap: ((record: Uint8Array) => Uint8Array[]) | null } {
  const queue: Uint8Array[] = []
  let wake: (() => void) | null = null
  const signal = new AbortController().signal
  const pipe = {
    tap: null as ((record: Uint8Array) => Uint8Array[]) | null,
    a: {
      signal,
      async trySend(frame: Uint8Array) { queue.push(...(pipe.tap === null ? [frame] : pipe.tap(frame))); wake?.(); return true },
      frames: () => (async function* () { /* one direction */ })(),
      async close() { /* nothing held */ },
    } satisfies PeerLiveLane,
    b: {
      signal,
      async trySend() { return false },
      frames: () => (async function* () {
        for (;;) {
          while (queue.length > 0) yield queue.shift()!
          await new Promise<void>(resolve => { wake = resolve })
        }
      })(),
      async close() { /* nothing held */ },
    } satisfies PeerLiveLane,
  }
  return pipe
}

describe('links between members', () => {
  it('a peer that leaves the KEM out of its offer, or out of its answer, is refused: no link without the key', async () => {
    const page = await meshPage(2, { mesh: false })
    const [x, y] = page.apps as [LogApplicationSession, LogApplicationSession]
    // The lower id offers
    const [low, high] = x.id < y.id ? [x, y] : [y, x]
    const factory = (name: string) => page.network.createPeerConnection(name)
    for (const [downgrading, honest, role] of [[low, high, 'offerer'], [high, low, 'answerer']] as const) {
      const stop = new AbortController()
      const downgraded = openWebRtcConnection({
        role, signal: stop.signal, timeoutMs: 15_000, trickle: false,
        signaling: logPeerSignaling(downgrading, honest.id, stop.signal, null, { kem: false }),
        createPeerConnection: factory(downgrading === x ? 'x' : 'y'),
      })
      void downgraded.catch(() => undefined)
      await expect(connectLogPeer(honest, { peer: downgrading.id, createPeerConnection: factory(honest === x ? 'x' : 'y'), timeoutMs: 15_000 }))
        .rejects.toMatchObject({ code: 'LINK_KEM_MISSING' })
      stop.abort()
      await downgraded.then(c => c.close(), () => undefined)
    }
    // Both honest: the link comes up
    const [left, right] = await Promise.all([
      connectLogPeer(x, { peer: y.id, createPeerConnection: factory('x') }),
      connectLogPeer(y, { peer: x.id, createPeerConnection: factory('y') }),
    ])
    const read = right.facts.frames()[Symbol.asyncIterator]()
    await left.facts.send(bytes(1, 2, 3))
    expect((await read.next()).value).toEqual(bytes(1, 2, 3))
    await Promise.all([left.close(), right.close()])
  }, 60_000)

  it('signals and presence to linked members go unsigned under the link key; a frame some member needs forwarded is signed once', async () => {
    const page = await meshPage(3)
    // 0 and 2 never link: 1 is between them
    page.network.block('0', '2')
    await vi.waitFor(() => expect(page.network.links()).toEqual(['0|1', '1|2']), { timeout: 30_000, interval: 100 })
    const [a, b, c] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    const got = new Map<string, unknown[]>([['b', []], ['c', []]])
    const stop = new AbortController()
    for (const [name, app] of [['b', b], ['c', c]] as const) void (async () => { for await (const s of app.signals.subscribe({ topics: ['room'], signal: stop.signal })) got.get(name)!.push([s.payload, s.via]) })()
    for (const app of [b, c]) await vi.waitFor(() => expect(a.presence.get(app.id)?.topics ?? []).toContain('room'), { timeout: 15_000 })
    const signs = () => perfCounters()['signal.sign:room'] ?? 0
    // Addressed to the linked member: a link frame, no signature
    let before = signs()
    // (0 and 2 go on dialling each other, and each of those messages is signed too)
    const signed = vi.spyOn(signalFrames, 'signLogSignalFrame')
    onTestFinished(() => { signed.mockRestore() })
    const diag0 = a.signals.diagnostics()
    await a.signals.send('room', 'to b', { to: b.id })
    await vi.waitFor(() => expect(got.get('b')).toEqual([['to b', 'peer']]), { timeout: 10_000 })
    expect(signs() - before).toBe(0)
    expect(a.signals.diagnostics().linkOnly - diag0.linkOnly).toBe(1)
    // To the group, which holds c beyond the link: signed once, and forwarded by b
    before = signs()
    await a.signals.send('room', 'to all')
    await vi.waitFor(() => expect(got.get('c')).toEqual([['to all', 'peer']]), { timeout: 10_000 })
    expect(got.get('b')).toEqual([['to b', 'peer'], ['to all', 'peer']])
    expect(signs() - before).toBe(1)
    const byA = signed.mock.calls.filter(([, { author }]) => author === a.id).map(([, { topic }]) => topic)
    expect(byA.filter(topic => topic === 'room')).toHaveLength(1)
    expect(a.signals.diagnostics().signed - diag0.signed).toBe(byA.length)
    stop.abort()
  }, 120_000)

  it('a link frame names its link\'s session and is never taken from the relay, forwarded or re-shared', async () => {
    const logId = '1'.repeat(64)
    const [author, member, third] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const lifetime = new AbortController()
    const signals = new LogSignals({
      logId, id: member.id, signingSeed: member.signingSeed, lifetime: lifetime.signal, now: () => Date.now(),
      mayUseSignals: () => true, isReader: () => true, missesKey: () => undefined, passKey: () => undefined, keyOf: id => [author, third].find(k => k.id === id)?.publicKey ?? null,
      seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
      relay: async () => undefined, wakeRelay: () => undefined, claimsAsked: () => undefined, drafted: () => undefined,
    })
    // A link onward to a third member, which records what is forwarded to it
    const onward: Uint8Array[] = []
    signals.attachRoute({ peer: third.id, session: 'c'.repeat(32), trySend: async frame => { onward.push(frame); return true } })
    const session = 'a'.repeat(32)
    const now = Date.now()
    const fields = (frameSession: string, seq: number, state: unknown) => ({
      logId, author: author.id, session: frameSession, seq, issuedAtMs: now, expiresAtMs: now + 20_000, topic: LOG_PRESENCE_TOPIC, to: null,
      body: { kind: 'clear' as const, text: encodeLogWire({ online: true, state, topics: [], links: [] }) },
    })
    const invalid = () => signals.diagnostics().dropped.invalid
    // Another session's frame over the author's link
    expect(await signals.receiveFromLink(encodeLinkSignalFrame(fields('e'.repeat(32), 1, 'x')).bytes, author.id, session)).toBe(false)
    expect(invalid()).toBe(1)
    // A link frame through the relay
    expect(await signals.receiveRelayed({ f: encodeLinkSignalFrame(fields(session, 2, 'x')).bytes })).toBe(false)
    expect(invalid()).toBe(2)
    // The genuine link frame: taken, not forwarded, not re-shared with a new link
    const genuine = encodeLinkSignalFrame(fields(session, 3, 'linked')).bytes
    expect(await signals.receiveFromLink(genuine, author.id, session)).toBe(true)
    expect(signals.presence.member(author.id, session)?.state).toBe('linked')
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(onward).toEqual([])
    expect(signals.diagnostics().forwarded).toBe(0)
    expect(signals.presence.frames()).toEqual([])
    // The same presence signed: forwarded onward and re-shared (the control)
    const signed = signLogSignalFrame(author.signingSeed, fields(session, 4, 'signed')).bytes
    expect(await signals.receiveFromLink(signed, author.id, session)).toBe(true)
    await expect.poll(() => onward.length, { timeout: 2_000 }).toBe(1)
    expect(signals.presence.frames()).toEqual([signed])
    lifetime.abort()
  })
})

/** A sibling channel in memory: what one session posts reaches every other session made by it. */
function siblingHub(): LogSignalSiblingsFactory {
  const open = new Set<LogSignalSiblings>()
  return () => {
    const channel: LogSignalSiblings = {
      onmessage: null,
      postMessage: message => { for (const other of open) if (other !== channel) queueMicrotask(() => other.onmessage?.({ data: message })) },
      close: () => { open.delete(channel) },
    }
    open.add(channel)
    return channel
  }
}

describe('link frames and sibling tabs', () => {
  it('what went to links alone, unsigned, reaches a sibling tab signed once; a lone tab signs nothing for the channel', async () => {
    const logId = '1'.repeat(64)
    const [device, peer] = [createLogIdentity(), createLogIdentity()]
    const lifetime = new AbortController()
    const tab = (siblings: LogSignalSiblingsFactory) => new LogSignals({
      logId, id: device.id, signingSeed: device.signingSeed, lifetime: lifetime.signal, now: () => Date.now(),
      mayUseSignals: () => true, isReader: () => true, missesKey: () => undefined, passKey: () => undefined, keyOf: id => [device, peer].find(k => k.id === id)?.publicKey ?? null,
      seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
      relay: async () => undefined, wakeRelay: () => undefined, claimsAsked: () => undefined, drafted: () => undefined,
    }, { presenceTtlMs: 30_000, siblings })
    // A tab linked to the peer's one session, whose presence says it is in the room
    const linked = async (signals: LogSignals) => {
      const onLink: Uint8Array[] = []
      const session = 'b'.repeat(32)
      signals.attachRoute({ peer: peer.id, session, trySend: async frame => { onLink.push(frame); return true } })
      const now = Date.now()
      const presence = signLogSignalFrame(peer.signingSeed, {
        logId, author: peer.id, session, seq: 1, issuedAtMs: now, expiresAtMs: now + 20_000, topic: LOG_PRESENCE_TOPIC, to: null,
        body: { kind: 'clear', text: encodeLogWire({ online: true, state: null, topics: ['room'], links: [] }) },
      })
      expect(await signals.receiveFromLink(presence.bytes, peer.id, session)).toBe(true)
      signals.presence.start()
      await expect.poll(() => onLink.length, { timeout: 2_000 }).toBeGreaterThan(0)
      return onLink
    }

    // A lone tab: its frames go to the link unsigned, and nothing is signed for the channel
    const lone = tab(siblingHub())
    const loneLink = await linked(lone)
    const loneBefore = lone.diagnostics()
    await lone.send('room', 'alone')
    expect(isLinkSignalFrame(loneLink.at(-1)!)).toBe(true)
    expect(lone.diagnostics().linkOnly - loneBefore.linkOnly).toBe(1)
    expect(lone.diagnostics().signed - loneBefore.signed).toBe(0)

    // Two tabs of one device: the second opens and says hello, so the first signs what its link carried unsigned
    const hub = siblingHub()
    const first = tab(hub)
    const onLink = await linked(first)
    const second = tab(hub)
    const heard: LogSignal[] = []
    void (async () => { for await (const s of second.subscribe({ topics: ['room'], signal: lifetime.signal })) heard.push(s) })()
    // The second tab holds the first's presence from the channel, as a checked frame
    await expect.poll(() => second.presence.member(device.id, first.session)?.online, { timeout: 2_000 }).toBe(true)
    const before = first.diagnostics()
    await first.send('room', 'to the room')
    expect(isLinkSignalFrame(onLink.at(-1)!)).toBe(true)
    expect(first.diagnostics().linkOnly - before.linkOnly).toBe(1)
    expect(first.diagnostics().signed - before.signed).toBe(1)
    await expect.poll(() => heard.map(s => [s.payload, s.via]), { timeout: 2_000 }).toEqual([['to the room', 'tab']])
    expect(second.diagnostics().dropped.forged).toBe(0)
    lifetime.abort()
  })

  it('a closed lane seals nothing and opens nothing, though its erased key is one that anybody knows', async () => {
    const { offerer, answerer } = handshake(), zeros = new Uint8Array(32)
    const sealer = new LinkSealer(offerer.lane('facts').send), opener = new LinkOpener(answerer.lane('facts').receive, 'window')
    sealer.erase(); opener.erase()
    await expect(sealer.seal(bytes(1))).rejects.toMatchObject({ code: 'LINK_CLOSED' })
    await expect(opener.open(await new LinkSealer(zeros).seal(bytes(1)))).rejects.toMatchObject({ code: 'LINK_CLOSED' })
    // A record that was still on its way ends the reading and is no forgery of the peer's
    const pipe = framePipe(), tx = sealFrameLane(pipe.a, offerer.lane('facts')), rx = sealFrameLane(pipe.b, answerer.lane('facts'))
    await tx.send(bytes(2))
    await rx.close()
    expect(await read(rx, 1)).toEqual({ frames: [], error: null })
    await tx.close()
    await expect(tx.send(bytes(3))).rejects.toMatchObject({ code: 'LINK_CLOSED' })
  })

  it('forged first packet on an app:* stream does not DoS-lock the receiver', async () => {
    const { offerer, answerer } = handshake()
    const inbox: (string | Uint8Array)[] = []
    let wake: (() => void) | null = null
    const stop = new AbortController()
    const rawStream = {
      label: 'app:test',
      ordered: true,
      readyState: 'open' as const,
      bufferedAmount: 0,
      signal: stop.signal,
      send(data: string | Uint8Array) { inbox.push(data); wake?.() },
      async *messages() {
        for (;;) {
          while (inbox.length > 0) yield inbox.shift()!
          if (stop.signal.aborted) return
          await new Promise<void>(resolve => { wake = resolve })
        }
      },
      close() { stop.abort(); wake?.() },
    }
    const tx = sealStreams({ available: true, open: () => rawStream, onStream: () => () => {} }, offerer.lane('app')).open('app:test')
    const rx = sealStreams({ available: true, open: () => rawStream, onStream: () => () => {} }, answerer.lane('app')).open('app:test')
    // Inject a bogus first packet with a random peerInstance before any real message
    const bogus = new Uint8Array(64)
    bogus[0] = 2
    bogus.fill(0xaa, 1)
    inbox.push(bogus)
    tx.send('genuine-after-bogus')
    const iter = rx.messages()[Symbol.asyncIterator]()
    const first = await iter.next()
    expect(first.value).toBe('genuine-after-bogus')
    tx.close(); rx.close()
  })
})
