import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, principalIdHexSync } from '@chronolog/canonical'
import type { SignedFact } from '@chronolog/kernel'
import { LinkKeyIds, PeerFactProtocolError, type PeerFactMessage } from './log-peer-facts.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { LOG_SIGNAL_MAX_CLOCK_OFFSET_MS, LogSignalAuthorUnknownError, decodeLogSignalFrame, signLogSignalFrame, signalKeyId, type LogSignalFrameFields } from './log-signal-frame.js'
import { LogSignals, type LogSignalsHost } from './log-signals.js'

/**
 * Key ids (docs/PQC_AT_SCALE.md, item 4): a frame names a device the log's authority lists by the
 * key's 32-byte id instead of its 1952-byte key. A receiver resolves the id against the authority
 * it folded and checks the key hashes to it; an id it cannot resolve is held, never trusted.
 */

const LOG_ID = '1'.repeat(64)
type Identity = ReturnType<typeof createLogIdentity>

function fields(author: Identity, seq: number, text: string, logId = LOG_ID, issuedAtMs = Date.now()): LogSignalFrameFields {
  return { logId, author: author.publicKeyHex, session: 'ab'.repeat(16), seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'chat', to: null, body: { kind: 'clear', text: JSON.stringify(text) } }
}

/** A receiving engine whose authority lists `listed` (mutable), and what it delivers. */
function receiver(listed: Map<string, string>, now: () => number = () => Date.now()) {
  const me = createLogIdentity()
  const lifetime = new AbortController()
  const host: LogSignalsHost = {
    logId: LOG_ID, publicKeyHex: me.publicKeyHex, signingSeed: me.signingSeed, lifetime: lifetime.signal, now,
    mayUseSignals: () => true, isReader: () => true, resolveKey: keyId => listed.get(keyId) ?? null,
    seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
    relay: async () => undefined, wakeRelay: () => undefined,
  }
  const signals = new LogSignals(host)
  const heard: unknown[] = []
  void (async () => { for await (const s of signals.subscribe({ topics: ['chat'], signal: lifetime.signal })) heard.push(s.payload) })()
  return { signals, heard, stop: () => lifetime.abort() }
}

const settle = () => new Promise(resolve => setTimeout(resolve, 20))

describe('signal frames by key id', () => {
  it('a device sends by key id exactly when its own authority lists it; a guest of an open log sends its key', async () => {
    for (const listedSelf of [true, false]) {
      const me = createLogIdentity()
      const relayed: Uint8Array[] = []
      const lifetime = new AbortController()
      const signals = new LogSignals({
        logId: LOG_ID, publicKeyHex: me.publicKeyHex, signingSeed: me.signingSeed, lifetime: lifetime.signal, now: () => Date.now(),
        mayUseSignals: () => true, isReader: () => true, resolveKey: keyId => (listedSelf && keyId === signalKeyId(me.publicKeyHex) ? me.publicKeyHex : null),
        seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
        relay: async (_topic, frame) => { relayed.push(frame) }, wakeRelay: () => undefined,
      })
      await signals.send('chat', 'hi')
      expect(relayed).toHaveLength(1)
      const decoded = decodeLogSignalFrame(relayed[0]!, LOG_ID, keyId => (keyId === signalKeyId(me.publicKeyHex) ? me.publicKeyHex : null))
      expect(decoded.byKeyId).toBe(listedSelf)
      expect(decoded.frame.author).toBe(me.publicKeyHex)
      lifetime.abort()
    }
  })

  it('an id the authority does not list is held, taken once the authority lists it, and dropped if it expires first', async () => {
    const author = createLogIdentity()
    const listed = new Map<string, string>()
    let clock = Date.now()
    const r = receiver(listed, () => clock)
    const early = signLogSignalFrame(author.signingSeed, fields(author, 1, 'early', LOG_ID, clock), { byKeyId: true })
    expect(await r.signals.receiveRelayed({ f: early.bytes })).toBe(false)
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(1)
    // Another authority change that does not list it keeps it held
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual([])
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(1)
    listed.set(signalKeyId(author.publicKeyHex), author.publicKeyHex)
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual(['early'])
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(0)
    // One that expires while held is not taken when its author is listed later
    const other = createLogIdentity()
    const late = signLogSignalFrame(other.signingSeed, fields(other, 1, 'late', LOG_ID, clock), { byKeyId: true })
    expect(await r.signals.receiveRelayed({ f: late.bytes })).toBe(false)
    // Unresolved frames retain the sender clock until the key is known.
    clock += 30_000 + LOG_SIGNAL_MAX_CLOCK_OFFSET_MS
    listed.set(signalKeyId(other.publicKeyHex), other.publicKeyHex)
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual(['early'])
    r.stop()
  })

  it('never trusts a resolver: a key that does not hash to the id is unknown, and a listed id signed by another key is forged', async () => {
    const author = createLogIdentity(), mallory = createLogIdentity()
    const id = signalKeyId(author.publicKeyHex)
    const frame = signLogSignalFrame(author.signingSeed, fields(author, 1, 'x'), { byKeyId: true })
    expect(() => decodeLogSignalFrame(frame.bytes, LOG_ID, () => mallory.publicKeyHex)).toThrow(LogSignalAuthorUnknownError)
    expect(() => decodeLogSignalFrame(frame.bytes, LOG_ID, null)).toThrow(LogSignalAuthorUnknownError)
    // Mallory signs a frame naming the author's id
    const forged = signLogSignalFrame(mallory.signingSeed, fields(author, 2, 'forged'), { byKeyId: true })
    const r = receiver(new Map([[id, author.publicKeyHex]]))
    expect(await r.signals.receiveRelayed({ f: forged.bytes })).toBe(false)
    expect(r.signals.diagnostics().dropped.forged).toBe(1)
    await settle()
    expect(r.heard).toEqual([])
    r.stop()
  })

  it('the service relay resolves an id against the log\'s authority and refuses one it does not list', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), stranger = createLogIdentity()
    const { logId } = await createLog(service, { creator: owner })
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(owner.signingSeed, fields(owner, 1, 'hi', logId), { byKeyId: true }).bytes)).resolves.toMatchObject({ seq: 1 })
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(stranger.signingSeed, fields(stranger, 1, 'hi', logId), { byKeyId: true }).bytes)).rejects.toThrow('SIGNAL_AUTHOR_UNKNOWN')
    // By its whole key the stranger is known, and refused for what it is: not a reader
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(stranger.signingSeed, fields(stranger, 2, 'hi', logId)).bytes)).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  })
})

describe('fact lane key ids', () => {
  const key = () => createLogIdentity().publicKeyHex
  const facts = (authors: readonly string[]): PeerFactMessage =>
    ({ v: 2, t: 'facts', d: 'feed', facts: authors.map((a, i) => ({ author: hexToBytes(a), seq: i }) as unknown as SignedFact) })
  const authorsOf = (m: PeerFactMessage) => (m.t === 'facts' ? m.facts.map(f => bytesToHex(f.author)) : [])

  it('an id the link never carried is a violation, and a message that was never sent carried nothing', () => {
    const self = key(), peer = key(), third = key()
    const rx = new LinkKeyIds([peer, self])
    const unknown = { v: 2, t: 'facts', d: 'feed', facts: [{ author: hexToBytes(principalIdHexSync(hexToBytes(third))) }] } as unknown as PeerFactMessage
    expect(() => rx.expand(unknown)).toThrow(PeerFactProtocolError)
    expect(() => rx.expand(unknown)).toThrow('PEER_FACT_KEY_UNKNOWN')
    // Compressed but not committed (it failed to encode): the key still goes whole next time
    const tx = new LinkKeyIds([self, peer])
    tx.compress(facts([third]))
    const next = tx.compress(facts([third]))
    expect(next.carried).toEqual([third])
    expect(authorsOf(rx.expand(next.message))).toEqual([third])
  })
})
