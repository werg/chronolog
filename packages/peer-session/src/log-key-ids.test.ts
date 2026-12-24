import { KEY_SCHEME } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { LOG_SIGNAL_MAX_CLOCK_OFFSET_MS, LogSignalAuthorUnknownError, decodeLogSignalFrame, signLogSignalFrame, verifyLogSignalFrame, type LogSignalFrameFields } from './log-signal-frame.js'
import { LogSignals, type LogSignalsHost } from './log-signals.js'

/**
 * Key ids (docs/PQC_AT_SCALE.md): a frame names its sender by the key's 32-byte id, never by its
 * 1952-byte key. A receiver looks the key up among those it has and checks that it hashes to the id;
 * a frame whose key is missing is held, never trusted. A relay that lacks it is given it beside the frame.
 */

const LOG_ID = '1'.repeat(64)
type Identity = ReturnType<typeof createLogIdentity>

function fields(author: Identity, seq: number, text: string, logId = LOG_ID, issuedAtMs = Date.now()): LogSignalFrameFields {
  return { logId, author: author.id, session: 'ab'.repeat(16), seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'chat', to: null, body: { kind: 'clear', text: JSON.stringify(text) } }
}

/** A receiving engine whose authority lists `listed` (mutable), and what it delivers. */
function receiver(listed: Map<unknown, Uint8Array>, now: () => number = () => Date.now()) {
  const me = createLogIdentity()
  const lifetime = new AbortController()
  const host: LogSignalsHost = {
    logId: LOG_ID, id: me.id, signingSeed: me.signingSeed, lifetime: lifetime.signal, now,
    mayUseSignals: () => true, isReader: () => true, missesKey: () => undefined, keyOf: keyId => listed.get(keyId) ?? null,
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
  it('a device sends by key id, and its key goes beside the frame only to a relay that says it lacks it', async () => {
    for (const known of [true, false]) {
      const me = createLogIdentity()
      const relayed: { frame: Uint8Array; withKey: boolean }[] = []
      const lifetime = new AbortController()
      const signals = new LogSignals({
        logId: LOG_ID, id: me.id, signingSeed: me.signingSeed, lifetime: lifetime.signal, now: () => Date.now(),
        mayUseSignals: () => true, isReader: () => true, missesKey: () => undefined, keyOf: () => null,
        seal: async (_topic, text) => ({ kind: 'clear', text }), open: async (_topic, body) => (body.kind === 'clear' ? body.text : null),
        relay: async (_topic, frame, _to, withKey) => {
          relayed.push({ frame, withKey })
          if (!known && !withKey) throw new Error('SIGNAL_AUTHOR_UNKNOWN')
        }, wakeRelay: () => undefined,
      })
      await signals.send('chat', 'hi')
      expect(relayed.map(r => r.withKey)).toEqual(known ? [false] : [false, true])
      expect(relayed[0]!.frame.length).toBeLessThan(3_700)
      expect(relayed.at(-1)!.frame).toEqual(relayed[0]!.frame)
      const decoded = decodeLogSignalFrame(relayed[0]!.frame, LOG_ID, keyId => (keyId === me.id ? me.publicKey : null))
      expect(decoded.frame.author).toBe(me.id)
      lifetime.abort()
    }
  })

  it('an id the authority does not list is held, taken once the authority lists it, and dropped if it expires first', async () => {
    const author = createLogIdentity()
    const listed = new Map<unknown, Uint8Array>()
    let clock = Date.now()
    const r = receiver(listed, () => clock)
    const early = signLogSignalFrame(author.signingSeed, fields(author, 1, 'early', LOG_ID, clock))
    expect(await r.signals.receiveRelayed({ f: early.bytes })).toBe(false)
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(1)
    // Another authority change that does not list it keeps it held
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual([])
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(1)
    listed.set(author.id, author.publicKey)
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual(['early'])
    expect(r.signals.diagnostics().dropped.unknownAuthor).toBe(0)
    // One that expires while held is not taken when its author is listed later
    const other = createLogIdentity()
    const late = signLogSignalFrame(other.signingSeed, fields(other, 1, 'late', LOG_ID, clock))
    expect(await r.signals.receiveRelayed({ f: late.bytes })).toBe(false)
    // Unresolved frames retain the sender clock until the key is known.
    clock += 30_000 + LOG_SIGNAL_MAX_CLOCK_OFFSET_MS
    listed.set(other.id, other.publicKey)
    r.signals.authorityChanged()
    await settle()
    expect(r.heard).toEqual(['early'])
    r.stop()
  })

  it('a frame holds only with the key of the id it names', async () => {
    const author = createLogIdentity(), mallory = createLogIdentity()
    const id = author.id
    const frame = signLogSignalFrame(author.signingSeed, fields(author, 1, 'x'))
    expect(() => verifyLogSignalFrame(frame.bytes, LOG_ID, () => mallory.publicKey)).toThrow('SIGNATURE')
    expect(() => decodeLogSignalFrame(frame.bytes, LOG_ID, () => null)).toThrow(LogSignalAuthorUnknownError)
    // Mallory signs a frame naming the author's id
    const forged = signLogSignalFrame(mallory.signingSeed, fields(author, 2, 'forged'))
    const r = receiver(new Map([[id, author.publicKey]]))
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
    // Nothing signed by the owner came yet, so the service has the id alone: the first frame brings the key, and it stays
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(owner.signingSeed, fields(owner, 1, 'hi', logId)).bytes)).rejects.toThrow('SIGNAL_AUTHOR_UNKNOWN')
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(owner.signingSeed, fields(owner, 1, 'hi', logId)).bytes, null, [[KEY_SCHEME, owner.publicKey]])).resolves.toMatchObject({ seq: 1 })
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(owner.signingSeed, fields(owner, 2, 'hi', logId)).bytes)).resolves.toMatchObject({ seq: 2 })
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(stranger.signingSeed, fields(stranger, 1, 'hi', logId)).bytes)).rejects.toThrow('SIGNAL_AUTHOR_UNKNOWN')
    // With its key beside the frame the stranger is known, and refused for what it is: not a reader
    await expect(service.relaySignalFrame(logId, signLogSignalFrame(stranger.signingSeed, fields(stranger, 2, 'hi', logId)).bytes, null, [[KEY_SCHEME, stranger.publicKey]])).rejects.toThrow('SIGNAL_UNAUTHORIZED')
  })
})
