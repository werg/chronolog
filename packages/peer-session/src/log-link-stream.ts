/**
 * The post-quantum link of `log-link.ts` over any byte stream (a TCP connection between two
 * services): neither WebRTC nor the log service is needed to connect, and nothing is trusted to
 * the network in between. Whoever sits there can cut or delay the stream, not read it, change it,
 * or play it again. What it does show is who links to whom: the log's id, both keys, and how much is
 * sent when.
 *
 * Every message is a frame: four bytes of length, then that many bytes.
 *   1. `greet`, from the side that was called: its key's id, its session and a fresh nonce. It
 *      proves nothing yet; a caller that knows only an address learns whom to expect.
 *   2. `offer`, signed by the caller: that nonce, its own, and an ML-KEM-768 encapsulation key. An
 *      offer seen before names an older nonce.
 *   3. `answer`, signed by the called side: the offer's hash and the ciphertext.
 * From here every frame is a record sealed under the link's keys, strictly in order. The caller
 * sends the first; the called side counts the link as open once that one opened.
 *
 * The caller takes only the key it called, or one that it finds by the id itself. The called side asks `admit` about the key an offer
 * names before it does anything costly, and a stream that is not proven within `provenWithinMs` is cut.
 */
import { assertCanonicalCbor, bytesToHex, encodeCanonicalCbor, equalBytes, hexToBytes, principalIdHexSync, principalOf, sha256Sync, type CborValue, type PrincipalId } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { CHRONOLOG_PROTOCOL, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/protocol'
import type { PeerFrameLane } from '@chronolog/records'
import { LinkError, LinkKemOffer, answerLinkKem, sealFrameLane, type LinkKeys, type LinkParty } from './log-link.js'

const DOMAIN = `chronolog/link-stream/${CHRONOLOG_PROTOCOL}`
/** An offer is the largest: a key, a signature and an encapsulation key, about 6.6 KB. */
const HELLO_MAX_BYTES = 8 * 1024
/** Largest frame of an open link: a message of the fact protocol, its lane and the record around it. */
export const LINK_STREAM_MAX_FRAME_BYTES = 1_048_576 + 64
const HELLO_LIMITS = { maxBytes: HELLO_MAX_BYTES, maxDepth: 2, maxArrayItems: 16, maxMapItems: 0, maxTextBytes: 128, maxBlobBytes: 4096 }
const PROVEN_WITHIN_MS = 10_000
const QUIET_MS = 20_000
const GONE_MS = 60_000
const ID = /^[0-9a-f]{32}$/u

/** The stream beneath: bytes in order, cut into pieces anywhere. */
export interface LinkByteStream {
  /** Resolves when more may be sent. */
  send(bytes: Uint8Array): Promise<void>
  chunks(): AsyncIterable<Uint8Array>
  close(): void
}

export interface StreamLinkOptions {
  readonly logId: string
  readonly identity: { readonly publicKeyHex: string; readonly signingSeed: Uint8Array }
  /** This process's random id (32 hex), fresh at every start (`randomLinkSession`). */
  readonly session: string
  readonly signal?: AbortSignal
  /** An unproven stream is cut after this long (default 10 s). */
  readonly provenWithinMs?: number
  /** After this long without a frame the other side is asked whether it is there (default 20 s)... */
  readonly quietMs?: number
  /** ...and the link is closed when nothing came for this long (default 60 s). */
  readonly goneMs?: number
}

export interface StreamLink {
  /** The id of the key the other side proved, and its process's session. */
  readonly peer: PrincipalId
  readonly peerSession: string
  /** This side called. */
  readonly caller: boolean
  /** The fact protocol's lane (`PeerFactLink`). */
  readonly facts: PeerFrameLane
  /** A second lane, for what the application has to say. Both are in order, and together. */
  readonly notes: PeerFrameLane
  /** Aborted when the link is closed, by whomever. */
  readonly signal: AbortSignal
  /** Whether the other side answers now, within `withinMs`. One that does not is closed. */
  alive(withinMs: number): Promise<boolean>
  close(): void
}

export function randomLinkSession(): string {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)))
}

/** Frames over the stream. What comes is taken one at a time, so an unread stream presses back. */
function framed(stream: LinkByteStream): { send(frame: Uint8Array): Promise<void>; next(max: number): Promise<Uint8Array | null> } {
  const chunks = stream.chunks()[Symbol.asyncIterator]()
  let held: Uint8Array = new Uint8Array(0)
  const read = async (n: number): Promise<Uint8Array | null> => {
    if (held.length < n) {
      const parts = [held]
      let have = held.length
      while (have < n) {
        const chunk = await chunks.next()
        if (chunk.done === true) return null
        parts.push(chunk.value)
        have += chunk.value.length
      }
      held = new Uint8Array(have)
      let at = 0
      for (const part of parts) { held.set(part, at); at += part.length }
    }
    const out = held.slice(0, n)
    held = held.subarray(n)
    return out
  }
  return {
    send(frame) {
      const out = new Uint8Array(4 + frame.length)
      new DataView(out.buffer).setUint32(0, frame.length)
      out.set(frame, 4)
      return stream.send(out)
    },
    async next(max) {
      const head = await read(4)
      if (head === null) return null
      const length = new DataView(head.buffer).getUint32(0)
      if (length === 0 || length > max) throw new LinkError('LINK_STREAM_FRAME_INVALID')
      return read(length)
    },
  }
}

const idBytes = (key: string): Uint8Array => hexToBytes(principalOf(key))

function fields(bytes: Uint8Array, kind: string, length: number): readonly CborValue[] {
  let value: CborValue
  try { value = assertCanonicalCbor(bytes, HELLO_LIMITS) } catch { throw new LinkError('LINK_STREAM_HELLO_INVALID') }
  if (!Array.isArray(value) || value.length !== length || value[0] !== DOMAIN || value[1] !== kind) throw new LinkError('LINK_STREAM_HELLO_INVALID')
  return value as readonly CborValue[]
}
function binary(value: CborValue | undefined, length: number): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new LinkError('LINK_STREAM_HELLO_INVALID')
  return value
}
function same(value: CborValue | undefined, expected: Uint8Array | string): void {
  if (typeof expected === 'string' ? value !== expected : !(value instanceof Uint8Array) || !equalBytes(value, expected)) throw new LinkError('LINK_STREAM_HELLO_OTHER')
}
function signed(seed: Uint8Array, body: readonly CborValue[]): Uint8Array {
  return encodeCanonicalCbor([...body, signMLDSA65Sync(seed, encodeCanonicalCbor([...body]))])
}
function checkSignature(key: Uint8Array, all: readonly CborValue[]): void {
  const signature = binary(all.at(-1), MLDSA65_SIGNATURE_BYTES)
  if (!verifyMLDSA65Sync(key, encodeCanonicalCbor(all.slice(0, -1)), signature)) throw new LinkError('LINK_STREAM_SIGNATURE_INVALID')
}

const EMPTY = new Uint8Array(0)

type Hello = ReturnType<typeof framed>
interface Proven { readonly keys: LinkKeys; readonly peer: PrincipalId; readonly peerSession: string }

async function call(o: StreamLinkOptions, wire: Hello, called: string | ((id: PrincipalId) => string | null)): Promise<Proven> {
  const greeting = await wire.next(HELLO_MAX_BYTES)
  if (greeting === null) throw new LinkError('LINK_STREAM_CLOSED')
  const greet = fields(greeting, 'greet', 5), named = binary(greet[2], 32), theirs = binary(greet[3], 16), theirNonce = binary(greet[4], 16)
  const key = typeof called === 'string' ? called : called(bytesToHex(named) as PrincipalId)
  if (key === null) throw new LinkError('LINK_STREAM_NOT_ADMITTED')
  const peer = principalOf(key)
  same(named, hexToBytes(peer))
  const nonce = randomLinkSession(), kem = new LinkKemOffer()
  try {
    const offer = signed(o.identity.signingSeed, [DOMAIN, 'offer', o.logId, hexToBytes(o.identity.publicKeyHex), hexToBytes(o.session), hexToBytes(nonce), named, theirs, theirNonce, kem.encapsulationKey])
    await wire.send(offer)
    const bytes = await wire.next(HELLO_MAX_BYTES)
    if (bytes === null) throw new LinkError('LINK_STREAM_CLOSED')
    // The offer's hash names the log, both keys, sessions and nonces: nothing of it needs saying again
    const answer = fields(bytes, 'answer', 5), ciphertext = binary(answer[3], MLKEM_ENCAPSULATED_KEY_BYTES)
    same(answer[2], sha256Sync(offer))
    checkSignature(hexToBytes(key), answer)
    const peerSession = bytesToHex(theirs)
    const party = (key: PrincipalId, session: string, n: string): LinkParty => ({ key, session, nonce: n })
    return { peer, peerSession, keys: kem.finish({ logId: o.logId, offerer: party(principalOf(o.identity.publicKeyHex), o.session, nonce), answerer: party(peer, peerSession, bytesToHex(theirNonce)), carrier: { kind: 'stream' }, ciphertext }) }
  } finally { kem.erase() }
}

async function answerCall(o: StreamLinkOptions, wire: Hello, admit: (id: PrincipalId) => boolean): Promise<Proven> {
  const nonce = randomLinkSession(), session = hexToBytes(o.session)
  await wire.send(encodeCanonicalCbor([DOMAIN, 'greet', idBytes(o.identity.publicKeyHex), session, hexToBytes(nonce)]))
  const bytes = await wire.next(HELLO_MAX_BYTES)
  if (bytes === null) throw new LinkError('LINK_STREAM_CLOSED')
  const offer = fields(bytes, 'offer', 11), key = binary(offer[3], MLDSA65_PUBLIC_KEY_BYTES), peer = principalIdHexSync(key)
  same(offer[2], o.logId)
  same(offer[6], idBytes(o.identity.publicKeyHex))
  same(offer[7], session)
  same(offer[8], hexToBytes(nonce))
  const peerSession = bytesToHex(binary(offer[4], 16)), peerNonce = bytesToHex(binary(offer[5], 16)), encapsulationKey = binary(offer[9], MLKEM_PUBLIC_KEY_BYTES)
  if (!admit(peer)) throw new LinkError('LINK_STREAM_NOT_ADMITTED')
  checkSignature(key, offer)
  const { ciphertext, keys } = answerLinkKem({
    logId: o.logId, offerer: { key: peer, session: peerSession, nonce: peerNonce }, answerer: { key: principalOf(o.identity.publicKeyHex), session: o.session, nonce },
    carrier: { kind: 'stream' }, encapsulationKey,
  })
  await wire.send(signed(o.identity.signingSeed, [DOMAIN, 'answer', sha256Sync(bytes), ciphertext]))
  return { peer, peerSession, keys }
}

/** The first byte of a record's plaintext: what it is for. */
const FACTS = 0, NOTES = 1, PING = 2, PONG = 3

/** A queue one reader empties; `push` resolves when what was pushed is taken. */
function inbox(): { push(frame: Uint8Array): Promise<void>; frames(signal?: AbortSignal): AsyncIterable<Uint8Array>; end(error?: Error): void } {
  let waiting: { readonly frame: Uint8Array; readonly taken: () => void } | null = null
  let ended = false
  let error: Error | undefined
  let wake: (() => void) | null = null
  const notify = (): void => { const w = wake; wake = null; w?.() }
  return {
    push: frame => ended ? Promise.resolve() : new Promise<void>(taken => { waiting = { frame, taken }; notify() }),
    async *frames(signal) {
      signal?.addEventListener('abort', notify, { once: true })
      try {
        while (signal?.aborted !== true) {
          if (waiting !== null) {
            const { frame, taken } = waiting
            waiting = null
            taken()
            yield frame
          } else if (ended) {
            if (error !== undefined) throw error
            return
          } else await new Promise<void>(resolve => { wake = resolve })
        }
      } finally { signal?.removeEventListener('abort', notify) }
    },
    end(why) {
      if (ended) return
      ended = true
      error = why
      waiting?.taken()
      waiting = null
      notify()
    },
  }
}

async function open(stream: LinkByteStream, options: StreamLinkOptions, caller: boolean, prove: (wire: Hello) => Promise<Proven>): Promise<StreamLink> {
  if (!ID.test(options.session)) throw new LinkError('LINK_STREAM_SESSION_INVALID')
  const over = new AbortController()
  let onClose = (): void => undefined
  const close = (): void => {
    if (over.signal.aborted) return
    over.abort()
    stream.close()
    onClose()
  }
  if (options.signal?.aborted === true) { close(); throw new LinkError('LINK_STREAM_CLOSED') }
  options.signal?.addEventListener('abort', close, { once: true, signal: over.signal })
  let late = false
  const deadline = setTimeout(() => { late = true; close() }, options.provenWithinMs ?? PROVEN_WITHIN_MS)
  try {
    const wire = framed(stream)
    const { keys, peer, peerSession } = await prove(wire)
    const records = sealFrameLane({
      send: frame => wire.send(frame),
      async *frames() {
        for (;;) {
          const frame = await wire.next(LINK_STREAM_MAX_FRAME_BYTES)
          if (frame === null) return
          yield frame
        }
      },
      // Ends the reading below, which says why
      close: () => { stream.close(); return Promise.resolve() },
    }, keys.lane('stream'))
    keys.erase()
    const incoming = records.frames()[Symbol.asyncIterator]()
    const say = (lane: number, body: Uint8Array): Promise<void> => {
      if (over.signal.aborted) return Promise.reject(new LinkError('LINK_STREAM_CLOSED'))
      const frame = new Uint8Array(1 + body.length)
      frame[0] = lane
      frame.set(body, 1)
      return records.send(frame)
    }
    // Only who holds the caller's key and this link's can seal it
    if (caller) await say(PING, EMPTY)
    else {
      const first = await incoming.next()
      if (first.done === true || first.value[0] !== PING) throw new LinkError('LINK_STREAM_CLOSED')
    }
    if (over.signal.aborted) throw new LinkError('LINK_STREAM_CLOSED')
    clearTimeout(deadline)

    const facts = inbox(), notes = inbox(), quietMs = options.quietMs ?? QUIET_MS, goneMs = Math.max(options.goneMs ?? GONE_MS, quietMs + 1)
    let heardAt = performance.now()
    /** When the other side was asked whether it is there, while it has not said anything since. */
    let askedAt: number | null = null
    /** What came is not taken yet: it is this side that is slow. */
    let busy = false
    const answers = new Set<(here: boolean) => void>()
    const settle = (here: boolean): void => { for (const done of answers) done(here); answers.clear() }
    const watch = setInterval(() => {
      const now = performance.now()
      if (busy) return
      // Never closed unasked: a machine that slept has not listened either
      if (askedAt !== null) { if (now - askedAt >= goneMs - quietMs) close() }
      else if (now - heardAt >= quietMs) { askedAt = now; void say(PING, EMPTY).catch(() => undefined) }
    }, Math.max(10, Math.min(quietMs, goneMs) / 4))
    ;(watch as { unref?: () => void }).unref?.()
    let failure: Error | undefined
    onClose = () => {
      clearInterval(watch)
      settle(false)
      facts.end(failure)
      notes.end(failure)
      void records.close()
    }
    void (async () => {
      try {
        for (;;) {
          const next = await incoming.next()
          if (next.done === true) break
          const { value } = next
          heardAt = performance.now()
          askedAt = null
          const body = value.subarray(1)
          if (value[0] === FACTS || value[0] === NOTES) {
            busy = true
            await (value[0] === FACTS ? facts : notes).push(body)
            busy = false
            heardAt = performance.now()
          }
          else if (value[0] === PING && body.length === 0) void say(PONG, EMPTY).catch(() => undefined)
          else if (value[0] === PONG && body.length === 0) settle(true)
          else throw new LinkError('LINK_STREAM_FRAME_INVALID')
        }
      } catch (error) { failure = error instanceof Error ? error : new Error(String(error)) } finally { close() }
    })()
    const lane = (id: number, from: typeof facts): PeerFrameLane => ({ send: frame => say(id, frame), frames: signal => from.frames(signal), close: () => { close(); return Promise.resolve() } })
    return {
      peer, peerSession, caller, facts: lane(FACTS, facts), notes: lane(NOTES, notes), signal: over.signal, close,
      async alive(withinMs) {
        if (over.signal.aborted) return false
        const here = new Promise<boolean>(resolve => answers.add(resolve)), timer = setTimeout(close, withinMs)
        void say(PING, EMPTY).catch(() => undefined)
        try { return await here } finally { clearTimeout(timer) }
      },
    }
  } catch (error) {
    clearTimeout(deadline)
    close()
    throw late ? new LinkError('LINK_STREAM_NOT_PROVEN') : error
  }
}

/**
 * Link to `peer`, a whole key, which this side called over `stream`. Who has only an address passes a function that
 * finds the key for an id among those it would link to. The stream is closed if it fails.
 */
export function callStreamLink(stream: LinkByteStream, peer: string | ((id: PrincipalId) => string | null), options: StreamLinkOptions): Promise<StreamLink> {
  return open(stream, options, true, wire => call(options, wire, peer))
}

/** Answer whoever called over `stream`, if `admit` takes the key they prove. The stream is closed if not. */
export function answerStreamLink(stream: LinkByteStream, admit: (id: PrincipalId) => boolean, options: StreamLinkOptions): Promise<StreamLink> {
  return open(stream, options, false, wire => answerCall(options, wire, admit))
}

// ── One key in two processes ──

/**
 * `session` of `key` says that it knows of `other`, another session of the same key. A session's id
 * is random and nobody knows it before it starts, so this could only be signed by a process that
 * was still running after `other` began: a process that ended before leaves no such statement
 * however late its messages come. Whoever is `other` and gets one knows that its key runs twice.
 */
export function signTwinSession(identity: StreamLinkOptions['identity'], logId: string, session: string, other: string): Uint8Array {
  if (!ID.test(session) || !ID.test(other) || session === other) throw new LinkError('LINK_STREAM_SESSION_INVALID')
  return signed(identity.signingSeed, [DOMAIN, 'twin', logId, idBytes(identity.publicKeyHex), hexToBytes(session), hexToBytes(other)])
}

/** The sessions a twin statement names, or null if it is not one signed by `key` for `logId`. */
export function readTwinSession(bytes: Uint8Array, logId: string, key: string): { readonly session: string; readonly other: string } | null {
  try {
    const all = fields(bytes, 'twin', 7)
    same(all[2], logId)
    same(all[3], idBytes(key))
    const session = bytesToHex(binary(all[4], 16)), other = bytesToHex(binary(all[5], 16))
    if (session === other) return null
    checkSignature(hexToBytes(key), all)
    return { session, other }
  } catch { return null }
}
