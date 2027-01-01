import { perfCount, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256 } from '@chronolog/crypto'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import type { LiveMessageConnection, PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import type { PeerDataStream, PeerDataStreamOptions, PeerStreamsController } from '@chronolog/transport-webrtc'

/** Builds that speak different protocols derive different keys, so nothing one sends opens at the other. */
export const LINK_SUITE = `chronolog/link/${CHRONOLOG_PROTOCOL}`
/** A sender moves to its next key after this many records of one key... */
export const LINK_REKEY_RECORDS = 1 << 24
/** ...or this many plaintext bytes. */
export const LINK_REKEY_BYTES = 2 ** 34
/** Records a live lane or an unordered stream accepts out of order behind the newest one. */
export const LINK_REPLAY_WINDOW = 1024
export const LINK_KEY_BYTES = 32
const TAG_BYTES = 16
const LANE_HEADER = 9
const STREAM_INSTANCE_BYTES = 8
const STREAM_HEADER = 1 + STREAM_INSTANCE_BYTES + 8
/** The record overhead of a lane frame (header and tag). */
export const LINK_RECORD_OVERHEAD = LANE_HEADER + TAG_BYTES

export class LinkError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'LinkError' }
}

/** Lane keys of one link end: what it seals with and what it opens with. */
export interface LinkLaneKeys {
  readonly send: Uint8Array
  readonly receive: Uint8Array
}

export interface LinkCipherOptions {
  /** Records under one key before the sender moves to the next (tests lower it). */
  readonly rekeyAfterRecords?: number
  /** Plaintext bytes under one key before the sender moves to the next. */
  readonly rekeyAfterBytes?: number
  /**
   * Seal and open in the calling thread (`aes256GcmSealSync`) rather than through WebCrypto: for
   * a lane of small, latency-bound records (the live lane), where a worker-pool round trip per
   * record would cost more than the cipher. The records are the same bytes either way.
   */
  readonly inline?: boolean
}

const REKEY_INFO = utf8(`${LINK_SUITE}/rekey`)

function nextKey(key: Uint8Array): Uint8Array {
  return hkdfSha256(key, new Uint8Array(0), REKEY_INFO, LINK_KEY_BYTES)
}

/** Small records sealed/opened inline to avoid WebCrypto worker-pool hops and buffer copies on live facts/control frames. */
const INLINE_RECORD_MAX_BYTES = 32 * 1024

const buffer = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer

/** The key slot of an inline cipher, which uses the raw key. */
const INLINE: Promise<CryptoKey | null> = Promise.resolve(null)

async function importKey(raw: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey | null> {
  return globalThis.crypto.subtle.importKey('raw', buffer(raw), 'AES-GCM', false, [usage])
}

function nonceOf(epoch: number, seq: number): Uint8Array {
  const nonce = new Uint8Array(12)
  const view = new DataView(nonce.buffer)
  view.setUint32(4, epoch)
  view.setUint32(8, seq)
  return nonce
}

/** One direction of one lane: seals records under the current epoch's key, moving on at the bound. */
export class LinkSealer {
  #raw: Uint8Array
  #key: Promise<CryptoKey | null> | null
  #epoch = 0
  #seq = 0
  #bytes = 0
  readonly #prefix: Uint8Array
  readonly #records: number
  readonly #maxBytes: number
  readonly #inline: boolean
  #erased = false

  constructor(key: Uint8Array, options: LinkCipherOptions = {}, prefix: Uint8Array = Uint8Array.of(1)) {
    this.#raw = key.slice()
    this.#inline = options.inline === true
    this.#key = this.#inline ? INLINE : null
    this.#prefix = prefix
    this.#records = options.rekeyAfterRecords ?? LINK_REKEY_RECORDS
    this.#maxBytes = options.rekeyAfterBytes ?? LINK_REKEY_BYTES
  }

  get epoch(): number { return this.#epoch }

  /** Seal one record. The sequence number is taken now (callers that need order seal in order). */
  seal(plaintext: Uint8Array): Promise<Uint8Array> {
    // An erased key is all zeros: nothing is sealed under what anybody knows
    if (this.#erased) return Promise.reject(new LinkError('LINK_CLOSED'))
    if (this.#seq >= this.#records || this.#bytes + plaintext.byteLength > this.#maxBytes) this.#rekey()
    const seq = ++this.#seq
    this.#bytes += plaintext.byteLength
    const epoch = this.#epoch
    const header = new Uint8Array(this.#prefix.length + 8)
    header.set(this.#prefix)
    const view = new DataView(header.buffer)
    view.setUint32(this.#prefix.length, epoch)
    view.setUint32(this.#prefix.length + 4, seq)
    perfCount('link.seal')
    const frame = (sealed: Uint8Array): Uint8Array => {
      const out = new Uint8Array(header.length + sealed.length)
      out.set(header)
      out.set(sealed, header.length)
      return out
    }
    if (this.#inline || plaintext.byteLength <= INLINE_RECORD_MAX_BYTES) {
      return Promise.resolve(frame(aes256GcmSealSync(this.#raw, nonceOf(epoch, seq), header, plaintext)))
    }
    const key = (this.#key ??= importKey(this.#raw, 'encrypt'))
    return (async () => frame(new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: buffer(nonceOf(epoch, seq)), additionalData: buffer(header), tagLength: 128 }, await key as CryptoKey, buffer(plaintext)))))()
  }

  #rekey(): void {
    const next = nextKey(this.#raw)
    this.#raw.fill(0)
    this.#raw = next
    this.#key = this.#inline ? INLINE : null
    this.#epoch += 1
    this.#seq = 0
    this.#bytes = 0
    perfCount('link.rekey')
  }

  erase(): void {
    this.#erased = true
    this.#raw.fill(0)
    this.#key = null
  }
}

/**
 * How an opener orders records: `strict` takes exactly the next one (ordered reliable lanes),
 * `monotonic` any later one (ordered lossy streams), `window` any not seen within
 * `LINK_REPLAY_WINDOW` of the newest (unordered lanes).
 */
export type LinkOrder = 'strict' | 'monotonic' | 'window'

interface EpochState {
  readonly epoch: number
  readonly raw: Uint8Array
  key: Promise<CryptoKey | null> | null
  /** Highest sequence accepted under this key. */
  top: number
  /** Accepted sequences within the window behind `top`. */
  readonly seen: Set<number>
}

function epochState(epoch: number, raw: Uint8Array, inline: boolean): EpochState {
  return { epoch, raw, key: inline ? INLINE : null, top: 0, seen: new Set() }
}

/**
 * The receiving direction of one lane. `open` returns the plaintext, or null for a record it drops
 * (a replay, one too old, one of an epoch it no longer holds); it throws `LinkError` for a record
 * that fails authentication or, on a strict lane, arrives out of order. A lane opens its records
 * one at a time, in the order they arrive.
 */
export class LinkOpener {
  #current: EpochState
  #previous: EpochState | null = null
  readonly #order: LinkOrder
  readonly #prefix: Uint8Array
  readonly #inline: boolean
  #erased = false

  constructor(key: Uint8Array, order: LinkOrder, prefix: Uint8Array = Uint8Array.of(1), options: Pick<LinkCipherOptions, 'inline'> = {}) {
    this.#inline = options.inline === true
    this.#current = epochState(0, key.slice(), this.#inline)
    this.#order = order
    this.#prefix = prefix
  }

  async open(record: Uint8Array): Promise<Uint8Array | null> {
    // An erased key is all zeros: anybody could have sealed what it opens
    if (this.#erased) throw new LinkError('LINK_CLOSED')
    const p = this.#prefix.length
    if (!(record instanceof Uint8Array) || record.length < p + 8 + TAG_BYTES) throw new LinkError('LINK_RECORD_INVALID')
    for (let i = 0; i < p; i++) if (record[i] !== this.#prefix[i]) throw new LinkError('LINK_RECORD_INVALID')
    const view = new DataView(record.buffer, record.byteOffset, record.byteLength)
    const epoch = view.getUint32(p), seq = view.getUint32(p + 4)
    if (seq === 0) throw new LinkError('LINK_RECORD_INVALID')
    const current = this.#current
    let state: EpochState
    let advance = false
    if (epoch === current.epoch) state = current
    else if (epoch === current.epoch + 1) {
      // The sender moved to its next key: try it, and keep it only if the record authenticates
      state = epochState(epoch, nextKey(current.raw), this.#inline)
      advance = true
    } else if (this.#order === 'window' && this.#previous !== null && epoch === this.#previous.epoch) state = this.#previous
    else return this.#reject('LINK_RECORD_EPOCH')
    if (!this.#acceptable(state, seq, advance)) return this.#reject('LINK_RECORD_REPLAYED')
    let plaintext: Uint8Array
    try {
      const iv = nonceOf(epoch, seq), aad = record.subarray(0, p + 8), sealed = record.subarray(p + 8)
      plaintext = (this.#inline || sealed.byteLength <= INLINE_RECORD_MAX_BYTES + TAG_BYTES)
        ? aes256GcmOpenSync(state.raw, iv, aad, sealed)
        : new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: buffer(iv), additionalData: buffer(aad), tagLength: 128 }, await (state.key ??= importKey(state.raw, 'decrypt')) as CryptoKey, buffer(sealed)))
    } catch {
      if (advance) state.raw.fill(0)
      perfCount('link.forged')
      throw new LinkError('LINK_RECORD_FORGED')
    }
    if (advance) {
      if (this.#order === 'window') {
        this.#previous?.raw.fill(0)
        this.#previous = current
      } else current.raw.fill(0)
      this.#current = state
    }
    this.#mark(state, seq)
    perfCount('link.open')
    return plaintext
  }

  #reject(code: string): null {
    if (this.#order === 'strict') throw new LinkError(code)
    perfCount('link.dropped')
    return null
  }

  #acceptable(state: EpochState, seq: number, fresh: boolean): boolean {
    if (fresh) return this.#order === 'strict' ? seq === 1 : true
    if (this.#order === 'strict') return seq === state.top + 1
    if (this.#order === 'monotonic') return seq > state.top
    if (seq > state.top) return true
    return seq > state.top - LINK_REPLAY_WINDOW && !state.seen.has(seq)
  }

  #mark(state: EpochState, seq: number): void {
    if (this.#order === 'window') {
      state.seen.add(seq)
      if (seq > state.top) {
        state.top = seq
        if (state.seen.size > LINK_REPLAY_WINDOW) for (const s of state.seen) if (s <= state.top - LINK_REPLAY_WINDOW) state.seen.delete(s)
      }
    } else state.top = seq
  }

  erase(): void {
    this.#erased = true
    this.#current.raw.fill(0)
    this.#current.key = null
    this.#previous?.raw.fill(0)
    this.#previous = null
  }
}

/** A reliable ordered lane (the fact lane, the in-band renegotiation lane) under link records. */
export function sealFrameLane(raw: PeerFrameLane, keys: LinkLaneKeys, options: LinkCipherOptions = {}): PeerFrameLane {
  const sealer = new LinkSealer(keys.send, options)
  const opener = new LinkOpener(keys.receive, 'strict')
  // Records go out in the order their sequence numbers were taken
  let tail: Promise<void> = Promise.resolve()
  let failed: Error | null = null
  let closed = false
  return {
    send(frame, sendOptions) {
      if (closed) return Promise.reject(new LinkError('LINK_CLOSED'))
      if (failed !== null) return Promise.reject(failed)
      const record = sealer.seal(frame)
      const sent = tail.then(async () => {
        if (failed !== null) throw failed
        try { await raw.send(await record, sendOptions) } catch (error) {
          // A record that was not sent leaves a gap the peer refuses: retire the lane
          failed = error instanceof Error ? error : new Error(String(error))
          void raw.close().catch(() => undefined)
          throw error
        }
      })
      tail = sent.catch(() => undefined)
      return sent
    },
    frames(signal) {
      return (async function* () {
        for await (const record of raw.frames(signal)) {
          let plaintext: Uint8Array | null
          // (A record still on its way when this end closed is no forgery of the peer's)
          if (closed) return
          try { plaintext = await opener.open(record) } catch (error) {
            void raw.close().catch(() => undefined)
            throw error
          }
          if (plaintext !== null) yield plaintext
        }
      })()
    },
    close: () => { closed = true; sealer.erase(); opener.erase(); return raw.close() },
  }
}

/** A live lane (unordered, disposable) under link records: a forged or replayed record is dropped. */
export function sealLiveLane<L extends PeerLiveLane>(raw: L, keys: LinkLaneKeys, options: LinkCipherOptions & { readonly maxFrameBytes?: number } = {}): L {
  // Small records on a latency path: sealed and opened in the calling thread
  const sealer = new LinkSealer(keys.send, { ...options, inline: true })
  const opener = new LinkOpener(keys.receive, 'window', Uint8Array.of(1), { inline: true })
  const max = options.maxFrameBytes ?? Infinity
  let closed = false
  const lane: PeerLiveLane = {
    signal: raw.signal,
    async trySend(frame, sendOptions) {
      if (closed || frame.byteLength + LINK_RECORD_OVERHEAD > max) return false
      return raw.trySend(await sealer.seal(frame), sendOptions)
    },
    frames(signal) {
      return (async function* () {
        for await (const record of raw.frames(signal)) {
          let plaintext: Uint8Array | null
          try { plaintext = await opener.open(record) } catch { plaintext = null }
          if (plaintext !== null) yield plaintext
        }
      })()
    },
    close: () => { closed = true; sealer.erase(); opener.erase(); return raw.close() },
  }
  // A live message connection's readiness and counters stay the transport's
  const extra = raw as Partial<LiveMessageConnection>
  if ('ready' in extra || 'stats' in extra) {
    Object.defineProperties(lane, {
      ready: { get: () => extra.ready, enumerable: true },
      stats: { get: () => extra.stats, enumerable: true },
    })
  }
  return lane as L
}

const STREAM_BYTES = 0
const STREAM_TEXT = 1

function streamKey(base: Uint8Array, label: string, instance: Uint8Array): Uint8Array {
  return hkdfSha256(base, instance, utf8(`${LINK_SUITE}/stream/${label}`), LINK_KEY_BYTES)
}

function sealStream(raw: PeerDataStream, keys: LinkLaneKeys, options: LinkCipherOptions): PeerDataStream {
  const instance = globalThis.crypto.getRandomValues(new Uint8Array(STREAM_INSTANCE_BYTES))
  const sealer = new LinkSealer(streamKey(keys.send, raw.label, instance), options, Uint8Array.of(2, ...instance))
  let opener: LinkOpener | null = null
  let pending = 0
  let tail: Promise<void> = Promise.resolve()
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  return {
    get label() { return raw.label },
    get ordered() { return raw.ordered },
    get readyState() { return raw.readyState },
    get bufferedAmount() { return raw.bufferedAmount + pending },
    get signal() { return raw.signal },
    send(data) {
      if (raw.readyState !== 'open') throw new LinkError('LINK_STREAM_NOT_OPEN')
      const body = typeof data === 'string' ? encoder.encode(data) : data
      if (!(body instanceof Uint8Array)) throw new LinkError('LINK_STREAM_DATA_INVALID')
      const plaintext = new Uint8Array(body.length + 1)
      plaintext[0] = typeof data === 'string' ? STREAM_TEXT : STREAM_BYTES
      plaintext.set(body, 1)
      const record = sealer.seal(plaintext)
      pending += plaintext.length
      tail = tail.then(async () => {
        try { raw.send(await record) } catch { raw.close() } finally { pending -= plaintext.length }
      })
    },
    messages(signal) {
      return (async function* () {
        for await (const message of raw.messages(signal)) {
          // Nothing unsealed is taken
          if (!(message instanceof Uint8Array) || message.length < STREAM_HEADER + TAG_BYTES || message[0] !== 2) continue
          let candidate = opener
          if (candidate === null) {
            const peerInstance = message.slice(1, 1 + STREAM_INSTANCE_BYTES)
            candidate = new LinkOpener(streamKey(keys.receive, raw.label, peerInstance), raw.ordered ? 'monotonic' : 'window', Uint8Array.of(2, ...peerInstance))
          }
          let plaintext: Uint8Array | null
          try { plaintext = await candidate.open(message) } catch { plaintext = null }
          if (plaintext === null || plaintext.length < 1) {
            // Do not lock onto an unauthenticated peerInstance from a bogus first message
            if (opener === null) candidate.erase()
            continue
          }
          if (opener === null) opener = candidate
          if (plaintext[0] === STREAM_TEXT) yield decoder.decode(plaintext.subarray(1))
          else if (plaintext[0] === STREAM_BYTES) yield plaintext.slice(1)
        }
      })()
    },
    close() {
      sealer.erase()
      opener?.erase()
      raw.close()
    },
  }
}

/** A link's `app:*` streams under link records (`keys`: the link's `app` lane). */
export function sealStreams(raw: PeerStreamsController, keys: LinkLaneKeys, options: LinkCipherOptions = {}): PeerStreamsController {
  return {
    get available() { return raw.available },
    get unavailableReason() { return raw.unavailableReason },
    open: (label: string, streamOptions?: PeerDataStreamOptions) => sealStream(raw.open(label, streamOptions), keys, options),
    onStream: listener => raw.onStream(stream => listener(sealStream(stream, keys, options))),
  }
}
