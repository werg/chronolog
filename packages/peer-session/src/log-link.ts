/**
 * The post-quantum link layer of a page log's peer links (`LINK_SUITE`).
 *
 * WebRTC's own DTLS handshake is classical (ECDHE, ECDSA certificates), and a TURN server sees its
 * ciphertext. Every link therefore runs its own post-quantum key exchange inside the rendezvous
 * (`log-rtc.ts`): the offerer's ML-DSA-65-signed offer carries a fresh ML-KEM-768 encapsulation
 * key, the answerer's signed answer carries the ciphertext encapsulated to it, and both derive one
 * link secret from the shared secret and a transcript that binds the log, both devices' keys,
 * both signal sessions, both attempt nonces, both SDPs (and with them the DTLS fingerprints) and
 * the KEM messages. Only the two signers can derive it: an impersonator of the offerer cannot
 * decapsulate, and one of the answerer cannot sign the answer that names the ciphertext.
 *
 * Every data-channel frame of the link is then an AES-256-GCM record under a key of its own
 * direction and lane, exported from the link secret: the fact lane, the live lane, the in-band
 * renegotiation lane and each `app:*` stream. A record carries its key epoch and sequence number
 * (anti-replay: strictly the next one on the ordered lanes, a sliding window on the unordered
 * ones), and a sender moves to the next epoch's key (`HKDF(key, 'rekey')`, the old one erased)
 * after `LINK_REKEY_RECORDS` records or `LINK_REKEY_BYTES` bytes. Signals and presence a device
 * sends straight to a linked member travel as unsigned link frames (`log-signal-frame.ts`): the
 * record authenticates them. Facts keep their authors' signatures: they are stored and re-shared.
 *
 * There is no fallback: a rendezvous message without its KEM part is refused, and a link whose
 * key was not established is never opened.
 */
import { encodeCanonicalCbor, hexToBytes, perfCount, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES, aes256GcmOpenSync, aes256GcmSealSync, generateMlKemKeyPair, hkdfSha256, mlkemDecapsulate, mlkemEncapsulate } from '@chronolog/crypto'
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
const KEY_BYTES = 32
const TAG_BYTES = 16
const LANE_HEADER = 9
const STREAM_INSTANCE_BYTES = 8
const STREAM_HEADER = 1 + STREAM_INSTANCE_BYTES + 8
/** The record overhead of a lane frame (header and tag). */
export const LINK_RECORD_OVERHEAD = LANE_HEADER + TAG_BYTES

export class LinkError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'LinkError' }
}

export type LinkRole = 'offerer' | 'answerer'

/** One end of the link as the transcript names it. */
export interface LinkParty {
  /** The id of the device's key. */
  readonly key: PrincipalId
  /** Its signal session (32 hex). */
  readonly session: string
  /** Its rendezvous attempt's nonce (32 hex). */
  readonly nonce: string
}

/**
 * What the link runs over. WebRTC's SDPs name the DTLS channel beneath, so they are bound; a plain
 * byte stream (`log-link-stream.ts`) has no identity, and nothing is trusted to it.
 */
export type LinkCarrier = { readonly kind: 'rtc'; readonly offerSdp: string; readonly answerSdp: string } | { readonly kind: 'stream' }

export interface LinkTranscript {
  readonly logId: string
  readonly offerer: LinkParty
  readonly answerer: LinkParty
  readonly carrier: LinkCarrier
  /** The offerer's ML-KEM-768 encapsulation key. */
  readonly encapsulationKey: Uint8Array
  /** The answerer's ciphertext to it. */
  readonly ciphertext: Uint8Array
}

/** SHA-256 of the canonical transcript: what the link secret is bound to. */
export function linkTranscriptHash(t: LinkTranscript): Uint8Array {
  const party = (p: LinkParty) => [hexToBytes(p.key), hexToBytes(p.session), hexToBytes(p.nonce)]
  const carrier = t.carrier.kind === 'rtc' ? ['rtc', sha256Sync(utf8(t.carrier.offerSdp)), sha256Sync(utf8(t.carrier.answerSdp))] : ['stream']
  return sha256Sync(encodeCanonicalCbor([LINK_SUITE, t.logId, party(t.offerer), party(t.answerer), carrier, t.encapsulationKey, t.ciphertext]))
}

/** Lane keys of one link end: what it seals with and what it opens with. */
export interface LinkLaneKeys {
  readonly send: Uint8Array
  readonly receive: Uint8Array
}

/** The established link secret of one end (`LinkKeys.lane` exports a lane's keys). */
export class LinkKeys {
  readonly role: LinkRole
  readonly transcript: Uint8Array
  #secret: Uint8Array | null

  constructor(role: LinkRole, sharedSecret: Uint8Array, transcript: Uint8Array) {
    this.role = role
    this.transcript = transcript
    this.#secret = hkdfSha256(sharedSecret, transcript, utf8(`${LINK_SUITE}/secret`), KEY_BYTES)
    sharedSecret.fill(0)
  }

  /** The keys of one lane (`facts`, `live`, `reliable`, `app`), for this end's direction and the peer's. */
  lane(name: string): LinkLaneKeys {
    if (this.#secret === null) throw new LinkError('LINK_CLOSED')
    const other: LinkRole = this.role === 'offerer' ? 'answerer' : 'offerer'
    return {
      send: hkdfSha256(this.#secret, new Uint8Array(0), utf8(`${LINK_SUITE}/${this.role}/${name}`), KEY_BYTES),
      receive: hkdfSha256(this.#secret, new Uint8Array(0), utf8(`${LINK_SUITE}/${other}/${name}`), KEY_BYTES),
    }
  }

  /** Erase the secret once every lane's keys are exported. */
  erase(): void {
    this.#secret?.fill(0)
    this.#secret = null
  }
}

/** The offerer's half of the exchange: its encapsulation key, and the decapsulation once the answer comes. */
export class LinkKemOffer {
  readonly encapsulationKey: Uint8Array
  #seed: Uint8Array | null

  constructor() {
    const pair = generateMlKemKeyPair()
    this.encapsulationKey = pair.publicKey
    this.#seed = pair.secretKey
    perfCount('link.kem.keygen')
  }

  /** Decapsulate the answer's ciphertext: the offerer's link keys. The seed is erased either way. */
  finish(transcript: Omit<LinkTranscript, 'encapsulationKey'>): LinkKeys {
    const seed = this.#seed
    this.#seed = null
    if (seed === null) throw new LinkError('LINK_KEM_USED')
    try {
      if (!(transcript.ciphertext instanceof Uint8Array) || transcript.ciphertext.length !== MLKEM_ENCAPSULATED_KEY_BYTES) throw new LinkError('LINK_KEM_INVALID')
      const shared = mlkemDecapsulate(seed, transcript.ciphertext)
      perfCount('link.kem.decapsulate')
      return new LinkKeys('offerer', shared, linkTranscriptHash({ ...transcript, encapsulationKey: this.encapsulationKey }))
    } finally { seed.fill(0) }
  }

  erase(): void {
    this.#seed?.fill(0)
    this.#seed = null
  }
}

/** The answerer's half: encapsulate to the offer's key, and the answerer's link keys. */
export function answerLinkKem(transcript: Omit<LinkTranscript, 'ciphertext'>): { readonly ciphertext: Uint8Array; readonly keys: LinkKeys } {
  if (!(transcript.encapsulationKey instanceof Uint8Array) || transcript.encapsulationKey.length !== MLKEM_PUBLIC_KEY_BYTES) throw new LinkError('LINK_KEM_INVALID')
  const { ciphertext, sharedSecret } = mlkemEncapsulate(transcript.encapsulationKey)
  perfCount('link.kem.encapsulate')
  return { ciphertext, keys: new LinkKeys('answerer', sharedSecret, linkTranscriptHash({ ...transcript, ciphertext })) }
}

// ── records ──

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
  return hkdfSha256(key, new Uint8Array(0), REKEY_INFO, KEY_BYTES)
}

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
  #key: Promise<CryptoKey | null>
  #epoch = 0
  #seq = 0
  #bytes = 0
  readonly #prefix: Uint8Array
  readonly #records: number
  readonly #maxBytes: number
  readonly #inline: boolean

  constructor(key: Uint8Array, options: LinkCipherOptions = {}, prefix: Uint8Array = Uint8Array.of(1)) {
    this.#raw = key.slice()
    this.#inline = options.inline === true
    this.#key = this.#inline ? INLINE : importKey(this.#raw, 'encrypt')
    this.#prefix = prefix
    this.#records = options.rekeyAfterRecords ?? LINK_REKEY_RECORDS
    this.#maxBytes = options.rekeyAfterBytes ?? LINK_REKEY_BYTES
  }

  get epoch(): number { return this.#epoch }

  /** Seal one record. The sequence number is taken now (callers that need order seal in order). */
  seal(plaintext: Uint8Array): Promise<Uint8Array> {
    if (this.#seq >= this.#records || this.#bytes + plaintext.byteLength > this.#maxBytes) this.#rekey()
    const seq = ++this.#seq
    this.#bytes += plaintext.byteLength
    const epoch = this.#epoch
    const header = new Uint8Array(this.#prefix.length + 8)
    header.set(this.#prefix)
    const view = new DataView(header.buffer)
    view.setUint32(this.#prefix.length, epoch)
    view.setUint32(this.#prefix.length + 4, seq)
    const key = this.#key
    perfCount('link.seal')
    const frame = (sealed: Uint8Array): Uint8Array => {
      const out = new Uint8Array(header.length + sealed.length)
      out.set(header)
      out.set(sealed, header.length)
      return out
    }
    if (this.#inline) return Promise.resolve(frame(aes256GcmSealSync(this.#raw, nonceOf(epoch, seq), header, plaintext)))
    return (async () => frame(new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: buffer(nonceOf(epoch, seq)), additionalData: buffer(header), tagLength: 128 }, await key as CryptoKey, buffer(plaintext)))))()
  }

  #rekey(): void {
    const next = nextKey(this.#raw)
    this.#raw.fill(0)
    this.#raw = next
    this.#key = this.#inline ? INLINE : importKey(next, 'encrypt')
    this.#epoch += 1
    this.#seq = 0
    this.#bytes = 0
    perfCount('link.rekey')
  }

  erase(): void { this.#raw.fill(0) }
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
  readonly key: Promise<CryptoKey | null>
  /** Highest sequence accepted under this key. */
  top: number
  /** Accepted sequences within the window behind `top`. */
  readonly seen: Set<number>
}

function epochState(epoch: number, raw: Uint8Array, inline: boolean): EpochState {
  return { epoch, raw, key: inline ? INLINE : importKey(raw, 'decrypt'), top: 0, seen: new Set() }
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

  constructor(key: Uint8Array, order: LinkOrder, prefix: Uint8Array = Uint8Array.of(1), options: Pick<LinkCipherOptions, 'inline'> = {}) {
    this.#inline = options.inline === true
    this.#current = epochState(0, key.slice(), this.#inline)
    this.#order = order
    this.#prefix = prefix
  }

  async open(record: Uint8Array): Promise<Uint8Array | null> {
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
      plaintext = this.#inline
        ? aes256GcmOpenSync(state.raw, iv, aad, sealed)
        : new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: buffer(iv), additionalData: buffer(aad), tagLength: 128 }, await state.key as CryptoKey, buffer(sealed)))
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
    this.#current.raw.fill(0)
    this.#previous?.raw.fill(0)
  }
}

// ── lanes ──

/** A reliable ordered lane (the fact lane, the in-band renegotiation lane) under link records. */
export function sealFrameLane(raw: PeerFrameLane, keys: LinkLaneKeys, options: LinkCipherOptions = {}): PeerFrameLane {
  const sealer = new LinkSealer(keys.send, options)
  const opener = new LinkOpener(keys.receive, 'strict')
  // Records go out in the order their sequence numbers were taken
  let tail: Promise<void> = Promise.resolve()
  let failed: Error | null = null
  return {
    send(frame, sendOptions) {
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
          try { plaintext = await opener.open(record) } catch (error) {
            void raw.close().catch(() => undefined)
            throw error
          }
          if (plaintext !== null) yield plaintext
        }
      })()
    },
    close: () => { sealer.erase(); opener.erase(); return raw.close() },
  }
}

/** A live lane (unordered, disposable) under link records: a forged or replayed record is dropped. */
export function sealLiveLane<L extends PeerLiveLane>(raw: L, keys: LinkLaneKeys, options: LinkCipherOptions & { readonly maxFrameBytes?: number } = {}): L {
  // Small records on a latency path: sealed and opened in the calling thread
  const sealer = new LinkSealer(keys.send, { ...options, inline: true })
  const opener = new LinkOpener(keys.receive, 'window', Uint8Array.of(1), { inline: true })
  const max = options.maxFrameBytes ?? Infinity
  const lane: PeerLiveLane = {
    signal: raw.signal,
    async trySend(frame, sendOptions) {
      if (frame.byteLength + LINK_RECORD_OVERHEAD > max) return false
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
    close: () => { sealer.erase(); opener.erase(); return raw.close() },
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
  return hkdfSha256(base, instance, utf8(`${LINK_SUITE}/stream/${label}`), KEY_BYTES)
}

/**
 * One `app:*` data stream under link records. Each end seals with a key of its own for this
 * stream (its direction's app key, the stream label and a random instance id carried in every
 * record), so two streams of one label never share a key; the receiving end holds to the first
 * instance it hears. Ordered streams take only later records, unordered ones a replay window.
 */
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
          if (opener === null) {
            const peerInstance = message.slice(1, 1 + STREAM_INSTANCE_BYTES)
            opener = new LinkOpener(streamKey(keys.receive, raw.label, peerInstance), raw.ordered ? 'monotonic' : 'window', Uint8Array.of(2, ...peerInstance))
          }
          let plaintext: Uint8Array | null
          try { plaintext = await opener.open(message) } catch { plaintext = null }
          if (plaintext === null || plaintext.length < 1) continue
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
