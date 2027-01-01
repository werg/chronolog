/**
 * The sealing of a link's RTP media (`media-seal.ts` puts it in place): every encoded frame is an AES-256-GCM record under keys
 * of the link's post-quantum `media` lane (`log-link.ts`), whatever DTLS-SRTP beneath it is worth.
 *
 * A frame: `[clear head][ciphertext and tag][instance 8][epoch u32][seq u32][head length u8][version u8]`. The head is nothing
 * of an audio frame, and of a VP8 frame the few bytes its receiver's RTP layer reads (frame type and size). Head and trailer are authenticated.
 *
 * Each sender has keys of its own, from the lane's key of its direction, the kind, and an instance it draws. It goes on to the next key,
 * from which the one before can't be had, after `rekeyFrames` frames and whenever it is told to (`rotate`, as the log's authority changes).
 *
 * `mediaFrames` and `mediaWorkerScope` also run in a Worker that is made of their text (`mediaWorkerSource`): they use nothing from outside them but
 * what every browser scope has.
 */

export type MediaKind = 'audio' | 'video'

/** What is done to one frame. Null: it goes nowhere. */
export type MediaTransform = (frame: Uint8Array) => Promise<Uint8Array | null>

export interface MediaFrameLink {
  /** A new sender's sealing. */
  seal(kind: MediaKind): MediaTransform
  /** A receiver's opening: it takes the frames of one sender, the first that it can open one of. */
  open(kind: MediaKind): MediaTransform
  /** Every sender goes on to its next key with its next frame. */
  rotate(): void
  /** No frame is sealed or opened from now on. */
  end(): void
}

export interface MediaFrameOptions {
  readonly suite: string
  readonly send: Uint8Array
  readonly receive: Uint8Array
  readonly rekeyFrames?: number
}

/** The trailer and the tag: what a sealed frame is longer by. */
export const MEDIA_OVERHEAD = 34

export function mediaFrames(options: MediaFrameOptions): MediaFrameLink {
  type Bytes = Uint8Array<ArrayBuffer>
  interface Keys { readonly epoch: number; readonly chain: CryptoKey; readonly key: CryptoKey; top: number; readonly seen: Set<number>; until: number }
  const VERSION = 1, TAG = 16, TRAILER = 18, MAX_HEAD = 10
  /** Frames of a key taken out of order, behind the newest one. */
  const WINDOW = 1024
  /** Keys a receiver that heard nothing for a while catches up over at once. */
  const MOST_AHEAD = 1024
  /** How long frames of the key before are still taken. */
  const LAST_KEY_MS = 5_000
  const { subtle } = crypto, text = new TextEncoder(), { suite } = options, rekeyFrames = options.rekeyFrames ?? 2 ** 24
  let ended = false, rotations = 0
  /** The senders that receivers of this link hear: what one sent is not taken for another's. */
  const heard = new Set<string>()

  const chainOf = async (raw: Bytes): Promise<CryptoKey> => {
    try { return await subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']) } finally { raw.fill(0) }
  }
  const derive = async (from: CryptoKey, name: string, salt: Bytes = new Uint8Array(0)): Promise<Bytes> =>
    new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: text.encode(`${suite}/media/${name}`) }, from, 256))
  const keysOf = async (chain: CryptoKey, epoch: number): Promise<Keys> => {
    const raw = await derive(chain, 'frame')
    try {
      return { epoch, chain, key: await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']), top: 0, seen: new Set(), until: Infinity }
    } finally { raw.fill(0) }
  }
  const nextChain = async (chain: CryptoKey): Promise<CryptoKey> => chainOf(await derive(chain, 'next'))
  const firstChain = async (lane: Promise<CryptoKey>, kind: string, instance: Bytes): Promise<CryptoKey> => chainOf(await derive(await lane, kind, instance))
  const nonceOf = (epoch: number, seq: number): Bytes => {
    const nonce = new Uint8Array(12), view = new DataView(nonce.buffer)
    view.setUint32(4, epoch)
    view.setUint32(8, seq)
    return nonce
  }
  const joined = (...parts: readonly Uint8Array[]): Bytes => {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
    let at = 0
    for (const part of parts) { out.set(part, at); at += part.length }
    return out
  }
  /** One frame after the other; one that fails goes nowhere, and never as it was. */
  const inTurn = (work: MediaTransform): MediaTransform => {
    let tail: Promise<unknown> = Promise.resolve()
    return frame => {
      const done = tail.then(async () => {
        if (ended) return null
        try {
          const out = await work(frame)
          return ended ? null : out
        } catch { return null }
      })
      tail = done
      return done
    }
  }
  const sendLane = chainOf(new Uint8Array(options.send)), receiveLane = chainOf(new Uint8Array(options.receive))
  // (A frame that needs them says so)
  void sendLane.catch(() => undefined)
  void receiveLane.catch(() => undefined)

  return {
    seal(kind) {
      const instance = crypto.getRandomValues(new Uint8Array(8))
      let keys: Keys | null = null, seq = 0, seenRotations = rotations
      return inTurn(async frame => {
        keys ??= await keysOf(await firstChain(sendLane, kind, instance), 0)
        // (A key nothing was sealed under yet needs no successor, and the receiver would have to catch up over it)
        if (seq >= rekeyFrames || (seq > 0 && seenRotations !== rotations)) {
          keys = await keysOf(await nextChain(keys.chain), keys.epoch + 1)
          seq = 0
        }
        seenRotations = rotations
        seq += 1
        const head = frame.slice(0, kind === 'video' ? Math.min(frame.length, (frame[0]! & 1) === 0 ? MAX_HEAD : 3) : 0)
        const trailer = new Uint8Array(TRAILER), view = new DataView(trailer.buffer)
        trailer.set(instance)
        view.setUint32(8, keys.epoch)
        view.setUint32(12, seq)
        trailer[16] = head.length
        trailer[17] = VERSION
        const sealed = await subtle.encrypt({ name: 'AES-GCM', iv: nonceOf(keys.epoch, seq), additionalData: joined(trailer, head), tagLength: 128 }, keys.key, frame.slice(head.length))
        return joined(head, new Uint8Array(sealed), trailer)
      })
    },
    open(kind) {
      let from: string | null = null, keys: Keys | null = null, last: Keys | null = null
      return inTurn(async frame => {
        const end = frame.length - TRAILER
        if (end < TAG || frame[end + 17] !== VERSION) return null
        const trailer = frame.slice(end), view = new DataView(trailer.buffer), instance = trailer.slice(0, 8)
        const epoch = view.getUint32(8), seq = view.getUint32(12), length = trailer[16]!, sender = `${kind}:${instance.join()}`
        if (seq === 0 || length > (kind === 'video' ? MAX_HEAD : 0) || end < length + TAG) return null
        if (from === null ? heard.has(sender) : from !== sender) return null
        if (last !== null && last.until < Date.now()) last = null
        let under = keys
        if (keys !== null && epoch < keys.epoch) under = last !== null && last.epoch === epoch ? last : null
        else if (keys === null || epoch > keys.epoch) {
          let at = keys?.epoch ?? 0, chain = keys?.chain ?? await firstChain(receiveLane, kind, instance)
          if (epoch - at > MOST_AHEAD) return null
          for (; at < epoch; at++) chain = await nextChain(chain)
          under = await keysOf(chain, epoch)
        }
        if (under === null || seq <= under.top - WINDOW || under.seen.has(seq)) return null
        const head = frame.slice(0, length)
        const opened = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonceOf(epoch, seq), additionalData: joined(trailer, head), tagLength: 128 }, under.key, frame.slice(length, end)))
        // It is the peer's: only now anything is kept of it
        if (from === null) {
          if (heard.has(sender)) return null
          heard.add(from = sender)
        }
        if (under !== keys && under !== last) {
          if (keys !== null) { keys.until = Date.now() + LAST_KEY_MS; last = keys }
          keys = under
        }
        under.seen.add(seq)
        if (seq > under.top) {
          under.top = seq
          if (under.seen.size > WINDOW) for (const s of under.seen) if (s <= seq - WINDOW) under.seen.delete(s)
        }
        return joined(head, opened)
      })
    },
    rotate() { rotations += 1 },
    end() { ended = true },
  }
}

interface EncodedFrame { data: ArrayBuffer }
export interface EncodedStreams { readonly readable: ReadableStream<EncodedFrame>; readonly writable: WritableStream<EncodedFrame> }

/** Every encoded frame of `streams` through `transform`. */
export function pipeMedia({ readable, writable }: EncodedStreams, transform: MediaTransform): void {
  const through = new TransformStream<EncodedFrame, EncodedFrame>({
    async transform(frame, controller) {
      const out = await transform(new Uint8Array(frame.data))
      if (out === null) return
      frame.data = out.slice().buffer
      controller.enqueue(frame)
    },
  })
  readable.pipeThrough(through).pipeTo(writable).catch(() => undefined)
}

/** What an `RTCRtpScriptTransform` gives the Worker. */
export interface MediaTransformerOptions extends MediaFrameOptions {
  /** The link, by a number of the page's. */
  readonly link: number
  readonly direction: 'send' | 'receive'
  readonly kind: MediaKind
}
/** What the page tells the Worker of a link. */
export interface MediaWorkerMessage { readonly link: number; readonly action: 'rotate' | 'end' }

export interface MediaWorkerScopeLike {
  onrtctransform: ((event: { readonly transformer: EncodedStreams & { readonly options: MediaTransformerOptions } }) => void) | null
  onmessage: ((event: { readonly data: MediaWorkerMessage }) => void) | null
  postMessage(message: unknown): void
}

/** The Worker's side: it seals and opens the frames of all links of the page. It says `ready` once it can. */
export function mediaWorkerScope(scope: MediaWorkerScopeLike, frames: typeof mediaFrames, pipe: typeof pipeMedia): void {
  const links = new Map<number, MediaFrameLink>(), over = new Set<number>()
  scope.onmessage = ({ data }) => {
    if (data.action === 'rotate') { links.get(data.link)?.rotate(); return }
    links.get(data.link)?.end()
    links.delete(data.link)
    over.add(data.link)
  }
  scope.onrtctransform = ({ transformer }) => {
    const { options } = transformer
    // (What nobody pipes goes nowhere)
    if (over.has(options.link)) return
    let link = links.get(options.link)
    if (link === undefined) links.set(options.link, link = frames(options))
    pipe(transformer, options.direction === 'send' ? link.seal(options.kind) : link.open(options.kind))
  }
  scope.postMessage('ready')
}

/** The text of the Worker. What packs these functions may have put calls of `__name` into them, which only names functions. */
export const mediaWorkerSource = (): string =>
  `{ const __name = f => f; (${mediaWorkerScope.toString()})(self, ${mediaFrames.toString()}, ${pipeMedia.toString()}) }`
