/**
 * Puts the sealing of `media-frames.ts` on every track of a link, before the application has the track or its sender. What can't be sealed isn't sent,
 * and what didn't come sealed isn't shown: there is no way around it to DTLS-SRTP alone.
 *
 * - A browser with `RTCRtpScriptTransform` (Chrome, Firefox, Safari): frames go through a Worker of the page's own, made of a `blob:` address (a page with a
 *   `worker-src` policy allows `blob:` there).
 * - An older Chromium: encoded streams in the page, which the connection is made for (`mediaConfiguration`).
 * - Node (`transport-webrtc/native`): each RTP packet of an Opus track, which is a whole frame. Video has many packets to a frame, and is refused there.
 *
 * A browser's video is VP8: of that codec it is known which bytes the RTP layer reads. The headers of the packets, with their sizes, times and the loudness of audio,
 * are not of a frame, and have DTLS-SRTP alone.
 */
import { reportFault } from '@chronolog/canonical'
import type { PeerMediaController, RtcPeerConnection } from '@chronolog/transport-webrtc'
import { LINK_SUITE, LinkError, type LinkLaneKeys } from './link-records.js'
import { mediaFrames, mediaWorkerSource, pipeMedia, type EncodedStreams, type MediaFrameLink, type MediaKind, type MediaTransformerOptions, type MediaWorkerMessage } from './media-frames.js'

type Direction = 'send' | 'receive'
interface RtpEnd {
  readonly track?: { readonly kind?: unknown } | null
  transform?: unknown
  createEncodedStreams?(): EncodedStreams
  replaceTrack?(track: null): Promise<void>
}
interface Transceiver {
  readonly sender?: RtpEnd
  readonly receiver?: RtpEnd
  setCodecPreferences?(codecs: readonly { readonly mimeType: string }[]): void
  stop?(): void
}
interface RtcScope {
  readonly RTCRtpScriptTransform?: new (worker: Worker, options: MediaTransformerOptions) => unknown
  readonly RTCRtpSender?: { readonly prototype: object }
  readonly RTCRtpReceiver?: { getCapabilities?(kind: string): { readonly codecs: readonly { readonly mimeType: string }[] } | null }
}

/** How frames are reached where this runs, or null: then there is no media. */
function browserWay(): 'script' | 'streams' | null {
  const scope = globalThis as RtcScope, sender = scope.RTCRtpSender?.prototype
  if (sender === undefined || (globalThis.crypto as Crypto | undefined)?.subtle === undefined) return null
  if (scope.RTCRtpScriptTransform !== undefined && 'transform' in sender && typeof Worker === 'function') return 'script'
  return 'createEncodedStreams' in sender ? 'streams' : null
}

/** What a connection is made with so that its media can be sealed. */
export function mediaConfiguration(configuration?: RTCConfiguration): RTCConfiguration | undefined {
  return browserWay() === 'streams' ? { ...configuration, encodedInsertableStreams: true } as RTCConfiguration : configuration
}

/** The page's Worker for frames, and whether none could be made. */
let worker: Worker | null = null, refused = false, links = 0
function mediaWorker(): Worker {
  if (refused) throw new LinkError('LINK_MEDIA_UNSEALED')
  if (worker !== null) return worker
  const made = new Worker(URL.createObjectURL(new Blob([mediaWorkerSource()], { type: 'text/javascript' })), { name: 'chronolog-media' })
  let ready = false
  made.addEventListener('message', () => { ready = true })
  made.addEventListener('error', event => {
    event.preventDefault()
    // Its tracks stay silent: their frames went to it, and to nothing else
    if (!ready) refused = true
    reportFault(Object.assign(new Error(`LINK_MEDIA_WORKER_FAILED: ${event.message || 'it did not start (does worker-src allow blob:?)'}`), { code: 'LINK_MEDIA_WORKER_FAILED' }))
  })
  return worker = made
}

export interface SealedMedia {
  readonly media: PeerMediaController
  /** Senders go on to their next keys (the log's authority changed). */
  rotate(): void
  /** The link is over, or its peer out of the log: nothing is sent or shown any more. */
  end(): void
}

/** The media of `session` sealed under `keys`, the link's `media` lane. Called before anything is negotiated in-band: no track is there earlier. */
export function sealMedia(session: { readonly media: PeerMediaController; readonly connection: Pick<RtcPeerConnection, 'transformRtp'> }, keys: LinkLaneKeys, options: { readonly rekeyFrames?: number } = {}): SealedMedia {
  const { media: raw, connection } = session, way = connection.transformRtp !== undefined ? 'rtp' : browserWay()
  const given = { suite: LINK_SUITE, send: keys.send.slice(), receive: keys.receive.slice(), ...options }
  const link = ++links, sealed = new WeakSet<object>(), tracks = new WeakSet<object>()
  let here: MediaFrameLink | null = null, ended = false, usesWorker = false
  const available = (): boolean => !ended && way !== null && !(way === 'script' && refused) && raw.available

  const seal = (end: RtpEnd, direction: Direction, kind: MediaKind): void => {
    if (sealed.has(end)) return
    if (way === 'script') {
      const Transform = (globalThis as RtcScope).RTCRtpScriptTransform!
      const transform = new Transform(mediaWorker(), { ...given, link, direction, kind })
      usesWorker = true
      end.transform = transform
      if (end.transform !== transform) throw new LinkError('LINK_MEDIA_UNSEALED')
    } else {
      here ??= mediaFrames(given)
      const transform = direction === 'send' ? here.seal(kind) : here.open(kind)
      if (way === 'rtp') connection.transformRtp!(end, direction, transform)
      else if (way === 'streams' && end.createEncodedStreams !== undefined) pipeMedia(end.createEncodedStreams(), transform)
      else throw new LinkError('LINK_MEDIA_UNSEALED')
    }
    sealed.add(end)
  }
  const kindOf = (track: unknown): MediaKind => {
    const kind = (track as { readonly kind?: unknown } | null | undefined)?.kind
    if (kind !== 'audio' && kind !== 'video') throw new LinkError('LINK_MEDIA_KIND')
    return kind
  }
  /** Both ends, also the one without a track yet: a later `addTrack` or offer may use it. */
  const sealBoth = (transceiver: Transceiver | undefined, kind: MediaKind): void => {
    if (transceiver === undefined) return
    if (transceiver.sender !== undefined) seal(transceiver.sender, 'send', kind)
    if (transceiver.receiver !== undefined) seal(transceiver.receiver, 'receive', kind)
    if (kind !== 'video' || way === 'rtp') return
    const codecs = (globalThis as RtcScope).RTCRtpReceiver?.getCapabilities?.('video')?.codecs.filter(({ mimeType }) => /^video\/(?:vp8|rtx|red|ulpfec|flexfec-03)$/iu.test(mimeType)) ?? []
    if (codecs.some(({ mimeType }) => /vp8$/iu.test(mimeType))) transceiver.setCodecPreferences?.(codecs)
  }
  const assertAvailable = (): void => { if (!available()) throw new LinkError(ended ? 'LINK_CLOSED' : way === null || refused ? 'LINK_MEDIA_UNSEALED' : 'WEBRTC_MEDIA_UNAVAILABLE') }

  if (raw.getTransceivers().length > 0) throw new LinkError('LINK_MEDIA_TOO_EARLY')
  // First of the listeners: a track is sealed before anybody hears of it, and nobody hears of one that isn't
  raw.onTrack(event => {
    const transceiver = event.transceiver as Transceiver | undefined
    try {
      if (!available() || transceiver?.receiver === undefined) throw new LinkError('LINK_MEDIA_UNSEALED')
      sealBoth(transceiver, kindOf(event.track))
      tracks.add(event.track as object)
    } catch (error) {
      if (!ended) reportFault(error)
    }
  })

  const media: PeerMediaController = {
    get available() { return available() },
    get unavailableReason() { return ended ? 'closed' : raw.unavailableReason ?? (available() ? undefined : 'unsupported') },
    addTrack(track, ...streams) {
      assertAvailable()
      const kind = kindOf(track)
      // (In Node, before the connection has it: video is refused there)
      if (way === 'rtp' && kind === 'video') throw new LinkError('LINK_MEDIA_VIDEO_UNSEALED')
      const sender = raw.addTrack(track, ...streams) as RtpEnd
      try {
        sealBoth((raw.getTransceivers() as readonly Transceiver[]).find(t => t.sender === sender), kind)
        seal(sender, 'send', kind)
      } catch (error) {
        raw.removeTrack(sender)
        throw error
      }
      return sender
    },
    removeTrack: sender => { raw.removeTrack(sender) },
    addTransceiver(kindOrTrack, init) {
      assertAvailable()
      const kind = kindOf(typeof kindOrTrack === 'string' ? { kind: kindOrTrack } : kindOrTrack)
      if (way === 'rtp' && kind === 'video') throw new LinkError('LINK_MEDIA_VIDEO_UNSEALED')
      const transceiver = raw.addTransceiver(kindOrTrack, init) as Transceiver
      try { sealBoth(transceiver, kind) } catch (error) {
        transceiver.stop?.()
        throw error
      }
      return transceiver
    },
    getTransceivers: () => (raw.getTransceivers() as readonly Transceiver[]).filter(({ sender, receiver }) => sender !== undefined && sealed.has(sender) && receiver !== undefined && sealed.has(receiver)),
    onTrack: listener => raw.onTrack(event => { if (tracks.has(event.track as object)) listener(event) }),
    restartIce: () => raw.restartIce(),
    onNegotiationFailed: listener => raw.onNegotiationFailed(listener),
  }
  const tell = (action: MediaWorkerMessage['action']): void => { if (usesWorker) worker?.postMessage({ link, action } satisfies MediaWorkerMessage) }
  return {
    media,
    rotate() {
      if (ended) return
      here?.rotate()
      tell('rotate')
    },
    end() {
      if (ended) return
      ended = true
      here?.end()
      tell('end')
      given.send.fill(0)
      given.receive.fill(0)
    },
  }
}
