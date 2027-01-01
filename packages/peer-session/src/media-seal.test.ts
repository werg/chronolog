import { afterEach, describe, expect, it, vi } from 'vitest'
import type { PeerMediaController, PeerTrackEvent } from '@chronolog/transport-webrtc'
import type * as MediaSeal from './media-seal.js'

/** That every track's transform is in place before anybody has the track (`media-seal.ts`), and that there is no media without one. */
const keys = { send: new Uint8Array(32).fill(1), receive: new Uint8Array(32).fill(2) }
const video = { kind: 'video' }, audio = { kind: 'audio' }

class End { transform: unknown = null; constructor(readonly track: unknown = null) {} }
class Transceiver {
  readonly sender: End
  readonly receiver: End
  codecs: readonly { readonly mimeType: string }[] = []
  stopped = false
  constructor(track: unknown, makeEnd: (track: unknown) => End) { this.sender = makeEnd(track); this.receiver = makeEnd(null) }
  setCodecPreferences(codecs: readonly { readonly mimeType: string }[]): void { this.codecs = codecs }
  stop(): void { this.stopped = true }
}

function controller(makeEnd: (track: unknown) => End = track => new End(track)) {
  const transceivers: Transceiver[] = [], listeners = new Set<(event: PeerTrackEvent) => void>(), removed: unknown[] = []
  const media: PeerMediaController = {
    available: true,
    addTrack(track) { const made = new Transceiver(track, makeEnd); transceivers.push(made); return made.sender },
    removeTrack(sender) { removed.push(sender) },
    addTransceiver(track) { const made = new Transceiver(track, makeEnd); transceivers.push(made); return made },
    getTransceivers: () => transceivers,
    onTrack(listener) { listeners.add(listener); return () => { listeners.delete(listener) } },
    restartIce: async () => {},
    onNegotiationFailed: () => () => {},
  }
  return { media, transceivers, removed, arrive(track: unknown, transceiver: unknown) { for (const listener of listeners) listener({ track, streams: [], transceiver }) } }
}

class FakeWorker extends EventTarget {
  static readonly made: FakeWorker[] = []
  readonly told: unknown[] = []
  constructor(readonly url: string) { super(); FakeWorker.made.push(this) }
  postMessage(message: unknown): void { this.told.push(message) }
}
class ScriptTransform { constructor(readonly worker: unknown, readonly options: { readonly direction: string; readonly kind: string; readonly link: number; readonly send: Uint8Array }) {} }

/** The module anew, in a page that has these. */
async function page(globals: Record<string, unknown>): Promise<typeof MediaSeal> {
  vi.resetModules()
  for (const [name, value] of Object.entries(globals)) vi.stubGlobal(name, value)
  return import('./media-seal.js')
}
const scriptPage = (more: Record<string, unknown> = {}): Promise<typeof MediaSeal> => page({
  RTCRtpSender: class { get transform() { return null } }, RTCRtpScriptTransform: ScriptTransform, Worker: FakeWorker,
  RTCRtpReceiver: { getCapabilities: () => ({ codecs: ['video/VP8', 'video/rtx', 'video/H264', 'video/AV1'].map(mimeType => ({ mimeType })) }) }, ...more,
})
afterEach(() => { vi.unstubAllGlobals(); FakeWorker.made.splice(0) })

describe('sealing of a link\'s media', () => {
  it('puts a transform on both ends of a track that is sent, and tells the Worker of new keys and the end', async () => {
    const { sealMedia } = await scriptPage(), raw = controller(), sealed = sealMedia({ media: raw.media, connection: {} }, keys)
    expect(sealed.media.available).toBe(true)
    const sender = sealed.media.addTrack(video) as End, [transceiver] = raw.transceivers
    expect(sender.transform).toBeInstanceOf(ScriptTransform)
    expect((sender.transform as ScriptTransform).options).toMatchObject({ direction: 'send', kind: 'video', send: keys.send })
    expect((transceiver!.receiver.transform as ScriptTransform).options).toMatchObject({ direction: 'receive', kind: 'video' })
    expect(transceiver!.codecs.map(({ mimeType }) => mimeType)).toEqual(['video/VP8', 'video/rtx'])
    expect(sealed.media.getTransceivers()).toEqual([transceiver])
    const { link } = (sender.transform as ScriptTransform).options
    sealed.rotate()
    sealed.end()
    sealed.rotate()
    expect(FakeWorker.made).toHaveLength(1)
    expect(FakeWorker.made[0]!.told).toEqual([{ link, action: 'rotate' }, { link, action: 'end' }])
    expect(sealed.media).toMatchObject({ available: false, unavailableReason: 'closed' })
    expect(() => sealed.media.addTrack(audio)).toThrow('LINK_CLOSED')
  })

  it('seals a track that comes before the application hears of it', async () => {
    const { sealMedia } = await scriptPage(), raw = controller(), sealed = sealMedia({ media: raw.media, connection: {} }, keys)
    const seen: unknown[] = [], transceiver = new Transceiver(null, track => new End(track))
    sealed.media.onTrack(({ track }) => { seen.push([track, transceiver.receiver.transform instanceof ScriptTransform, transceiver.sender.transform instanceof ScriptTransform]) })
    raw.arrive(audio, transceiver)
    expect(seen).toEqual([[audio, true, true]])
  })

  it('keeps back a track whose transform does not hold, and sends none', async () => {
    const faults = vi.fn(), { sealMedia } = await scriptPage({ reportError: faults })
    const raw = controller(track => Object.defineProperty(new End(track), 'transform', { get: () => null, set: () => { /* (It takes none) */ } }))
    const sealed = sealMedia({ media: raw.media, connection: {} }, keys), heard = vi.fn()
    sealed.media.onTrack(heard)
    raw.arrive(audio, { receiver: Object.defineProperty({}, 'transform', { get: () => null, set: () => { /* (It takes none) */ } }) })
    raw.arrive(audio, undefined)
    expect(heard).not.toHaveBeenCalled()
    expect(faults).toHaveBeenCalledTimes(2)
    expect(() => sealed.media.addTrack(audio)).toThrow('LINK_MEDIA_UNSEALED')
    expect(raw.removed).toEqual([raw.transceivers[0]!.sender])
    expect(() => sealed.media.addTransceiver('video')).toThrow('LINK_MEDIA_UNSEALED')
    expect(raw.transceivers[1]!.stopped).toBe(true)
    expect(sealed.media.getTransceivers()).toEqual([])
  })

  it('has no media where frames can\'t be reached, or the Worker for them does not start', async () => {
    const bare = await page({}), raw = controller(), none = bare.sealMedia({ media: raw.media, connection: {} }, keys)
    expect(none.media).toMatchObject({ available: false, unavailableReason: 'unsupported' })
    expect(() => none.media.addTrack(audio)).toThrow('LINK_MEDIA_UNSEALED')
    expect(raw.transceivers).toEqual([])
    expect(bare.mediaConfiguration(undefined)).toBeUndefined()

    const faults = vi.fn(), { sealMedia } = await scriptPage({ reportError: faults }), sealed = sealMedia({ media: controller().media, connection: {} }, keys)
    sealed.media.addTrack(audio)
    FakeWorker.made[0]!.dispatchEvent(new Event('error', { cancelable: true }))
    expect(faults).toHaveBeenCalledOnce()
    expect(sealed.media).toMatchObject({ available: false, unavailableReason: 'unsupported' })
    expect(() => sealed.media.addTrack(audio)).toThrow('LINK_MEDIA_UNSEALED')
  })

  it('takes encoded streams where there are no script transforms, on a connection made for them', async () => {
    const { sealMedia, mediaConfiguration } = await page({ RTCRtpSender: class { createEncodedStreams(): void { /* (Only that it is there) */ } } })
    expect(mediaConfiguration({ iceServers: [] })).toEqual({ iceServers: [], encodedInsertableStreams: true })
    const wires: { readonly into: TransformStream<{ data: ArrayBuffer }>; readonly out: TransformStream<{ data: ArrayBuffer }> }[] = []
    const raw = controller(track => Object.assign(new End(track), { createEncodedStreams() {
      const wire = { into: new TransformStream<{ data: ArrayBuffer }>(), out: new TransformStream<{ data: ArrayBuffer }>() }
      wires.push(wire)
      return { readable: wire.into.readable, writable: wire.out.writable }
    } }))
    sealMedia({ media: raw.media, connection: {} }, keys).media.addTrack(audio)
    expect(wires).toHaveLength(2)
    const plain = new Uint8Array(40).fill(7)
    void wires[0]!.into.writable.getWriter().write({ data: plain.slice().buffer })
    const sent = new Uint8Array((await wires[0]!.out.readable.getReader().read()).value!.data)
    expect(sent.length).toBeGreaterThan(plain.length)
    expect(Buffer.from(sent).includes(Buffer.from(plain.subarray(0, 8)))).toBe(false)
  })

  it('takes no connection that has tracks before its keys, and no video where frames are packets', async () => {
    const { sealMedia } = await page({}), raw = controller(), transformRtp = vi.fn()
    const sealed = sealMedia({ media: raw.media, connection: { transformRtp } }, keys)
    expect(() => sealed.media.addTrack(video)).toThrow('LINK_MEDIA_VIDEO_UNSEALED')
    expect(raw.transceivers).toEqual([])
    const sender = sealed.media.addTrack(audio)
    expect(transformRtp.mock.calls.map(([end, direction]) => [end, direction] as unknown)).toEqual([[sender, 'send'], [raw.transceivers[0]!.receiver, 'receive']])
    expect(() => sealMedia({ media: raw.media, connection: { transformRtp } }, keys)).toThrow('LINK_MEDIA_TOO_EARLY')
  })
})
