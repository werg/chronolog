import { openWebRtcConnection, type InBandSignalingHandle, type PeerSignalingMessage } from '@chronolog/transport-webrtc'
import { mediaConfiguration, sealMedia } from '../../packages/peer-session/src/media-seal.js'

const key = (fill: number) => new Uint8Array(32).fill(fill)
const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

function queue() {
  const items: PeerSignalingMessage[] = []
  let wake = () => {}, closed = false
  return {
    push(value: PeerSignalingMessage) { items.push(value); wake() },
    close() { closed = true; wake() },
    async *messages() {
      for (;;) {
        if (items.length > 0) yield items.shift()!
        else if (closed) return
        else await new Promise<void>(resolve => { wake = resolve })
      }
    },
  }
}

/** A green picture and a tone over one real connection. `other`: the receiver has the keys of another link. */
export async function qualifyMedia(other: boolean) {
  const configuration = mediaConfiguration(), into = { offerer: queue(), answerer: queue() }, peers: RTCPeerConnection[] = []
  const open = (role: 'offerer' | 'answerer') => openWebRtcConnection({
    role, ...(configuration === undefined ? {} : { configuration }),
    signaling: { messages: into[role].messages(), send: async message => { into[role === 'offerer' ? 'answerer' : 'offerer'].push(message) }, close: () => { into[role].close() } },
    createPeerConnection: given => { const peer = new RTCPeerConnection(given); peers.push(peer); return peer },
  })
  const [left, right] = await Promise.all([open('offerer'), open('answerer')])
  const canvas = Object.assign(document.createElement('canvas'), { width: 320, height: 240 }), drawing = canvas.getContext('2d')!
  let n = 0
  const painting = setInterval(() => { drawing.fillStyle = '#00c000'; drawing.fillRect(0, 0, 320, 240); drawing.fillStyle = '#00b000'; drawing.fillRect(n++ % 300, 0, 20, 20) }, 40)
  const sound = new AudioContext()
  try {
    const a = sealMedia(left.session, { send: key(1), receive: key(2) }), b = sealMedia(right.session, other ? { send: key(4), receive: key(3) } : { send: key(2), receive: key(1) })
    const ends: { left?: InBandSignalingHandle; right?: InBandSignalingHandle } = {}
    ends.left = left.session.attachInBandSignaling({ polite: false, send: async message => { queueMicrotask(() => { void ends.right?.receive(message) }) } })
    ends.right = right.session.attachInBandSignaling({ polite: true, send: async message => { queueMicrotask(() => { void ends.left?.receive(message) }) } })
    const receivers: RTCRtpReceiver[] = [], video = document.createElement('video'), shown = new MediaStream()
    video.muted = true; video.autoplay = true; video.playsInline = true; video.srcObject = shown
    document.body.append(video)
    b.media.onTrack(({ track, transceiver }) => { shown.addTrack(track as MediaStreamTrack); receivers.push((transceiver as RTCRtpTransceiver).receiver); void video.play().catch(() => undefined) })
    const tone = sound.createOscillator(), out = sound.createMediaStreamDestination()
    tone.connect(out); tone.start(); await sound.resume()
    const senders = [a.media.addTrack(canvas.captureStream(25).getVideoTracks()[0]!), a.media.addTrack(out.stream.getAudioTracks()[0]!)] as RTCRtpSender[]
    const inbound = async () => {
      const got = { videoBytes: 0, framesDecoded: 0, audioBytes: 0 }
      const ofReceiver = peers.find(peer => receivers.length > 0 && peer.getReceivers().includes(receivers[0]!))
      if (ofReceiver !== undefined) for (const row of (await ofReceiver.getStats()).values() as Iterable<{ type: string; kind?: string; bytesReceived?: number; framesDecoded?: number }>) {
        if (row.type !== 'inbound-rtp') continue
        if (row.kind === 'video') { got.videoBytes += row.bytesReceived ?? 0; got.framesDecoded += row.framesDecoded ?? 0 } else got.audioBytes += row.bytesReceived ?? 0
      }
      return got
    }
    /** The loudest sample that the receiver plays in a while. */
    const loudness = async () => {
      const track = receivers.find(receiver => receiver.track.kind === 'audio')?.track
      if (track === undefined) return 0
      const analyser = sound.createAnalyser(), samples = new Float32Array(analyser.fftSize)
      sound.createMediaStreamSource(new MediaStream([track])).connect(analyser)
      let most = 0
      for (let i = 0; i < 20; i++) { await wait(50); analyser.getFloatTimeDomainData(samples); most = Math.max(most, ...samples.map(Math.abs)) }
      return most
    }
    const until = Date.now() + 15_000
    for (let got = await inbound(); Date.now() < until && (other ? got.videoBytes < 20_000 || got.audioBytes < 5_000 : got.framesDecoded < 20); got = await inbound()) await wait(100)
    const first = await inbound(), heard = await loudness()
    const pixel = document.createElement('canvas').getContext('2d')!
    if (video.videoWidth > 0) pixel.drawImage(video, 0, 0, 1, 1, 0, 0, 1, 1)
    const colour = [...pixel.getImageData(0, 0, 1, 1).data.slice(0, 3)]
    // New keys under way: the picture goes on
    a.rotate(); b.rotate()
    await wait(1_500)
    const rotated = await inbound()
    a.end()
    await wait(700)
    const ended = await inbound()
    await wait(700)
    const after = await inbound()
    return { other, way: configuration === undefined ? 'script' : 'streams', tracks: receivers.length, transforms: senders.every(sender => configuration !== undefined || (sender as { transform?: unknown }).transform != null), available: b.media.available, first, heard, colour, rotated, ended, after }
  } finally {
    clearInterval(painting)
    await Promise.allSettled([left.close(), right.close(), sound.close()])
  }
}
Object.assign(globalThis, { qualifyMedia })
