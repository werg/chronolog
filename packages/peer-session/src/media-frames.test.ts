import { describe, expect, it, vi } from 'vitest'
import { MEDIA_OVERHEAD, mediaFrames, mediaWorkerSource, type MediaFrameLink, type MediaWorkerMessage, type MediaWorkerScopeLike } from './media-frames.js'

/** The records of a link's media (`media-frames.ts`): nothing of a frame is read, changed or repeated without the link's keys. */
const suite = 'test', one = new Uint8Array(32).fill(1), two = new Uint8Array(32).fill(2)
const ends = (rekeyFrames?: number): { a: MediaFrameLink; b: MediaFrameLink } => {
  const more = rekeyFrames === undefined ? {} : { rekeyFrames }
  return { a: mediaFrames({ suite, send: one, receive: two, ...more }), b: mediaFrames({ suite, send: two, receive: one, ...more }) }
}
const frame = (n: number, size = 64): Uint8Array => new Uint8Array(size).map((_, i) => (i * 7 + n) % 251)
const holds = (whole: Uint8Array, part: Uint8Array): boolean => Buffer.from(whole).includes(Buffer.from(part))

describe('sealed media frames', () => {
  it('carries frames that only the other end of the link opens', async () => {
    const { a, b } = ends(), seal = a.seal('audio'), plain = frame(1), sealed = (await seal(plain))!
    expect(sealed).toHaveLength(plain.length + MEDIA_OVERHEAD)
    for (let at = 0; at + 8 <= plain.length; at += 8) expect(holds(sealed, plain.subarray(at, at + 8))).toBe(false)
    const other = mediaFrames({ suite, send: two, receive: new Uint8Array(32).fill(3) })
    expect(await other.open('audio')(sealed)).toBeNull()
    // Nor its own direction, nor as another kind
    expect(await a.open('audio')(sealed)).toBeNull()
    expect(await b.open('video')(sealed)).toBeNull()
    expect(await b.open('audio')(sealed)).toEqual(plain)
    // The same frame again is other bytes
    expect(await seal(plain)).not.toEqual(sealed)
  })

  it('leaves of a video frame only what the RTP layer reads, and authenticates that', async () => {
    const { a, b } = ends(), seal = a.seal('video'), open = b.open('video')
    const key = frame(0), delta = frame(1)
    const sealedKey = (await seal(key))!, sealedDelta = (await seal(delta))!
    expect(sealedKey.subarray(0, 10)).toEqual(key.subarray(0, 10))
    expect(holds(sealedKey, key.subarray(10, 18))).toBe(false)
    expect(sealedDelta.subarray(0, 3)).toEqual(delta.subarray(0, 3))
    expect(holds(sealedDelta, delta.subarray(3, 11))).toBe(false)
    const changed = sealedKey.slice()
    changed[7]! ^= 1
    expect(await open(changed)).toBeNull()
    expect(await open(sealedKey)).toEqual(key)
    expect(await open(sealedDelta)).toEqual(delta)
  })

  it('takes frames in any order, but none twice, changed, unsealed or of another sender', async () => {
    const { a, b } = ends(), seal = a.seal('audio'), open = b.open('audio'), second = b.open('audio')
    const [f1, f2, f3] = [(await seal(frame(1)))!, (await seal(frame(2)))!, (await seal(frame(3)))!]
    // What nobody sealed comes first, and keeps the sender from nothing
    expect(await open(frame(9, 80))).toBeNull()
    expect(await open(frame(9))).toBeNull()
    expect(await open(new Uint8Array(3))).toBeNull()
    expect(await open(f2)).toEqual(frame(2))
    expect(await open(f1)).toEqual(frame(1))
    expect(await open(f1)).toBeNull()
    for (const at of [0, f3.length - 20, f3.length - 12, f3.length - 4, f3.length - 1]) {
      const changed = f3.slice()
      changed[at]! ^= 1
      expect(await open(changed)).toBeNull()
    }
    // One track's frames are not taken for another's
    expect(await second(f3)).toBeNull()
    expect(await open((await a.seal('audio')(frame(4)))!)).toBeNull()
    expect(await open(f3)).toEqual(frame(3))
  })

  it('goes on to new keys when told to and after so many frames, also where the first of them are lost', async () => {
    const { a, b } = ends(2), seal = a.seal('audio'), open = b.open('audio')
    const epoch = (sealed: Uint8Array): number => new DataView(sealed.buffer, sealed.byteOffset + sealed.length - 10).getUint32(0)
    a.rotate() // (Nothing was sealed yet)
    const first = (await seal(frame(1)))!, late = (await seal(frame(2)))!
    const own = (await seal(frame(3)))!
    expect([first, late, own].map(epoch)).toEqual([0, 0, 1])
    a.rotate()
    a.rotate()
    const told = (await seal(frame(4)))!
    expect(epoch(told)).toBe(2)
    for (let i = 0; i < 9; i++) await seal(frame(5))
    const far = (await seal(frame(6)))!
    expect(await open(first)).toEqual(frame(1))
    expect(await open(own)).toEqual(frame(3))
    // One of the key before still comes
    expect(await open(late)).toEqual(frame(2))
    expect(await open(far)).toEqual(frame(6))
    expect(await open(told)).toBeNull()
    vi.useFakeTimers({ now: Date.now(), toFake: ['Date'] })
    try {
      const before = (await seal(frame(7)))!
      a.rotate()
      expect(await open((await seal(frame(8)))!)).toEqual(frame(8))
      vi.advanceTimersByTime(6_000)
      expect(await open(before)).toBeNull()
    } finally { vi.useRealTimers() }
  })

  it('neither seals nor opens once it ended', async () => {
    const { a, b } = ends(), seal = a.seal('audio'), open = b.open('audio'), sealed = (await seal(frame(1)))!
    const under = seal(frame(2))
    a.end()
    b.end()
    expect(await under).toBeNull()
    expect(await seal(frame(3))).toBeNull()
    expect(await a.seal('video')(frame(3))).toBeNull()
    expect(await open(sealed)).toBeNull()
  })

  it('runs in the Worker that is made of its text', async () => {
    const said: unknown[] = []
    const scope: MediaWorkerScopeLike = { onrtctransform: null, onmessage: null, postMessage: message => { said.push(message) } }
    // eslint-disable-next-line @typescript-eslint/no-implied-eval -- This is what a Worker does with it.
    ;(new Function('self', mediaWorkerSource()) as (self: MediaWorkerScopeLike) => void)(scope)
    expect(said).toEqual(['ready'])
    const through = (link: number, direction: 'send' | 'receive', send: Uint8Array, receive: Uint8Array) => {
      const into = new TransformStream<{ data: ArrayBuffer }, { data: ArrayBuffer }>(), out = new TransformStream<{ data: ArrayBuffer }, { data: ArrayBuffer }>()
      scope.onrtctransform!({ transformer: { readable: into.readable, writable: out.writable, options: { suite, send, receive, link, direction, kind: 'audio' } } })
      const writer = into.writable.getWriter(), reader = out.readable.getReader()
      return {
        put: (bytes: Uint8Array) => { void writer.write({ data: bytes.slice().buffer }).catch(() => undefined) },
        next: async () => new Uint8Array((await reader.read()).value!.data),
      }
    }
    const sender = through(1, 'send', one, two), receiver = through(2, 'receive', two, one)
    sender.put(frame(1))
    const sealed = await sender.next()
    expect(holds(sealed, frame(1).subarray(0, 8))).toBe(false)
    receiver.put(frame(5)) // (Not sealed: nothing comes of it)
    receiver.put(sealed)
    expect(await receiver.next()).toEqual(frame(1))
    const tell = (data: MediaWorkerMessage): void => { scope.onmessage!({ data }) }
    tell({ link: 1, action: 'rotate' })
    sender.put(frame(2))
    receiver.put(await sender.next())
    expect(await receiver.next()).toEqual(frame(2))
    tell({ link: 1, action: 'end' })
    sender.put(frame(3))
    expect(await Promise.race([sender.next(), new Promise(resolve => { setTimeout(resolve, 50, 'nothing') })])).toBe('nothing')
  })
})
