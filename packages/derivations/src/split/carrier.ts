/**
 * What carries frames between seats. A seat needs of it only that a frame comes some time: everything in it is sealed, what is lost is asked for again, and what comes twice or from somebody
 * else is found out by the seat. So the links themselves are the caller's.
 *
 *   const ways = new SeatWays(place)
 *   ways.connect(1, linkWay(link.notes))            // a link over a byte stream
 *   ways.connect(2, streamWay(session.open('app:split')))
 *
 * A seat that can't be reached directly is reached through another one.
 */
import { readHead } from './frame.js'

export interface SplitCarrier {
  /** Sends a frame to the seat at a place, or loses it. Never throws. */
  send(to: number, frame: Uint8Array): void
  /** Every frame that comes for this seat, until the function that it gives back is called. */
  receive(take: (frame: Uint8Array) => void): () => void
}

/** A direct way to one seat. */
export interface SeatWay {
  send(frame: Uint8Array): void | Promise<void>
  /** Ends when the way is gone. */
  frames(signal: AbortSignal): AsyncIterable<Uint8Array>
}

/** A lane of a link, as `notes` of a `StreamLink` from `@chronolog/peer-session/link-stream`. */
export const linkWay = (lane: { send(frame: Uint8Array): Promise<void>; frames(signal?: AbortSignal): AsyncIterable<Uint8Array> }): SeatWay => ({
  send: frame => lane.send(frame),
  frames: signal => lane.frames(signal),
})
/** A data stream between two devices of a log (`app:*`). Text in it is nobody's frame. */
export const streamWay = (stream: { send(data: Uint8Array): void; messages(signal?: AbortSignal): AsyncIterable<Uint8Array | string> }): SeatWay => ({
  send: frame => { stream.send(frame) },
  async *frames(signal) { for await (const message of stream.messages(signal)) if (typeof message !== 'string') yield message },
})

/** The direct ways of one seat. What is for a seat without one goes through another, and this one passes on what others send so. */
export class SeatWays implements SplitCarrier {
  readonly #ways = new Map<number, { readonly way: SeatWay; readonly stop: AbortController }>()
  readonly #takers = new Set<(frame: Uint8Array) => void>()
  #turn = 0

  constructor(readonly place: number) {}

  /** From now on `way` leads to the seat at `to`, in place of any earlier one. */
  connect(to: number, way: SeatWay): void {
    this.#ways.get(to)?.stop.abort()
    const stop = new AbortController(), entry = { way, stop }
    this.#ways.set(to, entry)
    void this.#listen(to, way, stop.signal).catch(() => undefined).then(() => { if (this.#ways.get(to) === entry) this.#ways.delete(to) })
  }

  send(to: number, frame: Uint8Array): void {
    const direct = this.#ways.get(to)
    if (direct !== undefined) { hand(direct.way, frame); return }
    // Another one each time: one that doesn't pass it on, or has no way there itself, costs a wait and no more
    const others = [...this.#ways.values()]
    if (others.length > 0) hand(others[this.#turn++ % others.length]!.way, frame)
  }
  receive(take: (frame: Uint8Array) => void): () => void {
    this.#takers.add(take)
    return () => { this.#takers.delete(take) }
  }
  close(): void {
    for (const { stop } of this.#ways.values()) stop.abort()
    this.#ways.clear()
    this.#takers.clear()
  }

  async #listen(from: number, way: SeatWay, signal: AbortSignal): Promise<void> {
    for await (const frame of way.frames(signal)) {
      if (signal.aborted) return
      const head = readHead(frame)
      if (head === null) continue
      if (head.to === this.place) for (const take of this.#takers) take(frame)
      else {
        // One seat between two and no more, so nothing goes in circles
        const on = this.#ways.get(head.to)
        if (on !== undefined && head.from === from) hand(on.way, frame)
      }
    }
  }
}

/** A way that fails loses the frame. That it is gone shows where it is read. */
function hand(way: SeatWay, frame: Uint8Array): void {
  void (async () => { await way.send(frame) })().catch(() => undefined)
}
