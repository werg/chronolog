/** `work`: its fuel ran out. `trap`, `message`, `size`: what it did instead of keeping to the interface. */
export type StopReason = 'work' | 'trap' | 'message' | 'size'

/** The program did not answer, and on every device it doesn't. */
export class Stopped extends Error {
  constructor(readonly reason: StopReason, readonly detail: string) {
    super(`${reason}: ${detail}`)
    this.name = 'Stopped'
  }
}
