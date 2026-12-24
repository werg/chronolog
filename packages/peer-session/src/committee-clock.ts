/** What voters measure time by. Beside the agreements, since every session has a clock and few agree on anything. */
export interface CommitteeClock {
  now(): number
  /** Call `run` once in `ms`; the answer cancels it. */
  after(ms: number, run: () => void): () => void
}
export const systemClock: CommitteeClock = {
  now: () => Date.now(),
  after: (ms, run) => {
    const timer = setTimeout(run, ms)
    ;(timer as { unref?: () => void }).unref?.()
    return () => clearTimeout(timer)
  },
}
