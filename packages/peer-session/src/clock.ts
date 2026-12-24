/** The clock that voters and committees wait by. */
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
