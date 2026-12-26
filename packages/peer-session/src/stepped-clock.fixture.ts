/**
 * A clock that a test sets: `clock.t += 100`. Timers that a session starts (`after`) fire as it passes them. Without them a session dates by this
 * clock and waits by the real one, so a test that counts turns gives up on a voter whose proposal is still waited for.
 */
export interface SteppedClock { t: number; readonly now: () => number; readonly after: (ms: number, run: () => void) => () => void }
export function steppedClock(start: number): SteppedClock {
  const timers = new Set<{ readonly at: number; readonly run: () => void }>()
  let t = start
  return {
    get t() { return t },
    set t(to) {
      t = to
      for (const timer of [...timers].filter(({ at }) => at <= to).sort((a, b) => a.at - b.at)) if (timers.delete(timer)) timer.run()
    },
    now: () => t,
    after: (ms, run) => { const timer = { at: t + ms, run }; timers.add(timer); return () => { timers.delete(timer) } },
  }
}
