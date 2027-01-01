/**
 * When a slot of a standing task is due, whose turn it is and whether it may act: the same rules as in
 * `rust/private/standing`, where they are proved. `standing.vectors.txt` holds the two together. Times are whole
 * milliseconds, and `null` is none.
 */

const whole = (...numbers: readonly number[]): void => {
  if (!numbers.every(n => Number.isSafeInteger(n) && n >= 0)) throw new RangeError('times and numbers are whole and not negative')
}
/** How often `b` goes into `a`, as whole numbers. */
const times = (a: number, b: number): number => (a - a % b) / b

/** When slot `n` of a task that runs again and again is due; null where the task has ended by then. */
export function due(when: { readonly first: number; readonly every: number }, untilMs: number, n: number): number | null {
  whole(when.first, when.every, untilMs, n)
  if (when.every === 0 || when.first > untilMs || n > times(untilMs - when.first, when.every)) return null
  return when.first + n * when.every
}

/** The slots so far of a task that runs when a row has changed: how many, the time of the last one, and how many lie in its period. */
export interface Slots { readonly next: number; readonly lastMs: number; readonly here: number }
/** Before the first change of a task that began at `beganMs`. */
export const noSlots = (beganMs: number): Slots => ({ next: 0, lastMs: beganMs, here: 0 })
/**
 * The row has another value in the state that was finished at `atMs`: slot `slots.next` is due then. Null where the
 * change makes none: its period has as many as it may have, the task has ended, or the state is no later than the last one.
 */
export function changed(when: { readonly atMost: number; readonly per: number }, untilMs: number, slots: Slots, atMs: number): Slots | null {
  whole(when.atMost, when.per, untilMs, slots.next, slots.lastMs, slots.here, atMs)
  if (when.per === 0 || atMs > untilMs || atMs <= slots.lastMs) return null
  const here = times(atMs, when.per) > times(slots.lastMs, when.per) ? 0 : slots.here
  return here >= when.atMost ? null : { next: slots.next + 1, lastMs: atMs, here: here + 1 }
}

/** Whose turn a slot is: seat 0 is the executor, those after it its standbys. The last one keeps it. Null before it is due. */
export function turn(dueMs: number, graceMs: number, seats: number, nowMs: number): number | null {
  whole(dueMs, graceMs, seats, nowMs)
  return seats === 0 || graceMs === 0 || nowMs < dueMs ? null : Math.min(times(nowMs - dueMs, graceMs), seats - 1)
}

/** Whether a slot may act now: from when it is due, and before `lateMs` have passed. `acted`: there is a row for this task and slot. */
export function mayAct(dueMs: number, lateMs: number, nowMs: number, acted: boolean): boolean {
  whole(dueMs, lateMs, nowMs)
  return !acted && nowMs >= dueMs && nowMs - dueMs < lateMs
}
