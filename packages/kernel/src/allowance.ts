/**
 * Units that somebody has free in each window of time: the writes of a guest (`GuestLimits`), or what a ledger does for an account before it takes a
 * fee. All windows of one length begin at the same moments, whoever spends, so anybody can name one beforehand: number `floor(at / windowMs)`.
 *
 * What is counted for one spender is one row of 16 bytes: the number of the window it last spent in, and how much, each as 8 bytes little-endian. No row:
 * nothing spent yet. rust/core/tree/src/allowance.rs has the same rules for programs, and vectors/allowance-v1.json holds the two to them.
 */
export interface Allowance {
  /** At most `MAX_WINDOW_MS`. */
  readonly windowMs: number
  /** Units free in each window. */
  readonly most: number
}

export interface Spent {
  /** What to keep now. The same object as before where nothing was spent. */
  readonly row: Uint8Array | null
  /** How many of the units were free. The others cost something, or are refused: that is for whoever asks. */
  readonly free: number
  /** How many are left after it, until `again`. */
  readonly left: number
  /** When the next window begins, in which `most` are free again. */
  readonly again: number
}

export const ALLOWANCE_BYTES = 16
/** 366 days. */
export const MAX_WINDOW_MS = 31_622_400_000
/** The last moment a date can name. */
const MAX_TIME_MS = 8_640_000_000_000_000

const within = (n: number, most: number, what: string): void => { if (!Number.isSafeInteger(n) || n < 0 || n > most) throw new Error(`ALLOWANCE_INVALID: ${what}`) }

/** Spend `units` at `atMs`, the time that counts for the entry in its domain. With no units it only says what is left. */
export function spend(row: Uint8Array | null, atMs: number, units: number, { windowMs, most }: Allowance): Spent {
  within(atMs, MAX_TIME_MS, 'the time')
  within(units, Number.MAX_SAFE_INTEGER, 'the units')
  within(most, Number.MAX_SAFE_INTEGER, 'how much is free')
  within(windowMs, MAX_WINDOW_MS, 'the window')
  if (windowMs === 0) throw new Error('ALLOWANCE_INVALID: the window')
  if (row !== null && row.length !== ALLOWANCE_BYTES) throw new Error('ALLOWANCE_INVALID: the row')
  const window = Math.floor(atMs / windowMs), held = row === null ? null : new DataView(row.buffer, row.byteOffset, ALLOWANCE_BYTES)
  const used = held !== null && held.getBigUint64(0, true) === BigInt(window) ? held.getBigUint64(8, true) : 0n
  const left = used >= BigInt(most) ? 0 : most - Number(used), free = Math.min(units, left), again = (window + 1) * windowMs
  if (free === 0) return { row, free, left, again }
  const next = new Uint8Array(ALLOWANCE_BYTES), out = new DataView(next.buffer)
  out.setBigUint64(0, BigInt(window), true)
  out.setBigUint64(8, used + BigInt(free), true)
  return { row: next, free, left: left - free, again }
}

/** Whether a row still says something at `atMs`, or can go. */
export const spentIn = (row: Uint8Array, atMs: number, windowMs: number): boolean => new DataView(row.buffer, row.byteOffset, ALLOWANCE_BYTES).getBigUint64(0, true) === BigInt(Math.floor(atMs / windowMs))
