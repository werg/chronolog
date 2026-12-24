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

/** How much whoever has not joined may write in a domain (`domain_guest_limits`). */
export interface GuestLimits {
  /** How long a window is, by the date that counts for an entry in the domain. */
  readonly windowMs: number
  /** Entries of one key in a window. */
  readonly perKey: number
  /** Entries of one signed-in account, over all its keys. */
  readonly perAccount: number
  /** Entries of all guests of the domain together. */
  readonly perDomain: number
  /** The largest entry: the bytes of its parts, encoded. */
  readonly maxEntryBytes: number
  /** Entries of a key that is new, if that is less than `perKey`: somebody banned who comes back under a fresh key begins here. */
  readonly perNewKey: number
  /** How long a key is new, from its first entry on, and again after it wrote nothing for twice as long. 0: none is ever new. */
  readonly newKeyMs: number
}

/** What a domain has counted of its guests: an allowance for each key and account and for all together, a key's followed by the two times that say whether it is new. */
export interface GuestRows extends Iterable<readonly [string, Uint8Array]> { get(who: string): Uint8Array | undefined }

const ALL = 'all'
const timesOf = (row: Uint8Array | undefined): { readonly since: number; readonly last: number } | null => {
  if (row === undefined || row.length === ALLOWANCE_BYTES) return null
  const view = new DataView(row.buffer, row.byteOffset, row.length)
  return { since: Number(view.getBigUint64(16, true)), last: Number(view.getBigUint64(24, true)) }
}

/** What a guest's entry spends: the rows it changes (null: it goes), or why it is refused and, if waiting helps, from when it isn't any more. */
export type GuestSpent = { readonly rows: ReadonlyMap<string, Uint8Array | null> } | { readonly refused: 'too_large' } | { readonly refused: 'limit'; readonly again: number }

/**
 * Count one entry of `bytes` bytes by `key`, signed in as `account` or as nobody, before anything of it runs. It counts for the work it makes, whatever comes
 * of it, and one that is refused here counts for nothing.
 */
export function spendGuest(held: GuestRows, atMs: number, { key, account, bytes }: { readonly key: string; readonly account: string | null; readonly bytes: number }, limits: GuestLimits): GuestSpent {
  if (bytes > limits.maxEntryBytes) return { refused: 'too_large' }
  const { windowMs, newKeyMs } = limits, { left, again } = guestLeft(held, atMs, { key, account }, limits)
  if (left === 0) return { refused: 'limit', again }
  const rows = new Map<string, Uint8Array | null>(), all = held.get(ALL)
  // All windows begin together, so with the first entry of a new one the rows of those before it say nothing more, but for the times of keys
  if (all !== undefined && !spentIn(all, atMs, windowMs)) for (const [who, row] of held) {
    const times = timesOf(row)
    if (!spentIn(row, atMs, windowMs) && (times === null || atMs - times.last > 2 * newKeyMs)) rows.set(who, null)
  }
  for (const who of [ALL, `key:${key}`, ...account === null ? [] : [`account:${account}`]]) {
    const row = held.get(who), counted = spend(row?.subarray(0, ALLOWANCE_BYTES) ?? null, atMs, 1, { windowMs, most: Number.MAX_SAFE_INTEGER }).row!
    if (newKeyMs === 0 || !who.startsWith('key:')) { rows.set(who, counted); continue }
    const next = new Uint8Array(2 * ALLOWANCE_BYTES), out = new DataView(next.buffer)
    next.set(counted)
    out.setBigUint64(16, BigInt(newSince(row, atMs, newKeyMs)), true)
    out.setBigUint64(24, BigInt(atMs), true)
    rows.set(who, next)
  }
  return { rows }
}

/** Since when a key writes without a long pause: from now on, for one that did not or paused. */
const newSince = (row: Uint8Array | undefined, atMs: number, newKeyMs: number): number => {
  const times = timesOf(row)
  return times === null || atMs - times.last > 2 * newKeyMs ? atMs : times.since
}

/** How many entries a guest can still write in the window of `atMs`, and when the next one begins. */
export function guestLeft(held: Pick<GuestRows, 'get'>, atMs: number, { key, account }: { readonly key: string; readonly account: string | null }, limits: GuestLimits): Pick<Spent, 'left' | 'again'> {
  const { windowMs, perKey, perNewKey, newKeyMs } = limits, own = held.get(`key:${key}`)
  const fresh = newKeyMs > 0 && atMs - newSince(own, atMs, newKeyMs) < newKeyMs
  const spent = [
    [held.get(ALL), limits.perDomain] as const,
    [own, fresh ? Math.min(perKey, perNewKey) : perKey] as const,
    ...account === null ? [] : [[held.get(`account:${account}`), limits.perAccount] as const],
  ].map(([row, most]) => spend(row?.subarray(0, ALLOWANCE_BYTES) ?? null, atMs, 0, { windowMs, most }))
  return { left: Math.min(...spent.map(s => s.left)), again: spent[0]!.again }
}
