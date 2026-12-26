// What the prototype adds to the tree package: records, marks, and the way out of a witness that a hidden proof starts from.
import { blake3 } from '@noble/hashes/blake3'
import { Tree } from '@chronolog/state-tree'

export type HashUse =
  | 'commitment'
  | 'lasting'
  | 'tag'
  | 'list-inner'
  | 'record'
  | 'vacant'
  | 'seat-self'
  | 'seat-seed'
  | 'seat-salt'
  | 'seat-cohort'
  | 'seat-device'
  | 'seat-empty'
  | 'seat-inner'

export interface AudienceRow {
  readonly cohorts: Readonly<Record<string, number>>
  readonly bits: Readonly<Record<string, number>>
}

export interface ListWay {
  readonly root: Uint8Array
  readonly depth: number
  readonly beside: readonly Uint8Array[]
}

export interface SeatRecordInput {
  readonly slot: Uint8Array
  readonly cohorts?: bigint
  readonly timed?: bigint
  readonly until?: number
  readonly since?: number
  readonly member?: number
}

export interface SeatStatementInput {
  readonly depth: number
  readonly root: Uint8Array
  readonly mark: Uint8Array
  readonly scope: Uint8Array
  readonly cohorts: bigint
  readonly at: number
  readonly before: number
  readonly member?: number
  readonly use: Uint8Array
  readonly stays?: boolean
}

export interface SeatSecretInput {
  readonly secret: Uint8Array
  readonly unnamed: Uint8Array
  readonly seat: number
  readonly beside: readonly Uint8Array[]
  readonly shown: Uint8Array
  readonly other: Uint8Array
}

export const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex')
const text = new TextEncoder()
const keyFor = (use: HashUse): Uint8Array => blake3(text.encode(`chronolog/state-tree/v1/${use}`))
const USES: readonly HashUse[] = [
  'commitment', 'lasting', 'tag', 'list-inner', 'record', 'vacant',
  'seat-self', 'seat-seed', 'seat-salt', 'seat-cohort', 'seat-device', 'seat-empty', 'seat-inner',
]
const keys = Object.fromEntries(USES.map(u => [u, keyFor(u)])) as Record<HashUse, Uint8Array>

/** One step: up to 64 bytes under the key of their use. */
export const hash = (use: HashUse, ...parts: Uint8Array[]): Uint8Array =>
  blake3(Buffer.concat(parts.map(p => Buffer.from(p))), { key: keys[use] })

export const lasting = (secret: Uint8Array): Uint8Array => hash('lasting', secret)
/** Of the secret that changes when a device is removed and the one that stays. */
export const commitment = (secret: Uint8Array, stays: Uint8Array): Uint8Array => hash('commitment', secret, lasting(stays))
export const markOf = (secret: Uint8Array, scope: Uint8Array): Uint8Array => hash('tag', secret, scope)
export const vacant = (before: Uint8Array, factId: Uint8Array): Uint8Array => hash('vacant', before, factId)
/** One hash for a value, however it is written down: the root of its tree. */
export const digestOf = (value: unknown): Uint8Array => {
  const t = Tree.of(value)
  try { return t.root } finally { t.release() }
}
export const minute = (ms: number): number => Math.floor(ms / 60000)
export const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
export const u64 = (n: number | bigint): Buffer => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }

export const seatRecord = ({ slot, cohorts = 0n, timed = 0n, until = 0, since = 0, member = 0 }: SeatRecordInput): Uint8Array =>
  new Uint8Array(Buffer.concat([slot, u64(cohorts), u64(timed), u32(until), u32(since), u32(member), u32(0)]))

/** The cohorts of an audience that count now, by number. A map's keys are texts in the tree, so a cohort stands there as `"7"`. */
export const numbersOf = (row: AudienceRow, now: number): number[] =>
  Object.entries(row.cohorts).filter(([, until]) => until >= now).map(([number]) => Number(number))

/** Their bits for proofs without a name. A cohort that has none yet has not been asked for that way. */
export const maskOf = (row: AudienceRow, now: number): bigint =>
  numbersOf(row, now)
    .filter(number => Object.hasOwn(row.bits, String(number)))
    .reduce((m, number) => m | (1n << BigInt(row.bits[String(number)]!)), 0n)

/** The bare root of the list `seats`, its depth, and the digests beside the way to one item, read from the tree's own witness of a public state. */
export function listWay(witness: Uint8Array, number: number): ListWay {
  const b = Buffer.from(witness)
  let at = 0
  const take = (n: number): Buffer => b.subarray(at, at += n)
  function fail(): never { throw new Error('WAY: this witness is not one for a seat') }
  if (take(1)[0] !== 0 || take(1)[0] !== 3) fail()
  take(8)
  let found: ListWay | undefined
  let count = 0
  const part = (): Uint8Array => {
    const kind = take(1)[0]
    return kind === 0 ? take(32) : kind === 7 ? new Uint8Array(32) : fail()
  }
  const list = (level: number): { readonly digest: Uint8Array; readonly beside: Uint8Array[] } => {
    if (level === 0) {
      if (take(1)[0] !== 2) fail()
      const record = take(64)
      return { digest: hash('record', record), beside: [] }
    }
    if (take(1)[0] !== 9) fail()
    if (Math.floor(number / 2 ** (level - 1)) % 2 === 1) {
      const beside = part(), below = list(level - 1)
      return { digest: hash('list-inner', beside, below.digest), beside: [...below.beside, beside] }
    }
    const below = list(level - 1)
    // the right part is left out where the list ends before it
    const beside = (Math.floor(number / 2 ** level) * 2 + 1) * 2 ** (level - 1) >= count ? empty(level - 1) : part()
    return { digest: hash('list-inner', below.digest, beside), beside: [...below.beside, beside] }
  }
  const map = (): void => {
    const kind = take(1)[0]
    if (kind === 8) {
      take(32)
      if (take(1)[0] !== 4) fail()
      count = Number(take(8).readBigUInt64LE())
      const depth = count < 2 ? 0 : 32 - Math.clz32(count - 1)
      const { digest, beside } = list(depth)
      found = { root: digest, depth, beside }
    } else if (kind === 9) {
      const opened = b[at] === 8 || b[at] === 9
      if (opened) { map(); part() } else { part(); map() }
    } else fail()
  }
  map()
  if (at !== b.length || !found) fail()
  return found
}

const empties: Uint8Array[] = [new Uint8Array(32)]
function empty(level: number): Uint8Array {
  while (empties.length <= level) {
    const last = empties.at(-1)!
    empties.push(hash('list-inner', last, last))
  }
  return empties[level]!
}

/** For `before` and `member`: any time will do. */
export const NOT_ASKED = 0xffffffff

/** The statement's bytes (src/ffi.rs) that a checker makes itself, for "a seat in one of these cohorts". `stays`: with a mark from the secret that never changes. */
export function seatStatement({ depth, root, mark, scope, cohorts, at, before, member = NOT_ASKED, use, stays = false }: SeatStatementInput): Uint8Array {
  return new Uint8Array(Buffer.concat([
    Buffer.from([stays ? 3 : 0, depth, 0]),
    Buffer.from(root),
    Buffer.from(mark),
    Buffer.from(scope),
    u64(cohorts),
    u32(at),
    u32(before),
    u32(member),
    Buffer.alloc(12),
    u32(0),
    u32(0),
    Buffer.from(use),
  ]))
}

/** `secret`: the one that the mark comes from; `other`: `lasting` of the one that stays, or for a mark from that one the secret that changes. */
export const seatSecret = ({ secret, unnamed, seat, beside, shown, other }: SeatSecretInput): Uint8Array =>
  new Uint8Array(Buffer.concat([secret, unnamed, u64(seat), ...beside, shown, other]))
