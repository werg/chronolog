/** Names, commitments and digests (docs/HOMOMORPHIC.md §4.2, §5, §6, §11.2). None of them needs `he.wasm`. */
import { type Blake3Key, blake3Key, blake3Keyed, blake3Sync, type CborValue, compareBytes, concatBytes, encodeCanonicalCbor, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeValue, encode, HeFormatError } from './codec.js'
import { type HeEpoch, type JobInputs, KeyRequest, LabelRequest } from './records.js'

export const DAY_MS = 86_400_000

const keys = new Map<string, Blake3Key>()
/** `H(tag, x)` of §4.2, `x` being the parts one after the other. */
export function H(tag: string, ...x: readonly Uint8Array[]): Uint8Array {
  let key = keys.get(tag)
  if (key === undefined) keys.set(tag, key = blake3Key(blake3Sync(utf8(`chronolog/he/v1/${tag}`))))
  return blake3Keyed(key, concatBytes(...x))
}
/** `n` in `size` bytes, the lowest first. */
export function le(n: number | bigint, size: 1 | 2 | 4 | 8): Uint8Array {
  const out = new Uint8Array(size)
  let left = BigInt(n)
  for (let i = 0; i < size; i++, left >>= 8n) out[i] = Number(left & 0xffn)
  if (left !== 0n) throw new RangeError(`HE_NUMBER: ${n} does not fit in ${size} bytes`)
  return out
}

/** As the keys of rows have it (§12.3). */
export function u64be(n: bigint): Uint8Array { return le(n, 8).reverse() }
/** The key of a row `root`. */
export const rootKey = (domain: Uint8Array, day: bigint, windowMs: number, seat: number): Uint8Array => concatBytes(domain, u64be(day), le(windowMs, 4).reverse(), le(seat, 1))

/** The 32 bytes that stand for a domain of a log. */
export const domainId = (log: Uint8Array, name: string): Uint8Array => H('domain', log, utf8(name))
export const rosterDigest = (f: number, seats: HeEpoch['seats']): Uint8Array => H('roster', le(f, 1), ...seats.flatMap(seat => [seat.id, sha256Sync(seat.ek)]))
/** `heDomain` is the `domainId` of the `he` domain itself. */
export const epochId = (heDomain: Uint8Array, number: bigint, roster: Uint8Array): Uint8Array => H('eid', heDomain, le(number, 8), roster)
export const keyId = (request: KeyRequest): Uint8Array => H('kid', encode(KeyRequest, request))
export const labelId = (request: LabelRequest): Uint8Array => H('lid', encode(LabelRequest, request))
export const windowLabelId = (eid: Uint8Array, domain: Uint8Array, windowMs: number, day: bigint, window: number): Uint8Array =>
  H('lid-win', eid, domain, le(windowMs, 4), le(day, 8), le(window, 4))

export const seedCommit = (eid: Uint8Array, rank: number, seed: Uint8Array): Uint8Array => H('seed-commit', eid, le(rank, 2), seed)
/** What a check says: over the commitments of all subsets that the seat is in, by rank. */
export const seenDigest = (eid: Uint8Array, commits: readonly Uint8Array[]): Uint8Array => H('seen', eid, ...commits)
/** What the row of an open label has: over the seeds of all subsets for it, by rank. */
export const openedDigest = (seeds: readonly Uint8Array[]): Uint8Array => H('seeds', ...seeds)
/** `boxId`, from the bytes of an `LkemCt`. */
export const boxId = (kem: Uint8Array): Uint8Array => H('lk-ct', kem)
export const rowDigest = (row: Uint8Array): Uint8Array => H('row', row)
/** What binds a contribution to who makes it and for what (§9.2). */
export const contributionContext = (scope: Uint8Array, round: Uint8Array, contributor: Uint8Array): Uint8Array => H('ctx', scope, round, contributor)

/** Canonical CBOR of the steps of a row below its topic. */
export const pathBytes = (steps: readonly (string | number | bigint | Uint8Array)[]): Uint8Array => encodeCanonicalCbor(steps.map(step => typeof step === 'number' ? BigInt(step) : step))
/** `topic` is the topic's whole name, `row` the bytes of the row's value. */
export function jobRef(topic: string, path: Uint8Array, row: Uint8Array): Uint8Array {
  const name = utf8(topic)
  return H('job', le(name.length, 4), name, le(path.length, 4), path, rowDigest(row))
}

function steps(path: Uint8Array): readonly CborValue[] {
  const of = decodeValue(path)
  if (!Array.isArray(of)) throw new HeFormatError('a path is a list')
  return of as readonly CborValue[]
}
/** The step as a prefix takes it: the head says kind and length, so what two steps of one kind have in common comes behind it. */
const stepBegins = (step: CborValue | undefined, begins: Uint8Array | string): boolean =>
  typeof step === 'string' ? typeof begins === 'string' && step.startsWith(begins)
    : step instanceof Uint8Array && begins instanceof Uint8Array && step.length >= begins.length && equalBytes(step.subarray(0, begins.length), begins)
/** Whether a prefix takes `path` (§10.1): it has the same first steps and more, and the next one begins with `begins`. */
export function pathBelow({ prefix, begins }: { readonly prefix: Uint8Array; readonly begins?: Uint8Array | string | undefined }, path: Uint8Array): boolean {
  const first = steps(prefix), all = steps(path)
  return all.length > first.length && first.every((step, i) => equalBytes(encodeCanonicalCbor(step), encodeCanonicalCbor(all[i]!))) && (begins === undefined || stepBegins(all[first.length], begins))
}
/** The rows that a job's inputs name, in their order; null where there is none. `rows` are all rows of the job's topic by their paths. */
export function jobInputs(inputs: JobInputs, rows: readonly (readonly [path: Uint8Array, row: Uint8Array])[]): readonly (Uint8Array | null)[] {
  if ('list' in inputs) return inputs.list.map(path => rows.find(([at]) => equalBytes(at, path))?.[1] ?? null)
  return rows.filter(([path]) => pathBelow(inputs, path)).sort(([a], [b]) => compareBytes(a, b)).map(([, row]) => row)
}
