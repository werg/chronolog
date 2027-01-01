/** The vectors of the independent reference (rust/he/ref), and a seat of their committee. */
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { readFileSync } from 'node:fs'
import { expect } from 'vitest'
import type { SecretStore } from './keyholder.js'
import { HeEpoch } from './records.js'
import { decode, encode } from './codec.js'

/** Bytes: hex, or beyond 4,096 of them their length and hash. */
export type Long = string | { readonly len: number; readonly sha256: string; readonly head: string }
interface Ct { readonly bytes: Long; readonly ctid: string }
interface KeyVectors {
  readonly request: string; readonly kid: string; readonly part_digests: readonly string[]; readonly parts: readonly Long[]; readonly public_key: Long; readonly pkid: string
}
interface JobVectors {
  readonly topic: string; readonly path: string; readonly job: string; readonly job_ref: string; readonly header: string; readonly header_digest: string
  readonly outputs: readonly Ct[]; readonly share_digests: readonly string[]; readonly values: readonly (readonly number[])[]
  readonly he_header: string; readonly he_share: string; readonly he_share_content: string; readonly he_result: string
}
export interface Vectors {
  readonly hash: { readonly cases: readonly { readonly tag: string; readonly x: string; readonly h: string }[] }
  readonly committee: readonly { readonly n: number; readonly f: number; readonly subsets: readonly (readonly number[])[]; readonly dealers: readonly number[]; readonly ranks_of: readonly (readonly number[])[]; readonly dealers_without_seat_0: readonly number[] }[]
  readonly ceremony: {
    readonly log: string; readonly domains: readonly (readonly [string, string, string])[]; readonly epoch: number; readonly f: number; readonly eid: string; readonly roster_digest: string
    readonly seats: readonly { readonly id: string; readonly ek: string; readonly dk_seed: string }[]
    readonly seeds: readonly string[]; readonly commits: readonly string[]; readonly seen: readonly string[]
    readonly key_request: string; readonly kid: string; readonly label_request: string; readonly lid: string
  }
  readonly box: { readonly cases: readonly { readonly eid: string; readonly from: number; readonly to: number; readonly ek: string; readonly dk_seed: string; readonly coins: string; readonly seeds: readonly string[]; readonly box: string; readonly refused: string }[] }
  readonly windows: {
    readonly domain: string; readonly day: number; readonly window_ms: number; readonly window: number; readonly time_ms: number; readonly lids: readonly string[]; readonly parts: readonly (readonly string[])[]
    readonly roots: readonly string[]; readonly proofs: readonly (readonly { readonly seat: number; readonly path: readonly string[] }[])[]
    readonly public_key: string; readonly pkid: string; readonly opened: string; readonly window_seeds: readonly (readonly string[])[]
  }
  readonly lkem: readonly { readonly lid: string; readonly sigmas: readonly string[]; readonly ct: string; readonly k: string; readonly box_id: string; readonly not_open: readonly string[]; readonly request: string; readonly part_digests: readonly string[]; readonly pkid: string; readonly b: string }[]
  readonly reseal: { readonly old_lid: string; readonly new_lid: string; readonly new_b: string; readonly new_sigmas: readonly string[]; readonly items: readonly { readonly rank: number; readonly seed_a: string; readonly payload: string; readonly digest: string; readonly opens_to: string }[] }
  readonly b12_n4: KeyVectors
  readonly b13_n4: KeyVectors & { readonly rkg1_digests: readonly string[]; readonly rkg1_sum_digest: string; readonly rkg2_digests: readonly string[]; readonly relin_key_digest: string }
  readonly seal: { readonly input: Long; readonly stdout: string; readonly ct: { readonly bytes: Long } }
  readonly single: { readonly items: readonly { readonly set: 'B12' | 'B13'; readonly t: string; readonly seed: string; readonly secret_key: string; readonly public_key: Long; readonly enc_seed: string; readonly query: readonly (readonly [number, number])[]; readonly ct: Ct; readonly items: readonly number[]; readonly answer: Ct; readonly values: readonly number[]; readonly noise: string }[] }
  readonly job: JobVectors & { readonly key: KeyVectors; readonly inputs: readonly { readonly m: readonly (readonly [number, number])[]; readonly seed: string; readonly ok: boolean; readonly pred: string; readonly row: string }[]
    readonly paths: readonly string[]; readonly prefixes: readonly { readonly inputs: string; readonly takes: readonly string[] }[] }
  readonly content: readonly { readonly len: number; readonly fill: 'zero' | 'i mod 251'; readonly name: string }[]
  readonly records: { readonly good: Readonly<Record<string, string>>; readonly refused: readonly { readonly record: string; readonly why: string; readonly bytes: string }[] }
}
export const vectors = JSON.parse(readFileSync(new URL('../../../rust/he/ref/vectors.json', import.meta.url), 'utf8')) as Vectors
export const un = hexToBytes
export const hx = bytesToHex
export function expectBytes(bytes: Uint8Array, want: Long): void {
  if (typeof want === 'string') expect(hx(bytes)).toBe(want)
  else expect({ len: bytes.length, sha256: hx(sha256Sync(bytes)), head: hx(bytes.subarray(0, want.head.length / 2)) }).toEqual(want)
}
/** A digest list's entry for each item of a message. */
export const digestsOf = (items: readonly (readonly [number, Uint8Array])[], all: readonly string[]): void => { expect(items.map(([, digest]) => hx(digest))).toEqual(items.map(([rank]) => all[rank])) }

export class MemoryStore implements SecretStore {
  readonly kept = new Map<string, Uint8Array>()
  get(name: string): Uint8Array | undefined { return this.kept.get(name) }
  set(name: string, value: Uint8Array): void { this.kept.set(name, value.slice()) }
  delete(name: string): void { this.kept.delete(name) }
  names(): Iterable<string> { return this.kept.keys() }
}
const { ceremony } = vectors
/** The epoch of the vectors, as a record. */
export const vectorEpoch: HeEpoch = decode(HeEpoch, encode(HeEpoch, {
  number: BigInt(ceremony.epoch), eid: un(ceremony.eid), f: ceremony.f, seats: ceremony.seats.map(({ id, ek }) => ({ id: un(id), ek: un(ek) })),
  startDay: BigInt(vectors.windows.day), days: 30, tailDays: 7, beginsMs: 0n, turnMs: 600_000,
}))
/** The store of a seat that has the vectors' seeds of its subsets. */
export function vectorStore(ranks: readonly number[]): MemoryStore {
  const store = new MemoryStore()
  for (const rank of ranks) store.set(`he/${ceremony.eid}/seed/${rank}`, un(ceremony.seeds[rank]!))
  return store
}
