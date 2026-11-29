/**
 * Fact packs: the envelopes of folded, settled encrypted ops, moved out of one store key per
 * envelope into immutable CAS nodes of up to `FACT_PACK_OPS` ops (`chronolog-fact-pack/v1`), plus
 * one compact index record (`fact-packs`) naming the packs and, per envelope, its digest, op id,
 * order fields, key group, epoch, operation id and place in a pack.
 *
 * A warm open reads the index record (one value) and lists only the log's unpacked keys; pack
 * nodes are read when a packed envelope is needed (a replay below the fold, an export, serving a
 * peer). The index holds no per-op objects: lookups binary-search its sorted records.
 */
import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { check } from '@chronolog/authority'

/** Store key (below `v2/<logId>/`) of the fact-pack index. */
export const FACT_PACKS_KEY = 'fact-packs'
/** Ops per pack node. */
export const FACT_PACK_OPS = 256
export const FACT_PACK_TAG = 'chronolog-fact-pack/v1'

/** opId 32 | digest 32 | authorTimestampMs u64 | author idx u16 | group idx u16 | epoch u32 | pack u32 | slot u16. */
const REC = 86

/** One packed envelope, as given to `PackedFacts.with`. */
export interface PackedEnvelope {
  readonly opId: string
  readonly digest: string
  readonly authorTimestampMs: bigint
  readonly author: Uint8Array
  readonly group: string
  readonly epoch: number
  readonly operationId: string
  readonly raw: Uint8Array
}

function compareBytes(a: Uint8Array, aAt: number, b: Uint8Array, bAt: number, n: number): number {
  for (let i = 0; i < n; i++) {
    const d = a[aAt + i]! - b[bAt + i]!
    if (d !== 0) return d
  }
  return 0
}

/** Encode one pack node: [tag, [[digest, raw], ...]]. */
export function encodeFactPack(envelopes: readonly PackedEnvelope[]): Uint8Array {
  return encodeCanonicalCbor([FACT_PACK_TAG, envelopes.map(e => [hexToBytes(e.digest), e.raw])])
}

/** Decode a pack node into digest -> raw envelope bytes. */
export function decodeFactPack(bytes: Uint8Array): Map<string, Uint8Array> {
  const value = decodeCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: Math.max(DEFAULT_DECODE_LIMITS.maxBytes ?? 0, bytes.byteLength) })
  check(Array.isArray(value) && value.length === 2 && value[0] === FACT_PACK_TAG && Array.isArray(value[1]), 'FACT_PACK_INVALID')
  const out = new Map<string, Uint8Array>()
  for (const item of value[1] as unknown[]) {
    check(Array.isArray(item) && item.length === 2 && item[0] instanceof Uint8Array && item[0].length === 32 && item[1] instanceof Uint8Array, 'FACT_PACK_INVALID')
    out.set(bytesToHex(item[0]), item[1])
  }
  return out
}

/** The fact-pack index: immutable; `with` returns a new index holding more packs. */
export class PackedFacts {
  readonly #records: Uint8Array
  readonly #view: DataView
  readonly #authors: Uint8Array
  readonly #operationIds: Uint8Array
  readonly #operationIdEnds: Uint32Array
  #byDigest: Uint32Array | null = null
  #sortedDigests: string[] | null = null
  #ownByOperationId: Map<string, string> | null = null

  constructor(
    readonly packs: readonly string[],
    readonly groups: readonly string[],
    authors: Uint8Array,
    records: Uint8Array,
    operationIds: Uint8Array,
    operationIdEnds: Uint32Array,
  ) {
    this.#authors = authors
    this.#records = records
    this.#view = new DataView(records.buffer, records.byteOffset, records.byteLength)
    this.#operationIds = operationIds
    this.#operationIdEnds = operationIdEnds
  }

  static empty(): PackedFacts { return new PackedFacts([], [], new Uint8Array(0), new Uint8Array(0), new Uint8Array(0), new Uint32Array(0)) }

  /** Envelopes held (records). */
  get size(): number { return this.#records.length / REC }

  opIdAt(i: number): string { return bytesToHex(this.#records.subarray(i * REC, i * REC + 32)) }
  digestAt(i: number): string { return bytesToHex(this.#records.subarray(i * REC + 32, i * REC + 64)) }
  timestampAt(i: number): bigint { return this.#view.getBigUint64(i * REC + 64, false) }
  authorAt(i: number): Uint8Array { const a = this.#view.getUint16(i * REC + 72, false); return this.#authors.subarray(a * 32, a * 32 + 32) }
  groupAt(i: number): string { return this.groups[this.#view.getUint16(i * REC + 74, false)]! }
  epochAt(i: number): number { return this.#view.getUint32(i * REC + 76, false) }
  packAt(i: number): string { return this.packs[this.#view.getUint32(i * REC + 80, false)]! }
  operationIdAt(i: number): string {
    const start = i === 0 ? 0 : this.#operationIdEnds[i - 1]!
    return new TextDecoder().decode(this.#operationIds.subarray(start, this.#operationIdEnds[i]))
  }

  /** Record indices of `opId` (several when the op was rewrapped), or an empty range. */
  recordsOf(opId: string): readonly number[] {
    if (!/^[0-9a-f]{64}$/u.test(opId) || this.size === 0) return []
    const key = hexToBytes(opId)
    let lo = 0, hi = this.size
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (compareBytes(this.#records, mid * REC, key, 0, 32) < 0) lo = mid + 1
      else hi = mid
    }
    const out: number[] = []
    for (let i = lo; i < this.size && compareBytes(this.#records, i * REC, key, 0, 32) === 0; i++) out.push(i)
    return out
  }

  holdsOp(opId: string): boolean { return this.recordsOf(opId).length > 0 }

  #digestIndex(): Uint32Array {
    if (this.#byDigest === null) {
      const idx = Array.from({ length: this.size }, (_, i) => i)
      idx.sort((a, b) => compareBytes(this.#records, a * REC + 32, this.#records, b * REC + 32, 32))
      this.#byDigest = Uint32Array.from(idx)
    }
    return this.#byDigest
  }

  /** Record index of envelope `digest`, or -1. */
  recordOfDigest(digest: string): number {
    if (!/^[0-9a-f]{64}$/u.test(digest) || this.size === 0) return -1
    const key = hexToBytes(digest)
    const idx = this.#digestIndex()
    let lo = 0, hi = idx.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (compareBytes(this.#records, idx[mid]! * REC + 32, key, 0, 32) < 0) lo = mid + 1
      else hi = mid
    }
    return lo < idx.length && compareBytes(this.#records, idx[lo]! * REC + 32, key, 0, 32) === 0 ? idx[lo]! : -1
  }

  holdsDigest(digest: string): boolean { return this.recordOfDigest(digest) >= 0 }

  /** Every packed envelope digest, sorted (the reconciliation base of the private scope). */
  sortedDigests(): readonly string[] {
    return this.#sortedDigests ??= Array.from(this.#digestIndex(), i => this.digestAt(i))
  }

  /** Op id of an op `self` authored with `operationId` (built on first use). */
  ownOpId(self: string, operationId: string): string | undefined {
    if (this.#ownByOperationId === null) {
      const own = new Map<string, string>()
      const me = hexToBytes(self)
      for (let i = 0; i < this.size; i++) {
        if (compareBytes(this.authorAt(i), 0, me, 0, 32) === 0) own.set(this.operationIdAt(i), this.opIdAt(i))
      }
      this.#ownByOperationId = own
    }
    return this.#ownByOperationId.get(operationId)
  }

  /** A new index holding these packs too (`added[k]` is the content of pack `hashes[k]`). */
  with(hashes: readonly string[], added: readonly (readonly PackedEnvelope[])[]): PackedFacts {
    const groups = [...this.groups]
    const groupIdx = new Map(groups.map((g, i) => [g, i]))
    const authorIdx = new Map<string, number>()
    const authorList: Uint8Array[] = []
    for (let a = 0; a < this.#authors.length / 32; a++) { const au = this.#authors.subarray(a * 32, a * 32 + 32); authorIdx.set(bytesToHex(au), a); authorList.push(au) }
    const fresh: { readonly rec: Uint8Array; readonly operationId: Uint8Array }[] = []
    const enc = new TextEncoder()
    added.forEach((pack, k) => {
      const packNo = this.packs.length + k
      pack.forEach((e, slot) => {
        let g = groupIdx.get(e.group)
        if (g === undefined) { g = groups.length; groups.push(e.group); groupIdx.set(e.group, g) }
        const authorHex = bytesToHex(e.author)
        let a = authorIdx.get(authorHex)
        if (a === undefined) { a = authorList.length; authorList.push(e.author); authorIdx.set(authorHex, a) }
        check(g < 0x10000 && a < 0x10000 && slot < 0x10000, 'FACT_PACK_INDEX_FULL')
        const rec = new Uint8Array(REC)
        const view = new DataView(rec.buffer)
        rec.set(hexToBytes(e.opId), 0)
        rec.set(hexToBytes(e.digest), 32)
        view.setBigUint64(64, e.authorTimestampMs, false)
        view.setUint16(72, a, false)
        view.setUint16(74, g, false)
        view.setUint32(76, e.epoch, false)
        view.setUint32(80, packNo, false)
        view.setUint16(84, slot, false)
        fresh.push({ rec, operationId: enc.encode(e.operationId) })
      })
    })
    const all: { readonly rec: Uint8Array; readonly operationId: Uint8Array }[] = []
    for (let i = 0; i < this.size; i++) {
      const start = i === 0 ? 0 : this.#operationIdEnds[i - 1]!
      all.push({ rec: this.#records.subarray(i * REC, i * REC + REC), operationId: this.#operationIds.subarray(start, this.#operationIdEnds[i]) })
    }
    all.push(...fresh)
    all.sort((x, y) => compareBytes(x.rec, 0, y.rec, 0, 64))
    const records = new Uint8Array(all.length * REC)
    const ends = new Uint32Array(all.length)
    let total = 0
    for (const item of all) total += item.operationId.length
    const operationIds = new Uint8Array(total)
    let at = 0
    all.forEach((item, i) => { records.set(item.rec, i * REC); operationIds.set(item.operationId, at); at += item.operationId.length; ends[i] = at })
    const authors = new Uint8Array(authorList.length * 32)
    authorList.forEach((au, i) => authors.set(au, i * 32))
    return new PackedFacts([...this.packs, ...hashes], groups, authors, records, operationIds, ends)
  }

  encode(): Uint8Array {
    return encodeCanonicalCbor([1n, [...this.packs], [...this.groups], this.#authors, this.#records, this.#operationIds,
      new Uint8Array(this.#operationIdEnds.buffer, this.#operationIdEnds.byteOffset, this.#operationIdEnds.byteLength).slice()])
  }

  static decode(bytes: Uint8Array): PackedFacts {
    const value = decodeCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: Math.max(DEFAULT_DECODE_LIMITS.maxBytes ?? 0, bytes.byteLength) })
    check(Array.isArray(value) && value.length === 7 && value[0] === 1n && Array.isArray(value[1]) && Array.isArray(value[2]) &&
      value[3] instanceof Uint8Array && value[4] instanceof Uint8Array && value[5] instanceof Uint8Array && value[6] instanceof Uint8Array, 'FACT_PACKS_INVALID')
    const [, packs, groups, authors, records, operationIds, endsRaw] = value as unknown as readonly [bigint, string[], string[], Uint8Array, Uint8Array, Uint8Array, Uint8Array]
    check(packs.every(h => typeof h === 'string' && /^[0-9a-f]{64}$/u.test(h)) && groups.every(g => typeof g === 'string'), 'FACT_PACKS_INVALID')
    check(authors.length % 32 === 0 && records.length % REC === 0 && endsRaw.length === (records.length / REC) * 4, 'FACT_PACKS_INVALID')
    const ends = new Uint32Array(endsRaw.slice().buffer)
    check(ends.length === 0 || ends[ends.length - 1] === operationIds.length, 'FACT_PACKS_INVALID')
    return new PackedFacts(packs, groups, authors, records, operationIds, ends)
  }
}
