/**
 * Fact packs: the envelopes of folded, settled encrypted ops, moved out of one store key per
 * envelope into immutable journal values of up to `FACT_PACK_OPS` ops (`chronolog-fact-pack/v1`), plus
 * one compact index record (`fact-packs`) naming the packs and, per envelope, its digest, op id,
 * original signed target, order fields, key group, epoch and operation id.
 *
 * A warm open reads the index record (one value) and lists only the log's unpacked keys; pack
 * nodes are read when a packed envelope is needed (a replay below the fold, an export, serving a
 * peer). The index holds no per-op objects: lookups binary-search its sorted records.
 */
import { bytesToHex, decodeCanonicalCbor, decodeUtf8, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { check } from '@chronolog/authority'
import { applicationRequestScope, commandRequestKey, isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES, type CommandRequestScope } from '@chronolog/protocol'

/** Store key (below `v2/<logId>/`) of the fact-pack index. */
export const FACT_PACKS_KEY = 'fact-packs'
/** Authoritative journal namespace, outside collectible CAS and per-log warm listings. */
export const FACT_PACK_PREFIX = 'fact-pack/'
/** Ops per pack node. */
export const FACT_PACK_OPS = 256
export const FACT_PACK_TAG = 'chronolog-fact-pack/v1'

/** opId 32 | digest 32 | authorTimestampMs u64 | author idx u16 | group idx u16 | epoch u32 | pack u32 | signed target idx u16. */
const REC = 86

/** Immutable envelope metadata in the local fact index. */
export interface PackedEnvelopeMetadata {
  readonly opId: string
  readonly digest: string
  readonly logId: Uint8Array
  readonly authorTimestampMs: bigint
  readonly author: Uint8Array
  readonly group: string
  readonly epoch: number
  readonly operationId: string
}

/** One packed envelope, as given to `encodeFactPack`. */
export interface PackedEnvelope extends PackedEnvelopeMetadata {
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

/** The canonical body includes its domain tag; the journal key commits these exact bytes. */
export function factPackHash(bytes: Uint8Array): string { return bytesToHex(sha256Sync(bytes)) }

function sameMetadata(a: PackedEnvelopeMetadata, b: PackedEnvelopeMetadata): boolean {
  return a.opId === b.opId && a.digest === b.digest && a.authorTimestampMs === b.authorTimestampMs &&
    a.group === b.group && a.epoch === b.epoch && a.operationId === b.operationId &&
    compareBytes(a.logId, 0, b.logId, 0, 32) === 0 && compareBytes(a.author, 0, b.author, 0, MLDSA65_PUBLIC_KEY_BYTES) === 0
}

/** Decode a pack node into digest -> raw envelope bytes. */
export function decodeFactPack(bytes: Uint8Array): Map<string, Uint8Array> {
  const value = decodeCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: Math.max(DEFAULT_DECODE_LIMITS.maxBytes ?? 0, bytes.byteLength) })
  check(Array.isArray(value) && value.length === 2 && value[0] === FACT_PACK_TAG && Array.isArray(value[1]), 'FACT_PACK_INVALID')
  const out = new Map<string, Uint8Array>()
  for (const item of value[1] as unknown[]) {
    check(Array.isArray(item) && item.length === 2 && item[0] instanceof Uint8Array && item[0].length === 32 && item[1] instanceof Uint8Array, 'FACT_PACK_INVALID')
    const digest = bytesToHex(item[0])
    check(!out.has(digest), 'FACT_PACK_INVALID')
    out.set(digest, item[1])
  }
  return out
}

/** The fact-pack index: immutable; `with` returns a new index holding more packs. */
export class PackedFacts {
  readonly #records: Uint8Array
  readonly #view: DataView
  readonly #authors: Uint8Array
  readonly #logIds: Uint8Array
  readonly #operationIds: Uint8Array
  readonly #operationIdEnds: Uint32Array
  #byDigest: Uint32Array | null = null
  #sortedDigests: string[] | null = null
  #ownByRequestKey: Map<string, string> | null = null
  #ownByOperationId: Map<string, Set<string>> | null = null
  #ownScope: string | null = null

  constructor(
    readonly packs: readonly string[],
    readonly groups: readonly string[],
    authors: Uint8Array,
    logIds: Uint8Array,
    records: Uint8Array,
    operationIds: Uint8Array,
    operationIdEnds: Uint32Array,
  ) {
    this.#authors = authors
    this.#logIds = logIds
    this.#records = records
    this.#view = new DataView(records.buffer, records.byteOffset, records.byteLength)
    this.#operationIds = operationIds
    this.#operationIdEnds = operationIdEnds
  }

  static empty(): PackedFacts { return new PackedFacts([], [], new Uint8Array(0), new Uint8Array(0), new Uint8Array(0), new Uint8Array(0), new Uint32Array(0)) }

  /** Envelopes held (records). */
  get size(): number { return this.#records.length / REC }

  opIdAt(i: number): string { return bytesToHex(this.#records.subarray(i * REC, i * REC + 32)) }
  digestAt(i: number): string { return bytesToHex(this.#records.subarray(i * REC + 32, i * REC + 64)) }
  timestampAt(i: number): bigint { return this.#view.getBigUint64(i * REC + 64, false) }
  authorAt(i: number): Uint8Array { const a = this.#view.getUint16(i * REC + 72, false); return this.#authors.subarray(a * MLDSA65_PUBLIC_KEY_BYTES, (a + 1) * MLDSA65_PUBLIC_KEY_BYTES) }
  groupAt(i: number): string { return this.groups[this.#view.getUint16(i * REC + 74, false)]! }
  epochAt(i: number): number { return this.#view.getUint32(i * REC + 76, false) }
  packAt(i: number): string { return this.packs[this.#view.getUint32(i * REC + 80, false)]! }
  logIdAt(i: number): Uint8Array { const target = this.#view.getUint16(i * REC + 84, false); return this.#logIds.subarray(target * 32, target * 32 + 32) }
  operationIdAt(i: number): string {
    const start = i === 0 ? 0 : this.#operationIdEnds[i - 1]!
    return decodeUtf8(this.#operationIds.subarray(start, this.#operationIdEnds[i]))
  }

  metadataAt(i: number): PackedEnvelopeMetadata {
    return { opId: this.opIdAt(i), digest: this.digestAt(i), logId: this.logIdAt(i), authorTimestampMs: this.timestampAt(i),
      author: this.authorAt(i), group: this.groupAt(i), epoch: this.epochAt(i), operationId: this.operationIdAt(i) }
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

  #ownIndex(logId: string, self: string): boolean {
    if (!/^[0-9a-f]{64}$/u.test(logId) || !isSigningPublicKeyHex(self)) return false
    const scope = `${logId}\0${self}`
    if (this.#ownByRequestKey === null || this.#ownScope !== scope) {
      const requests = new Map<string, string>(), operationIds = new Map<string, Set<string>>()
      const me = hexToBytes(self), target = hexToBytes(logId)
      for (let i = 0; i < this.size; i++) {
        if (compareBytes(this.authorAt(i), 0, me, 0, MLDSA65_PUBLIC_KEY_BYTES) !== 0 || compareBytes(this.logIdAt(i), 0, target, 0, 32) !== 0) continue
        const commandId = this.operationIdAt(i), opId = this.opIdAt(i)
        requests.set(commandRequestKey({ logId, topic: 'application', scope: applicationRequestScope('encrypted', this.groupAt(i)), author: self, commandId }), opId)
        const matches = operationIds.get(commandId) ?? new Set<string>()
        matches.add(opId)
        operationIds.set(commandId, matches)
      }
      this.#ownByRequestKey = requests
      this.#ownByOperationId = operationIds
      this.#ownScope = scope
    }
    return true
  }

  /** Exact own request lookup, including its original confidentiality group. */
  ownOpId(logId: string, self: string, scope: CommandRequestScope, operationId: string): string | undefined {
    if (!this.#ownIndex(logId, self)) return undefined
    return this.#ownByRequestKey!.get(commandRequestKey({ logId, topic: 'application', scope, author: self, commandId: operationId }))
  }

  /** All distinct originals for an unqualified request ID; callers must reject ambiguity. */
  ownOpIds(logId: string, self: string, operationId?: string): readonly string[] {
    if (!this.#ownIndex(logId, self)) return []
    return operationId === undefined ? [...new Set([...this.#ownByOperationId!.values()].flatMap(ids => [...ids]))]
      : [...(this.#ownByOperationId!.get(operationId) ?? [])]
  }

  /** Monotonic union of independently read indexes; overlapping facts must agree exactly. */
  merge(other: PackedFacts): PackedFacts {
    if (other === this || other.size === 0) return this
    if (this.size === 0) return other
    const additions = new Map<string, PackedEnvelopeMetadata[]>()
    for (let i = 0; i < other.size; i++) {
      const record = other.metadataAt(i), existing = this.recordOfDigest(record.digest)
      if (existing >= 0) { check(sameMetadata(this.metadataAt(existing), record), 'FACT_PACK_METADATA_MISMATCH'); continue }
      const hash = other.packAt(i)
      let pack = additions.get(hash)
      if (pack === undefined) additions.set(hash, pack = [])
      pack.push(record)
    }
    return additions.size === 0 ? this : this.with([...additions.keys()], [...additions.values()])
  }

  /** A new index holding these packs too, deduplicated by immutable envelope digest. */
  with(hashes: readonly string[], added: readonly (readonly PackedEnvelopeMetadata[])[]): PackedFacts {
    check(hashes.length === added.length, 'FACT_PACKS_INVALID')
    const packs = [...this.packs]
    const packIdx = new Map(packs.map((hash, i) => [hash, i]))
    const incoming = new Map<string, PackedEnvelopeMetadata>()
    const groups = [...this.groups]
    const groupIdx = new Map(groups.map((g, i) => [g, i]))
    const authorIdx = new Map<string, number>()
    const authorList: Uint8Array[] = []
    for (let a = 0; a < this.#authors.length / MLDSA65_PUBLIC_KEY_BYTES; a++) { const au = this.#authors.subarray(a * MLDSA65_PUBLIC_KEY_BYTES, (a + 1) * MLDSA65_PUBLIC_KEY_BYTES); authorIdx.set(bytesToHex(au), a); authorList.push(au) }
    const targetIdx = new Map<string, number>()
    const targetList: Uint8Array[] = []
    for (let i = 0; i < this.#logIds.length / 32; i++) { const target = this.#logIds.subarray(i * 32, i * 32 + 32); targetIdx.set(bytesToHex(target), i); targetList.push(target) }
    const fresh: { readonly rec: Uint8Array; readonly operationId: Uint8Array }[] = []
    added.forEach((pack, k) => {
      const hash = hashes[k]!
      check(/^[0-9a-f]{64}$/u.test(hash), 'FACT_PACKS_INVALID')
      pack.forEach(e => {
        check(e.author.byteLength === MLDSA65_PUBLIC_KEY_BYTES && e.logId.byteLength === 32 && /^[0-9a-f]{64}$/u.test(e.opId) && /^[0-9a-f]{64}$/u.test(e.digest) &&
          (e.group === 'default' || /^[0-9a-f]{64}$/u.test(e.group)) && Number.isInteger(e.epoch) && e.epoch >= 0 && e.epoch <= 0xffffffff &&
          e.authorTimestampMs >= 0n && e.authorTimestampMs <= 0xffffffffffffffffn, 'FACT_PACKS_INVALID')
        const known = this.recordOfDigest(e.digest)
        const prior = incoming.get(e.digest) ?? (known < 0 ? undefined : this.metadataAt(known))
        if (prior !== undefined) { check(sameMetadata(prior, e), 'FACT_PACK_METADATA_MISMATCH'); return }
        incoming.set(e.digest, e)
        let packNo = packIdx.get(hash)
        if (packNo === undefined) { packNo = packs.length; packs.push(hash); packIdx.set(hash, packNo) }
        let g = groupIdx.get(e.group)
        if (g === undefined) { g = groups.length; groups.push(e.group); groupIdx.set(e.group, g) }
        const authorHex = bytesToHex(e.author)
        let a = authorIdx.get(authorHex)
        if (a === undefined) { a = authorList.length; authorList.push(e.author); authorIdx.set(authorHex, a) }
        const targetHex = bytesToHex(e.logId)
        let target = targetIdx.get(targetHex)
        if (target === undefined) { target = targetList.length; targetList.push(e.logId); targetIdx.set(targetHex, target) }
        check(g < 0x10000 && a < 0x10000 && target < 0x10000 && packNo <= 0xffffffff, 'FACT_PACK_INDEX_FULL')
        const rec = new Uint8Array(REC)
        const view = new DataView(rec.buffer)
        rec.set(hexToBytes(e.opId), 0)
        rec.set(hexToBytes(e.digest), 32)
        view.setBigUint64(64, e.authorTimestampMs, false)
        view.setUint16(72, a, false)
        view.setUint16(74, g, false)
        view.setUint32(76, e.epoch, false)
        view.setUint32(80, packNo, false)
        view.setUint16(84, target, false)
        const operationId = utf8(e.operationId)
        check(operationId.length > 0 && operationId.length <= 512, 'FACT_PACKS_INVALID')
        fresh.push({ rec, operationId })
      })
    })
    if (fresh.length === 0) return this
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
    const authors = new Uint8Array(authorList.length * MLDSA65_PUBLIC_KEY_BYTES)
    authorList.forEach((au, i) => authors.set(au, i * MLDSA65_PUBLIC_KEY_BYTES))
    const logIds = new Uint8Array(targetList.length * 32)
    targetList.forEach((target, i) => logIds.set(target, i * 32))
    return new PackedFacts(packs, groups, authors, logIds, records, operationIds, ends)
  }

  encode(): Uint8Array {
    const ends = new Uint8Array(this.#operationIdEnds.length * 4)
    const view = new DataView(ends.buffer)
    for (let i = 0; i < this.#operationIdEnds.length; i++) view.setUint32(i * 4, this.#operationIdEnds[i]!, false)
    return encodeCanonicalCbor([3n, [...this.packs], [...this.groups], this.#authors, this.#logIds, this.#records, this.#operationIds, ends])
  }

  static decode(bytes: Uint8Array): PackedFacts {
    const value = decodeCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: Math.max(DEFAULT_DECODE_LIMITS.maxBytes ?? 0, bytes.byteLength) })
    check(Array.isArray(value) && value.length === 8 && value[0] === 3n && Array.isArray(value[1]) && Array.isArray(value[2]) &&
      value.slice(3).every(item => item instanceof Uint8Array), 'FACT_PACKS_INVALID')
    const [, packs, groups, authors, logIds, records, operationIds, endsRaw] = value as unknown as readonly [bigint, string[], string[], Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array]
    check(packs.every(h => typeof h === 'string' && /^[0-9a-f]{64}$/u.test(h)) && groups.every(g => typeof g === 'string' && (g === 'default' || /^[0-9a-f]{64}$/u.test(g))), 'FACT_PACKS_INVALID')
    check(authors.length % MLDSA65_PUBLIC_KEY_BYTES === 0 && logIds.length % 32 === 0 && records.length % REC === 0 && endsRaw.length === (records.length / REC) * 4, 'FACT_PACKS_INVALID')
    const ends = new Uint32Array(endsRaw.length / 4)
    const offsets = new DataView(endsRaw.buffer, endsRaw.byteOffset, endsRaw.byteLength)
    const view = new DataView(records.buffer, records.byteOffset, records.byteLength)
    const digests = new Set<string>()
    let previousEnd = 0
    for (let i = 0; i < ends.length; i++) {
      const end = offsets.getUint32(i * 4, false)
      check(end > previousEnd && end <= operationIds.length && end - previousEnd <= 512, 'FACT_PACKS_INVALID')
      check(view.getUint16(i * REC + 72, false) < authors.length / MLDSA65_PUBLIC_KEY_BYTES && view.getUint16(i * REC + 74, false) < groups.length &&
        view.getUint32(i * REC + 80, false) < packs.length && view.getUint16(i * REC + 84, false) < logIds.length / 32, 'FACT_PACKS_INVALID')
      check(i === 0 || compareBytes(records, (i - 1) * REC, records, i * REC, 64) < 0, 'FACT_PACKS_INVALID')
      const digest = bytesToHex(records.subarray(i * REC + 32, i * REC + 64))
      check(!digests.has(digest), 'FACT_PACKS_INVALID')
      digests.add(digest)
      ends[i] = end
      previousEnd = end
    }
    check(previousEnd === operationIds.length, 'FACT_PACKS_INVALID')
    return new PackedFacts(packs, groups, authors, logIds, records, operationIds, ends)
  }
}
