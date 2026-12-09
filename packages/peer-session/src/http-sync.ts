import {
  assertCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  type CborMapKey,
  type CborValue,
  compareEntryKeys,
} from '@chronolog/canonical'
import {
  FactIdSet,
  reconcileRanges,
  sameSummary,
  type RangeSummary,
  type ReconcileRange,
} from './reconcile.js'
export { FactIdSet } from './reconcile.js'
import { encodeCasBody, hashCasNode, isCompressedCasBody, type CasCompression } from '@chronolog/records'
import { normalizeVerifiedCasNode, type MirrorCasNode } from './cas-mirror.js'

const HEX32 = /^[0-9a-f]{64}$/u

export const HTTP_SYNC_V3_MEDIA_TYPE = 'application/vnd.chronolog.sync-v3+cbor'

export type HttpSyncEndpoint = 'control' | 'mailbox'

export interface HttpSyncFactItem {
  readonly id: string
  readonly bytes: Uint8Array
}

export interface HttpSyncPayload {
  readonly format: 'chronolog-http-sync/v3'
  readonly ranges: readonly ReconcileRange[]
  readonly push: readonly HttpSyncFactItem[]
  readonly want: readonly string[]
  readonly casPush?: readonly MirrorCasNode[]
  readonly casWant?: readonly string[]
  readonly meta?: Readonly<Record<string, unknown>>
  /** Reply only: the server held back facts or ranges (reply limits); reconcile again from the root. */
  readonly more?: boolean
  /** Reply only: some requested CAS nodes did not fit; request the unanswered hashes again. */
  readonly casMore?: boolean
  /**
   * Node body encodings this side reads in `casPush` (`deflate-raw`). A request that lists it gets
   * compressed bodies back; a reply that lists it says the server reads compressed pushes. Every
   * body names its own encoding (`encodeCasBody`), and only plain canonical bytes are hashed.
   */
  readonly casEncodings?: readonly 'deflate-raw'[]
  /** Reply only: how many of the request's pushed facts the server stored. */
  readonly accepted?: number
  /** Reply only: pushed facts the store refused (absent ids were stored or already held). */
  readonly rejected?: readonly HttpSyncRejection[]
  /** Reply only: pushed CAS nodes the store refused (absent hashes were stored). */
  readonly casRejected?: readonly HttpSyncCasRejection[]
  /**
   * Reply only: the store's root summary after applying the request's pushes. A client whose own
   * root equals it has converged without another request.
   */
  readonly root?: RangeSummary
  /**
   * Reply only: owed ids (wanted by the client, or found missing on its side) the server lists as
   * held but cannot serve (a host tombstone: evicted, or covered by a checkpoint). The client
   * counts them as settled instead of asking again.
   */
  readonly unavailable?: readonly string[]
}

/** A pushed fact the store refused. `retryable` refusals (quota, transient) may succeed later. */
export interface HttpSyncRejection {
  readonly id: string
  readonly code: string
  readonly retryable?: boolean
}

/** A pushed CAS node the store refused (for example quota or authorization). */
export interface HttpSyncCasRejection {
  readonly hash: string
  readonly code: string
  readonly retryable?: boolean
}

/** Result of `BlindSyncStore.putFacts`. Facts/nodes not listed as rejected were stored (or already held). */
export interface BlindSyncPutResult {
  readonly accepted: number
  readonly rejected?: readonly HttpSyncRejection[]
  readonly casRejected?: readonly HttpSyncCasRejection[]
  readonly meta?: Readonly<Record<string, unknown>>
}

const MAX_REJECTION_CODE = 64

/** Owed ids a handler reads per reply while filling it past unservable ones. */
const MAX_OWED_SCAN = 4 * 512
/** Range entries per message (both directions). */
export const HTTP_SYNC_MAX_RANGES = 256
/** Fact pairs / wanted ids per message. */
export const HTTP_SYNC_MAX_ITEMS = 512
/**
 * Sets with at most this many ids open a pass with their full id list instead of the root summary
 * (the `ids` range limit every v3 handler decodes), so a small difference costs one round trip.
 */
export const ROOT_ID_LIST_MAX = HTTP_SYNC_MAX_ITEMS
/** Summary ranges a client sends per request, so a 16-way split reply stays within `HTTP_SYNC_MAX_RANGES`. */
const CLIENT_SUMMARIES_PER_REQUEST = HTTP_SYNC_MAX_RANGES / 16
const DEFAULT_MAX_REQUEST_BYTES = 8 * 1024 * 1024
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024

function encodeRanges(ranges: readonly ReconcileRange[]): CborValue[] {
  return ranges.map(r => {
    if ('ids' in r) {
      return new Map<CborMapKey, CborValue>([
        ['ids', [...r.ids]],
        ['prefix', r.prefix],
      ])
    }
    return new Map<CborMapKey, CborValue>([
      ['count', BigInt(r.count)],
      ['fp', r.fp],
      ['prefix', r.prefix],
    ])
  })
}

function decodeRanges(raw: unknown): ReconcileRange[] {
  if (!Array.isArray(raw)) throw new Error('HTTP_SYNC_RANGES_INVALID')
  if (raw.length > HTTP_SYNC_MAX_RANGES) throw new Error('HTTP_SYNC_TOO_MANY_RANGES')
  const out: ReconcileRange[] = []
  for (const item of raw) {
    if (!(item instanceof Map)) throw new Error('HTTP_SYNC_RANGE_INVALID')
    const map = item as ReadonlyMap<CborMapKey, CborValue>
    const prefix = map.get('prefix')
    if (typeof prefix !== 'string') throw new Error('HTTP_SYNC_RANGE_INVALID')
    const ids = map.get('ids')
    if (ids !== undefined) {
      if (!Array.isArray(ids) || ids.length > 512) throw new Error('HTTP_SYNC_RANGE_IDS_INVALID')
      const clean: string[] = []
      for (const id of ids) {
        if (typeof id !== 'string' || !HEX32.test(id)) throw new Error('HTTP_SYNC_RANGE_ID_INVALID')
        clean.push(id)
      }
      out.push({ prefix, ids: clean })
    } else {
      const count = map.get('count')
      const fp = map.get('fp')
      if (typeof count !== 'bigint' || count < 0n || !(fp instanceof Uint8Array) || fp.byteLength !== 16) {
        throw new Error('HTTP_SYNC_RANGE_SUMMARY_INVALID')
      }
      out.push({ prefix, count: Number(count), fp: fp.slice() })
    }
  }
  return out
}

function encodePairs(items: readonly { readonly id?: string; readonly hash?: string; readonly bytes: Uint8Array }[]): CborValue[] {
  return items.map(item => [item.id ?? item.hash ?? '', item.bytes])
}

function decodePairs(raw: unknown, maxItems: number): HttpSyncFactItem[] {
  if (raw === undefined) return []
  if (!Array.isArray(raw) || raw.length > maxItems) throw new Error('HTTP_SYNC_ITEMS_INVALID')
  const out: HttpSyncFactItem[] = []
  for (const item of raw) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !HEX32.test(item[0]) || !(item[1] instanceof Uint8Array)) {
      throw new Error('HTTP_SYNC_ITEM_INVALID')
    }
    out.push({ id: item[0], bytes: item[1].slice() })
  }
  return out
}

function decodeStringList(raw: unknown, maxItems: number): string[] {
  if (raw === undefined) return []
  if (!Array.isArray(raw) || raw.length > maxItems) throw new Error('HTTP_SYNC_LIST_INVALID')
  const out: string[] = []
  for (const item of raw) {
    if (typeof item !== 'string' || !HEX32.test(item)) throw new Error('HTTP_SYNC_ID_INVALID')
    out.push(item)
  }
  return out
}

function unknownToCbor(value: unknown, depth = 0): CborValue {
  if (depth > 8 || value === null || value === undefined) return null
  if (typeof value === 'boolean' || typeof value === 'string') return value
  if (typeof value === 'number') return Number.isSafeInteger(value) ? BigInt(value) : String(value)
  if (typeof value === 'bigint') return value
  if (value instanceof Uint8Array) return value
  if (Array.isArray(value)) return value.map(v => unknownToCbor(v, depth + 1))
  if (typeof value === 'object') {
    const map = new Map<CborMapKey, CborValue>()
    for (const [k, v] of Object.entries(value as Record<string, unknown>).sort(compareEntryKeys)) {
      if (v !== undefined) map.set(k, unknownToCbor(v, depth + 1))
    }
    return map
  }
  return null
}

function cborToMeta(value: unknown): Record<string, unknown> | undefined {
  if (!(value instanceof Map)) return undefined
  const out: Record<string, unknown> = {}
  for (const [k, v] of value as ReadonlyMap<CborMapKey, CborValue>) {
    if (typeof k !== 'string') continue
    if (typeof v === 'bigint') out[k] = Number(v)
    else if (v instanceof Map) out[k] = cborToMeta(v)
    else out[k] = v
  }
  return out
}

export function encodeHttpSyncPayload(payload: HttpSyncPayload): Uint8Array {
  const map = new Map<CborMapKey, CborValue>([
    ['format', 'chronolog-http-sync/v3'],
    ['push', encodePairs(payload.push)],
    ['ranges', encodeRanges(payload.ranges)],
    ['want', [...payload.want]],
  ])
  if (payload.casPush !== undefined && payload.casPush.length > 0) {
    map.set('casPush', encodePairs(payload.casPush))
  }
  if (payload.casWant !== undefined && payload.casWant.length > 0) {
    map.set('casWant', [...payload.casWant])
  }
  if (payload.meta !== undefined) {
    map.set('meta', unknownToCbor(payload.meta))
  }
  if (payload.casEncodings !== undefined && payload.casEncodings.length > 0) map.set('casEncodings', [...payload.casEncodings])
  if (payload.more === true) map.set('more', true)
  if (payload.casMore === true) map.set('casMore', true)
  if (payload.accepted !== undefined) map.set('accepted', BigInt(payload.accepted))
  if (payload.rejected !== undefined && payload.rejected.length > 0) map.set('rejected', encodeRejections(payload.rejected.map(r => [r.id, r.code, r.retryable === true])))
  if (payload.casRejected !== undefined && payload.casRejected.length > 0) map.set('casRejected', encodeRejections(payload.casRejected.map(r => [r.hash, r.code, r.retryable === true])))
  if (payload.root !== undefined) map.set('root', [BigInt(payload.root.count), payload.root.fp])
  if (payload.unavailable !== undefined && payload.unavailable.length > 0) map.set('unavailable', [...payload.unavailable])
  return encodeCanonicalCbor(map)
}

export function decodeHttpSyncPayload(bytes: Uint8Array, maxBytes = MAX_RESPONSE_BYTES): HttpSyncPayload {
  const decoded = assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes })
  if (!(decoded instanceof Map)) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  const map = decoded as ReadonlyMap<CborMapKey, CborValue>
  if (map.get('format') !== 'chronolog-http-sync/v3') throw new Error('HTTP_SYNC_FORMAT_INVALID')
  const ranges = decodeRanges(map.get('ranges'))
  const push = decodePairs(map.get('push'), HTTP_SYNC_MAX_ITEMS)
  const want = decodeStringList(map.get('want'), HTTP_SYNC_MAX_ITEMS)
  const casPushRaw = decodePairs(map.get('casPush'), 256)
  const casPush = casPushRaw.map(item => ({ hash: item.id, bytes: item.bytes }))
  const casWant = decodeStringList(map.get('casWant'), 256)
  const meta = cborToMeta(map.get('meta'))
  // Encodings this version does not know are left out, not refused.
  const rawEncodings = map.get('casEncodings')
  if (rawEncodings !== undefined && (!Array.isArray(rawEncodings) || rawEncodings.length > 8 || rawEncodings.some(value => typeof value !== 'string' || value.length > 32))) {
    throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  }
  const casEncodings = ((rawEncodings ?? []) as readonly string[]).filter(value => value === 'deflate-raw')
  const more = map.get('more'), casMore = map.get('casMore'), accepted = map.get('accepted')
  if (more !== undefined && more !== true) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  if (casMore !== undefined && casMore !== true) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  if (accepted !== undefined && (typeof accepted !== 'bigint' || accepted < 0n || accepted > BigInt(HTTP_SYNC_MAX_ITEMS))) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  const rejected = decodeRejections(map.get('rejected'), HTTP_SYNC_MAX_ITEMS).map(([id, code, retryable]) => ({ id, code, ...(retryable ? { retryable: true } : {}) }))
  const casRejected = decodeRejections(map.get('casRejected'), 256).map(([hash, code, retryable]) => ({ hash, code, ...(retryable ? { retryable: true } : {}) }))
  const unavailable = decodeStringList(map.get('unavailable'), HTTP_SYNC_MAX_ITEMS)
  const rootRaw = map.get('root')
  let root: RangeSummary | undefined
  if (rootRaw !== undefined) {
    if (!Array.isArray(rootRaw) || rootRaw.length !== 2) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
    const [count, fp] = rootRaw as readonly CborValue[]
    if (typeof count !== 'bigint' || count < 0n || count > BigInt(Number.MAX_SAFE_INTEGER) || !(fp instanceof Uint8Array) || fp.byteLength !== 16) {
      throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
    }
    root = { prefix: '', count: Number(count), fp: fp.slice() }
  }
  return {
    format: 'chronolog-http-sync/v3',
    ranges,
    push,
    want,
    ...(casPush.length > 0 ? { casPush } : {}),
    ...(casWant.length > 0 ? { casWant } : {}),
    ...(meta !== undefined ? { meta } : {}),
    ...(casEncodings.length > 0 ? { casEncodings: ['deflate-raw'] as const } : {}),
    ...(more === true ? { more: true } : {}),
    ...(casMore === true ? { casMore: true } : {}),
    ...(accepted === undefined ? {} : { accepted: Number(accepted) }),
    ...(rejected.length > 0 ? { rejected } : {}),
    ...(casRejected.length > 0 ? { casRejected } : {}),
    ...(root === undefined ? {} : { root }),
    ...(unavailable.length > 0 ? { unavailable } : {}),
  }
}

/** CBOR's definite byte-string header; the transport's data arrays are always definite. */
function cborByteStringHeadBytes(length: number): number {
  return length < 24 ? 1 : length <= 0xff ? 2 : length <= 0xffff ? 3 : length <= 0xffff_ffff ? 5 : 9
}

/**
 * Exact wire size without repeatedly copying megabytes of fact/CAS data while paging. The
 * ordinary encoder measures every map key, array header, id, range and metadata field. Only
 * byte-string bodies are replaced by empty strings, then their exact CBOR lengths restored.
 */
function httpSyncPayloadBytes(payload: HttpSyncPayload): number {
  let bytes = 0
  const empty = new Uint8Array(0)
  const omitBytes = <T extends { readonly bytes: Uint8Array }>(items: readonly T[]): T[] => items.map(item => {
    bytes += item.bytes.byteLength + cborByteStringHeadBytes(item.bytes.byteLength) - 1
    return { ...item, bytes: empty }
  })
  const skeleton = {
    ...payload,
    push: omitBytes(payload.push),
    ...(payload.casPush === undefined ? {} : { casPush: omitBytes(payload.casPush) }),
  }
  return encodeHttpSyncPayload(skeleton).byteLength + bytes
}

type PagedField = 'ranges' | 'want' | 'casWant' | 'unavailable' | 'push' | 'casPush'
const PAGED_FIELDS: readonly PagedField[] = ['ranges', 'want', 'casWant', 'unavailable', 'push', 'casPush']

/** Page whole entries, retaining every omitted entry in the caller's queues. */
function pageHttpSyncPayload(payload: HttpSyncPayload, maxBytes: number): HttpSyncPayload {
  if (httpSyncPayloadBytes(payload) <= maxBytes) return payload
  const empty: HttpSyncPayload = { ...payload, ranges: [], want: [], casWant: [], unavailable: [], push: [], casPush: [] }
  if (httpSyncPayloadBytes(empty) > maxBytes) throw new Error('HTTP_SYNC_METADATA_TOO_LARGE')
  let page = empty
  for (const field of PAGED_FIELDS) {
    const items = payload[field] ?? []
    // An individually impossible entry must fail explicitly, rather than silently disappear
    // or occupy a queue forever. The other fields may get their own request/reply page.
    for (const item of items) {
      if (httpSyncPayloadBytes({ ...empty, [field]: [item] }) > maxBytes) throw new Error(`HTTP_SYNC_ITEM_TOO_LARGE:${field}`)
    }
    let lo = 0, hi = items.length
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2)
      if (httpSyncPayloadBytes({ ...page, [field]: items.slice(0, mid) }) <= maxBytes) lo = mid
      else hi = mid - 1
    }
    page = { ...page, [field]: items.slice(0, lo) }
  }
  return page
}

function encodeRejections(list: readonly (readonly [string, string, boolean])[]): CborValue[] {
  return list.map(([id, code, retryable]) => [id, code.slice(0, MAX_REJECTION_CODE), retryable])
}

function decodeRejections(raw: CborValue | undefined, max: number): [string, string, boolean][] {
  if (raw === undefined) return []
  if (!Array.isArray(raw) || raw.length > max) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
  return raw.map(entry => {
    if (!Array.isArray(entry) || entry.length !== 3) throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
    const items = entry as readonly CborValue[]
    const [id, code, retryable] = items
    if (typeof id !== 'string' || id.length === 0 || id.length > 128 || typeof code !== 'string' || code.length === 0 || code.length > MAX_REJECTION_CODE || typeof retryable !== 'boolean') {
      throw new Error('HTTP_SYNC_PAYLOAD_INVALID')
    }
    return [id, code, retryable]
  })
}

/**
 * Backend store contract for WinterCG binary CBOR sync-v3 HTTP reconciliation.
 * Implementations verify incoming signatures / permissions / CAS reachability inside `putFacts`
 * and report every fact or CAS node they refuse (with a reason code, and `retryable` when a later
 * attempt may succeed) so the client never counts a refused node as delivered.
 *
 * `listIds` may list ids the store holds but cannot serve (tombstones: evicted, or covered by a
 * checkpoint), so replicas that hold them never offer them again. `getFacts` leaves such ids out;
 * the handler then fills the reply with servable facts past them and reports them `unavailable`.
 */
export interface BlindSyncStore {
  listIds(endpoint: HttpSyncEndpoint): Promise<FactIdSet | readonly string[]>
  /** The facts of `ids` the store can serve; an id it leaves out is reported `unavailable`. */
  getFacts(endpoint: HttpSyncEndpoint, ids: readonly string[]): Promise<readonly HttpSyncFactItem[]>
  /**
   * Order the ids one reply owes the client (all of them, deduplicated, in digest order) before
   * the handler takes the first reply-limit's worth: oldest first (for example by store sequence)
   * lets the client materialize in near author-time order across replies. Ids left out are
   * reported `unavailable` (known unservable without reading them); ids not owed are ignored.
   */
  orderOwed?(endpoint: HttpSyncEndpoint, ids: readonly string[]): readonly string[] | Promise<readonly string[]>
  putFacts(
    endpoint: HttpSyncEndpoint,
    items: readonly HttpSyncFactItem[],
    casPush: readonly MirrorCasNode[],
  ): Promise<BlindSyncPutResult>
  /** Requested nodes, optionally followed by authorized descendants for bounded subgraph prefetch. */
  getCasNodes?(endpoint: HttpSyncEndpoint, hashes: readonly string[]): Promise<readonly MirrorCasNode[]>
  getMeta?(endpoint: HttpSyncEndpoint): Promise<Readonly<Record<string, unknown>> | undefined>
}

export interface HttpSyncHandlerOptions {
  readonly store: BlindSyncStore
  readonly basePath?: string
  readonly maxRequestBytes?: number
  /** Complete encoded reply budget, including CAS nodes and ranges (default and maximum 16 MiB). */
  readonly maxResponseBytes?: number
  readonly maxPushPerReply?: number
  readonly maxPushBytesPerReply?: number
  readonly headers?: Readonly<Record<string, string>>
  /**
   * `deflate-raw` (default): reply with compressed node bodies to a client that lists
   * `casEncodings`, and say so in every reply. `none`: plain bodies only. Compressed pushes are
   * inflated and hash-checked either way.
   */
  readonly compression?: CasCompression
}

/**
 * A node body for a peer that reads `deflate-raw`, or plain for one that does not. A canonical
 * node is compressed (when that saves); a compressed body passes as it is, or is inflated for a
 * plain reader; a bare leaf passes unchanged.
 */
export function casTransferBody(node: MirrorCasNode, compressed: boolean): MirrorCasNode {
  if (isCompressedCasBody(node.bytes)) {
    if (compressed) return node
    const plain = normalizeVerifiedCasNode(node.hash, node.bytes)
    return plain === null ? node : { hash: node.hash, bytes: plain }
  }
  if (!compressed || node.bytes[0] !== 0x82 || hashCasNode(node.bytes) !== node.hash) return node
  const bytes = encodeCasBody(node.bytes)
  return bytes === node.bytes ? node : { hash: node.hash, bytes }
}

function toFactIdSet(ids: FactIdSet | readonly string[]): FactIdSet {
  if (ids instanceof FactIdSet) return ids
  const set = new FactIdSet()
  for (const id of ids) set.add(id)
  return set
}

/**
 * WinterCG-native binary CBOR sync-v3 HTTP reconciliation handler (`POST /sync/control` & `POST /sync/mailbox`).
 * Replaces O(N) hex-JSON `knownOpIds`/`knownEnvelopeDigests` lists with O(d · log16(N)) range-fingerprint
 * reconciliation over compact binary CBOR.
 */
export function createHttpSyncHandler(options: HttpSyncHandlerOptions): (request: Request) => Promise<Response> {
  const basePath = (options.basePath ?? '').replace(/\/+$/u, '')
  const maxRequestBytes = options.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES
  const maxResponseBytes = options.maxResponseBytes ?? MAX_RESPONSE_BYTES
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0 || maxResponseBytes > MAX_RESPONSE_BYTES) throw new RangeError('HTTP_SYNC_RESPONSE_LIMIT_INVALID')
  const maxPushPerReply = options.maxPushPerReply ?? 256
  const maxPushBytesPerReply = options.maxPushBytesPerReply ?? 4 * 1024 * 1024

  return async (request: Request): Promise<Response> => {
    const extraHeaders = options.headers ?? {}
    const url = new URL(request.url)
    let path = url.pathname
    if (basePath.length > 0) {
      if (!path.startsWith(`${basePath}/`)) return new Response('Not found', { status: 404, headers: extraHeaders })
      path = path.slice(basePath.length)
    }
    const match = /^\/sync\/(control|mailbox)$/u.exec(path)
    if (match === null) return new Response('Not found', { status: 404, headers: extraHeaders })
    if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: extraHeaders })

    const endpoint = match[1] as HttpSyncEndpoint
    const rawBody = new Uint8Array(await request.arrayBuffer())
    if (rawBody.byteLength > maxRequestBytes) {
      return new Response('Payload too large', { status: 413, headers: extraHeaders })
    }
    let incoming: HttpSyncPayload
    try {
      incoming = decodeHttpSyncPayload(rawBody, maxRequestBytes)
    } catch (err) {
      return new Response(JSON.stringify({ error: err instanceof Error ? err.message : 'invalid_sync_payload' }), {
        status: 400,
        headers: { ...options.headers, 'Content-Type': 'application/json' },
      })
    }

    // Verify any pushed CAS nodes before handing to store (compressed ones by what they inflate to)
    const verifiedCas: MirrorCasNode[] = []
    const inflateBudget = { inflated: 0 }
    for (const node of incoming.casPush ?? []) {
      const norm = normalizeVerifiedCasNode(node.hash, node.bytes, undefined, inflateBudget)
      if (norm === null) {
        return new Response(JSON.stringify({ error: 'cas_hash_mismatch', hash: node.hash }), {
          status: 400,
          headers: { ...options.headers, 'Content-Type': 'application/json' },
        })
      }
      verifiedCas.push({ hash: node.hash, bytes: norm })
    }

    let putMeta: Readonly<Record<string, unknown>> | undefined, accepted = 0
    let rejected: readonly HttpSyncRejection[] = [], casRejected: readonly HttpSyncCasRejection[] = []
    if (incoming.push.length > 0 || verifiedCas.length > 0) {
      const putRes = await options.store.putFacts(endpoint, incoming.push, verifiedCas)
      putMeta = putRes.meta
      accepted = Math.max(0, Math.min(incoming.push.length, putRes.accepted))
      const pushedIds = new Set(incoming.push.map(item => item.id))
      const pushedHashes = new Set(verifiedCas.map(node => node.hash))
      rejected = (putRes.rejected ?? []).filter(r => pushedIds.has(r.id))
      casRejected = (putRes.casRejected ?? []).filter(r => pushedHashes.has(r.hash))
    }

    const localIds = toFactIdSet(await options.store.listIds(endpoint))
    const step = reconcileRanges(localIds, incoming.ranges)
    // Nothing is dropped silently: whatever does not fit this reply sets `more`, and the client
    // reconciles again from the root, rediscovering exactly what it still lacks.
    let more = step.reply.length > HTTP_SYNC_MAX_RANGES
    const replyRanges = more ? step.reply.slice(0, HTTP_SYNC_MAX_RANGES) : step.reply
    const replyWant = step.want.slice(0, HTTP_SYNC_MAX_ITEMS)
    if (replyWant.length < step.want.length) more = true

    const owedSet = new Set([...incoming.want, ...step.push])
    let owed = [...owedSet]
    const unavailable: string[] = []
    if (options.store.orderOwed !== undefined && owed.length > 0) {
      const ordered: string[] = []
      for (const id of await options.store.orderOwed(endpoint, owed)) if (owedSet.delete(id)) ordered.push(id)
      // Owed ids the store's order left out are known unservable.
      unavailable.push(...owedSet)
      owed = ordered
    }
    // Fill the reply with servable facts, reading past ids the store lists but cannot serve
    // (reported `unavailable`, so the client stops asking for them) up to a bounded scan.
    const maxItems = Math.min(maxPushPerReply, HTTP_SYNC_MAX_ITEMS)
    const boundedPush: HttpSyncFactItem[] = []
    let pushBytes = 0, scanned = 0, full = false
    while (!full && scanned < owed.length && scanned < MAX_OWED_SCAN && unavailable.length < HTTP_SYNC_MAX_ITEMS) {
      const chunk = owed.slice(scanned, scanned + Math.min(maxItems - boundedPush.length, HTTP_SYNC_MAX_ITEMS - unavailable.length))
      const byId = new Map((await options.store.getFacts(endpoint, chunk)).map(item => [item.id, item]))
      let used = 0
      for (const id of chunk) {
        const item = byId.get(id)
        if (item === undefined) { unavailable.push(id); used++; continue }
        if (boundedPush.length >= maxItems || (pushBytes + item.bytes.byteLength > maxPushBytesPerReply && boundedPush.length > 0)) { full = true; break }
        boundedPush.push(item)
        pushBytes += item.bytes.byteLength
        used++
      }
      scanned += used
      if (boundedPush.length >= maxItems) full = true
    }
    if (scanned < owed.length) more = true
    const replyUnavailable = unavailable.slice(0, HTTP_SYNC_MAX_ITEMS)
    if (replyUnavailable.length < unavailable.length) more = true

    const offeredCas = incoming.casWant !== undefined && incoming.casWant.length > 0 && options.store.getCasNodes !== undefined
      ? await options.store.getCasNodes(endpoint, incoming.casWant)
      : []
    const compressReply = options.compression !== 'none' && incoming.casEncodings?.includes('deflate-raw') === true
    const casByHash = new Map(offeredCas.map(node => [node.hash, casTransferBody(node, compressReply)]))
    const requestedCas = new Set(incoming.casWant ?? [])
    const casNodes = [...requestedCas].flatMap(hash => {
      const node = casByHash.get(hash)
      return node === undefined ? [] : [node]
    })

    const meta = putMeta ?? (options.store.getMeta !== undefined ? await options.store.getMeta(endpoint) : undefined)
    const candidate: HttpSyncPayload = {
      format: 'chronolog-http-sync/v3',
      ranges: replyRanges,
      push: boundedPush,
      want: replyWant,
      ...(casNodes.length > 0 ? { casPush: casNodes } : {}),
      ...(meta !== undefined ? { meta } : {}),
      ...(options.compression === 'none' ? {} : { casEncodings: ['deflate-raw'] as const }),
      ...(more ? { more: true } : {}),
      ...(incoming.push.length > 0 ? { accepted } : {}),
      ...(rejected.length > 0 ? { rejected } : {}),
      ...(casRejected.length > 0 ? { casRejected } : {}),
      root: localIds.summary(''),
      ...(replyUnavailable.length > 0 ? { unavailable: replyUnavailable } : {}),
    }
    let outgoing = candidate
    if (httpSyncPayloadBytes(candidate) > maxResponseBytes) {
      // Try the four small continuation-header shapes. Reserving an unnecessary flag can
      // make an otherwise valid boundary-sized item appear impossible. A page is valid
      // only when its reserved flags cover every kind of entry it actually deferred.
      try {
        let failure = new Error('HTTP_SYNC_RESPONSE_TOO_LARGE'), selected: HttpSyncPayload | undefined
        for (const [reserveFacts, reserveCas] of [[false, false], [false, true], [true, false], [true, true]] as const) {
          let page: HttpSyncPayload
          try {
            page = pageHttpSyncPayload({ ...candidate, ...(more || reserveFacts ? { more: true } : {}), ...(reserveCas ? { casMore: true } : {}) }, maxResponseBytes)
          } catch (error) { failure = error instanceof Error ? error : failure; continue }
          const deferredFacts = more || page.ranges.length < replyRanges.length || page.want.length < replyWant.length ||
            page.push.length < boundedPush.length || (page.unavailable?.length ?? 0) < replyUnavailable.length
          const deferredCas = (page.casPush?.length ?? 0) < casNodes.length
          if ((deferredFacts && !more && !reserveFacts) || (deferredCas && !reserveCas)) continue
          const { more: _more, casMore: _casMore, ...body } = page
          selected = { ...body, ...(deferredFacts ? { more: true } : {}), ...(deferredCas ? { casMore: true } : {}) }
          break
        }
        if (selected === undefined) throw failure
        outgoing = selected
      } catch (error) {
        return new Response(JSON.stringify({ error: error instanceof Error ? error.message : 'HTTP_SYNC_RESPONSE_TOO_LARGE' }), {
          status: 422, headers: { ...extraHeaders, 'Content-Type': 'application/json' },
        })
      }
    }
    // A store may prefetch authorized descendants after the requested roots. Keep that
    // optimization without letting supplements displace a requested node or consume more
    // than the wire's shared count/byte limits. Omitted supplements are not outstanding wants.
    const replyCas = [...(outgoing.casPush ?? [])]
    for (const node of casByHash.values()) {
      if (replyCas.length >= 256) break
      if (requestedCas.has(node.hash)) continue
      const next = { ...outgoing, casPush: [...replyCas, node] }
      if (httpSyncPayloadBytes(next) > maxResponseBytes) continue
      replyCas.push(node)
    }
    if (replyCas.length > 0) outgoing = { ...outgoing, casPush: replyCas }
    const reply = encodeHttpSyncPayload(outgoing)
    if (reply.byteLength > maxResponseBytes) return new Response('HTTP_SYNC_RESPONSE_TOO_LARGE', { status: 422, headers: extraHeaders })
    const headers = new Headers(options.headers)
    headers.set('Content-Type', HTTP_SYNC_V3_MEDIA_TYPE)
    headers.set('Cache-Control', 'no-store')
    headers.set('X-Content-Type-Options', 'nosniff')
    return new Response(reply.slice(), { status: 200, headers })
  }
}

export interface HttpSyncClientOptions {
  readonly fetch?: typeof fetch
  readonly headers?: Readonly<Record<string, string>> | (() => Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>)
  /** Request budget per `reconcile` call (default 256). */
  readonly maxRounds?: number
  /** Facts pushed per request (default 256, at most 512). */
  readonly maxPushPerRequest?: number
  /** Pushed bytes per request (default 4 MiB). */
  readonly maxPushBytesPerRequest?: number
  /** Complete encoded request budget, including CAS nodes, ids and ranges (default 8 MiB). */
  readonly maxRequestBytes?: number
  /** Re-sends of a retryable refused fact or CAS node per `reconcile` call (default 3). */
  readonly maxRetries?: number
  /** Base backoff before re-sending retryable refusals, doubled per attempt (default 100 ms). */
  readonly retryDelayMs?: number
  /**
   * `deflate-raw` (default): ask for compressed node bodies, and push compressed bodies once the
   * server's reply says it reads them. `none`: plain bodies only.
   */
  readonly compression?: CasCompression
}

export interface HttpSyncLocalFacts {
  readonly ids: FactIdSet
  readonly getFacts: (ids: readonly string[]) => Promise<readonly HttpSyncFactItem[]>
  /**
   * Verify and store facts the server sent; return the ids actually accepted. Only those are
   * added to `ids`, so rejected or unverifiable bytes are never counted as held.
   */
  readonly onReceive: (items: readonly HttpSyncFactItem[], casNodes: readonly MirrorCasNode[]) => Promise<readonly string[]>
  readonly casPush?: readonly MirrorCasNode[]
  readonly casWant?: readonly string[]
  /** Supply CAS nodes the host asks for while reconciling a fact. */
  readonly getCasNodes?: (hashes: readonly string[]) => Promise<readonly MirrorCasNode[]>
  /**
   * Ids known to be missing on the server (for example facts authored locally since the last
   * completed round). They ride in the first request next to the root summary, so one new fact
   * costs one request instead of a range descent.
   */
  readonly optimisticPush?: readonly string[]
  /**
   * Ids this side counts as held without holding them (for example the envelopes an adopted,
   * not yet settled snapshot covers): compared as held, never offered. They are asked for once
   * by id (no range descent) until the server serves them or reports them `unavailable`.
   */
  readonly settled?: Iterable<string>
  /**
   * Ids this side counts as held for good without holding them (the ops a settled adopted frontier
   * covers): compared as held, never offered, never asked for.
   */
  readonly covered?: Iterable<string>
  /**
   * Called before the call returns (also when it fails) when `onReceive` only staged what it
   * accepted: store it now (one merge per call, or per bounded chunk) and return the staged ids
   * that were not stored after all. Any such id fails `converged`.
   */
  readonly flush?: () => Promise<readonly string[]>
  readonly signal?: AbortSignal
}

export interface HttpSyncReconcileResult {
  readonly rounds: number
  readonly pushed: number
  readonly pulled: number
  /** True when the final root fingerprints matched; false when the budget ran out or no progress was possible. */
  readonly converged: boolean
  readonly meta?: Readonly<Record<string, unknown>>
  /**
   * Pushed facts the server still refused after `maxRetries` retryable refusals. They fail
   * `converged`: a later call may deliver them.
   */
  readonly rejected?: readonly HttpSyncRejection[]
  /**
   * Facts of `local.ids` the server refused for good (a non-retryable refusal, such as `auth` for
   * a read-only member's write), in this call or an earlier one on this client. They are left out
   * of the comparison and never offered again until `resetRefused`, so they do not fail
   * `converged`: it then means the server holds everything else this side holds, and this side
   * holds everything the server holds.
   */
  readonly refused?: readonly HttpSyncRejection[]
  /** Pushed CAS nodes the server refused permanently (or after `maxRetries` retryable refusals). */
  readonly casRejected?: readonly HttpSyncCasRejection[]
  /**
   * Ids the server lists as held but cannot serve (`HttpSyncPayload.unavailable`), in this call
   * or an earlier one on this client, that this side does not hold. They count as held in the
   * comparison and are never asked for again until `resetUnavailable`, so they do not fail
   * `converged`: it then means this side holds everything the server can serve.
   */
  readonly unavailable?: readonly string[]
  /** Ids this call pushed that the server took (its reply did not refuse them): now held there. */
  readonly delivered?: readonly string[]
}

export interface HttpSyncClient {
  readonly baseUrl: string
  reconcile(endpoint: HttpSyncEndpoint, local: HttpSyncLocalFacts): Promise<HttpSyncReconcileResult>
  /** Facts the server refused for good on this client (`HttpSyncReconcileResult.refused`), per endpoint. */
  refused(endpoint: HttpSyncEndpoint): readonly HttpSyncRejection[]
  /**
   * Forget the facts the server refused for good (one endpoint, or both), so the next `reconcile`
   * compares and offers them again. Call it when the author's standing may have changed (its
   * membership or roles): a fact refused for `auth` may be accepted now.
   */
  resetRefused(endpoint?: HttpSyncEndpoint): void
  /** Ids the server reported it cannot serve on this client (`HttpSyncReconcileResult.unavailable`), per endpoint. */
  unavailable(endpoint: HttpSyncEndpoint): readonly string[]
  /**
   * Forget the ids the server reported unavailable (one endpoint, or both), so the next `reconcile`
   * asks for them again. Call it when what the server serves this side may have changed (its
   * membership or roles).
   */
  resetUnavailable(endpoint?: HttpSyncEndpoint): void
}

/**
 * Binary CBOR sync-v3 HTTP client implementing O(d · log16(N)) range-fingerprint reconciliation.
 *
 * It runs passes from the root summary until the root fingerprints match. Within a pass, ranges,
 * pushes and wants beyond the per-request limits are queued for the next request; a server
 * reply marked `more` (it held something back) starts another pass. A pass that moves nothing
 * new ends the call with `converged: false` instead of looping.
 *
 * A local set of at most `ROOT_ID_LIST_MAX` ids opens each pass with the ids themselves (an `ids`
 * range at the root, part of v3 since its first version, so every v3 handler answers it): the
 * reply pushes every fact the client lacks (up to the reply limits, else `more`) and wants every
 * fact the server lacks, so a fresh device's small mailbox settles in one round trip.
 *
 * One new fact on either side settles in a single request: the client sends facts it knows the
 * server lacks (`optimisticPush`) with the root summary, the server pushes a sole surplus fact it
 * can name from the fingerprints (`soleSurplus`), and every reply carries the server's root so
 * matching roots end the call without a confirming request.
 *
 * The client remembers, per endpoint, the facts the server refused for good (non-retryable
 * refusals) and leaves them out of every later comparison and offer until `resetRefused`, so a
 * fact the server never stores neither fails `converged` nor is pushed again every round. Likewise
 * it remembers the ids the server lists but cannot serve (`unavailable`) and counts them as held
 * until `resetUnavailable`, so a host's tombstones neither fail `converged` nor are asked for again.
 * Ids this side lists but `getFacts` cannot produce (held in name only: superseded admission
 * evidence) that the server lacks are left out of the comparison too, so they never fail `converged`.
 */
export function createHttpSyncClient(baseUrl: string, options: HttpSyncClientOptions = {}): HttpSyncClient {
  const base = baseUrl.replace(/\/+$/u, '')
  const doFetch = options.fetch ?? fetch
  const maxRounds = options.maxRounds ?? 256
  const maxPush = Math.min(options.maxPushPerRequest ?? 256, HTTP_SYNC_MAX_ITEMS)
  const maxPushBytes = options.maxPushBytesPerRequest ?? 4 * 1024 * 1024
  const maxRequestBytes = options.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes <= 0) throw new RangeError('HTTP_SYNC_REQUEST_LIMIT_INVALID')
  const maxRetries = options.maxRetries ?? 3
  const retryDelayMs = options.retryDelayMs ?? 100
  const headersFor = async (): Promise<Readonly<Record<string, string>>> =>
    typeof options.headers === 'function' ? await options.headers() : options.headers ?? {}
  const refusedByEndpoint: Record<HttpSyncEndpoint, Map<string, HttpSyncRejection>> = { control: new Map(), mailbox: new Map() }
  // Ids `local.ids` lists that `getFacts` cannot produce (held in name only, such as superseded
  // admission evidence whose body was dropped) and the server lacks: left out of the comparison,
  // like a refusal for good, until this side delivers the body or stops listing the id.
  const withheldByEndpoint: Record<HttpSyncEndpoint, Set<string>> = { control: new Set(), mailbox: new Set() }
  const unavailableByEndpoint: Record<HttpSyncEndpoint, Set<string>> = { control: new Set(), mailbox: new Set() }
  const compression = options.compression ?? 'deflate-raw'
  // Pushes stay plain until a reply says the server reads compressed bodies.
  let serverReadsCompressed = false

  return {
    baseUrl: base,
    refused: endpoint => [...refusedByEndpoint[endpoint].values()],
    resetRefused(endpoint) {
      if (endpoint === undefined) { refusedByEndpoint.control.clear(); refusedByEndpoint.mailbox.clear() }
      else refusedByEndpoint[endpoint].clear()
    },
    unavailable: endpoint => [...unavailableByEndpoint[endpoint]],
    resetUnavailable(endpoint) {
      if (endpoint === undefined) { unavailableByEndpoint.control.clear(); unavailableByEndpoint.mailbox.clear() }
      else unavailableByEndpoint[endpoint].clear()
    },
    async reconcile(endpoint, local) {
      let result: HttpSyncReconcileResult
      try {
        result = await reconcileOnce(endpoint, local)
      } catch (error) {
        await local.flush?.().catch(() => undefined)
        throw error
      }
      const lost = await local.flush?.() ?? []
      return lost.length === 0 ? result : { ...result, converged: false }
    },
  }

  async function reconcileOnce(endpoint: HttpSyncEndpoint, local: HttpSyncLocalFacts): Promise<HttpSyncReconcileResult> {
    let rounds = 0, pushed = 0, pulled = 0
    let lastMeta: Readonly<Record<string, unknown>> | undefined
    let pendingCasPush: readonly MirrorCasNode[] = local.casPush ?? [], pendingCasWant = local.casWant ?? []
    const answeredCas = new Set<string>()
    const summaries: ReconcileRange[] = [], lists: ReconcileRange[] = []
    const pushQueue = new Set<string>(), wantQueue = new Set<string>()
    // The comparison view `ids` is `local.ids`, or a copy while it differs: without the facts the
    // server refused for good, with the ids it cannot serve and the ids this side counts as
    // settled (both held in name only: never offered).
    const refused = refusedByEndpoint[endpoint], unavailable = unavailableByEndpoint[endpoint], withheld = withheldByEndpoint[endpoint]
    for (const id of withheld) if (!local.ids.has(id)) withheld.delete(id)
    const settled = new Set<string>()
    for (const id of local.settled ?? []) if (!local.ids.has(id)) settled.add(id)
    const covered = new Set<string>()
    for (const id of local.covered ?? []) if (!local.ids.has(id) && !settled.has(id)) covered.add(id)
    let ids = local.ids
    const nameOnly = (id: string): boolean => (unavailable.has(id) || settled.has(id) || covered.has(id)) && !local.ids.has(id)
    const rebuild = (): void => {
      const view = new FactIdSet()
      for (const id of local.ids.ids('')) if (!refused.has(id) && !withheld.has(id)) view.add(id)
      for (const id of unavailable) view.add(id)
      for (const id of settled) view.add(id)
      for (const id of covered) view.add(id)
      ids = view
    }
    if (unavailable.size > 0 || settled.size > 0 || covered.size > 0 || withheld.size > 0 || [...refused.keys()].some(id => local.ids.has(id))) rebuild()
    // Settled ids are asked for once by id; those the server cannot serve come back `unavailable`.
    for (const id of settled) if (!unavailable.has(id)) wantQueue.add(id)
    for (const id of local.optimisticPush ?? []) if (ids.has(id) && !nameOnly(id)) pushQueue.add(id)
    // Retryable refusals wait here (with backoff) and are re-sent; permanent ones are reported.
    const retryFacts = new Set<string>()
    let retryCas: MirrorCasNode[] = []
    const attempts = new Map<string, number>()
    const rejected = new Map<string, HttpSyncRejection>(), casRejected = new Map<string, HttpSyncCasRejection>()
    const delivered = new Set<string>()
    let backoffMs = 0
    const retry = (key: string, retryable: boolean | undefined): boolean => {
      const n = (attempts.get(key) ?? 0) + 1
      attempts.set(key, n)
      if (retryable !== true || n > maxRetries) return false
      backoffMs = Math.max(backoffMs, retryDelayMs * 2 ** (n - 1))
      return true
    }
    const refusedHeld = (): HttpSyncRejection[] => [...refused.values()].filter(r => local.ids.has(r.id))
    const unavailableHeld = (): string[] => [...unavailable].filter(id => !local.ids.has(id))
    const finish = (converged: boolean): HttpSyncReconcileResult => ({
      rounds, pushed, pulled, converged,
      ...(lastMeta === undefined ? {} : { meta: lastMeta }),
      ...(rejected.size > 0 ? { rejected: [...rejected.values()] } : {}),
      ...(casRejected.size > 0 ? { casRejected: [...casRejected.values()] } : {}),
      ...(refusedHeld().length > 0 ? { refused: refusedHeld() } : {}),
      ...(unavailableHeld().length > 0 ? { unavailable: unavailableHeld() } : {}),
      ...(delivered.size > 0 ? { delivered: [...delivered] } : {}),
    })

    while (rounds < maxRounds) {
      // ---- one pass, starting from the root ----
      // A small set sends its ids themselves as the root range (a v3 `ids` range at prefix ''),
      // so the server answers with everything either side lacks in one round trip; a larger
      // set starts from the root summary and descends.
      const rootList: ReconcileRange | undefined = ids.count('') <= ROOT_ID_LIST_MAX ? { prefix: '', ids: ids.ids('') } : undefined
      if (rootList !== undefined && httpSyncPayloadBytes({ format: 'chronolog-http-sync/v3', ranges: [rootList], push: [], want: [] }) <= maxRequestBytes) lists.push(rootList)
      else summaries.push(ids.summary(''))
      let passRounds = 0, progress = 0, more = false, exchanged = false, newlyRefused = false
      const queued = (): number => summaries.length + lists.length + pushQueue.size + wantQueue.size + pendingCasPush.length + pendingCasWant.length
      while (queued() + retryFacts.size + retryCas.length > 0 && rounds < maxRounds) {
        local.signal?.throwIfAborted()
        if (queued() === 0) {
          // Only refused items are left: back off, then re-send them.
          await sleep(backoffMs, local.signal)
          backoffMs = 0
          for (const id of retryFacts) pushQueue.add(id)
          retryFacts.clear()
          pendingCasPush = retryCas
          retryCas = []
        }
        rounds++; passRounds++
        const ranges = summaries.splice(0, CLIENT_SUMMARIES_PER_REQUEST)
        ranges.push(...lists.splice(0, HTTP_SYNC_MAX_RANGES - ranges.length))
        const pushIds = take(pushQueue, maxPush)
        const want = take(wantQueue, HTTP_SYNC_MAX_ITEMS)
        const offeredPush: HttpSyncFactItem[] = []
        let pushBytes = 0
        const produced = new Set<string>()
        for (const item of pushIds.length > 0 ? await local.getFacts(pushIds) : []) {
          produced.add(item.id)
          if (offeredPush.length > 0 && pushBytes + item.bytes.byteLength > maxPushBytes) { pushQueue.add(item.id); continue }
          offeredPush.push(item); pushBytes += item.bytes.byteLength
        }
        // An id this side lists but cannot produce: the server lacks it and never will get it
        // from here. Compare without it, or the roots never match (`converged` stays false).
        let withheldNow = false
        for (const id of pushIds) if (!produced.has(id) && local.ids.has(id) && !withheld.has(id)) { withheld.add(id); withheldNow = true }
        if (withheldNow) { rebuild(); newlyRefused = true }
        const page = pageHttpSyncPayload({
          format: 'chronolog-http-sync/v3',
          ranges,
          push: offeredPush,
          want,
          casPush: pendingCasPush.slice(0, 256).map(node => casTransferBody(node, serverReadsCompressed)),
          casWant: pendingCasWant.slice(0, 256),
          ...(compression === 'none' ? {} : { casEncodings: ['deflate-raw'] as const }),
        }, maxRequestBytes)
        for (const range of ranges.slice(page.ranges.length).reverse()) ('ids' in range ? lists : summaries).unshift(range)
        for (const id of want.slice(page.want.length)) wantQueue.add(id)
        for (const item of offeredPush.slice(page.push.length)) pushQueue.add(item.id)
        const pushItems = page.push, sentCas = page.casPush ?? [], sentCasWant = page.casWant ?? []
        const body = encodeHttpSyncPayload(page)
        if (body.byteLength > maxRequestBytes) throw new Error('HTTP_SYNC_REQUEST_TOO_LARGE')

        const resp = await doFetch(`${base}/sync/${endpoint}`, {
          method: 'POST',
          headers: { ...await headersFor(), 'Content-Type': HTTP_SYNC_V3_MEDIA_TYPE },
          body: body.slice(),
          ...(local.signal === undefined ? {} : { signal: local.signal }),
        })
        if (!resp.ok) {
          const failure = new Error(`HTTP_SYNC_FAILED:${resp.status}`) as Error & { status?: number; retryAfterMs?: number }
          failure.status = resp.status
          const retryAfter = retryAfterMs(resp.headers.get('Retry-After'))
          if (retryAfter !== undefined) failure.retryAfterMs = retryAfter
          throw failure
        }
        const reply = decodeHttpSyncPayload(new Uint8Array(await resp.arrayBuffer()))
        if (compression !== 'none' && reply.casEncodings?.includes('deflate-raw') === true) serverReadsCompressed = true
        if (reply.meta !== undefined) lastMeta = reply.meta
        if (reply.more === true) more = true
        if (reply.more === true) {
          // A wanted settled fact is already in the comparison root. If its body was held
          // back by reply pagination, range reconciliation cannot rediscover it for us.
          const answered = new Set([...reply.push.map(item => item.id), ...(reply.unavailable ?? [])])
          for (const id of page.want) if (!answered.has(id)) wantQueue.add(id)
        }
        // Only now is the request delivered: refused nodes and facts are never counted as sent.
        pendingCasPush = pendingCasPush.slice(sentCas.length)
        pendingCasWant = pendingCasWant.slice(sentCasWant.length)
        if (reply.casMore === true) {
          const received = new Set((reply.casPush ?? []).map(node => node.hash))
          pendingCasWant = [...new Set([...pendingCasWant, ...sentCasWant.filter(hash => !received.has(hash))])]
        }
        for (const node of sentCas) answeredCas.add(node.hash)
        const casWant = reply.meta?.casWant
        if (local.getCasNodes !== undefined && Array.isArray(casWant)) {
          const pending = new Set(pendingCasPush.map(node => node.hash))
          const hashes = [...new Set(casWant.filter((hash): hash is string =>
            typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash) && !answeredCas.has(hash) && !pending.has(hash)))].slice(0, 256)
          if (hashes.length > 0) pendingCasPush = [...pendingCasPush, ...await local.getCasNodes(hashes)]
        }
        const sentById = new Map(sentCas.map(node => [node.hash, node]))
        let casStored = sentCas.length
        for (const r of reply.casRejected ?? []) {
          const node = sentById.get(r.hash)
          if (node === undefined) continue
          casStored--
          if (retry(`cas:${r.hash}`, r.retryable)) retryCas.push(node)
          else casRejected.set(r.hash, { hash: r.hash, code: r.code, ...(r.retryable === true ? { retryable: true } : {}) })
        }
        const pushedIds = new Set(pushItems.map(item => item.id))
        let refusedNow = false
        const refusedIds = new Set((reply.rejected ?? []).map(r => r.id))
        for (const id of pushedIds) if (!refusedIds.has(id)) delivered.add(id)
        for (const r of reply.rejected ?? []) {
          if (!pushedIds.has(r.id)) continue
          if (retry(`fact:${r.id}`, r.retryable)) retryFacts.add(r.id)
          else if (r.retryable === true) rejected.set(r.id, { id: r.id, code: r.code, retryable: true })
          else { refused.set(r.id, { id: r.id, code: r.code }); refusedNow = true }
        }
        // Compare the rest of the call without the facts refused for good.
        if (refusedNow) { rebuild(); newlyRefused = true }
        // Ids the server cannot serve count as held from now on (and are not asked for again).
        let unavailableNow = 0
        for (const id of reply.unavailable ?? []) {
          if (local.ids.has(id) || unavailable.has(id)) continue
          unavailable.add(id); wantQueue.delete(id); unavailableNow++
          if (ids === local.ids) rebuild()
          else ids.add(id)
        }
        progress += unavailableNow
        pushed += pushItems.length
        progress += Math.min(pushItems.length, reply.accepted ?? 0) + Math.max(0, casStored)

        if (reply.push.length > 0 || (reply.casPush?.length ?? 0) > 0) {
          const offered = new Set(reply.push.map(item => item.id))
          const accepted = (await local.onReceive(reply.push, reply.casPush ?? [])).filter(id => offered.has(id) && (!ids.has(id) || nameOnly(id)))
          // A refused fact the server now holds (another author delivered it) is refused no longer;
          // an id held in name only (settled, unavailable) is now held for real.
          for (const id of accepted) { refused.delete(id); unavailable.delete(id); withheld.delete(id); ids.add(id); if (ids !== local.ids) local.ids.add(id) }
          pulled += accepted.length; progress += accepted.length
        }
        if (reply.ranges.length > 0 || reply.push.length > 0 || reply.want.length > 0) exchanged = true

        const step = reconcileRanges(ids, reply.ranges)
        for (const range of step.reply) ('ids' in range ? lists : summaries).push(range)
        for (const id of [...reply.want, ...step.push]) if (!rejected.has(id) && !retryFacts.has(id) && !refused.has(id) && !nameOnly(id)) pushQueue.add(id)
        for (const id of step.want) if (!ids.has(id)) wantQueue.add(id)
        // The server's post-request root equals ours and nothing is queued: converged, no confirming request.
        if (reply.root !== undefined && sameSummary(reply.root, ids.summary('')) && queued() + retryFacts.size + retryCas.length === 0) {
          return finish(rejected.size === 0 && casRejected.size === 0)
        }
      }
      if (queued() + retryFacts.size + retryCas.length > 0) break // budget exhausted mid-pass
      // A single round with nothing exchanged means the root fingerprints matched.
      if (passRounds === 1 && !exchanged && !more) return finish(rejected.size === 0 && casRejected.size === 0)
      // Nothing new can move (rejected or unverifiable facts). A pass that refused facts for good
      // changed the comparison, so the next pass, without them, may still converge.
      if (progress === 0 && !newlyRefused) break
    }
    return finish(false)
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve() }, ms)
    const onAbort = (): void => { clearTimeout(timer); reject(signal?.reason ?? new Error('ABORTED')) }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function take(queue: Set<string>, count: number): string[] {
  const out: string[] = []
  for (const id of queue) { if (out.length >= count) break; out.push(id) }
  for (const id of out) queue.delete(id)
  return out
}

/** `Retry-After` as milliseconds (delta-seconds or an HTTP date), capped at 5 minutes. */
export function retryAfterMs(value: string | null, nowMs = Date.now()): number | undefined {
  if (value === null || value.trim() === '') return undefined
  const seconds = /^\d+$/u.test(value.trim()) ? Number(value.trim()) : (Date.parse(value) - nowMs) / 1000
  if (!Number.isFinite(seconds)) return undefined
  return Math.min(300_000, Math.max(0, Math.round(seconds * 1000)))
}
