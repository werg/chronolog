import type { KernelInterpretation } from './interpretation-program.js'
import type { KeyExposure } from './key-exposure.js'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import type { ExecutionState, JsonValue, OperationVisibility } from '@chronolog/protocol'

/** One committed operation outcome as kept by the kernel (and its materialized cache). */
export interface EmittedKernelEvent {
  /** Stable logical effect identity; independent of the selected signed attempt or revision. */
  readonly id: string
  readonly opId: string
  readonly eventOrdinal: number
  readonly topic: string
  readonly payload: JsonValue
  readonly author: string
  readonly operationId: string
  readonly authorTimestampMs: bigint
}

export interface KernelOperationOutcome {
  /** An identical logical request resolved to its already recorded result without new effects. */
  readonly retryOf?: string
  readonly opId: string
  /** Target of the original signed operation (a raw followed operation keeps its source log). */
  readonly logId: string
  readonly author: string
  readonly operationId: string
  readonly authorTimestampMs: bigint
  readonly visibility: OperationVisibility
  readonly outcome: 'accepted' | 'rejected'
  readonly rejectionCode: string | null
  readonly rejectionDetail?: string
  readonly conflictRecorded?: boolean
  readonly events: readonly EmittedKernelEvent[]
}

/**
 * Exported kernel state: enough to resume materialization without replaying history.
 *
 * `frontierOpIds` are ops already folded into `topics` whose inputs are NOT needed (snapshot
 * bootstrap); `orderOpIds`/`outcomes` are the replayable suffix whose inputs must be present
 * locally for an exact restore. A wire snapshot carries an empty suffix (frontier only).
 */
export interface KernelMaterializedCache {
  readonly interpretation?: KernelInterpretation
  readonly keyExposures?: readonly KeyExposure[]
  readonly observationEvidence?: readonly string[]
  readonly v: 5
  readonly logId: string
  readonly blindHostMode: boolean
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
  /**
   * Local availability roots of retained input resources and read dependencies. These do not
   * enter reducer state or confer trust; canonical frontier-only replay outputs always use [].
   */
  readonly retainedRoots: readonly string[]
  /** Combined history digest: the commitment over `historyDigests` (CRDT contract §4). */
  readonly historyDigest: string
  /** Rolling history digest per partition (`public`, `default`, or an opaque key-group id). */
  readonly historyDigests: Readonly<Record<string, string>>
  readonly stateRoot: string
  readonly frontierOpIds: readonly string[]
  readonly frontierMaxTimestampMs: bigint
  /** Exact chronological continuation boundary; absent for a nonchronological plan. */
  readonly frontierLast?: { readonly authorTimestampMs: bigint; readonly author: string; readonly opId: string }
  readonly orderOpIds: readonly string[]
  readonly outcomes: readonly KernelOperationOutcome[]
  /**
   * Outcome archive: CAS hashes of `encodeOutcomePage` pages holding, in canonical order, the
   * outcomes of the LAST `archivedCount` ops of `frontierOpIds` (ops this kernel folded out of its
   * suffix). Frontier ops before them came from an adopted snapshot and have no outcomes.
   */
  readonly archive?: readonly string[]
  readonly archivedCount?: number
  /**
   * Fold checkpoints (CAS nodes `chronolog-fold-checkpoint/v2`), ascending by archive position:
   * a late op that sorts before folded history rewinds to the nearest one at or before it.
   */
  readonly checkpoints?: readonly FoldCheckpointRef[]
}

/** A stored fold checkpoint: its node, archive position, last folded op and frontier max timestamp. */
export interface FoldCheckpointRef {
  readonly hash: string
  readonly pos: number
  readonly last: { readonly authorTimestampMs: bigint; readonly author: string; readonly opId: string }
  readonly maxTs: bigint
}

/** One archived outcome page: outcomes plus the key group each encrypted op belonged to. */
export interface OutcomePage {
  readonly outcomes: readonly KernelOperationOutcome[]
  readonly groups: readonly (string | null)[]
}

type OutcomeRow = [number, number, string, string, number, string | null, string | null, [string, number, string, JsonValue][], string | null]

const MAGIC = 0x434c4d43 // 'CLMC'
const FORMAT = 8

const F_ENCRYPTED = 1
const F_REJECTED = 2
const F_CONFLICT = 4

/**
 * Compact binary encoding of a KernelMaterializedCache:
 *   u32 magic | u8 format | u32 headerLen | header JSON | u32 frontierCount | 32B ids |
 *   u32 orderCount | 32B ids | u32 outcomesLen | outcomes JSON
 * Op ids are raw 32-byte values; outcomes are positional tuples with an author table, so the
 * encoding is O(N) bytes with no per-op hex or keys, and decoding is one native JSON.parse.
 */
export function encodeMaterializedCache(cache: KernelMaterializedCache): Uint8Array {
  const authors: string[] = [], logIds: string[] = []
  const authorOf = tableIndex(authors), logOf = tableIndex(logIds)
  const outcomes = cache.outcomes.map(o => outcomeRow(o, authorOf, logOf))
  const header = utf8(JSON.stringify({
    ...(cache.keyExposures?.length ? {keyExposures:cache.keyExposures} : {}),
    ...(cache.observationEvidence?.length ? { observationEvidence: cache.observationEvidence } : {}),
    ...(cache.interpretation === undefined ? {} : { interpretation: cache.interpretation }),
    logId: cache.logId,
    blindHostMode: cache.blindHostMode,
    topics: cache.topics,
    executionState: cache.executionState,
    retainedRoots: cache.retainedRoots,
    historyDigest: cache.historyDigest,
    historyDigests: cache.historyDigests,
    stateRoot: cache.stateRoot,
    frontierMaxTimestampMs: cache.frontierMaxTimestampMs.toString(),
    ...(cache.frontierLast === undefined ? {} : { frontierLast: { ...cache.frontierLast, authorTimestampMs: cache.frontierLast.authorTimestampMs.toString() } }),
    ...(cache.archive === undefined || cache.archive.length === 0 ? {} : { archive: cache.archive, archivedCount: cache.archivedCount ?? 0 }),
    ...(cache.checkpoints === undefined || cache.checkpoints.length === 0 ? {} : {
      checkpoints: cache.checkpoints.map(c => [c.hash, c.pos, c.last.authorTimestampMs.toString(), c.last.author, c.last.opId, c.maxTs.toString()]),
    }),
    authors,
    logIds,
  }))
  const body = utf8(JSON.stringify(outcomes))
  const total = 4 + 1 + 4 + header.length + 4 + 32 * cache.frontierOpIds.length + 4 + 32 * cache.orderOpIds.length + 4 + body.length
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  let at = 0
  view.setUint32(at, MAGIC); at += 4
  out[at++] = FORMAT
  view.setUint32(at, header.length); at += 4
  out.set(header, at); at += header.length
  for (const ids of [cache.frontierOpIds, cache.orderOpIds]) {
    view.setUint32(at, ids.length); at += 4
    for (const id of ids) { out.set(hexToBytes(id), at); at += 32 }
  }
  view.setUint32(at, body.length); at += 4
  out.set(body, at)
  return out
}

/** Decode encodeMaterializedCache output; returns null for any other or malformed input. */
export function decodeMaterializedCache(bytes: Uint8Array): KernelMaterializedCache | null {
  try {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    let at = 0
    if (view.getUint32(at) !== MAGIC) return null
    at += 4
    if (bytes[at++] !== FORMAT) return null
    const text = new TextDecoder('utf-8', { fatal: true })
    const headerLen = view.getUint32(at); at += 4
    const header = JSON.parse(text.decode(bytes.subarray(at, at + headerLen))) as {
      interpretation?: KernelInterpretation
      keyExposures?: KeyExposure[]
      observationEvidence?: string[]
      logId: string; blindHostMode: boolean; topics: Record<string, JsonValue>; executionState: ExecutionState; retainedRoots: string[]
      historyDigest: string; historyDigests: Record<string, string>; stateRoot: string; frontierMaxTimestampMs: string
      frontierLast?: { authorTimestampMs: string; author: string; opId: string }
      archive?: string[]; archivedCount?: number; authors: string[]; logIds: string[]
      checkpoints?: [string, number, string, string, string, string][]
    }
    if (header.executionState === null || typeof header.executionState !== 'object' || Array.isArray(header.executionState) ||
        Object.entries(header.executionState).some(([partition, ref]) =>
          (partition !== 'public' && partition !== 'default' && !/^[0-9a-f]{64}$/u.test(partition)) ||
          (header.blindHostMode && partition !== 'public') || typeof ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(ref))) return null
    if (!validRetainedRoots(header.retainedRoots)) return null
    if (header.observationEvidence !== undefined && (!Array.isArray(header.observationEvidence) || header.observationEvidence.some(ref => typeof ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(ref)))) return null
    at += headerLen
    const readIds = (): string[] => {
      const count = view.getUint32(at); at += 4
      if (at + count * 32 > bytes.length) throw new Error('CACHE_TRUNCATED')
      const ids = new Array<string>(count)
      for (let i = 0; i < count; i++) { ids[i] = bytesToHex(bytes.subarray(at, at + 32)); at += 32 }
      return ids
    }
    const frontierOpIds = readIds()
    const orderOpIds = readIds()
    const bodyLen = view.getUint32(at); at += 4
    if (at + bodyLen !== bytes.length) return null
    const rows = JSON.parse(text.decode(bytes.subarray(at, at + bodyLen))) as OutcomeRow[]
    if (!Array.isArray(rows) || rows.length !== orderOpIds.length) return null
    if (!Array.isArray(header.authors) || !Array.isArray(header.logIds)) return null
    const outcomes: KernelOperationOutcome[] = rows.map((row, i) => outcomeOfRow(row, orderOpIds[i]!, header.authors, header.logIds))
    const archive = Array.isArray(header.archive) ? header.archive.filter(h => typeof h === 'string') : []
    const archivedCount = archive.length === 0 ? 0 : header.archivedCount ?? -1
    if (!Number.isSafeInteger(archivedCount) || archivedCount < 0 || archivedCount > frontierOpIds.length) return null
    const checkpoints: FoldCheckpointRef[] = []
    for (const row of Array.isArray(header.checkpoints) ? header.checkpoints : []) {
      const [hash, pos, ts, author, opId, maxTs] = row
      // Strictly ascending; position 0 is an adopted snapshot frontier (`restoreSnapshotFrontier`).
      if (typeof hash !== 'string' || !Number.isSafeInteger(pos) || pos < 0 || pos <= (checkpoints.at(-1)?.pos ?? -1) || pos > archivedCount) return null
      checkpoints.push({ hash, pos, last: { authorTimestampMs: BigInt(ts), author, opId }, maxTs: BigInt(maxTs) })
    }
    return {
      v: 5,
      ...(header.interpretation === undefined ? {} : { interpretation: header.interpretation }),
      ...(header.keyExposures === undefined ? {} : {keyExposures:header.keyExposures}),
      ...(header.observationEvidence === undefined ? {} : { observationEvidence: header.observationEvidence }),
      logId: header.logId,
      blindHostMode: header.blindHostMode,
      topics: header.topics,
      executionState: header.executionState,
      retainedRoots: header.retainedRoots,
      historyDigest: header.historyDigest,
      historyDigests: header.historyDigests,
      stateRoot: header.stateRoot,
      frontierOpIds,
      frontierMaxTimestampMs: BigInt(header.frontierMaxTimestampMs),
      ...(header.frontierLast === undefined ? {} : { frontierLast: { ...header.frontierLast, authorTimestampMs: BigInt(header.frontierLast.authorTimestampMs) } }),
      orderOpIds,
      outcomes,
      ...(archive.length === 0 ? {} : { archive, archivedCount }),
      ...(checkpoints.length === 0 ? {} : { checkpoints }),
    }
  } catch {
    return null
  }
}

/** Availability metadata is validated without loading its possibly private CAS graph. */
export function validRetainedRoots(value: unknown): value is readonly string[] {
  if (!Array.isArray(value)) return false
  let previous = ''
  for (const hash of value as readonly unknown[]) {
    if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/u.test(hash) || hash <= previous) return false
    previous = hash
  }
  return true
}

function tableIndex(values: string[]): (value: string) => number {
  const indexes = new Map<string, number>()
  return value => {
    let index = indexes.get(value)
    if (index === undefined) { index = values.length; values.push(value); indexes.set(value, index) }
    return index
  }
}

function outcomeRow(o: KernelOperationOutcome, authorOf: (hex: string) => number, logOf: (hex: string) => number): OutcomeRow {
  const flags = (o.visibility === 'encrypted' ? F_ENCRYPTED : 0) | (o.outcome === 'rejected' ? F_REJECTED : 0) | (o.conflictRecorded === true ? F_CONFLICT : 0)
  return [
    authorOf(o.author), logOf(o.logId), o.operationId, o.authorTimestampMs.toString(), flags, o.rejectionCode, o.rejectionDetail ?? null,
    o.events.map(e => [e.id, e.eventOrdinal, e.topic, e.payload]),
    o.retryOf ?? null,
  ]
}

function outcomeOfRow(row: OutcomeRow, opId: string, authors: readonly string[], logIds: readonly string[]): KernelOperationOutcome {
  const [authorIdx, logIdx, operationId, ts, flags, rejectionCode, rejectionDetail, events, retryOf] = row
  const author = authors[authorIdx]
  if (typeof author !== 'string') throw new Error('CACHE_AUTHOR_INVALID')
  const logId = logIds[logIdx]
  if (typeof logId !== 'string' || !/^[0-9a-f]{64}$/u.test(logId)) throw new Error('CACHE_LOG_TARGET_INVALID')
  const authorTimestampMs = BigInt(ts)
  return {
    opId,
    ...(retryOf === null ? {} : { retryOf }),
    logId,
    author,
    operationId,
    authorTimestampMs,
    visibility: (flags & F_ENCRYPTED) !== 0 ? 'encrypted' : 'public',
    outcome: (flags & F_REJECTED) !== 0 ? 'rejected' : 'accepted',
    rejectionCode,
    ...(rejectionDetail === null ? {} : { rejectionDetail }),
    ...((flags & F_CONFLICT) !== 0 ? { conflictRecorded: true } : {}),
    events: events.map(([id, eventOrdinal, topic, payload]) => {
      if (!/^[0-9a-f]{64}$/u.test(id)) throw new Error('CACHE_EFFECT_ID_INVALID')
      return { id, opId, eventOrdinal, topic, payload, author, operationId, authorTimestampMs }
    }),
  }
}

const PAGE_TAG = 'chronolog-outcome-page/v4'

/** Encode archived outcomes (with their key groups) as one immutable CAS page (JSON, utf-8). */
export function encodeOutcomePage(page: OutcomePage): Uint8Array {
  const authors: string[] = [], logIds: string[] = []
  const authorOf = tableIndex(authors), logOf = tableIndex(logIds)
  const rows = page.outcomes.map(o => outcomeRow(o, authorOf, logOf))
  return utf8(JSON.stringify({ tag: PAGE_TAG, ids: page.outcomes.map(o => o.opId), groups: page.groups, authors, logIds, rows }))
}

/** Decode an encodeOutcomePage page; null for any other or malformed input. */
export function decodeOutcomePage(bytes: Uint8Array): OutcomePage | null {
  try {
    const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as { tag?: unknown; ids?: unknown; groups?: unknown; authors?: unknown; logIds?: unknown; rows?: unknown }
    if (raw.tag !== PAGE_TAG || !Array.isArray(raw.ids) || !Array.isArray(raw.groups) || !Array.isArray(raw.authors) || !Array.isArray(raw.logIds) || !Array.isArray(raw.rows)) return null
    const ids = raw.ids as string[], rows = raw.rows as OutcomeRow[], groups = raw.groups as (string | null)[]
    if (rows.length !== ids.length || groups.length !== ids.length) return null
    return { outcomes: rows.map((row, i) => outcomeOfRow(row, ids[i]!, raw.authors as string[], raw.logIds as string[])), groups }
  } catch {
    return null
  }
}
