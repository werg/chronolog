/**
 * Declarative state-tree exports (docs/STATE_TREE.md §5, docs/CROSS_DOMAIN.md §2.2).
 *
 * Exports project bounded maps, ordered lists, or SQLite query outputs into `export/<topic>/<name>`
 * under a domain's state root so individual rows can be proved via `shown` (open or ZK) without
 * exposing unrelated columns, tables, or neighbour keys in private domains.
 */
import { hexToBytes } from '@chronolog/canonical'
import type { JsonValue } from './json.js'

/** Hard upper bound on rows materialized into a single state-tree export. */
export const MAX_EXPORT_ROWS = 10_000

/** Hard upper bound on named exports declared per topic binding. */
export const MAX_EXPORTS_PER_TOPIC = 32

/** Valid export or field identifier. */
const EXPORT_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/u

export interface TopicExportSpec {
  /** Optional property key inside the topic's JSON state to read rows from (defaults to the whole state). */
  readonly from?: string
  /** Optional query name (or `null` for default query) to execute on the topic instead of reading raw state. */
  readonly query?: string | null
  /** Optional static JSON arguments passed to `query`. */
  readonly input?: JsonValue
  /** Key a flat map by this field's value (`export/<topic>/<name>/<key>`). */
  readonly by?: string
  /** Key a two-level map by `[groupByValue, entryKey]` (`export/<topic>/<name>/<group>/<id>`). */
  readonly groupBy?: string
  /** Order rows ascending by this field into a list (`export/<topic>/<name>/<index>`). */
  readonly order?: string
  /** Keep only the newest `last` items when `order` is set (1..MAX_EXPORT_ROWS). */
  readonly last?: number
  /** Project only these fields from each row (privacy membrane: omits all other fields). */
  readonly fields?: readonly string[]
  /** `'value'` (default plain CBOR/JSON values), `'record64'` (64-byte state-tree `K_record` leaves), or `'balance16'` (16-byte fixed-width `u96 LE || 0[4]` leaves for ZK `Shape::Balance`). */
  readonly layout?: 'value' | 'record64' | 'balance16'
}

/** Materialized export committed under `export/<topic>/<name>`. */
export type ExportData =
  | { readonly layout: 'value'; readonly value: unknown }
  | { readonly layout: 'record64'; readonly kind: 'list'; readonly records: readonly Uint8Array[] }
  | { readonly layout: 'record64'; readonly kind: 'map'; readonly records: ReadonlyMap<string, Uint8Array> }

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** Validate a map of export specifications (`config.exports` or module `exports`). Returns null if absent or invalid. */
export function validateTopicExports(raw: unknown): Readonly<Record<string, TopicExportSpec>> | null {
  if (!isPlainObject(raw)) return null
  const entries = Object.entries(raw)
  if (entries.length === 0 || entries.length > MAX_EXPORTS_PER_TOPIC) return null
  const out: Record<string, TopicExportSpec> = {}
  for (const [name, spec] of entries) {
    if (!EXPORT_NAME_RE.test(name) || !isPlainObject(spec)) return null
    const { from, query, input, by, groupBy, order, last, fields, layout } = spec
    if (from !== undefined && (typeof from !== 'string' || from.length === 0)) return null
    if (query !== undefined && query !== null && typeof query !== 'string') return null
    if (from !== undefined && query !== undefined) return null
    if (by !== undefined && (typeof by !== 'string' || by.length === 0)) return null
    if (groupBy !== undefined && (typeof groupBy !== 'string' || groupBy.length === 0)) return null
    if (order !== undefined && (typeof order !== 'string' || order.length === 0)) return null
    const shapeCount = (by !== undefined ? 1 : 0) + (groupBy !== undefined ? 1 : 0) + (order !== undefined ? 1 : 0)
    if (shapeCount > 1) return null
    if (last !== undefined && (typeof last !== 'number' || !Number.isSafeInteger(last) || last < 1 || last > MAX_EXPORT_ROWS)) return null
    if (last !== undefined && order === undefined) return null
    if (fields !== undefined && (!Array.isArray(fields) || fields.length === 0 || !fields.every((f): f is string => typeof f === 'string' && f.length > 0))) return null
    if (layout !== undefined && layout !== 'value' && layout !== 'record64' && layout !== 'balance16') return null
    if ((layout === 'record64' || layout === 'balance16') && groupBy !== undefined) return null
    out[name] = {
      ...(from !== undefined ? { from } : {}),
      ...(query !== undefined ? { query } : {}),
      ...(input !== undefined ? { input: input as JsonValue } : {}),
      ...(by !== undefined ? { by } : {}),
      ...(groupBy !== undefined ? { groupBy } : {}),
      ...(order !== undefined ? { order } : {}),
      ...(typeof last === 'number' ? { last } : {}),
      ...(fields !== undefined ? { fields: [...fields] } : {}),
      ...(layout !== undefined ? { layout } : {}),
    }
  }
  return out
}

interface ExtractedRow {
  readonly key: string
  readonly value: unknown
}

/** Normalize raw SQLite `{ columns, rows }`, arrays, or keyed objects into row items. */
function extractRows(source: unknown): readonly ExtractedRow[] {
  if (source === null || source === undefined) return []
  if (Array.isArray(source)) {
    return (source as readonly unknown[]).map((value, i) => ({ key: String(i), value }))
  }
  if (isPlainObject(source)) {
    // Support chronolog:sqlite `db.query()` result shape `{ columns: string[], rows: unknown[][] }`
    const cols = source['columns']
    const rows = source['rows']
    if (
      Array.isArray(cols)
      && cols.every((c): c is string => typeof c === 'string')
      && Array.isArray(rows)
      && rows.every(r => Array.isArray(r))
      && Object.keys(source).length === 2
    ) {
      return rows.map((row, idx) => {
        const obj: Record<string, unknown> = {}
        for (let i = 0; i < cols.length; i++) obj[cols[i]!] = (row as readonly unknown[])[i] ?? null
        return { key: String(idx), value: obj }
      })
    }
    return Object.entries(source).map(([key, value]) => ({ key, value }))
  }
  return []
}

function projectRow(value: unknown, fields: readonly string[] | undefined): unknown {
  if (fields === undefined || !isPlainObject(value)) return value
  const out: Record<string, unknown> = {}
  for (const field of fields) {
    if (Object.prototype.hasOwnProperty.call(value, field)) out[field] = value[field]
  }
  return out
}

function fieldValue(row: unknown, field: string): unknown {
  return isPlainObject(row) ? row[field] : undefined
}

function scalarString(v: unknown): string {
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v)
  return ''
}

function compareOrder(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b
  const sa = scalarString(a)
  const sb = scalarString(b)
  return sa < sb ? -1 : sa > sb ? 1 : 0
}

function toRecord64(value: unknown): Uint8Array {
  if (value instanceof Uint8Array && value.length === 64) return value
  if (typeof value === 'string' && /^[0-9a-f]{128}$/iu.test(value)) return hexToBytes(value)
  if (isPlainObject(value) && typeof value['record64'] === 'string' && /^[0-9a-f]{128}$/iu.test(value['record64'])) {
    return hexToBytes(value['record64'])
  }
  throw new Error('EXPORT_RECORD64_INVALID: each record64 export row must be 64 bytes (Uint8Array or 128-char hex)')
}

function toBalance16(value: unknown): Uint8Array {
  if (value instanceof Uint8Array && value.length === 16) return value
  if (typeof value === 'string' && /^[0-9a-f]{32}$/iu.test(value)) return hexToBytes(value)
  let n: bigint
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) n = BigInt(value)
  else if (typeof value === 'bigint' && value >= 0n) n = value
  else if (typeof value === 'string' && /^\d+$/u.test(value)) n = BigInt(value)
  else if (isPlainObject(value) && value['balance'] !== undefined) return toBalance16(value['balance'])
  else throw new Error('EXPORT_BALANCE16_INVALID: each balance16 export row must be a non-negative u96 integer or 16-byte balance')
  if (n < 0n || n >= (1n << 96n)) throw new Error('EXPORT_BALANCE16_INVALID: balance out of u96 range')
  const out = new Uint8Array(16)
  for (let i = 0; i < 12; i++) {
    out[i] = Number(n & 0xffn)
    n >>= 8n
  }
  return out
}

/** Deterministically materialize one declared export from raw topic state or query output. */
export function materializeExportData(spec: TopicExportSpec, raw: unknown): ExportData {
  const source = spec.from !== undefined && isPlainObject(raw) ? raw[spec.from] : raw
  let rows = extractRows(source)
  if (spec.order !== undefined) {
    const field = spec.order
    rows = [...rows].sort((a, b) => {
      const cmp = compareOrder(fieldValue(a.value, field), fieldValue(b.value, field))
      return cmp !== 0 ? cmp : (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)
    })
    const limit = spec.last ?? MAX_EXPORT_ROWS
    if (rows.length > limit) rows = rows.slice(rows.length - limit)
  } else if (rows.length > MAX_EXPORT_ROWS) {
    throw new Error(`EXPORT_ROW_LIMIT_EXCEEDED: ${rows.length} > ${MAX_EXPORT_ROWS}`)
  }

  if (spec.layout === 'record64') {
    if (spec.by !== undefined) {
      const map = new Map<string, Uint8Array>()
      for (const row of rows) {
        const k = fieldValue(row.value, spec.by)
        if (k === undefined || k === null) continue
        map.set(scalarString(k), toRecord64(row.value))
      }
      return { layout: 'record64', kind: 'map', records: map }
    }
    return { layout: 'record64', kind: 'list', records: rows.map(r => toRecord64(r.value)) }
  }

  if (spec.layout === 'balance16') {
    const out: Record<string, Uint8Array> = {}
    if (spec.by !== undefined) {
      for (const row of rows) {
        const k = fieldValue(row.value, spec.by)
        if (k === undefined || k === null) continue
        out[scalarString(k)] = toBalance16(row.value)
      }
    } else {
      for (const row of rows) out[row.key] = toBalance16(row.value)
    }
    return { layout: 'value', value: out }
  }

  if (spec.order !== undefined) {
    return { layout: 'value', value: rows.map(r => projectRow(r.value, spec.fields)) }
  }
  if (spec.groupBy !== undefined) {
    const grouped: Record<string, Record<string, unknown>> = {}
    for (const row of rows) {
      const g = fieldValue(row.value, spec.groupBy)
      if (g === undefined || g === null) continue
      const gk = scalarString(g)
      let bucket = grouped[gk]
      if (bucket === undefined) grouped[gk] = bucket = {}
      bucket[row.key] = projectRow(row.value, spec.fields)
    }
    return { layout: 'value', value: grouped }
  }
  if (spec.by !== undefined) {
    const keyed: Record<string, unknown> = {}
    for (const row of rows) {
      const k = fieldValue(row.value, spec.by)
      if (k === undefined || k === null) continue
      keyed[scalarString(k)] = projectRow(row.value, spec.fields)
    }
    return { layout: 'value', value: keyed }
  }
  // Plain passthrough (projected if fields specified)
  if (Array.isArray(source)) return { layout: 'value', value: rows.map(r => projectRow(r.value, spec.fields)) }
  const out: Record<string, unknown> = {}
  for (const row of rows) out[row.key] = projectRow(row.value, spec.fields)
  return { layout: 'value', value: out }
}
