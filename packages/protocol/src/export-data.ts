/** Makes the rows of a declared export (`exports.ts`). Its own import: a session loads it when a state root has exports. */
import { hexToBytes } from '@chronolog/canonical'
import { isPlainObject, MAX_EXPORT_ROWS, type ExportData, type TopicExportSpec } from './exports.js'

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
