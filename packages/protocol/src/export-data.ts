/** Makes the rows of a declared export (`exports.ts`). Its own import: a session loads it when a state root has exports. */
import { hexToBytes } from '@chronolog/canonical'
import { isPlainObject, MAX_EXPORT_ROWS, type ExportData, type TopicExportSpec } from './exports.js'

interface ExtractedRow {
  readonly key: string
  readonly value: unknown
}

/**
 * Normalize raw SQLite `{ columns, rows }`, arrays, or keyed objects into row items. They come in one order on every device: that of the list, or for
 * the members of an object that of their names, since how an object's members lie depends on whether it was folded here or read from storage.
 */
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
    return Object.keys(source).sort().map(key => ({ key, value: source[key] }))
  }
  return []
}

function projectRow(value: unknown, fields: readonly string[] | undefined): unknown {
  if (fields === undefined || !isPlainObject(value)) return value
  return Object.fromEntries(fields.filter(field => Object.hasOwn(value, field)).map(field => [field, value[field]]))
}

function fieldValue(row: unknown, field: string): unknown {
  return isPlainObject(row) && Object.hasOwn(row, field) ? row[field] : undefined
}

function scalarString(v: unknown): string {
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v)
  return ''
}

/**
 * Nothing to order by comes first, then numbers by their value, then text. Comparing a number with a text as texts would
 * put 9 before 10, 10 before '5' and '5' before 9, and how a sort ends on such an order is the engine's own affair.
 */
function compareOrder(a: unknown, b: unknown): number {
  if (isNumeric(a) && isNumeric(b)) return a < b ? -1 : a > b ? 1 : 0
  const sa = scalarString(a)
  const sb = scalarString(b)
  const ranks = rankOf(a, sa) - rankOf(b, sb)
  return ranks !== 0 ? ranks : sa < sb ? -1 : sa > sb ? 1 : 0
}
const isNumeric = (v: unknown): v is number | bigint => typeof v === 'number' || typeof v === 'bigint'
const rankOf = (v: unknown, text: string): number => text === '' ? 0 : isNumeric(v) ? 1 : 2

/** The 64 bytes that `value` stands for, or null. */
function toRecord64(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array && value.length === 64) return value
  if (typeof value === 'string' && /^[0-9a-f]{128}$/iu.test(value)) return hexToBytes(value)
  if (isPlainObject(value) && typeof value['record64'] === 'string' && /^[0-9a-f]{128}$/iu.test(value['record64'])) {
    return hexToBytes(value['record64'])
  }
  return null
}

/** The leaf of an amount below 2^96, or null for anything else. */
function toBalance16(value: unknown): Uint8Array | null {
  const leaf = value instanceof Uint8Array ? value : typeof value === 'string' && /^[0-9a-f]{32}$/iu.test(value) ? hexToBytes(value) : null
  // Little-endian: the last 4 of its 16 bytes are zeros
  if (leaf !== null) return leaf.length === 16 && leaf.subarray(12).every(byte => byte === 0) ? leaf : null
  let n: bigint
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) n = BigInt(value)
  else if (typeof value === 'bigint' && value >= 0n) n = value
  else if (typeof value === 'string' && /^\d{1,29}$/u.test(value)) n = BigInt(value)
  else if (isPlainObject(value) && value['balance'] !== undefined) return toBalance16(value['balance'])
  else return null
  if (n >= (1n << 96n)) return null
  const out = new Uint8Array(16)
  for (let i = 0; i < 12; i++) {
    out[i] = Number(n & 0xffn)
    n >>= 8n
  }
  return out
}

/**
 * Deterministically materialize one declared export from raw topic state or query output. Its keys are what people wrote
 * (`by`, `groupBy`), so they are collected in maps: on an object, `__proto__` or `constructor` would name what all objects share.
 *
 * Nothing that somebody wrote makes it fail, since a domain with an export that cannot be made would have no root and no checkpoint. A row that
 * does not fit `layout` is left out, as one without the field that `by` or `groupBy` names. Null where there are more rows than an export without
 * `order` may have: then the root has none of that name, and never a part of one, by which a row could be shown to be missing that is there.
 */
export function materializeExportData(spec: TopicExportSpec, raw: unknown): ExportData | null {
  const source = spec.from !== undefined && isPlainObject(raw) ? raw[spec.from] : raw
  let rows = extractRows(source)
  if (spec.order !== undefined) {
    const field = spec.order
    // Of two with the same value the one that came first stays first
    rows = [...rows].sort((a, b) => compareOrder(fieldValue(a.value, field), fieldValue(b.value, field)))
    const limit = spec.last ?? MAX_EXPORT_ROWS
    if (rows.length > limit) rows = rows.slice(rows.length - limit)
  } else if (rows.length > MAX_EXPORT_ROWS) return null

  if (spec.layout === 'record64') {
    if (spec.by !== undefined) {
      const map = new Map<string, Uint8Array>()
      for (const row of rows) {
        const k = fieldValue(row.value, spec.by)
        if (k === undefined || k === null) continue
        const record = toRecord64(row.value)
        if (record !== null) map.set(scalarString(k), record)
      }
      return { layout: 'record64', kind: 'map', records: map }
    }
    return { layout: 'record64', kind: 'list', records: rows.flatMap(r => toRecord64(r.value) ?? []) }
  }

  if (spec.layout === 'balance16') {
    const out = new Map<string, Uint8Array>()
    for (const row of rows) {
      const k = spec.by === undefined ? row.key : fieldValue(row.value, spec.by), balance = toBalance16(row.value)
      if (k !== undefined && k !== null && balance !== null) out.set(scalarString(k), balance)
    }
    return { layout: 'value', value: Object.fromEntries(out) }
  }

  if (spec.order !== undefined) {
    return { layout: 'value', value: rows.map(r => projectRow(r.value, spec.fields)) }
  }
  if (spec.groupBy !== undefined) {
    const grouped = new Map<string, Map<string, unknown>>()
    for (const row of rows) {
      const g = fieldValue(row.value, spec.groupBy)
      if (g === undefined || g === null) continue
      const gk = scalarString(g)
      let bucket = grouped.get(gk)
      if (bucket === undefined) grouped.set(gk, bucket = new Map<string, unknown>())
      bucket.set(row.key, projectRow(row.value, spec.fields))
    }
    return { layout: 'value', value: Object.fromEntries([...grouped].map(([key, bucket]) => [key, Object.fromEntries(bucket)])) }
  }
  if (spec.by !== undefined) {
    const keyed = new Map<string, unknown>()
    for (const row of rows) {
      const k = fieldValue(row.value, spec.by)
      if (k === undefined || k === null) continue
      keyed.set(scalarString(k), projectRow(row.value, spec.fields))
    }
    return { layout: 'value', value: Object.fromEntries(keyed) }
  }
  // Plain passthrough (projected if fields specified)
  if (Array.isArray(source)) return { layout: 'value', value: rows.map(r => projectRow(r.value, spec.fields)) }
  const out = new Map(rows.map(row => [row.key, projectRow(row.value, spec.fields)] as const))
  return { layout: 'value', value: Object.fromEntries(out) }
}
