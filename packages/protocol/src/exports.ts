/**
 * Declarative state-tree exports (docs/STATE_TREE.md §5, docs/CROSS_DOMAIN.md §2.2).
 *
 * Exports project bounded maps, ordered lists, or SQLite query outputs into `export/<topic>/<name>`
 * under a domain's state root so individual rows can be proved via `shown` (open or ZK) without
 * exposing unrelated columns, tables, or neighbour keys in private domains.
 */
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

export function isPlainObject(v: unknown): v is Record<string, unknown> {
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
