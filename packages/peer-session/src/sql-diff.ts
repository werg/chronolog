/**
 * Row-level diffs of SQLite databases and the row guards that keep a change to the rows it saw:
 * pure helpers shared by SQL branches (`sql-extensions.ts`, `log-sql-branch.ts`), free of the
 * SQLite runtime so passive entries can load them.
 */
import { setOwn } from '@chronolog/canonical'
import type { MerkleDbDiff } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'

export interface TableRowDiff {
  readonly table: string
  readonly keyColumns: readonly string[]
  readonly inserted: readonly Record<string, JsonValue>[]
  readonly updated: readonly {
    readonly key: Record<string, JsonValue>
    readonly before: Record<string, JsonValue>
    readonly after: Record<string, JsonValue>
  }[]
  readonly deleted: readonly Record<string, JsonValue>[]
}

export interface SqlBranchDiff {
  readonly baseRoot: string | null
  readonly branchRoot: string | null
  readonly merkle: MerkleDbDiff
  readonly tables: readonly TableRowDiff[]
}

/** A table's rows as a diff reads them, with the columns that key them (its primary key, else its first column). */
export interface SqlTableSnapshot {
  readonly columns: readonly string[]
  readonly pkColumns: readonly string[]
  readonly rows: readonly Record<string, JsonValue>[]
}

export const EMPTY_TABLE: SqlTableSnapshot = { columns: [], pkColumns: [], rows: [] }

/** The rows of `table` inserted, updated and deleted from `before` to `after`, by key; null when none. */
export function diffTableRows(table: string, before: SqlTableSnapshot, after: SqlTableSnapshot): TableRowDiff | null {
  const keyColumns = after.pkColumns.length > 0 ? after.pkColumns : before.pkColumns
  const keyFor = (row: Record<string, JsonValue>): string => JSON.stringify(keyColumns.map(k => row[k] ?? null))
  const keyObjFor = (row: Record<string, JsonValue>): Record<string, JsonValue> => {
    const out: Record<string, JsonValue> = {}
    for (const k of keyColumns) setOwn(out, k, row[k] ?? null)
    return out
  }
  const beforeMap = new Map<string, Record<string, JsonValue>>()
  for (const r of before.rows) beforeMap.set(keyFor(r), r)
  const afterMap = new Map<string, Record<string, JsonValue>>()
  for (const r of after.rows) afterMap.set(keyFor(r), r)
  const inserted: Record<string, JsonValue>[] = []
  const updated: { key: Record<string, JsonValue>; before: Record<string, JsonValue>; after: Record<string, JsonValue> }[] = []
  const deleted: Record<string, JsonValue>[] = []
  for (const [k, afterRow] of afterMap) {
    const beforeRow = beforeMap.get(k)
    if (beforeRow === undefined) inserted.push(afterRow)
    else if (JSON.stringify(beforeRow) !== JSON.stringify(afterRow)) updated.push({ key: keyObjFor(afterRow), before: beforeRow, after: afterRow })
  }
  for (const [k, beforeRow] of beforeMap) if (!afterMap.has(k)) deleted.push(beforeRow)
  return inserted.length > 0 || updated.length > 0 || deleted.length > 0 ? { table, keyColumns, inserted, updated, deleted } : null
}

/**
 * Row guards for applying `tables`' changes later (`chronolog/sql` preconditions): each updated
 * or deleted row is still the one the diff started from, by its `_last_op_id` stamp when it has
 * one (`based_on_row`), else by its values (`row_matches`, updates only).
 */
export function sqlRowGuards(tables: readonly TableRowDiff[]): JsonValue[] {
  const preconditions: JsonValue[] = []
  for (const tbl of tables) {
    for (const upd of tbl.updated) {
      preconditions.push(typeof upd.before._last_op_id === 'string'
        ? { kind: 'based_on_row', table: tbl.table, where: upd.key, lastOpId: upd.before._last_op_id }
        : { kind: 'row_matches', table: tbl.table, where: upd.key, expect: upd.before })
    }
    for (const del of tbl.deleted) {
      const where: Record<string, JsonValue> = {}
      for (const k of tbl.keyColumns) setOwn(where, k, del[k] ?? null)
      if (typeof del._last_op_id === 'string') preconditions.push({ kind: 'based_on_row', table: tbl.table, where, lastOpId: del._last_op_id })
    }
  }
  return preconditions
}

