import { createSqliteCasDriver } from 'chronolog-db'
import { casRef, diffMerklePageRoots, parseCasRef, ContentAddressedStore, MemoryBytesStore, type CasPartition } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import type { SqliteBuiltinDriver, SqliteDbHandle, SqliteExecOptions, SqliteExecResult, SqliteQueryResult } from '@chronolog/materializer'
import { EMPTY_TABLE, diffTableRows, sqlRowGuards, type SqlBranchDiff, type SqlTableSnapshot, type TableRowDiff } from './sql-diff.js'

export type { SqlBranchDiff, TableRowDiff } from './sql-diff.js'

export interface SqlBranchProposal {
  readonly topic: string
  readonly baseRoot: string | null
  readonly branchRoot: string | null
  readonly statements: readonly { readonly sql: string; readonly params: readonly JsonValue[] }[]
  readonly preconditions: readonly JsonValue[]
  readonly diff: SqlBranchDiff
}

export interface SqlBranch {
  readonly topic: string
  readonly baseRoot: string | null
  exec(sql: string, params?: readonly JsonValue[], options?: SqliteExecOptions): SqliteExecResult
  query(sql: string, params?: readonly JsonValue[]): SqliteQueryResult
  commitBranch(): string
  diff(): SqlBranchDiff
  toProposal(options?: { readonly withRowGuards?: boolean }): SqlBranchProposal
  close(): void
}

function quoteIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`
}

function listUserTables(db: SqliteDbHandle): string[] {
  const res = db.query(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' AND name NOT LIKE '_chronolog_%' ORDER BY name",
    [],
  )
  return res.rows.map(r => (typeof r[0] === 'string' ? r[0] : ''))
}

function readTableSnapshot(db: SqliteDbHandle, table: string): SqlTableSnapshot {
  const qTable = quoteIdent(table)
  const res = db.query(`SELECT * FROM ${qTable}`, [])
  const cols = res.columns
  const pkCols: string[] = []
  try {
    const info = db.query(`PRAGMA table_info(${qTable})`, [])
    const pkEntries = info.rows
      .filter(r => Number(r[5]) > 0)
      .sort((a, b) => Number(a[5]) - Number(b[5]))
      .map(r => (typeof r[1] === 'string' ? r[1] : ''))
    pkCols.push(...pkEntries)
  } catch { /* ignore */ }
  const keyCols = pkCols.length > 0 ? pkCols : (cols.length > 0 ? [cols[0]!] : [])
  const rows = res.rows.map(row => {
    const obj: Record<string, JsonValue> = {}
    for (let i = 0; i < cols.length; i++) obj[cols[i]!] = row[i] ?? null
    return obj
  })
  return { columns: cols, pkColumns: keyCols, rows }
}

/**
 * Open a zero-copy O(1) SQLite branch backed by an in-memory OverlayCas.
 * Mutations stay strictly isolated in RAM, can be diffed against baseRoot by table & row,
 * and can be exported as a guarded proposal for human approval or direct submission.
 */
export function openSqlBranch(options: {
  readonly topic: string
  readonly baseRoot: string | null
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly driver: SqliteBuiltinDriver
  readonly actor: string
}): SqlBranch {
  const overlayCas = options.cas.createOverlay({ readThrough: true })
  const recordedStatements: { readonly sql: string; readonly params: readonly JsonValue[] }[] = []
  let closed = false
  let currentBranchRoot: string | null = options.baseRoot

  let db: SqliteDbHandle | null = null
  const openCurrentDb = (): SqliteDbHandle => {
    if (db === null) {
      db = options.driver.openDb({
        dbRoot: currentBranchRoot === null ? null : parseCasRef(currentBranchRoot),
        cas: overlayCas,
        partition: options.partition,
        actor: options.actor,
        opId: '0'.repeat(64),
        opTimeMs: BigInt(Date.now()),
        readOnly: false,
        onMissingCas: (hash) => { throw new Error(`SQL_BRANCH_MISSING_CAS:${hash}`) },
      })
    }
    return db
  }

  const ensureOpen = (): void => {
    if (closed) throw new Error('SQL_BRANCH_CLOSED')
  }

  const commitBranch = (): string => {
    ensureOpen()
    if (db !== null) {
      currentBranchRoot = casRef(db.commit())
      db = null
    }
    return currentBranchRoot ?? ''
  }

  const computeDiff = (): SqlBranchDiff => {
    ensureOpen()
    const branchRoot = commitBranch() || null
    const merkle = diffMerklePageRoots(overlayCas, options.baseRoot === null ? null : parseCasRef(options.baseRoot), branchRoot === null ? null : parseCasRef(branchRoot), 'any')
    if (merkle.totalChangedPages === 0) {
      return { baseRoot: options.baseRoot, branchRoot, merkle, tables: [] }
    }

    const baseDb = options.driver.openDb({
      dbRoot: options.baseRoot === null ? null : parseCasRef(options.baseRoot),
      cas: options.cas,
      partition: options.partition,
      actor: options.actor,
      opId: '0'.repeat(64),
      opTimeMs: 0n,
      readOnly: true,
      onMissingCas: (hash) => { throw new Error(`SQL_BRANCH_MISSING_CAS:${hash}`) },
    })
    const branchDb = options.driver.openDb({
      dbRoot: branchRoot === null ? null : parseCasRef(branchRoot),
      cas: overlayCas,
      partition: options.partition,
      actor: options.actor,
      opId: '0'.repeat(64),
      opTimeMs: 0n,
      readOnly: true,
      onMissingCas: (hash) => { throw new Error(`SQL_BRANCH_MISSING_CAS:${hash}`) },
    })

    try {
      const baseTables = new Set(options.baseRoot === null ? [] : listUserTables(baseDb))
      const branchTables = new Set(branchRoot === null ? [] : listUserTables(branchDb))
      const allTables = [...new Set([...baseTables, ...branchTables])].sort()
      const tableDiffs: TableRowDiff[] = []

      for (const table of allTables) {
        const d = diffTableRows(table,
          baseTables.has(table) ? readTableSnapshot(baseDb, table) : EMPTY_TABLE,
          branchTables.has(table) ? readTableSnapshot(branchDb, table) : EMPTY_TABLE)
        if (d !== null) tableDiffs.push(d)
      }

      return { baseRoot: options.baseRoot, branchRoot, merkle, tables: tableDiffs }
    } finally {
      baseDb.close()
      branchDb.close()
    }
  }

  return {
    topic: options.topic,
    baseRoot: options.baseRoot,
    exec(sql, params = [], execOptions = { mode: 'user' }) {
      ensureOpen()
      const res = openCurrentDb().exec(sql, params, execOptions)
      recordedStatements.push({ sql, params: params.slice() })
      return res
    },
    query(sql, params = []) {
      ensureOpen()
      return openCurrentDb().query(sql, params)
    },
    commitBranch,
    diff: computeDiff,
    toProposal(proposalOpts = {}) {
      const diff = computeDiff()
      const preconditions = proposalOpts.withRowGuards !== false ? sqlRowGuards(diff.tables) : []
      return {
        topic: options.topic,
        baseRoot: options.baseRoot,
        branchRoot: diff.branchRoot,
        statements: recordedStatements.slice(),
        preconditions,
        diff,
      }
    },
    close() {
      if (closed) return
      closed = true
      if (db !== null) {
        db.close()
        db = null
      }
    },
  }
}

export interface FederatedSqlSource {
  readonly session: {
    query(name: string, input?: unknown): Promise<{ readonly value: unknown }>
  }
  readonly topic: string
  /** Optional allowlist of tables to mount from this source; defaults to all user tables. */
  readonly tables?: readonly string[]
}

/**
 * Execute a zero-trust read-only SQL query (including JOINs & CTEs) across multiple separate
 * encrypted Chronolog sessions locally without sharing encryption keys or exposing data to any host.
 * Each source's tables are mounted as "<alias>__<table>" in an ephemeral read-only sqlite-cas workspace.
 */
export async function queryFederatedSql(
  sources: Readonly<Record<string, FederatedSqlSource>>,
  sql: string,
  params: readonly JsonValue[] = [],
  options: { readonly format?: 'rows' | 'objects'; readonly driver?: SqliteBuiltinDriver } = {},
): Promise<{
  readonly columns: readonly string[]
  readonly rows: readonly (readonly JsonValue[])[] | readonly Record<string, JsonValue>[]
  readonly mountedTables: readonly string[]
}> {
  const driver = options.driver ?? await createSqliteCasDriver()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const db = driver.openDb({
    dbRoot: null,
    cas,
    partition: 'private',
    actor: '0'.repeat(64),
    opId: '0'.repeat(64),
    opTimeMs: 0n,
    readOnly: false,
    onMissingCas: (h) => { throw new Error(`FEDERATED_SQL_MISSING:${h}`) },
  })

  const mountedTables: string[] = []
  try {
    for (const [alias, src] of Object.entries(sources)) {
      if (!/^[A-Za-z][A-Za-z0-9_]*$/u.test(alias)) {
        throw new Error(`FEDERATED_SQL_INVALID_ALIAS:${alias}`)
      }
      let tableNames: string[]
      if (src.tables !== undefined && src.tables.length > 0) {
        tableNames = [...src.tables]
      } else {
        const listed = (await src.session.query(src.topic, { query: 'tables', arguments: {} })).value as {
          readonly tables?: readonly { readonly name: string; readonly type: string }[]
        }
        tableNames = (listed?.tables ?? []).filter(t => t.type === 'table').map(t => t.name)
      }

      for (const tbl of tableNames) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/u.test(tbl)) continue
        const data = (await src.session.query(src.topic, { query: 'sql', arguments: {
          sql: `SELECT * FROM ${quoteIdent(tbl)}`,
        } })).value as SqliteQueryResult
        if (!data || !Array.isArray(data.columns) || data.columns.length === 0) continue
        const mountedName = `${alias}__${tbl}`
        const colDefs = data.columns.map((c: string) => quoteIdent(c)).join(', ')
        db.exec(`CREATE TABLE ${quoteIdent(mountedName)} (${colDefs})`, [], { mode: 'admin' })
        if (data.rows.length > 0) {
          const placeholders = data.columns.map(() => '?').join(', ')
          const insertSql = `INSERT INTO ${quoteIdent(mountedName)} VALUES (${placeholders})`
          for (const row of data.rows) {
            db.exec(insertSql, row, { mode: 'admin' })
          }
        }
        mountedTables.push(mountedName)
      }
    }

    const res = db.query(sql, params)
    if (options.format === 'objects') {
      const objRows = res.rows.map(row => {
        const obj: Record<string, JsonValue> = {}
        for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]!] = row[i] ?? null
        return obj
      })
      return { columns: res.columns, rows: objRows, mountedTables }
    }
    return { columns: res.columns, rows: res.rows, mountedTables }
  } finally {
    db.close()
  }
}
