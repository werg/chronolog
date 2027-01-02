/** A copy of a SQLite database without what may not be handed on. Loaded when one is made. */
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'

export interface CleanForkSqliteHandle {
  query(sql: string, params?: readonly unknown[]): { readonly columns: readonly string[]; readonly rows: ReadonlyArray<readonly unknown[]> }
  exec(sql: string, params?: readonly unknown[]): unknown
  commit(): string | null
  close(): void
}

export interface CleanForkSqliteDriver {
  openDb(options: {
    readonly dbRoot: string | null
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition
    readonly readOnly: boolean
    readonly actor: string
    readonly opId: string
    readonly opTimeMs: bigint
    readonly onMissingCas: (hash: string) => never
  }): CleanForkSqliteHandle
}

export interface CleanForkReconstructionOptions {
  readonly driver: CleanForkSqliteDriver
  readonly cas: ContentAddressedStore
  readonly sourceDbRoot: string
  /** Optional target CAS store for clean-fork output (defaults to `cas`). */
  readonly targetCas?: ContentAddressedStore
  readonly sourcePartition?: CasPartition
  readonly targetPartition?: CasPartition
  /** Optional allowlist of tables/virtual tables to keep; omits disallowed or removed tables. */
  readonly permittedTables?: ReadonlySet<string>
  /** Optional CAS hash filter for content references reachable from reconstructed rows. */
  readonly permittedContentRefs?: ReadonlySet<string>
}

export interface CleanForkReconstructionResult {
  readonly cleanDbRoot: string
  readonly tablesReconstructed: readonly string[]
  readonly rowsCopied: number
  readonly permittedClosureRoots: readonly string[]
}

function quoteSqliteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`
}

interface SchemaEntry { readonly type: string; readonly name: string; readonly tblName: string; readonly sql: string }

/** What of a schema stands without the tables that are left out. */
interface StandingSchema {
  /** By table, in lower case. SQLite computes these columns, so nothing is written to them. */
  readonly generated: ReadonlyMap<string, ReadonlySet<string>>
  /** Indexes, then views, then triggers, in the order in which they can be made. */
  readonly rest: readonly SchemaEntry[]
}

/**
 * Makes the schema in `db`, which is empty and thrown away, and has SQLite itself say which columns are generated, and which views and triggers name something
 * that isn't there. A view or trigger that is made and dropped again leaves its text in a page, so this is not done in the copy.
 */
function standingSchema(db: CleanForkSqliteHandle, tables: readonly SchemaEntry[], others: readonly SchemaEntry[]): StandingSchema {
  const refusal = (run: () => unknown): string | null => {
    try {
      run()
      return null
    } catch (error) {
      return error instanceof Error ? error.message : String(error)
    }
  }
  const columnsOf = (name: string): readonly string[] => db.query(`SELECT * FROM ${quoteSqliteIdent(name)} LIMIT 0`).columns
  for (const table of tables) db.exec(table.sql)
  const generated = new Map<string, ReadonlySet<string>>()
  for (const { name, sql } of tables) {
    // No column is generated without this word, and most tables don't have it
    if (!/\bAS\b/iu.test(sql) || isVirtualTable(sql)) continue
    generated.set(name.toLowerCase(), new Set(columnsOf(name)
      .filter(column => /generated column/u.test(refusal(() => db.exec(`EXPLAIN UPDATE ${quoteSqliteIdent(name)} SET ${quoteSqliteIdent(column)} = NULL`)) ?? ''))
      .map(column => column.toLowerCase())))
  }

  // A trigger says its table as its author wrote it, in any case
  const names = new Set(tables.map(table => table.name.toLowerCase()))
  const views = others.filter(entry => entry.type === 'view')
  for (const view of views) db.exec(view.sql)
  // Looked at with all views there, since one may be made of others
  const standingViews = views.filter(view => refusal(() => columnsOf(view.name)) === null)
  const viewNames = new Set(standingViews.map(view => view.name.toLowerCase()))

  /** SQLite looks up what a trigger names when it compiles a change of its table. `EXPLAIN` compiles and changes nothing. */
  const stands = (trigger: SchemaEntry): boolean => {
    const on = quoteSqliteIdent(trigger.tblName), computed = generated.get(trigger.tblName.toLowerCase())
    const columns = columnsOf(trigger.tblName).filter(column => computed?.has(column.toLowerCase()) !== true)
    db.exec(trigger.sql)
    const changes = [
      `INSERT INTO ${on} DEFAULT VALUES`,
      `DELETE FROM ${on}`,
      ...(columns.length === 0 ? [] : [`UPDATE ${on} SET ${columns.map(column => `${quoteSqliteIdent(column)} = NULL`).join(', ')}`]),
    ]
    const ok = changes.every(change => {
      const refused = refusal(() => db.exec(`EXPLAIN ${change}`))
      // A view takes only the changes that some trigger does for it
      return refused === null || (viewNames.has(trigger.tblName.toLowerCase()) && /because it is a view/u.test(refused))
    })
    // Each by itself: one that doesn't stand would speak for the others of its table
    db.exec(`DROP TRIGGER ${quoteSqliteIdent(trigger.name)}`)
    return ok
  }
  return {
    generated,
    rest: [
      ...others.filter(entry => entry.type === 'index' && names.has(entry.tblName.toLowerCase())),
      ...standingViews,
      ...others.filter(entry => entry.type === 'trigger' && (names.has(entry.tblName.toLowerCase()) || viewNames.has(entry.tblName.toLowerCase())) && stands(entry)),
    ],
  }
}

const isVirtualTable = (sql: string): boolean => /^CREATE\s+VIRTUAL\s+TABLE\b/iu.test(sql)

/**
 * Disclosure-scoped clean-fork reconstruction derivation (§8.4).
 *
 * Re-encrypting existing SQLite-CAS pages leaks deleted secrets in freeblocks, unallocated
 * page space and FTS shadow tables. This derivation rebuilds ONLY permitted live schema,
 * rows and FTS indexes into a brand-new empty SQLite-CAS database, guaranteeing zero
 * residual deleted bytes in the child's reachable CAS closure.
 *
 * Views and triggers that name a table which is left out are left out too: they would fail, and their text tells of it.
 */
export function reconstructCleanForkDb(
  options: CleanForkReconstructionOptions,
): CleanForkReconstructionResult {
  const missingCas = (hash: string): never => {
    throw new Error(`CLEAN_FORK_MISSING_CAS:${hash}`)
  }

  // One database at a time: the sqlite-cas module tracks one active MerklePageFile
  const withDb = <T>(at: 'source' | 'scratch', use: (db: CleanForkSqliteHandle) => T): T => {
    const db = options.driver.openDb({
      dbRoot: at === 'source' ? options.sourceDbRoot : null,
      cas: options.cas,
      partition: options.sourcePartition ?? 'public',
      readOnly: at === 'source',
      actor: 'clean-fork',
      opId: 'clean-fork-read',
      opTimeMs: 0n,
      onMissingCas: missingCas,
    })
    try {
      return use(db)
    } finally {
      db.close()
    }
  }

  // Step 1: the schema that the copy gets
  const schemaEntries = withDb('source', db => db.query(
    `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid ASC`,
  ).rows.map((row): SchemaEntry => {
    const text = (i: number): string => (typeof row[i] === 'string' ? row[i] : '')
    return { type: text(0), name: text(1), tblName: text(2), sql: text(3) }
  }))
  const virtualTables = schemaEntries.filter(entry => entry.type === 'table' && isVirtualTable(entry.sql)).map(entry => entry.name)
  // SQLite FTS5 / rtree / sqlite-vec shadow suffixes; never drop arbitrary user tables sharing a prefix.
  const SHADOW_SUFFIXES = ['_data', '_idx', '_content', '_docsize', '_config', '_rowid', '_node', '_parent', '_chunks', '_rowids', '_vector_chunks00', '_info']
  const shadowTables = new Set(virtualTables.flatMap(name => SHADOW_SUFFIXES.map(suffix => `${name}${suffix}`)))
  const permitted = (name: string): boolean => options.permittedTables?.has(name) !== false
  const tables = schemaEntries.filter(entry => entry.type === 'table' && !shadowTables.has(entry.name) && permitted(entry.name))
  const standing = withDb('scratch', db => standingSchema(db, tables, schemaEntries.filter(entry => entry.type !== 'table' && (entry.type !== 'view' || permitted(entry.name)))))

  // Step 2: the live visible rows
  const tableSnapshots = withDb('source', srcHandle => tables.map(entry => {
    const generated = standing.generated.get(entry.name.toLowerCase())
    const writableCols = srcHandle.query(`SELECT * FROM ${quoteSqliteIdent(entry.name)} LIMIT 0`).columns
      .filter(col => generated?.has(col.toLowerCase()) !== true)
    let typedRows: { readonly value: unknown; readonly isBlob: boolean }[][] = []
    if (writableCols.length > 0) {
      const selectExprs = writableCols
        .map(col => `typeof(${quoteSqliteIdent(col)}), ${quoteSqliteIdent(col)}`)
        .join(', ')
      const data = srcHandle.query(`SELECT ${selectExprs} FROM ${quoteSqliteIdent(entry.name)}`)
      typedRows = data.rows.map(r => {
        const out: { readonly value: unknown; readonly isBlob: boolean }[] = []
        for (let i = 0; i < writableCols.length; i++) {
          out.push({
            isBlob: r[i * 2] === 'blob',
            value: r[i * 2 + 1]!,
          })
        }
        return out
      })
    }
    return { name: entry.name, sql: entry.sql, columns: writableCols, rows: typedRows }
  }))

  // Step 3: Reconstruct ONLY permitted live schema + rows into a brand-new empty SQLite-CAS DB.
  const dstHandle = options.driver.openDb({
    dbRoot: null,
    cas: options.targetCas ?? options.cas,
    partition: options.targetPartition ?? options.sourcePartition ?? 'public',
    readOnly: false,
    actor: 'clean-fork',
    opId: 'clean-fork-write',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const tablesReconstructed: string[] = []
    let rowsCopied = 0

    for (const snap of tableSnapshots) {
      dstHandle.exec(snap.sql)
      tablesReconstructed.push(snap.name)
      if (snap.columns.length > 0 && snap.rows.length > 0) {
        const colList = snap.columns.map(quoteSqliteIdent).join(', ')
        const plainPlaceholders = snap.columns.map(() => '?').join(', ')
        const plainInsertSql = `INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${plainPlaceholders})`
        for (const r of snap.rows) {
          const hasBlob = r.some(cell => cell.isBlob)
          if (!hasBlob) {
            dstHandle.exec(plainInsertSql, r.map(cell => cell.value))
          } else {
            const valuesSql: string[] = []
            const params: unknown[] = []
            for (const cell of r) {
              if (cell.isBlob && typeof cell.value === 'string' && /^[0-9a-f]*$/iu.test(cell.value)) {
                valuesSql.push(`X'${cell.value}'`)
              } else {
                valuesSql.push('?')
                params.push(cell.value)
              }
            }
            dstHandle.exec(`INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${valuesSql.join(', ')})`, params)
          }
          rowsCopied++
        }
      }
    }

    for (const entry of standing.rest) dstHandle.exec(entry.sql)

    const cleanDbRoot = dstHandle.commit()
    if (!cleanDbRoot) {
      throw new Error('CLEAN_FORK_EMPTY_COMMIT')
    }

    const closure = new Set<string>([cleanDbRoot])
    if (options.permittedContentRefs) {
      for (const ref of options.permittedContentRefs) {
        closure.add(ref)
      }
    }

    return {
      cleanDbRoot,
      tablesReconstructed,
      rowsCopied,
      permittedClosureRoots: [...closure].sort(),
    }
  } finally {
    try {
      dstHandle.close()
    } catch {
      // ignore if already closed by commit/driver
    }
  }
}
