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

/**
 * Disclosure-scoped clean-fork reconstruction derivation (§8.4).
 *
 * Re-encrypting existing SQLite-CAS pages leaks deleted secrets in freeblocks, unallocated
 * page space and FTS shadow tables. This derivation rebuilds ONLY permitted live schema,
 * rows and FTS indexes into a brand-new empty SQLite-CAS database, guaranteeing zero
 * residual deleted bytes in the child's reachable CAS closure.
 */
export function reconstructCleanForkDb(
  options: CleanForkReconstructionOptions,
): CleanForkReconstructionResult {
  const missingCas = (hash: string): never => {
    throw new Error(`CLEAN_FORK_MISSING_CAS:${hash}`)
  }

  // Step 1: Read schema and live visible rows from source DB, then close it before opening destination
  // (sqlite-cas Emscripten module tracks one active MerklePageFile at a time).
  const schemaEntries: Array<{ type: string; name: string; tblName: string; sql: string }> = []
  const tableSnapshots: Array<{
    readonly name: string
    readonly sql: string
    readonly columns: readonly string[]
    readonly rows: readonly (readonly { readonly value: unknown; readonly isBlob: boolean }[])[]
  }> = []
  const virtualTables = new Set<string>()
  const shadowTables = new Set<string>()

  const srcHandle = options.driver.openDb({
    dbRoot: options.sourceDbRoot,
    cas: options.cas,
    partition: options.sourcePartition ?? 'public',
    readOnly: true,
    actor: 'clean-fork',
    opId: 'clean-fork-read',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const schemaRes = srcHandle.query(
      `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid ASC`,
    )
    for (const row of schemaRes.rows) {
      const type = typeof row[0] === 'string' ? row[0] : ''
      const name = typeof row[1] === 'string' ? row[1] : ''
      const tblName = typeof row[2] === 'string' ? row[2] : ''
      const sql = typeof row[3] === 'string' ? row[3] : ''
      schemaEntries.push({ type, name, tblName, sql })
      if (type === 'table' && /^CREATE\s+VIRTUAL\s+TABLE\b/iu.test(sql)) {
        virtualTables.add(name)
      }
    }

    // SQLite FTS5 / rtree / sqlite-vec shadow suffixes; never drop arbitrary user tables sharing a prefix.
    const SHADOW_SUFFIXES = ['_data', '_idx', '_content', '_docsize', '_config', '_rowid', '_node', '_parent', '_chunks', '_rowids', '_vector_chunks00', '_info']
    const isShadowOfVirtualTable = (tableName: string): boolean => {
      if (shadowTables.has(tableName)) return true
      for (const vt of virtualTables) {
        if (tableName !== vt && SHADOW_SUFFIXES.some(suffix => tableName === `${vt}${suffix}`)) return true
      }
      return false
    }

    const generatedColsOf = (createSql: string): Set<string> => {
      const out = new Set<string>()
      const open = createSql.indexOf('(')
      const close = createSql.lastIndexOf(')')
      if (open < 0 || close <= open) return out
      const body = createSql.slice(open + 1, close)
      for (const part of body.split(',')) {
        if (/\bGENERATED\s+ALWAYS\s+AS\b|\bAS\s*\(/iu.test(part)) {
          const m = /^\s*(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_]*))/u.exec(part)
          const col = m?.[1] ?? m?.[2] ?? m?.[3] ?? m?.[4]
          if (col) out.add(col.toLowerCase())
        }
      }
      return out
    }

    for (const entry of schemaEntries) {
      if (entry.type !== 'table') continue
      if (isShadowOfVirtualTable(entry.name)) continue
      if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
      const generated = virtualTables.has(entry.name) ? new Set<string>() : generatedColsOf(entry.sql)
      const probe = srcHandle.query(`SELECT * FROM ${quoteSqliteIdent(entry.name)} LIMIT 0`)
      const writableCols: string[] = []
      for (const col of probe.columns) {
        if (!generated.has(col.toLowerCase())) writableCols.push(col)
      }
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
      tableSnapshots.push({
        name: entry.name,
        sql: entry.sql,
        columns: writableCols,
        rows: typedRows,
      })
    }
  } finally {
    srcHandle.close()
  }

  // Step 2: Reconstruct ONLY permitted live schema + rows into a brand-new empty SQLite-CAS DB.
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

    const reconstructedSet = new Set(tablesReconstructed)
    for (const entry of schemaEntries) {
      if (entry.type === 'index' || entry.type === 'trigger') {
        if (!reconstructedSet.has(entry.tblName)) continue
        dstHandle.exec(entry.sql)
      } else if (entry.type === 'view') {
        if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
        dstHandle.exec(entry.sql)
      }
    }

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
