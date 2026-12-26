/**
 * Read-only cross-domain SQLite join over pinned committed snapshots (`LogReadView.sqlJoin`,
 * `docs/CROSS_DOMAIN.md §3.1`).
 *
 * Mounts each requested `(domain, topic)` committed SQLite-CAS DB (`{ dbRoot }`) into an
 * ephemeral in-memory `sqlite-cas` instance under `"<alias>__<table>"` and rewrites unquoted
 * `<alias>.<table>` table references outside SQL literals before running the query strictly in
 * `mode: 'readonly'`. Runs portably on Node, Browsers, and Cloudflare Workers with zero write-path
 * coupling or host-native code.
 */
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, type CasPartition } from '@chronolog/records'
import type { LogSessionSnapshot } from './log-session-types.js'

const ALIAS_RE = /^[A-Za-z][A-Za-z0-9_]*$/u

export type SqlJoinSources = Readonly<Record<string, readonly [domain: string, topic: string]>>

export interface SqlJoinResult<T = Record<string, unknown>> {
  readonly columns: readonly string[]
  readonly rows: readonly T[]
}

function rewriteTableCreateSql(ddl: string, origTable: string, newTable: string): string {
  const escaped = origTable.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
  const re = new RegExp(`(CREATE\\s+(?:TEMP(?:ORARY)?\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?)(?:"${escaped}"|\`${escaped}\`|\\[${escaped}\\]|${escaped})\\b`, 'iu')
  return ddl.replace(re, `$1"${newTable}"`)
}

/**
 * Rewrite `<alias>.<table>` references outside SQL single-quoted string literals and comments
 * into `"<alias>__<table>"` so callers can write natural schema-qualified SQL joins.
 */
function rewriteQualifiedRefs(sql: string, pairs: ReadonlyMap<string, ReadonlySet<string>>): string {
  let out = ''
  let i = 0
  while (i < sql.length) {
    const ch = sql[i]!
    // Single-quoted string literal
    if (ch === "'") {
      let j = i + 1
      while (j < sql.length) {
        if (sql[j] === "'" && sql[j + 1] === "'") { j += 2; continue }
        if (sql[j] === "'") { j++; break }
        j++
      }
      out += sql.slice(i, j)
      i = j
      continue
    }
    // Line comment
    if (ch === '-' && sql[i + 1] === '-') {
      const nl = sql.indexOf('\n', i + 2)
      const end = nl === -1 ? sql.length : nl + 1
      out += sql.slice(i, end)
      i = end
      continue
    }
    // Block comment
    if (ch === '/' && sql[i + 1] === '*') {
      const close = sql.indexOf('*/', i + 2)
      const end = close === -1 ? sql.length : close + 2
      out += sql.slice(i, end)
      i = end
      continue
    }
    // Identifier: potential `alias.table`
    if (/[A-Za-z_]/u.test(ch)) {
      let j = i + 1
      while (j < sql.length && /[A-Za-z0-9_]/u.test(sql[j]!)) j++
      const ident = sql.slice(i, j)
      const tables = pairs.get(ident)
      if (tables !== undefined && sql[j] === '.') {
        let k = j + 1
        while (k < sql.length && /[A-Za-z0-9_]/u.test(sql[k]!)) k++
        const table = sql.slice(j + 1, k)
        if (tables.has(table) || tables.has(table.toLowerCase())) {
          out += `"${ident}__${table}"`
          i = k
          continue
        }
      }
      out += ident
      i = j
      continue
    }
    out += ch
    i++
  }
  return out
}

export async function executeReadOnlySqlJoin<T = Record<string, unknown>>(
  cas: ContentAddressedStore,
  snapshot: LogSessionSnapshot,
  domainPartition: (domain: string) => CasPartition,
  sources: SqlJoinSources,
  sql: string,
  params: readonly JsonValue[] = [],
): Promise<SqlJoinResult<T>> {
  const entries = Object.entries(sources)
  if (entries.length === 0) throw new Error('SQL_JOIN_EMPTY_SOURCES')

  const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
  const driver = await createSqliteCasDriver()

  const extracted: Array<{
    readonly alias: string
    readonly table: string
    readonly ddl: string
    readonly columns: readonly string[]
    readonly rows: readonly (readonly JsonValue[])[]
  }> = []

  const knownTables = new Map<string, Set<string>>()

  for (const [alias, [domain, topic]] of entries) {
    if (!ALIAS_RE.test(alias)) throw new Error(`SQL_JOIN_INVALID_ALIAS:${alias}`)
    const domSnap = snapshot.domains.get(domain)
    if (domSnap === undefined) throw new Error(`SQL_JOIN_UNKNOWN_DOMAIN:${domain}`)
    const topicState = domSnap.states.get(topic)
    if (topicState === null || typeof topicState !== 'object' || typeof (topicState as { dbRoot?: unknown }).dbRoot !== 'string') {
      throw new Error(`SQL_JOIN_NOT_SQLITE:${domain}/${topic}`)
    }
    const dbRoot = parseCasRef((topicState as { readonly dbRoot: string }).dbRoot)
    const handle = driver.openDb({
      cas,
      dbRoot,
      readOnly: true,
      partition: domainPartition(domain),
      actor: '',
      opId: '',
      factId: '',
      opTimeMs: 0n,
      onMissingCas: (hash: string): never => { throw new Error(`SQL_JOIN_MISSING_CAS:${hash}`) },
    })
    try {
      const schemaRes = handle.query(
        `SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY name`,
      )
      const aliasSet = new Set<string>()
      knownTables.set(alias, aliasSet)
      for (const row of schemaRes.rows) {
        const name = typeof row[0] === 'string' ? row[0] : ''
        const createSql = typeof row[1] === 'string' ? row[1] : ''
        if (!name || !createSql) continue
        aliasSet.add(name)
        aliasSet.add(name.toLowerCase())
        const data = handle.query(`SELECT * FROM "${name.replace(/"/gu, '""')}"`)
        extracted.push({
          alias,
          table: name,
          ddl: createSql,
          columns: data.columns,
          rows: data.rows,
        })
      }
    } finally {
      handle.close()
    }
  }

  const ephemeralCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const joinDb = driver.openDb({
    cas: ephemeralCas,
    dbRoot: null,
    readOnly: false,
    partition: 'public',
    actor: '',
    opId: '',
    factId: '',
    opTimeMs: 0n,
    onMissingCas: (hash: string): never => { throw new Error(`SQL_JOIN_MISSING_CAS:${hash}`) },
  })
  try {
    for (const item of extracted) {
      const targetName = `${item.alias}__${item.table}`
      const rewrittenDdl = rewriteTableCreateSql(item.ddl, item.table, targetName)
      joinDb.exec(rewrittenDdl, [], { mode: 'admin', ddl: { createTable: true } })
      if (item.rows.length > 0 && item.columns.length > 0) {
        const colList = item.columns.map(c => `"${c.replace(/"/gu, '""')}"`).join(', ')
        const placeholders = item.columns.map(() => '?').join(', ')
        const insertSql = `INSERT INTO "${targetName}" (${colList}) VALUES (${placeholders})`
        for (const r of item.rows) {
          joinDb.exec(insertSql, [...r], { mode: 'admin' })
        }
      }
    }
    const rewrittenSql = rewriteQualifiedRefs(sql, knownTables)
    const res = joinDb.query(rewrittenSql, params)
    const mapped = res.rows.map(row => {
      const obj: Record<string, JsonValue> = {}
      for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]!] = row[i] ?? null
      return obj as T
    })
    return {
      columns: res.columns,
      rows: mapped,
    }
  } finally {
    joinDb.close()
  }
}
