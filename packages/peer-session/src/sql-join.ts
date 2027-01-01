/**
 * Read-only cross-domain SQLite join over pinned committed snapshots (`LogReadView.sqlJoin`,
 * `docs/CROSS_DOMAIN.md §3.1`).
 *
 * Mounts each requested topic's committed SQLite-CAS DB (`{ dbRoot }`) into an
 * ephemeral in-memory `sqlite-cas` instance under `"<alias>__<table>"` and rewrites unquoted
 * `<alias>.<table>` table references outside SQL literals before running the query strictly in
 * `mode: 'readonly'`. Runs portably on Node, Browsers, and Cloudflare Workers with zero write-path
 * coupling or host-native code.
 */
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, type CasPartition } from '@chronolog/records'
import type { StateSnapshot } from './log-session-types.js'

const ALIAS_RE = /^[A-Za-z][A-Za-z0-9_]*$/u

/** The topics to join, each under the alias that the statement has for it. */
export type SqlJoinSources = Readonly<Record<string, string>>

export interface SqlJoinResult<T = Record<string, unknown>> {
  readonly columns: readonly string[]
  readonly rows: readonly T[]
}

export interface SqlJoinCacheStats {
  readonly hits: number
  readonly misses: number
  readonly size: number
}

interface CachedJoinDb {
  readonly db: {
    query(sql: string, params?: readonly JsonValue[]): { readonly columns: readonly string[]; readonly rows: readonly (readonly JsonValue[])[] }
    close(): void
  }
  readonly knownTables: ReadonlyMap<string, ReadonlySet<string>>
}

const MAX_SQL_JOIN_CACHE_ENTRIES = 8

/**
 * Bounded LRU cache of ephemeral read-only joined SQLite-CAS instances keyed by the exact sorted
 * `(alias, topic, dbRoot)` tuple. Keeps repeated reactive `createLiveView` / dashboard
 * cross-domain joins sub-millisecond while snapshots are unchanged.
 */
export class SqlJoinCache {
  readonly #entries = new Map<string, CachedJoinDb>()
  #closed = false
  #hits = 0
  #misses = 0

  get(key: string): CachedJoinDb | undefined {
    const found = this.#entries.get(key)
    if (found === undefined) {
      this.#misses++
      return undefined
    }
    this.#hits++
    this.#entries.delete(key)
    this.#entries.set(key, found)
    return found
  }

  set(key: string, entry: CachedJoinDb): void {
    // A join that was still loading when its session closed
    if (this.#closed) { entry.db.close(); return }
    const prev = this.#entries.get(key)
    if (prev !== undefined) {
      this.#entries.delete(key)
      try { prev.db.close() } catch { /* ignore */ }
    } else if (this.#entries.size >= MAX_SQL_JOIN_CACHE_ENTRIES) {
      const oldestKey = this.#entries.keys().next().value!
      const oldest = this.#entries.get(oldestKey)
      this.#entries.delete(oldestKey)
      try { oldest?.db.close() } catch { /* ignore */ }
    }
    this.#entries.set(key, entry)
  }

  close(): void {
    this.#closed = true
    for (const entry of this.#entries.values()) {
      try { entry.db.close() } catch { /* ignore */ }
    }
    this.#entries.clear()
  }

  stats(): SqlJoinCacheStats {
    return { hits: this.#hits, misses: this.#misses, size: this.#entries.size }
  }
}

function rewriteTableCreateSql(ddl: string, origTable: string, newTable: string): string {
  const escaped = origTable.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
  const re = new RegExp(`(CREATE\\s+(?:TEMP(?:ORARY)?\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?)(?:"${escaped}"|\`${escaped}\`|\\[${escaped}\\]|${escaped})\\b`, 'iu')
  return ddl.replace(re, `$1"${newTable}"`)
}

/**
 * Rewrite `<alias>.<table>` references outside SQL string literals, quoted names and comments
 * into `"<alias>__<table>"` so callers can write natural schema-qualified SQL joins.
 */
function rewriteQualifiedRefs(sql: string, pairs: ReadonlyMap<string, ReadonlySet<string>>): string {
  let out = ''
  let i = 0
  while (i < sql.length) {
    const ch = sql[i]!
    // String literal or quoted name
    if (ch === "'" || ch === '"' || ch === '`') {
      let j = i + 1
      while (j < sql.length) {
        if (sql[j] === ch && sql[j + 1] === ch) { j += 2; continue }
        if (sql[j] === ch) { j++; break }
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
  snapshot: StateSnapshot,
  domainOf: (topic: string) => string,
  domainPartition: (domain: string) => CasPartition,
  sources: SqlJoinSources,
  sql: string,
  params: readonly JsonValue[] = [],
  cache?: SqlJoinCache,
): Promise<SqlJoinResult<T>> {
  const entries = Object.entries(sources)
  if (entries.length === 0) throw new Error('SQL_JOIN_EMPTY_SOURCES')

  // Validate aliases, and extract immutable `dbRoot` refs first so cache lookups do zero WASM work.
  const resolved: Array<{ readonly alias: string; readonly domain: string; readonly topic: string; readonly rawDbRoot: string }> = []
  for (const [alias, topic] of entries) {
    if (!ALIAS_RE.test(alias)) throw new Error(`SQL_JOIN_INVALID_ALIAS:${alias}`)
    const domain = domainOf(topic), topicState = snapshot.domains.get(domain)?.states.get(topic) ?? null
    if (topicState === null || typeof topicState !== 'object' || typeof (topicState as { dbRoot?: unknown }).dbRoot !== 'string') {
      throw new Error(`SQL_JOIN_NOT_SQLITE:${topic}`)
    }
    resolved.push({ alias, domain, topic, rawDbRoot: (topicState as { readonly dbRoot: string }).dbRoot })
  }

  const runOnDb = (entry: CachedJoinDb): SqlJoinResult<T> => {
    const rewrittenSql = rewriteQualifiedRefs(sql, entry.knownTables)
    const res = entry.db.query(rewrittenSql, params)
    const mapped = res.rows.map(row => {
      const obj: Record<string, JsonValue> = {}
      for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]!] = row[i] ?? null
      return obj as T
    })
    return { columns: res.columns, rows: mapped }
  }

  const cacheKey = resolved
    .map(r => `${r.alias}=${r.topic}@${r.rawDbRoot}`)
    .sort()
    .join('\0')
  const cached = cache?.get(cacheKey)
  if (cached !== undefined) return runOnDb(cached)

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

  for (const { alias, domain, rawDbRoot } of resolved) {
    const dbRoot = parseCasRef(rawDbRoot)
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
      const virtualPrefixes: string[] = []
      const tableDefs: Array<{ readonly name: string; readonly createSql: string }> = []
      for (const row of schemaRes.rows) {
        const name = typeof row[0] === 'string' ? row[0] : ''
        const createSql = typeof row[1] === 'string' ? row[1] : ''
        if (!name || !createSql) continue
        if (/^\s*CREATE\s+VIRTUAL\s+TABLE\b/iu.test(createSql)) {
          virtualPrefixes.push(`${name}_`)
          continue
        }
        tableDefs.push({ name, createSql })
      }
      for (const { name, createSql } of tableDefs) {
        // Skip internal shadow tables owned by FTS5 / sqlite-vec virtual tables
        if (virtualPrefixes.some(p => name.startsWith(p))) continue
        aliasSet.add(name)
        aliasSet.add(name.toLowerCase())
        const escapedName = name.replace(/"/gu, '""')
        const data = handle.query(`SELECT * FROM "${escapedName}"`)
        // Exclude generated columns (`GENERATED ALWAYS AS (...)`) from INSERT copy
        const generatedCols = new Set<string>()
        for (const m of createSql.matchAll(/["`[]?([A-Za-z_][A-Za-z0-9_]*)["`\]]?\s+[^,]*?\bGENERATED\s+ALWAYS\s+AS\b/giu)) {
          if (m[1]) generatedCols.add(m[1].toLowerCase())
        }
        if (generatedCols.size > 0) {
          const keepIdx = data.columns.map((c, idx) => generatedCols.has(c.toLowerCase()) ? -1 : idx).filter(idx => idx >= 0)
          extracted.push({
            alias,
            table: name,
            ddl: createSql,
            columns: keepIdx.map(idx => data.columns[idx]!),
            rows: data.rows.map(r => keepIdx.map(idx => r[idx]!)),
          })
        } else {
          extracted.push({
            alias,
            table: name,
            ddl: createSql,
            columns: data.columns,
            rows: data.rows,
          })
        }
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
  let keepOpen = false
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
    const entry: CachedJoinDb = { db: joinDb, knownTables }
    const result = runOnDb(entry)
    if (cache !== undefined) {
      cache.set(cacheKey, entry)
      keepOpen = true
    }
    return result
  } finally {
    if (!keepOpen) joinDb.close()
  }
}
