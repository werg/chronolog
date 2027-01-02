import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { reconstructCleanForkDb } from '@chronolog/derivations/clean-fork'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from './index.js'

function scanCasReachableForAscii(cas: ContentAddressedStore, root: string, needle: string): boolean {
  const needleBytes = utf8(needle)
  const visited = new Set<string>()
  const queue = [root]
  while (queue.length > 0) {
    const hash = queue.shift()!
    if (visited.has(hash)) continue
    visited.add(hash)
    const node = cas.getSync(hash, 'any')
    if (!node) continue
    if (Buffer.from(node.bytes).includes(Buffer.from(needleBytes))) return true
    for (const link of node.links) queue.push(link)
  }
  return false
}

describe('clean-fork SQLite-CAS reconstruction', () => {
  it('strips deleted secrets from SQLite pages, FTS5 tables, and excluded tables', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const SECRET_MARKER = 'TOP_SECRET_DELETED_TOKEN_987654321'
    const FTS_SECRET = 'FTS_SECRET_DELETED_TOKEN_123456789'
    const AUDIT_SECRET = 'PRIVATE_AUDIT_TABLE_SECRET_555555'

    const db = driver.openDb({
      dbRoot: null,
      cas,
      partition: 'public',
      readOnly: false,
      actor: 'alice',
      opId: 'op1',
      opTimeMs: 1n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    db.exec('CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT)')
    db.exec('CREATE VIRTUAL TABLE docs_fts USING fts5(body)')
    db.exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, secret TEXT)')
    db.exec('INSERT INTO docs (id, body) VALUES (1, ?), (2, ?)', [SECRET_MARKER, 'public retained note'])
    db.exec('INSERT INTO docs_fts (body) VALUES (?), (?)', [FTS_SECRET, 'public searchable note'])
    db.exec('INSERT INTO audit_log (id, secret) VALUES (1, ?)', [AUDIT_SECRET])
    db.exec('DELETE FROM docs WHERE id = 1')
    db.exec('DELETE FROM docs_fts WHERE body = ?', [FTS_SECRET])
    const dirtyRoot = db.commit()

    expect(scanCasReachableForAscii(cas, dirtyRoot, SECRET_MARKER)).toBe(true)

    const clean = reconstructCleanForkDb({
      driver,
      cas,
      sourceDbRoot: dirtyRoot,
      permittedTables: new Set(['docs', 'docs_fts']),
    })

    expect(clean.tablesReconstructed).toEqual(['docs', 'docs_fts'])
    expect(clean.rowsCopied).toBe(2)

    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, SECRET_MARKER)).toBe(false)
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, FTS_SECRET)).toBe(false)
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, AUDIT_SECRET)).toBe(false)

    const verifyDb = driver.openDb({
      dbRoot: clean.cleanDbRoot,
      cas,
      partition: 'public',
      readOnly: true,
      actor: 'bob',
      opId: 'op2',
      opTimeMs: 2n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    try {
      const docs = verifyDb.query('SELECT id, body FROM docs')
      expect(docs.rows).toEqual([[2, 'public retained note']])
      const fts = verifyDb.query("SELECT body FROM docs_fts WHERE docs_fts MATCH 'searchable'")
      expect(fts.rows).toEqual([['public searchable note']])
    } finally {
      verifyDb.close()
    }
  })

  it('leaves out views and triggers that name a dropped table, and keeps generated columns, whatever their text looks like', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const open = (dbRoot: string | null) => driver.openDb({
      dbRoot, cas, partition: 'public', readOnly: false, actor: 'alice', opId: 'op1', opTimeMs: 1n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    const db = open(null)
    for (const sql of [
      // Commas in expressions, in a default and in names; a column that only looks generated
      `CREATE TABLE docs (id INTEGER PRIMARY KEY, "a, b" TEXT DEFAULT 'x, y AS (z)', n INT CHECK (n IN (1, 2, 3)), kind TEXT GENERATED ALWAYS AS (coalesce("a, b", 'none', 'AS (')) STORED, twice INT AS (n * 2))`,
      'CREATE TABLE audit_log (id INTEGER PRIMARY KEY, secret TEXT)',
      'CREATE TABLE seen (n INT)',
      'CREATE INDEX docs_kind ON docs (kind)',
      'CREATE VIEW over_audit AS SELECT d.id FROM docs d JOIN audit_log a ON a.id = d.id',
      'CREATE VIEW small AS SELECT id, n FROM docs WHERE n < 3',
      'CREATE VIEW over_view AS SELECT * FROM over_audit',
      "CREATE TRIGGER tells_audit AFTER UPDATE OF n ON docs BEGIN INSERT INTO audit_log (secret) VALUES ('told'); END",
      'CREATE TRIGGER when_audit BEFORE DELETE ON docs WHEN EXISTS (SELECT 1 FROM audit_log) BEGIN SELECT 1; END',
      'CREATE TRIGGER counts AFTER INSERT ON DOCS BEGIN INSERT INTO seen VALUES (new.n); END',
      'CREATE TRIGGER small_insert INSTEAD OF INSERT ON small BEGIN INSERT INTO docs (id, n) VALUES (new.id, new.n); END',
      'CREATE TRIGGER small_delete INSTEAD OF DELETE ON small BEGIN DELETE FROM audit_log; END',
      `INSERT INTO docs (id, "a, b", n) VALUES (1, 'one', 1), (2, NULL, 3)`,
    ]) db.exec(sql)
    const names = (handle: ReturnType<typeof open>) => handle.query("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name").rows.map(row => row[0])
    const sourceDbRoot = db.commit()
    const all = reconstructCleanForkDb({ driver, cas, sourceDbRoot })
    const whole = open(all.cleanDbRoot)
    expect(names(whole)).toEqual(['audit_log', 'counts', 'docs', 'docs_kind', 'over_audit', 'over_view', 'seen', 'small', 'small_delete', 'small_insert', 'tells_audit', 'when_audit'])
    whole.close()

    const clean = reconstructCleanForkDb({ driver, cas, sourceDbRoot, permittedTables: new Set(['docs', 'seen', 'over_audit', 'small', 'over_view']) })
    expect(clean.tablesReconstructed).toEqual(['docs', 'seen'])
    expect(scanCasReachableForAscii(cas, clean.cleanDbRoot, 'audit_log')).toBe(false)
    const copy = open(clean.cleanDbRoot)
    try {
      expect(names(copy)).toEqual(['counts', 'docs', 'docs_kind', 'seen', 'small', 'small_insert'])
      expect(copy.query('SELECT * FROM docs ORDER BY id').rows).toEqual([[1, 'one', 1, 'one', 2], [2, null, 3, 'none', 6]])
      // Copying the rows set off no trigger. What is left works
      expect(copy.query('SELECT n FROM seen').rows).toEqual([[1], [3]])
      copy.exec('INSERT INTO small (id, n) VALUES (3, 2)')
      copy.exec('UPDATE docs SET n = 1 WHERE id = 3')
      copy.exec('DELETE FROM docs WHERE id = 1')
      expect(copy.query('SELECT id, kind, twice FROM docs ORDER BY id').rows).toEqual([[2, 'none', 6], [3, 'x, y AS (z)', 2]])
    } finally {
      copy.close()
    }
  })
})
