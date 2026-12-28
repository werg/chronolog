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
})
