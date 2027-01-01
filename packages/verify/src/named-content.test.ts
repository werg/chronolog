import { afterEach, describe, expect, it } from 'vitest'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, contentResourceHashes, decodeCasNode, MemoryBytesStore } from '@chronolog/records'
import type { ReducerOutcome } from '../../materializer/src/reducer-types.js'
import { mayAll } from '../../materializer/src/who-may.fixture.js'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'

const ADMIN = 'aa'.repeat(32), BOB = 'bb'.repeat(32), EVE = 'ee'.repeat(32)
const ref = (n: number) => `cas:sha256-${n.toString(16).padStart(64, '0')}`
const used: QuickJsSandbox[] = []
afterEach(() => { for (const sandbox of used.splice(0)) sandbox.dispose() })

/** A topic of a program with tables. `kept`: the content that its state leads to, as whoever copies a log or drops what isn't needed finds it. */
async function topic(moduleSpecifier: string, exportName: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sqliteDriver = await createSqliteCasDriver(), sandbox = new QuickJsSandbox({ sqliteDriver })
  used.push(sandbox)
  let state: JsonValue = null, seq = 0
  const invoke = async (method: 'reduce' | 'query', payload: JsonValue, author: string) => {
    const result = await sandbox.invoke({
      imports, builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sqlite': sqliteDriver.builtinId },
      moduleSpecifier, exportName, method, logId: 'ab'.repeat(32), state, payload, topics: {}, topic: 't', whoMay: mayAll({ [ADMIN]: ['bind', 'write'], [BOB]: ['write'], [EVE]: ['write'] }),
      ...(method === 'query' ? {} : { tx: { opId: (++seq).toString(16).padStart(64, '0'), author, authorTimestampMs: 10 * seq, operationId: `op-${seq}` } }),
      contentReads: { declared: contentResourceHashes([payload]) }, cas, casPartition: 'public', readOnly: method === 'query', maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 5_000_000,
    })
    if (!result.ok) return { ok: false as const, code: result.code, detail: result.detail }
    return result.value as unknown as ReducerOutcome
  }
  return {
    state: () => state as Record<string, JsonValue>,
    async write(payload: JsonValue, author = ADMIN) {
      const out = await invoke('reduce', payload, author)
      if (out.ok && out.keep !== true) state = out.state
      return out
    },
    query: (payload: JsonValue) => invoke('query', payload, ADMIN) as unknown as Promise<{ rows: JsonValue[][] }>,
    async kept() {
      const found = new Set<string>(), next = [...contentResourceHashes([state])]
      for (let hash = next.pop(); hash !== undefined; hash = next.pop()) {
        if (found.has(hash)) continue
        found.add(hash)
        const bytes = await cas.getRaw(hash, 'public')
        if (bytes !== null) next.push(...decodeCasNode(bytes).links)
      }
      return [...found].filter(hash => /^0{50}/u.test(hash)).map(casRef).sort()
    },
  }
}
const sql = () => topic('chronolog/sql', 'sqlDatabaseComponent')

describe('content that rows name', () => {
  it('is what the state leads to, whatever is done to the rows', async () => {
    const t = await sql()
    expect(await t.write({ action: 'migrate', content: { photos: ['image', 'more'] }, statements: [
      'CREATE TABLE albums (id INTEGER PRIMARY KEY)', 'CREATE TABLE photos (name TEXT PRIMARY KEY, album INTEGER REFERENCES albums(id) ON DELETE CASCADE, image TEXT, more TEXT)',
      'INSERT INTO albums VALUES (1), (2), (3)'] })).toMatchObject({ ok: true })
    let s = 11, n = 0
    const random = (below: number) => (s = (s * 48271) % 2147483647) % below
    for (let step = 0; step < 60; step++) {
      const name = `n${random(8)}`, album = 1 + random(3), a = ref(++n), b = ref(++n)
      const [text, ...params] = ([
        ['INSERT OR REPLACE INTO photos VALUES (?, ?, ?, NULL)', name, album, a],
        ['INSERT INTO photos VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET image = excluded.image', name, album, a, b],
        ['UPDATE photos SET image = ?, more = NULL WHERE name = ?', a, name],
        ['UPDATE photos SET name = name || ? WHERE name = ? AND length(name) < 5', 'x', name],
        ['UPDATE photos SET rowid = rowid + 1000 WHERE name = ?', name],
        ['DELETE FROM photos WHERE name = ?', name],
        ...(step % 20 === 19 ? [['DELETE FROM photos']] : [['INSERT OR IGNORE INTO photos VALUES (?, ?, ?, ?)', name, album, a, b]]),
      ] as [string, ...(string | number)[]][])[random(7)]!
      const more = random(9) === 0 ? ['DELETE FROM albums WHERE id = 1', 'INSERT INTO albums VALUES (1)'] : []
      const out = await t.write({ action: 'exec', statements: [{ sql: text, params }, ...more] })
      if (!out.ok) expect([out.code, text, params, out.detail]).toEqual(['sql:constraint_unique', text, params, out.detail])
      const { rows } = await t.query({ query: 'sql', sql: 'SELECT image, more FROM photos' })
      expect(await t.kept()).toEqual([...new Set(rows.flat().filter(c => c !== null))].sort())
    }
    expect(n).toBeGreaterThan(100)
  }, 120_000)

  it('goes with its table, and a new name or new columns are said again', async () => {
    const t = await sql()
    await t.write({ action: 'migrate', statements: ['CREATE TABLE a (x TEXT, y TEXT)', 'CREATE TABLE b (x TEXT)',
      { sql: 'INSERT INTO a VALUES (?, ?)', params: [ref(1), ref(2)] }, { sql: 'INSERT INTO b VALUES (?)', params: [ref(3)] }] })
    // Nobody said so, so nothing is kept
    expect([await t.kept(), t.state()['content']]).toEqual([[], undefined])
    // What a table holds already counts from then on, once the write that says so declares it: a row can hold any text. And what else JSON names
    expect(await t.write({ action: 'migrate', content: { a: ['x'], b: ['x'] }, statements: [] })).toMatchObject({ ok: false, code: 'content:undeclared' })
    const file = { profile: 'chronolog-blob-v2', visibility: 'private', hash: ref(4).slice(11) }
    await t.write({ action: 'migrate', content: { a: ['x'], b: ['x'] }, statements: [{ sql: 'INSERT INTO b VALUES (?)', params: [JSON.stringify({ file })] }], also: [ref(1), ref(3), file] })
    expect(await t.kept()).toEqual([ref(1), ref(3), ref(4)])
    await t.write({ action: 'migrate', content: { a: ['x', 'y'], b: null }, statements: [], also: ref(2) })
    expect(await t.kept()).toEqual([ref(1), ref(2)])
    expect(await t.write({ action: 'migrate', statements: ['ALTER TABLE a RENAME TO c'] })).toMatchObject({ ok: false, detail: expect.stringContaining('CONTENT_TABLE_RENAMED') })
    expect(await t.write({ action: 'migrate', content: { a: null, c: ['x'] }, statements: ['ALTER TABLE a RENAME TO c'] })).toMatchObject({ ok: true })
    expect(await t.kept()).toEqual([ref(1)])
    // Dropped and made anew in one write
    await t.write({ action: 'exec', mode: 'admin', statements: ['DROP TABLE c', 'CREATE TABLE c (x TEXT)', { sql: 'INSERT INTO c VALUES (?)', params: [ref(5)] }] })
    expect(await t.kept()).toEqual([ref(5)])
    await t.write({ action: 'exec', mode: 'admin', statements: ['DROP TABLE c'] })
    expect([await t.kept(), t.state()['content'], t.state()['contentColumns']]).toEqual([[], undefined, undefined])
    expect(await t.write({ action: 'migrate', content: { nowhere: ['x'] }, statements: [] })).toMatchObject({ ok: false })
    expect(await t.write({ action: 'migrate', content: { b: [] }, statements: [] })).toMatchObject({ ok: false, code: 'sql:invalid_content' })
  }, 60_000)

  it('is said by people about tables of their own, and nobody names content that the write does not declare', async () => {
    const t = await sql()
    expect(await t.write({ action: 'exec', content: { mine: ['x'] }, statements: ['CREATE TABLE mine (x TEXT)', { sql: 'INSERT INTO mine VALUES (?)', params: [ref(1)] }] }, BOB)).toMatchObject({ ok: true })
    expect(await t.kept()).toEqual([ref(1)])
    expect(await t.write({ action: 'exec', content: { mine: null }, statements: ['SELECT 1'] }, EVE)).toMatchObject({ ok: false, code: 'sql:invalid_content' })
    expect(await t.write({ action: 'exec', statements: ['DELETE FROM _rls_content'] }, EVE)).toMatchObject({ ok: false })
    expect(await t.write({ action: 'exec', statements: [{ sql: "INSERT INTO mine VALUES ('cas:sha' || ?)", params: [ref(2).slice(7)] }] }, EVE)).toMatchObject({ ok: false, code: 'content:undeclared' })
    expect(await t.write({ action: 'exec', statements: [{ sql: 'UPDATE mine SET x = ?', params: [ref(3)] }] }, EVE)).toMatchObject({ ok: true })
    expect(await t.kept()).toEqual([ref(3)])
  }, 60_000)

  it('of packages is kept by their registry', async () => {
    const t = await topic('chronolog/registry', 'packageRegistryComponent')
    expect(await t.write({ action: 'publish', name: 'p', version: '1', pkgRef: ref(1), drvRef: ref(2) })).toMatchObject({ ok: true })
    expect(await t.write({ action: 'publish', name: 'p', version: '2', pkgRef: ref(3) })).toMatchObject({ ok: true })
    expect(await t.kept()).toEqual([ref(1), ref(2), ref(3)])
  }, 60_000)
})
