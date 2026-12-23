import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { authorHeadKey, type DomainAuthorHead } from '@chronolog/kernel'
import { QuickJsSandbox, type ReducerInvocationInput } from '../../materializer/src/quickjs-sandbox.js'
import { createSqliteCasDriver } from './driver.js'

const OP = 'a'.repeat(64), AUTHOR = 'b'.repeat(3904), LOG = 'c'.repeat(64)
const SQL = `
import { openDb } from 'chronolog:sqlite';
function read() {
  const db = openDb(null);
  try { return db.query("SELECT chronolog_topic_last_op('notes'), chronolog_author_last_op('${AUTHOR}'), tx_visibility()").rows[0]; }
  finally { db.close(); }
}
export default {
  query() { return read(); },
  reduce() { try { return { ok: true, state: read() }; } catch { return { ok: true, state: 'caught' }; } },
};
export const probe = {
  reduce() {
    const db = openDb(null);
    try { return { ok: true, state: db.query("SELECT chronolog_topic_query('other') AS v").rows[0][0] }; }
    catch { return { ok: true, state: 'caught' }; }
    finally { db.close(); }
  },
};
export const catalog = { query(state, input) {
  const db = openDb(null);
  try { return db.query(input.sql).rows; } finally { db.close(); }
} };`

async function fixture() {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const sql = `cas:sha256-${await cas.put(utf8(SQL), [], 'public')}`
  const outer = `cas:sha256-${await cas.put(utf8(`export default {
    reduce(state, tx, ctx) { return { ok: true, state: ctx.query('notes', null) }; },
    query(state, input, ctx) { return ctx.query('notes', null); },
  };`), [], 'public')}`
  const foldHeads = { known: true, topics: new Map([['notes', OP]]), authors: new Map<string, DomainAuthorHead>([[authorHeadKey(AUTHOR)!, { opId: OP, authorTimestampMs: 1 }]]) }
  const driver = await createSqliteCasDriver()
  const input = (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/sql': sql, 'app/outer': outer }, builtins: { 'chronolog:sqlite': driver.builtinId },
    topicBindings: { notes: { module: 'app/sql' } }, moduleSpecifier: 'app/sql', exportName: 'default',
    method: 'query', logId: LOG, state: null, payload: null, topics: { notes: null },
    foldHeads,
    cas, casPartition: 'private', readOnly: true, local: true,
    maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000, ...over,
  })
  const answer = `cas:sha256-${await cas.put(utf8('export default { query() { return 42; } };'), [], 'public')}`
  return { store, cas, answer, input, sandbox: new QuickJsSandbox({ sqliteDriver: driver }) }
}

describe('what SQL sees of the write and the writes before it', () => {
  it('gives the last writes to a query, a command and a nested query, and the visibility to a command', async () => {
    const { input, sandbox } = await fixture()
    const tx = (visibility: 'public' | 'encrypted') => ({ opId: OP, author: AUTHOR, authorTimestampMs: 2, operationId: 'write', visibility })
    expect(await sandbox.invoke(input())).toEqual({ ok: true, value: [OP, OP, null] })
    for (const visibility of ['public', 'encrypted'] as const) {
      expect(await sandbox.invoke(input({ method: 'reduce', tx: tx(visibility) }))).toEqual({ ok: true, value: { ok: true, state: [OP, OP, visibility] } })
    }
    expect(await sandbox.invoke(input({ moduleSpecifier: 'app/outer', method: 'reduce', tx: tx('public') })))
      .toEqual({ ok: true, value: { ok: true, state: [OP, OP, null] } })
    expect(await sandbox.invoke(input({ moduleSpecifier: 'app/outer' }))).toEqual({ ok: true, value: [OP, OP, null] })
  })

  it('keeps missing state dependencies uncatchable through SQL scalar callbacks', async () => {
    const { answer, input, sandbox } = await fixture()
    const probe = (module: string) => input({
      exportName: 'probe', method: 'reduce', imports: { ...input().imports, 'app/other': module },
      topicBindings: { notes: { module: 'app/sql' }, other: { module: 'app/other' } }, topics: { notes: null, other: null },
    })
    // chronolog_topic_query runs the bound topic's query: its answer comes back through SQL
    expect(await sandbox.invoke(probe(answer))).toEqual({ ok: true, value: { ok: true, state: '42' } })
    // A module the store lacks interrupts the invocation: the program's try/catch never sees it
    await expect(sandbox.invoke(probe(`cas:sha256-${'e'.repeat(64)}`)))
      .rejects.toMatchObject({ name: 'MissingDependencyError', hash: 'e'.repeat(64) })
  })

  it('answers null without a fold', async () => {
    const { input, sandbox } = await fixture()
    expect(await sandbox.invoke(input({ foldHeads: undefined }))).toEqual({ ok: true, value: [null, null, null] })
  })
})
