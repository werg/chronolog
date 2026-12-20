import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { ExecutionStateView } from '../../materializer/src/execution-view.js'
import { QuickJsSandbox, type ReducerInvocationInput } from '../../materializer/src/quickjs-sandbox.js'
import { createSqliteCasDriver } from './driver.js'

const OP = 'a'.repeat(64), AUTHOR = 'b'.repeat(3904), LOG = 'c'.repeat(64)
const SQL = `
import { openDb } from 'chronolog:sqlite';
function read() {
  const db = openDb(null);
  try { return db.query("SELECT chronolog_op('${OP}'), chronolog_topic_last_op('notes'), chronolog_author_last_op('${AUTHOR}'), (SELECT count(*) FROM chronolog_history)").rows[0]; }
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
  // A standalone reducer's caller-supplied execution snapshot: receipts, topic and author heads
  const execution: ExecutionStateView = { private: {
    outcomes: new Map([[OP, 'accepted' as const]]),
    topics: new Map([['notes', OP]]),
    authors: new Map([[AUTHOR, { opId: OP, authorTimestampMs: 1 }]]),
  } }
  const driver = await createSqliteCasDriver()
  const input = (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/sql': sql, 'app/outer': outer }, builtins: { 'chronolog:sqlite': driver.builtinId },
    topicBindings: { notes: { module: 'app/sql' } }, moduleSpecifier: 'app/sql', exportName: 'default',
    method: 'query', logId: LOG, state: null, payload: null, topics: { notes: null },
    executionState: execution, publicOnly: false,
    historyRows: [{ seq: 1, opId: OP, author: AUTHOR, operationId: 'write', authorTimestampMs: 1, visibility: 'encrypted', outcome: 'accepted', rejectionCode: null }],
    cas, casPartition: 'private', readOnly: true, local: true,
    maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000, ...over,
  })
  const answer = `cas:sha256-${await cas.put(utf8('export default { query() { return 42; } };'), [], 'public')}`
  return { store, cas, answer, input, sandbox: new QuickJsSandbox({ sqliteDriver: driver }) }
}

describe('SQLite explicit execution snapshot and read-side history', () => {
  it('reads receipts and heads from the caller snapshot, with history confined to the local top-level query', async () => {
    const { store, input, sandbox } = await fixture()
    const cas = new ContentAddressedStore({ store })
    expect(await sandbox.invoke(input({ cas }))).toEqual({ ok: true, value: ['accepted', OP, OP, 1] })
    expect(await sandbox.invoke(input({ cas, local: false }))).toEqual({ ok: true, value: ['accepted', OP, OP, 0] })
    expect(await sandbox.invoke(input({ cas, method: 'reduce' }))).toEqual({ ok: true, value: { ok: true, state: ['accepted', OP, OP, 0] } })
    expect(await sandbox.invoke(input({ cas, moduleSpecifier: 'app/outer', method: 'reduce' })))
      .toEqual({ ok: true, value: { ok: true, state: ['accepted', OP, OP, 0] } })
    expect(await sandbox.invoke(input({ cas, moduleSpecifier: 'app/outer' })))
      .toEqual({ ok: true, value: ['accepted', OP, OP, 0] })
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

  it('answers nothing from an empty snapshot and no private receipts to a public-only read', async () => {
    const { input, sandbox } = await fixture()
    expect(await sandbox.invoke(input({ executionState: null, local: false }))).toEqual({ ok: true, value: [null, null, null, 0] })
    expect(await sandbox.invoke(input({ publicOnly: true, local: false }))).toEqual({ ok: true, value: [null, null, null, 0] })
  })
})
