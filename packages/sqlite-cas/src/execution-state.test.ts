import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { commitExecutionPartition, executionHandle, executionView } from '../../materializer/src/execution-state.js'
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
  const execution = await commitExecutionPartition(cas, {}, 'default', {
    ops: { [OP]: { receipt: { outcome: 'accepted', code: null, stamp: { generation: 0, opId: OP, author: AUTHOR, authorTimestampMs: '1' }, topics: ['notes'], logId: LOG, operationId: 'write', requestKey: executionHandle(LOG, 'encrypted/default', AUTHOR, 'write') } } },
    topicHeads: { notes: OP }, authorHeads: { [AUTHOR]: { generation: 0, opId: OP, author: AUTHOR, authorTimestampMs: '1' } },
  })
  const driver = await createSqliteCasDriver()
  const input = (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/sql': sql, 'app/outer': outer }, builtins: { 'chronolog:sqlite': driver.builtinId },
    topicBindings: { notes: { module: 'app/sql' } }, moduleSpecifier: 'app/sql', exportName: 'default',
    method: 'query', logId: LOG, state: null, payload: null, topics: { notes: null },
    executionState: executionView(execution, 'default', true), publicOnly: false,
    historyRows: [{ seq: 1, opId: OP, author: AUTHOR, operationId: 'write', authorTimestampMs: 1, visibility: 'encrypted', outcome: 'accepted', rejectionCode: null }],
    cas, casPartition: 'private', readOnly: true, local: true,
    maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000, ...over,
  })
  return { store, input, sandbox: new QuickJsSandbox({ sqliteDriver: driver }) }
}

describe('SQLite explicit execution state and read-side history', () => {
  it('reads receipts and revisions from cold shared state, with history confined to the local top-level query', async () => {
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
    const { input, sandbox } = await fixture()
    const executionState = { partitions: [{ id: 'default', root: `cas:sha256-${'e'.repeat(64)}` }] }
    await expect(sandbox.invoke(input({ method: 'reduce', executionState })))
      .rejects.toMatchObject({ name: 'MissingDependencyError', hash: 'e'.repeat(64), kind: 'cas' })
  })

  it('loads a topic revision only when its SQL column is read', async () => {
    const { input, sandbox } = await fixture()
    const executionState = { partitions: [{ id: 'default', root: `cas:sha256-${'e'.repeat(64)}` }] }
    expect(await sandbox.invoke(input({ exportName: 'catalog', executionState, payload: { sql: 'SELECT topic FROM chronolog_topics' } })))
      .toEqual({ ok: true, value: [['notes']] })
    await expect(sandbox.invoke(input({ exportName: 'catalog', executionState, payload: { sql: 'SELECT last_op_id FROM chronolog_topics' } })))
      .rejects.toMatchObject({ name: 'MissingDependencyError', hash: 'e'.repeat(64) })
  })
})
