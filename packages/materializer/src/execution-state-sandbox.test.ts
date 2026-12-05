import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { commitExecutionPartition, executionHandle, executionView, type ExecutionStateView } from './execution-state.js'
import { QUICKJS_RUNTIME_ID, QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

const PUBLIC_OP = 'a'.repeat(64), PRIVATE_OP = 'b'.repeat(64), OTHER_OP = 'c'.repeat(64)
const AUTHOR = '1'.repeat(3904), LOG = '2'.repeat(64)
const PROBE = `
function read(ctx) {
  return {
    public: ctx.opOutcome('${PUBLIC_OP}'), own: ctx.opOutcome('${PRIVATE_OP}'), other: ctx.opOutcome('${OTHER_OP}'),
    topic: ctx.topicLastOpId('notes'), author: ctx.authorLastOpId('${AUTHOR}'),
  };
}
export default { reduce(state, tx, ctx) { return { ok: true, state: read(ctx) }; }, query(state, input, ctx) { return read(ctx); } };
`

async function fixture(source = PROBE) {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
  const receipt = (opId: string, time: string, topics: string[]) => ({
    outcome: 'accepted' as const, code: null, stamp: { generation: 0, opId, author: AUTHOR, authorTimestampMs: time },
    topics, logId: LOG, operationId: opId,
    requestKey: executionHandle(LOG, opId === PUBLIC_OP ? 'public' : opId === PRIVATE_OP ? 'encrypted/default' : `encrypted/${'3'.repeat(64)}`, AUTHOR, opId),
  })
  const publicState = await commitExecutionPartition(cas, {}, 'public', {
    ops: { [PUBLIC_OP]: { receipt: receipt(PUBLIC_OP, '10', ['$admission']) } },
    topicHeads: { $admission: PUBLIC_OP }, authorHeads: { [AUTHOR]: { generation: 0, opId: PUBLIC_OP, author: AUTHOR, authorTimestampMs: '10' } },
  })
  const own = await commitExecutionPartition(cas, publicState, 'default', {
    ops: { [PRIVATE_OP]: { receipt: receipt(PRIVATE_OP, '11', ['notes']) } },
    topicHeads: { notes: PRIVATE_OP }, authorHeads: { [AUTHOR]: { generation: 0, opId: PRIVATE_OP, author: AUTHOR, authorTimestampMs: '11' } },
  })
  const state = await commitExecutionPartition(cas, own, '3'.repeat(64), {
    ops: { [OTHER_OP]: { receipt: receipt(OTHER_OP, '12', ['elsewhere']) } },
    topicHeads: { elsewhere: OTHER_OP }, authorHeads: { [AUTHOR]: { generation: 0, opId: OTHER_OP, author: AUTHOR, authorTimestampMs: '12' } },
  })
  const input = (overrides: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/probe': module }, builtins: {}, moduleSpecifier: 'app/probe', exportName: 'default',
    logId: LOG, method: 'reduce', state: null, payload: null,
    tx: { opId: 'f'.repeat(64), author: AUTHOR, authorTimestampMs: 20, operationId: 'probe' },
    topics: { notes: {}, $admission: {} }, executionState: executionView(state, 'default', true), publicOnly: false,
    cas, casPartition: 'private', readOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000,
    ...overrides,
  })
  return { store, cas, input, publicState, state }
}

const ownResult = { public: 'accepted', own: 'accepted', other: null, topic: PRIVATE_OP, author: PRIVATE_OP }

describe('state-backed reducer introspection', () => {
  it('reads only the declared execution partitions after a cold restart, without operation history', async () => {
    const { store, input } = await fixture()
    const cold = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()
    expect(await sandbox.invoke(input({ cas: cold }))).toEqual({ ok: true, value: { ok: true, state: ownResult } })
    expect(await sandbox.invoke(input({ cas: cold, casPartition: 'public', publicOnly: true }))).toEqual({ ok: true, value: {
      ok: true, state: { public: 'accepted', own: null, other: null, topic: null, author: PUBLIC_OP },
    } })
  })

  it('does not turn missing execution data into a catchable absent receipt', async () => {
    const { input } = await fixture(`export default { reduce(state, tx, ctx) {
      try { return { ok: true, state: ctx.opOutcome('${PRIVATE_OP}') }; }
      catch { return { ok: true, state: 'caught' }; }
    } };`)
    const missing: ExecutionStateView = { partitions: [{ id: 'default', root: `cas:sha256-${'e'.repeat(64)}` }] }
    await expect(new QuickJsSandbox().invoke(input({ executionState: missing })))
      .rejects.toMatchObject({ name: 'MissingDependencyError', hash: 'e'.repeat(64), kind: 'cas' })
  })

  it('passes explicit state through nested queries and keeps capability checks at the captured state', async () => {
    const { cas, input, state, publicState } = await fixture(`export default { reduce(state, tx, ctx) {
      return { ok: true, state: { nested: ctx.query('notes', null), allowed: ctx.can('writer') } };
    } };`)
    const nested = `cas:sha256-${await cas.put(utf8(PROBE), [], 'private')}`
    const admission = `cas:sha256-${await cas.put(utf8(`export default { query(state, input, ctx) {
      return ctx.opOutcome('${PUBLIC_OP}') === 'accepted';
    } };`), [], 'public')}`
    const changed = await commitExecutionPartition(cas, state, 'public', {
      ops: { [PUBLIC_OP]: { receipt: {
        outcome: 'rejected', code: 'changed', stamp: { generation: 0, opId: PUBLIC_OP, author: AUTHOR, authorTimestampMs: '10' },
        topics: ['$admission'], logId: LOG, operationId: PUBLIC_OP, requestKey: executionHandle(LOG, 'public', AUTHOR, PUBLIC_OP),
      } } },
    })
    const imports = { ...input().imports, 'app/nested': nested, 'app/admission': admission }
    const topicBindings = { notes: { module: 'app/nested' }, $admission: { module: 'app/admission' } }
    const result = await new QuickJsSandbox().invoke(input({
      imports, topicBindings, executionState: executionView(changed, 'default', true),
      capabilityView: { imports, builtins: {}, topicBindings, topics: {}, executionState: executionView(publicState, 'public', true), publicOnly: true },
    }))
    expect(result).toEqual({ ok: true, value: { ok: true, state: { nested: { ...ownResult, public: 'rejected' }, allowed: true } } })
  })

  it('uses a mounted public log identity and execution roots without reading the destination state', async () => {
    const { cas, input, publicState } = await fixture(`export default { reduce(state, tx, ctx) {
      return { ok: true, state: ctx.mountQuery('source', 'items', null) };
    } };`)
    const external = `cas:sha256-${await cas.put(utf8(`export default { query(state, input, ctx) {
      return { logId: ctx.logId, receipt: ctx.opOutcome('${PUBLIC_OP}'), sibling: ctx.topic('other'), nested: ctx.query('other', null) };
    } };`), [], 'public')}`
    const sourceLog = '9'.repeat(64)
    const mounted = {
      logId: sourceLog, privateLog: false, stateRoot: '8'.repeat(64), executionState: publicState,
      topics: {
        $reducers: { runtime: { js: QUICKJS_RUNTIME_ID, builtins: {} }, imports: { 'source/query': external }, topics: { items: { module: 'source/query' } } },
        items: {}, other: 'source public data',
      },
    }
    const result = await new QuickJsSandbox().invoke(input({
      casPartition: 'public', publicOnly: true, executionState: null,
      topics: { $mounts: { mounts: { source: mounted } }, other: 'destination data' },
    }))
    expect(result).toEqual({ ok: true, value: { ok: true, state: {
      logId: sourceLog, receipt: 'accepted', sibling: 'source public data', nested: 'source public data',
    } } })
  })
})
