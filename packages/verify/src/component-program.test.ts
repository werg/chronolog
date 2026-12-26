import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sqliteDriver = await createSqliteCasDriver()
  const sandbox = new QuickJsSandbox({ sqliteDriver })
  const invoke = async (moduleSpecifier: string, exportName: string, method: 'reduce' | 'query' | 'describe', state: JsonValue, payload: JsonValue, sequence = 1) => {
    const result = await sandbox.invoke({
      moduleSpecifier, exportName, method, state, payload, imports, builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sqlite': sqliteDriver.builtinId },
      config: { allowPublicWrite: true }, logId: '11'.repeat(32),
      tx: { logId: '11'.repeat(32), opId: sequence.toString(16).padStart(64, '0'), author: '22'.repeat(1952), authorTimestampMs: sequence, operationId: `request-${sequence}` },
      topics: {}, cas, casPartition: 'public', readOnly: method !== 'reduce', maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024,
    })
    if (!result.ok) throw new Error(`${result.code}:${result.detail ?? ''}`)
    return result.value
  }
  return { cas, imports, sandbox, invoke }
}

describe('Layer 3 — standard component programs use the canonical named ABI', () => {
  it('rejects malformed, undeclared and schema-invalid invocations inside the production VM', async () => {
    const f = await fixture()
    try {
      const reduce = (payload: JsonValue) => f.invoke('chronolog/crdt', 'pnCounter', 'reduce', null, payload)
      expect(await reduce({ action: 'increment', amount: 3 })).toMatchObject({ ok: false, code: 'invalid_invocation' })
      expect(await reduce({ command: 'constructor', arguments: {} })).toMatchObject({ ok: false, code: 'unknown_command' })
      expect(await reduce({ command: 'increment', arguments: { amount: 'three' } })).toMatchObject({ ok: false, code: 'schema:type' })
      expect(await reduce({ command: 'increment', arguments: { amount: 3 }, action: 'decrement' })).toMatchObject({ ok: false, code: 'invalid_invocation' })
      expect(await reduce({ command: 'increment', arguments: { amount: 3, undeclared: true } })).toMatchObject({ ok: false, code: 'schema:additional_property' })
    } finally { f.sandbox.dispose() }
  })

  it('makes dispatch selectors authoritative even when a component deliberately accepts those argument names', async () => {
    const f = await fixture()
    const module = await f.cas.put(utf8(`
      import { componentProgram } from 'chronolog/reducer';
      export default componentProgram({
        reduce(state, tx) { return { ok: true, state: tx.payload }; },
        query(state, input) { return input === null ? { diagnostic: true } : input; },
        describe() { return {
          commands: [{ name: 'store', input: { type: 'object', properties: { action: { type: 'string' } } } }],
          queries: [{ name: 'read', input: { type: 'object', properties: { query: { type: 'string' } } } }],
        }; },
      });
    `), [], 'public')
    f.imports['test/selectors'] = `cas:sha256-${module}`
    try {
      expect(await f.invoke('test/selectors', 'default', 'reduce', null, { command: 'store', arguments: { action: 'erase' } }))
        .toEqual({ ok: true, state: { action: 'store' } })
      expect(await f.invoke('test/selectors', 'default', 'query', null, { query: 'read', arguments: { query: 'admin' } }))
        .toEqual({ query: 'read' })
      expect(await f.invoke('test/selectors', 'default', 'query', null, null)).toEqual({ diagnostic: true })
    } finally { f.sandbox.dispose() }
  })
  it('hands on the messages and the commands for other topics that a command returns beside its state, and nothing else', async () => {
    const f = await fixture()
    const module = await f.cas.put(utf8(`
      import { defineReducer } from 'chronolog/reducer';
      const outbox = [{ to: { domain: 'bank', topic: 'in' }, slot: 'a', payload: 1 }], applies = [{ topic: 'log', command: 'add', arguments: {} }];
      export default defineReducer({ initialState: 0, commands: {
        send: { run: state => ({ state: state + 1, outbox, applies, other: true }) },
        quiet: { run: state => ({ state: state + 1, outbox: [] }) },
      } });
    `), [], 'public')
    f.imports['test/messages'] = `cas:sha256-${module}`
    const reduce = (command: string) => f.invoke('test/messages', 'default', 'reduce', 1, { command, arguments: {} })
    try {
      expect(await reduce('send')).toEqual({
        ok: true, state: 2, outbox: [{ to: { domain: 'bank', topic: 'in' }, slot: 'a', payload: 1 }], applies: [{ topic: 'log', command: 'add', arguments: {} }],
      })
      expect(await reduce('quiet')).toEqual({ ok: true, state: 2 })
    } finally { f.sandbox.dispose() }
  })

  // The rows that a topic exports are declared by its binding (docs/CROSS_DOMAIN.md); here they would have no effect
  it.each(['{ actions: {} }', '{ exports: {} }'])('refuses construction fields that it does not know: %s', async spec => {
    const f = await fixture()
    const module = await f.cas.put(utf8(`
      import { defineReducer } from 'chronolog/reducer';
      export default { query() {
        try { defineReducer(${spec}); return false; }
        catch (error) { return error.message; }
      } };
    `), [], 'public')
    f.imports['test/construction'] = `cas:sha256-${module}`
    try { expect(await f.invoke('test/construction', 'default', 'query', null, null)).toBe('REDUCER_SPEC_INVALID') }
    finally { f.sandbox.dispose() }
  })
})
