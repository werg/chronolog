import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { checkedApplicationInputSchema, type ApplicationInputSchema } from '@chronolog/authority'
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
      config: { allowPublicWrite: true }, logId: '11'.repeat(32), executionState: null, publicOnly: false,
      tx: { logId: '11'.repeat(32), opId: sequence.toString(16).padStart(64, '0'), author: '22'.repeat(1952), authorTimestampMs: sequence, operationId: `request-${sequence}` },
      topics: {}, cas, casPartition: 'public', readOnly: method !== 'reduce', maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024,
    })
    if (!result.ok) throw new Error(`${result.code}:${result.detail ?? ''}`)
    return result.value
  }
  return { cas, imports, sandbox, invoke }
}

describe('Layer 3 — standard component programs use the canonical named ABI', () => {
  it('keeps canonical and explicitly raw counter components equivalent over generated command sequences', async () => {
    const f = await fixture()
    try {
      await fc.assert(fc.asyncProperty(fc.array(fc.tuple(fc.boolean(), fc.integer({ min: 0, max: 30 })), { minLength: 1, maxLength: 12 }), async commands => {
        let named: JsonValue = null, raw: JsonValue = null
        for (const [index, [positive, amount]] of commands.entries()) {
          const action = positive ? 'increment' : 'decrement'
          const namedResult = await f.invoke('chronolog/crdt', 'pnCounter', 'reduce', named, { command: action, arguments: { amount } }, index + 1)
          const rawResult = await f.invoke('chronolog/crdt', 'pnCounterComponent', 'reduce', raw, { action, amount }, index + 1)
          expect(namedResult).toEqual(rawResult)
          expect(namedResult).toMatchObject({ ok: true })
          named = (namedResult as { readonly state: JsonValue }).state
          raw = (rawResult as { readonly state: JsonValue }).state
        }
        expect(await f.invoke('chronolog/crdt', 'pnCounter', 'query', named, { query: 'value', arguments: {} }))
          .toEqual(await f.invoke('chronolog/crdt', 'pnCounterComponent', 'query', raw, null))
      }), { numRuns: 12 })
    } finally { f.sandbox.dispose() }
  })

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

  it('exports complete portable executable schemas for every described standard program', async () => {
    const f = await fixture()
    const programs = [
      ['chronolog/crdt', 'lwwMap'], ['chronolog/crdt', 'orSet'], ['chronolog/crdt', 'pnCounter'], ['chronolog/crdt', 'orderedList'],
      ['chronolog/text', 'collaborativeText'], ['chronolog/ledger', 'doubleEntryLedger'], ['chronolog/workflow', 'stateMachine'],
      ['chronolog/fs', 'virtualFs'], ['chronolog/branches', 'registeredBranches'], ['chronolog/registry', 'packageRegistry'], ['chronolog/sql', 'sqlDatabase'],
    ] as const
    try {
      for (const [module, name] of programs) {
        const description = await f.invoke(module, name, 'describe', null, null) as unknown as {
          readonly commands: readonly { readonly name: string; readonly input: ApplicationInputSchema }[]
          readonly queries: readonly { readonly name: string; readonly input: ApplicationInputSchema }[]
        }
        expect(description.commands.length).toBeGreaterThan(0)
        expect(description.queries.length).toBeGreaterThan(0)
        for (const entry of [...description.commands, ...description.queries]) {
          expect(() => checkedApplicationInputSchema(entry.input), `${module}:${name}:${entry.name}`).not.toThrow()
        }
      }
    } finally { f.sandbox.dispose() }
  })

  it('refuses misspelled construction fields instead of creating an empty public program', async () => {
    const f = await fixture()
    const module = await f.cas.put(utf8(`
      import { defineReducer } from 'chronolog/reducer';
      export default { query() {
        try { defineReducer({ actions: {} }); return false; }
        catch (error) { return error.message; }
      } };
    `), [], 'public')
    f.imports['test/construction'] = `cas:sha256-${module}`
    try { expect(await f.invoke('test/construction', 'default', 'query', null, null)).toBe('REDUCER_SPEC_INVALID') }
    finally { f.sandbox.dispose() }
  })
})
