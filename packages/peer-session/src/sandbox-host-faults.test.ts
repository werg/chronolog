/**
 * A storage failure under any host callback of the reducer sandbox is the device's fault: the
 * invocation ends with `HostFaultError` (uncatchable, like a missing node), never with the program's
 * own answer to an error it caught, `reducer:crash` or `vm:module_load_error`.
 */
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { HostFaultError, QuickJsSandbox, type ReducerInvocationInput } from '@chronolog/materializer'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

// Every read is caught: what the program answers after a storage error must never be the outcome
const PROGRAM = `
import * as cas from 'chronolog:cas';
import * as pages from 'chronolog:pages';
import * as prolly from 'chronolog:prolly';
import { openDb } from 'chronolog:sqlite';
import { invoke } from 'chronolog:wasm';
export default {
  reduce(state, tx, ctx) {
    const p = tx.payload;
    if (p.kind === 'setup') {
      const f = pages.open(null);
      f.write(0, { text: 'page data' });
      const db = openDb(null);
      db.exec('CREATE TABLE t (v TEXT)', [], { mode: 'admin' });
      db.exec("INSERT INTO t VALUES ('row')");
      return { ok: true, state: { pagesRoot: f.commit(), prollyRoot: prolly.set(prolly.createEmpty(), 'k', 'v'), dbRoot: db.commit() } };
    }
    const read = {
      cas: () => cas.get(p.ref),
      pages: () => pages.open(p.ref, { readOnly: true }).readText(),
      prolly: () => prolly.get(p.ref, 'k'),
      sqlite: () => openDb(p.ref).query('SELECT v FROM t'),
      wasm: () => invoke(p.ref, 'f', []),
      query: () => ctx.query('other', {}),
      sql: () => openDb(null).query("SELECT chronolog_topic_query('sqlOther', '{}') AS r"),
    }[p.kind];
    try { return { ok: true, state: { read: read() } }; } catch (e) { return { ok: true, state: { caught: String(e && e.message) } }; }
  },
};
`
const OTHER = 'export default { query(state) { return { other: true } } }'
const DEP = 'export const dep = 1'
const IMPORTER = (depHash: string) => `import { dep } from 'cas:sha256-${depHash}'; export default { reduce() { return { ok: true, state: dep } } }`

/** (module (memory 1 1) (func (export "f") (result i32) i32.const 7)) */
const WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x07, 0x0b,
])

/** A store whose reads of the hashes in `failing` fail as a broken disk would. */
function faultyStore(): { readonly cas: ContentAddressedStore; readonly failing: Set<string> } {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const failing = new Set<string>()
  const getSync = cas.getSync.bind(cas)
  const getSyncView = cas.getSyncView.bind(cas)
  cas.getSync = (hash, partition) => {
    if (failing.has(hash)) throw new Error(`EIO: injected read failure for ${hash}`)
    return getSync(hash, partition)
  }
  cas.getSyncView = (hash, partition) => {
    if (failing.has(hash)) throw new Error(`EIO: injected read failure for ${hash}`)
    return getSyncView(hash, partition)
  }
  return { cas, failing }
}

async function harness() {
  const { cas, failing } = faultyStore()
  const sqliteDriver = await createSqliteCasDriver()
  const builtins = { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sqlite': sqliteDriver.builtinId }
  const module = await cas.put(utf8(PROGRAM), [], 'private')
  const other = await cas.put(utf8(OTHER), [], 'private')
  const sqlOther = await cas.put(utf8(`${OTHER} // for SQL`), [], 'private')
  const input = (payload: JsonValue, over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/m': `cas:sha256-${module}` }, builtins, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload, tx: TX, topics: { other: null, sqlOther: null }, cas, casPartition: 'private', readOnly: false,
    topicBindings: { other: { module: `cas:sha256-${other}`, export: 'default' }, sqlOther: { module: `cas:sha256-${sqlOther}`, export: 'default' } },
    executionState: null, publicOnly: false, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 5_000_000, ...over,
  })
  const sandbox = new QuickJsSandbox({ sqliteDriver })
  const setup = await sandbox.invoke(input({ kind: 'setup' }))
  if (!setup.ok) throw new Error(`setup: ${setup.code} ${setup.detail ?? ''}`)
  const roots = (setup.value as { state: Record<string, string> }).state
  return { cas, failing, input, sandbox, roots, other, sqlOther }
}

const parse = (ref: string) => ref.replace(/^cas:sha256-/u, '')

describe('sandbox host callbacks: a storage error is a host fault, whatever the program catches', () => {
  it('raises HostFaultError for a failed read under each builtin, then answers once the store heals', async () => {
    const { cas, failing, input, sandbox, roots, other, sqlOther } = await harness()
    const blob = await cas.put(utf8('hello'), [], 'private')
    const wasm = await cas.put(WASM, [], 'private')
    const cases: readonly { readonly kind: string; readonly ref?: string; readonly fail: readonly string[] }[] = [
      { kind: 'cas', ref: blob, fail: [blob] },
      { kind: 'pages', ref: roots.pagesRoot!, fail: [...(await cas.reachable([parse(roots.pagesRoot!)]))] },
      { kind: 'prolly', ref: roots.prollyRoot!, fail: [...(await cas.reachable([parse(roots.prollyRoot!)]))] },
      { kind: 'sqlite', ref: roots.dbRoot!, fail: [...(await cas.reachable([parse(roots.dbRoot!)]))] },
      { kind: 'wasm', ref: wasm, fail: [wasm] },
      // A nested query (`ctx.query`) and SQL's `chronolog_topic_query` load the other topic's module
      { kind: 'query', fail: [other] },
      { kind: 'sql', fail: [sqlOther] },
    ]
    for (const c of cases) {
      const payload = { kind: c.kind, ...(c.ref === undefined ? {} : { ref: c.ref }) }
      for (const h of c.fail) failing.add(h)
      const err = await sandbox.invoke(input(payload)).then(res => res, (e: unknown) => e)
      expect(err, c.kind).toBeInstanceOf(HostFaultError)
      expect((err as HostFaultError).message, c.kind).toMatch(/EIO: injected read failure/u)
      failing.clear()
      const healed = await sandbox.invoke(input(payload))
      expect(healed.ok && (healed.value as { state: Record<string, unknown> }).state, c.kind).toHaveProperty('read')
    }
  })

  it('raises HostFaultError, not vm:module_load_error, when module resolution cannot read an import', async () => {
    const { cas, failing } = faultyStore()
    const dep = await cas.put(utf8(DEP), [], 'private')
    const entry = await cas.put(utf8(IMPORTER(dep)), [], 'private')
    const input: ReducerInvocationInput = {
      imports: { 'app/m': `cas:sha256-${entry}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
      method: 'reduce', state: null, payload: null, tx: TX, topics: {}, cas, casPartition: 'private', readOnly: false,
      executionState: null, publicOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 200_000,
    }
    failing.add(dep)
    await expect(new QuickJsSandbox().invoke(input)).rejects.toBeInstanceOf(HostFaultError)
    failing.clear()
    expect(await new QuickJsSandbox().invoke(input)).toMatchObject({ ok: true, value: { ok: true, state: 1 } })
  })

  it('keeps a program’s own malformed CAS input the program’s error', async () => {
    const { input, sandbox } = await harness()
    const res = await sandbox.invoke(input({ kind: 'cas', ref: 'not-a-hash' }))
    expect(res).toMatchObject({ ok: true, value: { ok: true, state: { caught: 'CAS_HASH_INVALID' } } })
  })
})
