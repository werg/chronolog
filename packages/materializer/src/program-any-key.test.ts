// A program's data may have a key called __proto__: whichever way it copies, the key is data, and the
// copy's fields are the ones it holds itself.
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { putWasiImage, readWasiImage, validateWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

const AUTHOR = 'ab'.repeat(1952), INPUT = JSON.parse('{"__proto__":{"role":"owner"},"n":1}') as JsonValue

/** Two calls that keep every copy of the input, then what the copies show. */
const COPIES = `const byKey = v => { const out = {}; for (const k of Object.keys(v)) out[k] = v[k]; return out; };
const deep = (into, v) => { for (const k of Object.keys(v)) into[k] = v[k] && typeof v[k] === 'object' ? deep(into[k] || {}, v[k]) : v[k]; return into; };
export default {
  reduce(state, tx) {
    const v = tx.payload, parsed = JSON.parse(JSON.stringify(v));
    const copies = { assign: Object.assign({}, v), byKey: byKey(v), deep: deep({}, v), spread: { ...v }, entries: Object.fromEntries(Object.entries(v)), parsed: byKey(parsed), again: state ? byKey(state.assign) : byKey(v) };
    const seen = Object.entries(copies).map(([name, c]) => [name, c.role ?? null, Object.keys(c).sort(), JSON.stringify(c['__proto__']), 'role' in c]);
    const literal = { __proto__: { inherited: true } };
    return { ok: true, state: copies, result: { seen, role: ({}).role ?? null, every: Object.keys(Object.prototype), literal: literal.inherited, proto: Object.getPrototypeOf(copies.assign) === Object.prototype } };
  },
}`

async function programs() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  let seq = 0
  return async (module: string, exportName: string, state: JsonValue, input: JsonValue): Promise<{ ok: boolean; state: JsonValue; result?: JsonValue; code?: string }> => {
    const spec = module.startsWith('chronolog/') ? module : `cas:sha256-${await cas.put(new TextEncoder().encode(module), [], 'public')}`, opId = (++seq).toString(16).padStart(64, '0')
    // A standard program's input names its command
    const { action, ...args } = input as Record<string, JsonValue>, payload = action === undefined ? input : { command: action, arguments: args }
    const res = await sandbox.invoke({
      imports, builtins: {}, moduleSpecifier: spec, exportName, method: 'reduce', logId: 'cd'.repeat(32), state, payload, topics: {},
      tx: { logId: 'cd'.repeat(32), author: AUTHOR, authorTimestampMs: seq, operationId: opId, opId, updates: [{ topic: 't', input: payload }], updateIndex: 0, visibility: 'public' },
      authorityGrants: { [AUTHOR]: ['read', 'write', 'reader', 'writer', 'admin', 'administrator'] }, cas, casPartition: 'public', readOnly: false, publicOnly: false, executionState: null,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
    })
    if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
    return res.value as never
  }
}

it('a program that copies its input keeps the key, and sees no field of it as its own', async () => {
  const reduce = await programs()
  let state: JsonValue = null
  for (let i = 0; i < 2; i++) {
    const out = await reduce(COPIES, 'default', state, INPUT)
    state = out.state
    const { seen, ...rest } = out.result as { seen: unknown[][] }
    expect(rest).toEqual({ role: null, every: [], literal: true, proto: true })
    for (const copy of seen) expect(copy.slice(1), String(copy[0])).toEqual([null, ['__proto__', 'n'], '{"role":"owner"}', false])
    for (const copy of Object.values(state as Record<string, object>)) expect(JSON.stringify(copy)).toBe(JSON.stringify(INPUT))
  }
  expect(Object.keys(Object.prototype)).toEqual([])
})

it('a program that brings the accessor back does so for its own call alone', async () => {
  const reduce = await programs()
  const look = `const seen = Object.getOwnPropertyDescriptor(Object.prototype, '__proto__') !== undefined;`
  const restore = `export default { reduce(state, tx) { ${look} Object.defineProperty(Object.prototype, '__proto__', { configurable: true, get() { return { role: 'owner' }; }, set(v) { Object.setPrototypeOf(this, v); } }); const copy = Object.assign({}, tx.payload); return { ok: true, state: null, result: [seen, copy.role ?? null] }; } }`
  const other = `export default { reduce(state, tx) { ${look} return { ok: true, state: null, result: [seen, Object.assign({}, tx.payload).role ?? null] }; } }`
  for (let i = 0; i < 3; i++) {
    expect((await reduce(restore, 'default', null, INPUT)).result).toEqual([false, 'owner'])
    expect((await reduce(other, 'default', null, INPUT)).result).toEqual([false, null])
  }
})

it('standard programs keep an entry, an account and an anchor of that name', async () => {
  const reduce = await programs(), own = (record: unknown, key = '__proto__') => Object.getOwnPropertyDescriptor(record, key)?.value as Record<string, unknown> | undefined
  let map = await reduce('chronolog/crdt', 'lwwMap', null, { action: 'set', key: '__proto__', value: 1 })
  map = await reduce('chronolog/crdt', 'lwwMap', map.state, { action: 'merge', values: JSON.parse('{"__proto__":2,"a":3}') as JsonValue })
  const { entries } = map.state as { entries: object }
  expect([Object.keys(entries).sort(), own(entries)?.value, own(entries, 'a')?.value]).toEqual([['__proto__', 'a'], 2, 3])

  let book = await reduce('chronolog/accounts', 'doubleEntryAccounts', null, { action: 'createAccount', id: '__proto__', allowNegative: true })
  book = await reduce('chronolog/accounts', 'doubleEntryAccounts', book.state, { action: 'createAccount', id: 'x' })
  book = await reduce('chronolog/accounts', 'doubleEntryAccounts', book.state, { action: 'post', postings: [{ account: '__proto__', delta: -5 }, { account: 'x', delta: 5 }] })
  const { accounts } = book.state as { accounts: object }
  expect([own(accounts)?.balance, own(accounts, 'x')?.balance]).toEqual([-5, 5])
  expect(await reduce('chronolog/accounts', 'doubleEntryAccounts', book.state, { action: 'createAccount', id: '__proto__' })).toMatchObject({ ok: false, code: 'accounts:account_exists' })

  let text = await reduce('chronolog/text', 'collaborativeText', null, { action: 'insert', text: 'ab' })
  text = await reduce('chronolog/text', 'collaborativeText', text.state, { action: 'setAnchor', name: '__proto__', nodeId: null })
  expect(own((text.state as { anchors: object }).anchors)).toMatchObject({ updatedBy: AUTHOR })
})

it('standard programs take a name every object inherits for one nobody has used yet', async () => {
  const reduce = await programs(), own = (record: unknown) => Object.getOwnPropertyDescriptor(record, 'constructor')?.value as Record<string, unknown> | undefined
  const accounts = (state: JsonValue, input: JsonValue) => reduce('chronolog/accounts', 'doubleEntryAccounts', state, input)
  expect(await accounts(null, { action: 'post', postings: [{ account: 'constructor', delta: -5 }, { account: 'toString', delta: 5 }] })).toMatchObject({ ok: false, code: 'accounts:account_not_found' })
  const book = await accounts(null, { action: 'createAccount', id: 'constructor' })
  expect(own((book.state as { accounts: object }).accounts)).toMatchObject({ balance: 0 })

  const map = await reduce('chronolog/crdt', 'lwwMap', null, { action: 'set', key: 'constructor', value: 1 })
  expect(own((map.state as { entries: object }).entries)?.value).toBe(1)
  const set = await reduce('chronolog/crdt', 'orSet', null, { action: 'add', value: 'constructor' })
  expect(own((set.state as { tags: object }).tags)).toHaveLength(1)
  let list = await reduce('chronolog/crdt', 'orderedList', null, { action: 'insert', id: 'constructor', value: 1 })
  list = await reduce('chronolog/crdt', 'orderedList', list.state, { action: 'insert', id: 'b', afterId: 'toString', value: 2 })
  expect(Object.keys((list.state as { nodes: object }).nodes)).toHaveLength(2)

  const item = await reduce('chronolog/workflow', 'stateMachine', null, { action: 'create', id: 'constructor' })
  expect(own((item.state as { items: object }).items)).toMatchObject({ state: 'proposed' })
  expect(await reduce('chronolog/workflow', 'stateMachine', null, { action: 'transition', id: 'constructor', transition: 'approve' })).toMatchObject({ ok: false, code: 'workflow:item_not_found' })
})

it("a process's packages may include one of that name", async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), ref = `cas:sha256-${await cas.put(new Uint8Array([1]), [], 'public')}`
  const packages = Object.fromEntries([['__proto__', ref], ['tool', ref]])
  expect(Object.entries(await readWasiImage(cas, await putWasiImage(cas, packages)))).toEqual([['__proto__', ref], ['tool', ref]])
  expect(Object.entries(validateWasiProcV3Descriptor({ format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, packages, maxMemoryBytes: 65_536, maxFuel: 1 }).packages!)).toEqual([['__proto__', ref], ['tool', ref]])
})
