// A program's data may have a key called __proto__: whichever way it copies, the key is data, and the
// copy's fields are the ones it holds itself.
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { mayAll } from './who-may.fixture.js'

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
      topic: 't', whoMay: mayAll({ [AUTHOR]: ['read', 'write', 'bind'] }), cas, casPartition: 'public', readOnly: false,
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

it.each(['__proto__', 'constructor'])('standard programs keep an entry, an anchor and an account called %s, alike on two replicas', async name => {
  const run = async () => {
    const reduce = await programs()
    const map = await reduce('chronolog/crdt', 'lwwMap', null, { action: 'set', key: name, value: 1 })
    const book = await reduce('chronolog/accounts', 'doubleEntryAccounts', null, { action: 'createAccount', id: name })
    const text = await reduce('chronolog/text', 'collaborativeText', null, { action: 'setAnchor', name, nodeId: null })
    const { entries } = map.state as { entries: object }, { accounts } = book.state as { accounts: object }, { anchors } = text.state as { anchors: object }
    expect([entries, accounts, anchors].map(record => Object.keys(record))).toEqual([[name], [name], [name]])
    return JSON.stringify([map.state, book.state, text.state])
  }
  expect(await run()).toBe(await run())
})
