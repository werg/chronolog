import { describe, expect, it } from 'vitest'
import { bytesToHex, hashDomainSync, perfCounters, utf8 } from '@chronolog/canonical'
import { encodeCanonicalJsonCbor, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { jsonDigest, jsonShape } from './json-tree.js'
import { QuickJsSandbox, type ReducerInvocationInput, type ReducerInvocationResult } from './quickjs-sandbox.js'

const TX = { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }

/** A roster-like state: a large keyed map of small records plus a few scalars and arrays. */
function bigState(n: number): JsonValue {
  const members: Record<string, JsonValue> = {}
  for (let i = 0; i < n; i++) {
    const pk = i.toString(16).padStart(64, '0')
    members[pk] = { publicKey: pk, reader: true, writer: i % 2 === 0, scopes: ['a', `s${i % 5}`], weight: i + 0.5 }
  }
  return normalizeJsonValue({ members, admission: { mode: 'attested', removed: [] }, schedule: [{ effectiveAfterMs: -1 }] })
}

/** The same content with one subtree object reused in two places (what a replayed replica can hold). */
function sharedVariant(): { shared: JsonValue; copied: JsonValue } {
  const base = bigState(150) as Record<string, JsonValue>
  const shared = { ...base, mirror: base.members! }
  return { shared, copied: structuredClone(shared) }
}

async function setup(source: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(source), [], 'private')
  return (over: Partial<ReducerInvocationInput> = {}): ReducerInvocationInput => ({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
    method: 'reduce', state: null, payload: null, tx: TX, topics: {}, cas, casPartition: 'private', readOnly: false,
    executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200_000, ...over,
  })
}

/** Smallest budget with which the call does not end `vm:fuel_exhausted` (fuel used, exactly). */
async function fuelOf(sandbox: QuickJsSandbox, input: ReducerInvocationInput): Promise<number> {
  let lo = 1
  let hi = input.maxFuel
  const run = async (maxFuel: number): Promise<ReducerInvocationResult> => sandbox.invoke({ ...input, maxFuel })
  if ((await run(hi)).ok === false && (await run(hi) as { code: string }).code === 'vm:fuel_exhausted') throw new Error('budget too small')
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2)
    const res = await run(mid)
    if (!res.ok && res.code === 'vm:fuel_exhausted') lo = mid + 1
    else hi = mid
  }
  return lo
}

const REDUCER = `
  export default {
    reduce(state, tx, ctx) {
      const p = tx.payload || {};
      if (p.kind === 'same') return { ok: true, state };
      if (p.kind === 'lookup') return { ok: true, state: state.members[p.key].weight };
      if (p.kind === 'put') {
        const k = p.key;
        const prev = Object.prototype.hasOwnProperty.call(state.members, k) ? state.members[k] : null;
        return { ok: true, state: { ...state, members: { ...state.members, [k]: { ...(prev || {}), publicKey: k, touched: true } } } };
      }
      if (p.kind === 'observe') {
        const m = state.members;
        const first = Object.keys(m)[0];
        let threw = false;
        try { m[first].reader = false; } catch (e) { threw = e instanceof TypeError; }
        let added = false;
        try { m.extra = 1; } catch (e) { added = e instanceof TypeError; }
        return { ok: true, state: {
          frozen: Object.isFrozen(state) && Object.isFrozen(m) && Object.isFrozen(m[first]),
          isArray: Array.isArray(state.schedule) && !Array.isArray(m),
          keys: Object.keys(m).length,
          firstKey: first,
          hasOwn: Object.prototype.hasOwnProperty.call(m, first) && !Object.prototype.hasOwnProperty.call(m, 'zz'),
          inOp: (first in m) && !('zz' in m),
          sameRead: m[first] === m[first],
          descriptor: Object.getOwnPropertyDescriptor(state, 'admission').writable,
          threw, added,
          text: JSON.stringify(state).length,
          spread: Object.keys({ ...m }).length,
          proto: Object.getPrototypeOf(m) === Object.prototype,
        } };
      }
      if (p.kind === 'deep') {
        let v = 0; for (let i = 0; i < 40; i++) v = [v];
        return { ok: true, state: v };
      }
      if (p.kind === 'many') {
        const m = state.members, out = [];
        for (const k of p.keys) {
          const d = Object.getOwnPropertyDescriptor(m, k);
          out.push([Object.prototype.hasOwnProperty.call(m, k), k in m, m[k] === undefined ? null : m[k].weight, d === undefined ? null : d.enumerable]);
        }
        return { ok: true, state: { out, frozen: Object.isFrozen(m), n: Object.keys(m).length, zz: 'zz' in m } };
      }
      if (p.kind === 'twice') return { ok: true, state: { a: state.members, b: state.members } };
      if (p.kind === 'hole') return { ok: true, state: [1, , 3] };
      if (p.kind === 'nan') return { ok: true, state: { x: NaN } };
      if (p.kind === 'class') return { ok: true, state: new (class Foo {})() };
      if (p.kind === 'undef') return undefined;
      if (p.kind === 'query') return { ok: true, state: ctx.query('t', { pick: p.key }) };
      return { ok: false, code: 'unknown' };
    },
    query(state, input) {
      if (input && input.pick) return { member: state.members[input.pick], count: Object.keys(state.members).length };
      return state;
    },
  };
`

describe('json-tree Merkle digests', () => {
  it('match the canonical CBOR hash for flat containers and its exact size for any tree', () => {
    const flat = normalizeJsonValue({ a: 1, b: 'x', c: null, d: 1.5, e: true })
    expect(jsonDigest(flat).hash).toBe(bytesToHex(hashDomainSync('topic', encodeCanonicalJsonCbor(flat))))
    for (const v of [bigState(3), bigState(200), normalizeJsonValue([[], {}, [[1]], { x: { y: [2.25, -1] } }]), 'scalar', 7, null]) {
      expect(jsonDigest(v).bytes).toBe(encodeCanonicalJsonCbor(v).length)
    }
  })

  it('depend on content only: shared subtrees, copies and key order hash identically', () => {
    const { shared, copied } = sharedVariant()
    expect(jsonDigest(shared)).toEqual(jsonDigest(copied))
    const reordered = Object.fromEntries(Object.entries(copied as Record<string, JsonValue>).reverse())
    expect(jsonDigest(reordered).hash).toBe(jsonDigest(copied).hash)
    expect(jsonShape(shared)).toEqual(jsonShape(copied))
    // Any change anywhere changes the root.
    const changed = structuredClone(copied) as { members: Record<string, { reader: boolean }> }
    Object.values(changed.members)[77]!.reader = false
    expect(jsonDigest(changed as unknown as JsonValue).hash).not.toBe(jsonDigest(copied).hash)
  })
})

describe('JSON views across the QuickJS boundary', () => {
  it('look like deep-frozen plain data to the reducer', async () => {
    const input = await setup(REDUCER)
    const state = bigState(300)
    const res = await new QuickJsSandbox().invoke(input({ state, payload: { kind: 'observe' } }))
    expect(res).toEqual({
      ok: true,
      value: {
        ok: true,
        state: {
          frozen: true, isArray: true, keys: 300, firstKey: '0'.repeat(64), hasOwn: true, inOp: true, sameRead: true,
          descriptor: false, threw: true, added: true, text: JSON.stringify(state).length, spread: 300, proto: true,
        },
      },
    })
  })

  it('return untouched state and subtrees as the host objects themselves', async () => {
    const input = await setup(REDUCER)
    const sandbox = new QuickJsSandbox()
    const state = bigState(300) as { members: Record<string, JsonValue> }
    const same = await sandbox.invoke(input({ state: state as unknown as JsonValue, payload: { kind: 'same' } }))
    expect(same.ok && (same.value as { state: unknown }).state).toBe(state)
    const key = Object.keys(state.members)[10]!
    const put = await sandbox.invoke(input({ state: state as unknown as JsonValue, payload: { kind: 'put', key } }))
    if (!put.ok) throw new Error(put.code)
    const next = (put.value as { state: { members: Record<string, JsonValue>; admission: JsonValue } }).state
    expect(next.admission).toBe((state as unknown as { admission: JsonValue }).admission)
    const other = Object.keys(state.members)[11]!
    expect(next.members[other]).toBe(state.members[other])
    expect(next.members[key]).toEqual({ ...(state.members[key] as object), touched: true })
    // The rebuilt value is exactly what normalizing a fresh copy would give.
    expect(next).toEqual(normalizeJsonValue(structuredClone(next)))
    expect(Object.keys(next.members)).toEqual(Object.keys(next.members).sort())
  })

  it('give identical results and fuel whether the host state shares subtrees or is a copy', async () => {
    const input = await setup(REDUCER)
    const { shared, copied } = sharedVariant()
    const key = Object.keys((copied as { members: object }).members)[3]!
    for (const payload of [{ kind: 'observe' }, { kind: 'put', key }, { kind: 'twice' }, { kind: 'same' }] as JsonValue[]) {
      const a = await new QuickJsSandbox().invoke(input({ state: shared, payload }))
      const b = await new QuickJsSandbox().invoke(input({ state: copied, payload }))
      expect(a).toEqual(b)
      expect(await fuelOf(new QuickJsSandbox(), input({ state: shared, payload }))).toBe(await fuelOf(new QuickJsSandbox(), input({ state: copied, payload })))
    }
  })

  it('copy a keyed map without transferring its entries\' text: fill cost is O(keys), not O(subtree bytes)', async () => {
    const input = await setup(REDUCER)
    // 25 records x 9 values fit the node gates; only their text (a PQ lockbox is ~2.4k hex) differs.
    const withBlob = (len: number): JsonValue => {
      const state = bigState(25) as { members: Record<string, Record<string, JsonValue>> }
      const members: Record<string, JsonValue> = {}
      for (const [pk, rec] of Object.entries(state.members)) members[pk] = { ...rec, blob: 'f'.repeat(len) }
      return normalizeJsonValue({ ...state, members })
    }
    const key = (0).toString(16).padStart(64, '0')
    const small = await fuelOf(new QuickJsSandbox(), input({ state: withBlob(40), payload: { kind: 'put', key } }))
    const large = await fuelOf(new QuickJsSandbox(), input({ state: withBlob(4_000), payload: { kind: 'put', key } }))
    // Only the one touched record's extra text crosses (under one 32 KiB transfer unit).
    expect(large - small).toBeLessThanOrEqual(1)
    expect(jsonShape(withBlob(4_000)).size).toBeGreaterThan(100_000)
  })

  it('fill a small object after several key lookups, invisibly and identically for shared and copied state', async () => {
    const input = await setup(REDUCER)
    const base = bigState(20) as Record<string, JsonValue>
    const shared = { ...base, mirror: base.members! }
    const copied = structuredClone(shared)
    const pk = (i: number) => i.toString(16).padStart(64, '0')
    const keys = [pk(1), pk(2), 'nope', pk(3), pk(4), pk(5), pk(1), 'nope2', pk(19)]
    const expected = keys.map(k => {
      const rec = (base.members as Record<string, { weight: number }>)[k]
      return rec === undefined ? [false, false, null, null] : [true, true, rec.weight, true]
    })
    const payload = { kind: 'many', keys } as JsonValue
    const a = await new QuickJsSandbox().invoke(input({ state: shared, payload }))
    const b = await new QuickJsSandbox().invoke(input({ state: copied, payload }))
    expect(a).toEqual({ ok: true, value: expect.objectContaining({ state: { out: expected, frozen: true, n: 20, zz: false } }) })
    expect(a).toEqual(b)
    expect(await fuelOf(new QuickJsSandbox(), input({ state: shared, payload }))).toBe(await fuelOf(new QuickJsSandbox(), input({ state: copied, payload })))
  })

  it('fill a record small enough to inline on its first key read, even inside a lazy map', async () => {
    // Reads three fields of one lockbox-sized record in a map too large to inline: the record is
    // one host reply, not one per key (bucketed maps of lockboxes and member records).
    const input = await setup(`export default { reduce(state, tx) {
      const r = state.members[tx.payload.key];
      return { ok: true, state: [r.publicKey, r.reader, r.weight, Object.isFrozen(r)] };
    } }`)
    const key = (7).toString(16).padStart(64, '0')
    const before = perfCounters()['vm.bridge.view'] ?? 0
    const res = await new QuickJsSandbox().invoke(input({ state: bigState(150), payload: { key } }))
    expect(res).toEqual({ ok: true, value: expect.objectContaining({ state: [key, true, 7.5, true] }) })
    // The root fill, members' key lookup and the record's single fill.
    expect((perfCounters()['vm.bridge.view'] ?? 0) - before).toBeLessThanOrEqual(3)
    const { shared, copied } = sharedVariant()
    expect(await fuelOf(new QuickJsSandbox(), input({ state: shared, payload: { key } }))).toBe(await fuelOf(new QuickJsSandbox(), input({ state: copied, payload: { key } })))
  })

  it('read a complete post-quantum member as one bounded record inside a lazy roster', async () => {
    const input = await setup(`export default { reduce(state, tx) {
      const r = state.members[tx.payload.key];
      return { ok: true, state: [r.publicKey, r.wrapKey, r.admittedBy, r.reader, r.writer,
        r.administrator, r.publisher, r.label, r.subject, r.accountId, r.membershipId,
        r.missing === undefined, Object.isFrozen(r), r.attested.attestation.payload.publicKey,
        r.attested.attestation.signature] };
    } }`)
    const members: Record<string, JsonValue> = {}
    for (let i = 0; i < 150; i++) {
      const publicKey = i.toString(16).padStart(3904, '0')
      members[publicKey] = { publicKey, wrapKey: 'b'.repeat(2432), admittedBy: 'c'.repeat(3904),
        reader: true, writer: true, administrator: false, publisher: false,
        label: 'Device', subject: 'device', accountId: 'owner', membershipId: 'd'.repeat(64),
        attested: { accountId: 'owner', subject: 'device', attestation: {
          payload: { publicKey, wrapKey: 'b'.repeat(2432), accountId: 'owner', subject: 'device', issuedAtMs: 5 },
          signature: 'e'.repeat(6618),
        } } }
    }
    const key = (7).toString(16).padStart(3904, '0')
    const before = perfCounters()['vm.bridge.view'] ?? 0
    const res = await new QuickJsSandbox().invoke(input({ state: normalizeJsonValue({ members }), payload: { key } }))
    expect(res).toEqual({ ok: true, value: expect.objectContaining({ state: [key, 'b'.repeat(2432), 'c'.repeat(3904),
      true, true, false, false, 'Device', 'device', 'owner', 'd'.repeat(64), true, true, key, 'e'.repeat(6618)] }) })
    // The full keys survive; the unrelated multi-megabyte roster remains behind lazy views.
    expect((perfCounters()['vm.bridge.view'] ?? 0) - before).toBeLessThanOrEqual(3)
  })

  it('report invalid outputs exactly as before, counting shared subtrees toward the limits', { timeout: 120_000 }, async () => {
    const input = await setup(REDUCER)
    const sandbox = new QuickJsSandbox()
    const run = (payload: JsonValue, state: JsonValue = bigState(4)) => sandbox.invoke(input({ state, payload }))
    expect(await run({ kind: 'hole' })).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: expect.stringContaining('undefined array element') })
    expect(await run({ kind: 'nan' })).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: expect.stringContaining('Non-finite') })
    expect(await run({ kind: 'class' })).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: expect.stringContaining('Non-plain object') })
    expect(await run({ kind: 'deep' })).toMatchObject({ ok: false, code: 'vm:invalid_output' })
    expect(await run({ kind: 'undef' })).toMatchObject({ ok: false, code: 'vm:invalid_output' })
    // 80,000 members x 7 values: one copy fits the 1,000,000-value output limit, two references do not.
    const large = bigState(80_000)
    const runLarge = (payload: JsonValue) => sandbox.invoke(input({ state: large, payload, maxMemoryBytes: 256 * 1024 * 1024 }))
    expect((await runLarge({ kind: 'same' })).ok).toBe(true)
    expect(await runLarge({ kind: 'twice' })).toMatchObject({ ok: false, code: 'vm:invalid_output', detail: 'Value exceeds depth/node limits' })
  })

  it('meter materialized bytes deterministically and end a starved call as vm:fuel_exhausted', async () => {
    const input = await setup(REDUCER)
    const state = bigState(2_000)
    const observe = input({ state, payload: { kind: 'observe' } })
    const lookup = input({ state, payload: { kind: 'lookup', key: '0'.repeat(64) } })
    const fuelObserve = await fuelOf(new QuickJsSandbox(), observe)
    // Reading every member costs more than updating one, and both are repeatable on a fresh sandbox.
    expect(fuelObserve).toBeGreaterThan(await fuelOf(new QuickJsSandbox(), lookup))
    expect(await fuelOf(new QuickJsSandbox(), observe)).toBe(fuelObserve)
    expect(await new QuickJsSandbox().invoke({ ...observe, maxFuel: fuelObserve - 1 })).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    expect((await new QuickJsSandbox().invoke({ ...observe, maxFuel: fuelObserve })).ok).toBe(true)
  })

  it('pass nested ctx.query() results as views, identically with and without the query memo', async () => {
    const input = await setup(REDUCER)
    const state = bigState(400)
    const key = Object.keys((state as { members: object }).members)[5]!
    const call = input({ state: null, topics: { t: state }, topicBindings: { t: { module: 'app/m' } }, payload: { kind: 'query', key } })
    const warm = new QuickJsSandbox()
    const first = await warm.invoke(call)
    const memoized = await warm.invoke(call)
    expect(first).toEqual(memoized)
    expect(first).toEqual({ ok: true, value: { ok: true, state: { member: (state as { members: Record<string, JsonValue> }).members[key]!, count: 400 } } })
    expect(await fuelOf(warm, call)).toBe(await fuelOf(new QuickJsSandbox(), call))
  })
})
