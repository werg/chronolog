import { describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'
import { admissionActorIsTimeIndependent, seedStandardModules } from './std-modules.js'

const APP_SOURCE = `export default { reduce(s, tx, ctx) {
  if (!ctx.can('writer')) return ctx.reject('denied');
  if (tx.payload && tx.payload.scoped === true && !ctx.can('scope:ops')) return ctx.reject('scope_denied');
  return { ok: true, state: (s || 0) + 1 };
} };`

describe('standard $admission memoization', () => {
  it('replays ctx.can() with identical fuel and invalidates on revocation and expiry', async context => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = { ...await seedStandardModules(cas), counter: `cas:sha256-${await cas.put(utf8(APP_SOURCE), [], 'public')}` }
    const fresh = new QuickJsSandbox({ nestedQueryMemo: false, vmImages: false })
    const warm = new QuickJsSandbox()
    context.onTestFinished(() => { fresh.dispose(); warm.dispose() })
    const author = 'ab'.repeat(1952)
    const member = { publicKey: author, reader: true, writer: true, scopes: ['ops'] }
    const run = async (members: JsonValue, time: number, maxFuel = 200_000) => {
      const input: ReducerInvocationInput = {
        imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'counter', exportName: 'default',
        topicBindings: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' } },
        method: 'reduce', state: 0, payload: { scoped: true }, logId: '12'.repeat(32),
        topics: { $admission: { members, admission: null } }, executionState: null, publicOnly: false,
        tx: { author, authorTimestampMs: time, opId: time.toString(16).padStart(64, '0'), operationId: String(time) },
        cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel, reportUsage: true,
      }
      const expected = await fresh.invoke(input)
      expect(await warm.invoke(input)).toEqual(expected)
      return expected
    }
    const allowed = { ok: true, value: { ok: true, state: 1 } }
    const denied = { ok: true, value: { ok: false, code: 'denied' } }
    const members = { [author]: member }
    expect(await run(members, 1000)).toMatchObject(allowed)
    const before = perfCounters()['vm.query.memo'] ?? 0
    expect(await run(members, 1001)).toMatchObject(allowed)
    expect(perfCounters()['vm.query.memo']).toBe(before + 2)
    expect(await run(members, 1002, 2)).toMatchObject({ ok: false, code: 'vm:fuel_exhausted' })
    expect(await run({}, 1003)).toMatchObject(denied)
    expect(await run([{ ...member, scopes: [] }], 1004)).toMatchObject({ ok: true, value: { ok: false, code: 'scope_denied' } })
    const expiring = [{ ...member, expiresAtMs: 5000 }]
    expect(await run(expiring, 4999)).toMatchObject(allowed)
    expect(await run(expiring, 5001)).toMatchObject(denied)
  })

  it('treats an actor as time-dependent when any record of it carries expiresAtMs, in every members shape', () => {
    const pk = 'ab'.repeat(1952)
    const rec = { publicKey: pk, writer: true, expiresAtMs: 5_000 }
    expect(admissionActorIsTimeIndependent({ members: { ab: { [pk]: rec } } }, pk)).toBe(false)
    expect(admissionActorIsTimeIndependent({ members: { [pk]: rec } }, pk)).toBe(false)
    expect(admissionActorIsTimeIndependent({ members: [rec] }, pk)).toBe(false)
    expect(admissionActorIsTimeIndependent({ members: [{ ...rec, expiresAtMs: null }] }, pk)).toBe(true)
    expect(admissionActorIsTimeIndependent({ members: { ab: { [pk]: { publicKey: pk, writer: true } } } }, pk)).toBe(true)
  })
})
