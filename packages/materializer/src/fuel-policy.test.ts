import { describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { assertValidReducersConfig, CONTROL_INHERITED_MAX_FUEL, DEFAULT_GENESIS_LIMITS, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID, QuickJsSandbox } from './quickjs-sandbox.js'
import { ReducerStuckError } from './wasm-sandbox.js'
import { standardSandbox } from './std/standard-sandbox.fixture.js'
import { STANDARD_MODULE_IMPORTS } from './std-modules.js'
import { invocationFuel, mayRunUnmetered, resolveFuel } from './fuel-policy.js'

const RUNTIME = { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } }
const LOOP_SOURCE = `export default { reduce(state, tx) { if (tx.payload.forever) { for (;;) {} } let n = 0; for (let i = 0; i < tx.payload.n; i++) n += i; return { ok: true, state: n }; } };`

describe('fuel policy schema (v1)', () => {
  it('derives unmetered permission only from the pinned application definition', () => {
    const refs = Object.values(STANDARD_MODULE_IMPORTS)
    const metered = assertValidReducersConfig({ runtime: RUNTIME, imports: STANDARD_MODULE_IMPORTS, topics: {} })
    const trusted = assertValidReducersConfig({ runtime: RUNTIME, imports: STANDARD_MODULE_IMPORTS, topics: {}, unmetered: [...new Set(refs)].sort() })
    for (const ref of refs) {
      expect(mayRunUnmetered(metered, ref)).toBe(false)
      expect(mayRunUnmetered(trusted, ref)).toBe(true)
    }
  })

  it('validates binding policies, the allowlist and the quarantine list', () => {
    const base = { runtime: RUNTIME, imports: { a: `cas:sha256-${'1'.repeat(64)}` } }
    const ok = (topics: JsonValue, extra: Record<string, JsonValue> = {}) => assertValidReducersConfig({ ...base, topics, ...extra })
    expect(ok({ t: { module: 'a', fuel: 'inherit' } }).topics.t!.fuel).toBe('inherit')
    expect(ok({ t: { module: 'a', fuel: { mode: 'metered', max: 10 } } }).topics.t!.fuel).toEqual({ mode: 'metered', max: 10 })
    expect(ok({ t: { module: 'a', fuel: { mode: 'unmetered' } } }).topics.t!.fuel).toEqual({ mode: 'unmetered' })
    for (const fuel of ['none', { mode: 'metered' }, { mode: 'metered', max: 0 }, { mode: 'metered', max: 1.5 }, { mode: 'unmetered', max: 3 }, { mode: 'native' }]) {
      expect(() => ok({ t: { module: 'a', fuel } })).toThrow(/fuel policy/)
    }
    const r1 = `cas:sha256-${'1'.repeat(64)}`, r2 = `cas:sha256-${'2'.repeat(64)}`
    expect(ok({}, { fuelPolicy: 1, unmetered: [r1, r2], quarantined: ['a'.repeat(64)] }).unmetered).toEqual([r1, r2])
    expect(() => ok({}, { fuelPolicy: 2 })).toThrow(/fuelPolicy/)
    expect(() => ok({}, { unmetered: [r2, r1] })).toThrow(/ascending/)
    expect(() => ok({}, { unmetered: [r1, r1] })).toThrow(/ascending/)
    expect(() => ok({}, { unmetered: ['chronolog/admission'] })).toThrow(/unmetered/)
    expect(() => ok({}, { quarantined: ['A'.repeat(64)] })).toThrow(/quarantined/)
    // Logs written before the schema keep validating to the same three fields.
    expect(Object.keys(ok({ t: { module: 'a' } }))).toEqual(['runtime', 'imports', 'topics'])
  })

  it('resolves inherit, metered and unmetered against the allowlist', () => {
    const app = `cas:sha256-${'3'.repeat(64)}`
    const std = STANDARD_MODULE_IMPORTS['chronolog/admission']!
    const cfg = assertValidReducersConfig({ runtime: RUNTIME, imports: { 'chronolog/admission': std, app }, topics: {}, unmetered: [app] })
    expect(resolveFuel(cfg, { module: 'app' }, 77, 't')).toEqual({ mode: 'metered', max: 77 })
    expect(resolveFuel(cfg, { module: 'app', fuel: { mode: 'metered', max: 5 } }, 77, 't')).toEqual({ mode: 'metered', max: 5 })
    expect(resolveFuel(cfg, { module: 'app', fuel: { mode: 'unmetered' } }, 77, 't')).toEqual({ mode: 'unmetered' })
    expect(resolveFuel(cfg, { module: 'chronolog/admission', fuel: { mode: 'unmetered' } }, 77, 't')).toEqual({ mode: 'metered', max: 77 })
    const other = `cas:sha256-${'4'.repeat(64)}`
    expect(resolveFuel(cfg, { module: other, fuel: { mode: 'unmetered' } }, 77, 't')).toEqual({ mode: 'metered', max: 77 })
  })

  it('caps an inheriting control topic below a large application budget', () => {
    const app = `cas:sha256-${'3'.repeat(64)}`
    const std = STANDARD_MODULE_IMPORTS['chronolog/admission']!
    const cfg = assertValidReducersConfig({ runtime: RUNTIME, imports: { 'chronolog/admission': std, app }, topics: {} })
    expect(DEFAULT_GENESIS_LIMITS.maxFuel).toBeLessThanOrEqual(CONTROL_INHERITED_MAX_FUEL)
    const big = 50 * CONTROL_INHERITED_MAX_FUEL
    expect(resolveFuel(cfg, { module: 'app' }, big, 'notes')).toEqual({ mode: 'metered', max: big })
    expect(resolveFuel(cfg, { module: 'chronolog/admission' }, big, '$admission')).toEqual({ mode: 'metered', max: CONTROL_INHERITED_MAX_FUEL })
    // A smaller genesis budget still applies; an explicit policy is the binding's own.
    expect(resolveFuel(cfg, { module: 'chronolog/admission' }, 77, '$admission')).toEqual({ mode: 'metered', max: 77 })
    expect(resolveFuel(cfg, { module: 'chronolog/admission', fuel: { mode: 'metered', max: big } }, big, '$admission')).toEqual({ mode: 'metered', max: big })
    expect(resolveFuel(cfg, { module: 'chronolog/admission', fuel: { mode: 'unmetered' } }, big, '$admission')).toEqual({ mode: 'metered', max: CONTROL_INHERITED_MAX_FUEL })
    // Unmetered refused (not allowlisted) falls back to the capped inherited budget.
    expect(resolveFuel(cfg, { module: 'app', fuel: { mode: 'unmetered' } }, big, '$builders')).toEqual({ mode: 'metered', max: CONTROL_INHERITED_MAX_FUEL })
  })
})

describe('standard reducer fuel policy', () => {
  it.each(['adminOnlyReducers', 'attestedReducers'])('%s reserves allowlist and quarantine edits for administrators', async preset => {
    const admin = 'a'.repeat(3904)
    const writer = 'b'.repeat(3904)
    const loop = `cas:sha256-${'3'.repeat(64)}`
    const other = `cas:sha256-${'5'.repeat(64)}`
    const quarantine = 'c'.repeat(64)
    const vm = await standardSandbox({
      $admission: { members: {
        [admin]: { publicKey: admin, reader: true, writer: true, administrator: true },
        [writer]: { publicKey: writer, reader: true, writer: true },
      } },
      $reducers: { runtime: RUNTIME, imports: { loop }, topics: { loop: { module: 'loop' } } },
      ...(preset === 'attestedReducers' ? { $builders: { builders: [writer], auditors: [], threshold: 1, requireAudit: false } } : {}),
    })
    try {
      const allow = { unmetered: { add: [other, loop] } }
      const free = { topics: { loop: { module: 'loop', fuel: { mode: 'unmetered' } } } }
      for (const edit of [allow, free, { quarantine }]) {
        expect(await vm.reduce('$reducers', writer, edit)).toMatchObject({ ok: false, code: 'admin_required' })
      }
      expect(await vm.reduce('$reducers', admin, allow)).toMatchObject({ ok: true, state: { unmetered: [loop, other] } })
      expect(await vm.reduce('$reducers', admin, { unmetered: { remove: [other] }, quarantine })).toMatchObject({
        ok: true, events: [{ topic: '$reducers.updated' }, { topic: '$reducers.quarantined' }],
      })
      expect(await vm.reduce('$reducers', admin, { unmetered: { add: ['bad'] } })).toMatchObject({ ok: false, code: 'invalid_unmetered' })
      expect(await vm.reduce('$reducers', admin, free)).toMatchObject({ ok: true })
      expect(vm.topic('$reducers')).toMatchObject({ ...free, unmetered: [loop], quarantined: [quarantine] })
    } finally { vm.dispose() }
  })
})

async function fixture(sandbox: QuickJsSandbox) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const loop = `cas:sha256-${await cas.put(utf8(LOOP_SOURCE), [], 'public')}`
  const config = assertValidReducersConfig({
    runtime: RUNTIME, imports: { '@app/loop': loop }, fuelPolicy: 1, unmetered: [loop],
    topics: {
      loop: { module: '@app/loop' },
      tight: { module: '@app/loop', fuel: { mode: 'metered', max: 2 } },
      free: { module: '@app/loop', fuel: { mode: 'unmetered' } },
    },
  })
  return (topic: 'loop' | 'tight' | 'free', payload: JsonValue) => {
    const binding = config.topics[topic]!
    return sandbox.invoke({
      imports: config.imports, builtins: config.runtime.builtins, moduleSpecifier: binding.module, exportName: 'default',
      method: 'reduce', logId: 'ab'.repeat(32), state: null, payload, topics: {},
      tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), operationId: 'loop', authorTimestampMs: 10 },
      cas, casPartition: 'public', readOnly: false, executionState: null, publicOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, ...invocationFuel(config, binding, 400, topic),
    })
  }
}

describe('QuickJS binding fuel budgets', () => {
  it('applies each binding budget independently to the same module', async () => {
    const sandbox = new QuickJsSandbox()
    try {
      const run = await fixture(sandbox)
      expect(await run('loop', { n: 20_000 })).toMatchObject({ ok: true, value: { state: 199_990_000 } })
      expect(await run('tight', { n: 20_000 })).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
      expect(await run('loop', { n: 2_000_000 })).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
      expect(await run('free', { n: 2_000_000 })).toMatchObject({ ok: true, value: { state: 1_999_999_000_000 } })
      const counters = perfCounters()
      expect(Object.keys(counters).some(k => k.startsWith('reducer.unmetered.') && k.endsWith('.calls'))).toBe(true)
      expect(Object.keys(counters).some(k => k.startsWith('reducer.metered.') && k.endsWith('.fuel'))).toBe(true)
    } finally { sandbox.dispose() }
  })

  it('interrupts a stuck unmetered call without returning an outcome and runs the next call', async () => {
    const sandbox = new QuickJsSandbox({ unmeteredWatchdogMs: 150 })
    try {
      const run = await fixture(sandbox)
      await expect(run('free', { forever: true })).rejects.toThrow(ReducerStuckError)
      expect(await run('loop', { n: 3 })).toEqual({ ok: true, value: { ok: true, state: 3 } })
    } finally { sandbox.dispose() }
  })
})
