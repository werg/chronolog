import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  assertValidReducersConfig,
  generateSigningKeyPair,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'
import { STANDARD_MODULE_IMPORTS, seedStandardModules } from './std-modules.js'
import { mayRunUnmetered, resolveFuel } from './fuel-policy.js'
import { CONTROL_INHERITED_MAX_FUEL, DEFAULT_GENESIS_LIMITS } from '@chronolog/protocol'
import { perfCounters } from '@chronolog/canonical'

let nonce = 0
function op(logId: Uint8Array, author: Uint8Array, operationId: string, ts: bigint, updates: readonly TopicUpdate[]): KernelOperationInput {
  const core: OperationCore = {
    version: 1, logId, author, operationId, authorTimestampMs: ts,
    nonce: new Uint8Array(16).fill(++nonce % 255), visibility: 'public', updates,
  }
  return { opId: operationIdDigest(core), core }
}

const RUNTIME = { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } }
const LOOP_SOURCE = `export default { reduce(state, tx) { if (tx.payload.forever) { for (;;) {} } let n = 0; for (let i = 0; i < tx.payload.n; i++) n += i; return { ok: true, state: n }; } };`

async function fixture(options: { readonly reducers?: (imports: Record<string, string>, loop: string) => Record<string, JsonValue>; readonly builders?: boolean; readonly watchdogMs?: number } = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const loop = `cas:sha256-${await cas.put(utf8(LOOP_SOURCE), [], 'public')}`
  const admin = await generateSigningKeyPair()
  const bob = await generateSigningKeyPair()
  const adminHex = bytesToHex(admin.publicKeyBytes)
  const bobHex = bytesToHex(bob.publicKeyBytes)
  const imports = { ...std, '@app/loop': loop }
  const extra = options.reducers?.(imports, loop) ?? {}
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: {
        runtime: RUNTIME,
        imports,
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
          $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
          ...(options.builders === true
            ? { $builders: { module: 'chronolog/builders', export: 'attestedBuilders' }, $reducers: { module: 'chronolog/builders', export: 'attestedReducers' } }
            : { $reducers: { module: 'chronolog/admission', export: 'adminOnlyReducers' } }),
          loop: { module: '@app/loop' },
          ...(extra.topics as Record<string, JsonValue> | undefined),
        },
        ...Object.fromEntries(Object.entries(extra).filter(([k]) => k !== 'topics')),
      },
      $admission: {
        members: {
          [adminHex]: { publicKey: adminHex, reader: true, writer: true, administrator: true },
          [bobHex]: { publicKey: bobHex, reader: true, writer: true, administrator: false },
        },
      },
      $seals: { reducers: {}, paths: {} },
      ...(options.builders === true ? { $builders: { builders: [bobHex], auditors: [], threshold: 1, requireAudit: false, requireMountApproval: null } } : {}),
    },
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1 << 20, maxUpdatesPerOp: 8, maxFuel: 400 },
    salt: new Uint8Array(16).fill(7),
  }
  const kernel = new TopicKernel({ genesis, cas, ...(options.watchdogMs === undefined ? {} : { unmeteredWatchdogMs: options.watchdogMs }) })
  return { kernel, cas, loop, adminKey: admin.publicKeyBytes, bobKey: bob.publicKeyBytes, logId: kernel.logId }
}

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

describe('fuel policy in the kernel', () => {
  it('meters each top-level invocation at its binding budget', async () => {
    const f = await fixture({ reducers: () => ({ topics: { tight: { module: '@app/loop', fuel: { mode: 'metered', max: 2 } } } }) })
    const res = await f.kernel.materialize([
      op(f.logId, f.adminKey, 'a', 1n, [{ topic: 'loop', input: { n: 20_000 } }]),
      op(f.logId, f.adminKey, 'b', 2n, [{ topic: 'tight', input: { n: 20_000 } }]),
    ])
    expect(res.outcomes.map(o => o.rejectionCode)).toEqual([null, 'vm:fuel_exhausted'])
  })

  it('lets administrators edit the allowlist and quarantine list, and nobody else', async () => {
    const f = await fixture()
    const other = `cas:sha256-${'5'.repeat(64)}`
    const res = await f.kernel.materialize([
      op(f.logId, f.bobKey, 'b1', 1n, [{ topic: '$reducers', input: { unmetered: { add: [f.loop] } } }]),
      op(f.logId, f.adminKey, 'a1', 2n, [{ topic: '$reducers', input: { unmetered: { add: [other, f.loop] } } }]),
      op(f.logId, f.adminKey, 'a2', 3n, [{ topic: '$reducers', input: { unmetered: { remove: [other] }, quarantine: 'c'.repeat(64) } }]),
      op(f.logId, f.adminKey, 'a3', 4n, [{ topic: '$reducers', input: { unmetered: { add: ['not-a-hash'] } } }]),
      op(f.logId, f.adminKey, 'a4', 5n, [{ topic: '$reducers', input: { topics: { loop: { module: '@app/loop', fuel: { mode: 'unmetered' } } } } }]),
    ])
    expect(res.outcomes.map(o => o.rejectionCode)).toEqual(['admin_required', null, null, 'invalid_unmetered', null])
    const reducers = f.kernel.topic('$reducers') as Record<string, JsonValue>
    expect(reducers.unmetered).toEqual([f.loop])
    expect(reducers.quarantined).toEqual(['c'.repeat(64)])
    expect((reducers.topics as Record<string, Record<string, JsonValue>>).loop!.fuel).toEqual({ mode: 'unmetered' })
    expect(res.outcomes[2]!.events.map(e => e.topic)).toEqual(['$reducers.updated', '$reducers.quarantined'])
  })

  it('freezes the allowlist through $seals', async () => {
    const f = await fixture()
    const res = await f.kernel.materialize([
      op(f.logId, f.adminKey, 's', 1n, [{ topic: '$seals', input: { action: 'sealPath', topic: '$reducers', path: 'unmetered', mode: 'frozen', allowMutableReducer: true } }]),
      op(f.logId, f.adminKey, 'u', 2n, [{ topic: '$reducers', input: { unmetered: { add: [f.loop] } } }]),
    ])
    expect(res.outcomes[0]!.rejectionCode).toBeNull()
    expect(res.outcomes[1]!.rejectionCode).toMatch(/^seal:/)
  })

  it('keeps fuel policy and allowlist changes administrator-only under attested builds', async () => {
    const f = await fixture({ builders: true })
    const res = await f.kernel.materialize([
      op(f.logId, f.bobKey, 'b1', 1n, [{ topic: '$reducers', input: { unmetered: { add: [f.loop] } } }]),
      op(f.logId, f.bobKey, 'b2', 2n, [{ topic: '$reducers', input: { topics: { loop: { module: f.loop, fuel: { mode: 'unmetered' } } } } }]),
      op(f.logId, f.adminKey, 'a1', 3n, [{ topic: '$reducers', input: { unmetered: { add: [f.loop] } } }]),
    ])
    expect(res.outcomes.map(o => o.rejectionCode)).toEqual(['admin_required', 'admin_required', null])
  })
})

describe('unmetered tier, watchdog and quarantine', () => {
  const unmeteredLoop = (_imports: Record<string, string>, loop: string): Record<string, JsonValue> => ({
    fuelPolicy: 1,
    unmetered: [loop],
    topics: {
      free: { module: '@app/loop', fuel: { mode: 'unmetered' } },
    },
  })

  it('runs allowlisted code unmetered and everything else at the inherited budget', async () => {
    const f = await fixture({ reducers: unmeteredLoop })
    const res = await f.kernel.materialize([
      op(f.logId, f.adminKey, 'a', 1n, [{ topic: 'free', input: { n: 2_000_000 } }]),
      op(f.logId, f.adminKey, 'b', 2n, [{ topic: 'loop', input: { n: 2_000_000 } }]),
    ])
    expect(res.outcomes.map(o => o.rejectionCode)).toEqual([null, 'vm:fuel_exhausted'])
    expect(f.kernel.topic('free')).toBe(1_999_999_000_000)
    const counters = perfCounters()
    expect(Object.keys(counters).some(k => k.startsWith('reducer.unmetered.') && k.endsWith('.calls'))).toBe(true)
    expect(Object.keys(counters).some(k => k.startsWith('reducer.metered.') && k.endsWith('.fuel'))).toBe(true)
  })

  it('halts at an op the watchdog stops, records nothing, and resumes once it is quarantined', async () => {
    const f = await fixture({ reducers: unmeteredLoop, watchdogMs: 150 })
    const hang = op(f.logId, f.bobKey, 'hang', 10n, [{ topic: 'free', input: { forever: true } }])
    const after = op(f.logId, f.adminKey, 'after', 20n, [{ topic: 'loop', input: { n: 3 } }])
    const first = await f.kernel.materialize([hang, after])
    expect(first.outcomes).toEqual([])
    expect(first.stuck).toMatchObject({ opId: bytesToHex(hang.opId), topic: 'free', method: 'reduce', authorTimestampMs: 10n })
    expect(first.pendingDependencies).toEqual([`stuck/op:${bytesToHex(hang.opId)}`])
    // Same prefix: reported again without another watchdog period.
    const started = Date.now()
    const again = await f.kernel.materialize([hang, after])
    expect(Date.now() - started).toBeLessThan(140)
    expect(again.stuck?.opId).toBe(bytesToHex(hang.opId))
    // A non-administrator cannot quarantine; an administrator's op authored just before it can.
    const forged = op(f.logId, f.bobKey, 'q0', 8n, [{ topic: '$reducers', input: { quarantine: bytesToHex(hang.opId) } }])
    const quarantine = op(f.logId, f.adminKey, 'q', 9n, [{ topic: '$reducers', input: { quarantine: bytesToHex(hang.opId) } }])
    const res = await f.kernel.materialize([hang, after, forged, quarantine])
    expect(res.stuck).toBeUndefined()
    expect(res.pendingDependencies).toEqual([])
    expect(res.outcomes.map(o => [o.opId, o.rejectionCode])).toEqual([
      [bytesToHex(forged.opId), 'admin_required'],
      [bytesToHex(quarantine.opId), null],
      [bytesToHex(hang.opId), 'quarantined'],
      [bytesToHex(after.opId), null],
    ])
  })
})
