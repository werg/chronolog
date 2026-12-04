import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import {
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  generateSigningKeyPair,
  genesisLogId,
  operationIdDigest,
  signOperationCore,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { admissionActorIsTimeIndependent, seedStandardModules } from './std-modules.js'

type KeyPair = Awaited<ReturnType<typeof generateSigningKeyPair>>

async function makeOp(logId: Uint8Array, kp: KeyPair, operationId: string, ts: bigint, updates: TopicUpdate[]): Promise<KernelOperationInput> {
  const core: OperationCore = {
    version: 1,
    logId,
    author: kp.publicKeyBytes,
    operationId,
    authorTimestampMs: ts,
    nonce: new Uint8Array(16).fill(Number(ts % 250n) + 1),
    visibility: 'public',
    updates,
  }
  const signed = await signOperationCore(core, kp.privateKey)
  return { opId: operationIdDigest(signed.coreBytes), core }
}

/** Deterministic PRNG (mulberry32), so a failing stream is reproducible from its seed. */
function rng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const APP_SOURCE = `export default { reduce(s, tx, ctx) {
  if (!ctx.can('writer')) return ctx.reject('denied');
  if (tx.payload && tx.payload.scoped === true && !ctx.can('scope:ops')) return ctx.reject('scope_denied');
  return { ok: true, state: (s || 0) + 1 };
} };`

interface Scenario {
  readonly name: string
  readonly maxFuel: number
  readonly preset: 'attestedAdmission' | 'openAdmission'
  readonly arrayMembers: boolean
  readonly antiSpam: boolean
}

/**
 * One random stream: admin, two writers (one expiring mid-stream, one with a scope), an outsider;
 * ops of 1-3 updates in random order over topics with different access rules, small and oversized
 * payloads, timestamps across the expiry, and late `$admission` changes.
 */
async function runScenario(scenario: Scenario, seed: number): Promise<{ readonly codes: ReadonlySet<string | null>; readonly accepted: number }> {
  const rand = rng(seed)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const [admin, steady, expiring, outsider] = await Promise.all([0, 1, 2, 3].map(() => generateSigningKeyPair()))
  const hex = (k: KeyPair): string => bytesToHex(k.publicKeyBytes)
  const records = [
    { publicKey: hex(admin!), wrapKey: 'a'.repeat(2368), reader: true, writer: true, administrator: true, publisher: true },
    { publicKey: hex(steady!), wrapKey: 'b'.repeat(2368), reader: true, writer: true, administrator: false, publisher: false, scopes: ['ops'] },
    { publicKey: hex(expiring!), wrapKey: 'c'.repeat(2368), reader: true, writer: true, administrator: false, publisher: true, expiresAtMs: 5_000 },
  ]
  const members: JsonValue = scenario.arrayMembers ? records : Object.fromEntries(records.map(r => [r.publicKey, r]))
  const admission: JsonValue = scenario.preset === 'openAdmission'
    ? {
        admins: [hex(admin!)],
        members,
        openRead: true,
        openWrite: false,
        topicAccess: { pub: { requiredCapability: 'publisher' } },
        ...(scenario.antiSpam ? { antiSpam: { maxPayloadBytes: 2_000 } } : {}),
      }
    : { members, admission: null, topicAccess: { pub: { requiredCapability: 'publisher' } } }
  const app = await putPackageDag(cas, { name: 'memo-app', files: { 'index.js': APP_SOURCE }, builtins: [] })
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    limits: { ...DEFAULT_GENESIS_LIMITS, maxFuel: scenario.maxFuel },
    salt: new Uint8Array(16).fill(seed & 0xff),
    initialTopics: {
      $admission: admission,
      $reducers: {
        runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
        imports: { ...std, '@app/c': app.ref },
        topics: {
          $admission: { module: 'chronolog/admission', export: scenario.preset },
          c: { module: '@app/c' },
          d: { module: '@app/c' },
          pub: { module: '@app/c' },
        },
      },
    },
  }
  const logId = genesisLogId(encodeLogGenesis(genesis))
  const authors = [admin!, steady!, expiring!, outsider!]
  const ops: KernelOperationInput[] = []
  let ts = 1_000n
  for (let i = 0; i < 48; i++) {
    ts += BigInt(1 + Math.floor(rand() * 250))
    if (i === 30 || i === 40) {
      const target = i === 30 ? steady! : expiring!
      ops.push(await makeOp(logId, admin!, `adm-${i}`, ts, [{ topic: '$admission', input: { action: 'removeMember', publicKey: hex(target) } }]))
      continue
    }
    // A small then an oversized write by the same member on the same topic (the quota case).
    if (i === 3 || i === 4) {
      ops.push(await makeOp(logId, steady!, `quota-${i}`, ts, [{ topic: 'c', input: i === 3 ? { i } : { blob: 'q'.repeat(6_000) } }]))
      continue
    }
    const author = authors[Math.floor(rand() * authors.length)]!
    const topics = ['c', 'd', 'pub'].sort(() => rand() - 0.5).slice(0, 1 + Math.floor(rand() * 3))
    const updates: TopicUpdate[] = topics.map(topic => {
      const r = rand()
      const input: JsonValue = r < 0.2
        ? { blob: 'x'.repeat(4_000 + Math.floor(rand() * 60_000)) }
        : r < 0.3
          ? { nums: Array.from({ length: 2_000 + Math.floor(rand() * 4_000) }, (_, k) => k) }
          : r < 0.45 ? { scoped: true } : { i }
      return { topic, input }
    })
    ops.push(await makeOp(logId, author, `op-${i}`, ts, updates))
  }

  // An expiring member writing before and after its expiry.
  ops.push(await makeOp(logId, expiring!, 'exp-before', 4_000n, [{ topic: 'c', input: { i: -1 } }]))
  ops.push(await makeOp(logId, expiring!, 'exp-after', 6_000n, [{ topic: 'c', input: { i: -2 } }]))

  const verdicts = (r: Awaited<ReturnType<TopicKernel['materialize']>>): string[] =>
    r.outcomes.map(o => `${o.opId}:${o.outcome}:${o.rejectionCode ?? ''}`)

  // Reference: no memo at all.
  const reference = new TopicKernel({ genesis, cas, nestedQueryMemo: false })
  // Warm replica: memo on, materializing growing prefixes with one long-lived kernel.
  const warm = new TopicKernel({ genesis, cas })
  // Restarted replica: memo on, a fresh kernel over the whole history at once.
  const fresh = new TopicKernel({ genesis, cas })
  try {
    const ref = await reference.materialize(ops)
    for (const k of [8, 17, 29, 41]) await warm.materialize(ops.slice(0, k))
    const w = await warm.materialize(ops)
    const f = await fresh.materialize(ops)
    const label = `${scenario.name} seed=${seed}`
    expect(verdicts(w), label).toEqual(verdicts(ref))
    expect(verdicts(f), label).toEqual(verdicts(ref))
    expect(warm.snapshot().stateRoot, label).toBe(reference.snapshot().stateRoot)
    expect(fresh.snapshot().stateRoot, label).toBe(reference.snapshot().stateRoot)

    const codes = new Set(ref.outcomes.map(o => o.rejectionCode))
    const accepted = ref.outcomes.filter(o => o.outcome === 'accepted').length
    // The stream must exercise what it is meant to: both verdicts, expiry, and (when on) quota.
    if (scenario.maxFuel >= 200_000) {
      expect(accepted > 0 && accepted < ref.outcomes.length, label).toBe(true)
      expect(codes.has('writer_required') && codes.has('publisher_required'), label).toBe(true)
    }
    const byOperationId = new Map(ref.outcomes.map(o => [o.operationId, o]))
    if (scenario.maxFuel >= 200_000) {
      expect(byOperationId.get('exp-before')!.outcome, label).toBe('accepted')
      expect(byOperationId.get('exp-after')!.rejectionCode, label).toBe('writer_required')
    }
    if (scenario.antiSpam) {
      expect(byOperationId.get('quota-3')!.outcome, label).toBe('accepted')
      expect(byOperationId.get('quota-4')!.rejectionCode, label).toBe('quota:payload_too_large')
    }
    return { codes, accepted }
  } finally {
    reference.sandbox.dispose()
    warm.sandbox.dispose()
    fresh.sandbox.dispose()
  }
}

describe('standard $admission memoization', () => {
  it('replays nested ctx.can() and invalidates immediately when $admission changes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const std = await seedStandardModules(cas)
    const admin = await generateSigningKeyPair()
    const writer = await generateSigningKeyPair()
    const adminHex = bytesToHex(admin.publicKeyBytes)
    const writerHex = bytesToHex(writer.publicKeyBytes)
    const appPkg = await putPackageDag(cas, {
      name: 'counter-can',
      files: { 'index.js': `export default { reduce(s, tx, ctx) { if (!ctx.can('writer')) return ctx.reject('denied'); return { ok: true, state: (s || 0) + 1 }; } };` },
      builtins: [],
    })
    const genesis: LogGenesis = {
      version: 1,
      privateLog: false,
      limits: DEFAULT_GENESIS_LIMITS,
      salt: new Uint8Array(16).fill(71),
      initialTopics: {
        $admission: {
          members: {
            [adminHex]: { publicKey: adminHex, wrapKey: 'a'.repeat(2368), reader: true, writer: true, administrator: true, publisher: true },
            [writerHex]: { publicKey: writerHex, wrapKey: 'b'.repeat(2368), reader: true, writer: true, administrator: false, publisher: false },
          },
          admission: null,
        },
        $reducers: {
          runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
          imports: { ...std, '@app/c': appPkg.ref },
          topics: {
            $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
            c: { module: '@app/c' },
          },
        },
      },
    }
    const logId = genesisLogId(encodeLogGenesis(genesis))
    const kernel = new TopicKernel({ genesis, cas })
    try {
      const ops: KernelOperationInput[] = []
      for (let i = 0; i < 10; i++) ops.push(await makeOp(logId, writer, `w-${i}`, BigInt(1000 + i), [{ topic: 'c', input: {} }]))
      resetPerfCounters()
      const r1 = await kernel.materialize(ops)
      expect(r1.outcomes.every(o => o.outcome === 'accepted')).toBe(true)
      expect(kernel.topic('c')).toBe(10)
      expect(perfCounters()['vm.query.memo']).toBe(9)

      const revokeOp = await makeOp(logId, admin, 'revoke-w', 2000n, [{ topic: '$admission', input: { action: 'removeMember', publicKey: writerHex } }])
      const deniedOp = await makeOp(logId, writer, 'w-after', 2001n, [{ topic: 'c', input: {} }])
      const r2 = await kernel.materialize([...ops, revokeOp, deniedOp])
      expect(r2.outcomes.at(-2)!.outcome).toBe('accepted')
      expect(r2.outcomes.at(-1)!.outcome).toBe('rejected')
      expect(r2.outcomes.at(-1)!.rejectionCode).toBe('writer_required')
      expect(kernel.topic('c')).toBe(10)
    } finally {
      kernel.sandbox.dispose()
    }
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

  const scenarios: Scenario[] = [
    { name: 'attested, keyed members', maxFuel: 200_000, preset: 'attestedAdmission', arrayMembers: false, antiSpam: false },
    { name: 'attested, array members', maxFuel: 200_000, preset: 'attestedAdmission', arrayMembers: true, antiSpam: false },
    { name: 'open, array members, payload quota', maxFuel: 200_000, preset: 'openAdmission', arrayMembers: true, antiSpam: true },
    { name: 'open, keyed members, payload quota', maxFuel: 200_000, preset: 'openAdmission', arrayMembers: false, antiSpam: true },
  ]
  for (const scenario of scenarios) {
    it(`differential: memo off = warm replica = restarted replica (${scenario.name})`, async () => {
      for (const seed of [1, 2, 3]) await runScenario(scenario, seed)
    }, 120_000)
  }

  it('differential under tight fuel budgets (exhaustion at the boundary is identical)', async () => {
    let boundary = 0
    for (const maxFuel of [1, 2, 3, 4, 6, 8, 12]) {
      const { codes, accepted } = await runScenario({ name: `tight fuel ${maxFuel}`, maxFuel, preset: 'attestedAdmission', arrayMembers: false, antiSpam: false }, maxFuel)
      if (codes.has('vm:fuel_exhausted') && accepted > 0) boundary++
    }
    // Some budgets must sit at the boundary: part of the stream fits, part exhausts.
    expect(boundary).toBeGreaterThan(0)
  }, 120_000)
})
