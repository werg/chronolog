import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  canonicalEventPayload,
  generateEd25519KeyPair,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from './kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'
import { generateJets } from '../../../tools/build-std-jets.js'

/** Deterministic PRNG (mulberry32), so a failing seed reproduces. */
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

const CONTROL = ['$admission', '$keys', '$seals', '$publications', '$reducers'] as const

async function world(nativeJets: 'on' | 'off' | 'shadow', keys: { admin: Uint8Array; bob: Uint8Array; eve: Uint8Array; host: Uint8Array }, metered?: { readonly maxFuel: number }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const hex = (k: Uint8Array) => bytesToHex(k)
  const unmetered = metered === undefined ? { mode: 'unmetered' } : 'inherit'
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports: std,
        fuelPolicy: 1,
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission', fuel: unmetered },
          $seals: { module: 'chronolog/seals', export: 'monotonicSeals', fuel: unmetered },
          $keys: { module: 'chronolog/groups', export: 'keyGroups', fuel: unmetered },
          $publications: { module: 'chronolog/publications', export: 'signedReleases', fuel: unmetered },
          $reducers: { module: 'chronolog/admission', export: 'adminOnlyReducers', fuel: unmetered },
        },
      },
      $admission: {
        members: {
          [hex(keys.admin)]: { publicKey: hex(keys.admin), wrapKey: 'a'.repeat(64), reader: true, writer: true, administrator: true, publisher: true },
          [hex(keys.bob)]: { publicKey: hex(keys.bob), wrapKey: 'b'.repeat(64), reader: true, writer: true, administrator: false },
        },
        // A real host key, so attested admissions and the paranoid owner-device gate (P2) run.
        admission: { hostKey: hex(keys.host), accounts: ['acct-owner'] },
        schedule: [{ effectiveAfterMs: -1, policy: { kind: 'open' } }],
      },
      $seals: { reducers: {}, paths: {} },
      $keys: { groups: { default: { distribution: 'flat', policy: { rotateOnRemove: true, minSuite: 'hpke-x25519-aes256gcm', paddingBucketBytes: 0, hideEnvelopeAuthor: false }, currentEpoch: -1, epochs: {} } } },
      $publications: { format: 'chronolog-publications/v2', defaultBranch: 'main', branches: {}, routes: {} },
    },
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1 << 20, maxUpdatesPerOp: 8, maxFuel: metered?.maxFuel ?? 200_000 },
    salt: new Uint8Array(16).fill(3),
  }
  return new TopicKernel({ genesis, cas, nativeJets })
}

/** A random control op: mostly well-formed actions of every std control module, with junk mixed in. */
function randomUpdate(r: () => number, pks: readonly string[], opIds: readonly string[], attestations: readonly JsonValue[] = [], hostPk = ''): TopicUpdate {
  const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!
  const hex = (n: number) => Array.from({ length: n }, () => '0123456789abcdef'[Math.floor(r() * 16)]).join('')
  const junk = (): JsonValue => pick<JsonValue>([null, 0, -1, 1.5, '', 'x', true, [], {}, [1, 'a'], { a: { b: [null] } }, hex(64), 'cas:sha256-' + hex(64)])
  const key = () => (r() < 0.8 ? pick(pks) : r() < 0.5 ? hex(64) : junk())
  const grant = () => ({ reader: r() < 0.8, writer: r() < 0.6, administrator: r() < 0.2, publisher: r() < 0.2, ...(r() < 0.3 ? { scopes: [pick(['a', 'b', 'c'])] } : {}) })
  const box = () => ({ suite: pick(['hpke-x25519-aes256gcm', 'hpke-xwing-aes256gcm', 'bogus']), encapsulatedKey: hex(pick([64, 2176, 10])), ciphertext: hex(96) })
  const topic = pick(CONTROL)
  let input: JsonValue
  if (r() < 0.07) {
    input = junk()
  } else if (topic === '$admission') {
    input = pick<() => JsonValue>([
      () => ({ action: 'setMember', member: { publicKey: key(), wrapKey: hex(64), ...grant(), ...(r() < 0.2 ? { subject: 'agent' } : {}), ...(r() < 0.2 ? { attested: junk() } : {}) } }),
      // Host-attested admissions (owner devices, agents, another account), some with a mismatched member.
      () => {
        const att = attestations.length > 0 ? pick(attestations) as { payload: { publicKey: string; subject?: string } } : null
        if (att === null) return junk()
        return { action: 'setMember', member: { publicKey: r() < 0.9 ? att.payload.publicKey : key(), ...grant(), ...(att.payload.subject === 'agent' && r() < 0.9 ? { subject: 'agent' } : {}) }, attestation: att as unknown as JsonValue }
      },
      () => ({ action: 'removeMember', publicKey: key() }),
      () => ({ action: 'setMode', mode: pick(['attested', 'paranoid', 'strict', 'open', junk()]) }),
      () => ({ action: 'createInvite', invite: { id: pick(['i1', 'i2', hex(8)]), role: pick(['reader', 'writer', 'admin', 'x']), ...(r() < 0.5 ? { maxUses: Math.floor(r() * 3) } : {}) } }),
      () => ({ action: 'revokeInvite', inviteId: pick(['i1', 'i2', junk()]) }),
      () => ({ action: 'addAccount', account: pick(['acct:1', 'acct:2', junk()]) }),
      () => ({ action: 'removeAccount', account: pick(['acct:1', junk()]) }),
      () => ({ action: 'setOwnerGrant', grant: grant() }),
      () => ({ action: 'setAgentGrant', grant: grant() }),
      () => ({ action: 'setSnapshotTrust', mode: pick(['verify', 'administrators', 'none', 'bogus']) }),
      () => ({ action: 'rotateWrapKey', wrapKey: pick([hex(64), junk()]) }),
      () => ({ action: 'setSignalPolicy', policy: { rules: [{ topicPattern: pick(['*', 'a.*', 'b']), effect: pick(['allow', 'deny', 'x']), authors: [pick(['reader', 'writer', '*', 'scope:a', key()])] }] } }),
      () => ({ action: 'setTopicAccess', topic: pick(['notes', 'x']), access: { allowPublicWrite: r() < 0.5, requiredCapability: pick(['writer', 'scope:a']) } }),
      () => ({ action: 'setGroupPolicy', groupPolicy: { minSuite: pick(['hpke-x25519-aes256gcm', 'hpke-xwing-aes256gcm']) } }),
      () => ({ action: 'pinHostKey', hostKey: hostPk !== '' && r() < 0.7 ? hostPk : pick([hex(64), junk()]) }),
      // Leaving paranoid mode (owner-device gate, P2).
      () => ({ action: 'setMode', mode: r() < 0.5 ? 'paranoid' : 'attested' }),
      () => ({ action: pick(['blockAuthor', 'vouchAuthor', 'unblockAuthor']), author: key() }),
      () => ({ action: 'admit', member: { publicKey: key() } }),
    ])()
  } else if (topic === '$keys') {
    const boxes: Record<string, JsonValue> = {}
    for (const pk of pks) if (r() < 0.7) boxes[pk] = box()
    input = pick<() => JsonValue>([
      () => ({ action: 'rotateGroupEpoch', ...(r() < 0.3 ? { group: pick(['default', hex(64)]) } : {}), epoch: Math.floor(r() * 4) - 1, keyCommitment: hex(64), boxes }),
      () => ({ action: 'grantGroupBoxes', epochBoxes: { [String(Math.floor(r() * 3))]: { [pick(pks)]: box() } } }),
      () => ({ action: 'createGroup', group: pick([hex(64), 'label']), policy: { rotateOnRemove: r() < 0.5 } }),
      () => ({ action: 'setPolicy', policy: { maxOpsPerEpoch: Math.floor(r() * 5), paddingBucketBytes: pick([0, 256, 3]) }, ...(r() < 0.3 ? { distribution: pick(['flat', 'tree']) } : {}) }),
      () => ({ action: 'removeMember', member: key() }),
    ])()
  } else if (topic === '$seals') {
    input = pick<() => JsonValue>([
      () => ({ action: 'sealPath', topic: pick(['$admission', '$keys', '$publications']), path: pick(['members', 'admission.mode', 'history', 'groups']), mode: pick(['frozen', 'append-only']), allowMutableReducer: r() < 0.7 }),
      () => ({ action: 'sealReducer', topic: pick(CONTROL) }),
      () => ({ action: 'seal', paths: [] }),
    ])()
  } else if (topic === '$publications') {
    input = pick<() => JsonValue>([
      () => ({ action: 'publish', entry: 'index.html', files: [{ path: pick(['index.html', 'a/b.js', '../x']), hash: hex(64), size: Math.floor(r() * 100), type: 'text/html' }] }),
      () => ({ action: 'rollback', revision: Math.floor(r() * 3) }),
    ])()
  } else {
    input = pick<() => JsonValue>([
      () => ({ unmetered: { add: [pick(['cas:sha256-' + hex(64), 'junk'])] } }),
      () => ({ quarantine: opIds.length > 0 && r() < 0.5 ? pick(opIds) : hex(64) }),
      () => ({ topics: { notes: { module: 'chronolog/crdt', fuel: pick<JsonValue>(['inherit', { mode: 'unmetered' }, { mode: 'metered', max: 9 }]) } } }),
    ])()
  }
  return { topic, input }
}

async function differential(seeds: readonly number[], mode: 'on' | 'shadow', metered?: { readonly maxFuel: number }): Promise<Set<string>> {
  const codes = new Set<string>()
  const [admin, bob, eve, host] = await Promise.all([generateEd25519KeyPair(), generateEd25519KeyPair(), generateEd25519KeyPair(), generateEd25519KeyPair()])
  const keys = { admin: admin.publicKeyBytes, bob: bob.publicKeyBytes, eve: eve.publicKeyBytes, host: host.publicKeyBytes }
  const pks = [keys.admin, keys.bob, keys.eve].map(k => bytesToHex(k))
  const sign = async (payload: Record<string, JsonValue>): Promise<JsonValue> => ({
    payload,
    signature: bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', host.privateKey, Uint8Array.from(utf8(canonicalEventPayload(['chronolog/host-attestation/v2', payload]))).buffer))),
  })
for (const seed of seeds) {
      const r = rng(seed)
      const vm = await world('off', keys, metered)
      const native = await world(mode, keys, metered)
      const logIdHex = bytesToHex(vm.logId)
      const attestations: JsonValue[] = []
      for (const pk of pks) {
        for (const extra of [{ accountId: 'acct-owner' }, { accountId: 'acct-owner', subject: 'agent' }, { accountId: 'acct-other' }]) {
          attestations.push(await sign({ logId: logIdHex, publicKey: pk, issuedAt: 1000, expiresAtMs: 10_000_000, ...extra }))
        }
      }
      const ops: KernelOperationInput[] = []
      for (let i = 0; i < 120; i++) {
        const author = [keys.admin, keys.admin, keys.bob, keys.eve][Math.floor(r() * 4)]!
        const updates = [randomUpdate(r, pks, ops.map(o => bytesToHex(o.opId)), attestations, bytesToHex(keys.host))]
        if (r() < 0.1) updates.push(randomUpdate(r, pks, []))
        const core: OperationCore = {
          version: 1, logId: vm.logId, author, operationId: `op-${String(seed)}-${String(i)}`,
          authorTimestampMs: BigInt(1000 + Math.floor(r() * 200) * 10), nonce: new Uint8Array(16).fill(i % 251), visibility: 'public', updates,
        }
        ops.push({ opId: operationIdDigest(core), core })
      }
      // Fold in arrival-order batches, so late earlier ops exercise suffix replays too.
      for (let n = 20; n <= ops.length; n += 20) {
        const batch = ops.slice(0, n)
        const a = await vm.materialize(batch)
        const b = await native.materialize(batch)
        const shape = (res: typeof a) => res.outcomes.map(o => ({ opId: o.opId, outcome: o.outcome, code: o.rejectionCode, detail: o.rejectionDetail ?? null, events: o.events.map(e => [e.topic, e.payload]) }))
        expect(shape(b), `seed ${String(seed)} batch ${String(n)}`).toEqual(shape(a))
        expect(b.revision.stateRoot).toBe(a.revision.stateRoot)
        expect(b.revision.historyDigest).toBe(a.revision.historyDigest)
      }
      for (const [topic, q] of [
        ['$admission', { kind: 'roster' }], ['$admission', { kind: 'signals', author: pks[1] }], ['$admission', { kind: 'can', capability: 'writer', actor: pks[2], atMs: 5000 }],
        ['$admission', { kind: 'snapshotTrust' }], ['$keys', { kind: 'groups' }], ['$keys', { kind: 'needsRotation' }], ['$keys', { kind: 'group', group: 'default' }],
      ] as const) {
        expect(await native.query(topic, q as JsonValue)).toEqual(await vm.query(topic, q as JsonValue))
      }
      expect(native.outcomes.some(o => o.outcome === 'accepted')).toBe(true)
      for (const o of vm.outcomes) codes.add(o.rejectionCode ?? `accepted:${o.events.map(e => e.topic).join(',')}`)
      vm.dispose(); native.dispose()
    }
  return codes
}

describe('native jets', () => {
  it('are generated from the current standard sources', () => {
    const current = readFileSync(new URL('./std/jets.generated.ts', import.meta.url), 'utf8')
    expect(current === generateJets(), 'run pnpm tsx tools/build-std-jets.ts').toBe(true)
  })

  it('match QuickJS on generated control-op streams: outcomes, events, state roots and queries', async () => {
    resetPerfCounters()
    const codes = await differential([1, 2, 3, 4, 5, 6], 'on')
    // The streams reach the attested and paranoid paths (P2), not only their rejections.
    expect([...codes].some(c => c.includes('$admission.member'))).toBe(true)
    expect(codes.has('paranoid_downgrade_forbidden')).toBe(true)
    expect(codes.has('attestation_signature_invalid') || codes.has('attestation_subject_mismatch') || codes.has('attestation_policy_mismatch')).toBe(true)
    const counters = perfCounters()
    expect(counters['vm.native.call'] ?? 0).toBeGreaterThan(500)
  }, 120_000)

  it('under metering: the VM fuel of every jet call lies in its [lower, upper] bounds, and the outcome is decided exactly', async () => {
    resetPerfCounters()
    // Shadow mode re-runs every metered jet call in QuickJS and throws NATIVE_JET_BOUNDS when its
    // fuel falls outside the reported bounds; outcomes are compared with a jets-off kernel.
    await differential([7, 8], 'shadow', { maxFuel: 200_000 })
    const generous = perfCounters()
    expect(generous['vm.native.accept'] ?? 0).toBeGreaterThan(50)
    expect(generous['vm.native.shadow'] ?? 0).toBeGreaterThan(50)
    resetPerfCounters()
    // A budget the control calls straddle: some are accepted, some exhaust for certain, the rest
    // are re-run in the VM, and every outcome still matches the VM's.
    await differential([9, 10], 'on', { maxFuel: 12 })
    const tight = perfCounters()
    expect((tight['vm.native.exhaust'] ?? 0) + (tight['vm.native.fallback'] ?? 0)).toBeGreaterThan(0)
  }, 180_000)
})
