import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import {
  canonicalJson as canonicalJsonProtocol,
  generateSigningKeyPair,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from '../quickjs-sandbox.js'
import { admissionActorIsTimeIndependent, seedStandardModules } from '../std-modules.js'
import { KEYED_MAP_JS } from './keyed-map.js'

// These are topic states with hundreds of full public keys, not 16 KiB event payloads.
const canonicalJson = (value: JsonValue) => canonicalJsonProtocol(value, { maxBytes: 4 * 1024 * 1024, maxNodes: 1_000_000, maxDepth: 64 })

type Map_ = Record<string, unknown>
interface Km {
  kmGet(map: unknown, pk: string): unknown
  kmKeys(map: unknown): string[]
  kmPut(map: unknown, pk: string, v: unknown): Map_
  kmDelete(map: unknown, pk: string): Map_
  kmFrom(pairs: Array<[string, unknown]>): Map_
}
// The std modules splice this source in; evaluate the very same text here.
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const km = new Function(`${KEYED_MAP_JS}; return { kmGet, kmKeys, kmPut, kmDelete, kmFrom };`)() as Km

/** Deterministic PRNG (mulberry32). */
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

/** Keys crowded into few buckets, so buckets fill up and empty out. */
function keyPool(rand: () => number, n: number): string[] {
  const out = new Set<string>()
  while (out.size < n) {
    const bucket = ['00', '0a', '7f', 'ff'][Math.floor(rand() * 4)]!
    let rest = ''
    for (let i = 0; i < 3902; i++) rest += Math.floor(rand() * 16).toString(16)
    out.add(bucket + rest)
  }
  return [...out]
}

/**
 * Canonical form: one level of 2-digit buckets while there are at most 128, else 1-digit nodes of
 * 1-digit buckets; none empty, each key under its own digits.
 */
function checkShape(map: Map_): void {
  const buckets: Array<[string, Map_]> = []
  const roots = Object.keys(map)
  if (roots.length > 0 && roots[0]!.length === 1) {
    for (const [a, node] of Object.entries(map)) {
      expect(a).toMatch(/^[0-9a-f]$/)
      expect(Object.keys(node as Map_).length).toBeGreaterThan(0)
      for (const [b, bucket] of Object.entries(node as Map_)) {
        expect(b).toMatch(/^[0-9a-f]$/)
        buckets.push([a + b, bucket as Map_])
      }
    }
    expect(buckets.length).toBeGreaterThan(128)
  } else {
    for (const [ab, bucket] of Object.entries(map)) {
      expect(ab).toMatch(/^[0-9a-f]{2}$/)
      buckets.push([ab, bucket as Map_])
    }
    expect(buckets.length).toBeLessThanOrEqual(128)
  }
  for (const [ab, bucket] of buckets) {
    const keys = Object.keys(bucket)
    expect(keys.length).toBeGreaterThan(0)
    for (const pk of keys) expect(pk.slice(0, 2)).toBe(ab)
  }
}

describe('bucketed keyed maps (std keyed-map)', () => {
  it('match a reference map under random puts and deletes, with a shape that is a pure function of the key set', () => {
    for (let seed = 1; seed <= 20; seed++) {
      const rand = rng(seed)
      const pool = keyPool(rand, 24)
      const ref = new Map<string, number>()
      let map: Map_ = {}
      for (let step = 0; step < 200; step++) {
        const pk = pool[Math.floor(rand() * pool.length)]!
        if (rand() < 0.4) { map = km.kmDelete(map, pk); ref.delete(pk) } else { const v = step; map = km.kmPut(map, pk, v); ref.set(pk, v) }
        checkShape(map)
        expect(km.kmGet(map, pk)).toBe(ref.get(pk))
      }
      const sorted = [...ref.keys()].sort()
      expect(km.kmKeys(map)).toEqual(sorted)
      for (const pk of pool) expect(km.kmGet(map, pk)).toBe(ref.get(pk))
      // Same set, built in one go, in any insertion order: canonically identical.
      expect(canonicalJson(map as JsonValue)).toBe(canonicalJson(km.kmFrom(sorted.reverse().map(pk => [pk, ref.get(pk)!])) as JsonValue))
    }
  })

  it('split into two levels beyond 128 buckets and merge back below, as a pure function of the key set', () => {
    for (const seed of [1, 2]) {
      const rand = rng(1000 + seed)
      // Two keys per bucket prefix: the bucket count moves only when a bucket's first key comes or
      // its last key goes, so puts and deletes inside a bucket never change the level.
      const key = (prefix: number) => { let rest = ''; for (let i = 0; i < 3902; i++) rest += Math.floor(rand() * 16).toString(16); return prefix.toString(16).padStart(2, '0') + rest }
      const pool = Array.from({ length: 256 }, (_, i) => [key(i), key(i)] as const)
      const ref = new Map<string, number>()
      // Start just below the threshold, built in one go.
      for (let i = 0; i < 120; i++) ref.set(pool[i]![0], i)
      let map: Map_ = km.kmFrom([...ref.entries()])
      let step = 0
      const apply = (pk: string, del: boolean) => {
        step++
        if (del) { map = km.kmDelete(map, pk); ref.delete(pk) } else { map = km.kmPut(map, pk, step); ref.set(pk, step) }
        checkShape(map)
        expect(km.kmGet(map, pk)).toBe(ref.get(pk))
        expect(canonicalJson(map as JsonValue)).toBe(canonicalJson(km.kmFrom([...ref.entries()]) as JsonValue))
      }
      const buckets = () => new Set([...ref.keys()].map(pk => pk.slice(0, 2))).size
      // Walk the bucket count 120 -> 136 -> 120 -> 136 -> 120, crossing 128 both ways twice, with
      // a second key added to and removed from a random bucket on the way.
      for (const target of [136, 120, 136, 120]) {
        while (buckets() !== target) {
          const [first, second] = pool[Math.floor(rand() * pool.length)]!
          const present = ref.has(first) || ref.has(second)
          if (buckets() < target && !present) apply(first, false)
          else if (buckets() > target && present) { if (ref.has(second)) apply(second, true); if (ref.has(first)) apply(first, true) }
          else if (present && rand() < 0.3) apply(ref.has(second) ? first : second, false)
        }
      }
      expect(step).toBeGreaterThan(64)
      for (const [first, second] of pool) for (const pk of [first, second]) expect(km.kmGet(map, pk)).toBe(ref.get(pk))
    }
  })

  it('let the nested-query memo see an expiring member record in every form', () => {
    const pk = 'ab'.repeat(1952)
    const rec = { publicKey: pk, reader: true, expiresAtMs: 5 }
    for (const members of [{ [pk]: rec }, { ab: { [pk]: rec } }, { a: { b: { [pk]: rec } } }, [rec]]) {
      expect(admissionActorIsTimeIndependent({ members }, pk)).toBe(false)
    }
    expect(admissionActorIsTimeIndependent({ members: { a: { b: { [pk]: { publicKey: pk } } } } }, pk)).toBe(true)
  })

  it('read the two-level form, and a map mixing every form', () => {
    const rand = rng(98)
    const pool = keyPool(rand, 8)
    const twoLevel: Map_ = {}
    for (const [i, pk] of pool.entries()) {
      const node = (twoLevel[pk[0]!] ?? {}) as Map_
      twoLevel[pk[0]!] = { ...node, [pk[1]!]: { ...(node[pk[1]!] as Map_ | undefined), [pk]: i } }
    }
    for (const [i, pk] of pool.entries()) expect(km.kmGet(twoLevel, pk)).toBe(i)
    expect(km.kmKeys(twoLevel)).toEqual([...pool].sort())
    const mixed = { ...twoLevel, [pool[1]!]: 'flat', ...km.kmPut({}, pool[2]!, 'one-level') }
    expect(km.kmGet(mixed, pool[2]!)).toBe('one-level')
    expect(km.kmGet(mixed, pool[3]!)).toBe(3)
    // The first write stores the canonical form of the merged entries.
    const next = km.kmDelete(mixed, pool[0]!)
    checkShape(next)
    expect(km.kmKeys(next)).toEqual(pool.slice(1).sort())
  })

  it('read the flat form of older states and store the bucketed form on the first write', () => {
    const rand = rng(99)
    const pool = keyPool(rand, 6)
    const flat = Object.fromEntries(pool.map((pk, i) => [pk, i]))
    for (const [i, pk] of pool.entries()) expect(km.kmGet(flat, pk)).toBe(i)
    expect(km.kmKeys(flat)).toEqual([...pool].sort())
    const extra = 'ab'.repeat(1952)
    const next = km.kmPut(flat, extra, 'x')
    checkShape(next)
    expect(km.kmKeys(next)).toEqual([...pool, extra].sort())
    expect(canonicalJson(next as JsonValue)).toBe(canonicalJson(km.kmFrom([...pool.map((pk, i): [string, unknown] => [pk, i]), [extra, 'x']]) as JsonValue))
    expect(km.kmGet(km.kmDelete(flat, pool[0]!), pool[0]!)).toBeUndefined()
    // Non-key junk never reads as a record.
    expect(km.kmKeys({ zz: { a: 1 }, ab: { ['cd'.repeat(32)]: 1 }, nope: 2 })).toEqual([])
  })
})

interface Party { readonly pk: string; readonly bytes: Uint8Array }
async function party(): Promise<Party> {
  const sig = await generateSigningKeyPair()
  return { pk: bytesToHex(sig.publicKeyBytes), bytes: sig.publicKeyBytes }
}
const record = (p: Party, administrator = false): JsonValue => ({ publicKey: p.pk, wrapKey: '5a'.repeat(1216), reader: true, writer: true, administrator, publisher: administrator })
const hex = (byte: number, bytes = 32) => byte.toString(16).padStart(2, '0').repeat(bytes)
const box = (byte: number) => ({ suite: 'hpke-xwing-aes256gcm', encapsulatedKey: hex(byte, 1120), ciphertext: hex(byte, 48) })

async function log(admin: Party, initialMembers: JsonValue, keys: JsonValue = { groups: { default: { currentEpoch: -1, epochs: {} } } }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: true,
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports,
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
          $keys: { module: 'chronolog/groups', export: 'keyGroups' },
        },
      },
      $admission: { members: initialMembers, admission: { hostKey: hex(0) } },
      $keys: keys,
    },
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 400_000 },
    salt: new Uint8Array(16).fill(7),
  }
  const kernel = new TopicKernel({ genesis, cas })
  const ops: KernelOperationInput[] = []
  let n = 0
  const submit = async (author: Party, updates: readonly TopicUpdate[]) => {
    n += 1
    const core: OperationCore = {
      version: 1, logId: kernel.logId, author: author.bytes, operationId: `op-${n}`, authorTimestampMs: BigInt(10 * n),
      nonce: new Uint8Array(16).fill(n), visibility: 'public', updates,
    }
    const op = { opId: operationIdDigest(core), core }
    ops.push(op)
    const res = await kernel.materialize(ops)
    const o = res.outcomes.find(x => x.opId === bytesToHex(op.opId))
    return o?.outcome === 'accepted' ? 'accepted' : `${o?.outcome ?? 'pending'}:${o?.rejectionCode ?? ''}`
  }
  return { kernel, submit }
}

describe('chronolog/admission and chronolog/groups store bucketed maps', () => {
  it('converge on one members shape apart from explicit membership lifetimes, reading flat and array genesis forms', async () => {
    const admin = await party()
    const others = await Promise.all([party(), party(), party()])
    const [b, c, d] = others
    const flat = { [admin.pk]: record(admin, true) }
    const array = [record(admin, true)]
    const results: string[] = []
    for (const [initial, plan] of [
      [flat, [['set', b], ['set', c], ['set', d], ['remove', c]]],
      [array, [['set', d], ['set', b]]],
      [flat, [['set', c], ['set', d], ['set', b], ['remove', c]]],
    ] as Array<[JsonValue, Array<['set' | 'remove', Party]>]>) {
      const { kernel, submit } = await log(admin, initial)
      // Before any write, the genesis form answers lookups.
      expect(await kernel.query('$admission', { kind: 'can', capability: 'administrator', actor: admin.pk })).toBe(true)
      for (const [action, p] of plan) {
        const input = action === 'set' ? { action: 'setMember', member: record(p) } : { action: 'removeMember', publicKey: p.pk }
        expect(await submit(admin, [{ topic: '$admission', input }])).toBe('accepted')
      }
      const members = (kernel.topic('$admission') as { members: Map_ }).members
      checkShape(members)
      const roster = await kernel.query('$admission', { kind: 'roster' }) as { members: Array<{ publicKey: string }>; readers: string[] }
      expect(roster.members.map(m => m.publicKey)).toEqual([admin.pk, b.pk, d.pk].sort())
      expect(roster.readers).toEqual([admin.pk, b.pk, d.pk].sort())
      expect(await kernel.query('$admission', { kind: 'members', publicKeys: [c.pk, d.pk] })).toMatchObject({ [c.pk]: { member: null, reader: false }, [d.pk]: { reader: true } })
      // Different admission operations deliberately name different membership lifetimes.
      results.push(canonicalJson(JSON.parse(JSON.stringify(members, (key,value:unknown)=>key==='membershipId'?undefined:value)) as JsonValue))
    }
    expect(new Set(results).size).toBe(1)
  })

  it('stores flat-epoch boxes bucketed, grants into a bucket, and reads a flat epoch of an older state', async () => {
    const admin = await party(), bob = await party(), carol = await party(), dave = await party()
    const members = { [admin.pk]: record(admin, true), [bob.pk]: record(bob), [carol.pk]: record(carol), [dave.pk]: record(dave) }
    // Epoch 0 in the flat form an older module wrote.
    const older = { groups: { default: { currentEpoch: 0, epochs: { 0: { epoch: 0, suite: 'hpke-xwing-aes256gcm', scopeLogId: hex(0x42), keyCommitment: hex(0xc0), boxes: { [admin.pk]: box(1), [bob.pk]: box(2) } } } } } }
    const { kernel, submit } = await log(admin, members, older)
    const epochBoxes = (ep: string) => (kernel.topic('$keys') as { groups: { default: { epochs: Record<string, { boxes: Map_ }> } } }).groups.default.epochs[ep]!.boxes
    // The flat epoch answers write-once checks, then the first grant stores it bucketed.
    expect(await submit(admin, [{ topic: '$keys', input: { action: 'grantGroupBoxes', member: bob.pk, epochBoxes: { 0: box(9) } } }])).toBe('rejected:box_already_exists')
    expect(await submit(admin, [{ topic: '$keys', input: { action: 'grantGroupBoxes', member: carol.pk, epochBoxes: { 0: box(3) } } }])).toBe('accepted')
    checkShape(epochBoxes('0'))
    expect(canonicalJson(epochBoxes('0') as JsonValue)).toBe(canonicalJson(km.kmFrom([[admin.pk, box(1)], [bob.pk, box(2)], [carol.pk, box(3)]]) as JsonValue))
    // A new epoch is stored bucketed; a grant lands in its bucket; write-once still holds.
    expect(await submit(admin, [{ topic: '$keys', input: { action: 'rotateGroupEpoch', epoch: 1, suite: 'hpke-xwing-aes256gcm', scopeLogId: bytesToHex(kernel.logId), keyCommitment: hex(0xc1), boxes: { [bob.pk]: box(5), [admin.pk]: box(4) } } }])).toBe('accepted')
    expect(await submit(admin, [{ topic: '$keys', input: { action: 'grantGroupBoxes', member: dave.pk, epochBoxes: { 1: box(6) } } }])).toBe('accepted')
    expect(await submit(admin, [{ topic: '$keys', input: { action: 'grantGroupBoxes', member: dave.pk, epochBoxes: { 1: box(7) } } }])).toBe('rejected:box_already_exists')
    checkShape(epochBoxes('1'))
    expect(canonicalJson(epochBoxes('1') as JsonValue)).toBe(canonicalJson(km.kmFrom([[admin.pk, box(4)], [bob.pk, box(5)], [dave.pk, box(6)]]) as JsonValue))
    // Removing a holder of the latest epoch still requires a rotation (epochHolds reads buckets).
    expect(await submit(admin, [{ topic: '$admission', input: { action: 'removeMember', publicKey: bob.pk } }])).toBe('rejected:rotation_required')
    expect(await submit(admin, [{ topic: '$admission', input: { action: 'removeMember', publicKey: carol.pk } }])).toBe('accepted')
  })
})
