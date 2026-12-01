import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  canonicalEventPayload,
  generateEd25519KeyPair,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationAttestation,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules, STD_ADMISSION_SOURCE } from '../std-modules.js'

/**
 * The admission module's local fast paths: each must give exactly the answer of the path it
 * short-cuts (the `chronolog:crypto` builtin, a full roster scan, a verification per check).
 */

const LIMITS = { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 400_000 }

interface Party { readonly pk: string; readonly bytes: Uint8Array; readonly privateKey: CryptoKey }
async function party(): Promise<Party> {
  const sig = await generateEd25519KeyPair()
  return { pk: bytesToHex(sig.publicKeyBytes), bytes: sig.publicKeyBytes, privateKey: sig.privateKey }
}

async function attest(host: Party, payload: Record<string, JsonValue>): Promise<OperationAttestation & { readonly [key: string]: JsonValue }> {
  const msg = utf8(canonicalEventPayload(['chronolog/host-attestation/v2', payload]))
  return { payload, signature: bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', host.privateKey, Uint8Array.from(msg).buffer))) }
}

const COUNTER = 'export default { reduce(state, tx) { return { ok: true, state: (typeof state === "number" ? state : 0) + 1 }; } };'

async function log(state: JsonValue, options: { privateLog?: boolean } = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = { ...await seedStandardModules(cas), 'app/counter': `cas:sha256-${await cas.put(utf8(COUNTER), [], 'public')}` }
  const genesis: LogGenesis = {
    version: 1,
    privateLog: options.privateLog ?? false,
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports,
        topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
          notes: { module: 'app/counter' },
          chat: { module: 'app/counter' },
        },
      },
      $admission: state,
    },
    limits: LIMITS,
    salt: new Uint8Array(16).fill(5),
  }
  const kernel = new TopicKernel({ genesis, cas })
  const ops: KernelOperationInput[] = []
  let n = 0
  const run = async (author: Party, ts: number, updates: readonly TopicUpdate[], attestation?: OperationAttestation) => {
    const core: OperationCore = {
      version: 1, logId: kernel.logId, author: author.bytes, operationId: `op-${++n}`, authorTimestampMs: BigInt(ts),
      nonce: crypto.getRandomValues(new Uint8Array(16)), visibility: 'public', updates,
      ...(attestation === undefined ? {} : { attestation }),
    }
    const o = { opId: operationIdDigest(core), core }
    ops.push(o)
    const res = await kernel.materialize(ops)
    const out = res.outcomes.find(x => x.opId === bytesToHex(o.opId))
    return { outcome: out?.outcome ?? 'pending', code: out?.rejectionCode ?? null }
  }
  return { kernel, run, logId: bytesToHex(kernel.logId) }
}

const member = (p: Party, roles: Record<string, JsonValue> = {}): Record<string, JsonValue> => ({
  publicKey: p.pk, reader: true, writer: true, administrator: false, publisher: false, ...roles,
})

describe('chronolog/admission local fast paths', () => {
  it('encodes canonical JSON locally exactly as the chronolog:crypto builtin does, falling back to it otherwise', async () => {
    // The module's own canonicalText, run in QuickJS next to the builtin, over values received
    // from the host (frozen views) and values the module builds itself.
    const start = STD_ADMISSION_SOURCE.indexOf('const CANONICAL_PRINTABLE')
    const end = STD_ADMISSION_SOURCE.indexOf('/** The signed message of')
    expect(start).toBeGreaterThan(0)
    expect(end).toBeGreaterThan(start)
    const source = `import { canonicalJson } from 'chronolog:crypto';
${STD_ADMISSION_SOURCE.slice(start, end)}
const own = () => [
  -0, 0.5, 1e21, 2 ** 53, -(2 ** 53) + 1, Number.MAX_SAFE_INTEGER, Object.assign(Object.create(null), { b: 1, a: [true, null] }),
  { z: { y: { x: 'q"uo\\\\te' } }, '': 'empty key', ' ~': '~ ' },
];
export default {
  query(state) {
    const values = state.concat(own());
    return values.map(v => { let a, b; try { a = canonicalText(v); } catch (e) { a = 'throws'; } try { b = canonicalJson(v); } catch (e) { b = 'throws'; } return [a, b]; });
  },
};`
    let deep: JsonValue = 'leaf'
    for (let i = 0; i < 20; i++) deep = { d: deep }
    let deepest: JsonValue = 'leaf'
    for (let i = 0; i < 40; i++) deepest = [deepest]
    const corpus: JsonValue[] = [
      null, true, false, 0, 7, -12, 9_007_199_254_740_991, -9_007_199_254_740_991, 1.25, -0.1, 1e300,
      '', 'plain ascii', 'quote " and backslash \\', 'tab\there', 'line\nbreak', 'nul \u0000', 'del \u007f', 'é accent', 'emoji 😀', 'lone \ud800',
      [], {}, [1, 'two', [3, { four: 4 }]], { b: 2, a: 1, c: { e: [], d: {} } }, { 'clé': 1 }, { 'a\nb': 1 }, { '10': 1, '9': 2, 'a': 3, 'B': 4 },
      ['chronolog/host-attestation/v2', { logId: 'ab'.repeat(32), publicKey: 'cd'.repeat(32), accountId: 'acct-1', issuedAt: 1, expiresAtMs: 2, groups: ['g:a', 'g:b'] }],
      ['chronolog/host-attestation/v2', { publicKey: 'cd'.repeat(32), email: 'zoë@example.com' }],
      deep, deepest, 'x'.repeat(9000), Array.from({ length: 1500 }, (_, i) => i), Array.from({ length: 5000 }, (_, i) => i),
    ]
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(source), [], 'public')
    const sandbox = new QuickJsSandbox()
    const res = await sandbox.invoke({
      imports: { 'test/canonical': `cas:sha256-${hash}` }, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, moduleSpecifier: 'test/canonical',
      exportName: 'default', logId: 'ab'.repeat(32), method: 'query', state: corpus, payload: null, topics: {}, cas, casPartition: 'public',
      readOnly: true, executionState: null, publicOnly: false, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 2_000_000,
    })
    sandbox.dispose()
    if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
    const pairs = res.value as [string, string][]
    expect(pairs).toHaveLength(corpus.length + 8)
    for (const [i, [local, builtin]] of pairs.entries()) expect(local, `value ${i}`).toBe(builtin)
    // The host's own encoding agrees for the values it can encode (deep or oversized ones throw there
    // too), except strings the builtin receives altered (cut at U+0000; a lone surrogate replaced).
    for (const [i, v] of corpus.entries()) {
      if (typeof v === 'string' && (v.includes('\u0000') || /[\ud800-\udfff]/u.test(v))) continue
      let host: string
      try { host = canonicalEventPayload(v) } catch { host = 'throws' }
      expect(pairs[i]![1], `value ${i}`).toBe(host)
    }
  })

  it('verifies member attestations through the local and the builtin encodings alike', async () => {
    const admin = await party(), host = await party()
    const { run, logId } = await log({ members: { [admin.pk]: member(admin, { administrator: true, publisher: true }) }, admission: { hostKey: host.pk, accounts: ['acct-1'] } })
    const admitWith = async (newcomer: Party, extra: Record<string, JsonValue>, tamper = false) => {
      const attestation = await attest(host, { logId, publicKey: newcomer.pk, accountId: 'acct-1', issuedAt: 1_000, expiresAtMs: 900_000, ...extra })
      const signature = tamper ? (attestation.signature[0] === '0' ? '1' : '0') + attestation.signature.slice(1) : attestation.signature
      return run(admin, 2_000 + Number.parseInt(newcomer.pk.slice(0, 6), 16) % 1000, [{ topic: '$admission', input: { action: 'setMember', member: member(newcomer), attestation: { payload: attestation.payload, signature } } }])
    }
    const [a, b, c, d] = await Promise.all([party(), party(), party(), party()])
    // Printable ASCII (local encoding), with sorted org groups.
    expect(await admitWith(a, { groups: ['github-team:acme/infra', 'google-domain:acme.com'] })).toEqual({ outcome: 'accepted', code: null })
    // Non-ASCII (builtin encoding).
    expect(await admitWith(b, { email: 'zoë@example.com', label: 'Zoë’s laptop' })).toEqual({ outcome: 'accepted', code: null })
    // A wrong signature fails on either path.
    expect(await admitWith(c, { groups: ['g:x'] }, true)).toEqual({ outcome: 'rejected', code: 'attestation_signature_invalid' })
    expect(await admitWith(d, { email: 'ünïcode@example.com' }, true)).toEqual({ outcome: 'rejected', code: 'attestation_signature_invalid' })
  })

  it('checks a host pass once per operation, whatever the number of updates it authorizes', async () => {
    const admin = await party(), host = await party(), visitor = await party()
    const { run, logId, kernel } = await log({
      members: { [admin.pk]: member(admin, { administrator: true, publisher: true }) },
      admission: { hostKey: host.pk, passes: { maxAgeMs: 3_600_000, capabilities: ['writer'] } },
    })
    const pass = await attest(host, { grant: 'pass', logId, publicKey: visitor.pk, capabilities: ['writer'], issuedAt: 10_000, expiresAtMs: 70_000 })
    const forged = { payload: pass.payload, signature: (pass.signature[0] === '0' ? '1' : '0') + pass.signature.slice(1) }
    const twoTopics: TopicUpdate[] = [{ topic: 'notes', input: { n: 1 } }, { topic: 'chat', input: { n: 2 } }, { topic: 'notes', input: { n: 3 } }]
    expect(await run(visitor, 20_000, twoTopics)).toEqual({ outcome: 'rejected', code: 'writer_required' })
    expect(await run(visitor, 20_001, twoTopics, forged)).toEqual({ outcome: 'rejected', code: 'writer_required' })
    expect(await run(visitor, 20_002, twoTopics, pass)).toEqual({ outcome: 'accepted', code: null })
    expect(kernel.topic('notes')).toBe(2)
    expect(kernel.topic('chat')).toBe(1)
    // A pass never satisfies an administrator check, even next to updates it does authorize.
    expect(await run(visitor, 20_003, [{ topic: 'notes', input: {} }, { topic: '$seals', input: {} }], pass)).toEqual({ outcome: 'rejected', code: 'admin_required' })
  })

  it('ranks every device of an account, wherever its record sits in the members map, to admit the next one', async () => {
    const admin = await party(), host = await party()
    const parties = await Promise.all(Array.from({ length: 12 }, () => party()))
    // Devices of acct-d spread over buckets, with different roles; one record names the account
    // but is an agent (never counts), one is a device of another account.
    const [readerDev, writerDev, publisherDev, agentDev, otherDev, newcomer, ...rest] = parties
    void rest
    const recordOf = (p: Party, roles: Record<string, JsonValue>, accountId: string, subject = 'device'): Record<string, JsonValue> => ({
      ...member(p, roles),
      ...(subject === 'device' ? {} : { subject }),
      attested: { accountId, subject, attestation: { payload: { logId: 'ab'.repeat(32), publicKey: p.pk, accountId }, signature: '00'.repeat(64) } },
    })
    const devices = [
      recordOf(readerDev!, { writer: false }, 'acct-d'),
      recordOf(writerDev!, { scopes: ['b', 'a'] }, 'acct-d'),
      recordOf(publisherDev!, { publisher: true }, 'acct-d'),
      recordOf(agentDev!, { administrator: true, publisher: true }, 'acct-d', 'agent'),
      recordOf(otherDev!, { administrator: true, publisher: true }, 'acct-other'),
    ]
    const members: Record<string, JsonValue> = { [admin.pk]: member(admin, { administrator: true, publisher: true }) }
    for (const d of devices) members[d.publicKey as string] = d
    const { run, logId } = await log({ members, admission: { hostKey: host.pk, accounts: [] } })
    const admitBy = async (author: Party, p: Party, roles: Record<string, JsonValue>, ts: number) => run(author, ts, [{
      topic: '$admission',
      input: { action: 'setMember', member: member(p, roles), attestation: await attest(host, { logId, publicKey: p.pk, accountId: 'acct-d', issuedAt: 1_000, expiresAtMs: 900_000 }) },
    }])
    // The best device of acct-d is the writer with publisher (writer rank, then publisher): the next
    // device joins exactly at that role, admitted by a non-administrator reader.
    expect(await admitBy(readerDev!, newcomer!, {}, 2_000)).toEqual({ outcome: 'rejected', code: 'attestation_policy_mismatch' })
    expect(await admitBy(readerDev!, newcomer!, { administrator: true, publisher: true }, 2_001)).toEqual({ outcome: 'rejected', code: 'attestation_policy_mismatch' })
    expect(await admitBy(readerDev!, newcomer!, { publisher: true }, 2_002)).toEqual({ outcome: 'accepted', code: null })
  })
})
