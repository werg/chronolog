import { readFileSync } from 'node:fs'
import type { SigningPrivateKey } from '@chronolog/protocol'
import { signMLDSA65 } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalEventPayload, generateSigningKeyPair, type JsonValue, type OperationAttestation, type TopicUpdate } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { standardSandbox } from './standard-sandbox.fixture.js'

interface Party { readonly pk: string; readonly privateKey: SigningPrivateKey }
async function party(): Promise<Party> {
  const sig = await generateSigningKeyPair()
  return { pk: bytesToHex(sig.publicKeyBytes), privateKey: sig.privateKey }
}

async function attest(host: Party, payload: Record<string, JsonValue>): Promise<OperationAttestation & { readonly [key: string]: JsonValue }> {
  const msg = utf8(canonicalEventPayload(['chronolog/host-attestation/v2', payload]))
  return { payload, signature: bytesToHex(new Uint8Array(await signMLDSA65(host.privateKey, new Uint8Array(Uint8Array.from(msg).buffer)))) }
}

const member = (p: Party, roles: Record<string, JsonValue> = {}): Record<string, JsonValue> => ({
  publicKey: p.pk, reader: true, writer: true, administrator: false, publisher: false, ...roles,
})

describe('chronolog/admission local fast paths', () => {
  it('encodes canonical JSON locally exactly as the chronolog:crypto builtin does, falling back to it otherwise', async context => {
    // The module's own canonicalText, run in QuickJS next to the builtin, over values received
    // from the host (frozen views) and values the module builds itself.
    const program = readFileSync(new URL('./programs/admission.mjs', import.meta.url), 'utf8')
    const start = program.indexOf('const CANONICAL_PRINTABLE')
    const end = program.indexOf('/** The signed message of')
    expect(start).toBeGreaterThan(0)
    expect(end).toBeGreaterThan(start)
    const source = `import { canonicalJson } from 'chronolog:crypto';
${program.slice(start, end)}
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
      ['chronolog/host-attestation/v2', { logId: 'ab'.repeat(32), publicKey: 'cd'.repeat(1952), accountId: 'acct-1', issuedAt: 1, expiresAtMs: 2, groups: ['g:a', 'g:b'] }],
      ['chronolog/host-attestation/v2', { publicKey: 'cd'.repeat(1952), email: 'zoë@example.com' }],
      deep, deepest, 'x'.repeat(9000), Array.from({ length: 1500 }, (_, i) => i), Array.from({ length: 5000 }, (_, i) => i),
    ]
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(source), [], 'public')
    const sandbox = new QuickJsSandbox()
    context.onTestFinished(() => sandbox.dispose())
    const res = await sandbox.invoke({
      imports: { 'test/canonical': `cas:sha256-${hash}` }, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, moduleSpecifier: 'test/canonical',
      exportName: 'default', logId: 'ab'.repeat(32), method: 'query', state: corpus, payload: null, topics: {}, cas, casPartition: 'public',
      readOnly: true, executionState: null, publicOnly: false, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 2_000_000,
    })
    if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
    const pairs = res.value as [string, string][]
    expect(pairs).toHaveLength(corpus.length + 8)
    for (const [i, [local, builtin]] of pairs.entries()) expect(local, `value ${i}`).toBe(builtin)
    // The host's own encoding agrees for every value (deep or oversized ones throw there too).
    for (const [i, v] of corpus.entries()) {
      let host: string
      try { host = canonicalEventPayload(v) } catch { host = 'throws' }
      expect(pairs[i]![1], `value ${i}`).toBe(host)
    }
  })

  it('verifies member attestations through the local and the builtin encodings alike', async context => {
    const admin = await party(), host = await party()
    const vm = await standardSandbox({ $admission: {
      members: { [admin.pk]: member(admin, { administrator: true, publisher: true }) }, admission: { hostKey: host.pk, accounts: ['acct-1'] },
    } })
    context.onTestFinished(vm.dispose)
    const { logId } = vm
    const admitWith = async (newcomer: Party, extra: Record<string, JsonValue>, tamper = false) => {
      const attestation = await attest(host, { logId, publicKey: newcomer.pk, accountId: 'acct-1', issuedAt: 1_000, expiresAtMs: 900_000, ...extra })
      const signature = tamper ? (attestation.signature[0] === '0' ? '1' : '0') + attestation.signature.slice(1) : attestation.signature
      return vm.reduce('$admission', admin.pk, {
        action: 'setMember', member: member(newcomer), attestation: { payload: attestation.payload, signature },
      }, 2_000)
    }
    const [a, b, c, d] = await Promise.all([party(), party(), party(), party()])
    // Printable ASCII (local encoding), with sorted org groups.
    expect(await admitWith(a, { groups: ['github-team:acme/infra', 'google-domain:acme.com'] })).toMatchObject({ ok: true })
    // Non-ASCII (builtin encoding).
    expect(await admitWith(b, { email: 'zoë@example.com', label: 'Zoë’s laptop' })).toMatchObject({ ok: true })
    // A wrong signature fails on either path.
    expect(await admitWith(c, { groups: ['g:x'] }, true)).toMatchObject({ ok: false, code: 'attestation_signature_invalid' })
    expect(await admitWith(d, { email: 'ünïcode@example.com' }, true)).toMatchObject({ ok: false, code: 'attestation_signature_invalid' })
  })

  it('applies a host pass to each permitted update and rejects a privileged update', async context => {
    const admin = await party(), host = await party(), visitor = await party()
    const vm = await standardSandbox({ $admission: {
      members: { [admin.pk]: member(admin, { administrator: true, publisher: true }) },
      admission: { hostKey: host.pk, passes: { maxAgeMs: 3_600_000, capabilities: ['writer'] } },
    } })
    context.onTestFinished(vm.dispose)
    const { logId } = vm
    const authorize = (updates: TopicUpdate[], attestation?: OperationAttestation) => vm.authorize({
      logId, author: visitor.pk, authorTimestampMs: 20_000, operationId: 'pass', opId: '1'.repeat(64), visibility: 'public',
      updates, ...(attestation === undefined ? {} : { attestation }),
    })
    const pass = await attest(host, { grant: 'pass', logId, publicKey: visitor.pk, capabilities: ['writer'], issuedAt: 10_000, expiresAtMs: 70_000 })
    const forged = { payload: pass.payload, signature: (pass.signature[0] === '0' ? '1' : '0') + pass.signature.slice(1) }
    const twoTopics: TopicUpdate[] = [{ topic: 'notes', input: { n: 1 } }, { topic: 'chat', input: { n: 2 } }, { topic: 'notes', input: { n: 3 } }]
    expect(await authorize(twoTopics)).toMatchObject({ ok: false, code: 'writer_required' })
    expect(await authorize(twoTopics, forged)).toMatchObject({ ok: false, code: 'writer_required' })
    expect(await authorize(twoTopics, pass)).toMatchObject({ ok: true })
    // A pass never satisfies an administrator check, even next to updates it does authorize.
    expect(await authorize([{ topic: 'notes', input: {} }, { topic: '$seals', input: {} }], pass)).toMatchObject({ ok: false, code: 'admin_required' })
  })

  it('ranks every device of an account, wherever its record sits in the members map, to admit the next one', async context => {
    const admin = await party(), host = await party()
    const parties = await Promise.all(Array.from({ length: 12 }, () => party()))
    // Devices of acct-d spread over buckets, with different roles; one record names the account
    // but is an agent (never counts), one is a device of another account.
    const [readerDev, writerDev, publisherDev, agentDev, otherDev, newcomer, ...rest] = parties
    void rest
    const recordOf = (p: Party, roles: Record<string, JsonValue>, accountId: string, subject = 'device'): Record<string, JsonValue> => ({
      ...member(p, roles),
      ...(subject === 'device' ? {} : { subject }),
      attested: { accountId, subject, attestation: { payload: { logId: 'ab'.repeat(32), publicKey: p.pk, accountId }, signature: '00'.repeat(3309) } },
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
    const vm = await standardSandbox({ $admission: { members, admission: { hostKey: host.pk, accounts: [] } } })
    context.onTestFinished(vm.dispose)
    const admitBy = async (author: Party, p: Party, roles: Record<string, JsonValue>, ts: number) => vm.reduce('$admission', author.pk, {
      action: 'setMember', member: member(p, roles),
      attestation: await attest(host, { logId: vm.logId, publicKey: p.pk, accountId: 'acct-d', issuedAt: 1_000, expiresAtMs: 900_000 }),
    }, ts)
    // The best device of acct-d is the writer with publisher (writer rank, then publisher): the next
    // device joins exactly at that role, admitted by a non-administrator reader.
    expect(await admitBy(readerDev!, newcomer!, {}, 2_000)).toMatchObject({ ok: false, code: 'attestation_policy_mismatch' })
    expect(await admitBy(readerDev!, newcomer!, { administrator: true, publisher: true }, 2_001)).toMatchObject({ ok: false, code: 'attestation_policy_mismatch' })
    expect(await admitBy(readerDev!, newcomer!, { publisher: true }, 2_002)).toMatchObject({ ok: true })
  })
})
