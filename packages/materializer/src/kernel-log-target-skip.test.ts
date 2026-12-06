import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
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
import { seedStandardModules, standardProgramSource } from './std-modules.js'

/**
 * The kernel skips the standard `$admission.authorizeLogTarget` VM call for local operations (it
 * returns `{ ok: true }` there). Outcomes and rejection codes must equal those of the same module
 * under another hash (a copy the kernel does not recognise, so it always calls it), including
 * under a budget too small to run the module at all.
 */

interface Party { readonly pk: string; readonly bytes: Uint8Array }
async function party(): Promise<Party> {
  const sig = await generateSigningKeyPair()
  return { pk: bytesToHex(sig.publicKeyBytes), bytes: sig.publicKeyBytes }
}

const COUNTER = 'export default { reduce(state) { return { ok: true, state: (typeof state === "number" ? state : 0) + 1 }; } };'
const member = (p: Party, roles: Record<string, JsonValue> = {}): Record<string, JsonValue> => ({
  publicKey: p.pk, reader: true, writer: true, administrator: false, publisher: false, ...roles,
})

async function outcomes(copy: boolean, admissionFuel: JsonValue | undefined, parties: { admin: Party; bob: Party; eve: Party; carol: Party }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const imports = {
    ...std,
    'app/counter': `cas:sha256-${await cas.put(utf8(COUNTER), [], 'public')}`,
    // The same source plus a comment: identical behaviour, not the standard hash.
    'app/admission-copy': `cas:sha256-${await cas.put(utf8(`${standardProgramSource('chronolog/admission')}\n// copy\n`), [], 'public')}`,
  }
  const { admin, bob, eve, carol } = parties
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports,
        topics: {
          $admission: { module: copy ? 'app/admission-copy' : 'chronolog/admission', export: 'attestedAdmission', ...(admissionFuel === undefined ? {} : { fuel: admissionFuel }) },
          notes: { module: 'app/counter' },
        },
      },
      $admission: { members: { [admin.pk]: member(admin, { administrator: true, publisher: true }), [bob.pk]: member(bob) } },
    },
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 400_000 },
    salt: new Uint8Array(16).fill(9),
  }
  const kernel = new TopicKernel({ genesis, cas })
  const op = (author: Party, ts: number, updates: readonly TopicUpdate[]): KernelOperationInput => {
    const core: OperationCore = {
      version: 1, logId: kernel.logId, author: author.bytes, operationId: `op-${ts}`, authorTimestampMs: BigInt(ts),
      nonce: new Uint8Array(16).fill(ts % 251), visibility: 'public', updates,
    }
    return { opId: operationIdDigest(core), core }
  }
  const ops = [
    op(bob, 100, [{ topic: 'notes', input: {} }]),
    op(eve, 101, [{ topic: 'notes', input: {} }]),
    op(bob, 102, [{ topic: '$admission', input: { action: 'setMember', member: member(carol) } }]),
    op(admin, 103, [{ topic: '$admission', input: { action: 'setMember', member: member(carol, { writer: false }) } }, { topic: 'notes', input: {} }]),
    op(carol, 104, [{ topic: 'notes', input: {} }]),
    op(admin, 105, [{ topic: '$admission', input: { action: 'removeMember', publicKey: admin.pk } }]),
    op(admin, 106, [{ topic: '$seals', input: {} }]),
  ]
  resetPerfCounters()
  const res = await kernel.materialize(ops)
  const calls = perfCounters()['vm.authorizeLogTarget'] ?? 0
  return { codes: ops.map(o => { const r = res.outcomes.find(x => x.opId === bytesToHex(o.opId)); return [r?.outcome, r?.rejectionCode ?? null] }), calls, notes: kernel.topic('notes') }
}

describe('kernel: standard $admission local target', () => {
  it('skips the VM call for local ops with the standard module, with the outcomes of an always-called copy', async () => {
    const parties = { admin: await party(), bob: await party(), eve: await party(), carol: await party() }
    const std = await outcomes(false, undefined, parties)
    const copy = await outcomes(true, undefined, parties)
    expect(std.codes).toEqual(copy.codes)
    expect(std.notes).toEqual(copy.notes)
    expect(std.codes).toEqual([
      ['accepted', null], ['rejected', 'writer_required'], ['rejected', 'admin_required'], ['accepted', null],
      ['rejected', 'writer_required'], ['rejected', 'last_admin_required'], ['rejected', 'no_reducer:$seals'],
    ])
    expect(std.calls).toBe(0)
    expect(copy.calls).toBe(7)
  })

  it('still calls it under a budget too small to run the module, with the same codes', async () => {
    const parties = { admin: await party(), bob: await party(), eve: await party(), carol: await party() }
    const tight = { mode: 'metered', max: 5 }
    const std = await outcomes(false, tight, parties)
    const copy = await outcomes(true, tight, parties)
    expect(std.codes).toEqual(copy.codes)
    expect(std.calls).toBe(copy.calls)
    expect(std.calls).toBeGreaterThan(0)
  })
})
