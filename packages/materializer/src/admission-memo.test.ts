import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import {
  DEFAULT_GENESIS_LIMITS,
  DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis,
  generateEd25519KeyPair,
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
import { seedStandardModules } from './std-modules.js'

async function makeOp(
  logId: Uint8Array,
  kp: { privateKey: CryptoKey; publicKeyBytes: Uint8Array },
  operationId: string,
  ts: bigint,
  updates: TopicUpdate[],
): Promise<KernelOperationInput> {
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

describe('pure standard $admission memoization', () => {
  it('memoizes authorizeLogTarget, authorize and ctx.can across ops and invalidates immediately when $admission changes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const std = await seedStandardModules(cas)
    const admin = await generateEd25519KeyPair()
    const writer = await generateEd25519KeyPair()
    const adminHex = bytesToHex(admin.publicKeyBytes)
    const writerHex = bytesToHex(writer.publicKeyBytes)

    const appPkg = await putPackageDag(cas, {
      name: 'counter-can',
      files: {
        'index.js': `export default { reduce(s, tx, ctx) { if (!ctx.can('writer')) return ctx.reject('denied'); return { ok: true, state: (s || 0) + 1 }; } };`,
      },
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
            [adminHex]: { publicKey: adminHex, wrapKey: 'a'.repeat(64), reader: true, writer: true, administrator: true, publisher: true },
            [writerHex]: { publicKey: writerHex, wrapKey: 'b'.repeat(64), reader: true, writer: true, administrator: false, publisher: false },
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
      for (let i = 0; i < 10; i++) {
        ops.push(await makeOp(logId, writer, `w-${i}`, BigInt(1000 + i), [{ topic: 'c', input: {} }]))
      }
      resetPerfCounters()
      const r1 = await kernel.materialize(ops)
      const c1 = perfCounters()
      expect(r1.outcomes.every(o => o.outcome === 'accepted')).toBe(true)
      expect(kernel.topic('c')).toBe(10)
      expect(c1['kernel.authorizeLogTarget.memo']).toBe(9)
      expect(c1['kernel.authorize.memo']).toBe(9)
      expect(c1['vm.query.memo']).toBe(9)

      // Revoke writer in $admission; subsequent write MUST be rejected immediately (no stale cache hit)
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

  it('never caches across member expiresAtMs boundary', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const std = await seedStandardModules(cas)
    const guest = await generateEd25519KeyPair()
    const guestHex = bytesToHex(guest.publicKeyBytes)
    const appPkg = await putPackageDag(cas, {
      name: 'counter-exp',
      files: {
        'index.js': `export default { reduce(s, tx, ctx) { if (!ctx.can('writer')) return ctx.reject('denied'); return { ok: true, state: (s || 0) + 1 }; } };`,
      },
      builtins: [],
    })
    const genesis: LogGenesis = {
      version: 1,
      privateLog: false,
      limits: DEFAULT_GENESIS_LIMITS,
      salt: new Uint8Array(16).fill(72),
      initialTopics: {
        $admission: {
          members: {
            [guestHex]: { publicKey: guestHex, wrapKey: 'b'.repeat(64), reader: true, writer: true, expiresAtMs: 5000 },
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
      const opOk = await makeOp(logId, guest, 'g-ok', 2000n, [{ topic: 'c', input: {} }])
      const opExp = await makeOp(logId, guest, 'g-exp', 6000n, [{ topic: 'c', input: {} }])
      const res = await kernel.materialize([opOk, opExp])
      expect(res.outcomes[0]!.outcome).toBe('accepted')
      expect(res.outcomes[1]!.outcome).toBe('rejected')
      expect(res.outcomes[1]!.rejectionCode).toBe('writer_required')
    } finally {
      kernel.sandbox.dispose()
    }
  })
})
