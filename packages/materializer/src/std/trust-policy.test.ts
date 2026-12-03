import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel } from '../kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const LIMITS = { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 400_000 }

/**
 * `$admission.snapshotTrust` is the page half of the unified trust policy: which seals a `trust`
 * client adopts without replay. Every admission preset must keep it through normalization.
 */
describe('page trust policy (snapshotTrust) across admission presets', () => {
  it.each(['openAdmission', 'attestedAdmission', 'multisigAdmission'] as const)('%s keeps snapshotTrust through queries and writes', async preset => {
    const admin = await generateSigningKeyPair()
    const pk = bytesToHex(admin.publicKeyBytes)
    const member = { publicKey: pk, reader: true, writer: true, administrator: true, publisher: true }
    const state: Record<string, JsonValue> = preset === 'openAdmission'
      ? { admins: [pk], members: {} }
      : preset === 'attestedAdmission' ? { members: { [pk]: member }, admission: null } : { signers: [pk], threshold: 1, members: { [pk]: member } }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis: LogGenesis = {
      version: 1, privateLog: false, limits: LIMITS, salt: new Uint8Array(16).fill(3),
      initialTopics: {
        $reducers: {
          runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
          imports: await seedStandardModules(cas),
          topics: { $admission: { module: 'chronolog/admission', export: preset } },
        },
        $admission: { ...state, snapshotTrust: 'administrators' },
      },
    }
    const kernel = new TopicKernel({ genesis, cas })
    await kernel.materialize([])
    expect(await kernel.query('$admission', { kind: 'snapshotTrust' })).toBe('administrators')
    if (preset !== 'multisigAdmission') {
      // An unrelated administrator write normalizes and rewrites the state: the policy survives.
      const core: OperationCore = {
        version: 1, logId: kernel.logId, author: admin.publicKeyBytes, operationId: 'targets', authorTimestampMs: 10n,
        nonce: new Uint8Array(16).fill(1), visibility: 'public',
        updates: [{ topic: '$admission', input: { action: 'setLogTargets', policy: { sources: [] } } }],
      }
      const result = await kernel.materialize([{ opId: operationIdDigest(core), core }])
      expect(result.outcomes[0]!.outcome).toBe('accepted')
      expect((kernel.topic('$admission') as { snapshotTrust?: string }).snapshotTrust).toBe('administrators')
      expect(await kernel.query('$admission', { kind: 'snapshotTrust' })).toBe('administrators')
    }
    kernel.sandbox.dispose()
  })
})
