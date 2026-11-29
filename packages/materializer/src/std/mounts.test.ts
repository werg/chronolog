import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, generateEd25519KeyPair, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const LOG = '1'.repeat(64), SOURCE = '2'.repeat(64), OWNER = '3'.repeat(64), MEMBER = '4'.repeat(64)
const ROOT = '5'.repeat(64), EXECUTION = `cas:sha256-${'6'.repeat(64)}`

async function harness(nativeJets: 'off' | 'shadow') {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox({ nativeJets })
  const admission = { members: { [OWNER]: { publicKey: OWNER, administrator: true }, [MEMBER]: { publicKey: MEMBER, writer: true } } }
  return async (state: JsonValue, payload: JsonValue, author = OWNER) => {
    const result = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
      topicBindings: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' } },
      moduleSpecifier: 'chronolog/mounts', exportName: 'verifiedMounts', method: 'reduce', logId: LOG,
      state, payload, topics: { $admission: admission }, executionState: null, publicOnly: true,
      tx: { author, opId: '7'.repeat(64), operationId: 'mount', authorTimestampMs: 10 },
      cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000,
    })
    if (!result.ok) throw new Error(`${result.code}:${result.detail ?? ''}`)
    return result.value as { ok: boolean; code?: string; state: JsonValue }
  }
}

describe('mounted state v2', () => {
  it('binds source scope and execution roots in the signed snapshot, in both VM and native execution', async () => {
    const keys = await generateEd25519KeyPair(), signer = bytesToHex(keys.publicKeyBytes)
    const snapshot = { logId: SOURCE, privateLog: false, stateRoot: ROOT, topics: { notes: { text: 'public' } }, executionState: { public: EXECUTION } }
    const signature = bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', keys.privateKey, Uint8Array.from(utf8(`chronolog/mount/v2:${canonicalJson(snapshot)}`)).buffer)))
    for (const mode of ['off', 'shadow'] as const) {
      const invoke = await harness(mode)
      const configured = await invoke({}, { action: 'configure', name: 'source', logId: SOURCE, trustedSigners: [signer] })
      const payload = { action: 'update', name: 'source', ...snapshot, signer, signature }
      expect(await invoke(configured.state, payload, MEMBER)).toMatchObject({ ok: true, state: { mounts: { source: {
        ...snapshot, casRoots: [EXECUTION], attestedBy: signer,
      } } } })
      expect(await invoke(configured.state, { ...payload, executionState: {} }, MEMBER)).toMatchObject({ ok: false, code: 'mount_signature_failed' })
      const { executionState: _removed, ...withoutExecution } = payload
      expect(await invoke(configured.state, withoutExecution, MEMBER)).toMatchObject({ ok: false, code: 'invalid_mount_snapshot' })
      expect(await invoke(configured.state, { ...payload, privateLog: true }, MEMBER)).toMatchObject({ ok: false, code: 'invalid_mount_snapshot' })
    }
  })

  it('rejects private partition roots and clears the old snapshot when reconfiguring a different source', async () => {
    const invoke = await harness('shadow')
    const snapshot = { logId: SOURCE, privateLog: true, stateRoot: ROOT, topics: { $settings: { label: 'control' } }, executionState: { public: EXECUTION } }
    const updated = await invoke({}, { action: 'update', name: 'source', ...snapshot })
    expect(updated).toMatchObject({ ok: true })
    expect(await invoke({}, { action: 'update', name: 'source', ...snapshot, executionState: { default: EXECUTION } }))
      .toMatchObject({ ok: false, code: 'invalid_mount_snapshot' })
    expect(await invoke(updated.state, { action: 'configure', name: 'source', logId: LOG, trustedSigners: [] }))
      .toMatchObject({ ok: true, state: { mounts: { source: { logId: LOG, stateRoot: null, topics: {}, executionState: {}, attestedBy: null } } } })
    expect(await invoke({}, { action: 'configure', name: '__proto__', logId: LOG })).toMatchObject({ ok: false, code: 'invalid_mount_name' })
  })
})
