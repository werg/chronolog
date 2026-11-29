import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, generateEd25519KeyPair, signComputationAttestation, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const LOG_ID = '11'.repeat(32)
const OP_ID = '22'.repeat(32)
const REF = `cas:sha256-${'33'.repeat(32)}`
const OUTPUT = `cas:sha256-${'44'.repeat(32)}`

describe('standard checkpoint computation attestations', () => {
  it('requires the shared computation envelope with checkpoint purpose and the exact derivation context', async () => {
    const keys = await generateEd25519KeyPair()
    const signer = bytesToHex(keys.publicKeyBytes)
    const derivation = { drvRef: REF, outputRef: OUTPUT, runtime: 'chronolog-replay-v1' }
    const payload = {
      logId: LOG_ID, closedThroughMs: 10, includedSetDigest: '55'.repeat(32),
      stateRoot: '66'.repeat(32), historyDigest: '77'.repeat(32),
      inclusions: [{ opId: OP_ID, authorTimestampMs: 5, author: signer }], derivation,
    }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const state = {
      members: { [signer]: { publicKey: signer, reader: true, administrator: true } },
      schedule: [{ effectiveAfterMs: -1, policy: { kind: 'signed-frontier', signer } }],
    }
    const sandbox = new QuickJsSandbox()
    const evaluate = async (claim: JsonValue, signature: string) => {
      const res = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
        moduleSpecifier: 'chronolog/admission', exportName: 'attestedAdmission', method: 'admit',
        logId: LOG_ID, state,
        payload: {
          logId: LOG_ID,
          ops: [{ opId: OP_ID, author: signer, authorTimestampMs: 5, visibility: 'public' }],
          evidence: [{ kind: 'checkpoint', payload: claim, data: { signatures: [{ signer, signature }] } }],
          pinnedFrontier: null,
        },
        topics: { $admission: state }, cas, casPartition: 'public', readOnly: true,
        executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 400_000,
      })
      if (!res.ok) throw new Error(`${res.code}:${res.detail ?? ''}`)
      return res.value
    }
    const checkpoint = await signComputationAttestation({ kind: 'checkpoint', ...derivation, context: payload }, signer, keys.privateKey)
    expect(await evaluate(payload, checkpoint.signature)).toMatchObject({
      closedThroughMs: 10, includedOpIds: [OP_ID], verifiedEvidenceIndices: [0], latestCheckpointIndex: 0,
    })
    const build = await signComputationAttestation({ kind: 'build', ...derivation, context: payload }, signer, keys.privateKey)
    expect(await evaluate(payload, build.signature)).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
    expect(await evaluate({ ...payload, derivation: { ...derivation, outputRef: REF } }, checkpoint.signature)).toMatchObject({ verifiedEvidenceIndices: [] })
    const { derivation: _removed, ...rootsOnly } = payload
    const oldMessage = utf8(canonicalJson(['chronolog/admission-checkpoint/v1', rootsOnly]))
    const oldSignature = bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', keys.privateKey, new Uint8Array(oldMessage))))
    expect(await evaluate(rootsOnly, oldSignature)).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
  })
})
