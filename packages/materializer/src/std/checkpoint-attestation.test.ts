import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, generateEd25519KeyPair, signClaim, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const LOG_ID = '11'.repeat(32)
const OP_ID = '22'.repeat(32)
const REF = `cas:sha256-${'33'.repeat(32)}`
const OUTPUT = `cas:sha256-${'44'.repeat(32)}`
const COVERAGE = `cas:sha256-${'88'.repeat(32)}`

describe('standard checkpoint computation attestations', () => {
  it('requires the shared computation envelope with checkpoint purpose and the exact derivation context', async () => {
    const keys = await generateEd25519KeyPair()
    const signer = bytesToHex(keys.publicKeyBytes)
    const derivation = { drvRef: REF, outputRef: OUTPUT, runtime: 'chronolog-replay-v1' }
    const payload = {
      logId: LOG_ID, closedThroughMs: 10, includedSetDigest: '55'.repeat(32),
      stateRoot: '66'.repeat(32), historyDigest: '77'.repeat(32),
      coverageRef: COVERAGE, derivation,
    }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const state = {
      members: { [signer]: { publicKey: signer, reader: true, administrator: true } },
      schedule: [{ effectiveAfterMs: -1, policy: { kind: 'signed-frontier', signer } }],
    }
    const sandbox = new QuickJsSandbox()
    const evaluate = async (claim: JsonValue, signature: string, resolvedCoverage: JsonValue = { 0: [OP_ID] }) => {
      const res = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
        moduleSpecifier: 'chronolog/admission', exportName: 'attestedAdmission', method: 'admit',
        logId: LOG_ID, state,
        payload: {
          logId: LOG_ID,
          ops: [{ opId: OP_ID, author: signer, authorTimestampMs: 5, visibility: 'public' }],
          evidence: [{ kind: 'checkpoint', payload: claim, data: { signatures: [{ signer, signature }] } }],
          pinnedFrontier: null,
          resolvedCoverage,
        },
        topics: { $admission: state }, cas, casPartition: 'public', readOnly: true,
        executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 400_000,
      })
      if (!res.ok) throw new Error(`${res.code}:${res.detail ?? ''}`)
      return res.value
    }
    const checkpoint = await signClaim({ kind: 'checkpoint', ...derivation, context: payload }, signer, keys.privateKey)
    expect(await evaluate(payload, checkpoint.signature)).toMatchObject({
      closedThroughMs: 10, includedOpIds: [OP_ID], verifiedEvidenceIndices: [0], latestCheckpointIndex: 0,
    })
    // Coverage the runtime could not resolve (missing CAS) leaves the checkpoint unverified.
    expect(await evaluate(payload, checkpoint.signature, {})).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
    const build = await signClaim({ kind: 'build', ...derivation, context: payload }, signer, keys.privateKey)
    expect(await evaluate(payload, build.signature)).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
    expect(await evaluate({ ...payload, derivation: { ...derivation, outputRef: REF } }, checkpoint.signature)).toMatchObject({ verifiedEvidenceIndices: [] })
    const { derivation: _removed, ...rootsOnly } = payload
    const oldMessage = utf8(canonicalJson(['chronolog/admission-checkpoint/v1', rootsOnly]))
    const oldSignature = bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', keys.privateKey, new Uint8Array(oldMessage))))
    expect(await evaluate(rootsOnly, oldSignature)).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
  })

  it('finds a dropped inclusion across a signer\'s checkpoints by comparing neighbours', async () => {
    const keys = await generateEd25519KeyPair()
    const signer = bytesToHex(keys.publicKeyBytes)
    const derivation = { drvRef: REF, outputRef: OUTPUT, runtime: 'chronolog-replay-v1' }
    const A = 'aa'.repeat(32), B = 'bb'.repeat(32)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const state = {
      members: { [signer]: { publicKey: signer, reader: true, administrator: true } },
      schedule: [{ effectiveAfterMs: -1, policy: { kind: 'signed-frontier', signer } }],
    }
    const covers = [[A], [A, B], [B]]
    const evidence: JsonValue[] = []
    for (const index of covers.keys()) {
      const payload = {
        logId: LOG_ID, closedThroughMs: (index + 1) * 10, includedSetDigest: String(index).repeat(64),
        stateRoot: '66'.repeat(32), historyDigest: '77'.repeat(32), coverageRef: COVERAGE, derivation,
      }
      const { signature } = await signClaim({ kind: 'checkpoint', ...derivation, context: payload }, signer, keys.privateKey)
      evidence.push({ kind: 'checkpoint', payload, data: { signatures: [{ signer, signature }] } })
    }
    const res = await new QuickJsSandbox().invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
      moduleSpecifier: 'chronolog/admission', exportName: 'attestedAdmission', method: 'admit',
      logId: LOG_ID, state,
      payload: { logId: LOG_ID, ops: [], evidence, pinnedFrontier: null, resolvedCoverage: { 0: covers[0]!, 1: covers[1]!, 2: covers[2]! } },
      topics: { $admission: state }, cas, casPartition: 'public', readOnly: true,
      executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 400_000,
    })
    if (!res.ok) throw new Error(`${res.code}:${res.detail ?? ''}`)
    expect(res.value).toMatchObject({
      verifiedEvidenceIndices: [0, 1, 2],
      equivocations: [{ signer, reason: 'dropped_prior_inclusion', detail: A }],
    })
  })
})
