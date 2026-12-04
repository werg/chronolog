import { signMLDSA65 } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, generateSigningKeyPair, signClaim, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const sha256Hex = (text: string) => bytesToHex(sha256Sync(utf8(text)))
const LOG_ID = '11'.repeat(32)
const OP_ID = '22'.repeat(32)
const REF = `cas:sha256-${'33'.repeat(32)}`
const OUTPUT = `cas:sha256-${'44'.repeat(32)}`
const COVERAGE = `cas:sha256-${'88'.repeat(32)}`

describe('standard checkpoint computation attestations', () => {
  it('requires the shared computation envelope with checkpoint purpose and the exact derivation context', async () => {
    const keys = await generateSigningKeyPair()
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
    const sandbox = new QuickJsSandbox({ unmeteredWatchdogMs: 120_000 })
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
    const oldSignature = bytesToHex(new Uint8Array(await signMLDSA65(keys.privateKey, new Uint8Array(new Uint8Array(oldMessage)))))
    expect(await evaluate(rootsOnly, oldSignature)).toMatchObject({ verifiedEvidenceIndices: [], latestCheckpointIndex: null })
  })

  /** A signed-frontier signer's checkpoints with the given coverages (closed 10, 20, ...), admitted in one call. */
  async function admitChain(covers: readonly (readonly string[])[], options: { readonly sign?: readonly number[] } = {}) {
    const keys = await generateSigningKeyPair()
    const signer = bytesToHex(keys.publicKeyBytes)
    const derivation = { drvRef: REF, outputRef: OUTPUT, runtime: 'chronolog-replay-v1' }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const state = {
      members: { [signer]: { publicKey: signer, reader: true, administrator: true } },
      schedule: [{ effectiveAfterMs: -1, policy: { kind: 'signed-frontier', signer } }],
    }
    const evidence: JsonValue[] = []
    const resolvedCoverage: Record<number, readonly string[]> = {}
    for (const index of options.sign ?? covers.keys()) {
      const payload = {
        logId: LOG_ID, closedThroughMs: (index + 1) * 10, includedSetDigest: sha256Hex(covers[index]!.join(',')),
        stateRoot: '66'.repeat(32), historyDigest: '77'.repeat(32), coverageRef: COVERAGE, derivation,
      }
      const { signature } = await signClaim({ kind: 'checkpoint', ...derivation, context: payload }, signer, keys.privateKey)
      resolvedCoverage[evidence.length] = covers[index]!
      evidence.push({ kind: 'checkpoint', payload, data: { signatures: [{ signer, signature }] } })
    }
    const sandbox = new QuickJsSandbox({ unmeteredWatchdogMs: 120_000 })
    const started = performance.now()
    const res = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
      moduleSpecifier: 'chronolog/admission', exportName: 'attestedAdmission', method: 'admit',
      logId: LOG_ID, state,
      payload: { logId: LOG_ID, ops: [], evidence, pinnedFrontier: null, resolvedCoverage: resolvedCoverage as unknown as JsonValue },
      topics: { $admission: state }, cas, casPartition: 'public', readOnly: true,
      executionState: null, publicOnly: false, maxMemoryBytes: 1024 * 1024 * 1024, maxFuel: Number.MAX_SAFE_INTEGER, unmetered: true,
    })
    const ms = performance.now() - started
    sandbox.dispose()
    if (!res.ok) throw new Error(`${res.code}:${res.detail ?? ''}`)
    return { signer, ms, value: res.value as { readonly verifiedEvidenceIndices: number[]; readonly supersededEvidenceIndices: number[]; readonly includedOpIds: string[]; readonly closedThroughMs: number; readonly equivocations: unknown[] } }
  }

  it('finds a dropped inclusion across a signer\'s checkpoints by comparing neighbours, and supersedes none of them', async () => {
    const A = 'aa'.repeat(32), B = 'bb'.repeat(32)
    const { signer, value } = await admitChain([[A], [A, B], [B]])
    expect(value).toMatchObject({
      verifiedEvidenceIndices: [0, 1, 2],
      equivocations: [{ signer, reason: 'dropped_prior_inclusion', detail: A }],
      supersededEvidenceIndices: [],
    })
  })

  it('supersedes every checkpoint a later one of the same signer contains', async () => {
    const A = 'aa'.repeat(32), B = 'bb'.repeat(32), C = 'cc'.repeat(32)
    const { value } = await admitChain([[A], [A, B], [A, B, C]])
    expect(value).toMatchObject({ verifiedEvidenceIndices: [0, 1, 2], equivocations: [], supersededEvidenceIndices: [0, 1], closedThroughMs: 30 })
    // The latest record alone decides the same included set and frontier.
    const latest = await admitChain([[A], [A, B], [A, B, C]], { sign: [2] })
    expect(new Set(latest.value.includedOpIds)).toEqual(new Set(value.includedOpIds))
    expect(latest.value.closedThroughMs).toBe(value.closedThroughMs)
  })

  it('evaluates 256 checkpoints over a large history once, then only the latest coverage', async () => {
    const step = 100, count = 256
    const history = Array.from({ length: step * count }, (_, i) => sha256Hex(`op-${i}`))
    const covers = Array.from({ length: count }, (_, k) => history.slice(0, step * (k + 1)))
    const all = await admitChain(covers)
    expect(all.value.verifiedEvidenceIndices).toHaveLength(count)
    expect(all.value.supersededEvidenceIndices).toEqual(Array.from({ length: count - 1 }, (_, i) => i))
    const pruned = await admitChain(covers, { sign: [count - 1] })
    expect(pruned.value.includedOpIds).toHaveLength(history.length)
    expect(pruned.value.closedThroughMs).toBe(all.value.closedThroughMs)
    console.log(`admission over ${history.length} ops: ${count} checkpoints ${all.ms.toFixed(0)} ms, latest only ${pruned.ms.toFixed(0)} ms`)
    expect(pruned.ms * 5).toBeLessThan(all.ms)
  }, 600_000)
})
