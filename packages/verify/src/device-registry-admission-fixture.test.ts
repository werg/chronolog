import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, decodeSignedOperation, encodeLogGenesis, genesisLogId, verifySignedOperation, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createObservationCertificate, putObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext } from '../../materializer/src/observation-context.js'
import { observationVerificationBudget } from '../../materializer/src/observation-limits.js'
import { TopicKernel } from '../../materializer/src/kernel.js'

/** This runs before proving, including while the proof profile remains disabled. */
it('independently replays the committed PQ admission fixture, source revocation and embedded target code', async () => {
  const directory = new URL('../../../proofs/device-registry/fixtures/admission/', import.meta.url)
  const witness = JSON.parse(await readFile(new URL('witness.json', directory), 'utf8')) as {
    genesis: number[]; operations: { core: number[]; signature: number[] }[]; target: string; publicKey: string; wrapKey: string
  }
  const expected = JSON.parse(await readFile(new URL('expected.json', directory), 'utf8')) as DeviceRegistryProjection
  const target = JSON.parse(await readFile(new URL('target.json', directory), 'utf8')) as {
    genesis: number[]; revocation: number[]; ops: number[][]
    casNodes: { hash: string; bytes: number[]; partition: 'public' }[]
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesis = decodeLogGenesis(Uint8Array.from(witness.genesis))
  const template = await createDeviceRegistryGenesis({ cas,
    administrator: (genesis.initialTopics.$admission as { administrator: string }).administrator, salt: genesis.salt })
  expect(encodeLogGenesis(template)).toEqual(Uint8Array.from(witness.genesis))
  expect(bytesToHex(genesisLogId(genesis))).toBe(expected.source)
  expect(bytesToHex(genesisLogId(Uint8Array.from(target.genesis)))).toBe(expected.target)
  const projection = { kind: 'device-authorized' as const, target: witness.target, publicKey: witness.publicKey, wrapKey: witness.wrapKey }
  expect(projection).toEqual({ kind: 'device-authorized', target: expected.target, publicKey: expected.publicKey, wrapKey: expected.wrapKey })
  const signed: SignedOperation[] = witness.operations.map(op => ({ coreBytes: Uint8Array.from(op.core), signature: Uint8Array.from(op.signature) }))
  const grantedCount = signed.length
  signed.push(decodeSignedOperation(Uint8Array.from(target.revocation)))
  const inputs = await Promise.all(signed.map(verifySignedOperation))
  const byId = new Map(inputs.map((op, index) => [bytesToHex(op.opId), signed[index]!]))
  expect(expected.coverage).toEqual(inputs.slice(0, grantedCount).map(op => bytesToHex(op.opId)).sort())
  expect(expected.valid).toBe(true)
  await cas.putManyVerified(target.casNodes.map(node => ({ ...node, bytes: Uint8Array.from(node.bytes) })))
  const targetInputs = await Promise.all(target.ops.map(raw => verifySignedOperation(decodeSignedOperation(Uint8Array.from(raw)))))
  const options = { cas, fuelBudget: observationVerificationBudget(genesis.limits.maxFuel), maxMemoryBytes: 64 * 1024 * 1024 }
  const refs: string[] = []
  for (const count of [grantedCount, grantedCount + 1]) {
    const replay = await createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, count), signedOperation: async id => byId.get(id) ?? null })
    const certificate = await createObservationCertificate(replay.derivation, projection, { cas })
    expect(certificate.result).toEqual({ present: true, value: count === grantedCount })
    expect(certificate.coverage).toEqual(inputs.slice(0, count).map(op => bytesToHex(op.opId)).sort())
    refs.push(await putObservationCertificate(cas, certificate))
    const context = await VerifiedObservationContext.verify(refs, options)
    const restored = await VerifiedObservationContext.verify([...refs].reverse().concat(refs), options)
    expect(restored.digest).toBe(context.digest)
    const kernel = new TopicKernel({ genesis: Uint8Array.from(target.genesis), cas, observationContext: restored })
    try {
      const materialized = await kernel.materialize(targetInputs)
      if (count === grantedCount) {
        expect(materialized.outcomes.map(outcome => ({ outcome: outcome.outcome, code: outcome.rejectionCode, detail: outcome.rejectionDetail })))
          .toEqual(targetInputs.map(() => ({ outcome: 'accepted', code: null, detail: undefined })))
        expect(kernel.topic('app')).toBe('proof-admitted write')
      } else {
        expect(materialized.outcomes.some(outcome => outcome.rejectionCode === 'writer_required')).toBe(true)
        expect(kernel.topic('app')).toBe(null)
      }
    } finally { kernel.dispose() }
  }
}, 30_000)
