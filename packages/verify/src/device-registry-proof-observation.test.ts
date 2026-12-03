import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, sha256Sync, utf8, type CborValue } from '@chronolog/canonical'
import { canonicalJson, decodeLogGenesis, decodeSignedOperation, generateSigningKeyPair, genesisLogId, verifySignedOperation, type JsonValue, type SignedOperation } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256, DEVICE_REGISTRY_VERIFIER_CAS_REF } from '../../materializer/src/device-registry-proof-artifact.js'
import { createDeviceRegistryCasProofVerifier, putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { normalizeObservationCertificate, ObservationEvidence, putObservationCertificate, readObservationCertificate, verifyObservationCertificate, createObservationCertificate, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext, observationContextKey } from '../../materializer/src/observation-context.js'
import { verifyProofObservation } from '../../materializer/src/observation-proof-verifier.js'
import { observationVerificationBudget } from '../../materializer/src/observation-limits.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { TopicKernel } from '../../materializer/src/kernel.js'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'
import { runEphemeralHostedSession } from '../../peer-session/src/hosted-runner.js'

const root = new URL('../../../', import.meta.url)
const read = async (path: string) => new Uint8Array(await readFile(new URL(path, root)))
const changed = (value: string) => value.slice(0, -1) + (value.endsWith('0') ? '1' : '0')

interface Fixture {
  readonly receipt: Uint8Array
  readonly journal: Uint8Array
  readonly statement: DeviceRegistryProjection
}
interface Witness {
  readonly genesis: number[]
  readonly operations: readonly { readonly core: number[]; readonly signature: number[] }[]
}
interface AdmissionTarget {
  readonly revocation: number[]
  readonly genesis: number[]
  readonly casNodes: readonly { readonly hash: string; readonly bytes: number[]; readonly partition: 'public' }[]
  readonly ops: readonly number[][]
}

// These are required tests: absent or invalid final assets fail. No fake verifier, mocked verdict, or test-only enablement can authenticate a proof.
describe('ML-DSA private-proof observations', () => {
  let wasm: Uint8Array
  let module: WebAssembly.Module
  const fixtures = new Map<string, Fixture>()
  const sandboxOptions = () => ({ observationProofModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module } })

  beforeAll(async () => {
    wasm = await read('packages/materializer/assets/device-registry-verifier.wasm')
    module = await WebAssembly.compile(await read('packages/materializer/assets/device-registry-verifier-metered.wasm'))
    for (const name of ['projection', 'admission']) {
      const base = `proofs/device-registry/fixtures/${name === 'admission' ? 'admission/' : ''}`
      const receipt = await read(base + 'receipt.bin'), journal = await read(base + 'journal.json')
      const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
      expect(statement).toEqual(JSON.parse(new TextDecoder().decode(await read(base + 'expected.json'))))
      fixtures.set(name, { receipt, journal, statement })
    }
  })

  async function fixture(name = 'admission') {
    const proof = fixtures.get(name)!
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(casRef(await cas.put(wasm, [], 'public'))).toBe(DEVICE_REGISTRY_VERIFIER_CAS_REF)
    const refs = await putDeviceRegistryProjectionProof(cas, proof)
    const statement = proof.statement
    const certificate: ProofObservationCertificate = {
      format: 'chronolog-observation/v1', source: statement.source,
      projection: { kind: 'device-authorized', target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey },
      coverage: statement.coverage, result: { present: true, value: statement.valid },
      proof: { profile: 'risc0-device-registry/v2', ...refs, verifierRef: DEVICE_REGISTRY_VERIFIER_CAS_REF },
    }
    return { ...proof, cas, certificate, options: { cas, sandboxOptions: sandboxOptions() },
      publicOptions: { cas, fuelBudget: 2_000_000, maxMemoryBytes: 16 * 1024 * 1024, sandboxOptions: sandboxOptions() } }
  }

  it.each(['projection', 'admission'])('authenticates the real %s receipt through public and cold CAS observation paths', async name => {
    const f = await fixture(name)
    const verified = await verifyObservationCertificate(f.certificate, name === 'projection' ? { cas: f.cas } : f.options)
    expect(verified.assurance).toBe('proved-from-genesis')
    expect(verified.certificate).toEqual(f.certificate)
    const ref = await putObservationCertificate(f.cas, f.certificate)
    expect(ref).toBe(verified.id)
    expect(await readObservationCertificate(f.cas, ref)).toEqual(f.certificate)
    const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await coldCas.putManyVerified(await f.cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' }))
    const context = await VerifiedObservationContext.verify([ref, ref], { ...f.publicOptions, cas: coldCas })
    expect(context.refs).toEqual([ref])
    expect(context.values[observationContextKey(f.certificate.source, f.certificate.projection)]).toEqual({
      status: 'verified', required: f.certificate.coverage, result: f.certificate.result,
      disclosures: [{ target: f.certificate.projection.target, exportName: 'device-registry', permitted: true, disclosure: 'predicate' }],
    })
  }, 90_000)

  it('requires exact certificate fields, fixed verifier identity, canonical bounded coverage and Boolean predicates', async () => {
    const { certificate: c, publicOptions } = await fixture()
    const invalid: readonly [unknown, string][] = [
      [{ ...c, extra: true }, 'OBSERVATION_INVALID'],
      [{ ...c, replay: {} }, 'OBSERVATION_INVALID'],
      [{ ...c, source: 'not-a-source' }, 'OBSERVATION_INVALID'],
      [{ ...c, proof: { ...c.proof, profile: 'publisher-selected-profile' } }, 'OBSERVATION_INVALID'],
      [{ ...c, proof: { ...c.proof, verifierRef: `cas:sha256-${'00'.repeat(32)}` } }, 'OBSERVATION_PROOF_VERIFIER_MISMATCH'],
      [{ ...c, proof: { ...c.proof, receiptRef: 'not-a-ref' } }, 'OBSERVATION_INVALID'],
      [{ ...c, proof: { ...c.proof, imageId: 'publisher-selected' } }, 'OBSERVATION_INVALID'],
      [{ ...c, projection: { kind: 'json-path', topic: 'devices', path: [] } }, 'OBSERVATION_INVALID'],
      [{ ...c, projection: { ...c.projection, publicKey: 'ab'.repeat(32) } }, 'OBSERVATION_PROJECTION_INVALID'],
      [{ ...c, projection: { ...c.projection, wrapKey: 'cd'.repeat(32) } }, 'OBSERVATION_PROJECTION_INVALID'],
      [{ ...c, result: { present: false, value: false } }, 'OBSERVATION_INVALID'],
      [{ ...c, result: { present: true, value: 1 } }, 'OBSERVATION_INVALID'],
      [{ ...c, coverage: [...c.coverage, ...c.coverage] }, 'OBSERVATION_COVERAGE_NOT_CANONICAL'],
      [{ ...c, coverage: ['ff'.repeat(32), '00'.repeat(32)] }, 'OBSERVATION_COVERAGE_NOT_CANONICAL'],
      [{ ...c, coverage: ['AB'.repeat(32)] }, 'OBSERVATION_COVERAGE_INVALID'],
      [{ ...c, coverage: Array.from({ length: 129 }, (_, i) => i.toString(16).padStart(64, '0')) }, 'OBSERVATION_INVALID'],
    ]
    for (const [candidate, error] of invalid) {
      expect(() => normalizeObservationCertificate(candidate)).toThrow(error)
      await expect(verifyProofObservation(candidate as ProofObservationCertificate, publicOptions)).rejects.toThrow(error)
    }
    // A false predicate is a valid statement shape and still requires a genuine
    // matching receipt. Learning its coverage must never be conditional on true.
    expect(normalizeObservationCertificate({ ...c, result: { present: true, value: false } }).result).toEqual({ present: true, value: false })
  })

  it('uses the trusted static proof module during ephemeral hosted admission', async () => {
    const f = await fixture()
    const target = JSON.parse(new TextDecoder().decode(await read('proofs/device-registry/fixtures/admission/target.json'))) as AdmissionTarget
    const ref = await putObservationCertificate(f.cas, f.certificate)
    const proofNodes = await f.cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' })
    const signer = await generateSigningKeyPair()
    const originalCompile = WebAssembly.compile
    let proofCompilationAttempted = false
    const compile = vi.spyOn(WebAssembly, 'compile').mockImplementation(async bytes => {
      const input = ArrayBuffer.isView(bytes) ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength) : new Uint8Array(bytes)
      if (bytesToHex(sha256Sync(input)) === DEVICE_REGISTRY_METERED_VERIFIER_SHA256) {
        proofCompilationAttempted = true
        throw new Error('Runtime proof compilation is unavailable on this host')
      }
      return originalCompile(bytes)
    })
    try {
      const result = await runEphemeralHostedSession({
        genesisBytes: Uint8Array.from(target.genesis),
        signer: { publicKey: bytesToHex(signer.publicKeyBytes), privateKey: signer.privateKey },
        publicOps: target.ops.map(raw => Uint8Array.from(raw)), encryptedEnvelopes: [],
        publicCasNodes: [...target.casNodes.map(node => ({ ...node, bytes: Uint8Array.from(node.bytes) })), ...proofNodes],
        evidence: [{ kind: 'observation', payload: { logId: f.statement.target, certificate: ref }, data: null }],
        observationProofModules: sandboxOptions().observationProofModules,
        maxSnapshotBytes: 0,
      }, async session => session.topic('app'))
      expect(result.value).toBe('proof-admitted write')
      expect(proofCompilationAttempted).toBe(false)
    } finally { compile.mockRestore() }
  }, 90_000)

  it('binds source, target, both PQ keys, exact coverage and result to the authenticated journal', async () => {
    const f = await fixture(), c = f.certificate
    await expect(verifyObservationCertificate({ ...c, source: changed(c.source) }, f.options)).rejects.toThrow('DEVICE_PROOF_QUERY_MISMATCH')
    for (const field of ['target', 'publicKey', 'wrapKey'] as const) {
      await expect(verifyObservationCertificate({ ...c, projection: { ...c.projection, [field]: changed(c.projection[field]) } }, f.options)).rejects.toThrow('DEVICE_PROOF_QUERY_MISMATCH')
    }
    await expect(verifyObservationCertificate({ ...c, coverage: [...c.coverage, 'ff'.repeat(32)].sort() }, f.options)).rejects.toThrow('DEVICE_PROOF_COVERAGE_INCOMPLETE')
    // The lower-level query accepts covered subsets; a certificate must retain
    // the complete public coverage so a publisher cannot suppress revocations.
    await expect(verifyObservationCertificate({ ...c, coverage: [] }, f.options)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    await expect(verifyObservationCertificate({ ...c, result: { present: true, value: !c.result.value } }, f.options)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    const other = await putDeviceRegistryProjectionProof(f.cas, fixtures.get('projection')!)
    await expect(verifyObservationCertificate({ ...c, proof: { ...c.proof, receiptRef: other.receiptRef } }, f.options)).rejects.toThrow('DEVICE_PROOF_INVALID')
    const journal = utf8(JSON.stringify({ ...f.statement, valid: !f.statement.valid }))
    const altered = await putDeviceRegistryProjectionProof(f.cas, { receipt: f.receipt, journal })
    await expect(verifyObservationCertificate({ ...c, proof: { ...c.proof, ...altered }, result: { present: true, value: !c.result.value } }, f.options)).rejects.toThrow('DEVICE_PROOF_INVALID')
  }, 90_000)

  it('rejects alternate certificate encodings and extra CAS links on cold read', async () => {
    const f = await fixture()
    const links = [f.certificate.proof.receiptRef, f.certificate.proof.journalRef, f.certificate.proof.verifierRef].map(parseCasRef)
    const bytes = utf8(canonicalJson(f.certificate as unknown as JsonValue))
    const whitespace = casRef(await f.cas.put(utf8(new TextDecoder().decode(bytes) + '\n'), links, 'public'))
    const extraLink = casRef(await f.cas.put(bytes, [...links, 'ff'.repeat(32)], 'public'))
    await expect(readObservationCertificate(f.cas, whitespace)).rejects.toThrow('OBSERVATION_ENCODING_INVALID')
    await expect(readObservationCertificate(f.cas, extraLink)).rejects.toThrow('OBSERVATION_ENCODING_INVALID')
  })

  it('bounds untrusted CAS roots and tree decoding before proof verification or child traversal', async () => {
    const f = await fixture()
    const verifier = await createDeviceRegistryCasProofVerifier({ cas: f.cas, wasm, precompiledModules: sandboxOptions().observationProofModules })
    const leaf = await f.cas.put(f.journal, [], 'public')
    const tree = (children: CborValue, size = BigInt(f.journal.length)) => encodeCanonicalCbor(new Map<string, CborValue>([
      ['format', 'chronolog-blob/v1'], ['bytes', size], ['children', children],
    ]))
    const oversized = casRef(await f.cas.put(new Uint8Array(32769), [], 'public'))
    await expect(verifier.verify({ ...f.certificate.proof, journalRef: oversized }, f.statement)).rejects.toThrow('DEVICE_PROOF_BYTES_INVALID')
    for (const bytes of [
      tree([[[[[[[[leaf]]]]]]]]),
      tree(Array.from({ length: 65 }, () => [leaf, 1n]), 65n),
      tree([[leaf, -1n]]),
      encodeCanonicalCbor(new Map<string, CborValue>([['format', 'chronolog-blob/v1'], ['bytes', 0n], ['children', []], ['extra', true]])),
    ]) {
      const journalRef = casRef(await f.cas.put(bytes, [leaf], 'public'))
      await expect(verifier.verify({ ...f.certificate.proof, journalRef }, f.statement)).rejects.toThrow()
    }
    const journalRef = casRef(await f.cas.put(tree([[leaf, BigInt(f.journal.length)]]), [leaf], 'public'))
    const get = vi.spyOn(f.cas, 'get'), fuel = new FuelMeter(1)
    fuel.charge(1)
    try {
      await expect(verifier.verify({ ...f.certificate.proof, journalRef }, f.statement, { fuel })).rejects.toThrow('FUEL_EXHAUSTED')
      expect(fuel.exhausted).toBe(true)
      expect(get.mock.calls.map(call => call[0])).toEqual([parseCasRef(journalRef)])
    } finally { get.mockRestore() }
  })

  it('rejects incorrect child byte lengths even when the complete proof bytes and root total match', async () => {
    const f = await fixture()
    const verifier = await createDeviceRegistryCasProofVerifier({ cas: f.cas, wasm, precompiledModules: sandboxOptions().observationProofModules })
    const first = await f.cas.put(f.journal.slice(0, 1), [], 'public')
    const remaining = await f.cas.put(f.journal.slice(1), [], 'public')
    const tailBytes = BigInt(f.journal.length - 1)
    const tree = async (children: [string, bigint][]) => f.cas.put(encodeCanonicalCbor(new Map<string, CborValue>([
      ['format', 'chronolog-blob/v1'], ['bytes', children.reduce((sum, [, bytes]) => sum + bytes, 0n)], ['children', children],
    ])), [...new Set(children.map(([hash]) => hash))].sort(), 'public')
    const valid = await tree([[first, 1n], [remaining, tailBytes]])
    await expect(verifier.verify({ ...f.certificate.proof, journalRef: casRef(valid) }, f.statement)).resolves.toEqual(f.statement)
    const nestedFirst = await tree([[first, 1n]])
    for (const head of [first, nestedFirst]) {
      const swapped = await tree([[head, tailBytes], [remaining, 1n]])
      await expect(verifier.verify({ ...f.certificate.proof, journalRef: casRef(swapped) }, f.statement)).rejects.toThrow('DEVICE_PROOF_DAG_SIZE')
    }
  }, 30_000)

  it('retains a signed revocation across proof redelivery, cold restoration and target replay', async () => {
    const f = await fixture(), c = f.certificate
    const witness = JSON.parse(new TextDecoder().decode(await read('proofs/device-registry/fixtures/admission/witness.json'))) as Witness
    const target = JSON.parse(new TextDecoder().decode(await read('proofs/device-registry/fixtures/admission/target.json'))) as AdmissionTarget
    const genesis = decodeLogGenesis(Uint8Array.from(witness.genesis))
    expect(bytesToHex(genesisLogId(genesis))).toBe(c.source)
    const template = await createDeviceRegistryGenesis({ cas: f.cas, administrator: (genesis.initialTopics.$admission as { administrator: string }).administrator, salt: genesis.salt })
    expect(bytesToHex(genesisLogId(template))).toBe(c.source)
    const signed: SignedOperation[] = witness.operations.map(op => ({ coreBytes: Uint8Array.from(op.core), signature: Uint8Array.from(op.signature) }))
    signed.push(decodeSignedOperation(Uint8Array.from(target.revocation)))
    const inputs = await Promise.all(signed.map(verifySignedOperation))
    const byId = new Map(inputs.map((op, i) => [bytesToHex(op.opId), signed[i]!]))
    const replay = await createReplayCheckpoint({ genesis, cas: f.cas, inputs, signedOperation: async id => byId.get(id) ?? null })
    const revoked = await createObservationCertificate(replay.derivation, c.projection, f.options)
    expect(revoked.result).toEqual({ present: true, value: false })
    expect(revoked.coverage.length).toBe(c.coverage.length + 1)
    const otherProjection = { ...c.projection, wrapKey: changed(c.projection.wrapKey) }
    const other = await createObservationCertificate(replay.derivation, otherProjection, f.options)
    expect(other.result.value).toBe(false)
    const evidence = new ObservationEvidence(f.options)
    await evidence.ingest(c)
    expect(evidence.resolve(c.source, c.projection).status).toBe('sufficient')
    await evidence.ingest(other)
    expect(evidence.resolve(c.source, c.projection)).toMatchObject({ status: 'reconciling', sufficient: [] })
    await evidence.ingest(revoked)
    await evidence.ingest(c)
    expect(evidence.resolve(c.source, c.projection).sufficient.map(item => item.result.value)).toEqual([false])
    const cold = new ObservationEvidence(f.options)
    for (const certificate of [...evidence.manifest()].reverse()) await cold.ingest(certificate)
    expect(cold.digest()).toBe(evidence.digest())
    expect(cold.resolve(c.source, c.projection)).toEqual(evidence.resolve(c.source, c.projection))
    const allowedRef = await putObservationCertificate(f.cas, c), revokedRef = await putObservationCertificate(f.cas, revoked)
    const publicOptions = { ...f.publicOptions, fuelBudget: observationVerificationBudget(genesis.limits.maxFuel) }
    const before = await VerifiedObservationContext.verify([allowedRef], publicOptions)
    const after = await VerifiedObservationContext.verify([allowedRef, revokedRef, allowedRef], publicOptions)
    await f.cas.putManyVerified(target.casNodes.map(node => ({ ...node, bytes: Uint8Array.from(node.bytes) })))
    const targetInputs = await Promise.all(target.ops.map(raw => verifySignedOperation(decodeSignedOperation(Uint8Array.from(raw)))))
    const warm = new TopicKernel({ genesis: Uint8Array.from(target.genesis), cas: f.cas, observationContext: before })
    const revised = new TopicKernel({ genesis: Uint8Array.from(target.genesis), cas: f.cas, observationContext: after })
    try {
      expect((await warm.materialize(targetInputs)).outcomes.every(outcome => outcome.outcome === 'accepted')).toBe(true)
      expect(warm.topic('app')).toBe('proof-admitted write')
      expect((await revised.materialize(targetInputs)).outcomes.some(outcome => outcome.outcome === 'rejected')).toBe(true)
      expect(revised.topic('app')).toBe(null)
    } finally { warm.dispose(); revised.dispose() }
  }, 90_000)
})
