import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import type { ProofObservationCertificate } from '../../materializer/src/observations.js'

/** Synthetic, explicitly unverified evidence. No historical receipt or verifier is retained. */
export async function unsupportedDeviceProofFixture(cas: ContentAddressedStore) {
  const statement: DeviceRegistryProjection = {
    format: 'chronolog-device-registry-projection/v2', source: '11'.repeat(32), target: '12'.repeat(32),
    publicKey: 'ab'.repeat(1952), wrapKey: 'cd'.repeat(1216), coverage: ['34'.repeat(32)], valid: true,
  }
  const receipt = Uint8Array.of(1, 2, 3), journal = utf8(canonicalJson(statement as unknown as JsonValue))
  const wasm = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0)
  const verifierRef = casRef(await cas.put(wasm, [], 'public'))
  // Untrusted publishers can place bytes in CAS; only the proof boundary could confer authority.
  const receiptRef = casRef((await putBlobDag(cas, receipt, 'public')).hash)
  const journalRef = casRef((await putBlobDag(cas, journal, 'public')).hash)
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source,
    projection: { kind: 'device-authorized', target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey },
    coverage: statement.coverage, result: { present: true, value: true },
    proof: { profile: 'risc0-device-registry/v2', receiptRef, journalRef, verifierRef },
  }
  const ref = casRef(await cas.put(utf8(canonicalJson(certificate as unknown as JsonValue)),
    [receiptRef, journalRef, verifierRef].map(parseCasRef), 'public'))
  const casNodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' })
  return { receipt, journal, wasm, statement, certificate, ref, casNodes }
}
