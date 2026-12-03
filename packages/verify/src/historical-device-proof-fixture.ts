import { readFile } from 'node:fs/promises'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import type { ProofObservationCertificate } from '../../materializer/src/observations.js'

/** Authentic classical qualification artifacts, used exclusively to prove active rejection. */
export async function historicalDeviceProofFixture(cas: ContentAddressedStore, admission = false) {
  const base = new URL(`../../../proofs/device-registry/fixtures/${admission ? 'admission/' : ''}`, import.meta.url)
  const load = async (name: string) => new Uint8Array(await readFile(new URL(name, base)))
  const receipt = await load('receipt.bin'), journal = await load('journal.json')
  const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  const wasm = new Uint8Array(await readFile(new URL('../../materializer/assets/device-registry-verifier.wasm', import.meta.url)))
  const verifierRef = casRef(await cas.put(wasm, [], 'public'))
  // An adversary can place arbitrary historical bytes into CAS without using a supported publisher API.
  const receiptRef = casRef((await putBlobDag(cas, receipt, 'public')).hash)
  const journalRef = casRef((await putBlobDag(cas, journal, 'public')).hash)
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source,
    projection: { kind: 'device-authorized', target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey },
    coverage: statement.coverage, result: { present: true, value: true },
    proof: { profile: 'risc0-device-registry/v1', receiptRef, journalRef, verifierRef },
  }
  const ref = casRef(await cas.put(utf8(canonicalJson(certificate as unknown as JsonValue)),
    [receiptRef, journalRef, verifierRef].map(parseCasRef), 'public'))
  const casNodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' })
  return { receipt, journal, wasm, statement, certificate, ref, casNodes }
}
