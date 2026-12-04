import { bytesToHex, canonicalJson, decodeLogGenesis, decodeSignedOperation, genesisLogId, normalizeOutboxLeaf,
  outboxAuthority, outboxGrantMatches, outboxGrantProjection, validateOutboxOperation, verifyOutboxPath, verifySignedOperation, type JsonValue } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import { normalizeObservationCertificate, type NativeObservationCertificate } from './observations.js'
import { FuelMeter } from './wasm-sandbox.js'
import { SIGNATURE_VERIFY_FUEL } from './quickjs-sandbox.js'

/** A pure native claim has exactly the same predicate as the source kernel lane. */
export async function verifyNativeObservation(certificate: NativeObservationCertificate, options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly fuel?: FuelMeter
}, verifyDependency: (ref: string) => Promise<JsonValue>, derive = false): Promise<JsonValue> {
  const fuel = options.fuel ?? new FuelMeter(options.fuelBudget)
  const read = (ref: string, maximum: number) => readProofBlob(options.cas, ref, maximum, fuel)
  const genesis = decodeLogGenesis(await read(certificate.native.genesisRef, 65536))
  if (bytesToHex(genesisLogId(genesis)) !== certificate.source) throw new Error('OBSERVATION_SOURCE_MISMATCH')
  fuel.charge(SIGNATURE_VERIFY_FUEL)
  const { core, opId } = await verifySignedOperation(decodeSignedOperation(await read(certificate.native.operationRef, 65536)))
  if (bytesToHex(opId) !== certificate.projection.operation) throw new Error('OBSERVATION_OPERATION_MISMATCH')
  const { policy, batch } = validateOutboxOperation(genesis, core)
  const rawLeaf = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await read(certificate.native.leafRef, 132096))) as { format?: unknown; index?: unknown; leaf?: unknown }
  if (rawLeaf.format !== 'chronolog-outbox-leaf/v1' || rawLeaf.index !== certificate.projection.index || Object.keys(rawLeaf).length !== 3) throw new Error('OUTBOX_LEAF_INVALID')
  const leaf = normalizeOutboxLeaf(rawLeaf.leaf)
  verifyOutboxPath(batch, leaf, { index: certificate.projection.index, siblings: certificate.native.siblings })
  const dependency = await verifyDependency(certificate.native.authorityRef)
  const authority = normalizeObservationCertificate((dependency as { certificate: unknown }).certificate)
  if (authority.source !== outboxAuthority(policy, certificate.source) || canonicalJson(authority.projection as unknown as JsonValue) !== canonicalJson(outboxGrantProjection(policy, batch))) throw new Error('OUTBOX_AUTHORITY_MISMATCH')
  const present = authority.result.present && outboxGrantMatches(authority.result.value, certificate.source, bytesToHex(core.author), batch, outboxAuthority(policy, certificate.source))
  const result = { present, value: present ? { author: bytesToHex(core.author), batch: batch as unknown as JsonValue,
    index: certificate.projection.index, commitment: leaf.commitment } : null }
  if (!derive && canonicalJson(result) !== canonicalJson(certificate.result)) throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  return { status: 'observation-verified', id: null, certificate: { ...certificate, result } as unknown as JsonValue, dependencies: [dependency] }
}

/** Exporting a native message checks its signed operation, path and authority too. */
export async function createOutboxObservation(input: Omit<NativeObservationCertificate, 'format' | 'coverage' | 'result'>, options: {
  readonly cas: ContentAddressedStore; readonly fuelBudget: number; readonly maxMemoryBytes: number
}): Promise<NativeObservationCertificate> {
  const candidate = normalizeObservationCertificate({ ...input, format: 'chronolog-observation/v1', coverage: [input.projection.operation], result: { present: false, value: null } })
  if (!('native' in candidate)) throw new Error('OBSERVATION_INVALID')
  const { verifyPublicObservation } = await import('./observation-verifier.js')
  const verdict = await verifyNativeObservation(candidate, options, ref => verifyPublicObservation({ ...options, ref }), true)
  return normalizeObservationCertificate((verdict as { certificate: unknown }).certificate) as NativeObservationCertificate
}
