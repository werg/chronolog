import { bytesToHex, canonicalJson, decodeSignedOperation, genesisLogId, normalizeOutboxLeaf,
  validateOutboxOperation, outboxPolicyOf, verifyOutboxPath, verifySignedOperation, commandRequestKey, operationRequestIdentity, applicationEffectId, type JsonValue, type LogGenesis } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { readOperationSequenceRoot, readOperationSequenceGenesis, OPERATION_SEQUENCE_MAX_ENTRY_BYTES } from './operation-sequence.js'
import { readProofBlob } from './proof-blobs.js'
import { normalizeObservationCertificate, type OutboxObservationCertificate } from './observations.js'
import { FuelMeter } from './wasm-sandbox.js'
import { SIGNATURE_VERIFY_FUEL, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { coreExecutionIntent } from './execution-state.js'
import { verifiedObservationCoverage } from './observation-verifier.js'

/** A receiver chooses the actual immutable sender profile, not an arbitrary source-authored query. */
function requireSenderProfile(genesis: LogGenesis): void {
  if (outboxPolicyOf(genesis) === null) throw new Error('OBSERVATION_OUTBOX_PROFILE_UNSUPPORTED')
}

/** Only opens content committed by an ordinary replay-verified query; this is not another executor. */
export async function verifyOutboxObservation(certificate: OutboxObservationCertificate, options: {
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly fuel?: FuelMeter
}, verifyDependency: (ref: string) => Promise<JsonValue>, derive = false): Promise<JsonValue> {
  const fuel = options.fuel ?? new FuelMeter(options.fuelBudget)
  const read = (ref: string, maximum: number) => readProofBlob(options.cas, ref, maximum, fuel)
  const dependency = await verifyDependency(certificate.outbox.executionRef)
  const execution = normalizeObservationCertificate((dependency as { certificate: unknown }).certificate)
  if (!('replay' in execution) || execution.source !== certificate.source) throw new Error('OUTBOX_EXECUTION_REQUIRED')
  const root = await readOperationSequenceRoot(options.cas, execution.replay.historyRef, fuel)
  const genesis = await readOperationSequenceGenesis(options.cas, root, fuel)
  if (bytesToHex(genesisLogId(genesis)) !== certificate.source) throw new Error('OBSERVATION_SOURCE_MISMATCH')
  requireSenderProfile(genesis)
  fuel.charge(SIGNATURE_VERIFY_FUEL)
  const { core } = await verifySignedOperation(decodeSignedOperation(await read(certificate.outbox.operationRef, OPERATION_SEQUENCE_MAX_ENTRY_BYTES)))
  const { batch } = validateOutboxOperation(genesis, core)
  const request = operationRequestIdentity(core), requestKey = commandRequestKey(request)
  if (requestKey !== certificate.projection.requestKey) throw new Error('OUTBOX_REQUEST_MISMATCH')
  const expectedProjection = { kind: 'query', topic: '$outbox', input: { query: 'message', arguments: { requestKey, index: certificate.projection.index } } }
  if (canonicalJson(execution.projection as unknown as JsonValue) !== canonicalJson(expectedProjection)) throw new Error('OUTBOX_EXECUTION_MISMATCH')
  if (canonicalJson(certificate.coverage) !== canonicalJson(execution.coverage)) throw new Error('OUTBOX_COVERAGE_MISMATCH')
  const rawLeaf = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await read(certificate.outbox.leafRef, 132096))) as { format?: unknown; index?: unknown; leaf?: unknown }
  if (rawLeaf.format !== 'chronolog-outbox-leaf/v1' || rawLeaf.index !== certificate.projection.index || Object.keys(rawLeaf).length !== 3) throw new Error('OUTBOX_LEAF_INVALID')
  const leaf = normalizeOutboxLeaf(rawLeaf.leaf)
  verifyOutboxPath(batch, leaf, { index: certificate.projection.index, siblings: certificate.outbox.siblings })
  const rawRecord = execution.result.present ? execution.result.value : null
  let value: JsonValue = null
  if (rawRecord !== null) {
    if (typeof rawRecord !== 'object' || Array.isArray(rawRecord)) throw new Error('OUTBOX_EXECUTION_MISMATCH')
    const record = rawRecord as Record<string, JsonValue>
    if (record.requestKey !== requestKey ||
        canonicalJson(record.request ?? null) !== canonicalJson(request as unknown as JsonValue) || record.intent !== coreExecutionIntent(core) ||
        record.author !== bytesToHex(core.author) || canonicalJson(record.batch ?? null) !== canonicalJson(batch as unknown as JsonValue) ||
        record.index !== certificate.projection.index || record.effectId !== applicationEffectId(request, 'outbox/' + certificate.projection.index))
      throw new Error('OUTBOX_EXECUTION_MISMATCH')
    value = { ...record, commitment: leaf.commitment }
  }
  const result = { present: value !== null, value }
  if (!derive && canonicalJson(result) !== canonicalJson(certificate.result)) throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  return { status: 'observation-verified', id: null, certificate: { ...certificate, result } as unknown as JsonValue,
    coverage: verifiedObservationCoverage(dependency) as string[], dependencies: [dependency] }
}

export async function createOutboxObservation(input: Omit<OutboxObservationCertificate, 'format' | 'coverage' | 'result'>, options: {
  readonly cas: ContentAddressedStore; readonly fuelBudget: number; readonly maxMemoryBytes: number; readonly sandboxOptions?: QuickJsSandboxOptions
}): Promise<OutboxObservationCertificate> {
  const { verifyPublicObservation } = await import('./observation-verifier.js')
  const executionVerdict = await verifyPublicObservation({ ...options, ref: input.outbox.executionRef })
  const execution = normalizeObservationCertificate((executionVerdict as { certificate: unknown }).certificate)
  if (!('replay' in execution)) throw new Error('OUTBOX_EXECUTION_REQUIRED')
  const candidate = normalizeObservationCertificate({ ...input, format: 'chronolog-observation/v1', coverage: execution.coverage, result: { present: false, value: null } })
  if (!('outbox' in candidate)) throw new Error('OBSERVATION_INVALID')
  const verdict = await verifyOutboxObservation(candidate, options, async ref => {
    if (ref !== input.outbox.executionRef) throw new Error('OUTBOX_EXECUTION_MISMATCH')
    return executionVerdict
  }, true)
  return normalizeObservationCertificate((verdict as { certificate: unknown }).certificate) as OutboxObservationCertificate
}
