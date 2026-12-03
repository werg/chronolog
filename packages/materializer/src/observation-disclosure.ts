import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { normalizeObservationCertificate, observationId, putObservationCertificate, readObservationCertificate, type ReplayObservationCertificate } from './observations.js'

export interface ObservationDisclosure {
  readonly format: 'chronolog-disclosure/v1'
  readonly target: string
  readonly exportName: string
  readonly computationRef: string
  readonly policyRef: string
}

export interface ObservationDisclosureVerdict {
  readonly target: string
  readonly exportName: string
  readonly permitted: boolean
  readonly disclosure: 'full-replay' | 'predicate'
}

export function normalizeObservationDisclosure(raw: unknown): ObservationDisclosure {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('OBSERVATION_DISCLOSURE_INVALID')
  const d = raw as Record<string, unknown>
  if (Object.keys(d).length !== 5 || d.format !== 'chronolog-disclosure/v1' || typeof d.target !== 'string' || !/^[0-9a-f]{64}$/u.test(d.target) ||
      typeof d.exportName !== 'string' || !/^[a-z][a-z0-9_-]{0,63}$/u.test(d.exportName) ||
      [d.computationRef,d.policyRef].some(v=>typeof v !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(v))) throw new Error('OBSERVATION_DISCLOSURE_INVALID')
  return {format:'chronolog-disclosure/v1',target:d.target,exportName:d.exportName,computationRef:d.computationRef as string,policyRef:d.policyRef as string}
}

export function observationDisclosureId(raw: ObservationDisclosure): string {
  const d = normalizeObservationDisclosure(raw)
  return casRef(computeCasHash(utf8(canonicalJson(d as unknown as JsonValue)),[parseCasRef(d.computationRef),parseCasRef(d.policyRef)]))
}

/** A disclosure wrapper never changes the independently reusable computation statement. */
export async function putObservationDisclosure(cas: ContentAddressedStore, computation: ReplayObservationCertificate, policy: ReplayObservationCertificate, target: string, exportName: string): Promise<string> {
  normalizeObservationCertificate(computation)
  normalizeObservationCertificate(policy)
  const d = normalizeObservationDisclosure({format:'chronolog-disclosure/v1',target,exportName,
    computationRef:observationId(computation),policyRef:observationId(policy)})
  disclosureVerdict(d,computation,policy)
  await putObservationCertificate(cas,computation)
  await putObservationCertificate(cas,policy)
  return casRef(await cas.put(utf8(canonicalJson(d as unknown as JsonValue)),[parseCasRef(d.computationRef),parseCasRef(d.policyRef)],'public'))
}

/** Caller verifies both computations. Policy and value must refer to the identical source replay. */
export function disclosureVerdict(d: ObservationDisclosure, computation: ReplayObservationCertificate, policy: ReplayObservationCertificate): ObservationDisclosureVerdict {
  if (computation.source !== policy.source || canonicalJson({...computation.replay}) !== canonicalJson({...policy.replay}) ||
      canonicalJson(computation.coverage) !== canonicalJson(policy.coverage) || policy.projection.kind !== 'json-path' || policy.projection.topic !== '$exports' ||
      canonicalJson(policy.projection.path) !== canonicalJson([d.exportName])) throw new Error('OBSERVATION_DISCLOSURE_SCOPE_MISMATCH')
  const raw = policy.result.value
  const p: Readonly<Record<string,JsonValue>> = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw as Readonly<Record<string,JsonValue>> : {}
  const permitted = policy.result.present && p.enabled === true && p.disclosure === 'full-replay' &&
    Array.isArray(p.recipients) && p.recipients.includes(d.target) && canonicalJson(p.projection ?? null) === canonicalJson(computation.projection as unknown as JsonValue)
  return {target:d.target,exportName:d.exportName,permitted,disclosure:'full-replay'}
}

export async function readDisclosureComputations(cas: ContentAddressedStore, d: ObservationDisclosure): Promise<{computation:ReplayObservationCertificate;policy:ReplayObservationCertificate}> {
  const computation = await readObservationCertificate(cas,d.computationRef), policy = await readObservationCertificate(cas,d.policyRef)
  if (!('replay' in computation) || !('replay' in policy)) throw new Error('OBSERVATION_DISCLOSURE_PROFILE_MISMATCH')
  return {computation,policy}
}
